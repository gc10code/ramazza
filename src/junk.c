/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Rules that recognize junk files. Nothing is ever deleted here: the output is commands. */
#include "core.h"
#include <dirent.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

const char *const RISK_LABELS[3] = {"Safe", "Caution", "Review"};

#define DAY 86400
#define ACTIVE_DAYS 30 /* projects touched more recently are marked "Review" */

typedef struct {
    const Scan *scans[256];
    int n, n_borrowed;
    Progress *prog;
    u64 min;
    Findings f;
    pthread_mutex_t mu; /* guards f: external probes run in parallel */
} Ctx;

static void add_finding(Ctx *c, Finding f) {
    pthread_mutex_lock(&c->mu);
    if (c->f.n == c->f.cap) c->f.cap = c->f.cap * 2 + 32, c->f.v = xrealloc(c->f.v, c->f.cap * sizeof *c->f.v);
    f.group = xstrdup(f.group), f.detail = xstrdup(f.detail);
    c->f.v[c->f.n++] = f; /* takes ownership of title and command */
    pthread_mutex_unlock(&c->mu);
}

/* Safety net against rule mistakes: never the home, its ancestors, or first and second level folders. */
bool safe_target(const char *p) {
    int slashes = 0;
    for (const char *s = p; *s; s++) slashes += *s == '/';
    return p[0] == '/' && slashes >= 3 && !strstr(p, "/../") && !path_within(home_dir(), p);
}

/* Node of a folder, from an existing scan or a new one. real receives the symlink-free path. */
static const Node *get_node(Ctx *c, const char *path, char **real) {
    struct stat st;
    *real = realpath(path, NULL);
    if (!*real) return NULL;
    for (int i = 0; i < c->n; i++) {
        const Node *n = scan_lookup(c->scans[i], *real);
        if (n) return n;
    }
    if (!stat(*real, &st) && S_ISDIR(st.st_mode) && c->n < 256) {
        Scan *s = scan_run(*real, false, 0, c->prog);
        if (s) {
            c->scans[c->n++] = s;
            return s->root;
        }
    }
    free(*real);
    *real = NULL;
    return NULL;
}

/* Space that is certainly freed. Which folder a hard-linked file is charged to depends on thread
   timing: leaving those files out keeps the result conservative and repeatable. */
static u64 freeable(const Node *n) { return n->disk - n->shared; }

static char *home_path(const char *rel) { return xasprintf("%s/%s", home_dir(), rel); }

/* ---------- caches and tools in the home ---------- */
typedef struct {
    const char *rel, *group, *title, *detail;
    Risk risk;
    const char *tool, *cmd; /* if tool is installed, cmd is used instead of rm */
    bool upto;
} HomeRule;

#define REDOWNLOAD "Downloaded again when needed"
static const HomeRule HOME_RULES[] = {
    {".npm/_cacache", "Development", "npm cache", REDOWNLOAD, RISK_SAFE, "npm", "npm cache clean --force", false},
    {".npm/_npx", "Development", "Temporary npx packages", REDOWNLOAD, RISK_SAFE, NULL, NULL, false},
    {".local/share/pnpm/store", "Development", "pnpm store",
     "Removes only packages no project uses anymore", RISK_SAFE, "pnpm", "pnpm store prune", true},
    {".yarn/berry/cache", "Development", "Yarn cache", REDOWNLOAD, RISK_SAFE, NULL, NULL, false},
    {".bun/install/cache", "Development", "Bun cache", REDOWNLOAD, RISK_SAFE, NULL, NULL, false},
    {".cargo/registry/cache", "Development", "Cargo cache (archives)", REDOWNLOAD, RISK_SAFE, NULL, NULL, false},
    {".cargo/registry/src", "Development", "Cargo cache (sources)", REDOWNLOAD, RISK_SAFE, NULL, NULL, false},
    {".cargo/git/checkouts", "Development", "Cargo cache (git)", REDOWNLOAD, RISK_SAFE, NULL, NULL, false},
    {"go/pkg/mod", "Development", "Go modules", REDOWNLOAD, RISK_SAFE, "go", "go clean -modcache", false},
    {".gradle/caches", "Development", "Gradle cache", REDOWNLOAD, RISK_SAFE, NULL, NULL, false},
    {".m2/repository", "Development", "Maven repository",
     "Downloaded again, except artifacts you added with mvn install", RISK_CAUTION, NULL, NULL, false},
    {".nuget/packages", "Development", "NuGet packages", REDOWNLOAD, RISK_SAFE, NULL, NULL, false},
    {".ivy2/cache", "Development", "Ivy cache", REDOWNLOAD, RISK_SAFE, NULL, NULL, false},
    {".composer/cache", "Development", "Composer cache", REDOWNLOAD, RISK_SAFE, NULL, NULL, false},
    {".thumbnails", "App caches", "Thumbnails (old format)", "Rebuilt automatically", RISK_SAFE, NULL, NULL, false},
    {".local/share/Steam/steamapps/shadercache", "App caches", "Steam shaders",
     "Rebuilt automatically: first game launch is slower", RISK_SAFE, NULL, NULL, false},
    {".local/share/Steam/steamapps/downloading", "App caches", "Unfinished Steam downloads",
     "Downloads in progress start over", RISK_CAUTION, NULL, NULL, false},
};

static void rule_dir(Ctx *c, const char *path, const HomeRule *r) {
    char *real;
    const Node *n = get_node(c, path, &real);
    if (n && freeable(n) >= c->min && safe_target(real)) {
        Buf cmd = {0};
        if (r->tool && have_cmd(r->tool)) buf_puts(&cmd, r->cmd);
        else {
            /* Go modules are read-only: rm fails without chmod. */
            if (r->tool && !strcmp(r->tool, "go")) {
                buf_puts(&cmd, "chmod -R u+w -- ");
                buf_quote(&cmd, real);
                buf_puts(&cmd, " && ");
            }
            buf_puts(&cmd, "rm -rf -- ");
            buf_quote(&cmd, real);
        }
        add_finding(c, (Finding){.group = (char *)r->group, .title = xstrdup(r->title), .detail = (char *)r->detail,
                                 .command = cmd.p, .size = freeable(n), .risk = r->risk,
                                 .upto = r->upto && have_cmd(r->tool)});
    }
    free(real);
}

/* ~/.cache folders that are expensive to recreate. */
static const char *const COSTLY_CACHE[] = {"huggingface", "torch", "whisper", "ms-playwright", "puppeteer",
                                           "Cypress", "ollama", "lm-studio", "modelscope", NULL};

static void user_cache(Ctx *c) {
    const char *xdg = getenv("XDG_CACHE_HOME");
    char *path = xdg && *xdg == '/' ? xstrdup(xdg) : home_path(".cache"), *real;
    const Node *cache = get_node(c, path, &real);
    for (const Node *d = cache ? cache->child : NULL; d && d->disk >= c->min; d = d->next) {
        char *p = xasprintf("%s/%s", real, d->name), *name = display_text(d->name);
        char *title = xasprintf("%s cache", name);
        HomeRule r = {.group = "App caches", .title = title, .risk = RISK_SAFE,
                      .detail = "Rebuilt automatically; close the app first"};
        for (int i = 0; COSTLY_CACHE[i]; i++)
            if (!strcmp(d->name, COSTLY_CACHE[i]))
                r.risk = RISK_CAUTION, r.detail = "Downloaded models or browsers: can be fetched again, but they are large";
        rule_dir(c, p, &r);
        free(p), free(name), free(title);
    }
    free(path), free(real);
}

/* Electron/Chromium app caches in ~/.config/App and ~/.config/App/Profile. */
static const char *const ELECTRON[] = {"Cache", "Code Cache", "GPUCache", "CachedData", "CachedExtensionVSIXs",
                                       "DawnCache", "DawnGraphiteCache", "DawnWebGPUCache", "ShaderCache",
                                       "GrShaderCache", "GraphiteDawnCache", NULL};
static u64 electron_dirs(const Node *n, Buf *cmd) {
    u64 sum = 0;
    for (int i = 0; ELECTRON[i]; i++) {
        const Node *d = node_child(n, ELECTRON[i]);
        if (!d || !d->files) continue;
        Buf p = {0};
        node_path(d, &p);
        if (safe_target(p.p)) buf_puts(cmd, " "), buf_quote(cmd, p.p), sum += d->disk;
        buf_free(&p);
    }
    return sum;
}
static void app_caches(Ctx *c) {
    char *path = home_path(".config"), *real;
    const Node *cfg = get_node(c, path, &real);
    for (const Node *app = cfg ? cfg->child : NULL; app; app = app->next) {
        Buf cmd = {0};
        buf_puts(&cmd, "rm -rf --");
        u64 sum = electron_dirs(app, &cmd);
        for (const Node *prof = app->child; prof; prof = prof->next) sum += electron_dirs(prof, &cmd);
        if (sum && sum >= c->min) {
            char *name = display_text(app->name);
            add_finding(c, (Finding){.group = "App caches", .title = xasprintf("%s internal cache", name),
                                     .detail = "Rebuilt automatically; close the app first", .command = cmd.p,
                                     .size = sum, .risk = RISK_SAFE});
            free(name);
        } else buf_free(&cmd);
    }
    free(path), free(real);

    path = home_path(".var/app");
    const Node *var = get_node(c, path, &real);
    for (const Node *app = var ? var->child : NULL; app; app = app->next) {
        if (!node_child(app, "cache")) continue;
        char *p = xasprintf("%s/%s/cache", real, app->name), *name = display_text(app->name);
        char *title = xasprintf("%s Flatpak cache", name);
        rule_dir(c, p, &(HomeRule){.group = "App caches", .title = title,
                                   .detail = "Rebuilt automatically; close the app first"});
        free(p), free(name), free(title);
    }
    free(path), free(real);
}

/* Packages in use are hard-linked into environments, so freeable counts only the others. */
static void conda(Ctx *c) {
    static const char *const BASE[] = {"miniconda3", "anaconda3", "miniforge3", "mambaforge", ".conda"};
    for (size_t i = 0; i < sizeof BASE / sizeof *BASE; i++) {
        char *pkgs = xasprintf("%s/%s/pkgs", home_dir(), BASE[i]), *bin = xasprintf("%s/%s/bin/conda", home_dir(), BASE[i]), *real;
        const Node *n = access(bin, X_OK) ? NULL : get_node(c, pkgs, &real);
        if (n) {
            if (freeable(n) >= c->min) {
                Buf cmd = {0};
                buf_quote(&cmd, bin);
                buf_puts(&cmd, " clean --all");
                add_finding(c, (Finding){.group = "Development", .title = xasprintf("conda packages (%s)", BASE[i]),
                                         .detail = "Removes only those no environment uses; conda asks for confirmation",
                                         .command = cmd.p, .size = freeable(n), .risk = RISK_SAFE, .upto = true});
            }
            free(real);
        }
        free(pkgs), free(bin);
    }
}

/* ---------- trash ---------- */
static void trash_at(Ctx *c, const char *path, const char *where) {
    char *real;
    const Node *n = get_node(c, path, &real);
    if (n && n->files && n->disk >= c->min && safe_target(real)) {
        char *f = xasprintf("%s/files", real), *i = xasprintf("%s/info", real);
        Buf cmd = {0};
        buf_puts(&cmd, "rm -rf -- ");
        buf_quote(&cmd, f);
        buf_puts(&cmd, " ");
        buf_quote(&cmd, i);
        add_finding(c, (Finding){.group = "Trash", .title = xasprintf("Trash (%s)", where),
                                 .detail = "Permanently deletes files already in the trash", .command = cmd.p,
                                 .size = n->disk, .risk = RISK_CAUTION});
        free(f), free(i);
    }
    free(real);
}
static void trash(Ctx *c) {
    char *p = home_path(".local/share/Trash");
    trash_at(c, p, "home");
    free(p);
    Disks d = disks_read();
    for (size_t i = 0; i < d.n; i++) {
        const char *m = strcmp(d.v[i].path, "/") ? d.v[i].path : "";
        char *w = display_text(d.v[i].path);
        p = xasprintf("%s/.Trash-%u", m, getuid());
        trash_at(c, p, w);
        free(p), free(w);
    }
    disks_free(&d);
}

/* ---------- project artifacts ---------- */
bool dir_is_private(const Node *parent, const char *name) {
    static const char *const SYS[] = {"bin", "boot", "dev", "etc", "lib", "lib32", "lib64", "libx32", "nix", "opt",
                                      "proc", "root", "run", "sbin", "snap", "sys", "tmp", "usr", "var", NULL};
    if (name[0] == '.' || !strcmp(name, "lost+found") || !strcmp(name, "snap")) return true;
    if (!parent->parent && !strcmp(parent->name, "/"))
        for (int i = 0; SYS[i]; i++)
            if (!strcmp(name, SYS[i])) return true;
    return false;
}

const char *artifact_kind(const Node *p, const Node *d, Risk *risk) {
    Risk dummy;
    if (!risk) risk = &dummy;
    *risk = RISK_CAUTION;
    const char *s = d->name;
#define IS(x) (!strcmp(s, x))
    if (IS("node_modules")) return p->flags & F_NPM ? "npm dependencies: restore with npm install" : NULL;
    if (IS("target") && ((p->flags & F_CARGO) || (d->flags & F_CACHEDIR)))
        return "Rust build: restore with cargo build";
    if (IS("target") && (p->flags & F_MAVEN)) return "Maven build: restore with mvn package";
    if ((IS("build") || IS(".gradle")) && (p->flags & F_GRADLE)) return "Gradle build: can be rebuilt";
    if ((IS("build") || IS(".dart_tool")) && (p->flags & F_FLUTTER)) return "Flutter build: can be rebuilt";
    if (IS("vendor") && (p->flags & F_COMPOSER)) return "PHP dependencies: restore with composer install";
    if ((IS(".next") || IS(".nuxt") || IS(".turbo") || IS(".parcel-cache") || IS(".svelte-kit")) && (p->flags & F_NPM))
        return "Web build: can be rebuilt";
    if (IS(".tox") || IS(".mypy_cache") || IS(".pytest_cache") || IS(".ruff_cache")) return "Python cache: rebuilt automatically";
#undef IS
    if (d->flags & F_VENV) {
        *risk = RISK_REVIEW;
        return "Python virtual environment: make sure you have a requirements.txt or similar";
    }
    if ((d->flags & F_CMAKE) && !strncmp(s, "build", 5)) {
        *risk = RISK_REVIEW;
        return "CMake build: can be rebuilt, except options you configured by hand";
    }
    return NULL;
}

static void artifacts(Ctx *c, const Node *n) {
    i64 active = -1;
    for (const Node *d = n->child; d; d = d->next) {
        if (d->disk < c->min) break; /* sorted by size */
        Risk risk;
        const char *kind = artifact_kind(n, d, &risk);
        if (!kind) {
            if (!dir_is_private(n, d->name)) artifacts(c, d);
            continue;
        }
        if (active < 0) {
            /* Last change in the project, artifacts excluded. */
            active = n->own_newest;
            for (const Node *o = n->child; o; o = o->next)
                if (!artifact_kind(n, o, NULL) && o->newest > active) active = o->newest;
        }
        Buf p = {0}, proj = {0};
        node_path(d, &p);
        node_path(n, &proj);
        if (freeable(d) >= c->min && safe_target(p.p)) {
            i64 days = (now_secs() - active) / DAY;
            if (days < ACTIVE_DAYS) risk = RISK_REVIEW;
            char *name = display_text(d->name), *where = display_text(proj.p);
            char *detail = active <= 0 ? xstrdup(kind)
                : days < ACTIVE_DAYS ? xasprintf("%s. Active project (%s)", kind, fmt_age(active))
                                     : xasprintf("%s. Project idle for %s", kind, fmt_age(active));
            Buf cmd = {0};
            buf_puts(&cmd, "rm -rf -- ");
            buf_quote(&cmd, p.p);
            add_finding(c, (Finding){.group = "Projects", .title = xasprintf("%s in %s", name, where),
                                     .detail = detail, .command = cmd.p, .size = freeable(d), .risk = risk});
            free(name), free(where), free(detail);
        }
        buf_free(&p), buf_free(&proj);
    }
}

/* ---------- downloads ---------- */
static char *download_dir(void) {
    char *conf = home_path(".config/user-dirs.dirs"), line[4096], *out = NULL;
    FILE *f = fopen(conf, "re");
    static const char KEY[] = "XDG_DOWNLOAD_DIR=\"$HOME/";
    while (f && fgets(line, sizeof line, f))
        if (!strncmp(line, KEY, sizeof KEY - 1)) {
            line[strcspn(line, "\n")] = 0;
            char *e = strrchr(line, '"');
            if (e && e > line + sizeof KEY - 1) *e = 0, free(out), out = home_path(line + sizeof KEY - 1);
        }
    if (f) fclose(f);
    free(conf);
    return out ? out : home_path("Downloads");
}
static void downloads(Ctx *c) {
    static const char *const EXT[] = {".deb", ".rpm", ".iso", ".AppImage", ".appimage", ".exe", ".msi", ".dmg",
                                      ".run", ".flatpakref", ".img", NULL};
    char *dir = download_dir();
    DIR *dp = opendir(dir);
    Buf inst = {0}, old = {0};
    u64 inst_size = 0, old_size = 0;
    int n_inst = 0, n_old = 0;
    for (struct dirent *e; dp && (e = readdir(dp));) {
        struct stat st;
        if (fstatat(dirfd(dp), e->d_name, &st, AT_SYMLINK_NOFOLLOW) || !S_ISREG(st.st_mode)) continue;
        i64 days = (now_secs() - st.st_mtime) / DAY;
        u64 disk = (u64)st.st_blocks * 512;
        const char *dot = strrchr(e->d_name, '.');
        bool is_inst = false;
        for (int i = 0; dot && EXT[i]; i++) is_inst |= !strcmp(dot, EXT[i]);
        bool take_inst = is_inst && days >= 30, take_old = !is_inst && days >= 180 && disk >= (u64)50 << 20;
        if (!take_inst && !take_old) continue;
        Buf *b = take_inst ? &inst : &old;
        char *p = xasprintf("%s/%s", dir, e->d_name);
        if (b->n) buf_puts(b, "\n");
        buf_puts(b, "rm -- ");
        buf_quote(b, p);
        free(p);
        if (take_inst) inst_size += disk, n_inst++;
        else old_size += disk, n_old++;
    }
    if (dp) closedir(dp);
    if (n_inst && inst_size >= c->min)
        add_finding(c, (Finding){.group = "Downloads", .title = xasprintf("%d installers older than 30 days", n_inst),
                                 .detail = ".deb, .iso, .AppImage and similar: an AppImage may still be in use",
                                 .command = inst.p, .size = inst_size, .risk = RISK_REVIEW});
    else buf_free(&inst);
    if (n_old && old_size >= c->min)
        add_finding(c, (Finding){.group = "Downloads", .title = xasprintf("%d large files untouched for 6 months", n_old),
                                 .detail = "Personal files over 50 MiB: check them one by one", .command = old.p,
                                 .size = old_size, .risk = RISK_REVIEW});
    else buf_free(&old);
    free(dir);
}

/* ---------- system: measuring and cleaning share the same find expression ---------- */
static void find_rule(Ctx *c, const char *const *paths, const char *const *expr, bool root, Risk risk,
                      const char *title, const char *detail) {
    const char *argv[60] = {"find"};
    int n = 1;
    Buf cmd = {0};
    buf_puts(&cmd, root ? "sudo find" : "find");
    for (int k = 0; k < 2; k++)
        for (const char *const *p = k ? expr : paths; *p && n < 56; p++) {
            if (!k && access(*p, F_OK)) continue;
            argv[n++] = *p;
            buf_puts(&cmd, " ");
            buf_quote(&cmd, *p);
        }
    buf_puts(&cmd, " -delete");
    argv[n++] = "-printf", argv[n++] = "%b\\n";
    /* find fails when it meets forbidden folders: the partial sum is still useful here. */
    const char *wrapped[64] = {"sh", "-c", "\"$@\" || true", "sh"};
    int w = 4;
    for (int i = 0; i < n && w < 63; i++) wrapped[w++] = argv[i];
    char *out = argv[1][0] == '/' ? run_capture(wrapped) : NULL;
    u64 sum = 0, count = 0;
    for (char *s = out; s && *s; count++) {
        sum += strtoull(s, &s, 10) * 512;
        s = strchr(s, '\n');
        if (s) s++;
    }
    free(out);
    if (count && sum >= c->min) {
        char *d = xasprintf("%s (%s files)", detail, fmt_count(count));
        add_finding(c, (Finding){.group = "System", .title = xstrdup(title), .detail = d, .command = cmd.p,
                                 .size = sum, .risk = risk, .root = root});
        free(d);
    } else buf_free(&cmd);
}

static void *probe_files(void *a) {
    Ctx *c = a;
    char uid[16];
    snprintf(uid, sizeof uid, "%u", getuid());
    find_rule(c, (const char *[]){"/tmp", "/var/tmp", NULL},
              (const char *[]){"-xdev", "-type", "f", "-user", uid, "-atime", "+10", "-mtime", "+10", NULL}, false,
              RISK_CAUTION, "Temporary files untouched for 10 days", "Only your own files in /tmp and /var/tmp");
    find_rule(c, (const char *[]){"/var/log", NULL},
              (const char *[]){"-xdev", "-type", "f", "(", "-name", "*.gz", "-o", "-name", "*.old", "-o", "-name",
                               "*.[0-9]", ")", NULL},
              true, RISK_CAUTION, "Archived logs", "Rotated logs in /var/log; current ones are kept");
    find_rule(c, (const char *[]){"/var/crash", "/var/lib/systemd/coredump", NULL},
              (const char *[]){"-xdev", "-type", "f", NULL}, true, RISK_SAFE, "Crash reports",
              "Only useful for debugging");
    return NULL;
}

/* ---------- external probes ---------- */
static void probe_autoremove(Ctx *c) {
    char *out = have_cmd("apt-get") ? run_capture((const char *[]){"apt-get", "-s", "autoremove", NULL}) : NULL;
    const char *argv[60] = {"dpkg-query", "-W", "-f", "$" "{Installed-Size}\n"};
    int n = 4, total = 0;
    Buf names = {0};
    char *save = NULL;
    for (char *l = out ? strtok_r(out, "\n", &save) : NULL; l; l = strtok_r(NULL, "\n", &save)) {
        if (strncmp(l, "Remv ", 5)) continue;
        char *name = l + 5;
        name[strcspn(name, " ")] = 0;
        if (total++ < 4) buf_printf(&names, "%s%s", total > 1 ? ", " : "", name);
        if (n < 58) argv[n++] = name;
    }
    if (total) {
        char *sizes = run_capture(argv);
        u64 sum = 0;
        for (char *s = sizes; s && *s;) {
            sum += strtoull(s, &s, 10) * 1024;
            s = strchr(s, '\n');
            if (s) s++;
        }
        free(sizes);
        char *d = xasprintf("Dependencies and kernels no longer required: %s%s. apt asks for confirmation", names.p,
                            total > 4 ? "..." : "");
        add_finding(c, (Finding){.group = "Packages", .title = xasprintf("%d orphaned packages", total), .detail = d,
                                 .command = xstrdup("sudo apt-get autoremove"), .size = sum, .risk = RISK_CAUTION,
                                 .root = true});
        free(d);
    }
    buf_free(&names);
    free(out);
}

static bool plain_word(const char *s) {
    return *s && strspn(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.") == strlen(s);
}
static void probe_snap(Ctx *c) {
    char *out = have_cmd("snap") ? run_capture((const char *[]){"snap", "list", "--all", NULL}) : NULL, *save = NULL;
    Buf cmd = {0};
    u64 sum = 0;
    int count = 0;
    for (char *l = out ? strtok_r(out, "\n", &save) : NULL; l; l = strtok_r(NULL, "\n", &save)) {
        char name[128], rev[64];
        /* Name Version Rev Tracking Publisher Notes */
        if (!strstr(l, "disabled") || sscanf(l, "%127s %*s %63s", name, rev) != 2 || !plain_word(name) || !plain_word(rev))
            continue;
        char *p = xasprintf("/var/lib/snapd/snaps/%s_%s.snap", name, rev);
        struct stat st;
        if (!stat(p, &st)) sum += (u64)st.st_blocks * 512;
        free(p);
        buf_printf(&cmd, "%ssudo snap remove %s --revision=%s", count++ ? "\n" : "", name, rev);
    }
    if (count)
        add_finding(c, (Finding){.group = "Packages", .title = xasprintf("%d disabled snap revisions", count),
                                 .detail = "Old versions: snap revert will no longer be possible", .command = cmd.p,
                                 .size = sum, .risk = RISK_SAFE, .root = true});
    free(out);
}

static u64 docker_size(const char *s) { /* decimal units: "1.2GB (30%)", "512kB" */
    char *e;
    double v = strtod(s, &e); /* the GUI forces LC_NUMERIC=C, so the separator is always a dot */
    switch (*e | 32) {
    case 'k': v *= 1e3; break;
    case 'm': v *= 1e6; break;
    case 'g': v *= 1e9; break;
    case 't': v *= 1e12; break;
    }
    return v > 0 ? (u64)v : 0;
}
static void probe_docker(Ctx *c) {
    static const struct { const char *type, *title, *detail, *cmd; Risk risk; bool upto; } D[] = {
        {"Build Cache", "Docker build cache", "Next builds will be slower", "docker builder prune", RISK_SAFE, false},
        {"Images", "Unused Docker images", "Images without a container: can be pulled again, except those built locally",
         "docker image prune -a", RISK_CAUTION, true},
        {"Containers", "Stopped Docker containers", "Data written inside stopped containers is lost",
         "docker container prune", RISK_REVIEW, false},
        {"Local Volumes", "Unattached Docker volumes",
         "WARNING: may contain databases. The command removes anonymous volumes only; list: docker volume ls -f dangling=true",
         "docker volume prune", RISK_REVIEW, true},
    };
    char *out = have_cmd("docker") ? run_capture((const char *[]){"docker", "system", "df", "--format",
                                                                  "{{.Type}}\t{{.Reclaimable}}", NULL}) : NULL;
    char *save = NULL;
    for (char *l = out ? strtok_r(out, "\n", &save) : NULL; l; l = strtok_r(NULL, "\n", &save)) {
        char *tab = strchr(l, '\t');
        if (!tab) continue;
        *tab = 0;
        u64 size = docker_size(tab + 1);
        for (size_t i = 0; i < sizeof D / sizeof *D; i++)
            if (!strcmp(l, D[i].type) && size && size >= c->min)
                add_finding(c, (Finding){.group = "Docker", .title = xstrdup(D[i].title), .detail = (char *)D[i].detail,
                                         .command = xstrdup(D[i].cmd), .size = size, .risk = D[i].risk, .upto = D[i].upto});
    }
    free(out);
}
static void probe_flatpak(Ctx *c) {
    char *out = have_cmd("flatpak") ? run_capture((const char *[]){"flatpak", "list", "--runtime", "--columns=ref", NULL}) : NULL;
    if (out && strchr(out, '/'))
        add_finding(c, (Finding){.group = "Packages", .title = xstrdup("Unused Flatpak runtimes"),
                                 .detail = "Size cannot be known in advance; flatpak lists them and asks for confirmation",
                                 .command = xstrdup("flatpak uninstall --unused"), .risk = RISK_SAFE, .upto = true});
    free(out);
}
static void *probe_1(void *a) { return probe_autoremove(a), NULL; }
static void *probe_2(void *a) { return probe_snap(a), probe_flatpak(a), NULL; }
static void *probe_3(void *a) { return probe_docker(a), NULL; }

static void system_dirs(Ctx *c) {
    static const struct { const char *path, *tool, *title, *cmd, *detail; } R[] = {
        {"/var/cache/apt/archives", "apt-get", "Downloaded .deb packages", "sudo apt-get clean", "Already installed"},
        {"/var/cache/pacman/pkg", "pacman", "pacman cache", "sudo pacman -Sc", "Removes packages no longer installed"},
        {"/var/cache/dnf", "dnf", "dnf cache", "sudo dnf clean all", REDOWNLOAD},
        {"/var/cache/libdnf5", "dnf", "dnf5 cache", "sudo dnf clean all", REDOWNLOAD},
        {"/var/cache/zypp", "zypper", "zypper cache", "sudo zypper clean --all", REDOWNLOAD},
    };
    char *real;
    for (size_t i = 0; i < sizeof R / sizeof *R; i++) {
        if (!have_cmd(R[i].tool)) continue;
        const Node *n = get_node(c, R[i].path, &real);
        if (n && n->files && n->disk >= c->min)
            add_finding(c, (Finding){.group = "Packages", .title = xstrdup(R[i].title), .detail = (char *)R[i].detail,
                                     .command = xstrdup(R[i].cmd), .size = n->disk, .risk = RISK_SAFE, .root = true});
        free(real);
    }
    const u64 keep = (u64)200 << 20;
    const Node *n = have_cmd("journalctl") ? get_node(c, "/var/log/journal", &real) : NULL;
    if (n) {
        if (n->disk > keep && n->disk - keep >= c->min)
            add_finding(c, (Finding){.group = "System", .title = xstrdup("systemd journal"),
                                     .detail = "Keeps the latest 200 MiB",
                                     .command = xstrdup("sudo journalctl --vacuum-size=200M"), .size = n->disk - keep,
                                     .risk = RISK_SAFE, .root = true});
        free(real);
    }
}

/* ---------- entry point ---------- */
static int cmp_finding(const void *a, const void *b) {
    const Finding *x = a, *y = b;
    if (x->risk != y->risk) return (int)x->risk - (int)y->risk;
    if (x->size != y->size) return x->size < y->size ? 1 : -1;
    return strcmp(x->title, y->title);
}

Findings junk_run(const Scan *extra, u64 min_size, Progress *prog) {
    Progress local = {0};
    Ctx c = {.prog = prog ? prog : &local, .min = min_size, .mu = PTHREAD_MUTEX_INITIALIZER};
    void *(*const probes[])(void *) = {probe_files, probe_1, probe_2, probe_3};
    pthread_t t[4];
    bool ok[4];
    for (int i = 0; i < 4; i++) ok[i] = !pthread_create(&t[i], NULL, probes[i], &c);

    /* The home is scanned once; if extra already contains it, that is reused. */
    if (extra) c.scans[c.n++] = extra;
    c.n_borrowed = c.n;
    char *real;
    const Node *home = get_node(&c, home_dir(), &real);
    if (home) artifacts(&c, home);
    if (extra && !path_within(extra->root->name, home_dir())) {
        /* The rest of extra, without going through the home again. */
        if (home && path_within(home_dir(), extra->root->name)) {
            for (const Node *n = home; n->parent; n = n->parent)
                for (const Node *d = n->parent->child; d; d = d->next)
                    if (d != n && !dir_is_private(n->parent, d->name) && !artifact_kind(n->parent, d, NULL)) artifacts(&c, d);
        } else artifacts(&c, extra->root);
    }
    free(real);

    for (size_t i = 0; i < sizeof HOME_RULES / sizeof *HOME_RULES; i++) {
        char *p = home_path(HOME_RULES[i].rel);
        rule_dir(&c, p, &HOME_RULES[i]);
        free(p);
    }
    user_cache(&c);
    app_caches(&c);
    conda(&c);
    trash(&c);
    downloads(&c);
    system_dirs(&c);
    for (int i = 0; i < 4; i++)
        if (ok[i]) pthread_join(t[i], NULL);
    for (int i = c.n_borrowed; i < c.n; i++) scan_free((Scan *)c.scans[i]);
    if (c.f.n) qsort(c.f.v, c.f.n, sizeof *c.f.v, cmp_finding);
    return c.f;
}

void findings_free(Findings *f) {
    for (size_t i = 0; i < f->n; i++) free(f->v[i].group), free(f->v[i].title), free(f->v[i].detail), free(f->v[i].command);
    free(f->v);
    *f = (Findings){0};
}

static bool selection_token(const char *t, const Findings *f, bool *sel) {
    static const char *const NAMES[] = {"safe", "caution", "all"};
    for (int k = 0; k < 3; k++) {
        if (strcmp(t, NAMES[k])) continue;
        for (size_t i = 0; i < f->n; i++) sel[i] |= (int)f->v[i].risk <= k;
        return true;
    }
    char *e;
    if (*t < '0' || *t > '9') return false;
    unsigned long a = strtoul(t, &e, 10), b = a;
    if (*e == '-') {
        if (e[1] < '0' || e[1] > '9') return false;
        b = strtoul(e + 1, &e, 10);
    }
    if (*e || a < 1 || b < a || b > f->n) return false;
    for (; a <= b; a++) sel[a - 1] = true;
    return true;
}
bool parse_selection(const char *s, const Findings *f, bool *sel) {
    char *copy = xstrdup(s), *save = NULL;
    bool ok = true;
    memset(sel, 0, f->n * sizeof *sel);
    for (char *t = strtok_r(copy, " ,\t\n", &save); t && ok; t = strtok_r(NULL, " ,\t\n", &save))
        ok = selection_token(t, f, sel);
    free(copy);
    return ok;
}

void script_begin(Buf *out) {
    buf_puts(out, "#!/usr/bin/env bash\n"
                  "# Generated by ramazza. Review before running: deletions are permanent.\n"
                  "set -u\n"
                  "read -r -p 'Run the cleanup? [y/N] ' r\n"
                  "[[ $r == [yY] ]] || exit 0\n"
                  "df -h / \"$HOME\"\n");
}
void script_end(Buf *out) { buf_puts(out, "\ndf -h / \"$HOME\"\n"); }

void junk_script(const Findings *f, const bool *sel, Risk max_risk, Buf *out) {
    script_begin(out);
    for (size_t i = 0; i < f->n; i++) {
        const Finding *x = &f->v[i];
        if (sel && !sel[i]) continue;
        bool on = sel || x->risk <= max_risk;
        buf_printf(out, "\n# [%s] %s - %s%s\n# %s\n", RISK_LABELS[x->risk], x->title, x->upto && x->size ? "up to " : "",
                   x->size ? fmt_size(x->size) : "size unknown", x->detail);
        for (const char *l = x->command; *l;) {
            size_t n = strcspn(l, "\n");
            buf_printf(out, "%s%.*s\n", on ? "" : "# ", (int)n, l);
            l += n + (l[n] == '\n');
        }
    }
    script_end(out);
}
