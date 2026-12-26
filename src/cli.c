/* ramazza - command line interface.
 * SPDX-License-Identifier: GPL-3.0-or-later */
#include "core.h"
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static bool color;
#define C(code) (color ? "\033[" code "m" : "")
static const char *risk_color(Risk r) { return r == RISK_SAFE ? C("32") : r == RISK_CAUTION ? C("33") : C("31"); }

static const char *const LOGO[][2] = {
    {"██████╗  █████╗ ███╗   ███╗ █████╗ ███████╗███████╗ █████╗ ", "         ▗▟"},
    {"██╔══██╗██╔══██╗████╗ ████║██╔══██╗╚══███╔╝╚══███╔╝██╔══██╗", "       ▗▟▛"},
    {"██████╔╝███████║██╔████╔██║███████║  ███╔╝   ███╔╝ ███████║", "     ▗▟▛"},
    {"██╔══██╗██╔══██║██║╚██╔╝██║██╔══██║ ███╔╝   ███╔╝  ██╔══██║", "  ▗▟██▙"},
    {"██║  ██║██║  ██║██║ ╚═╝ ██║██║  ██║███████╗███████╗██║  ██║", "▗▟█████▛  ·"},
    {"╚═╝  ╚═╝╚═╝  ╚═╝╚═╝     ╚═╝╚═╝  ╚═╝╚══════╝╚══════╝╚═╝  ╚═╝", "▜▛▜▛▜▛ · ˙  ✦"},
};
/* Cyan to violet gradient, like the logo. The broom only appears when the terminal is wide enough. */
static void banner(void) {
    struct winsize ws;
    if (!isatty(1) || ioctl(1, TIOCGWINSZ, &ws) || ws.ws_col < 62) return;
    const char *ct = getenv("COLORTERM");
    bool rgb = ct && (strstr(ct, "truecolor") || strstr(ct, "24bit"));
    static const int C256[] = {51, 45, 39, 69, 99, 135};
    putchar('\n');
    for (size_t i = 0; i < sizeof LOGO / sizeof *LOGO; i++) {
        int col = 0;
        fputs("  ", stdout);
        for (int part = 0; part < (ws.ws_col >= 78 ? 2 : 1); part++) {
            if (part) fputs("  ", stdout), col += 2;
            for (const char *s = LOGO[i][part]; *s; col++) {
                int n = 1;
                while ((s[n] & 0xC0) == 0x80) n++;
                if (color && *s != ' ') {
                    double t = col / 74.0;
                    if (rgb) printf("\033[38;2;%d;%d;%dm", (int)(34 + t * 134), (int)(211 - t * 126), (int)(238 + t * 9));
                    else printf("\033[38;5;%dm", C256[(int)(t * 5)]);
                }
                fwrite(s, 1, (size_t)n, stdout);
                s += n;
            }
        }
        puts(C("0"));
    }
    printf("  %sSweep your disk. Keep what matters.%s\n", C("2"), C("0"));
}

static const char HELP[] =
    "ramazza " VERSION " - fast disk usage and junk file analyzer\n\n"
    "Usage: ramazza COMMAND [options] [DIR]\n\n"
    "  info         system, memory and disks (default)\n"
    "  scan [DIR]   where space goes: folders, types, age, biggest files\n"
    "  big [DIR]    biggest files\n"
    "  dupes [DIR]  duplicate files, 1 MiB and larger\n"
    "  junk [DIR]   junk files and the commands to remove them (always includes your home)\n"
    "  clean [DIR]  pick junk items from a list, review the commands, then run them\n"
    "  gui [DIR]    graphical interface\n\n"
    "Options:\n"
    "  -n, --top N        how many entries to show (20)\n"
    "  -d, --depth N      scan: tree levels (2)\n"
    "  -m, --min SIZE     junk, clean, dupes: ignore below SIZE, e.g. 500K, 10M, 1G\n"
    "                     (junk and clean 10M, dupes 1M)\n"
    "  -O, --older DAYS   big: only files not modified for DAYS days\n"
    "  -r, --risk R       junk: enable commands up to safe, caution or all (safe)\n"
    "  -o, --script FILE  junk: write a script to review and run\n"
    "  -c, --commands     junk, dupes: print commands only\n"
    "  -x, --all-disks    also enter other mounted disks\n"
    "  -t, --threads N    scan threads (automatic)\n"
    "  -j, --json         JSON output (not for clean and gui)\n"
    "  -V, --version      version and license\n"
    "  -h, --help         this help\n\n"
    "Only clean deletes, and only what you picked, after showing it and asking.\n"
    "Every other command just prints.\n";

/* ---------- progress on stderr ---------- */
static Progress prog;
static atomic_bool prog_stop;
static pthread_t prog_thread;
static bool prog_on;
static void *prog_main(void *a) {
    (void)a;
    for (int i = 0; !atomic_load(&prog_stop); i++) {
        usleep(20000);
        if (i % 5 == 4)
            fprintf(stderr, "\r\033[K%s files, %s scanned", fmt_count(atomic_load(&prog.files)), fmt_size(atomic_load(&prog.bytes)));
    }
    fputs("\r\033[K", stderr);
    return NULL;
}
static void prog_begin(void) {
    atomic_store(&prog_stop, false);
    prog_on = isatty(2) && !pthread_create(&prog_thread, NULL, prog_main, NULL);
}
static void prog_end(void) {
    atomic_store(&prog_stop, true);
    if (prog_on) pthread_join(prog_thread, NULL);
}

static void title(const char *s) { printf("\n%s%s%s\n", C("1"), s, C("0")); }
static void pad(const char *s, int w) { printf("%s%*s", s, w > text_width(s) ? w - text_width(s) : 0, ""); }
static void bar(double pct, int w, const char *col) {
    int n = (int)(pct / 100 * w + 0.5);
    if (n > w) n = w;
    fputs(col, stdout);
    for (int i = 0; i < w; i++) {
        if (i == n) fputs(C("0;2"), stdout);
        fputs(i < n ? "█" : "░", stdout);
    }
    fputs(C("0"), stdout);
}
static double pct_of(u64 a, u64 b) { return b ? 100.0 * (double)a / (double)b : 0; }

/* ---------- info ---------- */
static int cmd_info(bool json) {
    SysInfo s;
    sysinfo_read(&s);
    Disks d = disks_read();
    if (json) {
        Buf b = {0};
        buf_puts(&b, "{\"hostname\":"), buf_json(&b, s.hostname);
        buf_puts(&b, ",\"os\":"), buf_json(&b, s.os);
        buf_puts(&b, ",\"kernel\":"), buf_json(&b, s.kernel);
        buf_puts(&b, ",\"cpu\":"), buf_json(&b, s.cpu);
        buf_printf(&b, ",\"cores\":%d,\"load\":\"%s\",\"uptime\":%llu,\"mem_total\":%llu,\"mem_used\":%llu,"
                       "\"swap_total\":%llu,\"swap_used\":%llu,\"disks\":[",
                   s.cores, s.load, (unsigned long long)s.uptime, (unsigned long long)s.mem_total,
                   (unsigned long long)s.mem_used, (unsigned long long)s.swap_total, (unsigned long long)s.swap_used);
        for (size_t i = 0; i < d.n; i++) {
            buf_puts(&b, i ? ",{\"path\":" : "{\"path\":"), buf_json(&b, d.v[i].path);
            buf_puts(&b, ",\"source\":"), buf_json(&b, d.v[i].source);
            buf_printf(&b, ",\"fstype\":\"%s\",\"total\":%llu,\"used\":%llu,\"free\":%llu,\"used_pct\":%.1f,\"inodes_pct\":%.1f}",
                       d.v[i].fstype, (unsigned long long)d.v[i].total, (unsigned long long)d.v[i].used,
                       (unsigned long long)d.v[i].free, d.v[i].pct, d.v[i].inode_pct);
        }
        printf("%s]}\n", b.p);
        buf_free(&b);
    } else {
        banner();
        title("System");
        printf("  %s · %s · Linux %s\n  %s (%d threads) · load %s · up %llud %lluh\n", s.hostname, s.os, s.kernel,
               s.cpu, s.cores, s.load, (unsigned long long)s.uptime / 86400, (unsigned long long)s.uptime / 3600 % 24);
        title("Memory");
        printf("  RAM   "), bar(pct_of(s.mem_used, s.mem_total), 30, C("34"));
        printf(" %s of %s\n", fmt_size(s.mem_used), fmt_size(s.mem_total));
        if (s.swap_total) {
            printf("  Swap  "), bar(pct_of(s.swap_used, s.swap_total), 30, C("34"));
            printf(" %s of %s\n", fmt_size(s.swap_used), fmt_size(s.swap_total));
        }
        title("Disks");
        for (size_t i = 0; i < d.n; i++) {
            Disk *k = &d.v[i];
            char *p = display_text(k->path);
            printf("  "), pad(p, 20), putchar(' ');
            bar(k->pct, 30, k->pct >= 90 ? C("31") : k->pct >= 80 ? C("33") : C("34"));
            printf(" %3.0f%%  %s free of %s  %s%s\n", k->pct, fmt_size(k->free), fmt_size(k->total), k->fstype,
                   k->pct >= 90 ? "  ! almost full" : k->inode_pct >= 90 ? "  ! almost out of inodes" : "");
            free(p);
        }
        printf("\nNext step: %sramazza junk%s\n", C("1"), C("0"));
    }
    disks_free(&d);
    return 0;
}

/* ---------- scan ---------- */
static void print_tree(const Node *n, u64 total, int depth, int top, int level) {
    int k = 0;
    for (const Node *c = n->child; c && k < top && level < depth; c = c->next, k++) {
        double p = pct_of(c->disk, total);
        if (level && p < 1) break;
        char *name = display_text(c->name);
        printf("  %10s %5.1f%% ", fmt_size(c->disk), p);
        bar(p, 12, C("34"));
        printf(" %*s%s/%s\n", level * 2, "", name, c->flags & F_ERROR ? " (not readable)" : "");
        free(name);
        print_tree(c, total, depth, top, level + 1);
    }
}
static void print_tally(const char *head, const char *const *labels, const Tally *t, int n) {
    u64 tot = 0;
    for (int i = 0; i < n; i++) tot += t[i].bytes;
    title(head);
    for (int i = 0; i < n; i++) {
        if (!t[i].count) continue;
        printf("  "), pad(labels[i], 22);
        bar(pct_of(t[i].bytes, tot), 24, C("34"));
        printf(" %10s  %s files\n", fmt_size(t[i].bytes), fmt_count(t[i].count));
    }
}
static void json_tally(Buf *b, const char *key, const char *const *labels, const Tally *t, int n) {
    buf_printf(b, ",\"%s\":[", key);
    for (int i = 0; i < n; i++) {
        buf_puts(b, i ? ",{\"label\":" : "{\"label\":"), buf_json(b, labels[i]);
        buf_printf(b, ",\"files\":%llu,\"bytes\":%llu}", (unsigned long long)t[i].count, (unsigned long long)t[i].bytes);
    }
    buf_puts(b, "]");
}
static void json_node(Buf *b, const Node *n, int depth, int top) {
    buf_puts(b, "{\"name\":"), buf_json(b, n->name);
    buf_printf(b, ",\"bytes\":%llu,\"files\":%llu,\"dirs\":%llu,\"newest\":%lld", (unsigned long long)n->disk,
               (unsigned long long)n->files, (unsigned long long)n->dirs, (long long)n->newest);
    if (depth > 0 && n->child) {
        buf_puts(b, ",\"children\":[");
        int k = 0;
        for (const Node *c = n->child; c && k < top; c = c->next) {
            if (k++) buf_puts(b, ",");
            json_node(b, c, depth - 1, top);
        }
        buf_puts(b, "]");
    }
    buf_puts(b, "}");
}
static void json_big(Buf *b, const BigFile *v, size_t n) {
    buf_puts(b, "[");
    for (size_t i = 0; i < n; i++) {
        buf_puts(b, i ? ",{\"path\":" : "{\"path\":"), buf_json(b, v[i].path);
        buf_printf(b, ",\"bytes\":%llu,\"mtime\":%lld}", (unsigned long long)v[i].disk, (long long)v[i].mtime);
    }
    buf_puts(b, "]");
}
static void print_big(const BigFile *v, size_t n) {
    for (size_t i = 0; i < n; i++) {
        char *p = display_text(v[i].path);
        printf("  %10s  ", fmt_size(v[i].disk)), pad(fmt_age(v[i].mtime), 11), printf("%s\n", p);
        free(p);
    }
}
static int cmd_big(const Scan *s, int top, int older, bool json) {
    size_t n;
    BigFile *v = scan_biggest(s, (size_t)top, older, &n);
    if (json) {
        Buf b = {0};
        json_big(&b, v, n);
        printf("%s\n", b.p);
        buf_free(&b);
    } else {
        u64 sum = 0;
        for (size_t i = 0; i < n; i++) sum += v[i].disk;
        print_big(v, n);
        printf("\n%s%s in %zu files%s\n", C("1"), fmt_size(sum), n, C("0"));
    }
    bigfiles_free(v, n);
    return 0;
}
static int cmd_scan(const Scan *s, int top, int depth, bool json) {
    size_t nb;
    BigFile *big = scan_biggest(s, (size_t)top, 0, &nb);
    if (json) {
        Buf b = {0};
        buf_printf(&b, "{\"seconds\":%.3f,\"errors\":%llu,\"tree\":", s->secs, (unsigned long long)s->errors);
        json_node(&b, s->root, depth, top);
        json_tally(&b, "categories", CAT_LABELS, s->cat, N_CAT);
        json_tally(&b, "ages", AGE_LABELS, s->age, N_AGE);
        json_tally(&b, "sizes", SIZE_LABELS, s->size, N_SIZE);
        buf_puts(&b, ",\"extensions\":[");
        for (size_t i = 0; i < s->n_ext && i < (size_t)top; i++)
            buf_printf(&b, "%s{\"ext\":\"%s\",\"files\":%llu,\"bytes\":%llu}", i ? "," : "", s->ext[i].ext,
                       (unsigned long long)s->ext[i].t.count, (unsigned long long)s->ext[i].t.bytes);
        buf_puts(&b, "],\"biggest\":");
        json_big(&b, big, nb);
        printf("%s}\n", b.p);
        buf_free(&b);
    } else {
        char *r = display_text(s->root->name);
        printf("%s%s%s  %s in %s files and %s folders  %s(%.2f s, %s files/s)%s\n", C("1"), r, C("0"), fmt_size(s->root->disk),
               fmt_count(s->root->files), fmt_count(s->root->dirs), C("2"), s->secs,
               fmt_count((u64)((double)s->root->files / (s->secs > 0.0001 ? s->secs : 0.0001))), C("0"));
        free(r);
        if (s->errors) printf("%s items not readable: run with sudo for a full count\n", fmt_count(s->errors));
        title("Folders");
        print_tree(s->root, s->root->disk, depth, top, 0);
        print_tally("File types", CAT_LABELS, s->cat, N_CAT);
        print_tally("Last modified", AGE_LABELS, s->age, N_AGE);
        print_tally("File size", SIZE_LABELS, s->size, N_SIZE);
        title("Extensions");
        for (size_t i = 0; i < s->n_ext && i < (size_t)(top < 10 ? top : 10); i++) {
            printf("  %s", s->ext[i].ext[0] ? "." : " "), pad(s->ext[i].ext[0] ? s->ext[i].ext : "(none)", 14);
            printf("%10s  %s files\n", fmt_size(s->ext[i].t.bytes), fmt_count(s->ext[i].t.count));
        }
        title("Biggest files");
        print_big(big, nb);
    }
    bigfiles_free(big, nb);
    return 0;
}

/* ---------- junk ---------- */
static int write_script(const char *path, const Findings *f, Risk max) {
    Buf b = {0};
    junk_script(f, NULL, max, &b);
    /* O_EXCL: never overwrite an existing file nor follow a symlink. */
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0700);
    FILE *o = fd < 0 ? NULL : fdopen(fd, "w");
    bool ok = o && fwrite(b.p, 1, b.n, o) == b.n;
    if (o) ok = !fclose(o) && ok;
    if (ok) fprintf(stderr, "Script written to %s: review it, then run it with bash.\n", path);
    else fprintf(stderr, "ramazza: cannot write %s: %s\n", path, strerror(errno));
    buf_free(&b);
    return ok ? 0 : 1;
}
static int cmd_junk(const Findings *f, Risk max, const char *script, bool only_cmds, bool json) {
    if (json) {
        Buf b = {0};
        static const char *const R[] = {"safe", "caution", "review"};
        buf_puts(&b, "[");
        for (size_t i = 0; i < f->n; i++) {
            const Finding *x = &f->v[i];
            buf_puts(&b, i ? ",\n{\"group\":" : "{\"group\":"), buf_json(&b, x->group);
            buf_puts(&b, ",\"title\":"), buf_json(&b, x->title);
            buf_puts(&b, ",\"detail\":"), buf_json(&b, x->detail);
            buf_puts(&b, ",\"command\":"), buf_json(&b, x->command);
            buf_printf(&b, ",\"risk\":\"%s\",\"root\":%s,\"upper_bound\":%s,\"bytes\":%llu}", R[x->risk],
                       x->root ? "true" : "false", x->upto ? "true" : "false", (unsigned long long)x->size);
        }
        printf("%s]\n", b.p);
        buf_free(&b);
    } else if (only_cmds) {
        for (size_t i = 0; i < f->n; i++)
            if (f->v[i].risk <= max) printf("%s\n", f->v[i].command);
    } else if (!script) {
        u64 sum[3] = {0};
        for (size_t i = 0; i < f->n; i++)
            if (!f->v[i].upto) sum[f->v[i].risk] += f->v[i].size;
        int last = -1;
        for (size_t i = 0; i < f->n; i++) {
            const Finding *x = &f->v[i];
            if ((int)x->risk != last) {
                last = (int)x->risk;
                printf("\n%s%s%s%s  %s reclaimable\n", C("1"), risk_color(x->risk), RISK_LABELS[x->risk], C("0"),
                       fmt_size(sum[x->risk]));
            }
            printf("\n  %s%10s%s  %s%s%s\n", C("1"), x->size ? fmt_size(x->size) : "n/a", C("0"), x->title,
                   x->upto && x->size ? " (at most)" : "", x->root ? "  [sudo]" : "");
            printf("              %s%s%s\n", C("2"), x->detail, C("0"));
            int lines = 0;
            for (const char *l = x->command; *l; lines++) {
                size_t n = strcspn(l, "\n");
                if (lines < 3) printf("              %s%.*s%s\n", C("36"), (int)n, l, C("0"));
                l += n + (l[n] == '\n');
            }
            if (lines > 3) printf("              ... %d more commands (see --commands)\n", lines - 3);
        }
        printf("\n%sTotal%s  safe %s · caution %s · review %s\n", C("1"), C("0"), fmt_size(sum[0]),
               fmt_size(sum[1]), fmt_size(sum[2]));
        puts("Nothing was deleted. Next step: ramazza clean, or ramazza junk --script cleanup.sh");
    }
    return script ? write_script(script, f, max) : 0;
}

/* ---------- clean ---------- */
/* Runs the reviewed script with bash; the script itself asks for the final confirmation. */
static int run_script(const Buf *s) {
    char path[] = "/tmp/ramazza-XXXXXX";
    int fd = mkostemp(path, O_CLOEXEC); /* mode 0600: nobody else can alter it */
    if (fd < 0) return perror("ramazza"), 1;
    FILE *o = fdopen(fd, "w");
    bool ok = o && fwrite(s->p, 1, s->n, o) == s->n;
    if (o) ok = !fclose(o) && ok;
    int st = 1 << 8;
    pid_t pid = ok ? fork() : -1;
    if (!pid) {
        execlp("bash", "bash", path, (char *)NULL);
        _exit(127);
    }
    if (pid > 0)
        while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    unlink(path);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 1;
}
static int cmd_clean(const Findings *f) {
    if (!f->n) return puts("Nothing to clean."), 0;
    int last = -1;
    for (size_t i = 0; i < f->n; i++) {
        const Finding *x = &f->v[i];
        if ((int)x->risk != last) printf("\n%s%s%s%s\n", C("1"), risk_color(x->risk), RISK_LABELS[x->risk], C("0"));
        last = (int)x->risk;
        printf("  %3zu  %s%10s%s  %s%s%s\n", i + 1, C("1"), x->size ? fmt_size(x->size) : "n/a", C("0"), x->title,
               x->upto && x->size ? " (at most)" : "", x->root ? "  [sudo]" : "");
        printf("                   %s%s%s\n", C("2"), x->detail, C("0"));
    }
    bool *sel = xcalloc(f->n, sizeof *sel);
    char *line = NULL;
    size_t cap = 0, n = 0;
    int rc = 0;
    for (;;) {
        printf("\nItems to clean (e.g. 1 3-5, or safe, caution, all; empty to quit): ");
        fflush(stdout);
        if (getline(&line, &cap, stdin) < 0) break;
        if (parse_selection(line, f, sel)) break;
        printf("Not valid: use numbers from 1 to %zu.\n", f->n);
    }
    for (size_t i = 0; line && i < f->n; i++) n += sel[i];
    if (n) {
        Buf b = {0};
        junk_script(f, sel, RISK_REVIEW, &b);
        printf("\n%sCommands to run%s\n", C("1"), C("0"));
        for (size_t i = 0; i < f->n; i++)
            if (sel[i]) printf("%s%s%s\n", C("36"), f->v[i].command, C("0"));
        putchar('\n');
        fflush(stdout);
        rc = run_script(&b);
        buf_free(&b);
    } else puts("\nNothing selected, nothing deleted.");
    free(line), free(sel);
    return rc;
}

/* ---------- dupes ---------- */
static int cmd_dupes(const DupGroups *d, int top, bool only_cmds, bool json) {
    u64 tot = 0;
    Buf b = {0};
    buf_puts(&b, json ? "[" : "");
    for (size_t i = 0; i < d->n; i++) {
        const DupGroup *g = &d->v[i];
        tot += g->wasted;
        if (json) {
            buf_printf(&b, "%s{\"size\":%llu,\"wasted\":%llu,\"files\":[", i ? ",\n" : "", (unsigned long long)g->size,
                       (unsigned long long)g->wasted);
            for (size_t j = 0; j < g->n; j++) buf_puts(&b, j ? "," : ""), buf_json(&b, g->files[j]);
            buf_puts(&b, "]}");
        } else if (only_cmds) dupes_commands(g, &b);
        else if (i < (size_t)top) {
            buf_printf(&b, "\n%s%s%s reclaimable, %zu copies of %s\n", C("1"), fmt_size(g->wasted), C("0"), g->n, fmt_size(g->size));
            for (size_t j = 0; j < g->n; j++) {
                char *p = display_text(g->files[j]);
                buf_printf(&b, "  %s %s\n", j ? "copy" : "keep", p);
                free(p);
            }
        }
    }
    if (json) buf_puts(&b, "]\n");
    fputs(b.p, stdout);
    buf_free(&b);
    if (!json && !only_cmds)
        printf("\n%s%s in %zu groups%s. Commands: ramazza dupes --commands (keeps the oldest copy)\n", C("1"),
               fmt_size(tot), d->n, C("0"));
    return 0;
}

static int cmd_gui(char **argv) {
    char self[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", self, sizeof self - 8);
    if (n > 0) {
        memcpy(self + n, "-gui", 5);
        argv[0] = self;
        execv(self, argv);
    }
    argv[0] = "ramazza-gui";
    execvp(argv[0], argv);
    fprintf(stderr, "ramazza: ramazza-gui not found (build it with make gui)\n");
    return 1;
}

static int bad(const char *what, const char *val) {
    fprintf(stderr, "ramazza: %s: %s\nTry: ramazza --help\n", what, val);
    return 2;
}
static bool parse_int(const char *s, int lo, int hi, int *out) {
    char *e;
    errno = 0;
    long v = strtol(s, &e, 10);
    if (e == s || *e || errno || v < lo || v > hi) return false;
    *out = (int)v;
    return true;
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_DFL);
    color = isatty(1) && !getenv("NO_COLOR");
    if (argc > 1 && !strcmp(argv[1], "gui")) return cmd_gui(argv + 1);
    static const struct option L[] = {
        {"top", 1, 0, 'n'}, {"depth", 1, 0, 'd'}, {"min", 1, 0, 'm'}, {"risk", 1, 0, 'r'}, {"script", 1, 0, 'o'},
        {"commands", 0, 0, 'c'}, {"all-disks", 0, 0, 'x'}, {"threads", 1, 0, 't'}, {"json", 0, 0, 'j'}, {"older", 1, 0, 'O'}, {"version", 0, 0, 'V'},
        {"help", 0, 0, 'h'}, {0}};
    int top = 20, depth = 2, threads = 0, older = 0, o;
    u64 min = UINT64_MAX;
    Risk risk = RISK_SAFE;
    bool cmds = false, cross = false, json = false;
    const char *script = NULL;
    while ((o = getopt_long(argc, argv, "n:d:m:r:o:cxt:jhO:V", L, NULL)) != -1) {
        switch (o) {
        case 'n': if (!parse_int(optarg, 1, 100000, &top)) return bad("invalid number", optarg); break;
        case 'd': if (!parse_int(optarg, 1, 64, &depth)) return bad("invalid depth", optarg); break;
        case 't': if (!parse_int(optarg, 1, 256, &threads)) return bad("invalid thread count", optarg); break;
        case 'm': if (!parse_size(optarg, &min)) return bad("invalid size", optarg); break;
        case 'r':
            if (!strcmp(optarg, "safe")) risk = RISK_SAFE;
            else if (!strcmp(optarg, "caution")) risk = RISK_CAUTION;
            else if (!strcmp(optarg, "all")) risk = RISK_REVIEW;
            else return bad("invalid risk (safe, caution, all)", optarg);
            break;
        case 'O': if (!parse_int(optarg, 1, 36500, &older)) return bad("invalid number of days", optarg); break;
        case 'V':
            puts("ramazza " VERSION "\nLicense GPL-3.0-or-later: free to use, study, share and improve.\n"
                 "https://github.com/gc10code/ramazza");
            return 0;
        case 'o': script = optarg; break;
        case 'c': cmds = true; break;
        case 'x': cross = true; break;
        case 'j': json = true; break;
        case 'h': banner(), putchar('\n'), fputs(HELP, stdout); return 0;
        default: return 2;
        }
    }
    const char *cmd = optind < argc ? argv[optind++] : "info";
    const char *path = optind < argc ? argv[optind++] : NULL;
    if (optind < argc) return bad("unexpected argument", argv[optind]);
    if (!strcmp(cmd, "info")) return cmd_info(json);
    bool scan = !strcmp(cmd, "scan"), junk = !strcmp(cmd, "junk"), dupes = !strcmp(cmd, "dupes"), big = !strcmp(cmd, "big"),
         clean = !strcmp(cmd, "clean");
    if (!scan && !junk && !dupes && !big && !clean) return bad("unknown command", cmd);
    if (clean && (!isatty(0) || !isatty(1))) return bad("clean needs a terminal; use instead", "junk --script FILE");

    Scan *s = NULL;
    prog_begin();
    if ((!junk && !clean) || path) {
        s = scan_run(path ? path : ".", cross, threads, &prog);
        if (!s) {
            int e = errno;
            prog_end();
            fprintf(stderr, "ramazza: %s: %s\n", path ? path : ".", strerror(e));
            return 1;
        }
    }
    int rc;
    if (scan) {
        prog_end();
        rc = cmd_scan(s, top, depth, json);
    } else if (big) {
        prog_end();
        rc = cmd_big(s, top, older, json);
    } else if (junk || clean) {
        Findings f = junk_run(s, min == UINT64_MAX ? (u64)10 << 20 : min, &prog);
        prog_end();
        rc = clean ? cmd_clean(&f) : cmd_junk(&f, risk, script, cmds, json);
        findings_free(&f);
    } else {
        DupGroups d = dupes_find(s, min == UINT64_MAX ? BIG_FILE : min, &prog);
        prog_end();
        rc = cmd_dupes(&d, top, cmds, json);
        dupes_free(&d);
    }
    scan_free(s);
    return rc;
}
