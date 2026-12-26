/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "../src/core.h"
#undef NDEBUG
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static char T[] = "/tmp/ramazza-test-XXXXXX";

static char *P(const char *rel) { return xasprintf("%s/%s", T, rel); } /* caller frees */
static void mk(const char *rel) {
    char *p = P(rel);
    for (char *s = p + strlen(T) + 1; (s = strchr(s, '/')); *s++ = '/') *s = 0, mkdir(p, 0755);
    mkdir(p, 0755);
    free(p);
}
static void put(const char *rel, const void *data, size_t n) {
    char *p = P(rel);
    FILE *f = fopen(p, "w");
    assert(f && fwrite(data, 1, n, f) == n && !fclose(f));
    free(p);
}
static char *sh(const char *cmd) {
    char *o = run_capture((const char *[]){"bash", "-c", cmd, NULL});
    assert(o);
    return o;
}
static bool exists(const char *rel) {
    char *p = P(rel);
    bool r = !access(p, F_OK);
    free(p);
    return r;
}
static void age_file(const char *rel, int days) {
    char *p = P(rel);
    struct timespec t[2] = {{now_secs() - days * 86400L, 0}, {now_secs() - days * 86400L, 0}};
    assert(!utimensat(AT_FDCWD, p, t, 0));
    free(p);
}

static void test_util(void) {
    const char *names[] = {"/a/b", "/a b/c", "/it's", "/$(touch x);*", "/new\nline1", "/bad\xff" "1'\\", "/perch\xc3\xa9"};
    for (size_t i = 0; i < sizeof names / sizeof *names; i++) {
        Buf b = {0};
        buf_puts(&b, "printf %s ");
        buf_quote(&b, names[i]);
        assert(!strchr(b.p, '\n'));
        char *o = sh(b.p);
        assert(!strcmp(o, names[i]));
        free(o), buf_free(&b);
    }
    u64 v;
    assert(parse_size("1.5G", &v) && v == (u64)3 << 29);
    assert(parse_size("10MiB", &v) && v == 10 << 20);
    assert(parse_size("512", &v) && v == 512);
    assert(!parse_size("boh", &v) && !parse_size("-1K", &v) && !parse_size("1X", &v));
    assert(!strcmp(fmt_size(1536), "1.5 KiB") && !strcmp(fmt_size((u64)1 << 30), "1.0 GiB"));
    assert(!strcmp(fmt_count(1234567), "1,234,567"));
    Xxh x;
    xxh_init(&x);
    assert(xxh_final(&x) == 0xEF46DB3751D8E999ULL);
    xxh_update(&x, "abc", 3);
    assert(xxh_final(&x) == 0x44BC2CF5AD770999ULL);
    /* In pieces or all at once: same result. */
    unsigned char d[1000];
    for (int i = 0; i < 1000; i++) d[i] = (unsigned char)(i * 7);
    Xxh a, b;
    xxh_init(&a), xxh_init(&b);
    xxh_update(&a, d, 1000);
    for (int i = 0; i < 1000; i += 13) xxh_update(&b, d + i, i + 13 > 1000 ? (size_t)(1000 - i) : 13);
    assert(xxh_final(&a) == xxh_final(&b));
    Mount m;
    assert(mount_parse("36 35 8:1 / /mnt/my\\040disk rw,noatime shared:1 - ext4 /dev/sda1 rw", &m));
    assert(!strcmp(m.path, "/mnt/my disk") && !strcmp(m.dev, "8:1") && mount_is_real(&m));
    free(m.dev), free(m.path), free(m.fstype), free(m.source);
}

static void test_scan(void) {
    static unsigned char big[3 << 20];
    memset(big, 1, sizeof big);
    mk("scan/a/b");
    put("scan/a/big.iso", big, sizeof big);
    put("scan/a/b/small.TXT", "ciao", 4);
    char *x = P("scan/a/big.iso"), *y = P("scan/a/b/link.iso"), *z = P("scan/a/loop");
    assert(!link(x, y) && !symlink("/", z));
    for (int i = 0; i < 3000; i++) {
        char r[64];
        snprintf(r, sizeof r, "scan/many/%d/%d", i % 50, i);
        mk(r);
    }
    char *root = P("scan"), *cmd = xasprintf("du -sB1 %s | cut -f1; find %s | wc -l", root, root), *o = sh(cmd), *e;
    u64 du = strtoull(o, &e, 10), entries = strtoull(e, NULL, 10);
    Scan *s = scan_run(root, false, 8, NULL);
    assert(s && s->root->disk == du);
    assert(s->root->files + s->root->dirs + 1 == entries);
    size_t n;
    BigFile *b = scan_biggest(s, 10, 0, &n);
    assert(n == 1);
    bigfiles_free(b, n);
    bigfiles_free(scan_biggest(s, 10, 30, &n), 0);
    assert(n == 0); /* just created, so not older than 30 days */
    char *ab = P("scan/a/b");
    assert(scan_lookup(s, ab)->files == 2);
    assert(!strcmp(s->ext[0].ext, "iso") && s->ext[0].t.count == 2);
    scan_free(s);
    assert(!scan_run("/does/not/exist", false, 0, NULL));
    free(x), free(y), free(z), free(root), free(cmd), free(o), free(ab);
}

static void test_dupes(void) {
    static unsigned char a[2 << 20];
    memset(a, 7, sizeof a);
    mk("dup/.hidden");
    put("dup/one", a, sizeof a);
    put("dup/two with 'spaces'", a, sizeof a);
    put("dup/.hidden/three", a, sizeof a);
    a[1 << 20] = 8; /* same head and tail, different middle */
    put("dup/different", a, sizeof a);
    age_file("dup/one", 5);
    char *root = P("dup");
    Scan *s = scan_run(root, false, 2, NULL);
    DupGroups d = dupes_find(s, 1, NULL);
    assert(d.n == 1 && d.v[0].n == 2);
    Buf c = {0};
    dupes_commands(&d.v[0], &c);
    free(sh(c.p));
    assert(exists("dup/one") && !exists("dup/two with 'spaces'") && exists("dup/different") && exists("dup/.hidden/three"));
    dupes_free(&d), scan_free(s), buf_free(&c), free(root);
}

static const Finding *with_cmd(const Findings *f, const char *part) {
    for (size_t i = 0; i < f->n; i++)
        if (strstr(f->v[i].command, part)) return &f->v[i];
    return NULL;
}
static void test_junk(void) { /* HOME points to the test folder */
    static char data[100000];
    mk("home/.cache/app with spaces");
    put("home/.cache/app with spaces/x", data, sizeof data);
    mk("home/old/node_modules/dep");
    put("home/old/package.json", "{}", 2);
    put("home/old/node_modules/dep/x", data, sizeof data);
    put("home/old/node_modules/dep/package.json", "{}", 2);
    age_file("home/old/package.json", 90);
    mk("home/active/target");
    put("home/active/Cargo.toml", "", 0);
    put("home/active/target/x", data, sizeof data);
    mk("home/photos/target"); /* no Cargo.toml: not an artifact */
    put("home/photos/target/x", data, sizeof data);
    mk("home/.vscode/ext/node_modules"); /* installed app: hands off */
    put("home/.vscode/ext/package.json", "{}", 2);
    put("home/.vscode/ext/node_modules/x", data, sizeof data);
    mk("home/.config/App/Default/Code Cache");
    put("home/.config/App/Default/Code Cache/x", data, sizeof data);
    put("home/.config/App/Default/Preferences", data, sizeof data);

    mk("home/.cache/shared");
    put("home/original", data, sizeof data);
    char *from = P("home/original"), *to = P("home/.cache/shared/link");
    assert(!link(from, to));
    free(from), free(to);

    Findings f = junk_run(NULL, 8192, NULL);
    const Finding *x = with_cmd(&f, "app with spaces");
    assert(x && x->risk == RISK_SAFE);
    assert(!with_cmd(&f, "shared")); /* hard-linked elsewhere: deleting it frees nothing */
    x = with_cmd(&f, "old/node_modules");
    assert(x && x->risk == RISK_CAUTION && !strstr(x->command, "/dep"));
    x = with_cmd(&f, "active/target");
    assert(x && x->risk == RISK_REVIEW);
    assert(!with_cmd(&f, "photos") && !with_cmd(&f, ".vscode"));
    assert(with_cmd(&f, "Code Cache"));

    /* The script runs only the chosen item, and only after confirmation. */
    bool *sel = xcalloc(f.n, sizeof *sel);
    assert(parse_selection("1, 2", &f, sel) && sel[0] && sel[1] && !sel[2]);
    assert(parse_selection("2-3", &f, sel) && !sel[0] && sel[1] && sel[2]);
    assert(parse_selection("safe", &f, sel) && sel[0] && !sel[f.n - 1]);
    assert(parse_selection("all", &f, sel) && sel[f.n - 1]);
    assert(parse_selection("", &f, sel) && !sel[0]);
    assert(!parse_selection("0", &f, sel) && !parse_selection("1-", &f, sel) && !parse_selection("3-2", &f, sel));
    assert(!parse_selection("9999", &f, sel) && !parse_selection("-1", &f, sel) && !parse_selection("x", &f, sel));
    for (size_t i = 0; i < f.n; i++) sel[i] = &f.v[i] == with_cmd(&f, "app with spaces");
    Buf s = {0};
    junk_script(&f, sel, RISK_SAFE, &s);
    put("s.sh", s.p, s.n);
    char *cmd = xasprintf("bash -n %s/s.sh && echo n | bash %s/s.sh", T, T);
    free(sh(cmd)), free(cmd);
    assert(exists("home/.cache/app with spaces"));
    cmd = xasprintf("echo y | bash %s/s.sh", T);
    free(sh(cmd)), free(cmd);
    assert(!exists("home/.cache/app with spaces") && exists("home/old/node_modules") && exists("home/.config/App/Default/Code Cache"));
    buf_free(&s);
    junk_script(&f, NULL, RISK_SAFE, &s); /* risky items must be commented out */
    char *hit = strstr(s.p, "rm -rf -- /"), *line = strstr(s.p, "old/node_modules\n");
    assert(hit && line);
    char *line2 = strstr(line + 1, "old/node_modules\n");
    if (line2) line = line2;
    while (line > s.p && line[-1] != '\n') line--;
    assert(line[0] == '#');
    buf_free(&s), free(sel), findings_free(&f);
}

int main(void) {
    assert(mkdtemp(T));
    char *h = P("home");
    mk("home");
    setenv("HOME", h, 1);
    unsetenv("XDG_CACHE_HOME");
    free(h);
    test_util(), puts("util ok");
    test_scan(), puts("scan ok");
    test_dupes(), puts("dupes ok");
    test_junk(), puts("junk ok");
    char *rm = xasprintf("rm -rf -- %s", T);
    free(sh(rm)), free(rm);
    return 0;
}
