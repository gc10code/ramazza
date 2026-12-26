/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "core.h"
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <pthread.h>
#include <pwd.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

static void oom(void) {
    fputs("ramazza: out of memory\n", stderr);
    abort();
}
void *xmalloc(size_t n) {
    void *p = malloc(n ? n : 1);
    if (!p) oom();
    return p;
}
void *xcalloc(size_t n, size_t sz) {
    void *p = calloc(n ? n : 1, sz);
    if (!p) oom();
    return p;
}
void *xrealloc(void *p, size_t n) {
    p = realloc(p, n ? n : 1);
    if (!p) oom();
    return p;
}
char *xstrdup(const char *s) {
    size_t n = strlen(s) + 1;
    return memcpy(xmalloc(n), s, n);
}
char *xasprintf(const char *fmt, ...) {
    char *s;
    va_list ap;
    va_start(ap, fmt);
    if (vasprintf(&s, fmt, ap) < 0) oom();
    va_end(ap);
    return s;
}

/* ---------- Buf ---------- */
static void buf_reserve(Buf *b, size_t extra) {
    if (b->n + extra + 1 > b->cap) {
        b->cap = (b->n + extra + 1) * 2;
        b->p = xrealloc(b->p, b->cap);
    }
}
void buf_add(Buf *b, const char *s, size_t n) {
    buf_reserve(b, n);
    memcpy(b->p + b->n, s, n);
    b->n += n;
    b->p[b->n] = 0;
}
void buf_puts(Buf *b, const char *s) { buf_add(b, s, strlen(s)); }
void buf_printf(Buf *b, const char *fmt, ...) {
    va_list ap, ap2;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    int n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (n >= 0) {
        buf_reserve(b, (size_t)n);
        vsnprintf(b->p + b->n, (size_t)n + 1, fmt, ap2);
        b->n += (size_t)n;
    }
    va_end(ap2);
}
void buf_free(Buf *b) {
    free(b->p);
    *b = (Buf){0};
}

/* Length of the valid UTF-8 sequence at s, 0 if invalid. */
static int utf8_len(const unsigned char *s) {
    if (s[0] < 0x80) return 1;
    int n = s[0] >= 0xC2 && s[0] <= 0xDF ? 2 : (s[0] & 0xF0) == 0xE0 ? 3 : s[0] >= 0xF0 && s[0] <= 0xF4 ? 4 : 0;
    for (int i = 1; i < n; i++)
        if ((s[i] & 0xC0) != 0x80) return 0;
    if (n == 3 && ((s[0] == 0xE0 && s[1] < 0xA0) || (s[0] == 0xED && s[1] > 0x9F))) return 0;
    if (n == 4 && ((s[0] == 0xF0 && s[1] < 0x90) || (s[0] == 0xF4 && s[1] > 0x8F))) return 0;
    return n;
}
/* C0 controls, DEL and C1. */
static bool is_control(const unsigned char *s) {
    return s[0] < 0x20 || s[0] == 0x7F || (s[0] == 0xC2 && s[1] < 0xA0);
}

void buf_quote(Buf *b, const char *path) {
    const unsigned char *s = (const unsigned char *)path;
    bool plain = *s != 0, text = true;
    for (const unsigned char *p = s; *p; p++)
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9') ||
              strchr("/._-+=:@,", *p)))
            plain = false;
    if (plain) {
        buf_puts(b, path);
        return;
    }
    for (const unsigned char *p = s; *p;) {
        int n = utf8_len(p);
        if (!n || is_control(p)) {
            text = false;
            break;
        }
        p += n;
    }
    buf_puts(b, text ? "'" : "$'");
    for (; *s; s++) {
        if (text) {
            if (*s == '\'') buf_puts(b, "'\\''");
            else buf_add(b, (const char *)s, 1);
        } else if (*s == '\'' || *s == '\\') buf_printf(b, "\\%c", *s);
        else if (*s >= 0x20 && *s < 0x7F) buf_add(b, (const char *)s, 1);
        /* 3-digit octal: unlike hex it cannot swallow the characters that follow. */
        else buf_printf(b, "\\%03o", *s);
    }
    buf_puts(b, "'");
}

#define REPLACEMENT "\xEF\xBF\xBD"

char *display_text(const char *str) {
    Buf b = {0};
    buf_puts(&b, "");
    for (const unsigned char *s = (const unsigned char *)str; *s;) {
        int n = utf8_len(s);
        if (!n || is_control(s)) {
            buf_puts(&b, REPLACEMENT);
            s += n ? n : 1;
        } else {
            buf_add(&b, (const char *)s, (size_t)n);
            s += n;
        }
    }
    return b.p;
}

void buf_json(Buf *b, const char *str) {
    buf_puts(b, "\"");
    for (const unsigned char *s = (const unsigned char *)str; *s;) {
        int n = utf8_len(s);
        if (!n) {
            buf_puts(b, REPLACEMENT);
            s++;
            continue;
        }
        if (*s == '"' || *s == '\\') buf_printf(b, "\\%c", *s);
        else if (*s < 0x20) buf_printf(b, "%c%c%04x", '\\', 'u', *s);
        else buf_add(b, (const char *)s, (size_t)n);
        s += n;
    }
    buf_puts(b, "\"");
}

/* ---------- formatting ---------- */
static char *ring(void) {
    static _Thread_local char r[16][48];
    static _Thread_local unsigned i;
    return r[i++ % 16];
}
const char *fmt_size(u64 v) {
    static const char *const U[] = {"KiB", "MiB", "GiB", "TiB", "PiB"};
    char *s = ring();
    if (v < 1024) {
        snprintf(s, 48, "%llu B", (unsigned long long)v);
        return s;
    }
    double d = (double)v / 1024;
    int i = 0;
    for (; d >= 1023.95 && i < 4; i++) d /= 1024;
    snprintf(s, 48, "%.1f %s", d, U[i]);
    return s;
}
const char *fmt_count(u64 n) {
    char d[32], *s = ring();
    int len = snprintf(d, sizeof d, "%llu", (unsigned long long)n), o = 0;
    for (int i = 0; i < len; i++) {
        if (i && (len - i) % 3 == 0) s[o++] = ',';
        s[o++] = d[i];
    }
    s[o] = 0;
    return s;
}
const char *fmt_age(i64 mtime) {
    i64 d = (now_secs() - mtime) / 86400;
    if (mtime <= 0) return "-";
    if (d <= 0) return "today";
    if (d == 1) return "yesterday";
    char *s = ring();
    if (d < 60) snprintf(s, 48, "%lld days", (long long)d);
    else if (d < 730) snprintf(s, 48, "%lld months", (long long)d / 30);
    else snprintf(s, 48, "%lld years", (long long)d / 365);
    return s;
}
bool parse_size(const char *s, u64 *out) {
    char *e;
    double v = strtod(s, &e);
    if (e == s || !isfinite(v) || v < 0) return false;
    while (*e == ' ') e++;
    int shift = 0;
    switch (*e | 32) {
    case 'k': shift = 10; break;
    case 'm': shift = 20; break;
    case 'g': shift = 30; break;
    case 't': shift = 40; break;
    }
    if (shift) {
        e++;
        if ((*e | 32) == 'i') e++;
    }
    if ((*e | 32) == 'b') e++;
    v *= (double)((u64)1 << shift);
    if (*e || v >= 1.8e19) return false;
    *out = (u64)v;
    return true;
}
int text_width(const char *s) {
    int n = 0;
    for (; *s; s++) n += (*s & 0xC0) != 0x80;
    return n;
}
i64 now_secs(void) { return (i64)time(NULL); }

/* ---------- threads ---------- */
int default_threads(void) {
    /* Mostly waiting for I/O: on a cold cache, more parallel requests pay off. */
    long n = sysconf(_SC_NPROCESSORS_ONLN) * 4;
    return n < 8 ? 8 : n > 64 ? 64 : (int)n;
}
typedef struct { atomic_size_t i; size_t n; void (*fn)(void *, size_t); void *ctx; } PFor;
static void *pfor_main(void *a) {
    PFor *p = a;
    for (size_t i; (i = atomic_fetch_add(&p->i, 1)) < p->n;) p->fn(p->ctx, i);
    return NULL;
}
void parallel_for(size_t n, int threads, void (*fn)(void *, size_t), void *ctx) {
    PFor p = {.n = n, .fn = fn, .ctx = ctx};
    if ((size_t)threads > n) threads = (int)n;
    pthread_t t[64];
    int k = 0;
    while (k < threads - 1 && k < 64 && !pthread_create(&t[k], NULL, pfor_main, &p)) k++;
    pfor_main(&p); /* the caller takes part too, so this works even if no thread starts */
    while (k) pthread_join(t[--k], NULL);
}

/* ---------- processes ---------- */
char *run_capture(const char *const argv[]) {
    const char *full[64] = {"env", "LC_ALL=C", "timeout", "20"};
    int n = 4;
    for (int i = 0; argv[i] && n < 63; i++) full[n++] = argv[i];
    int fd[2];
    if (pipe2(fd, O_CLOEXEC)) return NULL;
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_addopen(&fa, 0, "/dev/null", O_RDONLY, 0);
    posix_spawn_file_actions_adddup2(&fa, fd[1], 1);
    posix_spawn_file_actions_addopen(&fa, 2, "/dev/null", O_WRONLY, 0);
    pid_t pid;
    int rc = posix_spawnp(&pid, "env", &fa, NULL, (char *const *)full, environ);
    posix_spawn_file_actions_destroy(&fa);
    close(fd[1]);
    if (rc) {
        close(fd[0]);
        return NULL;
    }
    Buf b = {0};
    buf_puts(&b, "");
    char tmp[8192];
    for (ssize_t r; (r = read(fd[0], tmp, sizeof tmp)) > 0 || (r < 0 && errno == EINTR);)
        if (r > 0) buf_add(&b, tmp, (size_t)r);
    close(fd[0]);
    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    if (!WIFEXITED(st) || WEXITSTATUS(st)) {
        buf_free(&b);
        return NULL;
    }
    return b.p;
}
bool have_cmd(const char *name) {
    const char *p = getenv("PATH");
    while (p && *p) {
        size_t n = strcspn(p, ":");
        char f[4096];
        struct stat st;
        if (snprintf(f, sizeof f, "%.*s/%s", (int)n, p, name) < (int)sizeof f && !stat(f, &st) &&
            S_ISREG(st.st_mode) && !access(f, X_OK))
            return true;
        p += n + (p[n] == ':');
    }
    return false;
}
const char *home_dir(void) {
    static char home[4096];
    static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_lock(&mu);
    if (!home[0]) {
        const char *h = getenv("HOME");
        struct passwd *pw = h && *h == '/' ? NULL : getpwuid(getuid());
        if (pw) h = pw->pw_dir;
        char *r = h && *h == '/' ? realpath(h, NULL) : NULL;
        snprintf(home, sizeof home, "%s", r ? r : "/nonexistent");
        free(r);
    }
    pthread_mutex_unlock(&mu);
    return home;
}

/* ---------- XXH64 (algorithm by Yann Collet) ---------- */
#define P1 0x9E3779B185EBCA87ULL
#define P2 0xC2B2AE3D27D4EB4FULL
#define P3 0x165667B19E3779F9ULL
#define P4 0x85EBCA77C2B2AE63ULL
#define P5 0x27D4EB2F165667C5ULL
static inline u64 rotl(u64 x, int r) { return x << r | x >> (64 - r); }
static inline u64 rd64(const unsigned char *p) {
    u64 v;
    memcpy(&v, p, 8);
    return v; /* little endian: x86-64 and aarch64 */
}
static inline u64 rnd(u64 a, u64 in) { return rotl(a + in * P2, 31) * P1; }

void xxh_init(Xxh *x) { *x = (Xxh){.v = {P1 + P2, P2, 0, 0 - P1}}; }
void xxh_update(Xxh *x, const void *data, size_t len) {
    const unsigned char *p = data;
    x->total += len;
    if (x->fill) {
        size_t k = 32 - x->fill < len ? 32 - x->fill : len;
        memcpy(x->mem + x->fill, p, k);
        x->fill += k, p += k, len -= k;
        if (x->fill < 32) return;
        for (int i = 0; i < 4; i++) x->v[i] = rnd(x->v[i], rd64(x->mem + 8 * i));
        x->fill = 0;
    }
    u64 a = x->v[0], b = x->v[1], c = x->v[2], d = x->v[3];
    for (; len >= 32; p += 32, len -= 32) {
        a = rnd(a, rd64(p)), b = rnd(b, rd64(p + 8));
        c = rnd(c, rd64(p + 16)), d = rnd(d, rd64(p + 24));
    }
    x->v[0] = a, x->v[1] = b, x->v[2] = c, x->v[3] = d;
    memcpy(x->mem, p, len);
    x->fill = len;
}
u64 xxh_final(const Xxh *x) {
    u64 h = P5;
    if (x->total >= 32) {
        h = rotl(x->v[0], 1) + rotl(x->v[1], 7) + rotl(x->v[2], 12) + rotl(x->v[3], 18);
        for (int i = 0; i < 4; i++) h = (h ^ rnd(0, x->v[i])) * P1 + P4;
    }
    h += x->total;
    const unsigned char *p = x->mem, *e = p + x->fill;
    for (; p + 8 <= e; p += 8) h = rotl(h ^ rnd(0, rd64(p)), 27) * P1 + P4;
    if (p + 4 <= e) {
        uint32_t w;
        memcpy(&w, p, 4);
        h = rotl(h ^ (u64)w * P1, 23) * P2 + P3;
        p += 4;
    }
    for (; p < e; p++) h = rotl(h ^ *p * P5, 11) * P1;
    h = (h ^ h >> 33) * P2;
    h = (h ^ h >> 29) * P3;
    return h ^ h >> 32;
}
