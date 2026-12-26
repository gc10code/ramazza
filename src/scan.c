/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Parallel filesystem scanner.
 *
 * - getdents64 with a 64 KiB buffer per thread, no allocation for small files;
 * - statx relative to the folder descriptor: the kernel does not resolve the path each time;
 * - one work-stealing queue per thread: large folders spread out by themselves;
 * - per-thread node arenas, per-thread statistics merged once at the end;
 * - only folders and files >= 1 MiB stay in memory.
 */
#include "core.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

const char *const AGE_LABELS[N_AGE] = {"< 1 week", "< 1 month", "< 6 months", "< 1 year", "< 3 years", "over 3 years"};
const char *const SIZE_LABELS[N_SIZE] = {"< 4 KiB", "< 64 KiB", "< 1 MiB", "< 16 MiB", "< 256 MiB", "over 256 MiB"};
const char *const CAT_LABELS[N_CAT] = {"Video", "Archives & images", "Pictures", "Audio", "Documents",
                                       "Code & text", "Programs & libraries", "Other"};
static const int AGE_DAYS[] = {7, 30, 182, 365, 1095};
static const u64 SIZE_LIMITS[] = {4 << 10, 64 << 10, 1 << 20, 16 << 20, 256 << 20};

/* ---------- arena ---------- */
typedef struct Block { struct Block *next; size_t used, cap; _Alignas(16) char data[]; } Block;
#define BLOCK_SIZE ((size_t)256 << 10)

static void *arena_alloc(Block **a, size_t n) {
    n = (n + 7) & ~(size_t)7;
    if (!*a || (*a)->used + n > (*a)->cap) {
        size_t cap = n > BLOCK_SIZE ? n : BLOCK_SIZE;
        Block *b = xmalloc(sizeof *b + cap);
        b->next = *a, b->used = 0, b->cap = cap;
        *a = b;
    }
    void *p = (*a)->data + (*a)->used;
    (*a)->used += n;
    return p;
}

/* ---------- extension table ---------- */
typedef unsigned __int128 u128;
typedef struct { u128 key; Tally t; } ExtSlot; /* free when count == 0 */
typedef struct { ExtSlot *v; size_t cap, n; } ExtTab;

static inline u64 mix(u64 x) {
    x = (x ^ x >> 32) * 0x9E3779B97F4A7C15ULL;
    return x ^ x >> 29;
}
static inline size_t ext_hash(u128 k) { return mix((u64)k ^ mix((u64)(k >> 64))); }

/* The caller must increment count: that is what marks the slot as used. */
static Tally *ext_slot(ExtTab *t, u128 key) {
    if ((t->n + 1) * 2 > t->cap) {
        ExtTab old = *t;
        t->cap = old.cap ? old.cap * 2 : 1024;
        t->v = xcalloc(t->cap, sizeof *t->v);
        for (size_t i = 0; i < old.cap; i++) {
            if (!old.v[i].t.count) continue;
            size_t j = ext_hash(old.v[i].key) & (t->cap - 1);
            while (t->v[j].t.count) j = (j + 1) & (t->cap - 1);
            t->v[j] = old.v[i];
        }
        free(old.v);
    }
    size_t j = ext_hash(key) & (t->cap - 1);
    while (t->v[j].t.count && t->v[j].key != key) j = (j + 1) & (t->cap - 1);
    if (!t->v[j].t.count) t->v[j].key = key, t->n++;
    return &t->v[j].t;
}

/* Lowercase extension packed into 128 bits; 0 = none. */
static u128 ext_key(const char *name, size_t len) {
    size_t lo = len > 13 ? len - 13 : 0, i = len;
    while (i > lo && name[i - 1] != '.') i--;
    if (i == lo || i == 1 || i == len) return 0; /* no dot, ".bashrc", "file." */
    u128 k = 0;
    bool digits = true;
    for (; i < len; i++) {
        unsigned char c = (unsigned char)name[i];
        if (c >= 'A' && c <= 'Z') c |= 32;
        bool dig = c >= '0' && c <= '9';
        if (!dig && !(c >= 'a' && c <= 'z') && c != '_' && c != '-') return 0;
        digits &= dig;
        k = k << 8 | c;
    }
    /* libfoo.so.1.2 -> so */
    if (digits) return memmem(name, len, ".so.", 4) ? ('s' << 8 | 'o') : 0;
    return k;
}

static int category(const char *ext) {
    static const char *const T[N_CAT - 1] = {
        " mp4 mkv avi mov webm m4v flv wmv mpg mpeg vob m2ts ",
        " zip gz tgz xz bz2 zst 7z rar tar iso img qcow2 vdi vmdk deb rpm jar whl crate snap flatpak appimage apk "
        "lz4 vhd vhdx dmg squashfs br ",
        " jpg jpeg png gif webp heic tif tiff bmp svg raw cr2 nef arw dng psd xcf avif ico kra ",
        " mp3 flac wav ogg m4a opus aac wma aiff mid ",
        " pdf doc docx odt xls xlsx ods ppt pptx odp epub mobi rtf djvu azw3 ",
        " c h cpp hpp cc rs py js ts tsx jsx mjs cjs java kt go rb php sh html css scss json jsonl xml yaml yml toml "
        "md txt log csv sql map vue svelte ipynb po lua pl cs swift dart rst ",
        " so a o dll exe bin pyc pyo rlib rmeta class node wasm ko msi lib pdb elf ",
    };
    char pat[20];
    if (!*ext) return N_CAT - 1;
    snprintf(pat, sizeof pat, " %s ", ext);
    for (int i = 0; i < N_CAT - 1; i++)
        if (strstr(T[i], pat)) return i;
    return N_CAT - 1;
}

/* ---------- hard links: counted once ---------- */
typedef struct { u64 dev, ino; } Link;
typedef struct { pthread_mutex_t mu; Link *v; size_t cap, n; } LinkSet;
#define N_LINKSETS 64

static size_t link_find(const LinkSet *s, Link l) {
    size_t j = mix(l.ino ^ mix(l.dev)) & (s->cap - 1);
    while (s->v[j].ino && (s->v[j].ino != l.ino || s->v[j].dev != l.dev)) j = (j + 1) & (s->cap - 1);
    return j;
}
static bool link_first_seen(LinkSet *sets, u64 dev, u64 ino) {
    LinkSet *s = &sets[ino % N_LINKSETS];
    Link l = {dev, ino};
    pthread_mutex_lock(&s->mu);
    if ((s->n + 1) * 2 > s->cap) {
        Link *old = s->v;
        size_t old_cap = s->cap;
        s->cap = old_cap ? old_cap * 2 : 256;
        s->v = xcalloc(s->cap, sizeof *s->v);
        for (size_t i = 0; i < old_cap; i++)
            if (old[i].ino) s->v[link_find(s, old[i])] = old[i];
        free(old);
    }
    size_t j = link_find(s, l);
    bool first = !s->v[j].ino;
    if (first) s->v[j] = l, s->n++;
    pthread_mutex_unlock(&s->mu);
    return first;
}

/* ---------- worker ---------- */
struct Shared;
typedef struct {
    _Alignas(128) pthread_mutex_t mu; /* guards the queue; almost never contended */
    Node **q;
    size_t head, tail, cap;
    struct Shared *sh;
    int id;
    pthread_t thread;
    Block *arena;
    ExtTab ext;
    Tally age[N_AGE], size[N_SIZE];
    Buf path;
    char *dents;
} Worker;

typedef struct Shared {
    Worker *w;
    int n;
    atomic_size_t pending; /* folders queued or in progress */
    Progress *prog;
    char **skip;
    size_t n_skip;
    LinkSet links[N_LINKSETS];
    i64 now;
} Shared;

static void push(Worker *w, Node **v, size_t n) {
    pthread_mutex_lock(&w->mu);
    if (w->head == w->tail) w->head = w->tail = 0;
    if (w->tail + n > w->cap) {
        w->cap = (w->tail + n) * 2 + 64;
        w->q = xrealloc(w->q, w->cap * sizeof *w->q);
    }
    memcpy(w->q + w->tail, v, n * sizeof *v);
    w->tail += n;
    pthread_mutex_unlock(&w->mu);
}
static Node *pop(Worker *w) {
    pthread_mutex_lock(&w->mu);
    Node *n = w->tail > w->head ? w->q[--w->tail] : NULL;
    pthread_mutex_unlock(&w->mu);
    return n;
}
/* Steals from the head: the oldest folders are the topmost, hence the largest. */
static Node *steal(Worker *w) {
    for (int k = 1; k < w->sh->n; k++) {
        Worker *o = &w->sh->w[(w->id + k) % w->sh->n];
        Node *got[32];
        if (pthread_mutex_trylock(&o->mu)) continue;
        size_t n = (o->tail - o->head + 1) / 2;
        if (n > 32) n = 32;
        if (n) memcpy(got, o->q + o->head, n * sizeof *got);
        o->head += n;
        pthread_mutex_unlock(&o->mu);
        if (!n) continue;
        if (n > 1) push(w, got + 1, n - 1);
        return got[0];
    }
    return NULL;
}

static uint32_t marker(const char *s) {
    static const struct { const char *name; uint32_t f; } M[] = {
        {"package.json", F_NPM}, {"Cargo.toml", F_CARGO}, {"CACHEDIR.TAG", F_CACHEDIR}, {"pyvenv.cfg", F_VENV},
        {"build.gradle", F_GRADLE}, {"build.gradle.kts", F_GRADLE}, {"settings.gradle", F_GRADLE},
        {"settings.gradle.kts", F_GRADLE}, {"pom.xml", F_MAVEN}, {"composer.json", F_COMPOSER},
        {"CMakeCache.txt", F_CMAKE}, {"pubspec.yaml", F_FLUTTER}};
    if (!strchr("pCbsc", s[0])) return 0;
    for (size_t i = 0; i < sizeof M / sizeof *M; i++)
        if (!strcmp(s, M[i].name)) return M[i].f;
    return 0;
}

#define DENTS_BUF ((size_t)64 << 10)
#define STATX_FLAGS (AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT | AT_STATX_DONT_SYNC)
#define STATX_WANT (STATX_TYPE | STATX_NLINK | STATX_INO | STATX_SIZE | STATX_BLOCKS | STATX_MTIME)

struct raw_dirent { u64 ino; i64 off; unsigned short reclen; unsigned char type; char name[]; };

static int cmp_skip(const void *k, const void *e) { return strcmp(k, *(char *const *)e); }

static Node *new_node(Worker *w, Node *parent, const char *name, size_t len) {
    Node *n = arena_alloc(&w->arena, sizeof *n + len + 1);
    memset(n, 0, sizeof *n);
    n->parent = parent;
    memcpy(n->name, name, len + 1);
    return n;
}

/* Adds a regular file to the statistics and, if large, to the folder list. */
static void add_file(Worker *w, Node *dir, const char *name, size_t len, const struct statx *st, u64 disk) {
    dir->flags |= marker(name);
    i64 mt = st->stx_mtime.tv_sec, days = (w->sh->now - mt) / 86400;
    if (mt > dir->own_newest) dir->own_newest = mt;
    int a = 0, s = 0;
    while (a < N_AGE - 1 && days >= AGE_DAYS[a]) a++;
    while (s < N_SIZE - 1 && st->stx_size >= SIZE_LIMITS[s]) s++;
    w->age[a].count++, w->age[a].bytes += disk;
    w->size[s].count++, w->size[s].bytes += disk;
    Tally *t = ext_slot(&w->ext, ext_key(name, len));
    t->count++, t->bytes += disk;
    /* disk == 0: another link to a counted file, or an empty or sparse file. */
    if (disk && (disk >= BIG_FILE || st->stx_size >= BIG_FILE)) {
        FileEnt *f = arena_alloc(&w->arena, sizeof *f + len + 1);
        f->next = dir->big, f->disk = disk, f->size = st->stx_size, f->mtime = mt;
        memcpy(f->name, name, len + 1);
        dir->big = f;
    }
}

/* Reads a folder; returns the number of subfolders, linked to dir->child. */
static size_t list_dir(Worker *w, Node *dir) {
    Shared *sh = w->sh;
    Progress *pr = sh->prog;
    if (atomic_load_explicit(&pr->cancel, memory_order_relaxed)) return 0;
    w->path.n = 0;
    node_path(dir, &w->path);
    if (dir->parent && sh->n_skip && bsearch(w->path.p, sh->skip, sh->n_skip, sizeof *sh->skip, cmp_skip)) {
        dir->flags |= F_SKIP;
        return 0;
    }
    int fd = open(w->path.p, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        struct statx own; /* unknown contents, but the folder itself takes space */
        if (!statx(AT_FDCWD, w->path.p, STATX_FLAGS, STATX_BLOCKS, &own)) dir->disk = own.stx_blocks * 512;
        dir->flags |= F_ERROR;
        atomic_fetch_add_explicit(&pr->errors, 1, memory_order_relaxed);
        return 0;
    }
    struct statx st;
    u64 files = 0, disk = 0, shared = 0, errors = 0;
    size_t n_sub = 0;
    if (!statx(fd, "", AT_EMPTY_PATH | STATX_FLAGS, STATX_BLOCKS, &st)) disk = st.stx_blocks * 512;
    for (;;) {
        long got = syscall(SYS_getdents64, fd, w->dents, DENTS_BUF);
        if (got <= 0) {
            if (got < 0) dir->flags |= F_ERROR, errors++;
            break;
        }
        for (long off = 0; off < got;) {
            struct raw_dirent *e = (void *)(w->dents + off);
            off += e->reclen;
            const char *name = e->name;
            if (name[0] == '.' && (!name[1] || (name[1] == '.' && !name[2]))) continue;
            size_t len = strlen(name);
            bool is_dir = e->type == DT_DIR;
            if (!is_dir) {
                if (statx(fd, name, STATX_FLAGS, STATX_WANT, &st)) {
                    errors++;
                    continue;
                }
                is_dir = e->type == DT_UNKNOWN && S_ISDIR(st.stx_mode);
            }
            if (is_dir) {
                Node *c = new_node(w, dir, name, len);
                c->next = dir->child;
                dir->child = c;
                n_sub++;
                continue;
            }
            u64 d = st.stx_blocks * 512;
            if (st.stx_nlink > 1) {
                if (!link_first_seen(sh->links, (u64)st.stx_dev_major << 32 | st.stx_dev_minor, st.stx_ino)) d = 0;
                shared += d;
            }
            files++;
            disk += d;
            if (S_ISREG(st.stx_mode)) add_file(w, dir, name, len, &st, d);
        }
    }
    close(fd);
    dir->files = files, dir->disk = disk, dir->shared = shared, dir->newest = dir->own_newest;
    atomic_fetch_add_explicit(&pr->files, files, memory_order_relaxed);
    atomic_fetch_add_explicit(&pr->dirs, 1, memory_order_relaxed);
    atomic_fetch_add_explicit(&pr->bytes, disk, memory_order_relaxed);
    if (errors) atomic_fetch_add_explicit(&pr->errors, errors, memory_order_relaxed);
    return n_sub;
}

static void process(Worker *w, Node *dir) {
    size_t n_sub = list_dir(w, dir);
    /* Children are counted before they become visible: pending cannot hit zero early. */
    if (n_sub) atomic_fetch_add(&w->sh->pending, n_sub);
    Node *batch[64];
    size_t k = 0;
    for (Node *c = dir->child; c; c = c->next) {
        batch[k++] = c;
        if (k == 64 || !c->next) push(w, batch, k), k = 0;
    }
    atomic_fetch_sub(&w->sh->pending, 1);
}

static void *worker_main(void *a) {
    Worker *w = a;
    unsigned idle = 0;
    while (atomic_load(&w->sh->pending)) {
        Node *n = pop(w);
        if (!n) n = steal(w);
        if (n) {
            process(w, n);
            idle = 0;
        } else if (++idle < 16) sched_yield();
        else {
            struct timespec ts = {0, idle < 64 ? 20000 : 200000};
            nanosleep(&ts, NULL);
        }
    }
    return NULL;
}

/* ---------- aggregation ---------- */
/* Linked list merge sort, decreasing by disk. */
#define LIST_SORT(NAME, T)                                                                                   \
    static T *NAME(T *l) {                                                                                   \
        if (!l || !l->next) return l;                                                                        \
        T *slow = l, *fast = l->next;                                                                        \
        while (fast && fast->next) slow = slow->next, fast = fast->next->next;                               \
        T *b = slow->next, *head = NULL, **tail = &head;                                                     \
        slow->next = NULL;                                                                                   \
        l = NAME(l), b = NAME(b);                                                                            \
        while (l && b) {                                                                                     \
            T **m = l->disk >= b->disk ? &l : &b;                                                            \
            *tail = *m, tail = &(*m)->next, *m = (*m)->next;                                                 \
        }                                                                                                    \
        *tail = l ? l : b;                                                                                   \
        return head;                                                                                         \
    }
LIST_SORT(sort_nodes, Node)
LIST_SORT(sort_files, FileEnt)

/* Bounded recursion: open() rejects paths over PATH_MAX, so ~2048 levels at most. */
static void aggregate(Node *n) {
    for (Node **p = &n->child; *p;) {
        Node *c = *p;
        if (c->flags & F_SKIP) {
            *p = c->next;
            continue;
        }
        aggregate(c);
        n->disk += c->disk, n->files += c->files, n->dirs += c->dirs + 1, n->shared += c->shared;
        if (c->newest > n->newest) n->newest = c->newest;
        p = &c->next;
    }
    n->child = sort_nodes(n->child);
    n->big = sort_files(n->big);
}

static int cmp_ext(const void *a, const void *b) {
    const ExtStat *x = a, *y = b;
    return (y->t.bytes > x->t.bytes) - (y->t.bytes < x->t.bytes);
}

/* Merges the workers' statistics into s and frees their memory. */
static void merge_workers(Scan *s, Shared *sh) {
    ExtTab all = {0};
    for (int i = 0; i < sh->n; i++) {
        Worker *w = &sh->w[i];
        for (size_t j = 0; j < w->ext.cap; j++) {
            if (!w->ext.v[j].t.count) continue;
            Tally *t = ext_slot(&all, w->ext.v[j].key);
            t->count += w->ext.v[j].t.count, t->bytes += w->ext.v[j].t.bytes;
        }
        for (int j = 0; j < N_AGE; j++) s->age[j].count += w->age[j].count, s->age[j].bytes += w->age[j].bytes;
        for (int j = 0; j < N_SIZE; j++) s->size[j].count += w->size[j].count, s->size[j].bytes += w->size[j].bytes;
        if (w->arena) {
            Block *b = w->arena;
            while (b->next) b = b->next;
            b->next = s->arena, s->arena = w->arena;
        }
        free(w->ext.v), free(w->q), free(w->dents), buf_free(&w->path);
        pthread_mutex_destroy(&w->mu);
    }
    s->ext = xcalloc(all.n, sizeof *s->ext);
    for (size_t j = 0; j < all.cap; j++) {
        if (!all.v[j].t.count) continue;
        ExtStat *e = &s->ext[s->n_ext++];
        int len = 0;
        for (int b = 15; b >= 0; b--) {
            char c = (char)(all.v[j].key >> (8 * b));
            if (c) e->ext[len++] = c;
        }
        e->t = all.v[j].t;
        int c = category(e->ext);
        s->cat[c].count += e->t.count, s->cat[c].bytes += e->t.bytes;
    }
    qsort(s->ext, s->n_ext, sizeof *s->ext, cmp_ext);
    free(all.v);
}

Scan *scan_run(const char *root, bool cross_fs, int threads, Progress *prog) {
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    char *real = realpath(root, NULL);
    if (!real) return NULL;
    int fd = open(real, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) {
        int e = errno;
        free(real);
        errno = e;
        return NULL;
    }
    close(fd);
    if (threads <= 0) threads = default_threads();
    if (threads > 256) threads = 256;
    Progress local = {0};
    Shared *sh = xcalloc(1, sizeof *sh);
    sh->n = threads, sh->prog = prog ? prog : &local, sh->now = now_secs();
    sh->skip = mounts_to_skip(real, cross_fs, &sh->n_skip);
    for (int i = 0; i < N_LINKSETS; i++) pthread_mutex_init(&sh->links[i].mu, NULL);
    sh->w = aligned_alloc(128, (size_t)threads * sizeof(Worker));
    if (!sh->w) abort();
    memset(sh->w, 0, (size_t)threads * sizeof(Worker));
    for (int i = 0; i < threads; i++) {
        Worker *w = &sh->w[i];
        pthread_mutex_init(&w->mu, NULL);
        w->sh = sh, w->id = i, w->dents = xmalloc(DENTS_BUF);
    }
    Scan *s = xcalloc(1, sizeof *s);
    s->root = new_node(&sh->w[0], NULL, real, strlen(real));
    atomic_store(&sh->pending, 1);
    push(&sh->w[0], &s->root, 1);
    int started = 1;
    while (started < threads && !pthread_create(&sh->w[started].thread, NULL, worker_main, &sh->w[started])) started++;
    worker_main(&sh->w[0]);
    for (int i = 1; i < started; i++) pthread_join(sh->w[i].thread, NULL);

    aggregate(s->root);
    merge_workers(s, sh);
    s->errors = atomic_load(&sh->prog->errors);
    for (int i = 0; i < N_LINKSETS; i++) free(sh->links[i].v), pthread_mutex_destroy(&sh->links[i].mu);
    for (size_t i = 0; i < sh->n_skip; i++) free(sh->skip[i]);
    free(sh->skip), free(sh->w), free(sh), free(real);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    s->secs = (double)(t1.tv_sec - t0.tv_sec) + (double)(t1.tv_nsec - t0.tv_nsec) / 1e9;
    return s;
}

void scan_free(Scan *s) {
    if (!s) return;
    for (Block *b = s->arena; b;) {
        Block *n = b->next;
        free(b);
        b = n;
    }
    free(s->ext);
    free(s);
}

/* ---------- navigation ---------- */
void node_path(const Node *n, Buf *out) {
    if (n->parent) {
        node_path(n->parent, out);
        if (out->p[out->n - 1] != '/') buf_add(out, "/", 1);
    }
    buf_puts(out, n->name);
}
Node *node_child(const Node *n, const char *name) {
    for (Node *c = n->child; c; c = c->next)
        if (!strcmp(c->name, name)) return c;
    return NULL;
}
bool path_within(const char *path, const char *base) {
    size_t n = strlen(base);
    if (n == 1) return path[0] == '/';
    return !strncmp(path, base, n) && (!path[n] || path[n] == '/');
}
Node *scan_lookup(const Scan *s, const char *path) {
    if (!path_within(path, s->root->name)) return NULL;
    char *copy = xstrdup(path + strlen(s->root->name)), *save = NULL;
    Node *n = s->root;
    for (char *t = strtok_r(copy, "/", &save); t && n; t = strtok_r(NULL, "/", &save)) n = node_child(n, t);
    free(copy);
    return n;
}

typedef struct { const Node *dir; const FileEnt *f; } Ref;
typedef struct { Ref *v; size_t n, cap; i64 before; } Heap; /* min-heap: smallest of the best on top */

static void sift_down(Heap *h, size_t i) {
    for (;;) {
        size_t m = i, l = 2 * i + 1;
        if (l < h->n && h->v[l].f->disk < h->v[m].f->disk) m = l;
        if (l + 1 < h->n && h->v[l + 1].f->disk < h->v[m].f->disk) m = l + 1;
        if (m == i) return;
        Ref t = h->v[i];
        h->v[i] = h->v[m], h->v[m] = t;
        i = m;
    }
}
static void heap_collect(Heap *h, const Node *n) {
    /* Lists are sorted: if an item does not fit, neither do the next ones. */
    for (const FileEnt *f = n->big; f; f = f->next) {
        if (f->mtime > h->before) continue;
        if (h->n < h->cap) {
            h->v[h->n++] = (Ref){n, f};
            if (h->n == h->cap)
                for (size_t i = h->n / 2; i-- > 0;) sift_down(h, i);
        } else if (f->disk > h->v[0].f->disk) {
            h->v[0] = (Ref){n, f};
            sift_down(h, 0);
        } else break;
    }
    for (const Node *c = n->child; c; c = c->next) {
        if (h->n == h->cap && c->disk <= h->v[0].f->disk) break;
        heap_collect(h, c);
    }
}
static int cmp_ref(const void *a, const void *b) {
    const Ref *x = a, *y = b;
    return (y->f->disk > x->f->disk) - (y->f->disk < x->f->disk);
}
BigFile *scan_biggest(const Scan *s, size_t want, int older_days, size_t *n) {
    *n = 0;
    if (!want) return NULL;
    Heap h = {xcalloc(want, sizeof(Ref)), 0, want, older_days > 0 ? now_secs() - (i64)older_days * 86400 : INT64_MAX};
    heap_collect(&h, s->root);
    qsort(h.v, h.n, sizeof *h.v, cmp_ref);
    BigFile *out = xcalloc(h.n, sizeof *out);
    for (size_t i = 0; i < h.n; i++) {
        Buf b = {0};
        node_path(h.v[i].dir, &b);
        if (b.p[b.n - 1] != '/') buf_puts(&b, "/");
        buf_puts(&b, h.v[i].f->name);
        out[i] = (BigFile){b.p, h.v[i].f->disk, h.v[i].f->mtime};
    }
    *n = h.n;
    free(h.v);
    return out;
}
void bigfiles_free(BigFile *v, size_t n) {
    for (size_t i = 0; i < n; i++) free(v[i].path);
    free(v);
}
