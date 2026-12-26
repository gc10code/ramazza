/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Duplicates: same size -> head and tail hash -> full hash. */
#include "core.h"
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define EDGE ((size_t)16 << 10)
#define CHUNK ((size_t)1 << 20)

typedef struct { char *path; u64 size, disk, hash; i64 mtime; bool ok; } Cand;
typedef struct { Cand *v; size_t n, cap; Progress *prog; bool full; } Cands;

static void collect(Cands *c, const Node *n, u64 min) {
    if (node_child(n, "conda-meta")) return; /* conda installation: it needs its duplicates */
    for (const FileEnt *f = n->big; f; f = f->next) {
        if (f->size < min) continue;
        if (c->n == c->cap) c->cap = c->cap * 2 + 256, c->v = xrealloc(c->v, c->cap * sizeof *c->v);
        Buf b = {0};
        node_path(n, &b);
        if (b.p[b.n - 1] != '/') buf_puts(&b, "/");
        buf_puts(&b, f->name);
        c->v[c->n++] = (Cand){.path = b.p, .size = f->size, .disk = f->disk, .mtime = f->mtime, .ok = true};
    }
    /* In hidden, system or generated folders duplicates are intentional. */
    for (const Node *d = n->child; d; d = d->next)
        if (!dir_is_private(n, d->name) && !artifact_kind(n, d, NULL)) collect(c, d, min);
}

static void hash_one(void *ctx, size_t i) {
    Cands *c = ctx;
    Cand *f = &c->v[i];
    f->ok = false;
    if (atomic_load(&c->prog->cancel)) return;
    int fd = open(f->path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return;
    char *buf = xmalloc(CHUNK);
    Xxh x;
    xxh_init(&x);
    ssize_t r = 0;
    if (!c->full) {
        off_t tail = f->size > EDGE ? (off_t)(f->size - EDGE) : 0;
        r = pread(fd, buf, EDGE, 0);
        if (r > 0) xxh_update(&x, buf, (size_t)r), r = pread(fd, buf, EDGE, tail);
        if (r > 0) xxh_update(&x, buf, (size_t)r);
        f->ok = r > 0;
    } else {
        u64 total = 0;
        posix_fadvise(fd, 0, 0, POSIX_FADV_SEQUENTIAL);
        while (!atomic_load_explicit(&c->prog->cancel, memory_order_relaxed) && (r = read(fd, buf, CHUNK)) > 0) {
            xxh_update(&x, buf, (size_t)r);
            total += (u64)r;
            atomic_fetch_add_explicit(&c->prog->bytes, (u64)r, memory_order_relaxed);
        }
        f->ok = r == 0 && total == f->size;
    }
    f->hash = xxh_final(&x);
    free(buf);
    close(fd);
}

static int cmp_cand(const void *a, const void *b) {
    const Cand *x = a, *y = b;
    if (x->size != y->size) return x->size < y->size ? 1 : -1;
    if (x->hash != y->hash) return x->hash < y->hash ? -1 : 1;
    if (x->mtime != y->mtime) return x->mtime < y->mtime ? -1 : 1;
    return strcmp(x->path, y->path);
}
static size_t run_len(const Cands *c, size_t i) {
    size_t j = i + 1;
    while (j < c->n && c->v[j].size == c->v[i].size && c->v[j].hash == c->v[i].hash) j++;
    return j - i;
}
/* Sorts, dropping unreadable files and those without a twin. */
static void keep_groups(Cands *c) {
    size_t n = 0;
    for (size_t i = 0; i < c->n; i++) {
        if (c->v[i].ok) c->v[n++] = c->v[i];
        else free(c->v[i].path);
    }
    c->n = n;
    if (n) qsort(c->v, n, sizeof *c->v, cmp_cand);
    n = 0;
    for (size_t i = 0, k; i < c->n; i += k) {
        k = run_len(c, i);
        if (k == 1) free(c->v[i].path);
        else memmove(c->v + n, c->v + i, k * sizeof *c->v), n += k;
    }
    c->n = n;
}
static int cmp_group(const void *a, const void *b) {
    const DupGroup *x = a, *y = b;
    return (y->wasted > x->wasted) - (y->wasted < x->wasted);
}

DupGroups dupes_find(const Scan *s, u64 min_size, Progress *prog) {
    Progress local = {0};
    Cands c = {.prog = prog ? prog : &local};
    collect(&c, s->root, min_size ? min_size : 1);
    keep_groups(&c);
    parallel_for(c.n, default_threads(), hash_one, &c);
    keep_groups(&c);
    c.full = true;
    parallel_for(c.n, default_threads() / 2, hash_one, &c);
    keep_groups(&c);
    DupGroups d = {0};
    for (size_t i = 0, k; i < c.n; i += k) {
        k = run_len(&c, i);
        d.v = xrealloc(d.v, (d.n + 1) * sizeof *d.v);
        DupGroup *g = &d.v[d.n++];
        *g = (DupGroup){.size = c.v[i].size, .n = k, .files = xcalloc(k, sizeof(char *))};
        for (size_t j = 0; j < k; j++) {
            g->files[j] = c.v[i + j].path;
            if (j) g->wasted += c.v[i + j].disk;
        }
    }
    free(c.v);
    if (d.n) qsort(d.v, d.n, sizeof *d.v, cmp_group);
    return d;
}

/* cmp checks the contents again at run time: if a file changed, nothing is deleted. */
void dupes_commands(const DupGroup *g, Buf *out) {
    for (size_t i = 1; i < g->n; i++) {
        buf_puts(out, "cmp -s -- ");
        buf_quote(out, g->files[0]);
        buf_puts(out, " ");
        buf_quote(out, g->files[i]);
        buf_puts(out, " && rm -- ");
        buf_quote(out, g->files[i]);
        buf_puts(out, "\n");
    }
}
void dupes_free(DupGroups *d) {
    for (size_t i = 0; i < d->n; i++) {
        for (size_t j = 0; j < d->v[i].n; j++) free(d->v[i].files[j]);
        free(d->v[i].files);
    }
    free(d->v);
    *d = (DupGroups){0};
}
