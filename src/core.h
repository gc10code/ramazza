/* ramazza - core shared by the CLI and the GUI.
 * SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef CORE_H
#define CORE_H
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define VERSION "1.0.0"

typedef uint64_t u64;
typedef int64_t i64;

/* ---------- util.c ---------- */
typedef struct { char *p; size_t n, cap; } Buf; /* NUL-terminated when p != NULL */

void *xmalloc(size_t n);
void *xcalloc(size_t n, size_t sz);
void *xrealloc(void *p, size_t n);
char *xstrdup(const char *s);
char *xasprintf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
void buf_add(Buf *b, const char *s, size_t n);
void buf_puts(Buf *b, const char *s);
void buf_printf(Buf *b, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
void buf_free(Buf *b);
/* Bash-ready path: handles spaces, quotes, newlines and non-UTF-8 bytes. */
void buf_quote(Buf *b, const char *path);
void buf_json(Buf *b, const char *s);
/* Valid UTF-8 copy without control characters, for display. */
char *display_text(const char *s);
/* Per-thread ring buffers: valid for the next 15 calls. */
const char *fmt_size(u64 b);
const char *fmt_count(u64 n);
const char *fmt_age(i64 mtime);
bool parse_size(const char *s, u64 *out);
int text_width(const char *s); /* in characters, not bytes */
i64 now_secs(void);
int default_threads(void);
void parallel_for(size_t n, int threads, void (*fn)(void *ctx, size_t i), void *ctx);
/* Runs argv without a shell, LC_ALL=C, 20 s limit. Returns stdout, NULL on failure. */
char *run_capture(const char *const argv[]);
bool have_cmd(const char *name);
const char *home_dir(void);
typedef struct { u64 v[4], total; unsigned char mem[32]; size_t fill; } Xxh; /* XXH64, seed 0 */
void xxh_init(Xxh *x);
void xxh_update(Xxh *x, const void *data, size_t len);
u64 xxh_final(const Xxh *x);

/* ---------- sys.c ---------- */
typedef struct { char *dev, *path, *fstype, *source; } Mount;
typedef struct { Mount *v; size_t n; } Mounts;
Mounts mounts_read(void);
void mounts_free(Mounts *m);
bool mount_parse(const char *line, Mount *out);
bool mount_is_real(const Mount *m);
/* Mount points below root that must not be crossed, sorted by strcmp. */
char **mounts_to_skip(const char *root, bool cross_fs, size_t *n);

typedef struct { char *path, *fstype, *source; u64 total, used, free; double pct, inode_pct; } Disk;
typedef struct { Disk *v; size_t n; } Disks;
Disks disks_read(void);
void disks_free(Disks *d);
typedef struct {
    char hostname[256], os[128], kernel[128], cpu[128], load[64];
    int cores;
    u64 uptime, mem_total, mem_used, swap_total, swap_used;
} SysInfo;
void sysinfo_read(SysInfo *s);

/* ---------- scan.c ---------- */
#define BIG_FILE ((u64)1 << 20) /* only files this large are kept in memory */

enum {
    F_NPM = 1, F_CARGO = 2, F_CACHEDIR = 4, F_VENV = 8, F_GRADLE = 16, F_MAVEN = 32,
    F_COMPOSER = 64, F_CMAKE = 128, F_FLUTTER = 256, F_SKIP = 1 << 14, F_ERROR = 1 << 15
};

typedef struct FileEnt {
    struct FileEnt *next;
    u64 disk, size; /* allocated (blocks) and apparent */
    i64 mtime;
    char name[];
} FileEnt;

typedef struct Node {
    struct Node *parent, *child, *next; /* children sorted by decreasing size */
    FileEnt *big;                       /* same order */
    u64 disk, files, dirs;
    u64 shared; /* hard-linked part of disk: may not be freed by deleting the folder */
    i64 own_newest, newest; /* latest mtime: direct files / whole subtree */
    uint32_t flags;
    char name[]; /* absolute path for the root */
} Node;

typedef struct { atomic_ullong files, dirs, bytes, errors; atomic_bool cancel; } Progress;
typedef struct { u64 count, bytes; } Tally;
typedef struct { char ext[17]; Tally t; } ExtStat;

enum { N_AGE = 6, N_SIZE = 6, N_CAT = 8 };
extern const char *const AGE_LABELS[N_AGE], *const SIZE_LABELS[N_SIZE], *const CAT_LABELS[N_CAT];

typedef struct Scan {
    Node *root;
    ExtStat *ext; /* by decreasing size */
    size_t n_ext;
    Tally age[N_AGE], size[N_SIZE], cat[N_CAT];
    u64 errors;
    double secs;
    void *arena; /* memory blocks, freed all at once */
} Scan;

typedef struct { char *path; u64 disk; i64 mtime; } BigFile;

/* NULL with errno set when root is not a readable folder. */
Scan *scan_run(const char *root, bool cross_fs, int threads, Progress *prog);
void scan_free(Scan *s);
void node_path(const Node *n, Buf *out);
Node *node_child(const Node *n, const char *name);
Node *scan_lookup(const Scan *s, const char *abspath);
/* older_days > 0: only files not modified for at least that many days. */
BigFile *scan_biggest(const Scan *s, size_t want, int older_days, size_t *n);
void bigfiles_free(BigFile *v, size_t n);
bool path_within(const char *path, const char *base);

/* ---------- junk.c ---------- */
typedef enum { RISK_SAFE, RISK_CAUTION, RISK_REVIEW } Risk;
extern const char *const RISK_LABELS[3];

typedef struct {
    char *group, *title, *detail, *command;
    u64 size;
    bool upto; /* size is only an upper bound (0 = unknown) */
    bool root; /* needs sudo */
    Risk risk;
} Finding;
typedef struct { Finding *v; size_t n, cap; } Findings;

/* Finds junk files. extra: finished scan to reuse (may be NULL). */
Findings junk_run(const Scan *extra, u64 min_size, Progress *prog);
void findings_free(Findings *f);
/* sel == NULL: items with risk <= max_risk are enabled, the others commented out.
   sel != NULL: selected items only, all enabled. */
/* "1 3-5", "safe", "caution", "all", also combined. False on invalid input. */
bool parse_selection(const char *s, const Findings *f, bool *sel);
/* Header (warning, confirmation prompt) and footer shared by every generated script. */
void script_begin(Buf *out);
void script_end(Buf *out);
void junk_script(const Findings *f, const bool *sel, Risk max_risk, Buf *out);
/* Rebuildable project folder (node_modules, target...): description or NULL. */
const char *artifact_kind(const Node *parent, const Node *dir, Risk *risk);
/* Hidden, system or application data folders: never suggest their contents. */
bool dir_is_private(const Node *parent, const char *name);

/* False for the home, its ancestors and first or second level folders. */
bool safe_target(const char *path);

/* ---------- dupes.c ---------- */
typedef struct { u64 size, wasted; char **files; size_t n; } DupGroup; /* files[0] = the one to keep */
typedef struct { DupGroup *v; size_t n; } DupGroups;
DupGroups dupes_find(const Scan *s, u64 min_size, Progress *prog);
void dupes_commands(const DupGroup *g, Buf *out);
void dupes_free(DupGroups *d);

#endif
