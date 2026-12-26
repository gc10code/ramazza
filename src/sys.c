/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "core.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/statvfs.h>
#include <unistd.h>

/* mountinfo encodes spaces and the like in octal: \040 */
static void unescape(char *s) {
    char *o = s;
    while (*s) {
        if (*s == '\\' && s[1] >= '0' && s[1] <= '3' && s[2] >= '0' && s[2] <= '7' && s[3] >= '0' && s[3] <= '7') {
            *o++ = (char)((s[1] - '0') << 6 | (s[2] - '0') << 3 | (s[3] - '0'));
            s += 4;
        } else *o++ = *s++;
    }
    *o = 0;
}

/* "36 35 8:1 / /mnt/x rw,noatime shared:1 - ext4 /dev/sda1 rw" */
bool mount_parse(const char *line, Mount *m) {
    char *copy = xstrdup(line), *sep = strstr(copy, " - "), *save = NULL;
    char *f[5] = {0}, *g[2] = {0};
    if (sep) {
        *sep = 0;
        char *t = strtok_r(copy, " ", &save);
        for (int i = 0; i < 5 && t; i++, t = strtok_r(NULL, " ", &save)) f[i] = t;
        t = strtok_r(sep + 3, " \n", &save);
        for (int i = 0; i < 2 && t; i++, t = strtok_r(NULL, " \n", &save)) g[i] = t;
    }
    bool ok = f[4] && g[1];
    if (ok) {
        unescape(f[4]);
        *m = (Mount){xstrdup(f[2]), xstrdup(f[4]), xstrdup(g[0]), xstrdup(g[1])};
    }
    free(copy);
    return ok;
}
Mounts mounts_read(void) {
    Mounts ms = {0};
    FILE *f = fopen("/proc/self/mountinfo", "re");
    if (!f) return ms;
    char *line = NULL;
    size_t cap = 0;
    while (getline(&line, &cap, f) > 0) {
        Mount m;
        if (!mount_parse(line, &m)) continue;
        ms.v = xrealloc(ms.v, (ms.n + 1) * sizeof *ms.v);
        ms.v[ms.n++] = m;
    }
    free(line);
    fclose(f);
    return ms;
}
void mounts_free(Mounts *ms) {
    for (size_t i = 0; i < ms->n; i++)
        free(ms->v[i].dev), free(ms->v[i].path), free(ms->v[i].fstype), free(ms->v[i].source);
    free(ms->v);
    *ms = (Mounts){0};
}
bool mount_is_real(const Mount *m) {
    return (!strncmp(m->source, "/dev/", 5) || !strcmp(m->fstype, "zfs")) && strcmp(m->fstype, "squashfs") &&
           strcmp(m->fstype, "iso9660") && strcmp(m->fstype, "devtmpfs") && strcmp(m->fstype, "tmpfs");
}

static int cmp_str(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

/* Decided before opening them: an unreachable network disk cannot block the scan. */
char **mounts_to_skip(const char *root, bool cross_fs, size_t *n) {
    Mounts ms = mounts_read();
    const char **seen = xcalloc(ms.n + 1, sizeof *seen);
    char **out = xcalloc(ms.n + 1, sizeof *out);
    size_t n_seen = 0, best = 0;
    *n = 0;
    for (size_t i = 0; i < ms.n; i++)
        if (path_within(root, ms.v[i].path) && strlen(ms.v[i].path) >= best)
            best = strlen(ms.v[i].path), seen[0] = ms.v[i].dev, n_seen = 1;
    for (size_t i = 0; i < ms.n; i++) {
        Mount *m = &ms.v[i];
        if (!strcmp(m->path, root) || !path_within(m->path, root)) continue;
        if (cross_fs && mount_is_real(m)) {
            /* Real disks are entered once per device; bind mounts are not. */
            bool dup = false;
            for (size_t j = 0; j < n_seen; j++) dup |= !strcmp(seen[j], m->dev);
            if (!dup) {
                seen[n_seen++] = m->dev;
                continue;
            }
        }
        out[(*n)++] = xstrdup(m->path);
    }
    qsort(out, *n, sizeof *out, cmp_str);
    free(seen);
    mounts_free(&ms);
    return out;
}

static int cmp_disk(const void *a, const void *b) {
    const Disk *x = a, *y = b;
    return (y->total > x->total) - (y->total < x->total);
}
Disks disks_read(void) {
    Disks d = {0};
    Mounts ms = mounts_read();
    for (size_t i = 0; i < ms.n; i++) {
        Mount *m = &ms.v[i];
        bool dup = !mount_is_real(m);
        for (size_t j = 0; j < i && !dup; j++) dup = mount_is_real(&ms.v[j]) && !strcmp(ms.v[j].dev, m->dev);
        struct statvfs s;
        if (dup || statvfs(m->path, &s) || !s.f_blocks) continue;
        u64 used = (u64)(s.f_blocks - s.f_bfree) * s.f_frsize, avail = (u64)s.f_bavail * s.f_frsize;
        d.v = xrealloc(d.v, (d.n + 1) * sizeof *d.v);
        d.v[d.n++] = (Disk){
            .path = xstrdup(m->path), .fstype = xstrdup(m->fstype), .source = xstrdup(m->source),
            .total = (u64)s.f_blocks * s.f_frsize, .used = used, .free = avail,
            /* Like df: percentage of the space available to users. */
            .pct = used + avail ? 100.0 * (double)used / (double)(used + avail) : 0,
            .inode_pct = s.f_files ? 100.0 * (double)(s.f_files - s.f_ffree) / (double)s.f_files : 0};
    }
    mounts_free(&ms);
    if (d.n) qsort(d.v, d.n, sizeof *d.v, cmp_disk);
    return d;
}
void disks_free(Disks *d) {
    for (size_t i = 0; i < d->n; i++) free(d->v[i].path), free(d->v[i].fstype), free(d->v[i].source);
    free(d->v);
    *d = (Disks){0};
}

/* Value of the first line starting with key, without separators and quotes. */
static void file_value(const char *file, const char *key, char *out, size_t cap) {
    FILE *f = fopen(file, "re");
    char line[1024];
    size_t k = strlen(key);
    while (f && fgets(line, sizeof line, f)) {
        if (strncmp(line, key, k)) continue;
        char *s = line + k;
        s += strspn(s, " \t:=\"");
        size_t n = strlen(s);
        while (n && strchr(" \t\r\n\"", s[n - 1])) s[--n] = 0;
        if (n >= cap) s[cap - 1] = 0;
        memcpy(out, s, strlen(s) + 1);
        break;
    }
    if (f) fclose(f);
}
static u64 mem_value(const char *key) {
    char s[64] = "0";
    file_value("/proc/meminfo", key, s, sizeof s);
    return strtoull(s, NULL, 10) * 1024;
}
void sysinfo_read(SysInfo *s) {
    *s = (SysInfo){.os = "Linux", .cpu = "unknown"};
    file_value("/proc/sys/kernel/hostname", "", s->hostname, sizeof s->hostname);
    file_value("/proc/sys/kernel/osrelease", "", s->kernel, sizeof s->kernel);
    file_value("/etc/os-release", "PRETTY_NAME", s->os, sizeof s->os);
    file_value("/proc/cpuinfo", "model name", s->cpu, sizeof s->cpu);
    char up[64] = "0";
    file_value("/proc/uptime", "", up, sizeof up);
    file_value("/proc/loadavg", "", s->load, sizeof s->load);
    s->uptime = strtoull(up, NULL, 10);
    int sp = 0;
    for (size_t i = 0; s->load[i]; i++)
        if (s->load[i] == ' ' && ++sp == 3) {
            s->load[i] = 0;
            break;
        }
    s->cores = (int)sysconf(_SC_NPROCESSORS_ONLN);
    s->mem_total = mem_value("MemTotal");
    s->mem_used = s->mem_total - mem_value("MemAvailable");
    s->swap_total = mem_value("SwapTotal");
    s->swap_used = s->swap_total - mem_value("SwapFree");
}
