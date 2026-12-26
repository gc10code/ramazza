/* Drives the real interface in an offscreen window: no input is stolen and the clipboard is untouched.
 *   gui_test              checks, on a throwaway home
 *   gui_test shots DIR    writes one PNG per page, scanning $HOME, with made-up system data
 * SPDX-License-Identifier: GPL-3.0-or-later */
#undef NDEBUG
#include "../src/core.h"
#include <assert.h>
#include <fcntl.h>

static void demo_sysinfo(SysInfo *s) {
    *s = (SysInfo){"workstation", "Debian GNU/Linux 13", "6.12.0", "AMD Ryzen 7 7700", "0.42 0.51 0.60", 16, 278000,
                   (u64)32 << 30, (u64)11 << 30, (u64)8 << 30, (u64)1 << 30};
}
static Disks demo_disks(void) {
    static const struct { const char *p, *s; double tot, pct; } D[] = {
        {"/", "/dev/nvme0n1p2", 476, 78}, {"/mnt/backup", "/dev/sda1", 931, 94}, {"/boot/efi", "/dev/nvme0n1p1", 0.5, 6}};
    Disks d = {xcalloc(3, sizeof(Disk)), 3};
    for (int i = 0; i < 3; i++) {
        double t = D[i].tot * (1 << 30);
        d.v[i] = (Disk){xstrdup(D[i].p), xstrdup("ext4"), xstrdup(D[i].s), (u64)t, (u64)(t * D[i].pct / 100),
                        (u64)(t * (100 - D[i].pct) / 100), D[i].pct, 12};
    }
    return d;
}
#define sysinfo_read demo_sysinfo
#define disks_read demo_disks
#define main app_main
#include "../src/gui.c"
#undef main

static void pump(double secs) {
    gint64 end = g_get_monotonic_time() + (gint64)(secs * 1e6);
    while (g_get_monotonic_time() < end)
        if (!gtk_main_iteration_do(FALSE)) g_usleep(2000);
}
static void wait_idle(void) {
    for (int i = 0; A.busy && i < 3000; i++) pump(0.02);
    assert(!A.busy);
    pump(0.1);
}
static void click(GtkWidget *b) {
    assert(gtk_widget_get_sensitive(b));
    gtk_button_clicked(GTK_BUTTON(b));
}
static int rows(GtkWidget *v) { return gtk_tree_model_iter_n_children(gtk_tree_view_get_model(GTK_TREE_VIEW(v)), NULL); }
static char *H(const char *rel) { return g_strdup_printf("%s/%s", home_dir(), rel); }
static void put(const char *rel, size_t size, int days) {
    char *p = H(rel), *dir = g_path_get_dirname(p), *data = g_malloc(size + 1);
    memset(data, 'x', size);
    assert(!g_mkdir_with_parents(dir, 0755) && g_file_set_contents(p, data, (gssize)size, NULL));
    struct timespec t[2] = {{now_secs() - days * 86400L, 0}, {now_secs() - days * 86400L, 0}};
    assert(!utimensat(AT_FDCWD, p, t, 0));
    g_free(p), g_free(dir), g_free(data);
}
static bool exists(const char *rel) {
    char *p = H(rel);
    bool r = !access(p, F_OK);
    g_free(p);
    return r;
}

static void test_all(void) {
    assert(A.f.n >= 1 && rows(A.junk_view) == (int)A.f.n);
    /* cleanup: selection buttons, checkbox, copy, save */
    click(A.junk_act[0]);
    assert(strstr(A.clip, "rm -rf -- ") && strstr(A.clip, ".cache/player"));
    select_up_to(-1);
    assert(!gtk_widget_get_sensitive(A.junk_act[2]));
    on_junk_toggle(NULL, "0", NULL);
    assert(A.sel[0] && gtk_widget_get_sensitive(A.junk_act[2]));
    char *script = H("saved.sh");
    Buf s = junk_selection();
    assert(save_script(script, &s) && !access(script, X_OK));
    buf_free(&s), g_free(script);

    /* explore: open a folder from the map and from the list, then go up */
    go_to("explore"), pump(0.3);
    assert(A.n_tiles > 0);
    int i = 0;
    while (i < A.n_tiles && !A.tile[i].dir) i++;
    assert(i < A.n_tiles);
    const Node *want = A.tile[i].dir;
    GdkEventButton e = {.type = GDK_BUTTON_PRESS, .button = 1, .x = A.tile[i].x + 8, .y = A.tile[i].y + 8};
    map_click(A.map, &e, NULL);
    assert(A.cur == want);
    click(A.up);
    assert(A.cur == A.scan->root && !gtk_widget_get_sensitive(A.up));
    double area = 0;
    pump(0.2);
    for (int k = 0; k < A.n_tiles && A.tile[k].parent == A.cur; k++) area += A.tile[k].w * A.tile[k].h;
    assert(area > 0.98 * A.map_w * A.map_h && area < 1.02 * A.map_w * A.map_h);
    path_action(ACT_TRASH, "/x y", false);
    assert(!strcmp(A.clip, "gio trash -- '/x y'"));

    /* big files: filters and copy */
    go_to("big"), pump(0.1);
    int all = rows(A.big_view);
    assert(all == 4);
    gtk_entry_set_text(GTK_ENTRY(A.search), "MOVIE"), pump(0.4);
    assert(rows(A.big_view) == 2);
    gtk_combo_box_set_active(GTK_COMBO_BOX(A.older), 3);
    assert(rows(A.big_view) == 1);
    gtk_tree_selection_select_all(gtk_tree_view_get_selection(GTK_TREE_VIEW(A.big_view)));
    on_copy_big(NULL, NULL);
    assert(strstr(A.clip, "rm -- ") && strstr(A.clip, "movie a.mkv") && !strchr(strchr(A.clip, '\n') + 1, '\n'));

    /* duplicates, then run the generated script through a stand-in terminal that answers yes */
    go_to("dupes");
    click(A.dup_go), wait_idle();
    assert(A.d.n == 1 && rows(A.dup_view) == 1);
    click(A.dup_act[0]);
    assert(strstr(A.clip, "cmp -s -- "));
    click(A.dup_act[1]), pump(1.5);
    assert(exists("Videos/movie a.mkv") && !exists("Videos/copy/movie b.mkv") && exists("Downloads/disk.img"));

    /* cancel keeps the old results; analyze again refreshes them */
    const Scan *old = A.scan;
    on_go(NULL, NULL), on_go(NULL, NULL), wait_idle();
    assert(A.scan == old && !strcmp(gtk_label_get_text(GTK_LABEL(A.status)), "Cancelled"));
    click(A.go), wait_idle();
    assert(A.scan && !A.d.n && rows(A.big_view) == 1);
    gtk_entry_set_text(GTK_ENTRY(A.search), ""), gtk_combo_box_set_active(GTK_COMBO_BOX(A.older), 0), pump(0.4);
    assert(rows(A.big_view) == 3); /* the duplicate is gone */
    click(A.theme), pump(0.1);
    assert(!A.dark);
    puts("gui ok");
}

static void shot(const char *dir, const char *page, const char *suffix) {
    go_to(page), pump(0.6);
    GdkPixbuf *p = gtk_offscreen_window_get_pixbuf(GTK_OFFSCREEN_WINDOW(A.win));
    char *f = g_strdup_printf("%s/%s%s.png", dir, page, suffix);
    assert(p && gdk_pixbuf_save(p, f, "png", NULL, NULL));
    g_free(f), g_object_unref(p);
}

int main(int argc, char **argv) {
    bool shots = argc == 3 && !strcmp(argv[1], "shots");
    char tmp[] = "/tmp/ramazza-gui-XXXXXX";
    if (!shots) {
        assert(mkdtemp(tmp));
        setenv("HOME", tmp, 1);
        unsetenv("XDG_CACHE_HOME");
        put(".cache/player/data", 6 << 20, 3);
        put("Videos/movie a.mkv", 4 << 20, 500); /* oldest copy: the one to keep */
        put("Videos/copy/movie b.mkv", 4 << 20, 10);
        put("Downloads/disk.img", 5 << 20, 5);
        char *bin = H("bin/x-terminal-emulator"), *path = g_strdup_printf("%s/bin:%s", tmp, getenv("PATH"));
        put("bin/x-terminal-emulator", 0, 0);
        assert(g_file_set_contents(bin, "#!/bin/sh\nshift\nyes | \"$@\" >/dev/null\n", -1, NULL) && !chmod(bin, 0755));
        setenv("PATH", path, 1);
        g_free(bin), g_free(path);
    }
    init_gtk(&argc, &argv);
    A.offscreen = true;
    build_window(home_dir(), "overview");
    gtk_widget_set_size_request(gtk_bin_get_child(GTK_BIN(A.win)), 1180, 780);
    start_job(JOB_SCAN, home_dir()), wait_idle();
    if (shots) {
        static const char *const PAGES[] = {"overview", "cleanup", "explore", "stats", "big", "dupes"};
        start_job(JOB_DUPES, NULL), wait_idle();
        gtk_tree_view_expand_all(GTK_TREE_VIEW(A.dup_view));
        char *st = g_strdup_printf("%s in %s files, scanned in %.2f s", fmt_size(A.scan->root->disk), fmt_count(A.scan->root->files), A.scan->secs);
        set_status(st);
        for (int i = 0; i < 6; i++) shot(argv[2], PAGES[i], "");
        on_theme(NULL, NULL);
        shot(argv[2], "overview", "-light"), shot(argv[2], "explore", "-light");
        g_free(st);
        return 0;
    }
    test_all();
    char *rm = g_strdup_printf("rm -rf -- %s", tmp);
    free(run_capture((const char *[]){"sh", "-c", rm, NULL}));
    g_free(rm);
    return 0;
}
