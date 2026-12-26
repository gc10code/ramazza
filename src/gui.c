/* ramazza - GTK3 interface. Scans run in a thread and hand results to the main loop with g_idle_add.
 * SPDX-License-Identifier: GPL-3.0-or-later */
#include "core.h"
#include <errno.h>
#include <gtk/gtk.h>
#include <locale.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* ---------- state ---------- */
enum { ROW_MAX = 12, LIST_MAX = 5000, TOP_TILES = 80, SUB_TILES = 30, NESTED = 30, BIG_MAX = 2000 };
enum { TILES = (TOP_TILES + 1) + NESTED * (SUB_TILES + 1) };

typedef struct { char *label, *text, *tip; double frac; bool alert; } Row;
typedef struct { GtkWidget *area; Row row[ROW_MAX]; int n; } Chart;
typedef struct {
    const Node *parent, *dir; /* dir is NULL for files and for "other" */
    const char *name;
    u64 disk;
    i64 mtime;
    bool other, frame; /* frame: drawn as a container with its own subtiles */
    double x, y, w, h;
} Tile;

typedef enum { JOB_SCAN, JOB_DUPES } JobKind;
typedef struct { JobKind kind; char *root; bool cross; Scan *scan; Findings f; DupGroups d; char *error; } Job;

static struct {
    GtkWidget *win, *stack, *nav, *chooser, *cross, *go, *progress, *status, *theme;
    GtkWidget *ring, *ring_text, *summary, *to_junk, *sys;
    Chart disks, mem, cat, age, size, ext;
    GtkWidget *junk_view, *junk_total, *chip[3], *script, *junk_act[3];
    GtkWidget *path, *up, *map, *dir_view;
    GtkWidget *big_view, *search, *older;
    GtkWidget *dup_view, *dup_go, *dup_info, *dup_act[2];
    GtkListStore *junk, *dir, *big;
    GtkTreeModel *big_filter;
    GtkTreeStore *dup;
    GtkCssProvider *css;
    Scan *scan;
    Findings f;
    bool *sel;
    DupGroups d;
    const Node *cur;
    Tile tile[TILES];
    int n_tiles, hover, map_w, map_h;
    double root_pct;
    Progress prog;
    bool busy, dark;
    bool offscreen; /* tests: no real window, no system clipboard */
    char *clip;     /* last copied text */
} A = {.hover = -1, .dark = true};

/* ---------- theme ---------- */
typedef struct { unsigned text, dim, card, line, track, bar, alert, other, ramp[4]; } Palette;
/* ramp: single hue, from recently modified to old. */
static const Palette DARK = {0xe9ecf8, 0x9aa3c6, 0x171d3b, 0x2b3464, 0x272f5a, 0x338ced, 0xdc3c3d, 0x3a4269,
                             {0x1757ac, 0x2370cd, 0x519ced, 0x9dc8f7}};
static const Palette LIGHT = {0x1a2038, 0x5a6482, 0xffffff, 0xd8deee, 0xe6eaf5, 0x257de0, 0xdc3c3d, 0xc9d0e2,
                              {0x6aabf1, 0x257de0, 0x1757ac, 0x0e3d7e}};
static const Palette *pal(void) { return A.dark ? &DARK : &LIGHT; }

static void apply_theme(void) {
    static const char DARK_CSS[] =
        "@define-color rz_bg #0d1126;@define-color rz_side #11162f;@define-color rz_card #171d3b;"
        "@define-color rz_line #2b3464;@define-color rz_text #e9ecf8;@define-color rz_dim #9aa3c6;"
        "@define-color rz_accent #3b7de8;@define-color rz_button #1f2750;@define-color rz_hover #222b58;"
        "@define-color rz_select #2c3a78;@define-color rz_track #272f5a;@define-color rz_code #0a0e20;";
    static const char LIGHT_CSS[] =
        "@define-color rz_bg #f3f5fb;@define-color rz_side #e9edf7;@define-color rz_card #ffffff;"
        "@define-color rz_line #d8deee;@define-color rz_text #1a2038;@define-color rz_dim #5a6482;"
        "@define-color rz_accent #2a6be0;@define-color rz_button #ffffff;@define-color rz_hover #e3e9f8;"
        "@define-color rz_select #cfdcf8;@define-color rz_track #e6eaf5;@define-color rz_code #f8f9fd;";
    /* Adwaita is built into GTK: same look on every distribution. */
    g_object_set(gtk_settings_get_default(), "gtk-theme-name", "Adwaita", "gtk-application-prefer-dark-theme", A.dark, NULL);
    GBytes *b = g_resources_lookup_data("/ramazza/ramazza.css", G_RESOURCE_LOOKUP_FLAGS_NONE, NULL);
    char *css = g_strconcat(A.dark ? DARK_CSS : LIGHT_CSS, b ? (const char *)g_bytes_get_data(b, NULL) : "", NULL);
    GError *e = NULL;
    if (!gtk_css_provider_load_from_data(A.css, css, -1, &e)) g_warning("%s", e->message);
    g_clear_error(&e), g_free(css);
    if (b) g_bytes_unref(b);
    if (A.win) gtk_widget_queue_draw(A.win);
}

/* ---------- drawing helpers ---------- */
static void hex(cairo_t *cr, unsigned rgb) {
    cairo_set_source_rgb(cr, (rgb >> 16) / 255.0, (rgb >> 8 & 255) / 255.0, (rgb & 255) / 255.0);
}
static unsigned ink_on(unsigned rgb) {
    double l = (rgb >> 16) * 0.3 + (rgb >> 8 & 255) * 0.59 + (rgb & 255) * 0.11;
    return l > 130 ? 0x0b1020 : 0xffffff;
}
static void round_rect(cairo_t *cr, double x, double y, double w, double h, double r) {
    r = MIN(r, MIN(w, h) / 2);
    cairo_new_sub_path(cr);
    cairo_arc(cr, x + w - r, y + r, r, -G_PI_2, 0);
    cairo_arc(cr, x + w - r, y + h - r, r, 0, G_PI_2);
    cairo_arc(cr, x + r, y + h - r, r, G_PI_2, G_PI);
    cairo_arc(cr, x + r, y + r, r, G_PI, 3 * G_PI_2);
    cairo_close_path(cr);
}
static void text_at(cairo_t *cr, GtkWidget *w, const char *s, double x, double y, double width) {
    PangoLayout *l = gtk_widget_create_pango_layout(w, s);
    pango_layout_set_width(l, (int)(width * PANGO_SCALE));
    pango_layout_set_ellipsize(l, PANGO_ELLIPSIZE_END);
    cairo_move_to(cr, x, y);
    pango_cairo_show_layout(cr, l);
    g_object_unref(l);
}
static void add_class(GtkWidget *w, const char *c) { gtk_style_context_add_class(gtk_widget_get_style_context(w), c); }

/* ---------- widget helpers ---------- */
static GtkWidget *button(const char *label, const char *tip, GCallback cb, GtkWidget *box) {
    GtkWidget *b = gtk_button_new_with_label(label);
    g_signal_connect(b, "clicked", cb, NULL);
    if (tip) gtk_widget_set_tooltip_text(b, tip);
    if (box) gtk_box_pack_start(GTK_BOX(box), b, FALSE, FALSE, 0);
    return b;
}
static GtkWidget *label(const char *s, const char *class, GtkWidget *box, bool expand) {
    GtkWidget *l = gtk_label_new(s);
    gtk_label_set_xalign(GTK_LABEL(l), 0);
    if (expand) gtk_label_set_ellipsize(GTK_LABEL(l), PANGO_ELLIPSIZE_MIDDLE);
    if (class) add_class(l, class);
    if (box) gtk_box_pack_start(GTK_BOX(box), l, expand, expand, 0);
    return l;
}
static GtkWidget *hbox(GtkWidget *parent) {
    GtkWidget *b = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    if (parent) gtk_box_pack_start(GTK_BOX(parent), b, FALSE, FALSE, 0);
    return b;
}
static GtkWidget *scrolled(GtkWidget *child, bool framed) {
    GtkWidget *s = gtk_scrolled_window_new(NULL, NULL);
    gtk_container_add(GTK_CONTAINER(s), child);
    if (framed) add_class(s, "framed");
    return s;
}
static GtkWidget *card(const char *title) {
    GtkWidget *b = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    add_class(b, "card");
    if (title) label(title, "card-title", b, false);
    return b;
}
static void set_label(GtkWidget *l, char *owned) {
    gtk_label_set_text(GTK_LABEL(l), owned);
    g_free(owned);
}
static void set_status(const char *s) { gtk_label_set_text(GTK_LABEL(A.status), s); }
static void copy(const char *s, const char *msg) {
    g_free(A.clip);
    A.clip = g_strdup(s);
    if (!A.offscreen) gtk_clipboard_set_text(gtk_clipboard_get(GDK_SELECTION_CLIPBOARD), s, -1);
    set_status(msg);
}
static void go_to(const char *page) {
    GList *rows = gtk_container_get_children(GTK_CONTAINER(A.nav));
    for (GList *l = rows; l; l = l->next)
        if (!strcmp(gtk_widget_get_name(l->data), page)) gtk_list_box_select_row(GTK_LIST_BOX(A.nav), l->data);
    g_list_free(rows);
}

/* ---------- horizontal bar chart ---------- */
enum { ROW_H = 28 };
static void chart_clear(Chart *c) {
    for (int i = 0; i < c->n; i++) g_free(c->row[i].label), g_free(c->row[i].text), g_free(c->row[i].tip);
    c->n = 0;
}
static void chart_add(Chart *c, const char *name, char *text, char *tip, double frac, bool alert) {
    if (c->n < ROW_MAX) c->row[c->n++] = (Row){g_strdup(name), text, tip, CLAMP(frac, 0, 1), alert};
    else g_free(text), g_free(tip);
}
static void chart_done(Chart *c) {
    gtk_widget_set_size_request(c->area, 420, MAX(c->n, 1) * ROW_H);
    gtk_widget_queue_draw(c->area);
}
static gboolean chart_draw(GtkWidget *w, cairo_t *cr, gpointer data) {
    const Chart *c = data;
    const Palette *p = pal();
    double W = gtk_widget_get_allocated_width(w), lw = MIN(170, W * 0.34), vw = W > 600 ? 190 : 150, bw = W - lw - vw;
    for (int i = 0; i < c->n; i++) {
        const Row *r = &c->row[i];
        double y = i * ROW_H;
        hex(cr, p->text);
        text_at(cr, w, r->label, 0, y + 5, lw - 10);
        text_at(cr, w, r->text, lw + bw + 12, y + 5, vw - 12);
        hex(cr, p->track);
        round_rect(cr, lw, y + 9, bw, 10, 4);
        cairo_fill(cr);
        if (r->frac * bw < 1) continue;
        hex(cr, r->alert ? p->alert : p->bar);
        round_rect(cr, lw, y + 9, MAX(r->frac * bw, 4), 10, 4);
        cairo_fill(cr);
    }
    if (!c->n) hex(cr, p->dim), text_at(cr, w, "No data yet", 0, 5, W);
    return FALSE;
}
static gboolean chart_tip(GtkWidget *w, int x, int y, gboolean kb, GtkTooltip *t, gpointer data) {
    (void)w, (void)x, (void)kb;
    const Chart *c = data;
    int i = y / ROW_H;
    if (i < 0 || i >= c->n || !c->row[i].tip) return FALSE;
    gtk_tooltip_set_text(t, c->row[i].tip);
    return TRUE;
}
static GtkWidget *chart_card(Chart *c, const char *title) {
    GtkWidget *k = card(title);
    c->area = gtk_drawing_area_new();
    gtk_widget_set_has_tooltip(c->area, TRUE);
    g_signal_connect(c->area, "draw", G_CALLBACK(chart_draw), c);
    g_signal_connect(c->area, "query-tooltip", G_CALLBACK(chart_tip), c);
    gtk_box_pack_start(GTK_BOX(k), c->area, FALSE, FALSE, 0);
    chart_done(c);
    return k;
}
static void chart_tally_row(Chart *c, const char *name, Tally t, u64 total) {
    double f = total ? (double)t.bytes / (double)total : 0;
    chart_add(c, name, g_strdup_printf("%s  %.1f%%", fmt_size(t.bytes), f * 100),
              g_strdup_printf("%s: %s in %s files", name, fmt_size(t.bytes), fmt_count(t.count)), f, false);
}
static void chart_tally(Chart *c, const char *const *names, const Tally *t, int n) {
    u64 tot = 0;
    for (int i = 0; i < n; i++) tot += t[i].bytes;
    chart_clear(c);
    for (int i = 0; i < n; i++) chart_tally_row(c, names[i], t[i], tot);
    chart_done(c);
}

/* ---------- Overview ---------- */
static gboolean ring_draw(GtkWidget *w, cairo_t *cr, gpointer d) {
    (void)d;
    double W = gtk_widget_get_allocated_width(w), H = gtk_widget_get_allocated_height(w), r = MIN(W, H) / 2 - 10;
    double a = -G_PI_2 + 2 * G_PI * MIN(A.root_pct, 99.9) / 100;
    cairo_set_line_width(cr, 14);
    cairo_set_line_cap(cr, CAIRO_LINE_CAP_ROUND);
    hex(cr, pal()->track);
    cairo_arc(cr, W / 2, H / 2, r, 0, 2 * G_PI);
    cairo_stroke(cr);
    cairo_pattern_t *g = cairo_pattern_create_linear(0, 0, W, H);
    cairo_pattern_add_color_stop_rgb(g, 0, 0.13, 0.83, 0.93);
    cairo_pattern_add_color_stop_rgb(g, 0.5, 0.31, 0.49, 1);
    cairo_pattern_add_color_stop_rgb(g, 1, 0.66, 0.33, 0.97);
    cairo_set_source(cr, g);
    cairo_arc(cr, W / 2, H / 2, r, -G_PI_2, a);
    cairo_stroke(cr);
    cairo_pattern_destroy(g);
    return FALSE;
}
static void refresh_overview(void) {
    SysInfo s;
    sysinfo_read(&s);
    set_label(A.sys, g_strdup_printf("%s  ·  %s  ·  Linux %s\n%s  ·  %d threads\nLoad %s  ·  up %" G_GUINT64_FORMAT
                                     " days %" G_GUINT64_FORMAT " hours",
                                     s.hostname, s.os, s.kernel, s.cpu, s.cores, s.load, s.uptime / 86400, s.uptime / 3600 % 24));
    chart_clear(&A.mem);
    chart_add(&A.mem, "RAM", g_strdup_printf("%s of %s", fmt_size(s.mem_used), fmt_size(s.mem_total)), NULL,
              s.mem_total ? (double)s.mem_used / (double)s.mem_total : 0, false);
    if (s.swap_total)
        chart_add(&A.mem, "Swap", g_strdup_printf("%s of %s", fmt_size(s.swap_used), fmt_size(s.swap_total)), NULL,
                  (double)s.swap_used / (double)s.swap_total, false);
    chart_done(&A.mem);

    Disks d = disks_read();
    const char *root = A.scan ? A.scan->root->name : home_dir();
    const Disk *own = NULL;
    chart_clear(&A.disks);
    for (size_t i = 0; i < d.n; i++) {
        const Disk *k = &d.v[i];
        if (path_within(root, k->path) && (!own || strlen(k->path) > strlen(own->path))) own = k;
        char *p = display_text(k->path);
        bool full = k->pct >= 90;
        chart_add(&A.disks, p, g_strdup_printf("%s%.0f%%  %s free", full ? "⚠ " : "", k->pct, fmt_size(k->free)),
                  g_strdup_printf("%s (%s)\nUsed %s, free %s, total %s\nInodes used: %.0f%%", k->source, k->fstype,
                                  fmt_size(k->used), fmt_size(k->free), fmt_size(k->total), k->inode_pct),
                  k->pct / 100, full);
        free(p);
    }
    chart_done(&A.disks);
    A.root_pct = own ? own->pct : 0;
    char *m = own ? g_markup_printf_escaped("<span size='22000' weight='heavy'>%.0f%%</span>\n<small>used</small>", own->pct) : g_strdup("");
    gtk_label_set_markup(GTK_LABEL(A.ring_text), m);
    g_free(m);
    gtk_widget_queue_draw(A.ring);
    disks_free(&d);
}

/* ---------- running scripts in a terminal ---------- */
static void run_in_terminal(const Buf *script) {
    static const char *const TERM_CMD[][2] = {{"x-terminal-emulator", "-e"}, {"gnome-terminal", "--"}, {"konsole", "-e"},
                                              {"xfce4-terminal", "-x"}, {"kitty", NULL}, {"alacritty", "-e"},
                                              {"foot", NULL}, {"xterm", "-e"}};
    const char *const *t = NULL;
    for (size_t i = 0; i < G_N_ELEMENTS(TERM_CMD) && !t; i++)
        if (have_cmd(TERM_CMD[i][0])) t = TERM_CMD[i];
    if (!t) {
        set_status("No terminal found: use Save script instead");
        return;
    }
    char *path = NULL;
    GError *e = NULL;
    int fd = g_file_open_tmp("ramazza-XXXXXX", &path, &e); /* mode 0600: nobody else can alter it */
    if (fd >= 0) {
        close(fd);
        Buf b = {0};
        buf_puts(&b, "trap 'rm -f -- \"$0\"; read -r -p \"Press Enter to close \"' EXIT\n");
        buf_add(&b, script->p, script->n);
        char *argv[6];
        int n = 0;
        argv[n++] = (char *)t[0];
        if (t[1]) argv[n++] = (char *)t[1];
        argv[n++] = "bash", argv[n++] = path, argv[n] = NULL;
        FILE *o = fopen(path, "we");
        bool ok = o && fwrite(b.p, 1, b.n, o) == b.n;
        if (o) ok = !fclose(o) && ok;
        if (ok && g_spawn_async(NULL, argv, NULL, G_SPAWN_SEARCH_PATH, NULL, NULL, NULL, &e))
            set_status("Opened in a terminal, where it asks before deleting. Press Analyze when it is done");
        else unlink(path);
        buf_free(&b);
    }
    if (e) set_status(e->message);
    g_clear_error(&e), g_free(path);
}
static bool save_script(const char *path, const Buf *s) {
    GError *e = NULL;
    bool ok = g_file_set_contents(path, s->p, (gssize)s->n, &e) && !chmod(path, 0700);
    if (ok) {
        char *q = display_text(path), *m = g_strdup_printf("Saved. To run it: bash %s", q);
        set_status(m);
        free(q), g_free(m);
    } else set_status(e ? e->message : "Could not save");
    g_clear_error(&e);
    return ok;
}

/* ---------- Cleanup ---------- */
enum { J_ON, J_RISK, J_SIZE, J_TITLE, J_GROUP, J_DETAIL, J_BYTES, J_RISKN, J_IDX, J_COLS };
static const char *const RISK_ICON[] = {"●", "▲", "■"};
static const char *const RISK_COLOR[] = {"#0aac23", "#e0980a", "#dc3c3d"};

static Buf junk_selection(void) {
    Buf b = {0};
    bool any = false;
    for (size_t i = 0; i < A.f.n; i++) any |= A.sel[i];
    if (any) junk_script(&A.f, A.sel, RISK_REVIEW, &b);
    return b;
}
static void refresh_script(void) {
    u64 sum = 0;
    int n = 0;
    for (size_t i = 0; i < A.f.n; i++)
        if (A.sel[i]) n++, sum += A.f.v[i].upto ? 0 : A.f.v[i].size;
    set_label(A.junk_total, g_strdup_printf("%d selected, %s to reclaim", n, fmt_size(sum)));
    for (size_t i = 0; i < G_N_ELEMENTS(A.junk_act); i++) gtk_widget_set_sensitive(A.junk_act[i], n > 0);
    Buf b = junk_selection();
    /* Non-UTF-8 bytes in commands are already octal escapes, so the text is always valid for GTK. */
    gtk_text_buffer_set_text(gtk_text_view_get_buffer(GTK_TEXT_VIEW(A.script)),
                             b.p ? b.p : "# Tick the items to clean: the script appears here.\n", -1);
    buf_free(&b);
}
static void on_junk_toggle(GtkCellRendererToggle *c, char *path, gpointer d) {
    (void)c, (void)d;
    GtkTreeIter it;
    int i;
    if (!gtk_tree_model_get_iter_from_string(GTK_TREE_MODEL(A.junk), &it, path)) return;
    gtk_tree_model_get(GTK_TREE_MODEL(A.junk), &it, J_IDX, &i, -1);
    A.sel[i] = !A.sel[i];
    gtk_list_store_set(A.junk, &it, J_ON, A.sel[i], -1);
    refresh_script();
}
static void select_up_to(int risk) {
    GtkTreeModel *m = GTK_TREE_MODEL(A.junk);
    GtkTreeIter it;
    for (gboolean ok = gtk_tree_model_get_iter_first(m, &it); ok; ok = gtk_tree_model_iter_next(m, &it)) {
        int i;
        gtk_tree_model_get(m, &it, J_IDX, &i, -1);
        A.sel[i] = (int)A.f.v[i].risk <= risk;
        gtk_list_store_set(A.junk, &it, J_ON, A.sel[i], -1);
    }
    refresh_script();
}
static void on_sel_safe(GtkButton *b, gpointer d) { (void)b, (void)d, select_up_to(RISK_SAFE); }
static void on_sel_none(GtkButton *b, gpointer d) { (void)b, (void)d, select_up_to(-1); }
static void refresh_junk(void) {
    u64 sum[3] = {0};
    gtk_list_store_clear(A.junk);
    for (size_t i = 0; i < A.f.n; i++) {
        const Finding *x = &A.f.v[i];
        A.sel[i] = x->risk == RISK_SAFE;
        if (!x->upto) sum[x->risk] += x->size;
        char *risk = g_strdup_printf("<span foreground='%s'>%s</span> %s", RISK_COLOR[x->risk], RISK_ICON[x->risk], RISK_LABELS[x->risk]);
        char *size = x->size ? g_strdup_printf("%s%s", x->upto ? "≤ " : "", fmt_size(x->size)) : g_strdup("n/a");
        char *title = g_strdup_printf("%s%s", x->title, x->root ? "  [sudo]" : "");
        gtk_list_store_insert_with_values(A.junk, NULL, -1, J_ON, A.sel[i], J_RISK, risk, J_SIZE, size, J_TITLE, title,
                                          J_GROUP, x->group, J_DETAIL, x->detail, J_BYTES, x->size, J_RISKN, (int)x->risk,
                                          J_IDX, (int)i, -1);
        g_free(risk), g_free(size), g_free(title);
    }
    for (int r = 0; r < 3; r++) {
        char *m = g_markup_printf_escaped("<span foreground='%s'>%s</span>  %s  <b>%s</b>", RISK_COLOR[r], RISK_ICON[r],
                                          RISK_LABELS[r], fmt_size(sum[r]));
        gtk_label_set_markup(GTK_LABEL(A.chip[r]), m);
        g_free(m);
    }
    gtk_label_set_text(GTK_LABEL(A.summary), fmt_size(sum[RISK_SAFE]));
    gtk_widget_set_sensitive(A.to_junk, TRUE);
    refresh_script();
}
static void on_copy_junk(GtkButton *b, gpointer d) {
    (void)b, (void)d;
    Buf t = {0};
    for (size_t i = 0; i < A.f.n; i++)
        if (A.sel[i]) buf_printf(&t, "%s\n", A.f.v[i].command);
    if (t.p) copy(t.p, "Commands copied: review them before pasting into a terminal");
    buf_free(&t);
}
static void on_run_junk(GtkButton *b, gpointer d) {
    (void)b, (void)d;
    Buf s = junk_selection();
    if (s.p) run_in_terminal(&s);
    buf_free(&s);
}
static void on_save_script(GtkButton *b, gpointer d) {
    (void)b, (void)d;
    GtkFileChooserNative *n = gtk_file_chooser_native_new("Save cleanup script", GTK_WINDOW(A.win),
                                                          GTK_FILE_CHOOSER_ACTION_SAVE, "Save", "Cancel");
    GtkFileChooser *fc = GTK_FILE_CHOOSER(n);
    gtk_file_chooser_set_do_overwrite_confirmation(fc, TRUE);
    gtk_file_chooser_set_current_folder(fc, home_dir());
    gtk_file_chooser_set_current_name(fc, "cleanup.sh");
    if (gtk_native_dialog_run(GTK_NATIVE_DIALOG(n)) == GTK_RESPONSE_ACCEPT) {
        char *path = gtk_file_chooser_get_filename(fc);
        Buf s = junk_selection();
        if (path && s.p) save_script(path, &s);
        buf_free(&s), g_free(path);
    }
    g_object_unref(n);
}

/* ---------- context menu on files and folders ---------- */
static void open_folder(const char *path) {
    GError *e = NULL;
    char *uri = g_filename_to_uri(path, NULL, NULL);
    if (uri && !gtk_show_uri_on_window(GTK_WINDOW(A.win), uri, GDK_CURRENT_TIME, &e)) set_status(e->message);
    g_clear_error(&e), g_free(uri);
}
static char *node_path_str(const Node *n, const char *name) {
    Buf b = {0};
    node_path(n, &b);
    if (name) {
        if (b.p[b.n - 1] != '/') buf_puts(&b, "/");
        buf_puts(&b, name);
    }
    return b.p;
}
enum { ACT_OPEN, ACT_PATH, ACT_TRASH, ACT_RM };
static void path_action(int act, const char *path, bool is_dir) {
    Buf b = {0};
    if (act == ACT_OPEN) {
        char *dir = is_dir ? g_strdup(path) : g_path_get_dirname(path);
        open_folder(dir);
        g_free(dir);
        return;
    }
    if (act == ACT_TRASH) buf_puts(&b, "gio trash -- ");
    if (act == ACT_RM) buf_puts(&b, is_dir ? "rm -rf -- " : "rm -- ");
    buf_quote(&b, path);
    copy(b.p, act == ACT_PATH ? "Path copied" : act == ACT_TRASH ? "Command copied: it moves the item to the trash"
                                                                 : "Command copied: it deletes permanently");
    buf_free(&b);
}
static void on_menu_item(GtkMenuItem *i, gpointer act) {
    GtkWidget *m = gtk_widget_get_parent(GTK_WIDGET(i));
    path_action(GPOINTER_TO_INT(act), g_object_get_data(G_OBJECT(m), "path"), g_object_get_data(G_OBJECT(m), "dir") != NULL);
}
static void path_menu(char *owned_path, bool is_dir, GdkEvent *e) {
    static const char *const ITEMS[] = {"Open in file manager", "Copy path", "Copy command: move to trash", "Copy command: delete"};
    GtkWidget *m = gtk_menu_new();
    g_object_set_data_full(G_OBJECT(m), "path", owned_path, free);
    g_object_set_data(G_OBJECT(m), "dir", GINT_TO_POINTER(is_dir));
    for (int i = 0; i < 4; i++) {
        GtkWidget *w = gtk_menu_item_new_with_label(ITEMS[i]);
        g_signal_connect(w, "activate", G_CALLBACK(on_menu_item), GINT_TO_POINTER(i));
        if (i >= ACT_TRASH && is_dir && !safe_target(owned_path)) gtk_widget_set_sensitive(w, FALSE);
        gtk_menu_shell_append(GTK_MENU_SHELL(m), w);
    }
    gtk_menu_attach_to_widget(GTK_MENU(m), A.win, NULL);
    g_signal_connect(m, "selection-done", G_CALLBACK(gtk_widget_destroy), NULL);
    gtk_widget_show_all(m);
    gtk_menu_popup_at_pointer(GTK_MENU(m), e);
}

/* ---------- Explore: two-level squarified treemap ---------- */
enum { D_ICON, D_NAME, D_SIZE, D_PCT, D_FILES, D_AGE, D_BYTES, D_NFILES, D_MTIME, D_NODE, D_RAW, D_COLS };

static double worst(double sum, double max, double min, double side) {
    double s2 = sum * sum, w2 = side * side;
    return MAX(w2 * max / s2, s2 / (w2 * min));
}
static void squarify(Tile *t, int n, double x, double y, double w, double h) {
    double total = 0;
    for (int i = 0; i < n; i++) total += (double)t[i].disk;
    double scale = total > 0 ? w * h / total : 0;
    for (int i = 0; i < n;) {
        double side = MIN(w, h), sum = 0, first = (double)t[i].disk * scale;
        int j = i;
        if (side < 1) {
            for (; i < n; i++) t[i].x = x, t[i].y = y, t[i].w = t[i].h = 0;
            return;
        }
        while (j < n) {
            double a = (double)t[j].disk * scale;
            if (j > i && worst(sum + a, first, a, side) > worst(sum, first, (double)t[j - 1].disk * scale, side)) break;
            sum += a;
            j++;
        }
        double thick = sum / side, pos = 0;
        for (; i < j; i++) {
            double len = (double)t[i].disk * scale / thick;
            if (w >= h) t[i].x = x, t[i].y = y + pos, t[i].w = thick, t[i].h = len;
            else t[i].x = x + pos, t[i].y = y, t[i].w = len, t[i].h = thick;
            pos += len;
        }
        if (w >= h) x += thick, w -= thick;
        else y += thick, h -= thick;
    }
}
/* Merges the two sorted lists (folders and big files); whatever is left becomes "other". */
static int collect_tiles(const Node *n, Tile *t, int max) {
    const Node *d = n->child;
    const FileEnt *f = n->big;
    u64 left = n->disk;
    int k = 0;
    while (k < max && (d || f)) {
        bool dir = d && (!f || d->disk >= f->disk);
        u64 disk = dir ? d->disk : f->disk;
        if (disk < n->disk / 2000 || !disk) break;
        t[k++] = (Tile){.parent = n, .dir = dir ? d : NULL, .name = dir ? d->name : f->name, .disk = disk,
                        .mtime = dir ? d->newest : f->mtime};
        left -= MIN(left, disk);
        if (dir) d = d->next;
        else f = f->next;
    }
    if (left > n->disk / 500) {
        /* Inserted in place: squarify needs decreasing order. */
        int i = k++;
        for (; i > 0 && t[i - 1].disk < left; i--) t[i] = t[i - 1];
        t[i] = (Tile){.parent = n, .name = "other", .disk = left, .other = true};
    }
    return k;
}
static void layout_map(int W, int H) {
    A.map_w = W, A.map_h = H, A.n_tiles = 0, A.hover = -1;
    if (!A.cur) return;
    int top = A.n_tiles = collect_tiles(A.cur, A.tile, TOP_TILES);
    squarify(A.tile, top, 0, 0, W, H);
    for (int i = 0, nested = 0; i < top && nested < NESTED; i++) {
        Tile *t = &A.tile[i];
        if (!t->dir || (!t->dir->child && !t->dir->big) || t->w < 90 || t->h < 70) continue;
        t->frame = true, nested++;
        int n = collect_tiles(t->dir, A.tile + A.n_tiles, SUB_TILES);
        squarify(A.tile + A.n_tiles, n, t->x + 5, t->y + 25, t->w - 10, t->h - 30);
        A.n_tiles += n;
    }
}
static unsigned tile_color(const Tile *t) {
    i64 days = (now_secs() - t->mtime) / 86400;
    return t->other || t->mtime <= 0 ? pal()->other : pal()->ramp[days < 30 ? 0 : days < 182 ? 1 : days < 365 ? 2 : 3];
}
static gboolean map_draw(GtkWidget *w, cairo_t *cr, gpointer d) {
    (void)d;
    const Palette *p = pal();
    int W = gtk_widget_get_allocated_width(w), H = gtk_widget_get_allocated_height(w);
    if (W != A.map_w || H != A.map_h) layout_map(W, H);
    if (!A.n_tiles) hex(cr, p->dim), text_at(cr, w, A.busy ? "Analyzing..." : "Nothing here", 12, 12, W - 24);
    for (int i = 0; i < A.n_tiles; i++) {
        const Tile *t = &A.tile[i];
        double x = t->x + 1, y = t->y + 1, tw = t->w - 2, th = t->h - 2;
        if (tw < 1 || th < 1) continue;
        unsigned c = t->frame ? p->card : tile_color(t), ink = t->frame ? p->text : ink_on(c);
        round_rect(cr, x, y, tw, th, t->frame ? 6 : 3);
        hex(cr, c);
        cairo_fill_preserve(cr);
        if (i == A.hover || t->frame) {
            hex(cr, i == A.hover ? p->text : p->line);
            cairo_set_line_width(cr, i == A.hover ? 2 : 1);
            cairo_stroke(cr);
        }
        cairo_new_path(cr);
        if (tw < 44 || th < 20) continue;
        char *name = display_text(t->name);
        hex(cr, ink);
        if (t->frame) {
            char *s = g_strdup_printf("%s  %s", name, fmt_size(t->disk));
            text_at(cr, w, s, x + 7, y + 4, tw - 14);
            g_free(s);
        } else {
            text_at(cr, w, name, x + 6, y + 3, tw - 10);
            if (th > 40) text_at(cr, w, fmt_size(t->disk), x + 6, y + 21, tw - 10);
        }
        free(name);
    }
    return FALSE;
}
static gboolean legend_draw(GtkWidget *w, cairo_t *cr, gpointer d) {
    (void)d;
    static const char *const L[] = {"under 1 month", "under 6 months", "under 1 year", "older", "small files"};
    const Palette *p = pal();
    hex(cr, p->dim);
    text_at(cr, w, "Last modified:", 0, 2, 110);
    for (int i = 0; i < 5; i++) {
        double x = 112 + i * 146;
        hex(cr, i < 4 ? p->ramp[i] : p->other);
        round_rect(cr, x, 5, 12, 12, 3);
        cairo_fill(cr);
        hex(cr, p->dim);
        text_at(cr, w, L[i], x + 18, 2, 124);
    }
    return FALSE;
}
static int tile_at(double x, double y) {
    for (int i = A.n_tiles; i-- > 0;) { /* subtiles come last and win over their frame */
        const Tile *t = &A.tile[i];
        if (x >= t->x && x < t->x + t->w && y >= t->y && y < t->y + t->h) return i;
    }
    return -1;
}
static gboolean map_motion(GtkWidget *w, GdkEventMotion *e, gpointer d) {
    (void)d;
    int i = tile_at(e->x, e->y);
    if (i != A.hover) A.hover = i, gtk_widget_queue_draw(w);
    return FALSE;
}
static gboolean map_leave(GtkWidget *w, GdkEventCrossing *e, gpointer d) {
    (void)e, (void)d;
    A.hover = -1;
    gtk_widget_queue_draw(w);
    return FALSE;
}
static gboolean map_tip(GtkWidget *w, int x, int y, gboolean kb, GtkTooltip *t, gpointer d) {
    (void)w, (void)kb, (void)d;
    int i = tile_at(x, y);
    if (i < 0) return FALSE;
    const Tile *k = &A.tile[i];
    char *n = display_text(k->name);
    char *s = g_strdup_printf("%s\n%s, %.1f%% of this folder%s%s%s", n, fmt_size(k->disk),
                              100.0 * (double)k->disk / (double)MAX(A.cur->disk, 1), k->other ? "" : "\nLast modified: ",
                              k->other ? "" : fmt_age(k->mtime), k->dir ? "\nClick to open" : "");
    gtk_tooltip_set_text(t, s);
    free(n), g_free(s);
    return TRUE;
}
static void navigate(const Node *n) {
    A.cur = n, A.map_w = 0, A.n_tiles = 0, A.hover = -1;
    gtk_list_store_clear(A.dir);
    gtk_widget_set_sensitive(A.up, n && n->parent);
    gtk_widget_queue_draw(A.map);
    if (!n) return;
    char *raw = node_path_str(n, NULL), *disp = display_text(raw);
    set_label(A.path, g_strdup_printf("%s   ·   %s in %s files", disp, fmt_size(n->disk), fmt_count(n->files)));
    free(raw), free(disp);
    int k = 0;
    double tot = (double)MAX(n->disk, 1);
    for (const Node *c = n->child; c && k < LIST_MAX; c = c->next, k++) {
        char *name = display_text(c->name);
        gtk_list_store_insert_with_values(A.dir, NULL, -1, D_ICON, c->flags & F_ERROR ? "changes-prevent-symbolic" : "folder-symbolic",
                                          D_NAME, name, D_SIZE, fmt_size(c->disk), D_PCT, (int)(100 * (double)c->disk / tot),
                                          D_FILES, fmt_count(c->files), D_AGE, fmt_age(c->newest), D_BYTES, c->disk, D_NFILES,
                                          c->files, D_MTIME, c->newest, D_NODE, c, D_RAW, c->name, -1);
        free(name);
    }
    k = 0;
    for (const FileEnt *f = n->big; f && k < LIST_MAX; f = f->next, k++) {
        char *name = display_text(f->name);
        gtk_list_store_insert_with_values(A.dir, NULL, -1, D_ICON, "text-x-generic-symbolic", D_NAME, name, D_SIZE, fmt_size(f->disk),
                                          D_PCT, (int)(100 * (double)f->disk / tot), D_FILES, "", D_AGE, fmt_age(f->mtime),
                                          D_BYTES, f->disk, D_NFILES, (u64)0, D_MTIME, f->mtime, D_NODE, NULL, D_RAW, f->name, -1);
        free(name);
    }
}
static gboolean map_click(GtkWidget *w, GdkEventButton *e, gpointer d) {
    (void)w, (void)d;
    int i = e->type == GDK_BUTTON_PRESS ? tile_at(e->x, e->y) : -1;
    if (i < 0) return FALSE;
    const Tile *t = &A.tile[i];
    if (e->button == 1 && t->dir) navigate(t->dir);
    else if (e->button == 3 && !t->other) path_menu(node_path_str(t->parent, t->name), t->dir != NULL, (GdkEvent *)e);
    return FALSE;
}
static void on_up(GtkButton *b, gpointer d) {
    (void)b, (void)d;
    if (A.cur && A.cur->parent) navigate(A.cur->parent);
}
static void on_dir_open(GtkTreeView *v, GtkTreePath *p, GtkTreeViewColumn *c, gpointer d) {
    (void)c, (void)d;
    GtkTreeIter it;
    const Node *n = NULL;
    if (gtk_tree_model_get_iter(gtk_tree_view_get_model(v), &it, p))
        gtk_tree_model_get(gtk_tree_view_get_model(v), &it, D_NODE, &n, -1);
    if (n) navigate(n);
}
static void on_open_cur(GtkButton *b, gpointer d) {
    (void)b, (void)d;
    if (!A.cur) return;
    char *p = node_path_str(A.cur, NULL);
    open_folder(p);
    free(p);
}

/* ---------- Big files ---------- */
enum { B_SIZE, B_AGE, B_PATH, B_BYTES, B_MTIME, B_RAW, B_COLS };
static void refresh_big(void) {
    size_t n;
    BigFile *v = scan_biggest(A.scan, BIG_MAX, 0, &n);
    gtk_list_store_clear(A.big);
    for (size_t i = 0; i < n; i++) {
        char *p = display_text(v[i].path);
        /* The original path may not be UTF-8, so it travels as raw bytes. */
        GBytes *raw = g_bytes_new(v[i].path, strlen(v[i].path) + 1);
        gtk_list_store_insert_with_values(A.big, NULL, -1, B_SIZE, fmt_size(v[i].disk), B_AGE, fmt_age(v[i].mtime), B_PATH, p,
                                          B_BYTES, v[i].disk, B_MTIME, v[i].mtime, B_RAW, raw, -1);
        g_bytes_unref(raw), free(p);
    }
    bigfiles_free(v, n);
}
static gboolean big_visible(GtkTreeModel *m, GtkTreeIter *it, gpointer d) {
    (void)d;
    static const int DAYS[] = {0, 30, 182, 365};
    char *path = NULL;
    i64 mtime = 0;
    gtk_tree_model_get(m, it, B_PATH, &path, B_MTIME, &mtime, -1);
    int k = gtk_combo_box_get_active(GTK_COMBO_BOX(A.older));
    bool ok = path && (k <= 0 || now_secs() - mtime >= DAYS[k] * (i64)86400);
    const char *q = gtk_entry_get_text(GTK_ENTRY(A.search));
    if (ok && *q) {
        char *a = g_utf8_casefold(path, -1), *b = g_utf8_casefold(q, -1);
        ok = strstr(a, b) != NULL;
        g_free(a), g_free(b);
    }
    g_free(path);
    return ok;
}
static void on_filter(GtkWidget *w, gpointer d) {
    (void)w, (void)d;
    gtk_tree_model_filter_refilter(GTK_TREE_MODEL_FILTER(A.big_filter));
}
static char *big_path(GtkTreeModel *m, GtkTreePath *p) {
    GtkTreeIter it;
    GBytes *raw = NULL;
    if (!gtk_tree_model_get_iter(m, &it, p)) return NULL;
    gtk_tree_model_get(m, &it, B_RAW, &raw, -1);
    char *s = xstrdup(g_bytes_get_data(raw, NULL));
    g_bytes_unref(raw);
    return s;
}
static void on_copy_big(GtkButton *b, gpointer d) {
    (void)b, (void)d;
    GtkTreeModel *m;
    GList *rows = gtk_tree_selection_get_selected_rows(gtk_tree_view_get_selection(GTK_TREE_VIEW(A.big_view)), &m);
    Buf t = {0};
    for (GList *l = rows; l; l = l->next) {
        char *p = big_path(m, l->data);
        buf_puts(&t, "rm -- ");
        buf_quote(&t, p);
        buf_puts(&t, "\n");
        free(p);
    }
    if (t.p) copy(t.p, "rm commands copied: deletion will be permanent");
    else set_status("Select one or more rows first");
    buf_free(&t);
    g_list_free_full(rows, (GDestroyNotify)gtk_tree_path_free);
}
static void on_big_open(GtkTreeView *v, GtkTreePath *p, GtkTreeViewColumn *c, gpointer d) {
    (void)c, (void)d;
    char *path = big_path(gtk_tree_view_get_model(v), p);
    if (path) path_action(ACT_OPEN, path, false);
    free(path);
}
/* Right click on Explore (data: "dir") and Big files (data: "big") rows. */
static gboolean on_row_menu(GtkWidget *v, GdkEventButton *e, gpointer kind) {
    GtkTreePath *p = NULL;
    if (e->type != GDK_BUTTON_PRESS || e->button != 3 ||
        !gtk_tree_view_get_path_at_pos(GTK_TREE_VIEW(v), (int)e->x, (int)e->y, &p, NULL, NULL, NULL)) return FALSE;
    GtkTreeModel *m = gtk_tree_view_get_model(GTK_TREE_VIEW(v));
    gtk_tree_selection_unselect_all(gtk_tree_view_get_selection(GTK_TREE_VIEW(v)));
    gtk_tree_selection_select_path(gtk_tree_view_get_selection(GTK_TREE_VIEW(v)), p);
    if (!strcmp(kind, "big")) path_menu(big_path(m, p), false, (GdkEvent *)e);
    else {
        GtkTreeIter it;
        const Node *n;
        const char *raw;
        gtk_tree_model_get_iter(m, &it, p);
        gtk_tree_model_get(m, &it, D_NODE, &n, D_RAW, &raw, -1);
        path_menu(node_path_str(A.cur, raw), n != NULL, (GdkEvent *)e);
    }
    gtk_tree_path_free(p);
    return TRUE;
}

/* ---------- Duplicates ---------- */
enum { P_TEXT, P_SIZE, P_IDX, P_COLS };
static void refresh_dupes(void) {
    u64 tot = 0;
    gtk_tree_store_clear(A.dup);
    for (size_t i = 0; i < A.d.n; i++) {
        const DupGroup *g = &A.d.v[i];
        GtkTreeIter it;
        tot += g->wasted;
        if (i >= LIST_MAX) continue;
        char *base = g_path_get_basename(g->files[0]), *name = display_text(base);
        char *t = g_strdup_printf("%s  (%zu copies of %s)", name, g->n, fmt_size(g->size));
        gtk_tree_store_insert_with_values(A.dup, &it, NULL, -1, P_TEXT, t, P_SIZE, fmt_size(g->wasted), P_IDX, (int)i, -1);
        for (size_t j = 0; j < g->n; j++) {
            char *p = display_text(g->files[j]), *s = g_strdup_printf("%s   %s", j ? "copy" : "keep", p);
            gtk_tree_store_insert_with_values(A.dup, NULL, &it, -1, P_TEXT, s, P_SIZE, "", P_IDX, (int)i, -1);
            free(p), g_free(s);
        }
        g_free(base), free(name), g_free(t);
    }
    set_label(A.dup_info, A.d.n ? g_strdup_printf("%zu groups, %s to reclaim by keeping the oldest copy", A.d.n, fmt_size(tot))
                                : g_strdup("No duplicates found"));
    for (size_t i = 0; i < G_N_ELEMENTS(A.dup_act); i++) gtk_widget_set_sensitive(A.dup_act[i], A.d.n > 0);
}
static Buf dupes_selection(void) { /* selected groups, or all of them when none is selected */
    GtkTreeModel *m;
    GList *rows = gtk_tree_selection_get_selected_rows(gtk_tree_view_get_selection(GTK_TREE_VIEW(A.dup_view)), &m);
    Buf t = {0};
    int last = -1; /* rows are in order: several rows of a group count once */
    for (GList *l = rows; l; l = l->next) {
        GtkTreeIter it;
        int i;
        gtk_tree_model_get_iter(m, &it, l->data);
        gtk_tree_model_get(m, &it, P_IDX, &i, -1);
        if (i != last) dupes_commands(&A.d.v[i], &t);
        last = i;
    }
    if (!rows)
        for (size_t i = 0; i < A.d.n; i++) dupes_commands(&A.d.v[i], &t);
    g_list_free_full(rows, (GDestroyNotify)gtk_tree_path_free);
    return t;
}
static void on_copy_dup(GtkButton *b, gpointer d) {
    (void)b, (void)d;
    Buf t = dupes_selection();
    if (t.p) copy(t.p, "Commands copied: each copy is checked again with cmp before rm");
    buf_free(&t);
}
static void on_run_dup(GtkButton *b, gpointer d) {
    (void)b, (void)d;
    Buf t = dupes_selection(), s = {0};
    if (t.p) script_begin(&s), buf_add(&s, t.p, t.n), script_end(&s), run_in_terminal(&s);
    buf_free(&t), buf_free(&s);
}

/* ---------- background jobs ---------- */
static gboolean tick(gpointer d) {
    (void)d;
    if (!A.busy) return G_SOURCE_REMOVE;
    gtk_progress_bar_pulse(GTK_PROGRESS_BAR(A.progress));
    char *s = g_strdup_printf("%s files, %s scanned", fmt_count(atomic_load(&A.prog.files)), fmt_size(atomic_load(&A.prog.bytes)));
    set_status(s);
    g_free(s);
    return G_SOURCE_CONTINUE;
}
static void set_busy(bool on) {
    A.busy = on;
    gtk_button_set_label(GTK_BUTTON(A.go), on ? "Cancel" : "Analyze");
    gtk_widget_set_sensitive(A.go, TRUE);
    gtk_widget_set_sensitive(A.dup_go, !on && A.scan);
    gtk_widget_set_visible(A.progress, on);
}
static void show_scan(Scan *s, Findings f) {
    /* Views pointing into the old scan are emptied before it is freed. */
    navigate(NULL);
    gtk_tree_store_clear(A.dup);
    dupes_free(&A.d);
    set_label(A.dup_info, g_strdup("Finds identical files, 1 MiB and larger, in the analyzed folder"));
    for (size_t i = 0; i < G_N_ELEMENTS(A.dup_act); i++) gtk_widget_set_sensitive(A.dup_act[i], FALSE);
    scan_free(A.scan), findings_free(&A.f), g_free(A.sel);
    A.scan = s, A.f = f, A.sel = g_new0(bool, f.n + 1);
    refresh_overview(), refresh_junk(), refresh_big(), navigate(s->root);
    chart_tally(&A.cat, CAT_LABELS, s->cat, N_CAT);
    chart_tally(&A.age, AGE_LABELS, s->age, N_AGE);
    chart_tally(&A.size, SIZE_LABELS, s->size, N_SIZE);
    chart_clear(&A.ext);
    for (size_t i = 0; i < s->n_ext && i < 10; i++) {
        char *l = s->ext[i].ext[0] ? g_strdup_printf(".%s", s->ext[i].ext) : g_strdup("(none)");
        chart_tally_row(&A.ext, l, s->ext[i].t, s->root->disk);
        g_free(l);
    }
    chart_done(&A.ext);
    char *t = g_strdup_printf("%s in %s files, scanned in %.2f s", fmt_size(s->root->disk), fmt_count(s->root->files), s->secs);
    if (s->errors) {
        char *u = g_strdup_printf("%s. %s items not readable", t, fmt_count(s->errors));
        g_free(t);
        t = u;
    }
    set_status(t);
    g_free(t);
}
static gboolean job_done(gpointer p) {
    Job *j = p;
    if (j->error || atomic_load(&A.prog.cancel)) {
        set_status(j->error ? j->error : "Cancelled");
        scan_free(j->scan), findings_free(&j->f), dupes_free(&j->d);
    } else if (j->kind == JOB_SCAN) show_scan(j->scan, j->f);
    else {
        dupes_free(&A.d);
        A.d = j->d;
        refresh_dupes();
        set_status("Duplicate search complete");
    }
    set_busy(false);
    g_free(j->root), g_free(j->error), g_free(j);
    return G_SOURCE_REMOVE;
}
static gpointer job_main(gpointer p) {
    Job *j = p;
    if (j->kind == JOB_DUPES) j->d = dupes_find(A.scan, BIG_FILE, &A.prog);
    else if (!(j->scan = scan_run(j->root, j->cross, 0, &A.prog)))
        j->error = g_strdup_printf("Cannot read folder: %s", g_strerror(errno));
    else if (!atomic_load(&A.prog.cancel)) j->f = junk_run(j->scan, (u64)5 << 20, &A.prog);
    g_idle_add(job_done, j);
    return NULL;
}
static void start_job(JobKind kind, const char *root) {
    Job *j = g_new0(Job, 1);
    j->kind = kind, j->root = g_strdup(root);
    j->cross = gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(A.cross));
    atomic_store(&A.prog.files, 0), atomic_store(&A.prog.dirs, 0), atomic_store(&A.prog.bytes, 0);
    atomic_store(&A.prog.errors, 0), atomic_store(&A.prog.cancel, false);
    set_busy(true);
    g_timeout_add(100, tick, NULL);
    g_thread_unref(g_thread_new("job", job_main, j));
}
static void on_go(GtkButton *b, gpointer d) {
    (void)b, (void)d;
    if (A.busy) {
        atomic_store(&A.prog.cancel, true);
        gtk_widget_set_sensitive(A.go, FALSE);
        return;
    }
    char *root = gtk_file_chooser_get_filename(GTK_FILE_CHOOSER(A.chooser));
    start_job(JOB_SCAN, root ? root : home_dir());
    g_free(root);
}
static void on_dup_go(GtkButton *b, gpointer d) {
    (void)b, (void)d;
    if (!A.busy && A.scan) start_job(JOB_DUPES, NULL);
}

/* ---------- window ---------- */
/* NULL when gdk-pixbuf has no SVG support: the app works anyway. */
static GdkPixbuf *logo(int size) {
    return gdk_pixbuf_new_from_resource_at_scale("/ramazza/ramazza.svg", size, size, TRUE, NULL);
}
static GtkWidget *page(const char *name, const char *title, const char *icon, bool scroll) {
    GtkWidget *b = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12), *row = gtk_list_box_row_new(), *h = hbox(NULL);
    gtk_container_set_border_width(GTK_CONTAINER(b), 18);
    gtk_stack_add_named(GTK_STACK(A.stack), scroll ? scrolled(b, false) : b, name);
    gtk_box_pack_start(GTK_BOX(h), gtk_image_new_from_icon_name(icon, GTK_ICON_SIZE_MENU), FALSE, FALSE, 0);
    label(title, NULL, h, false);
    gtk_container_add(GTK_CONTAINER(row), h);
    gtk_widget_set_name(row, name);
    gtk_container_add(GTK_CONTAINER(A.nav), row);
    return b;
}
static void on_nav(GtkListBox *l, GtkListBoxRow *r, gpointer d) {
    (void)l, (void)d;
    if (r) gtk_stack_set_visible_child_name(GTK_STACK(A.stack), gtk_widget_get_name(GTK_WIDGET(r)));
}
static GtkWidget *view(GtkTreeModel *m, bool multi) {
    GtkWidget *v = gtk_tree_view_new_with_model(m);
    if (multi) gtk_tree_selection_set_mode(gtk_tree_view_get_selection(GTK_TREE_VIEW(v)), GTK_SELECTION_MULTIPLE);
    return v;
}
static void column(GtkWidget *v, const char *title, int col, int sort, double align, bool expand, bool markup) {
    GtkCellRenderer *r = gtk_cell_renderer_text_new();
    g_object_set(r, "xalign", align, "ypad", 5, "xpad", 8, NULL);
    if (expand) g_object_set(r, "ellipsize", PANGO_ELLIPSIZE_MIDDLE, NULL);
    GtkTreeViewColumn *c = gtk_tree_view_column_new_with_attributes(title, r, markup ? "markup" : "text", col, NULL);
    gtk_tree_view_column_set_expand(c, expand);
    gtk_tree_view_column_set_resizable(c, TRUE);
    gtk_tree_view_column_set_alignment(c, (float)align);
    if (sort >= 0) gtk_tree_view_column_set_sort_column_id(c, sort);
    gtk_tree_view_append_column(GTK_TREE_VIEW(v), c);
}
static void on_to_junk(GtkButton *b, gpointer d) { (void)b, (void)d, go_to("cleanup"); }

static void build_overview(void) {
    GtkWidget *p = page("overview", "Overview", "user-home-symbolic", true), *top = hbox(p), *k, *v, *o;
    gtk_box_set_spacing(GTK_BOX(top), 12);
    k = card(NULL);
    o = gtk_overlay_new();
    A.ring = gtk_drawing_area_new();
    gtk_widget_set_size_request(A.ring, 150, 150);
    g_signal_connect(A.ring, "draw", G_CALLBACK(ring_draw), NULL);
    gtk_container_add(GTK_CONTAINER(o), A.ring);
    A.ring_text = gtk_label_new("");
    gtk_label_set_justify(GTK_LABEL(A.ring_text), GTK_JUSTIFY_CENTER);
    gtk_overlay_add_overlay(GTK_OVERLAY(o), A.ring_text);
    gtk_box_pack_start(GTK_BOX(k), o, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(top), k, FALSE, FALSE, 0);

    k = card(NULL);
    v = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
    gtk_widget_set_valign(v, GTK_ALIGN_CENTER);
    label("Safe to reclaim", "dim", v, false);
    A.summary = label("Analyzing…", "big-number", v, false);
    label("Caches and leftovers that come back by themselves", "dim", v, false);
    A.to_junk = button("Review and clean", NULL, G_CALLBACK(on_to_junk), NULL);
    add_class(A.to_junk, "primary");
    gtk_widget_set_halign(A.to_junk, GTK_ALIGN_START);
    gtk_widget_set_margin_top(A.to_junk, 10);
    gtk_widget_set_sensitive(A.to_junk, FALSE);
    gtk_box_pack_start(GTK_BOX(v), A.to_junk, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(k), v, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(top), k, TRUE, TRUE, 0);

    gtk_box_pack_start(GTK_BOX(p), chart_card(&A.disks, "Disks"), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(p), chart_card(&A.mem, "Memory"), FALSE, FALSE, 0);
    k = card("System");
    A.sys = label("", "dim", k, false);
    gtk_label_set_line_wrap(GTK_LABEL(A.sys), TRUE);
    gtk_box_pack_start(GTK_BOX(p), k, FALSE, FALSE, 0);
}
static void build_junk(void) {
    GtkWidget *p = page("cleanup", "Cleanup", "edit-clear-all-symbolic", false), *h = hbox(p);
    for (int r = 0; r < 3; r++) A.chip[r] = label(RISK_LABELS[r], "chip", h, false);
    GtkWidget *none = button("None", NULL, G_CALLBACK(on_sel_none), NULL), *safe = button("Safe only", NULL, G_CALLBACK(on_sel_safe), NULL);
    gtk_box_pack_end(GTK_BOX(h), none, FALSE, FALSE, 0);
    gtk_box_pack_end(GTK_BOX(h), safe, FALSE, FALSE, 0);
    A.junk = gtk_list_store_new(J_COLS, G_TYPE_BOOLEAN, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING,
                                G_TYPE_STRING, G_TYPE_UINT64, G_TYPE_INT, G_TYPE_INT);
    GtkWidget *v = A.junk_view = view(GTK_TREE_MODEL(A.junk), false);
    GtkCellRenderer *r = gtk_cell_renderer_toggle_new();
    g_object_set(r, "xpad", 8, NULL);
    g_signal_connect(r, "toggled", G_CALLBACK(on_junk_toggle), NULL);
    gtk_tree_view_append_column(GTK_TREE_VIEW(v), gtk_tree_view_column_new_with_attributes("", r, "active", J_ON, NULL));
    column(v, "Risk", J_RISK, J_RISKN, 0, false, true);
    column(v, "Size", J_SIZE, J_BYTES, 1, false, false);
    column(v, "Item", J_TITLE, J_TITLE, 0, true, false);
    column(v, "Group", J_GROUP, J_GROUP, 0, false, false);
    column(v, "Details", J_DETAIL, -1, 0, true, false);
    gtk_tree_view_set_search_column(GTK_TREE_VIEW(v), J_TITLE);
    A.script = gtk_text_view_new();
    gtk_text_view_set_editable(GTK_TEXT_VIEW(A.script), FALSE);
    gtk_text_view_set_left_margin(GTK_TEXT_VIEW(A.script), 12);
    gtk_text_view_set_top_margin(GTK_TEXT_VIEW(A.script), 10);
    GtkWidget *pan = gtk_paned_new(GTK_ORIENTATION_VERTICAL);
    gtk_paned_pack1(GTK_PANED(pan), scrolled(v, true), TRUE, FALSE);
    gtk_paned_pack2(GTK_PANED(pan), scrolled(A.script, true), FALSE, FALSE);
    gtk_paned_set_position(GTK_PANED(pan), 350);
    gtk_box_pack_start(GTK_BOX(p), pan, TRUE, TRUE, 0);
    h = hbox(p);
    A.junk_total = label("No analysis yet", NULL, h, true);
    A.junk_act[0] = button("Copy commands", NULL, G_CALLBACK(on_copy_junk), h);
    A.junk_act[1] = button("Save script…", NULL, G_CALLBACK(on_save_script), h);
    A.junk_act[2] = button("Run in terminal", "Opens a terminal that asks once more before deleting", G_CALLBACK(on_run_junk), h);
    add_class(A.junk_act[2], "primary");
}
static void build_explore(void) {
    GtkWidget *p = page("explore", "Explore", "folder-symbolic", false), *h = hbox(p);
    A.up = button("↑ Up", "Alt+Up", G_CALLBACK(on_up), h);
    A.path = label("No analysis yet", "card-title", h, true);
    button("Open in file manager", NULL, G_CALLBACK(on_open_cur), h);
    A.map = gtk_drawing_area_new();
    gtk_widget_set_size_request(A.map, 400, 180);
    gtk_widget_set_has_tooltip(A.map, TRUE);
    gtk_widget_add_events(A.map, GDK_POINTER_MOTION_MASK | GDK_BUTTON_PRESS_MASK | GDK_LEAVE_NOTIFY_MASK);
    g_signal_connect(A.map, "draw", G_CALLBACK(map_draw), NULL);
    g_signal_connect(A.map, "motion-notify-event", G_CALLBACK(map_motion), NULL);
    g_signal_connect(A.map, "leave-notify-event", G_CALLBACK(map_leave), NULL);
    g_signal_connect(A.map, "button-press-event", G_CALLBACK(map_click), NULL);
    g_signal_connect(A.map, "query-tooltip", G_CALLBACK(map_tip), NULL);
    GtkWidget *legend = gtk_drawing_area_new(), *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_widget_set_size_request(legend, 840, 22);
    g_signal_connect(legend, "draw", G_CALLBACK(legend_draw), NULL);
    gtk_box_pack_start(GTK_BOX(box), A.map, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(box), legend, FALSE, FALSE, 0);
    A.dir = gtk_list_store_new(D_COLS, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_INT, G_TYPE_STRING, G_TYPE_STRING,
                               G_TYPE_UINT64, G_TYPE_UINT64, G_TYPE_INT64, G_TYPE_POINTER, G_TYPE_POINTER);
    GtkWidget *v = A.dir_view = view(GTK_TREE_MODEL(A.dir), false);
    GtkCellRenderer *icon = gtk_cell_renderer_pixbuf_new(), *bar = gtk_cell_renderer_progress_new();
    g_object_set(icon, "xpad", 8, NULL), g_object_set(bar, "ypad", 5, NULL);
    gtk_tree_view_append_column(GTK_TREE_VIEW(v), gtk_tree_view_column_new_with_attributes("", icon, "icon-name", D_ICON, NULL));
    column(v, "Name", D_NAME, D_NAME, 0, true, false);
    GtkTreeViewColumn *c = gtk_tree_view_column_new_with_attributes("Share", bar, "value", D_PCT, NULL);
    gtk_tree_view_column_set_min_width(c, 130);
    gtk_tree_view_append_column(GTK_TREE_VIEW(v), c);
    column(v, "Size", D_SIZE, D_BYTES, 1, false, false);
    column(v, "Files", D_FILES, D_NFILES, 1, false, false);
    column(v, "Last modified", D_AGE, D_MTIME, 1, false, false);
    gtk_tree_view_set_search_column(GTK_TREE_VIEW(v), D_NAME);
    g_signal_connect(v, "row-activated", G_CALLBACK(on_dir_open), NULL);
    g_signal_connect(v, "button-press-event", G_CALLBACK(on_row_menu), "dir");
    GtkWidget *pan = gtk_paned_new(GTK_ORIENTATION_VERTICAL);
    gtk_paned_pack1(GTK_PANED(pan), box, TRUE, FALSE);
    gtk_paned_pack2(GTK_PANED(pan), scrolled(v, true), TRUE, FALSE);
    gtk_paned_set_position(GTK_PANED(pan), 390);
    gtk_box_pack_start(GTK_BOX(p), pan, TRUE, TRUE, 0);
}
static void build_stats(void) {
    GtkWidget *p = page("stats", "Statistics", "view-list-symbolic", true), *g = gtk_grid_new();
    gtk_grid_set_column_homogeneous(GTK_GRID(g), TRUE);
    gtk_grid_set_row_spacing(GTK_GRID(g), 12), gtk_grid_set_column_spacing(GTK_GRID(g), 12);
    GtkWidget *k[] = {chart_card(&A.cat, "File types"), chart_card(&A.ext, "Largest extensions"),
                      chart_card(&A.age, "Space by last modified"), chart_card(&A.size, "Space by file size")};
    for (int i = 0; i < 4; i++) {
        gtk_widget_set_hexpand(k[i], TRUE);
        gtk_grid_attach(GTK_GRID(g), k[i], i % 2, i / 2, 1, 1);
    }
    gtk_box_pack_start(GTK_BOX(p), g, FALSE, FALSE, 0);
}
static void build_big(void) {
    static const char *const AGES[] = {"Any age", "Older than 1 month", "Older than 6 months", "Older than 1 year"};
    GtkWidget *p = page("big", "Big files", "drive-harddisk-symbolic", false), *h = hbox(p);
    A.search = gtk_search_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(A.search), "Filter by name or folder");
    gtk_box_pack_start(GTK_BOX(h), A.search, TRUE, TRUE, 0);
    A.older = gtk_combo_box_text_new();
    for (int i = 0; i < 4; i++) gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(A.older), AGES[i]);
    gtk_combo_box_set_active(GTK_COMBO_BOX(A.older), 0);
    gtk_box_pack_start(GTK_BOX(h), A.older, FALSE, FALSE, 0);
    button("Copy rm commands", "For the selected rows", G_CALLBACK(on_copy_big), h);
    A.big = gtk_list_store_new(B_COLS, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_UINT64, G_TYPE_INT64, G_TYPE_BYTES);
    A.big_filter = gtk_tree_model_filter_new(GTK_TREE_MODEL(A.big), NULL);
    gtk_tree_model_filter_set_visible_func(GTK_TREE_MODEL_FILTER(A.big_filter), big_visible, NULL, NULL);
    g_signal_connect(A.search, "search-changed", G_CALLBACK(on_filter), NULL);
    g_signal_connect(A.older, "changed", G_CALLBACK(on_filter), NULL);
    GtkWidget *v = A.big_view = view(gtk_tree_model_sort_new_with_model(A.big_filter), true);
    gtk_tree_view_set_enable_search(GTK_TREE_VIEW(v), FALSE);
    column(v, "Size", B_SIZE, B_BYTES, 1, false, false);
    column(v, "Last modified", B_AGE, B_MTIME, 1, false, false);
    column(v, "File", B_PATH, B_PATH, 0, true, false);
    g_signal_connect(v, "row-activated", G_CALLBACK(on_big_open), NULL);
    g_signal_connect(v, "button-press-event", G_CALLBACK(on_row_menu), "big");
    gtk_box_pack_start(GTK_BOX(p), scrolled(v, true), TRUE, TRUE, 0);
    label("Double-click opens the folder, right-click shows more actions", "dim", p, false);
}
static void build_dupes(void) {
    GtkWidget *p = page("dupes", "Duplicates", "edit-copy-symbolic", false), *h = hbox(p);
    A.dup_info = label("Finds identical files, 1 MiB and larger, in the analyzed folder", NULL, h, true);
    A.dup_go = button("Find duplicates", NULL, G_CALLBACK(on_dup_go), h);
    A.dup = gtk_tree_store_new(P_COLS, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_INT);
    GtkWidget *v = A.dup_view = view(GTK_TREE_MODEL(A.dup), true);
    column(v, "Group", P_TEXT, -1, 0, true, false);
    column(v, "Reclaimable", P_SIZE, -1, 1, false, false);
    gtk_box_pack_start(GTK_BOX(p), scrolled(v, true), TRUE, TRUE, 0);
    h = hbox(p);
    label("Select groups, or select none to act on all of them", "dim", h, true);
    A.dup_act[0] = button("Copy commands", NULL, G_CALLBACK(on_copy_dup), h);
    A.dup_act[1] = button("Run in terminal", "Opens a terminal that asks once more before deleting", G_CALLBACK(on_run_dup), h);
    add_class(A.dup_act[1], "primary");
    for (size_t i = 0; i < G_N_ELEMENTS(A.dup_act); i++) gtk_widget_set_sensitive(A.dup_act[i], FALSE);
}

static void on_theme(GtkButton *b, gpointer d) {
    (void)b, (void)d;
    A.dark = !A.dark;
    apply_theme();
}
static void on_about(GtkButton *b, gpointer d) {
    (void)b, (void)d;
    GdkPixbuf *pb = logo(128);
    gtk_show_about_dialog(GTK_WINDOW(A.win), "program-name", "ramazza", "version", VERSION, "logo", pb, "comments",
                          "Sweep your disk. Keep what matters.\n\nF5 analyze   Esc cancel   Alt+Up parent folder\n"
                          "Ctrl+1…6 switch page   Ctrl+F filter big files",
                          "license-type", GTK_LICENSE_GPL_3_0, "website", "https://github.com/gc10code/ramazza", NULL);
    if (pb) g_object_unref(pb);
}
static gboolean on_key(GtkWidget *w, GdkEventKey *e, gpointer d) {
    (void)w, (void)d;
    static const char *const PAGES[] = {"overview", "cleanup", "explore", "stats", "big", "dupes"};
    guint mod = e->state & gtk_accelerator_get_default_mod_mask();
    if (e->keyval == GDK_KEY_F5 && !A.busy) on_go(NULL, NULL);
    else if (e->keyval == GDK_KEY_Escape && A.busy) on_go(NULL, NULL);
    else if (e->keyval == GDK_KEY_Up && mod == GDK_MOD1_MASK) on_up(NULL, NULL);
    else if (e->keyval >= GDK_KEY_1 && e->keyval <= GDK_KEY_6 && mod == GDK_CONTROL_MASK) go_to(PAGES[e->keyval - GDK_KEY_1]);
    else if (e->keyval == GDK_KEY_f && mod == GDK_CONTROL_MASK) go_to("big"), gtk_widget_grab_focus(A.search);
    else return FALSE;
    return TRUE;
}
static GtkWidget *icon_button(const char *icon, const char *tip, GCallback cb) {
    GtkWidget *b = gtk_button_new_from_icon_name(icon, GTK_ICON_SIZE_BUTTON);
    gtk_widget_set_tooltip_text(b, tip);
    g_signal_connect(b, "clicked", cb, NULL);
    return b;
}

static void build_window(const char *root, const char *tab) {
    A.css = gtk_css_provider_new();
    apply_theme();
    gtk_style_context_add_provider_for_screen(gdk_screen_get_default(), GTK_STYLE_PROVIDER(A.css), GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
    A.win = A.offscreen ? gtk_offscreen_window_new() : gtk_window_new(GTK_WINDOW_TOPLEVEL);
    gtk_window_set_default_size(GTK_WINDOW(A.win), 1180, 780);
    gtk_window_set_title(GTK_WINDOW(A.win), "ramazza");
    GdkPixbuf *icon = logo(128);
    if (icon) gtk_window_set_icon(GTK_WINDOW(A.win), icon), g_object_unref(icon);
    g_signal_connect(A.win, "destroy", G_CALLBACK(gtk_main_quit), NULL);
    g_signal_connect(A.win, "key-press-event", G_CALLBACK(on_key), NULL);

    GtkWidget *all = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0), *hb = gtk_header_bar_new();
    gtk_header_bar_set_show_close_button(GTK_HEADER_BAR(hb), TRUE);
    gtk_header_bar_set_title(GTK_HEADER_BAR(hb), "ramazza");
    if (A.offscreen) gtk_box_pack_start(GTK_BOX(all), hb, FALSE, FALSE, 0);
    else gtk_window_set_titlebar(GTK_WINDOW(A.win), hb);
    int sf = gtk_widget_get_scale_factor(A.win);
    GdkPixbuf *pb = logo(32 * sf);
    if (pb) {
        cairo_surface_t *s = gdk_cairo_surface_create_from_pixbuf(pb, sf, NULL);
        gtk_header_bar_pack_start(GTK_HEADER_BAR(hb), gtk_image_new_from_surface(s));
        cairo_surface_destroy(s), g_object_unref(pb);
    }
    A.chooser = gtk_file_chooser_button_new("Folder to analyze", GTK_FILE_CHOOSER_ACTION_SELECT_FOLDER);
    gtk_file_chooser_set_filename(GTK_FILE_CHOOSER(A.chooser), root);
    A.cross = gtk_check_button_new_with_label("Other disks");
    gtk_widget_set_tooltip_text(A.cross, "Also enter disks mounted inside the folder");
    A.go = button("Analyze", "F5", G_CALLBACK(on_go), NULL);
    add_class(A.go, "primary");
    A.theme = icon_button("weather-clear-night-symbolic", "Dark or light theme", G_CALLBACK(on_theme));
    gtk_header_bar_pack_start(GTK_HEADER_BAR(hb), A.chooser);
    gtk_header_bar_pack_start(GTK_HEADER_BAR(hb), A.cross);
    gtk_header_bar_pack_end(GTK_HEADER_BAR(hb), icon_button("help-about-symbolic", "About ramazza", G_CALLBACK(on_about)));
    gtk_header_bar_pack_end(GTK_HEADER_BAR(hb), A.theme);
    gtk_header_bar_pack_end(GTK_HEADER_BAR(hb), A.go);

    A.stack = gtk_stack_new();
    gtk_stack_set_transition_type(GTK_STACK(A.stack), A.offscreen ? GTK_STACK_TRANSITION_TYPE_NONE : GTK_STACK_TRANSITION_TYPE_CROSSFADE);
    A.nav = gtk_list_box_new();
    gtk_widget_set_size_request(A.nav, 170, -1);
    add_class(A.nav, "sidebar-nav");
    build_overview(), build_junk(), build_explore(), build_stats(), build_big(), build_dupes();
    g_signal_connect(A.nav, "row-selected", G_CALLBACK(on_nav), NULL);
    GtkWidget *mid = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_box_pack_start(GTK_BOX(mid), A.nav, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(mid), A.stack, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(all), mid, TRUE, TRUE, 0);
    GtkWidget *foot = hbox(all);
    add_class(foot, "status");
    A.status = label("Ready", NULL, foot, true);
    A.progress = gtk_progress_bar_new();
    gtk_widget_set_size_request(A.progress, 160, -1);
    gtk_widget_set_valign(A.progress, GTK_ALIGN_CENTER);
    gtk_box_pack_start(GTK_BOX(foot), A.progress, FALSE, FALSE, 0);
    gtk_container_add(GTK_CONTAINER(A.win), all);

    refresh_overview(), refresh_script();
    gtk_widget_set_sensitive(A.up, FALSE);
    gtk_widget_show_all(A.win);
    go_to("overview"), go_to(tab);
}

static void init_gtk(int *argc, char ***argv) {
    /* English also in GTK's own dialogs, with consistent number formatting. */
    setenv("LANGUAGE", "en", 1);
    gtk_disable_setlocale();
    setlocale(LC_ALL, "");
    setlocale(LC_NUMERIC, "C");
    if (!gtk_init_check(argc, argv)) {
        fputs("ramazza-gui: no graphical display available; try the ramazza command\n", stderr);
        exit(1);
    }
}

int main(int argc, char **argv) {
    const char *root = home_dir(), *tab = "overview";
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--tab") && i + 1 < argc) tab = argv[++i];
        else if (!strcmp(argv[i], "--light")) A.dark = false;
        else if (argv[i][0] == '-') {
            fputs("Usage: ramazza-gui [--light] [--tab overview|cleanup|explore|stats|big|dupes] [DIR]\n", stderr);
            return strcmp(argv[i], "--help") && strcmp(argv[i], "-h") ? 2 : 0;
        } else root = argv[i];
    }
    init_gtk(&argc, &argv);
    char *abs = realpath(root, NULL);
    build_window(abs ? abs : home_dir(), tab);
    start_job(JOB_SCAN, abs ? abs : root);
    free(abs);
    gtk_main();
    return 0;
}
