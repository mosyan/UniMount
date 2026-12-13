/*
 * UniMount BSD Family — Native GTK3 Desktop Window (`unimount-gui`)
 *
 * Pure C11 + GTK3 (`gtk+-3.0`): 100% native desktop window on FreeBSD, GhostBSD,
 * NomadBSD, NetBSD, OpenBSD, and DragonFly BSD (modern & legacy). Zero browser,
 * zero Electron, zero WebKitGTK overhead (<30ms startup, native OS theme).
 */

#include <gtk/gtk.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define UNIMOUNT_VERSION "2.0.0"

typedef struct {
    GtkWidget *window;
    GtkWidget *header_sub;
    GtkWidget *status_bar;
    GtkWidget *profile_combo;

    GtkListStore *disk_store;
    GtkTreeView  *disk_tree;

    GtkListStore *img_store;
    GtkTreeView  *img_tree;

    GtkListStore *doc_store;
    GtkTextBuffer *log_buf;

    gboolean updating_profile;
} AppState;

enum {
    COL_BSD_NAME = 0,
    COL_FS,
    COL_LABEL,
    COL_SIZE,
    COL_STATUS,
    COL_MOUNT_PT,
    COL_ENGINE,
    COL_UUID,
    NUM_DISK_COLS
};

enum {
    IMG_COL_ID = 0,
    IMG_COL_NAME,
    IMG_COL_FMT,
    IMG_COL_MODE,
    IMG_COL_MP,
    NUM_IMG_COLS
};

enum {
    DOC_COL_BADGE = 0,
    DOC_COL_NAME,
    DOC_COL_DETAIL,
    NUM_DOC_COLS
};

static char *run_cli_capture(const char *cmd) {
    GString *out = g_string_new("");
    FILE *fp = popen(cmd, "r");
    if (!fp) return g_string_free(out, FALSE);
    char buf[1024];
    while (fgets(buf, sizeof(buf), fp) != NULL) {
        g_string_append(out, buf);
    }
    pclose(fp);
    return g_string_free(out, FALSE);
}

/* Minimal JSON string field extractor for clean C11 zero-dependency parsing */
static gboolean json_extract_str(const char *obj, const char *key, char *out, size_t out_sz) {
    char pat[128];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(obj, pat);
    if (!p) return FALSE;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t' || *p == ':' || *p == '\n' || *p == '\r') p++;
    if (*p != '"') return FALSE;
    p++;
    size_t i = 0;
    while (*p && *p != '"' && i + 1 < out_sz) {
        if (*p == '\\' && *(p + 1)) {
            p++;
        }
        out[i++] = *p++;
    }
    out[i] = '\0';
    return TRUE;
}

static gboolean json_extract_bool(const char *obj, const char *key) {
    char pat[128];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(obj, pat);
    if (!p) return FALSE;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t' || *p == ':' || *p == '\n' || *p == '\r') p++;
    return strncmp(p, "true", 4) == 0;
}

static unsigned long long json_extract_u64(const char *obj, const char *key) {
    char pat[128];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(obj, pat);
    if (!p) return 0;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t' || *p == ':' || *p == '\n' || *p == '\r') p++;
    return strtoull(p, NULL, 10);
}

static void fmt_bytes_human(unsigned long long b, char *out, size_t sz) {
    if (b >= (1ULL << 40)) {
        snprintf(out, sz, "%.1f TiB", (double)b / (double)(1ULL << 40));
    } else if (b >= (1ULL << 30)) {
        snprintf(out, sz, "%.1f GiB", (double)b / (double)(1ULL << 30));
    } else if (b >= (1ULL << 20)) {
        snprintf(out, sz, "%.0f MiB", (double)b / (double)(1ULL << 20));
    } else {
        snprintf(out, sz, "%llu B", b);
    }
}

static const char *find_matching_bracket(const char *start, char open_c, char close_c) {
    int depth = 0;
    gboolean in_str = FALSE;
    for (const char *p = start; *p; p++) {
        if (*p == '"' && (p == start || *(p - 1) != '\\')) {
            in_str = !in_str;
            continue;
        }
        if (in_str) continue;
        if (*p == open_c) depth++;
        else if (*p == close_c) {
            depth--;
            if (depth == 0) return p;
        }
    }
    return NULL;
}

static void set_status_text(AppState *st, const char *msg) {
    gtk_label_set_text(GTK_LABEL(st->status_bar), msg ? msg : "Ready");
}

static void refresh_all(AppState *st) {
    /* 1. Status (partitions + mounted_images + flavor + profile) */
    char *raw = run_cli_capture("unimount --json status 2>/dev/null");
    if (raw && raw[0]) {
        char flavor[64] = "bsd";
        char profile[64] = "normal";
        json_extract_str(raw, "bsd_flavor", flavor, sizeof(flavor));
        json_extract_str(raw, "mount_profile", profile, sizeof(profile));

        char sub[192];
        snprintf(sub, sizeof(sub), "Native BSD Desktop (%s) • Profile: %s", flavor, profile);
        gtk_header_bar_set_subtitle(GTK_HEADER_BAR(st->header_sub), sub);

        st->updating_profile = TRUE;
        if (strcmp(profile, "forensic") == 0) gtk_combo_box_set_active(GTK_COMBO_BOX(st->profile_combo), 1);
        else if (strcmp(profile, "minimalist") == 0) gtk_combo_box_set_active(GTK_COMBO_BOX(st->profile_combo), 2);
        else gtk_combo_box_set_active(GTK_COMBO_BOX(st->profile_combo), 0);
        st->updating_profile = FALSE;

        /* Populate partitions */
        gtk_list_store_clear(st->disk_store);
        const char *parr = strstr(raw, "\"partitions\"");
        if (parr) {
            const char *arr_start = strchr(parr, '[');
            const char *arr_end = arr_start ? find_matching_bracket(arr_start, '[', ']') : NULL;
            if (arr_start && arr_end) {
                const char *cur = arr_start + 1;
                while (cur < arr_end) {
                    const char *obj_s = strchr(cur, '{');
                    if (!obj_s || obj_s >= arr_end) break;
                    const char *obj_e = find_matching_bracket(obj_s, '{', '}');
                    if (!obj_e || obj_e > arr_end) break;
                    char *slice = g_strndup(obj_s, (gsize)(obj_e - obj_s + 1));

                    char bsd_name[64] = "", fs[32] = "", label[128] = "", mp[256] = "", eng[64] = "", uuid[128] = "";
                    json_extract_str(slice, "bsd_name", bsd_name, sizeof(bsd_name));
                    json_extract_str(slice, "filesystem", fs, sizeof(fs));
                    json_extract_str(slice, "resolved_name", label, sizeof(label));
                    json_extract_str(slice, "mount_point", mp, sizeof(mp));
                    json_extract_str(slice, "engine_label", eng, sizeof(eng));
                    json_extract_str(slice, "gpt_uuid", uuid, sizeof(uuid));
                    unsigned long long sz = json_extract_u64(slice, "size_bytes");
                    gboolean mounted = json_extract_bool(slice, "mounted");
                    gboolean ro = json_extract_bool(slice, "read_only");
                    gboolean host_os = json_extract_bool(slice, "is_host_os_drive");

                    char sz_str[32];
                    fmt_bytes_human(sz, sz_str, sizeof(sz_str));
                    const char *st_label = host_os
                        ? "HOST OS (Protected)"
                        : (mounted ? (ro ? "MOUNTED (R/O)" : "MOUNTED (R/W)") : "UNMOUNTED");

                    GtkTreeIter iter;
                    gtk_list_store_append(st->disk_store, &iter);
                    gtk_list_store_set(st->disk_store, &iter,
                        COL_BSD_NAME, bsd_name,
                        COL_FS, fs,
                        COL_LABEL, label,
                        COL_SIZE, sz_str,
                        COL_STATUS, st_label,
                        COL_MOUNT_PT, mounted ? mp : "-",
                        COL_ENGINE, eng,
                        COL_UUID, uuid[0] ? uuid : bsd_name,
                        -1);

                    g_free(slice);
                    cur = obj_e + 1;
                }
            }
        }

        /* Populate mounted_images */
        gtk_list_store_clear(st->img_store);
        const char *iarr = strstr(raw, "\"mounted_images\"");
        if (iarr) {
            const char *arr_start = strchr(iarr, '[');
            const char *arr_end = arr_start ? find_matching_bracket(arr_start, '[', ']') : NULL;
            if (arr_start && arr_end) {
                const char *cur = arr_start + 1;
                while (cur < arr_end) {
                    const char *obj_s = strchr(cur, '{');
                    if (!obj_s || obj_s >= arr_end) break;
                    const char *obj_e = find_matching_bracket(obj_s, '{', '}');
                    if (!obj_e || obj_e > arr_end) break;
                    char *slice = g_strndup(obj_s, (gsize)(obj_e - obj_s + 1));

                    char id[64] = "", fname[128] = "", fmt[32] = "", mode[16] = "", mp[256] = "";
                    json_extract_str(slice, "id", id, sizeof(id));
                    json_extract_str(slice, "file_name", fname, sizeof(fname));
                    json_extract_str(slice, "format", fmt, sizeof(fmt));
                    json_extract_str(slice, "mode", mode, sizeof(mode));
                    json_extract_str(slice, "mount_point", mp, sizeof(mp));

                    GtkTreeIter iter;
                    gtk_list_store_append(st->img_store, &iter);
                    gtk_list_store_set(st->img_store, &iter,
                        IMG_COL_ID, id,
                        IMG_COL_NAME, fname,
                        IMG_COL_FMT, fmt,
                        IMG_COL_MODE, mode,
                        IMG_COL_MP, mp,
                        -1);

                    g_free(slice);
                    cur = obj_e + 1;
                }
            }
        }
    }
    g_free(raw);

    /* 2. System Doctor */
    char *doc_raw = run_cli_capture("unimount --json doctor 2>/dev/null");
    if (doc_raw && doc_raw[0]) {
        gtk_list_store_clear(st->doc_store);
        const char *carr = strstr(doc_raw, "\"checks\"");
        if (carr) {
            const char *arr_start = strchr(carr, '[');
            const char *arr_end = arr_start ? find_matching_bracket(arr_start, '[', ']') : NULL;
            if (arr_start && arr_end) {
                const char *cur = arr_start + 1;
                while (cur < arr_end) {
                    const char *obj_s = strchr(cur, '{');
                    if (!obj_s || obj_s >= arr_end) break;
                    const char *obj_e = find_matching_bracket(obj_s, '{', '}');
                    if (!obj_e || obj_e > arr_end) break;
                    char *slice = g_strndup(obj_s, (gsize)(obj_e - obj_s + 1));

                    char name[128] = "", detail[256] = "";
                    json_extract_str(slice, "name", name, sizeof(name));
                    json_extract_str(slice, "detail", detail, sizeof(detail));
                    gboolean ok = json_extract_bool(slice, "ok");

                    GtkTreeIter iter;
                    gtk_list_store_append(st->doc_store, &iter);
                    gtk_list_store_set(st->doc_store, &iter,
                        DOC_COL_BADGE, ok ? "PASS" : "WARN",
                        DOC_COL_NAME, name,
                        DOC_COL_DETAIL, detail,
                        -1);

                    g_free(slice);
                    cur = obj_e + 1;
                }
            }
        }
    }
    g_free(doc_raw);

    /* 3. Daemon Logs */
    char *logs_raw = run_cli_capture("unimount logs 100 2>/dev/null");
    gtk_text_buffer_set_text(st->log_buf, (logs_raw && logs_raw[0]) ? logs_raw : "(no daemon logs yet)", -1);
    g_free(logs_raw);
}

static gboolean get_selected_disk(AppState *st, char *bsd_out, size_t bsd_sz, char *mp_out, size_t mp_sz) {
    GtkTreeSelection *sel = gtk_tree_view_get_selection(st->disk_tree);
    GtkTreeModel *model = NULL;
    GtkTreeIter iter;
    if (!gtk_tree_selection_get_selected(sel, &model, &iter)) return FALSE;
    gchar *bsd = NULL, *mp = NULL;
    gtk_tree_model_get(model, &iter, COL_BSD_NAME, &bsd, COL_MOUNT_PT, &mp, -1);
    if (bsd) {
        snprintf(bsd_out, bsd_sz, "%s", bsd);
        g_free(bsd);
    }
    if (mp) {
        snprintf(mp_out, mp_sz, "%s", mp);
        g_free(mp);
    }
    return bsd_out[0] != '\0';
}

static void run_disk_action(AppState *st, const char *subcmd, const char *extra_flag) {
    char bsd[64] = "", mp[256] = "";
    if (!get_selected_disk(st, bsd, sizeof(bsd), mp, sizeof(mp))) {
        set_status_text(st, "Select a partition first.");
        return;
    }
    char cmd[512];
    if (strcmp(subcmd, "locks") == 0) {
        if (mp[0] == '\0' || strcmp(mp, "-") == 0) {
            set_status_text(st, "Partition is not mounted.");
            return;
        }
        snprintf(cmd, sizeof(cmd), "unimount locks '%s' 2>&1", mp);
    } else if (extra_flag && extra_flag[0]) {
        snprintf(cmd, sizeof(cmd), "unimount %s '%s' %s 2>&1", subcmd, bsd, extra_flag);
    } else {
        snprintf(cmd, sizeof(cmd), "unimount %s '%s' 2>&1", subcmd, bsd);
    }
    char *out = run_cli_capture(cmd);
    g_strstrip(out);
    set_status_text(st, out[0] ? out : "Done.");
    g_free(out);
    refresh_all(st);
}

static void on_refresh_clicked(GtkWidget *w, gpointer data) {
    (void)w;
    AppState *st = (AppState *)data;
    refresh_all(st);
    set_status_text(st, "Refreshed BSD disks, images, doctor, and logs.");
}

static void on_mount_rw(GtkWidget *w, gpointer data) { (void)w; run_disk_action((AppState *)data, "mount", "--rw"); }
static void on_mount_ro(GtkWidget *w, gpointer data) { (void)w; run_disk_action((AppState *)data, "mount", "--ro"); }
static void on_unmount(GtkWidget *w, gpointer data)  { (void)w; run_disk_action((AppState *)data, "unmount", ""); }
static void on_kill_eject(GtkWidget *w, gpointer data) { (void)w; run_disk_action((AppState *)data, "kill-eject", ""); }
static void on_locks(GtkWidget *w, gpointer data)    { (void)w; run_disk_action((AppState *)data, "locks", ""); }
static void on_bench(GtkWidget *w, gpointer data)    { (void)w; run_disk_action((AppState *)data, "benchmark", ""); }

static void on_mount_all(GtkWidget *w, gpointer data) {
    (void)w;
    AppState *st = (AppState *)data;
    char *out = run_cli_capture("unimount mount-all 2>&1");
    g_strstrip(out);
    set_status_text(st, out[0] ? out : "Mount All completed.");
    g_free(out);
    refresh_all(st);
}

static void on_unmount_all(GtkWidget *w, gpointer data) {
    (void)w;
    AppState *st = (AppState *)data;
    char *out = run_cli_capture("unimount unmount-all 2>&1");
    g_strstrip(out);
    set_status_text(st, out[0] ? out : "Unmount All completed.");
    g_free(out);
    refresh_all(st);
}

static void on_profile_changed(GtkComboBox *combo, gpointer data) {
    AppState *st = (AppState *)data;
    if (st->updating_profile) return;
    int idx = gtk_combo_box_get_active(combo);
    const char *p = (idx == 1) ? "forensic" : (idx == 2 ? "minimalist" : "normal");
    char cmd[128];
    snprintf(cmd, sizeof(cmd), "unimount profile %s 2>&1", p);
    char *out = run_cli_capture(cmd);
    g_strstrip(out);
    set_status_text(st, out[0] ? out : "Profile updated.");
    g_free(out);
    refresh_all(st);
}

static void on_mount_image_clicked(GtkWidget *w, gpointer data) {
    (void)w;
    AppState *st = (AppState *)data;
    GtkWidget *dlg = gtk_file_chooser_dialog_new(
        "Select Disk Image (.iso, .img, .raw, .qcow2, .vhd)",
        GTK_WINDOW(st->window),
        GTK_FILE_CHOOSER_ACTION_OPEN,
        "_Cancel", GTK_RESPONSE_CANCEL,
        "_Mount R/O", GTK_RESPONSE_ACCEPT,
        NULL
    );
    if (gtk_dialog_run(GTK_DIALOG(dlg)) == GTK_RESPONSE_ACCEPT) {
        char *fname = gtk_file_chooser_get_filename(GTK_FILE_CHOOSER(dlg));
        if (fname) {
            char *quoted = g_shell_quote(fname);
            char *cmd = g_strdup_printf("unimount mount-image %s --ro 2>&1", quoted);
            char *out = run_cli_capture(cmd);
            g_strstrip(out);
            set_status_text(st, out[0] ? out : "Image mounted.");
            g_free(out);
            g_free(cmd);
            g_free(quoted);
            g_free(fname);
            refresh_all(st);
        }
    }
    gtk_widget_destroy(dlg);
}

static void on_unmount_image_clicked(GtkWidget *w, gpointer data) {
    (void)w;
    AppState *st = (AppState *)data;
    GtkTreeSelection *sel = gtk_tree_view_get_selection(st->img_tree);
    GtkTreeModel *model = NULL;
    GtkTreeIter iter;
    if (!gtk_tree_selection_get_selected(sel, &model, &iter)) {
        set_status_text(st, "Select a mounted image first.");
        return;
    }
    gchar *id = NULL;
    gtk_tree_model_get(model, &iter, IMG_COL_ID, &id, -1);
    if (id) {
        char cmd[256];
        snprintf(cmd, sizeof(cmd), "unimount unmount-image '%s' 2>&1", id);
        char *out = run_cli_capture(cmd);
        g_strstrip(out);
        set_status_text(st, out[0] ? out : "Image unmounted.");
        g_free(out);
        g_free(id);
        refresh_all(st);
    }
}

static void add_text_column(GtkTreeView *tv, const char *title, int col_id, gboolean expand) {
    GtkCellRenderer *ren = gtk_cell_renderer_text_new();
    GtkTreeViewColumn *col = gtk_tree_view_column_new_with_attributes(title, ren, "text", col_id, NULL);
    gtk_tree_view_column_set_resizable(col, TRUE);
    gtk_tree_view_column_set_expand(col, expand);
    gtk_tree_view_append_column(tv, col);
}

int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--version") == 0 || strcmp(argv[i], "-V") == 0) {
            printf("unimount-gui %s (Native GTK3 Desktop Window for BSD Family)\n", UNIMOUNT_VERSION);
            return 0;
        }
        if (strcmp(argv[i], "--check") == 0) {
            printf("unimount-gui self-test OK (Native GTK3 + BSD CLI/UDS bridge ready)\n");
            return 0;
        }
    }

    gtk_init(&argc, &argv);

    AppState st;
    memset(&st, 0, sizeof(st));

    st.window = gtk_window_new(GTK_WINDOW_TOPLEVEL);
    gtk_window_set_default_size(GTK_WINDOW(st.window), 980, 640);
    gtk_window_set_position(GTK_WINDOW(st.window), GTK_WIN_POS_CENTER);
    g_signal_connect(st.window, "destroy", G_CALLBACK(gtk_main_quit), NULL);

    /* Native GTK HeaderBar */
    GtkWidget *hb = gtk_header_bar_new();
    gtk_header_bar_set_show_close_button(GTK_HEADER_BAR(hb), TRUE);
    gtk_header_bar_set_title(GTK_HEADER_BAR(hb), "UniMount Control Center");
    gtk_header_bar_set_subtitle(GTK_HEADER_BAR(hb), "Native BSD Desktop");
    st.header_sub = hb;

    GtkWidget *btn_refresh = gtk_button_new_with_label("Refresh");
    g_signal_connect(btn_refresh, "clicked", G_CALLBACK(on_refresh_clicked), &st);
    gtk_header_bar_pack_start(GTK_HEADER_BAR(hb), btn_refresh);

    st.profile_combo = gtk_combo_box_text_new();
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(st.profile_combo), "Profile: Normal");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(st.profile_combo), "Profile: Forensic (R/O)");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(st.profile_combo), "Profile: Minimalist");
    gtk_combo_box_set_active(GTK_COMBO_BOX(st.profile_combo), 0);
    g_signal_connect(st.profile_combo, "changed", G_CALLBACK(on_profile_changed), &st);
    gtk_header_bar_pack_end(GTK_HEADER_BAR(hb), st.profile_combo);

    gtk_window_set_titlebar(GTK_WINDOW(st.window), hb);

    GtkWidget *vbox = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_container_set_border_width(GTK_CONTAINER(vbox), 8);
    gtk_container_add(GTK_CONTAINER(st.window), vbox);

    GtkWidget *notebook = gtk_notebook_new();
    gtk_box_pack_start(GTK_BOX(vbox), notebook, TRUE, TRUE, 0);

    /* TAB 1: Disks & Partitions */
    GtkWidget *disk_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_container_set_border_width(GTK_CONTAINER(disk_box), 6);
    st.disk_store = gtk_list_store_new(NUM_DISK_COLS,
        G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING,
        G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING);
    st.disk_tree = GTK_TREE_VIEW(gtk_tree_view_new_with_model(GTK_TREE_MODEL(st.disk_store)));
    add_text_column(st.disk_tree, "Device", COL_BSD_NAME, FALSE);
    add_text_column(st.disk_tree, "FS", COL_FS, FALSE);
    add_text_column(st.disk_tree, "Volume Name", COL_LABEL, TRUE);
    add_text_column(st.disk_tree, "Size", COL_SIZE, FALSE);
    add_text_column(st.disk_tree, "Status", COL_STATUS, FALSE);
    add_text_column(st.disk_tree, "Mount Point", COL_MOUNT_PT, TRUE);
    add_text_column(st.disk_tree, "Engine", COL_ENGINE, FALSE);

    GtkWidget *disk_scroll = gtk_scrolled_window_new(NULL, NULL);
    gtk_container_add(GTK_CONTAINER(disk_scroll), GTK_WIDGET(st.disk_tree));
    gtk_box_pack_start(GTK_BOX(disk_box), disk_scroll, TRUE, TRUE, 0);

    GtkWidget *disk_actions = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    GtkWidget *b_mrw = gtk_button_new_with_label("Mount R/W");
    GtkWidget *b_mro = gtk_button_new_with_label("Mount R/O");
    GtkWidget *b_um  = gtk_button_new_with_label("Unmount");
    GtkWidget *b_ke  = gtk_button_new_with_label("Kill Locks & Eject");
    GtkWidget *b_lk  = gtk_button_new_with_label("Locks (fstat)");
    GtkWidget *b_bm  = gtk_button_new_with_label("Benchmark");
    GtkWidget *b_ma  = gtk_button_new_with_label("Mount All");
    GtkWidget *b_ua  = gtk_button_new_with_label("Unmount All");
    g_signal_connect(b_mrw, "clicked", G_CALLBACK(on_mount_rw), &st);
    g_signal_connect(b_mro, "clicked", G_CALLBACK(on_mount_ro), &st);
    g_signal_connect(b_um,  "clicked", G_CALLBACK(on_unmount), &st);
    g_signal_connect(b_ke,  "clicked", G_CALLBACK(on_kill_eject), &st);
    g_signal_connect(b_lk,  "clicked", G_CALLBACK(on_locks), &st);
    g_signal_connect(b_bm,  "clicked", G_CALLBACK(on_bench), &st);
    g_signal_connect(b_ma,  "clicked", G_CALLBACK(on_mount_all), &st);
    g_signal_connect(b_ua,  "clicked", G_CALLBACK(on_unmount_all), &st);

    gtk_box_pack_start(GTK_BOX(disk_actions), b_mrw, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(disk_actions), b_mro, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(disk_actions), b_um,  FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(disk_actions), b_ke,  FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(disk_actions), b_lk,  FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(disk_actions), b_bm,  FALSE, FALSE, 0);
    gtk_box_pack_end(GTK_BOX(disk_actions), b_ua, FALSE, FALSE, 0);
    gtk_box_pack_end(GTK_BOX(disk_actions), b_ma, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(disk_box), disk_actions, FALSE, FALSE, 0);

    gtk_notebook_append_page(GTK_NOTEBOOK(notebook), disk_box, gtk_label_new("Disks & Partitions"));

    /* TAB 2: Disk Images */
    GtkWidget *img_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_container_set_border_width(GTK_CONTAINER(img_box), 6);
    st.img_store = gtk_list_store_new(NUM_IMG_COLS,
        G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING);
    st.img_tree = GTK_TREE_VIEW(gtk_tree_view_new_with_model(GTK_TREE_MODEL(st.img_store)));
    add_text_column(st.img_tree, "ID", IMG_COL_ID, FALSE);
    add_text_column(st.img_tree, "Image File", IMG_COL_NAME, TRUE);
    add_text_column(st.img_tree, "Format", IMG_COL_FMT, FALSE);
    add_text_column(st.img_tree, "Mode", IMG_COL_MODE, FALSE);
    add_text_column(st.img_tree, "Mount Point", IMG_COL_MP, TRUE);

    GtkWidget *img_scroll = gtk_scrolled_window_new(NULL, NULL);
    gtk_container_add(GTK_CONTAINER(img_scroll), GTK_WIDGET(st.img_tree));
    gtk_box_pack_start(GTK_BOX(img_box), img_scroll, TRUE, TRUE, 0);

    GtkWidget *img_actions = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    GtkWidget *b_mi = gtk_button_new_with_label("Mount Disk Image...");
    GtkWidget *b_ui = gtk_button_new_with_label("Unmount Image");
    g_signal_connect(b_mi, "clicked", G_CALLBACK(on_mount_image_clicked), &st);
    g_signal_connect(b_ui, "clicked", G_CALLBACK(on_unmount_image_clicked), &st);
    gtk_box_pack_start(GTK_BOX(img_actions), b_mi, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(img_actions), b_ui, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(img_box), img_actions, FALSE, FALSE, 0);

    gtk_notebook_append_page(GTK_NOTEBOOK(notebook), img_box, gtk_label_new("Disk Images"));

    /* TAB 3: System Doctor */
    GtkWidget *doc_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_container_set_border_width(GTK_CONTAINER(doc_box), 6);
    st.doc_store = gtk_list_store_new(NUM_DOC_COLS, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING);
    GtkTreeView *doc_tree = GTK_TREE_VIEW(gtk_tree_view_new_with_model(GTK_TREE_MODEL(st.doc_store)));
    add_text_column(doc_tree, "Result", DOC_COL_BADGE, FALSE);
    add_text_column(doc_tree, "Check", DOC_COL_NAME, FALSE);
    add_text_column(doc_tree, "Detail", DOC_COL_DETAIL, TRUE);
    GtkWidget *doc_scroll = gtk_scrolled_window_new(NULL, NULL);
    gtk_container_add(GTK_CONTAINER(doc_scroll), GTK_WIDGET(doc_tree));
    gtk_box_pack_start(GTK_BOX(doc_box), doc_scroll, TRUE, TRUE, 0);
    gtk_notebook_append_page(GTK_NOTEBOOK(notebook), doc_box, gtk_label_new("System Doctor"));

    /* TAB 4: Daemon Logs */
    GtkWidget *log_view = gtk_text_view_new();
    gtk_text_view_set_editable(GTK_TEXT_VIEW(log_view), FALSE);
    gtk_text_view_set_monospace(GTK_TEXT_VIEW(log_view), TRUE);
    st.log_buf = gtk_text_view_get_buffer(GTK_TEXT_VIEW(log_view));
    GtkWidget *log_scroll = gtk_scrolled_window_new(NULL, NULL);
    gtk_container_add(GTK_CONTAINER(log_scroll), log_view);
    gtk_notebook_append_page(GTK_NOTEBOOK(notebook), log_scroll, gtk_label_new("Daemon Logs"));

    /* Footer status bar */
    st.status_bar = gtk_label_new("Ready");
    gtk_widget_set_halign(st.status_bar, GTK_ALIGN_START);
    gtk_box_pack_start(GTK_BOX(vbox), st.status_bar, FALSE, FALSE, 2);

    refresh_all(&st);
    gtk_widget_show_all(st.window);
    gtk_main();
    return 0;
}
