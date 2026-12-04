// =============================================================================
// UniMount Classic / Legacy Native Win32 GUI + System Tray (`UniMount.exe`)
// Runs directly on Windows XP SP3, Vista, Windows 7, 8, 8.1, 10, 11 (x86 & x64)
// Zero WebView2, Zero .NET, Zero Electron — Pure Win32 (`comctl32` + `shell32`)!
// Full 5-Tab Control Center + Native System Tray + Drag & Drop (`WM_DROPFILES`).
// =============================================================================

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0501
#endif

#include "../core/ipc_client.h"
#include "../core/json_util.h"
#include "../core/unimount_core.h"

#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>
#include <shellapi.h>
#include <cstdio>
#include <sstream>
#include <string>
#include <vector>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "comdlg32.lib")
#pragma comment(lib, "shell32.lib")

static inline std::string gui_call_api(const std::string& action, const std::string& payload) {
    return unimount::ipc::call_daemon_or_local(action, payload);
}

#define WM_TRAYICON       (WM_APP + 1)
#define ID_TRAY_ICON      1001
#define ID_TAB_CTRL       2001
#define ID_LIST_DISKS     2002
#define ID_BTN_MOUNT_RW   2003
#define ID_BTN_MOUNT_RO   2004
#define ID_BTN_UNMOUNT    2005
#define ID_BTN_WB_TOGGLE  2006
#define ID_BTN_OPEN_EXP   2007
#define ID_BTN_BENCH      2008
#define ID_BTN_REFRESH    2009
#define ID_BTN_MOUNT_ALL  2010
#define ID_BTN_UNM_ALL    2011
#define ID_COMBO_PROFILE  2012

#define ID_EDIT_IMG_PATH  2101
#define ID_BTN_BROWSE_IMG 2102
#define ID_BTN_MOUNT_IMG  2103
#define ID_BTN_INSPECT_IMG 2104
#define ID_LIST_MOUNTED_IMG 2105
#define ID_BTN_UNM_IMG    2106

#define ID_EDIT_ENGINES   2201
#define ID_CHK_BOOT_MNT   2251
#define ID_CHK_SHUT_UNM   2252
#define ID_CHK_ANTI_JUNK  2253
#define ID_BTN_SAVE_GUARD 2254
#define ID_EDIT_LOGS      2301
#define ID_BTN_DEBUG_ZIP  2302

#define IDM_TRAY_OPEN     3001
#define IDM_TRAY_PROF_NOR 3002
#define IDM_TRAY_PROF_FOR 3003
#define IDM_TRAY_PROF_MIN 3004
#define IDM_TRAY_MNT_ALL  3005
#define IDM_TRAY_UNM_ALL  3006
#define IDM_TRAY_EXPLORER 3007
#define IDM_TRAY_DEBUG    3008
#define IDM_TRAY_ABOUT    3009
#define IDM_TRAY_QUIT     3010

static HWND g_hwnd = nullptr;
static HWND g_tab = nullptr;
static HWND g_list_disks = nullptr;
static HWND g_combo_prof = nullptr;
static HWND g_edit_img = nullptr;
static HWND g_list_img = nullptr;
static HWND g_edit_engines = nullptr;
static HWND g_chk_boot = nullptr;
static HWND g_chk_shut = nullptr;
static HWND g_chk_junk = nullptr;
static HWND g_edit_logs = nullptr;
static std::vector<HWND> g_tab0_ctrls, g_tab1_ctrls, g_tab2_ctrls, g_tab3_ctrls, g_tab4_ctrls;
static std::vector<unimount::PartitionInfo> g_parts;
static std::vector<unimount::PartitionInfo> g_visible_parts;
static NOTIFYICONDATAA g_nid{};
static HFONT g_font = nullptr;

static void show_tab(int idx) {
    auto set_vis = [](const std::vector<HWND>& ctrls, bool vis) {
        for (HWND h : ctrls) ShowWindow(h, vis ? SW_SHOW : SW_HIDE);
    };
    set_vis(g_tab0_ctrls, idx == 0);
    set_vis(g_tab1_ctrls, idx == 1);
    set_vis(g_tab2_ctrls, idx == 2);
    set_vis(g_tab3_ctrls, idx == 3);
    set_vis(g_tab4_ctrls, idx == 4);
}

static std::string fmt_gb(uint64_t bytes) {
    char b[32];
    double gb = static_cast<double>(bytes) / (1024.0 * 1024.0 * 1024.0);
    if (gb >= 1.0) std::snprintf(b, sizeof(b), "%.1f GB", gb);
    else std::snprintf(b, sizeof(b), "%.0f MB", static_cast<double>(bytes) / (1024.0 * 1024.0));
    return b;
}

static void refresh_ui_data() {
    g_parts = unimount::scan_partitions(true);
    auto cfg = unimount::load_config();

    ListView_DeleteAllItems(g_list_disks);
    g_visible_parts.clear();
    int row = 0;
    for (const auto& p : g_parts) {
        if (p.rule.ignored) continue;
        if (cfg.global_settings.mount_profile == "minimalist" && p.is_system_partition) continue;
        g_visible_parts.push_back(p);

        LVITEMA item{};
        item.mask = LVIF_TEXT;
        item.iItem = row;
        item.pszText = const_cast<LPSTR>(p.bsd_name.c_str());
        ListView_InsertItem(g_list_disks, &item);

        std::string st = p.is_host_os_drive
                             ? "Active System OS (Protected)"
                             : (p.mounted ? (p.read_write ? "Mounted R/W" : "Mounted R/O") : "Unmounted");
        std::string wb = p.is_host_os_drive
                             ? "PROTECTED"
                             : (p.rule.write_blocker ? "STRICT R/O" : "OFF");
        std::string cap = fmt_gb(p.size_bytes);

        ListView_SetItemText(g_list_disks, row, 1, const_cast<LPSTR>(p.resolved_name.c_str()));
        ListView_SetItemText(g_list_disks, row, 2, const_cast<LPSTR>(p.filesystem.c_str()));
        ListView_SetItemText(g_list_disks, row, 3, const_cast<LPSTR>(st.c_str()));
        ListView_SetItemText(g_list_disks, row, 4, const_cast<LPSTR>(wb.c_str()));
        ListView_SetItemText(g_list_disks, row, 5, const_cast<LPSTR>(cap.c_str()));
        ListView_SetItemText(g_list_disks, row, 6, const_cast<LPSTR>(p.mounted ? p.mount_point.c_str() : "-"));
        ++row;
    }

    int prof_idx = (cfg.global_settings.mount_profile == "forensic") ? 1
                 : (cfg.global_settings.mount_profile == "minimalist" ? 2 : 0);
    SendMessageA(g_combo_prof, CB_SETCURSEL, static_cast<WPARAM>(prof_idx), 0);

    // Mounted images list
    ListView_DeleteAllItems(g_list_img);
    auto imgs = unimount::load_mounted_images();
    for (size_t i = 0; i < imgs.size(); ++i) {
        LVITEMA it{};
        it.mask = LVIF_TEXT;
        it.iItem = static_cast<int>(i);
        it.pszText = const_cast<LPSTR>(imgs[i].id.c_str());
        ListView_InsertItem(g_list_img, &it);
        ListView_SetItemText(g_list_img, static_cast<int>(i), 1, const_cast<LPSTR>(imgs[i].file_name.c_str()));
        ListView_SetItemText(g_list_img, static_cast<int>(i), 2, const_cast<LPSTR>(imgs[i].format.c_str()));
        ListView_SetItemText(g_list_img, static_cast<int>(i), 3, const_cast<LPSTR>(imgs[i].engine.c_str()));
        ListView_SetItemText(g_list_img, static_cast<int>(i), 4, const_cast<LPSTR>(imgs[i].mount_point.c_str()));
    }

    // Guard & Rules tab checkboxes
    if (g_chk_boot) SendMessageA(g_chk_boot, BM_SETCHECK, cfg.global_settings.auto_mount_on_boot ? BST_CHECKED : BST_UNCHECKED, 0);
    if (g_chk_shut) SendMessageA(g_chk_shut, BM_SETCHECK, cfg.global_settings.safe_unmount_on_shutdown ? BST_CHECKED : BST_UNCHECKED, 0);
    if (g_chk_junk) SendMessageA(g_chk_junk, BM_SETCHECK, cfg.global_settings.anti_junk ? BST_CHECKED : BST_UNCHECKED, 0);

    // Engines text
    std::string eng_txt = "UniMount Classic / Legacy Edition (Strict Non-WSL)\r\n"
                          "OS Detected: " + unimount::get_windows_version_label() + "\r\n"
                          "Administrator / SYSTEM: " + std::string(unimount::is_process_elevated() ? "YES" : "NO (Run as Admin for raw disk access)") + "\r\n\r\n"
                          "=== Engines JSON ===\r\n" + unimount::detect_engines_json() + "\r\n\r\n"
                          "=== Image Engines ===\r\n" + unimount::detect_image_engines_json();
    SetWindowTextA(g_edit_engines, eng_txt.c_str());

    // Audit Logs
    std::ostringstream log_ss;
    for (const auto& l : unimount::read_recent_logs(100)) {
        log_ss << l << "\r\n";
    }
    std::string log_str = log_ss.str();
    if (log_str.empty()) log_str = "No logs recorded yet.";
    SetWindowTextA(g_edit_logs, log_str.c_str());
}

static bool get_selected_partition(unimount::PartitionInfo& out) {
    int sel = ListView_GetNextItem(g_list_disks, -1, LVNI_SELECTED);
    if (sel < 0 || static_cast<size_t>(sel) >= g_visible_parts.size()) {
        MessageBoxA(g_hwnd, "Select a partition row first.", "UniMount", MB_OK | MB_ICONINFORMATION);
        return false;
    }
    out = g_visible_parts[static_cast<size_t>(sel)];
    return true;
}

static void show_tray_menu(HWND hwnd) {
    HMENU menu = CreatePopupMenu();
    HMENU prof_sub = CreatePopupMenu();
    std::string cur_prof = unimount::load_config().global_settings.mount_profile;

    AppendMenuA(prof_sub, MF_STRING | (cur_prof == "normal" ? MF_CHECKED : 0), IDM_TRAY_PROF_NOR, "Normal Mode (Auto-Mount RW)");
    AppendMenuA(prof_sub, MF_STRING | (cur_prof == "forensic" ? MF_CHECKED : 0), IDM_TRAY_PROF_FOR, "Forensic / Safe Mode (Strict R/O)");
    AppendMenuA(prof_sub, MF_STRING | (cur_prof == "minimalist" ? MF_CHECKED : 0), IDM_TRAY_PROF_MIN, "Minimalist Mode (Hide System Slices)");

    AppendMenuA(menu, MF_STRING, IDM_TRAY_OPEN, "Open UniMount Control Center");
    AppendMenuA(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuA(menu, MF_POPUP, reinterpret_cast<UINT_PTR>(prof_sub), "Mount Profiles");
    AppendMenuA(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuA(menu, MF_STRING, IDM_TRAY_MNT_ALL, "Mount All Partitions (R/W)");
    AppendMenuA(menu, MF_STRING, IDM_TRAY_UNM_ALL, "Safe Unmount All (Flush & Dismount)");
    AppendMenuA(menu, MF_STRING, IDM_TRAY_EXPLORER, "Open My Computer / This PC");
    AppendMenuA(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuA(menu, MF_STRING, IDM_TRAY_DEBUG, "Export Debug Report");
    AppendMenuA(menu, MF_STRING, IDM_TRAY_ABOUT, "About UniMount Classic");
    AppendMenuA(menu, MF_STRING, IDM_TRAY_QUIT, "Quit UI (Service Keeps Guarding)");

    POINT pt{};
    GetCursorPos(&pt);
    SetForegroundWindow(hwnd);
    TrackPopupMenu(menu, TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd, nullptr);
    DestroyMenu(menu);
}

static LRESULT CALLBACK wnd_proc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_CREATE: {
        g_font = CreateFontA(-13, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                             DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                             CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, "Tahoma");

        g_tab = CreateWindowExA(0, WC_TABCONTROLA, "", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS,
                                10, 10, 920, 560, hwnd, reinterpret_cast<HMENU>(ID_TAB_CTRL), nullptr, nullptr);
        SendMessageA(g_tab, WM_SETFONT, reinterpret_cast<WPARAM>(g_font), TRUE);

        const char* tab_names[] = {
            "Disks & Partitions", "Images & Archives", "Auto-Mount & Rules",
            "Engines & Drivers", "Safety Guard & Logs"
        };
        for (int i = 0; i < 5; ++i) {
            TCITEMA tie{};
            tie.mask = TCIF_TEXT;
            tie.pszText = const_cast<LPSTR>(tab_names[i]);
            TabCtrl_InsertItem(g_tab, i, &tie);
        }

        // TAB 0: Disks & Partitions
        g_combo_prof = CreateWindowExA(0, "COMBOBOX", "", WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST,
                                       22, 46, 250, 120, hwnd, reinterpret_cast<HMENU>(ID_COMBO_PROFILE), nullptr, nullptr);
        SendMessageA(g_combo_prof, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>("Profile: Normal Mode (R/W)"));
        SendMessageA(g_combo_prof, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>("Profile: Forensic / Safe (Strict R/O)"));
        SendMessageA(g_combo_prof, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>("Profile: Minimalist (Hide System)"));
        g_tab0_ctrls.push_back(g_combo_prof);

        auto add_btn = [&](std::vector<HWND>& bucket, int id, const char* txt, int x, int y, int w, int h) {
            HWND b = CreateWindowExA(0, "BUTTON", txt, WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                                     x, y, w, h, hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), nullptr, nullptr);
            SendMessageA(b, WM_SETFONT, reinterpret_cast<WPARAM>(g_font), TRUE);
            bucket.push_back(b);
            return b;
        };

        add_btn(g_tab0_ctrls, ID_BTN_MOUNT_ALL, "Mount All", 560, 44, 100, 26);
        add_btn(g_tab0_ctrls, ID_BTN_UNM_ALL, "Safe Unmount All", 668, 44, 130, 26);
        add_btn(g_tab0_ctrls, ID_BTN_REFRESH, "Refresh", 806, 44, 100, 26);

        g_list_disks = CreateWindowExA(WS_EX_CLIENTEDGE, WC_LISTVIEWA, "",
                                       WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
                                       22, 80, 884, 410, hwnd, reinterpret_cast<HMENU>(ID_LIST_DISKS), nullptr, nullptr);
        ListView_SetExtendedListViewStyle(g_list_disks, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);
        const char* cols[] = {"Disk", "Name", "FS", "Status", "Write-Blocker", "Capacity", "Mount Point"};
        int widths[] = {80, 170, 75, 115, 105, 95, 220};
        for (int i = 0; i < 7; ++i) {
            LVCOLUMNA c{};
            c.mask = LVCF_TEXT | LVCF_WIDTH;
            c.cx = widths[i];
            c.pszText = const_cast<LPSTR>(cols[i]);
            ListView_InsertColumn(g_list_disks, i, &c);
        }
        g_tab0_ctrls.push_back(g_list_disks);

        add_btn(g_tab0_ctrls, ID_BTN_MOUNT_RW, "Mount R/W", 22, 504, 100, 30);
        add_btn(g_tab0_ctrls, ID_BTN_MOUNT_RO, "Mount R/O", 130, 504, 100, 30);
        add_btn(g_tab0_ctrls, ID_BTN_UNMOUNT, "Unmount", 238, 504, 100, 30);
        add_btn(g_tab0_ctrls, ID_BTN_WB_TOGGLE, "Toggle Write-Blocker", 346, 504, 150, 30);
        add_btn(g_tab0_ctrls, ID_BTN_OPEN_EXP, "Open Explorer", 504, 504, 115, 30);
        add_btn(g_tab0_ctrls, ID_BTN_BENCH, "Quick I/O Bench", 627, 504, 125, 30);

        // TAB 1: Images & Archives
        g_edit_img = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "", WS_CHILD | ES_AUTOHSCROLL,
                                     22, 50, 550, 26, hwnd, reinterpret_cast<HMENU>(ID_EDIT_IMG_PATH), nullptr, nullptr);
        SendMessageA(g_edit_img, WM_SETFONT, reinterpret_cast<WPARAM>(g_font), TRUE);
        g_tab1_ctrls.push_back(g_edit_img);
        add_btn(g_tab1_ctrls, ID_BTN_BROWSE_IMG, "Browse...", 580, 49, 90, 28);
        add_btn(g_tab1_ctrls, ID_BTN_MOUNT_IMG, "Mount Image", 678, 49, 110, 28);
        add_btn(g_tab1_ctrls, ID_BTN_INSPECT_IMG, "Inspect (64KB)", 796, 49, 110, 28);

        g_list_img = CreateWindowExA(WS_EX_CLIENTEDGE, WC_LISTVIEWA, "",
                                     WS_CHILD | LVS_REPORT | LVS_SINGLESEL,
                                     22, 90, 884, 400, hwnd, reinterpret_cast<HMENU>(ID_LIST_MOUNTED_IMG), nullptr, nullptr);
        ListView_SetExtendedListViewStyle(g_list_img, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);
        const char* icols[] = {"ID", "File", "Format", "Engine", "Mount Point"};
        int iwidths[] = {120, 230, 80, 140, 290};
        for (int i = 0; i < 5; ++i) {
            LVCOLUMNA c{};
            c.mask = LVCF_TEXT | LVCF_WIDTH;
            c.cx = iwidths[i];
            c.pszText = const_cast<LPSTR>(icols[i]);
            ListView_InsertColumn(g_list_img, i, &c);
        }
        g_tab1_ctrls.push_back(g_list_img);
        add_btn(g_tab1_ctrls, ID_BTN_UNM_IMG, "Unmount Selected Image", 22, 504, 180, 30);

        // TAB 2: Auto-Mount & Multi-Boot Rules
        auto add_chk = [&](std::vector<HWND>& bucket, int id, const char* txt, int x, int y, int w, int h) {
            HWND c = CreateWindowExA(0, "BUTTON", txt, WS_CHILD | BS_AUTOCHECKBOX,
                                     x, y, w, h, hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), nullptr, nullptr);
            SendMessageA(c, WM_SETFONT, reinterpret_cast<WPARAM>(g_font), TRUE);
            bucket.push_back(c);
            return c;
        };
        g_chk_boot = add_chk(g_tab2_ctrls, ID_CHK_BOOT_MNT, "Auto-Mount configured partitions on Windows startup (via UniMountService)", 28, 64, 620, 26);
        g_chk_shut = add_chk(g_tab2_ctrls, ID_CHK_SHUT_UNM, "Safe Auto-Unmount on Restart / Shutdown (FlushFileBuffers + 45s Guard)", 28, 102, 620, 26);
        g_chk_junk = add_chk(g_tab2_ctrls, ID_CHK_ANTI_JUNK, "Anti-Windows Junk Guard (Clean Thumbs.db / desktop.ini on R/W unmount)", 28, 140, 620, 26);
        add_btn(g_tab2_ctrls, ID_BTN_SAVE_GUARD, "Save Protection Policy", 28, 186, 180, 30);

        // TAB 3: Engines Overview
        g_edit_engines = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "",
                                         WS_CHILD | ES_MULTILINE | ES_READONLY | WS_VSCROLL | ES_AUTOVSCROLL,
                                         22, 50, 884, 490, hwnd, reinterpret_cast<HMENU>(ID_EDIT_ENGINES), nullptr, nullptr);
        SendMessageA(g_edit_engines, WM_SETFONT, reinterpret_cast<WPARAM>(g_font), TRUE);
        g_tab3_ctrls.push_back(g_edit_engines);

        // TAB 4: Safety Guard & Logs
        g_edit_logs = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "",
                                      WS_CHILD | ES_MULTILINE | ES_READONLY | WS_VSCROLL | ES_AUTOVSCROLL,
                                      22, 50, 884, 440, hwnd, reinterpret_cast<HMENU>(ID_EDIT_LOGS), nullptr, nullptr);
        SendMessageA(g_edit_logs, WM_SETFONT, reinterpret_cast<WPARAM>(g_font), TRUE);
        g_tab4_ctrls.push_back(g_edit_logs);
        add_btn(g_tab4_ctrls, ID_BTN_DEBUG_ZIP, "Export Debug Report", 22, 504, 170, 30);

        // System Tray Icon
        g_nid.cbSize = sizeof(NOTIFYICONDATAA);
        g_nid.hWnd = hwnd;
        g_nid.uID = ID_TRAY_ICON;
        g_nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
        g_nid.uCallbackMessage = WM_TRAYICON;
        g_nid.hIcon = LoadIconA(GetModuleHandleA(nullptr), MAKEINTRESOURCEA(101));
        if (!g_nid.hIcon) g_nid.hIcon = LoadIconA(nullptr, IDI_APPLICATION);
        std::strncpy(g_nid.szTip, "UniMount Classic (XP SP3 -> Win 11)", sizeof(g_nid.szTip) - 1);
        Shell_NotifyIconA(NIM_ADD, &g_nid);

        DragAcceptFiles(hwnd, TRUE);
        show_tab(0);
        refresh_ui_data();
        return 0;
    }

    case WM_DROPFILES: {
        HDROP hDrop = reinterpret_cast<HDROP>(wParam);
        char path[MAX_PATH] = {0};
        if (DragQueryFileA(hDrop, 0, path, MAX_PATH) > 0) {
            TabCtrl_SetCurSel(g_tab, 1);
            show_tab(1);
            SetWindowTextA(g_edit_img, path);
        }
        DragFinish(hDrop);
        return 0;
    }

    case WM_NOTIFY: {
        auto* nm = reinterpret_cast<NMHDR*>(lParam);
        if (nm && nm->idFrom == ID_TAB_CTRL && nm->code == TCN_SELCHANGE) {
            show_tab(TabCtrl_GetCurSel(g_tab));
            refresh_ui_data();
        }
        return 0;
    }

    case WM_TRAYICON:
        if (lParam == WM_LBUTTONUP || lParam == WM_LBUTTONDBLCLK) {
            ShowWindow(hwnd, SW_RESTORE);
            SetForegroundWindow(hwnd);
            refresh_ui_data();
        } else if (lParam == WM_RBUTTONUP) {
            show_tray_menu(hwnd);
        }
        return 0;

    case WM_COMMAND: {
        int id = LOWORD(wParam);
        int code = HIWORD(wParam);
        unimount::PartitionInfo sel_p;

        if (id == ID_COMBO_PROFILE && code == CBN_SELCHANGE) {
            int idx = static_cast<int>(SendMessageA(g_combo_prof, CB_GETCURSEL, 0, 0));
            const char* prof = (idx == 1) ? "forensic" : (idx == 2 ? "minimalist" : "normal");
            gui_call_api("set_mount_profile", std::string("{\"profile\":\"") + prof + "\"}");
            refresh_ui_data();
        } else if (id == ID_BTN_REFRESH) {
            refresh_ui_data();
        } else if (id == ID_BTN_MOUNT_ALL || id == IDM_TRAY_MNT_ALL) {
            std::string r = gui_call_api("mount_all", "{}");
            MessageBoxA(hwnd, unimount::json::get_string(r, "message").c_str(), "UniMount", MB_OK);
            refresh_ui_data();
        } else if (id == ID_BTN_UNM_ALL || id == IDM_TRAY_UNM_ALL) {
            std::string r = gui_call_api("unmount_all", "{}");
            MessageBoxA(hwnd, unimount::json::get_string(r, "message").c_str(), "UniMount", MB_OK);
            refresh_ui_data();
        } else if (id == ID_BTN_MOUNT_RW && get_selected_partition(sel_p)) {
            if (sel_p.is_host_os_drive) {
                MessageBoxA(hwnd, "Protected Windows OS partition cannot be mounted or modified.", "UniMount Safety Guard", MB_OK | MB_ICONWARNING);
                return 0;
            }
            std::string r = gui_call_api("mount", "{\"id\":" + unimount::json::quote(sel_p.gpt_uuid) + ",\"mode\":\"rw\"}");
            MessageBoxA(hwnd, unimount::json::get_string(r, "message").c_str(), "UniMount", MB_OK);
            refresh_ui_data();
        } else if (id == ID_BTN_MOUNT_RO && get_selected_partition(sel_p)) {
            if (sel_p.is_host_os_drive) {
                MessageBoxA(hwnd, "Protected Windows OS partition cannot be mounted Read-Only.", "UniMount Safety Guard", MB_OK | MB_ICONWARNING);
                return 0;
            }
            std::string r = gui_call_api("mount", "{\"id\":" + unimount::json::quote(sel_p.gpt_uuid) + ",\"mode\":\"ro\"}");
            MessageBoxA(hwnd, unimount::json::get_string(r, "message").c_str(), "UniMount", MB_OK);
            refresh_ui_data();
        } else if (id == ID_BTN_UNMOUNT && get_selected_partition(sel_p)) {
            if (sel_p.is_host_os_drive) {
                MessageBoxA(hwnd, "Protected Windows OS partition cannot be unmounted.", "UniMount Safety Guard", MB_OK | MB_ICONWARNING);
                return 0;
            }
            std::string r = gui_call_api("unmount", "{\"id\":" + unimount::json::quote(sel_p.gpt_uuid) + ",\"force\":false}");
            MessageBoxA(hwnd, unimount::json::get_string(r, "message").c_str(), "UniMount", MB_OK);
            refresh_ui_data();
        } else if (id == ID_BTN_WB_TOGGLE && get_selected_partition(sel_p)) {
            if (sel_p.is_host_os_drive) {
                MessageBoxA(hwnd, "Write-Blocker cannot be applied to the live Windows OS drive.", "UniMount Safety Guard", MB_OK | MB_ICONWARNING);
                return 0;
            }
            std::string r = gui_call_api("toggle_write_blocker",
                "{\"gpt_uuid\":" + unimount::json::quote(sel_p.gpt_uuid) + ",\"enabled\":" + unimount::json::bool_str(!sel_p.rule.write_blocker) + "}");
            MessageBoxA(hwnd, unimount::json::get_string(r, "message").c_str(), "UniMount Write-Blocker", MB_OK);
            refresh_ui_data();
        } else if (id == ID_BTN_OPEN_EXP && get_selected_partition(sel_p)) {
            if (sel_p.mounted) ShellExecuteA(nullptr, "open", "explorer.exe", sel_p.mount_point.c_str(), nullptr, SW_SHOWNORMAL);
        } else if (id == ID_BTN_BENCH && get_selected_partition(sel_p)) {
            std::string r = gui_call_api("benchmark_partition", "{\"id\":" + unimount::json::quote(sel_p.gpt_uuid) + "}");
            MessageBoxA(hwnd, unimount::json::get_string(r, "message").c_str(), "Quick I/O Benchmark", MB_OK);
        } else if (id == ID_BTN_SAVE_GUARD) {
            bool b_boot = (SendMessageA(g_chk_boot, BM_GETCHECK, 0, 0) == BST_CHECKED);
            bool b_shut = (SendMessageA(g_chk_shut, BM_GETCHECK, 0, 0) == BST_CHECKED);
            bool b_junk = (SendMessageA(g_chk_junk, BM_GETCHECK, 0, 0) == BST_CHECKED);
            std::string payload = "{\"auto_mount_on_boot\":" + unimount::json::bool_str(b_boot) +
                                  ",\"safe_unmount_on_shutdown\":" + unimount::json::bool_str(b_shut) +
                                  ",\"anti_windows_junk\":" + unimount::json::bool_str(b_junk) + "}";
            std::string r = gui_call_api("save_global", payload);
            MessageBoxA(hwnd, unimount::json::get_string(r, "message").c_str(), "UniMount Policy", MB_OK);
            refresh_ui_data();
        } else if (id == ID_BTN_BROWSE_IMG) {
            char fname[MAX_PATH] = {0};
            OPENFILENAMEA ofn{};
            ofn.lStructSize = sizeof(ofn);
            ofn.hwndOwner = hwnd;
            ofn.lpstrFilter = "Disk Images & Archives\0*.iso;*.img;*.raw;*.vhd;*.vhdx;*.qcow2;*.vmdk;*.vdi;*.dmg;*.zip;*.7z;*.rar;*.tar;*.e01;*.hc\0All Files\0*.*\0";
            ofn.lpstrFile = fname;
            ofn.nMaxFile = MAX_PATH;
            ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
            if (GetOpenFileNameA(&ofn)) SetWindowTextA(g_edit_img, fname);
        } else if (id == ID_BTN_INSPECT_IMG) {
            char path[MAX_PATH] = {0};
            GetWindowTextA(g_edit_img, path, MAX_PATH);
            std::string r = gui_call_api("inspect_image", "{\"file_path\":" + unimount::json::quote(path) + "}");
            MessageBoxA(hwnd, unimount::json::get_string(r, "report", r).c_str(), "64KB Magic-Bytes Inspector", MB_OK);
        } else if (id == ID_BTN_MOUNT_IMG) {
            char path[MAX_PATH] = {0};
            GetWindowTextA(g_edit_img, path, MAX_PATH);
            std::string r = gui_call_api("mount_image", "{\"file_path\":" + unimount::json::quote(path) + ",\"mode\":\"ro\"}");
            MessageBoxA(hwnd, unimount::json::get_string(r, "message").c_str(), "Mount Image", MB_OK);
            refresh_ui_data();
        } else if (id == ID_BTN_UNM_IMG) {
            int s = ListView_GetNextItem(g_list_img, -1, LVNI_SELECTED);
            auto imgs = unimount::load_mounted_images();
            if (s >= 0 && static_cast<size_t>(s) < imgs.size()) {
                std::string r = gui_call_api("unmount_image", "{\"id\":" + unimount::json::quote(imgs[static_cast<size_t>(s)].id) + "}");
                MessageBoxA(hwnd, unimount::json::get_string(r, "message").c_str(), "Unmount Image", MB_OK);
                refresh_ui_data();
            }
        } else if (id == ID_BTN_DEBUG_ZIP || id == IDM_TRAY_DEBUG) {
            std::string r = gui_call_api("export_debug_bundle", "{}");
            MessageBoxA(hwnd, unimount::json::get_string(r, "message").c_str(), "Debug Report", MB_OK);
        } else if (id == IDM_TRAY_OPEN) {
            ShowWindow(hwnd, SW_RESTORE);
            SetForegroundWindow(hwnd);
        } else if (id == IDM_TRAY_PROF_NOR) {
            gui_call_api("set_mount_profile", "{\"profile\":\"normal\"}");
            refresh_ui_data();
        } else if (id == IDM_TRAY_PROF_FOR) {
            gui_call_api("set_mount_profile", "{\"profile\":\"forensic\"}");
            refresh_ui_data();
        } else if (id == IDM_TRAY_PROF_MIN) {
            gui_call_api("set_mount_profile", "{\"profile\":\"minimalist\"}");
            refresh_ui_data();
        } else if (id == IDM_TRAY_EXPLORER) {
            ShellExecuteA(nullptr, "open", "explorer.exe", "::{20D04FE0-3AEA-1069-A2D8-08002B30309D}", nullptr, SW_SHOWNORMAL);
        } else if (id == IDM_TRAY_ABOUT) {
            std::string txt = "UniMount Classic / Legacy Edition v" + std::string(unimount::VERSION) + "\n"
                              "Native Win32 (Windows XP SP3 -> Windows 11, x86/x64)\n"
                              "Strict Non-WSL - Zero WebView2 - Zero .NET\n\n"
                              "Created by Mochamad Syaiful Anwar (https://mosyans.web.id)";
            MessageBoxA(hwnd, txt.c_str(), "About UniMount", MB_OK | MB_ICONINFORMATION);
        } else if (id == IDM_TRAY_QUIT) {
            Shell_NotifyIconA(NIM_DELETE, &g_nid);
            PostQuitMessage(0);
        }
        return 0;
    }

    case WM_CLOSE:
        ShowWindow(hwnd, SW_HIDE);
        return 0;

    case WM_DESTROY:
        Shell_NotifyIconA(NIM_DELETE, &g_nid);
        if (g_font) DeleteObject(g_font);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcA(hwnd, msg, wParam, lParam);
}

int WINAPI WinMain(HINSTANCE hInst, HINSTANCE, LPSTR lpCmdLine, int nCmdShow) {
    INITCOMMONCONTROLSEX icc{sizeof(icc), ICC_TAB_CLASSES | ICC_LISTVIEW_CLASSES};
    InitCommonControlsEx(&icc);

    WNDCLASSA wc{};
    wc.lpfnWndProc = wnd_proc;
    wc.hInstance = hInst;
    wc.lpszClassName = "UniMountClassicWnd";
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
    wc.hCursor = LoadCursorA(nullptr, IDC_ARROW);
    wc.hIcon = LoadIconA(hInst, MAKEINTRESOURCEA(101));
    RegisterClassA(&wc);

    g_hwnd = CreateWindowExA(0, wc.lpszClassName, "UniMount by Mosyans - Classic Edition (XP SP3 -> Win 11)",
                             WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
                             CW_USEDEFAULT, CW_USEDEFAULT, 956, 616,
                             nullptr, nullptr, hInst, nullptr);
    ShowWindow(g_hwnd, nCmdShow);
    UpdateWindow(g_hwnd);

    if (lpCmdLine && lpCmdLine[0] != '\0') {
        std::string arg(lpCmdLine);
        if (arg.size() >= 2 && arg.front() == '"' && arg.back() == '"') arg = arg.substr(1, arg.size() - 2);
        TabCtrl_SetCurSel(g_tab, 1);
        show_tab(1);
        SetWindowTextA(g_edit_img, arg.c_str());
    }

    MSG msg{};
    while (GetMessageA(&msg, nullptr, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageA(&msg);
    }
    return 0;
}
#else
int main() { return 0; }
#endif

