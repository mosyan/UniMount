// =============================================================================
// UniMount by Mosyans — Internationalization (i18n)
// Default Language: EN (English). Technical terms remain standard English.
// =============================================================================

const I18N_DICTIONARY = {
  en: {
    // Header & Brand
    app_subtitle: "Universal Auto-Mount (NTFS • EXT4 • ZFS • Btrfs • Haiku BFS) & Safe Shutdown Guard",
    btn_mount_all: "▶ Mount All (R/W)",
    btn_unmount_all: "⏹ Safe Unmount All",
    btn_refresh: "↻ Refresh",
    theme_light: "☀️ Light",
    theme_dark: "🌙 Dark",
    theme_tooltip_light: "Switch to Dark Theme",
    theme_tooltip_dark: "Switch to Light Theme",
    lang_tooltip: "Change Interface Language",
    
    // Status Pills
    status_loading: "Loading system status...",
    status_root_daemon: "Root Daemon: Active & Permanent (Boot & Shutdown Guard ON)",
    status_user_mode: "User Mode (Click \"Install Drivers & Enable Daemon\" for Auto-Boot)",
    status_macfuse_ok: "macFUSE: Active",
    status_macfuse_reboot: "macFUSE: Installed (Requires 1x Mac Restart)",
    status_macfuse_bundled: "macFUSE: Bundled (Ready to Install)",
    status_ntfs_ok: "NTFS-3G (R/W): Ready",
    status_ntfs_missing: "NTFS-3G: Missing",
    status_ext4_ready: "EXT4 (fuse2fs R/W Ready): Ready",
    status_ext4_e2fsck: "EXT4 (e2fsck Ready): Ready",
    status_ext4_missing: "EXT4: Missing",
    status_hvf_active: "Intel HVF: Active",
    status_hvf_off: "Intel HVF: Off",
    update_time_prefix: "Updated: ",

    // Navigation Tabs
    tab_disks: "💿 Disks & Partitions",
    tab_rules: "⚙️ Auto-Mount & GParted Naming",
    tab_engines: "🚀 Multi-Engine & Drivers",
    tab_guard: "🛡️ Shutdown Guard & Safety Logs",

    // Banner
    banner_setup_title: "⚡ One Step Away from Permanent Auto-Mount:",
    banner_setup_desc: "The binaries for ntfs-3g, fuse2fs (EXT4 R/W), e2fsck, and the macFUSE 5.5.0 installer are all bundled inside this application. Click the button to install macFUSE and register the Root LaunchDaemon!",
    banner_setup_btn: "🔐 Install Drivers & Enable Daemon",
    banner_reboot_title: "✅ All Drivers & Root Daemon Active!",
    banner_reboot_desc: "Since macOS Monterey just registered the kernel extension io.macfuse.filesystems.macfuse.21, please restart your Mac once so the kernel loads macFUSE for seamless auto-mount on boot.",

    // Disks Tab
    no_partitions: "No external or non-APFS partitions detected.",
    scanning_partitions: "Scanning GPT partitions & Superblock headers...",
    mount_rw: "Mounted Read-Write",
    mount_ro: "Mounted Read-Only",
    apple_ro_trap: "Apple Read-Only Trap — Click Remount R/W",
    unmounted: "Unmounted",
    target_prefix: "Target: ",
    auto_boot_on: "⚡ Auto-Boot: ON",
    auto_boot_off: "Auto-Boot: OFF",
    meta_capacity: "Capacity:",
    meta_free: "Free:",
    meta_target_mount: "Target Mount:",
    meta_name_source: "Name Source:",
    meta_gpt_name: "GParted GPT Name:",
    meta_fs_label: "Filesystem Label:",
    meta_gpt_uuid: "GPT Partition UUID:",
    btn_mount_rw: "▶ Mount Read-Write",
    btn_remount_rw: "🔄 Remount Read-Write",
    btn_mount_ro: "🔒 Mount Read-Only",
    btn_unmount: "⏹ Unmount",
    btn_open_finder: "📂 Open in Finder",
    btn_check_health: "🩺 Health Check",
    btn_check_locks: "🔍 Check Locks (lsof)",

    // Rules Tab
    rules_banner: "<strong>🔗 Automatic GParted Sync (GPT UUID Binding):</strong> All rules are bound to the partition's unique <code>GPT UUID</code>. When naming is set to <strong>Auto-Sync with GParted</strong>, renaming partitions in GParted will automatically reflect under <code>/Volumes/</code> on next mount!",
    rule_auto_mount_boot: "Auto-Mount at System Startup (Boot)",
    rule_mount_mode: "Default Mount Mode",
    rule_mode_rw: "Read-Write (Full Access)",
    rule_mode_ro: "Read-Only (Safe Mode)",
    rule_naming_mode: "Volume Naming Mode in /Volumes/",
    rule_naming_auto: "Auto-Sync with GParted Partition Name / Label",
    rule_naming_custom: "Custom Fixed Name",
    rule_custom_name: "Custom Name",
    rule_custom_name_hint: "(Optional, when Custom Name mode is selected)",
    rule_anti_junk: "Enable Anti-macOS Junk (.metadata_never_index & block AppleDouble ._* files)",
    rule_fsck_premount: "Run e2fsck Health Check before mounting (Safe Journal Verification)",
    rule_uid_gid: "Linux UID & GID Mapping (Default: 1000 / 1000)",
    btn_save_rule: "💾 Save Partition Settings",

    // Engines Tab
    engine_banner_title: "⚡ 1-Click Installer: Bundled Drivers + Permanent Root LaunchDaemon",
    engine_banner_desc: "Install macFUSE 5.5.0, ntfs-3g (Read-Write), e2fsprogs (e2fsck/fuse2fs), and enable /Library/LaunchDaemons/com.mosyans.unimountd.plist so auto-mount on boot and clean unmount on shutdown run permanently without password prompts.",
    engine_macfuse_btn: "Install / Update macFUSE",
    engine_fuse2fs_btn: "🔨 Compile & Link fuse2fs (EXT4 Full R/W)",
    engine_zfs_btn: "⬇️ Download & Install OpenZFS Monterey",

    // Shutdown Guard Tab
    guard_title: "🛡️ Boot Auto-Mount & Safe Shutdown Guard Configuration",
    guard_chk_boot: "<strong>Auto-Mount on System Startup (Boot)</strong> — Runs automatically via LaunchDaemon before/during login",
    guard_chk_shutdown: "<strong>Safe Auto-Unmount on Restart / Shut Down</strong> — Traps <code>SIGTERM</code> + <code>/bin/sync</code> + <code>ExitTimeOut=45s</code>",
    guard_chk_antijunk: "<strong>Auto-Refresh & Anti-macOS Junk Protection</strong> (Blocks <code>.Spotlight-V100</code>, <code>.Trashes</code>, and <code>._*</code> AppleDouble)",
    guard_audit_title: "📜 Real-Time Audit Log (/var/log/unimountd.log)",
    btn_reload_log: "↻ Reload Logs",
    btn_simulate_shutdown: "🧪 Simulate Safe-Unmount Now",
    log_empty: "No logs recorded yet."
  },
  id: {
    // Header & Brand
    app_subtitle: "Universal Auto-Mount (NTFS • EXT4 • ZFS • Btrfs • Haiku BFS) & Safe Shutdown Guard",
    btn_mount_all: "▶ Mount All (R/W)",
    btn_unmount_all: "⏹ Safe Unmount All",
    btn_refresh: "↻ Refresh",
    theme_light: "☀️ Light",
    theme_dark: "🌙 Dark",
    theme_tooltip_light: "Ganti ke Tema Dark",
    theme_tooltip_dark: "Ganti ke Tema Light",
    lang_tooltip: "Ganti Bahasa Tampilan",

    // Status Pills
    status_loading: "Memuat status sistem...",
    status_root_daemon: "Root Daemon: Aktif Permanen (Boot & Shutdown Guard ON)",
    status_user_mode: "Mode User (Klik \"Install Drivers & Aktifkan Daemon\" untuk Auto-Boot)",
    status_macfuse_ok: "macFUSE: Aktif",
    status_macfuse_reboot: "macFUSE: Terpasang (Butuh 1x Restart Mac)",
    status_macfuse_bundled: "macFUSE: Bundled (Siap Install)",
    status_ntfs_ok: "NTFS-3G (R/W): Ready",
    status_ntfs_missing: "NTFS-3G: Missing",
    status_ext4_ready: "EXT4 (fuse2fs R/W Ready): Ready",
    status_ext4_e2fsck: "EXT4 (e2fsck Ready): Ready",
    status_ext4_missing: "EXT4: Missing",
    status_hvf_active: "Intel HVF: Aktif",
    status_hvf_off: "Intel HVF: Off",
    update_time_prefix: "Update: ",

    // Navigation Tabs
    tab_disks: "💿 Disks & Partitions",
    tab_rules: "⚙️ Auto-Mount & GParted Naming",
    tab_engines: "🚀 Multi-Engine & Drivers",
    tab_guard: "🛡️ Shutdown Guard & Safety Logs",

    // Banner
    banner_setup_title: "⚡ Satu Langkah Lagi untuk Auto-Mount Permanen:",
    banner_setup_desc: "Binary ntfs-3g, fuse2fs (EXT4 R/W), e2fsck, dan installer macFUSE 5.5.0 sudah dibundel di dalam project ini. Klik tombol di kanan untuk memasang macFUSE + mengaktifkan Root LaunchDaemon!",
    banner_setup_btn: "🔐 Install Drivers & Aktifkan Daemon",
    banner_reboot_title: "✅ Semua Driver & Root Daemon Sudah Aktif!",
    banner_reboot_desc: "Karena macOS Monterey baru saja mendaftarkan kernel extension io.macfuse.filesystems.macfuse.21, silakan Restart Mac 1x agar kernel memuat macFUSE untuk auto-mount saat booting.",

    // Disks Tab
    no_partitions: "Tidak ada partisi eksternal / non-APFS yang terdeteksi.",
    scanning_partitions: "Memindai partisi GPT & Superblock header...",
    mount_rw: "Mounted Read-Write",
    mount_ro: "Mounted Read-Only",
    apple_ro_trap: "Apple Read-Only Trap — Klik Remount R/W",
    unmounted: "Unmounted",
    target_prefix: "Target: ",
    auto_boot_on: "⚡ Auto-Boot: ON",
    auto_boot_off: "Auto-Boot: OFF",
    meta_capacity: "Kapasitas:",
    meta_free: "Free:",
    meta_target_mount: "Target Mount:",
    meta_name_source: "Sumber Nama:",
    meta_gpt_name: "GParted GPT Name:",
    meta_fs_label: "Filesystem Label:",
    meta_gpt_uuid: "GPT Partition UUID:",
    btn_mount_rw: "▶ Mount Read-Write",
    btn_remount_rw: "🔄 Remount Read-Write",
    btn_mount_ro: "🔒 Mount Read-Only",
    btn_unmount: "⏹ Stop Mount (Unmount)",
    btn_open_finder: "📂 Buka di Finder",
    btn_check_health: "🩺 Cek Kesehatan",
    btn_check_locks: "🔍 Cek Pengunci (lsof)",

    // Rules Tab
    rules_banner: "<strong>🔗 Sinkron Otomatis GParted (GPT UUID Binding):</strong> Semua pengaturan diikat ke <code>GPT Partition UUID</code>. Jika mode nama diset ke <strong>Ikuti Partition Name / Label (GParted)</strong>, begitu kamu rename partisi di GParted maka nama di <code>/Volumes/</code> otomatis ikut berubah saat mount berikutnya!",
    rule_auto_mount_boot: "Auto-Mount Saat System Startup (Booting)",
    rule_mount_mode: "Mode Mount Default",
    rule_mode_rw: "Read-Write (Baca & Tulis Penuh)",
    rule_mode_ro: "Read-Only (Aman / Hanya Baca)",
    rule_naming_mode: "Mode Penamaan Volume di /Volumes/",
    rule_naming_auto: "Otomatis Ikuti Partition Name / Label (GParted Auto-Sync)",
    rule_naming_custom: "Gunakan Nama Kustom Manual",
    rule_custom_name: "Nama Kustom Manual",
    rule_custom_name_hint: "(Opsional, jika pilih mode Kustom atau sebelum rename di GParted)",
    rule_anti_junk: "Aktifkan Proteksi Anti-Sampah macOS (.metadata_never_index & blokir AppleDouble ._*)",
    rule_fsck_premount: "Jalankan e2fsck Health Check sebelum mount (Verifikasi Journal Bersih)",
    rule_uid_gid: "Mapping Linux UID & GID (Default: 1000 / 1000)",
    btn_save_rule: "💾 Simpan Aturan Partisi",

    // Engines Tab
    engine_banner_title: "⚡ 1-Click Installer: Bundled Drivers + Permanent Root LaunchDaemon",
    engine_banner_desc: "Pasang macFUSE 5.5.0, binary ntfs-3g (Read-Write), e2fsprogs (e2fsck/fuse2fs), serta aktifkan service /Library/LaunchDaemons/com.mosyans.unimountd.plist agar auto-mount saat startup & auto-unmount saat shutdown berjalan permanen tanpa minta password lagi.",
    engine_macfuse_btn: "Pasang / Perbarui macFUSE",
    engine_fuse2fs_btn: "🔨 Compile & Pasang fuse2fs (EXT4 Full R/W)",
    engine_zfs_btn: "⬇️ Download & Install OpenZFS Monterey",

    // Shutdown Guard Tab
    guard_title: "🛡️ Konfigurasi Boot Auto-Mount & Safe Shutdown Guard",
    guard_chk_boot: "<strong>Auto-Mount Saat System Startup (Boot)</strong> — Jalan otomatis via LaunchDaemon sebelum/saat login",
    guard_chk_shutdown: "<strong>Safe Auto-Unmount Saat Restart / Shut Down</strong> — Trap <code>SIGTERM</code> + <code>/bin/sync</code> + <code>ExitTimeOut=45s</code>",
    guard_chk_antijunk: "<strong>Auto-Refresh & Proteksi Anti-Sampah macOS</strong> (Blokir <code>.Spotlight-V100</code>, <code>.Trashes</code>, dan <code>._*</code> AppleDouble)",
    guard_audit_title: "📜 Audit Log Real-Time (/var/log/unimountd.log)",
    btn_reload_log: "↻ Muat Ulang Log",
    btn_simulate_shutdown: "🧪 Simulasi Shutdown Safe-Unmount Sekarang",
    log_empty: "Belum ada log."
  }
};

let currentLang = localStorage.getItem('unimount_lang') || 'en';

function t(key) {
  const dict = I18N_DICTIONARY[currentLang] || I18N_DICTIONARY.en;
  return dict[key] || I18N_DICTIONARY.en[key] || key;
}

function setLanguage(lang) {
  if (lang !== 'en' && lang !== 'id') lang = 'en';
  currentLang = lang;
  localStorage.setItem('unimount_lang', lang);
  document.documentElement.setAttribute('lang', lang);
  
  // Update select element if present
  const select = document.getElementById('langSelect');
  if (select) select.value = lang;

  // Re-translate all static DOM elements with data-i18n
  document.querySelectorAll('[data-i18n]').forEach(el => {
    const k = el.getAttribute('data-i18n');
    el.textContent = t(k);
  });
  document.querySelectorAll('[data-i18n-html]').forEach(el => {
    const k = el.getAttribute('data-i18n-html');
    el.innerHTML = t(k);
  });
  document.querySelectorAll('[data-i18n-title]').forEach(el => {
    const k = el.getAttribute('data-i18n-title');
    el.title = t(k);
  });

  // Re-render dynamic components if state exists
  if (window.currentState) {
    if (typeof renderHeaderStatus === 'function') renderHeaderStatus(window.currentState);
    if (typeof renderPartitions === 'function') renderPartitions(window.currentState);
    if (typeof renderRules === 'function') renderRules(window.currentState);
    if (typeof renderEngines === 'function') renderEngines(window.currentState);
    if (typeof renderGuardAndLogs === 'function') renderGuardAndLogs(window.currentState);
  }
}
