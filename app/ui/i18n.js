// =============================================================================
// UniMount by Mosyans — Internationalization (i18n)
// Default Language: EN (English). Technical terms remain standard English.
// =============================================================================

const I18N_DICTIONARY = {
  en: {
    // Header & Brand
    app_subtitle: "Universal Auto-Mount (NTFS • EXT4 • UFS2 • exFAT) & Safe Shutdown Guard",
    btn_mount_all: "Mount All",
    btn_unmount_all: "Safe Unmount",
    btn_refresh: "Refresh",
    btn_close: "Done",
    theme_tooltip_light: "Switch to Dark Theme",
    theme_tooltip_dark: "Switch to Light Theme",
    lang_tooltip: "Change Interface Language",

    // Status Pills
    status_loading: "Loading system status...",
    status_root_daemon: "Root Daemon: Active & Permanent",
    status_user_mode: "User Mode (Setup Needed)",
    status_macfuse_ok: "macFUSE 5.5.0: Active",
    status_macfuse_reboot: "macFUSE: Restart Required",
    status_macfuse_bundled: "macFUSE: Bundled",
    status_ntfs_ok: "NTFS-3G (R/W): Ready",
    status_ntfs_missing: "NTFS-3G: Missing",
    status_ext4_ready: "EXT4 (fuse2fs R/W): Ready",
    status_ext4_e2fsck: "EXT4 (e2fsck): Ready",
    status_ext4_missing: "EXT4: Missing",
    status_ufs_ok: "UFS2 (fuse-ufs R/W): Ready",
    status_ufs_missing: "UFS2: Missing",
    status_hvf_active: "Intel HVF: Ready",
    status_hvf_off: "Intel HVF: Off",
    update_time_prefix: "Updated ",

    // Navigation Tabs
    tab_disks: "Disks & Partitions",
    tab_images: "Images & Archives",
    tab_rules: "Auto-Mount & Naming",
    tab_engines: "Engines & Drivers",
    tab_guard: "Safety Guard & Logs",

    // Images & Archives Tab
    img_picker_title: "Mount Disk Image or Archive",
    img_picker_desc: "Select any disk image (.dmg, .iso, .img, .raw, .qcow2, .vmdk), compound package (.ipsw, .ova), or archive (.zip, .tar*, .7z, .rar) to mount or browse.",
    btn_browse_file: "Browse File...",
    btn_mount_image: "Mount Image",
    img_mounted_title: "Active Mounted Images & Archives",
    img_matrix_title: "Supported Formats & Engine Matrix",
    img_none_mounted: "No disk images or archives currently mounted.",

    // Banner
    banner_setup_title: "One Step Away from Permanent Auto-Mount",
    banner_setup_desc: "The binaries for ntfs-3g, fuse2fs (EXT4 R/W), fuse-ufs (UFS2 R/W), and macFUSE 5.5.0 are bundled inside UniMount. Click to install and enable the Root LaunchDaemon.",
    banner_setup_btn: "Install Drivers & Enable Daemon",
    banner_reboot_title: "All Drivers & Root Daemon Active",
    banner_reboot_desc: "macOS just registered the macFUSE kernel extension. Please restart your Mac once so the kernel loads macFUSE for seamless boot auto-mount.",

    // Disks Tab
    no_partitions: "No external or non-APFS partitions detected.",
    scanning_partitions: "Scanning GPT partitions & Superblock headers...",
    mount_rw: "Mounted R/W",
    mount_ro: "Mounted R/O",
    apple_ro_trap: "Apple R/O Trap — Remount R/W",
    unmounted: "Unmounted",
    locked_encrypted: "Terkunci (Encrypted)",
    btn_unlock_mount: "Unlock & Mount",
    wb_label: "Write-Blocker (Strict R/O)",
    wb_active_badge: "Write-Blocked",
    btn_repair_disk: "Safe Check / Repair",
    btn_kill_eject: "Kill Lock & Safe Eject",
    rule_custom_icon: "Ikon Volume Kustom di Finder",
    rule_ignore_part: "Abaikan / Sembunyikan Partisi dari Disks & Auto-Mount",
    btn_repair_disk: "Safe Check / Repair",
    btn_kill_eject: "Kill Lock & Safe Eject",
    rule_custom_icon: "Custom Volume Icon in Finder",
    rule_ignore_part: "Ignore / Hide Partition from Disks & Auto-Mount",
    locked_encrypted: "Locked (Encrypted)",
    btn_unlock_mount: "Unlock & Mount",
    wb_label: "Write-Blocker (Strict R/O)",
    wb_active_badge: "Write-Blocked",
    btn_repair_disk: "Safe Check / Repair",
    btn_kill_eject: "Kill Lock & Safe Eject",
    rule_custom_icon: "Ikon Volume Kustom di Finder",
    rule_ignore_part: "Abaikan / Sembunyikan Partisi dari Disks & Auto-Mount",
    btn_repair_disk: "Safe Check / Repair",
    btn_kill_eject: "Kill Lock & Safe Eject",
    rule_custom_icon: "Custom Volume Icon in Finder",
    rule_ignore_part: "Ignore / Hide Partition from Disks & Auto-Mount",
    target_prefix: "Target: ",
    auto_boot_on: "Auto-Boot: ON",
    auto_boot_off: "Auto-Boot: OFF",
    meta_used_of: "used of",
    meta_free: "free",
    meta_details_toggle: "Partition Metadata & GPT UUID",
    meta_target_mount: "Target Mount",
    meta_name_source: "Name Source",
    meta_gpt_name: "GPT Name",
    meta_fs_label: "FS Label",
    meta_gpt_uuid: "GPT UUID",
    btn_mount_rw: "Mount R/W",
    btn_remount_rw: "Remount R/W",
    btn_mount_ro: "Mount R/O",
    btn_ro_only: "Read-Only",
    btn_unmount: "Unmount",
    btn_open_finder: "Open in Finder",
    btn_check_health: "Health",
    btn_check_locks: "Locks (lsof)",

    // Rules Tab
    rules_banner: "<strong>Automatic GParted Sync (GPT UUID Binding):</strong> All rules are bound to the partition's unique <code>GPT UUID</code>. When naming is set to <strong>Auto-Sync with GParted</strong>, renaming partitions in GParted automatically reflects under <code>/Volumes/</code> on next mount.",
    rule_auto_mount_boot: "Auto-Mount at System Startup (Boot)",
    rule_mount_mode: "Default Mount Mode",
    rule_mode_rw: "Read-Write (Full Access)",
    rule_mode_ro: "Read-Only (Safe Mode)",
    rule_naming_mode: "Volume Naming Mode in /Volumes/",
    rule_naming_auto: "Auto-Sync with GParted Name / Label",
    rule_naming_custom: "Custom Fixed Name",
    rule_custom_name: "Custom Name",
    rule_custom_name_hint: "Active when Custom Fixed Name is selected",
    rule_anti_junk: "Enable Anti-macOS Junk (.metadata_never_index & block AppleDouble ._*)",
    rule_fsck_premount: "Run e2fsck Pre-Mount Check",
    rule_uid_gid: "Linux UID & GID mapping (Default: 1000 / 1000)",
    btn_save_rule: "Save Partition Rule",

    // Engines Tab
    engine_banner_title: "1-Click Installer: Bundled Drivers & Root LaunchDaemon",
    engine_banner_desc: "Install macFUSE 5.5.0, ntfs-3g (R/W), e2fsprogs (e2fsck/fuse2fs), native fuse-ufs (UFS2 R/W), and enable /Library/LaunchDaemons/com.mosyans.unimountd.plist for passwordless boot auto-mount and safe shutdown.",
    engine_macfuse_btn: "Install / Update macFUSE",
    engine_fuse2fs_btn: "Compile & Link fuse2fs (EXT4 R/W)",
    engine_zfs_btn: "Install OpenZFS",

    // Shutdown Guard Tab
    guard_title: "Boot Auto-Mount & Safe Shutdown Guard",
    guard_chk_boot: "<strong>Auto-Mount on System Startup (Boot)</strong><span>Runs automatically via LaunchDaemon before/during login</span>",
    guard_chk_shutdown: "<strong>Safe Auto-Unmount on Restart / Shut Down</strong><span>Traps <code>SIGTERM</code> + <code>/bin/sync</code> + <code>ExitTimeOut=45s</code></span>",
    guard_chk_antijunk: "<strong>Anti-macOS Junk &amp; Spotlight Protection</strong><span>Blocks <code>.Spotlight-V100</code>, <code>.Trashes</code>, and <code>._*</code> AppleDouble files</span>",
    guard_audit_title: "Real-Time Audit Log (/var/log/unimountd.log)",
    btn_reload_log: "Reload Logs",
    btn_simulate_shutdown: "Simulate Safe-Unmount",
    log_empty: "No logs recorded yet."
  },
  id: {
    // Header & Brand
    app_subtitle: "Universal Auto-Mount (NTFS • EXT4 • UFS2 • exFAT) & Safe Shutdown Guard",
    btn_mount_all: "Mount All",
    btn_unmount_all: "Safe Unmount",
    btn_refresh: "Refresh",
    btn_close: "Tutup",
    theme_tooltip_light: "Ganti ke Tema Dark",
    theme_tooltip_dark: "Ganti ke Tema Light",
    lang_tooltip: "Ganti Bahasa Tampilan",

    // Status Pills
    status_loading: "Memuat status sistem...",
    status_root_daemon: "Root Daemon: Aktif Permanen",
    status_user_mode: "Mode User (Perlu Setup)",
    status_macfuse_ok: "macFUSE 5.5.0: Aktif",
    status_macfuse_reboot: "macFUSE: Butuh Restart Mac",
    status_macfuse_bundled: "macFUSE: Terbundel",
    status_ntfs_ok: "NTFS-3G (R/W): Siap",
    status_ntfs_missing: "NTFS-3G: Belum Ada",
    status_ext4_ready: "EXT4 (fuse2fs R/W): Siap",
    status_ext4_e2fsck: "EXT4 (e2fsck): Siap",
    status_ext4_missing: "EXT4: Belum Ada",
    status_ufs_ok: "UFS2 (fuse-ufs R/W): Siap",
    status_ufs_missing: "UFS2: Belum Ada",
    status_hvf_active: "Intel HVF: Siap",
    status_hvf_off: "Intel HVF: Nonaktif",
    update_time_prefix: "Update ",

    // Navigation Tabs
    tab_disks: "Disks & Partitions",
    tab_images: "Images & Archives",
    tab_rules: "Auto-Mount & Naming",
    tab_engines: "Engines & Drivers",
    tab_guard: "Safety Guard & Logs",

    // Images & Archives Tab (ID)
    img_picker_title: "Mount Disk Image atau Archive",
    img_picker_desc: "Pilih file disk image (.dmg, .iso, .img, .raw, .qcow2, .vmdk), paket (.ipsw, .ova), atau arsip (.zip, .tar*, .7z, .rar) untuk di-mount atau dibuka.",
    btn_browse_file: "Pilih File...",
    btn_mount_image: "Mount Image",
    img_mounted_title: "Image & Archive yang Sedang Ter-Mount",
    img_matrix_title: "Format yang Didukung & Matrix Engine",
    img_none_mounted: "Belum ada disk image atau archive yang sedang ter-mount.",

    // Banner
    banner_setup_title: "Satu Langkah Lagi untuk Auto-Mount Permanen",
    banner_setup_desc: "Binary ntfs-3g, fuse2fs (EXT4 R/W), fuse-ufs (UFS2 R/W), dan installer macFUSE 5.5.0 sudah dibundel di dalam aplikasi. Klik untuk memasang & mengaktifkan Root LaunchDaemon.",
    banner_setup_btn: "Install Drivers & Aktifkan Daemon",
    banner_reboot_title: "Semua Driver & Root Daemon Aktif",
    banner_reboot_desc: "macOS baru saja mendaftarkan kernel extension macFUSE. Silakan Restart Mac 1x agar kernel memuat macFUSE untuk auto-mount saat booting.",

    // Disks Tab
    no_partitions: "Tidak ada partisi eksternal / non-APFS yang terdeteksi.",
    scanning_partitions: "Memindai partisi GPT & Superblock header...",
    mount_rw: "Mounted R/W",
    mount_ro: "Mounted R/O",
    apple_ro_trap: "Apple R/O Trap — Remount R/W",
    unmounted: "Unmounted",
    locked_encrypted: "Terkunci (Encrypted)",
    btn_unlock_mount: "Unlock & Mount",
    wb_label: "Write-Blocker (Strict R/O)",
    wb_active_badge: "Write-Blocked",
    btn_repair_disk: "Safe Check / Repair",
    btn_kill_eject: "Kill Lock & Safe Eject",
    rule_custom_icon: "Ikon Volume Kustom di Finder",
    rule_ignore_part: "Abaikan / Sembunyikan Partisi dari Disks & Auto-Mount",
    btn_repair_disk: "Safe Check / Repair",
    btn_kill_eject: "Kill Lock & Safe Eject",
    rule_custom_icon: "Custom Volume Icon in Finder",
    rule_ignore_part: "Ignore / Hide Partition from Disks & Auto-Mount",
    locked_encrypted: "Locked (Encrypted)",
    btn_unlock_mount: "Unlock & Mount",
    wb_label: "Write-Blocker (Strict R/O)",
    wb_active_badge: "Write-Blocked",
    btn_repair_disk: "Safe Check / Repair",
    btn_kill_eject: "Kill Lock & Safe Eject",
    rule_custom_icon: "Ikon Volume Kustom di Finder",
    rule_ignore_part: "Abaikan / Sembunyikan Partisi dari Disks & Auto-Mount",
    btn_repair_disk: "Safe Check / Repair",
    btn_kill_eject: "Kill Lock & Safe Eject",
    rule_custom_icon: "Custom Volume Icon in Finder",
    rule_ignore_part: "Ignore / Hide Partition from Disks & Auto-Mount",
    target_prefix: "Target: ",
    auto_boot_on: "Auto-Boot: ON",
    auto_boot_off: "Auto-Boot: OFF",
    meta_used_of: "terpakai dari",
    meta_free: "bebas",
    meta_details_toggle: "Metadata Partisi & GPT UUID",
    meta_target_mount: "Target Mount",
    meta_name_source: "Sumber Nama",
    meta_gpt_name: "Nama GPT",
    meta_fs_label: "Label FS",
    meta_gpt_uuid: "GPT UUID",
    btn_mount_rw: "Mount R/W",
    btn_remount_rw: "Remount R/W",
    btn_mount_ro: "Mount R/O",
    btn_ro_only: "Read-Only",
    btn_unmount: "Unmount",
    btn_open_finder: "Open in Finder",
    btn_check_health: "Health",
    btn_check_locks: "Locks (lsof)",

    // Rules Tab
    rules_banner: "<strong>Sinkron Otomatis GParted (GPT UUID Binding):</strong> Semua aturan diikat ke <code>GPT Partition UUID</code>. Jika mode nama diset ke <strong>Auto-Sync dengan GParted</strong>, rename partisi di GParted otomatis tercermin di <code>/Volumes/</code> saat mount berikutnya.",
    rule_auto_mount_boot: "Auto-Mount Saat System Startup (Booting)",
    rule_mount_mode: "Mode Mount Default",
    rule_mode_rw: "Read-Write (Baca & Tulis Penuh)",
    rule_mode_ro: "Read-Only (Aman / Hanya Baca)",
    rule_naming_mode: "Mode Penamaan Volume di /Volumes/",
    rule_naming_auto: "Otomatis Ikuti Nama / Label GParted",
    rule_naming_custom: "Gunakan Nama Kustom Manual",
    rule_custom_name: "Nama Kustom Manual",
    rule_custom_name_hint: "Aktif saat mode Nama Kustom Manual dipilih",
    rule_anti_junk: "Aktifkan Proteksi Anti-Sampah macOS (.metadata_never_index & blokir AppleDouble ._*)",
    rule_fsck_premount: "Jalankan e2fsck Sebelum Mount",
    rule_uid_gid: "Mapping Linux UID & GID (Default: 1000 / 1000)",
    btn_save_rule: "Simpan Aturan Partisi",

    // Engines Tab
    engine_banner_title: "1-Click Installer: Bundled Drivers & Root LaunchDaemon",
    engine_banner_desc: "Pasang macFUSE 5.5.0, ntfs-3g (R/W), e2fsprogs (e2fsck/fuse2fs), native fuse-ufs (UFS2 R/W), dan aktifkan /Library/LaunchDaemons/com.mosyans.unimountd.plist untuk auto-mount saat booting & safe shutdown tanpa password.",
    engine_macfuse_btn: "Pasang / Perbarui macFUSE",
    engine_fuse2fs_btn: "Compile & Pasang fuse2fs (EXT4 R/W)",
    engine_zfs_btn: "Pasang OpenZFS",

    // Shutdown Guard Tab
    guard_title: "Konfigurasi Boot Auto-Mount & Safe Shutdown Guard",
    guard_chk_boot: "<strong>Auto-Mount Saat System Startup (Boot)</strong><span>Jalan otomatis via LaunchDaemon sebelum/saat login</span>",
    guard_chk_shutdown: "<strong>Safe Auto-Unmount Saat Restart / Shut Down</strong><span>Trap <code>SIGTERM</code> + <code>/bin/sync</code> + <code>ExitTimeOut=45s</code></span>",
    guard_chk_antijunk: "<strong>Proteksi Anti-Sampah macOS &amp; Spotlight</strong><span>Blokir <code>.Spotlight-V100</code>, <code>.Trashes</code>, dan file AppleDouble <code>._*</code></span>",
    guard_audit_title: "Audit Log Real-Time (/var/log/unimountd.log)",
    btn_reload_log: "Muat Ulang Log",
    btn_simulate_shutdown: "Simulasi Safe-Unmount",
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

  const select = document.getElementById('langSelect');
  if (select) select.value = lang;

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

  if (typeof currentState !== 'undefined' && currentState) {
    if (typeof renderHeaderStatus === 'function') renderHeaderStatus(currentState);
    if (typeof renderPartitions === 'function') renderPartitions(currentState);
    if (typeof renderRules === 'function') renderRules(currentState);
    if (typeof renderEngines === 'function') renderEngines(currentState);
    if (typeof renderGuardAndLogs === 'function') renderGuardAndLogs(currentState);
  }
}
