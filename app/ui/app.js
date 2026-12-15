const API_URL = window.location.protocol.startsWith('http') ? '/api' : 'http://127.0.0.1:19845/api';
const IS_TAURI = Boolean(window.__TAURI__ && window.__TAURI__.core && typeof window.__TAURI__.core.invoke === 'function');
const IS_WEB_UI = !IS_TAURI && (window.location.protocol === 'http:' || window.location.protocol === 'https:');
let currentState = null;
let currentTabId = 'disks';
let _lastSeenEventId = null;
let _pendingCallbacks = {};
let _refreshInFlight = false;
let _rulesDirty = false;
const _expandedMetaIds = new Set();
const _renderCache = {};

function getPlatform(data) {
  const st = data || currentState;
  if (st && st.platform === 'windows') return 'windows';
  if (st && st.platform === 'linux') return 'linux';
  if (st && st.platform === 'bsd') return 'bsd';
  if (st && st.platform === 'macos') return 'macos';
  if ((IS_TAURI || IS_WEB_UI) && /Windows/i.test(navigator.userAgent || '')) return 'windows';
  if ((IS_TAURI || IS_WEB_UI) && /(FreeBSD|NetBSD|OpenBSD|DragonFly)/i.test(navigator.userAgent || '')) return 'bsd';
  if ((IS_TAURI || IS_WEB_UI) && /Linux/i.test(navigator.userAgent || '')) return 'linux';
  return 'macos';
}

function isWindowsPlatform(data) {
  return getPlatform(data) === 'windows';
}

function isLinuxPlatform(data) {
  return getPlatform(data) === 'linux';
}

function isBsdPlatform(data) {
  return getPlatform(data) === 'bsd';
}

function fileManagerName(data) {
  const p = getPlatform(data);
  if (p === 'windows') return 'File Explorer';
  if (p === 'linux' || p === 'bsd') return 'File Manager';
  return 'Finder';
}

function formatDevicePath(bsdName, data) {
  const p = getPlatform(data);
  if (p === 'windows') return bsdName || '-';
  const raw = bsdName || '';
  if (raw.startsWith('/dev/')) return raw;
  return '/dev/' + raw;
}

function openLabel(data) {
  const p = getPlatform(data);
  if (p === 'windows') return 'Open in Explorer';
  if (p === 'linux' || p === 'bsd') return currentLang === 'id' ? 'Buka di File Manager' : 'Open in File Manager';
  return t('btn_open_finder');
}

function locksLabel(data) {
  const p = getPlatform(data);
  if (p === 'windows') return 'Locks (Handles)';
  if (p === 'linux') return 'Locks (lsof/proc)';
  if (p === 'bsd') return 'Locks (fstat)';
  return t('btn_check_locks');
}

function hasStateChanged(key, slice) {
  const sig = currentLang + ':' + JSON.stringify(slice);
  if (_renderCache[key] === sig) return false;
  _renderCache[key] = sig;
  return true;
}

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

// Safe escaper for JS string literals inside HTML single-quoted onclick="fn('...')" attributes.
// Critical on Windows where paths end with backslash (e.g. "E:\") which would escape the closing quote!
function escapeJsAttr(str) {
  return String(str ?? '')
    .replace(/\\/g, '\\\\')
    .replace(/'/g, "\\'")
    .replace(/\r/g, '')
    .replace(/\n/g, '\\n')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function showToast(msg, duration = 3800) {
  const box = document.getElementById('toastBox');
  if (!box) return;
  box.textContent = msg;
  box.style.display = 'block';
  clearTimeout(window._toastTimer);
  window._toastTimer = setTimeout(() => {
    box.style.display = 'none';
  }, duration);
}

function openModal(title, badgeText, badgeType, bodyHtml) {
  const overlay = document.getElementById('modalOverlay');
  const titleEl = document.getElementById('modalTitle');
  const badgeEl = document.getElementById('modalBadge');
  const bodyEl = document.getElementById('modalBody');
  if (!overlay) return;

  titleEl.textContent = title;
  badgeEl.textContent = badgeText || 'INFO';
  badgeEl.className = 'modal-badge' + (badgeType ? ' ' + badgeType : '');
  bodyEl.innerHTML = bodyHtml;
  overlay.classList.add('open');
}

function closeModal() {
  const overlay = document.getElementById('modalOverlay');
  if (overlay) overlay.classList.remove('open');
}

function switchTab(tabId, btnEl) {
  currentTabId = tabId;
  document.querySelectorAll('.tab-pane').forEach(el => el.classList.remove('active'));
  document.querySelectorAll('.nav-item').forEach(el => el.classList.remove('active'));

  const target = document.getElementById('tab-' + tabId);
  if (target) target.classList.add('active');

  const navBtn = btnEl || document.querySelector(`.nav-item[data-tab="${tabId}"]`);
  if (navBtn) navBtn.classList.add('active');

  const titleMap = {
    disks: 'tab_disks',
    images: 'tab_images',
    rules: 'tab_rules',
    engines: 'tab_engines',
    guard: 'tab_guard'
  };
  const pageTitle = document.getElementById('pageTitle');
  if (pageTitle && titleMap[tabId]) {
    pageTitle.setAttribute('data-i18n', titleMap[tabId]);
    pageTitle.textContent = t(titleMap[tabId]);
  }

  const pageActions = document.getElementById('pageActions');
  if (pageActions) {
    const bulkBtns = pageActions.querySelectorAll('.btn-primary, .btn-secondary');
    bulkBtns.forEach(b => {
      b.style.display = tabId === 'disks' ? 'inline-flex' : 'none';
    });
  }
}

function formatBytes(bytes) {
  if (!bytes || bytes <= 0) return '0 GB';
  const gb = bytes / (1024 * 1024 * 1024);
  return gb >= 1 ? gb.toFixed(1) + ' GB' : (bytes / (1024 * 1024)).toFixed(0) + ' MB';
}

function fsBadgeClass(fs) {
  const f = (fs || '').toLowerCase();
  if (f === 'ntfs') return 'fs-ntfs';
  if (f.startsWith('ext')) return 'fs-ext4';
  if (f.startsWith('hfs')) return 'fs-hfs';
  if (f === 'apfs') return 'fs-apfs';
  if (f === 'exfat' || f === 'fat32' || f === 'msdos') return 'fs-exfat';
  if (f === 'btrfs') return 'fs-btrfs';
  if (f === 'zfs') return 'fs-zfs';
  if (f === 'ufs') return 'fs-ufs';
  if (['bitlocker', 'luks', 'luks2', 'veracrypt'].includes(f)) return 'fs-crypto';
  return 'fs-other';
}

window.__UNIMOUNT_RECEIVE_STATE__ = function(data) {
  if (!data || !data.success) return;
  currentState = data;
  renderHeaderStatus(data);
  renderProfileSwitcher(data);
  renderPartitions(data);
  renderImagesTab(data);
  renderRules(data);
  renderEngines(data);
  renderGuardAndLogs(data);
  syncInstallJobsDock(data.install_jobs || []);

  if (data.last_event && data.last_event.req_id && data.last_event.req_id !== _lastSeenEventId) {
    _lastSeenEventId = data.last_event.req_id;
    const cb = _pendingCallbacks[data.last_event.req_id];
    if (cb) {
      delete _pendingCallbacks[data.last_event.req_id];
      cb(data.last_event.result || { success: true });
    }
  }
};

async function callApi(action, payload = {}) {
  if (IS_TAURI) {
    try {
      return await window.__TAURI__.core.invoke('api_call', { action, payload });
    } catch (e) {
      return { success: false, message: String(e) };
    }
  }
  if (IS_WEB_UI) {
    try {
      const resp = await fetch(API_URL, {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action, ...payload })
      });
      if (resp.status === 401) {
        return { success: false, message: isBsdPlatform() ? 'Daemon restarted or session expired. Close and re-open UniMount Control Center.' : 'Session expired. Re-open via `unimount web`.' };
      }
      return await resp.json();
    } catch (e) {
      return { success: false, message: String(e) };
    }
  }
  return new Promise((resolve) => {
    const reqId = Date.now() + Math.floor(Math.random() * 1000);
    _pendingCallbacks[reqId] = resolve;
    document.title = 'CMD:' + JSON.stringify({ id: reqId, action, payload });
    setTimeout(() => {
      if (_pendingCallbacks[reqId]) {
        delete _pendingCallbacks[reqId];
        refreshStatus();
        resolve({ success: true });
      }
    }, 35000);
  });
}

async function refreshStatus(forceEngines = false) {
  if (_refreshInFlight) return;
  _refreshInFlight = true;
  try {
    if (IS_TAURI) {
      try {
        const data = await window.__TAURI__.core.invoke('api_call', {
          action: 'status',
          payload: forceEngines ? { refresh_engines: true } : {}
        });
        if (data && data.success) {
          window.__UNIMOUNT_RECEIVE_STATE__(data);
        } else if (data && data.message) {
          showToast(data.message, 6000);
        }
      } catch (e) {
        console.error('UniMount Tauri status refresh failed:', e);
      }
      return;
    }
    if (IS_WEB_UI) {
      try {
        const data = await callApi('status', forceEngines ? { refresh_engines: true } : {});
        if (data && data.success) {
          window.__UNIMOUNT_RECEIVE_STATE__(data);
        } else if (data && data.message) {
          showToast(data.message, 6000);
        }
      } catch (e) {
        console.error('UniMount Web UI status refresh failed:', e);
      }
      return;
    }
    const oldScript = document.getElementById('liveStateLoader');
    if (oldScript) oldScript.remove();
    const s = document.createElement('script');
    s.id = 'liveStateLoader';
    s.src = 'live_state.js?t=' + Date.now();
    document.body.appendChild(s);
  } finally {
    _refreshInFlight = false;
  }
}

function renderHeaderStatus(data) {
  const eng = data.engines || {};
  const sys = eng.system_daemon || {};
  const caps = data.capabilities || null;
  if (caps && !isWindowsPlatform(data) && !isLinuxPlatform(data) && !isBsdPlatform(data)) {
    if (caps.gpu_tier) document.documentElement.setAttribute('data-gpu', caps.gpu_tier);
    if (caps.hardware_class) document.documentElement.setAttribute('data-hw-class', caps.hardware_class);
    if (caps.liquid_glass_ui) document.documentElement.setAttribute('data-macos-tier', 'liquid-glass');
    if (caps.touch_friendly_ui) document.documentElement.setAttribute('data-touch-ui', 'true');
  }
  const macfuseOk = Boolean(
    (eng.macfuse && eng.macfuse.installed) ||
    (eng.fuse_t && eng.fuse_t.installed) ||
    (eng.fskit && eng.fskit.available)
  );
  const macfuseReboot = Boolean(eng.macfuse && eng.macfuse.needs_reboot);
  const ntfsOk = Boolean(eng.ntfs_engine && eng.ntfs_engine.installed);
  const extOk = Boolean(eng.ext4_engine && eng.ext4_engine.installed);
  const fuse2fsOk = Boolean(eng.ext4_engine && eng.ext4_engine.fuse2fs_binary);
  const ufsOk = Boolean(eng.ufs_engine && eng.ufs_engine.installed);
  const zfsOk = Boolean(eng.zfs_engine && eng.zfs_engine.installed);
  const hvOk = Boolean(eng.hvf_bridge_engine && eng.hvf_bridge_engine.hv_hardware_ready);

  const daemonActive = Boolean(
    data.running_as_root === true ||
    (sys && (sys.running === true || sys.running_as_root === true))
  );

  const isWin = isWindowsPlatform(data);
  const isLin = isLinuxPlatform(data);
  if (isWin) {
    document.documentElement.setAttribute('data-platform', 'windows');
    const trafficSpace = document.querySelector('.sidebar-traffic-space');
    if (trafficSpace) trafficSpace.style.height = '14px';
    const imgInput = document.getElementById('imagePathInput');
    if (imgInput && imgInput.placeholder.startsWith('/path/')) {
      imgInput.placeholder = 'C:\\path\\to\\image.iso, disk.vhdx, or archive.zip';
    }
    const rulesBanner = document.querySelector('[data-i18n-html="rules_banner"]');
    if (rulesBanner) {
      rulesBanner.innerHTML = currentLang === 'id'
        ? '<strong>Sinkron Otomatis GParted (GPT Partition GUID):</strong> Semua aturan diikat ke <code>GPT GUID</code> unik partisi. Anda bisa mengikat huruf drive tetap (<code>E:</code>–<code>Z:</code>) atau sinkron label otomatis di File Explorer.'
        : '<strong>Automatic GParted Sync (GPT Partition GUID):</strong> All rules bind to each partition\'s permanent <code>GPT GUID</code>. Pin fixed drive letters (<code>E:</code>–<code>Z:</code>) or auto-sync labels in File Explorer.';
    }
    const engTitle = document.querySelector('[data-i18n="engine_banner_title"]');
    if (engTitle) {
      engTitle.textContent = currentLang === 'id'
        ? '1-Click Installer: Driver Non-WSL & Windows Service (LocalSystem)'
        : '1-Click Installer: Non-WSL Drivers & Windows Service (LocalSystem)';
    }
    const engDesc = document.querySelector('[data-i18n="engine_banner_desc"]');
    if (engDesc) {
      engDesc.textContent = currentLang === 'id'
        ? 'Pasang WinFsp (Non-WSL), driver opsional (Ext2Fsd, WinBtrfs, OpenZFS, QEMU WHPX), dan aktifkan UniMountService untuk auto-mount saat booting & safe pre-shutdown.'
        : 'Install WinFsp (Strict Non-WSL), optional drivers (Ext2Fsd, WinBtrfs, OpenZFS, QEMU WHPX), and enable UniMountService for boot auto-mount & safe pre-shutdown.';
    }
    const auditTitle = document.querySelector('[data-i18n="guard_audit_title"]');
    if (auditTitle) auditTitle.textContent = 'Real-Time Audit Log (%ProgramData%\\UniMount\\logs\\unimountd.log)';
    const chkShut = document.querySelector('[data-i18n-html="guard_chk_shutdown"]');
    if (chkShut) chkShut.innerHTML = '<strong>Safe Auto-Unmount on Restart / Shut Down</strong><span>Traps Windows <code>PRESHUTDOWN</code> + <code>FlushFileBuffers</code> (45s Guard)</span>';
    const chkJunk = document.querySelector('[data-i18n-html="guard_chk_antijunk"]');
    if (chkJunk) chkJunk.innerHTML = '<strong>Anti-Windows Junk &amp; Multi-Boot Guard</strong><span>Cleans <code>Thumbs.db</code> / <code>desktop.ini</code> &amp; monitors Windows Fast Startup</span>';
    const chkBoot = document.querySelector('[data-i18n-html="guard_chk_boot"]');
    if (chkBoot) chkBoot.innerHTML = '<strong>Auto-Mount on System Startup (Boot)</strong><span>Runs automatically via <code>UniMountService</code> (LocalSystem)</span>';
  } else if (isLin) {
    document.documentElement.setAttribute('data-platform', 'linux');
    const trafficSpace = document.querySelector('.sidebar-traffic-space');
    if (trafficSpace) trafficSpace.style.height = '14px';
    const imgInput = document.getElementById('imagePathInput');
    if (imgInput && imgInput.placeholder.startsWith('/path/')) {
      imgInput.placeholder = '/path/to/image.iso, disk.qcow2, or archive.tar.zst';
    }
    const rulesBanner = document.querySelector('[data-i18n-html="rules_banner"]');
    if (rulesBanner) {
      rulesBanner.innerHTML = currentLang === 'id'
        ? '<strong>Sinkron Otomatis GParted (GPT Partition UUID):</strong> Semua aturan diikat ke <code>PARTUUID</code> permanen partisi. Mount otomatis ke <code>/run/media/&lt;user&gt;/</code> atau <code>/mnt/unimount/</code> dengan proteksi bentrok nama.'
        : '<strong>Automatic GParted Sync (GPT Partition UUID):</strong> All rules bind to each partition\'s permanent <code>PARTUUID</code>. Mounts cleanly to <code>/run/media/&lt;user&gt;/</code> or <code>/mnt/unimount/</code> with collision guards.';
    }
    const engTitle = document.querySelector('[data-i18n="engine_banner_title"]');
    if (engTitle) {
      engTitle.textContent = currentLang === 'id'
        ? '1-Click Setup: Tools Filesystem Linux & Daemon unimountd (systemd/OpenRC/runit)'
        : '1-Click Setup: Linux Filesystem Tools & unimountd Service (systemd/OpenRC/runit)';
    }
    const engDesc = document.querySelector('[data-i18n="engine_banner_desc"]');
    if (engDesc) {
      engDesc.textContent = currentLang === 'id'
        ? 'Pasang paket pendukung (ntfs-3g, exfatprogs, cryptsetup, qemu-utils, fuse3, apfs-fuse) dan aktifkan service root unimountd untuk auto-mount saat boot & 60s pre-shutdown guard.'
        : 'Install supporting Linux filesystem tools (ntfs-3g, exfatprogs, cryptsetup, qemu-utils, fuse3, apfs-fuse) and enable the root unimountd service for boot auto-mount & 60s pre-shutdown guard.';
    }
    const auditTitle = document.querySelector('[data-i18n="guard_audit_title"]');
    if (auditTitle) auditTitle.textContent = 'Real-Time Audit Log (/var/log/unimountd.log)';
    const initName = (sys && sys.init_system) ? sys.init_system : 'systemd';
    const chkShut = document.querySelector('[data-i18n-html="guard_chk_shutdown"]');
    if (chkShut) chkShut.innerHTML = `<strong>Safe Auto-Unmount on Restart / Shut Down</strong><span>Traps <code>logind PrepareForShutdown</code> + <code>SIGTERM</code> + <code>syncfs()</code> (60s Guard)</span>`;
    const chkJunk = document.querySelector('[data-i18n-html="guard_chk_antijunk"]');
    if (chkJunk) chkJunk.innerHTML = '<strong>Anti-OS Junk &amp; Indexer Guard</strong><span>Blocks Tracker/Baloo indexing (<code>.nomedia</code>/<code>.trackerignore</code>) &amp; sweeps cross-OS junk</span>';
    const chkBoot = document.querySelector('[data-i18n-html="guard_chk_boot"]');
    if (chkBoot) chkBoot.innerHTML = `<strong>Auto-Mount on System Startup (Boot)</strong><span>Runs automatically via <code>unimountd</code> (${escapeHtml(initName)} root service)</span>`;
  } else if (isBsdPlatform(data)) {
    const fl = (data && data.bsd_flavor) ? data.bsd_flavor.toUpperCase() : 'BSD';
    const rulesBanner = document.querySelector('[data-i18n-html="rules_banner"]');
    if (rulesBanner) {
      rulesBanner.innerHTML = currentLang === 'id'
        ? `<strong>Sinkron Otomatis ${escapeHtml(fl)} (GPT UUID / DUID / Wedge):</strong> Semua aturan diikat ke ID partisi permanen dan dimount rapi ke <code>/media/</code> dengan proteksi bentrok nama.`
        : `<strong>Automatic ${escapeHtml(fl)} Sync (GPT UUID / DUID / Wedge):</strong> All rules bind to permanent partition IDs and mount cleanly to <code>/media/</code> with collision guards.`;
    }
    const engTitle = document.querySelector('[data-i18n="engine_banner_title"]');
    if (engTitle) {
      engTitle.textContent = currentLang === 'id'
        ? `1-Click Setup: Paket FUSE ${fl} & Service unimountd (rc.d / rcctl)`
        : `1-Click Setup: ${fl} FUSE Engines & unimountd Service (rc.d / rcctl)`;
    }
    const engDesc = document.querySelector('[data-i18n="engine_banner_desc"]');
    if (engDesc) {
      engDesc.textContent = currentLang === 'id'
        ? 'UFS1/UFS2 & OpenZFS sudah native di kernel BSD. Klik untuk memasang paket FUSE tambahan (ntfs-3g, fusefs-ext2, fusefs-exfat, fusefs-hfsfuse, smartmontools) lewat pkg/pkgin/pkg_add.'
        : 'UFS1/UFS2 & OpenZFS are built into the BSD kernel. Click to install optional FUSE packages (ntfs-3g, fusefs-ext2, fusefs-exfat, fusefs-hfsfuse, smartmontools) via pkg/pkgin/pkg_add.';
    }
    const auditTitle = document.querySelector('[data-i18n="guard_audit_title"]');
    if (auditTitle) auditTitle.textContent = 'Real-Time Audit Log (/var/log/unimountd.log)';
    const chkShut = document.querySelector('[data-i18n-html="guard_chk_shutdown"]');
    if (chkShut) chkShut.innerHTML = '<strong>Safe Auto-Unmount on Restart / Shut Down</strong><span>Traps <code>rc.d shutdown</code> + <code>SIGTERM</code> + <code>sync(2)</code></span>';
    const chkJunk = document.querySelector('[data-i18n-html="guard_chk_antijunk"]');
    if (chkJunk) chkJunk.innerHTML = '<strong>Cross-OS Safe Hygiene Guard</strong><span>Prevents unwanted metadata pollution across multi-boot OS partitions</span>';
    const chkBoot = document.querySelector('[data-i18n-html="guard_chk_boot"]');
    if (chkBoot) chkBoot.innerHTML = '<strong>Auto-Mount on System Startup (Boot)</strong><span>Runs automatically via <code>unimountd</code> (<code>rc.d</code> / <code>rcctl</code> root service)</span>';
  }

  // Sidebar status pill summary
  const apfsOk = Boolean(eng.apfs_engine && eng.apfs_engine.installed);
  const hfsOk = Boolean(eng.hfs_engine && eng.hfs_engine.installed);
  const fuse3Ok = Boolean(eng.fuse3 && eng.fuse3.installed);
  const cryptoOk = Boolean(eng.crypto_engine && eng.crypto_engine.installed);
  const kernelFsOk = Boolean(eng.kernel_fs && eng.kernel_fs.installed);
  const readyCount = isWin
    ? [Boolean(eng.winfsp && eng.winfsp.installed), ntfsOk, apfsOk || hfsOk, extOk, Boolean(eng.btrfs_engine && eng.btrfs_engine.installed), ufsOk, zfsOk].filter(Boolean).length
    : isLin
      ? [kernelFsOk, fuse3Ok, ntfsOk, apfsOk || hfsOk, ufsOk || zfsOk, cryptoOk, Boolean(eng.hvf_bridge_engine && eng.hvf_bridge_engine.installed)].filter(Boolean).length
      : [macfuseOk && !macfuseReboot, ntfsOk, fuse2fsOk, ufsOk, zfsOk].filter(Boolean).length;
  const sideDot = document.getElementById('sidebarStatusDot');
  const sideText = document.getElementById('sidebarDaemonText');
  if (sideDot && sideText) {
    if ((isWin || isLin) && daemonActive) {
      sideDot.className = 'status-dot green';
      sideText.textContent = currentLang === 'id'
        ? `${isLin ? 'Daemon' : 'Service'} & ${readyCount} Engine Siap`
        : `${isLin ? 'Daemon' : 'Service'} & ${readyCount} ${readyCount === 1 ? 'Engine' : 'Engines'} Ready`;
    } else if (!isWin && !isLin && daemonActive && macfuseOk && !macfuseReboot) {
      sideDot.className = 'status-dot green';
      sideText.textContent = currentLang === 'id'
        ? `Daemon & ${readyCount} Engine Siap`
        : `Daemon & ${readyCount} Engines Ready`;
    } else if (!isWin && !isLin && macfuseReboot) {
      sideDot.className = 'status-dot amber';
      sideText.textContent = currentLang === 'id' ? 'Butuh 1x Restart Mac' : 'Restart Required';
    } else {
      sideDot.className = 'status-dot amber';
      sideText.textContent = currentLang === 'id' ? 'Mode User (Klik Setup)' : 'User Mode (Setup Needed)';
    }
  }

  // Detailed status pills in Engines tab
  const pills = [];
  if (isWin) {
    const winfspOk = Boolean(eng.winfsp && eng.winfsp.installed);
    const btrfsOk = Boolean(eng.btrfs_engine && eng.btrfs_engine.installed);
    pills.push(
      daemonActive
        ? `<span class="pill"><span class="dot green"></span> Windows Service: Active (SYSTEM)</span>`
        : `<span class="pill"><span class="dot amber"></span> User Mode (Run as Admin / MSI Service)</span>`
    );
    pills.push(`<span class="pill"><span class="dot ${apfsOk || hfsOk ? 'green' : 'amber'}"></span> ${apfsOk || hfsOk ? 'Apple APFS/HFS+: Active' : 'Apple APFS/HFS+: Optional'}</span>`);
    pills.push(`<span class="pill"><span class="dot ${winfspOk ? 'green' : 'amber'}"></span> ${winfspOk ? 'WinFsp (Non-WSL): Active' : 'WinFsp: Optional'}</span>`);
    pills.push(`<span class="pill"><span class="dot ${extOk ? 'green' : 'amber'}"></span> ${extOk ? 'EXT4 (Ext2Fsd/fuse2fs): Ready' : 'EXT4: Optional'}</span>`);
    pills.push(`<span class="pill"><span class="dot ${btrfsOk ? 'green' : 'amber'}"></span> ${btrfsOk ? 'WinBtrfs: Ready' : 'WinBtrfs: Optional'}</span>`);
    pills.push(`<span class="pill"><span class="dot ${hvOk ? 'green' : 'gray'}"></span> ${hvOk ? 'WHPX Hypervisor: Ready' : 'WHPX: Off'}</span>`);
  } else if (isLin) {
    const initLabel = (sys && sys.init_system && sys.init_system !== 'unknown') ? sys.init_system : 'daemon';
    const nbdOk = Boolean(eng.hvf_bridge_engine && eng.hvf_bridge_engine.qemu_installed);
    pills.push(
      daemonActive
        ? `<span class="pill"><span class="dot green"></span> ${escapeHtml(initLabel)} Service: Active (root)</span>`
        : `<span class="pill"><span class="dot amber"></span> User Mode (pkexec / Setup Needed)</span>`
    );
    pills.push(`<span class="pill"><span class="dot ${kernelFsOk ? 'green' : 'amber'}"></span> Kernel FS (EXT4/Btrfs/XFS/NTFS3): ${kernelFsOk ? 'Native' : 'Check'}</span>`);
    pills.push(`<span class="pill"><span class="dot ${fuse3Ok ? 'green' : 'amber'}"></span> FUSE3 Layer: ${fuse3Ok ? 'Active' : 'Missing'}</span>`);
    pills.push(`<span class="pill"><span class="dot ${apfsOk || hfsOk ? 'green' : 'amber'}"></span> Apple APFS/HFS+: ${apfsOk || hfsOk ? 'Ready' : 'Optional'}</span>`);
    pills.push(`<span class="pill"><span class="dot ${cryptoOk ? 'green' : 'amber'}"></span> Crypto (cryptsetup/LUKS2/BitLocker): ${cryptoOk ? 'Ready' : 'Optional'}</span>`);
    pills.push(`<span class="pill"><span class="dot ${nbdOk || hvOk ? 'green' : 'gray'}"></span> Loop / QEMU-NBD / KVM: ${nbdOk ? 'Ready' : 'Optional'}</span>`);
  } else {
    pills.push(
      daemonActive
        ? `<span class="pill"><span class="dot green"></span> ${t('status_root_daemon')}</span>`
        : `<span class="pill"><span class="dot amber"></span> ${t('status_user_mode')}</span>`
    );
    const macfuseText = macfuseOk ? (macfuseReboot ? t('status_macfuse_reboot') : t('status_macfuse_ok')) : t('status_macfuse_bundled');
    pills.push(`<span class="pill"><span class="dot ${macfuseOk && !macfuseReboot ? 'green' : 'amber'}"></span> ${macfuseText}</span>`);
    pills.push(`<span class="pill"><span class="dot ${ntfsOk ? 'green' : 'amber'}"></span> ${ntfsOk ? t('status_ntfs_ok') : t('status_ntfs_missing')}</span>`);
    const extText = fuse2fsOk ? t('status_ext4_ready') : (extOk ? t('status_ext4_e2fsck') : t('status_ext4_missing'));
    pills.push(`<span class="pill"><span class="dot ${fuse2fsOk ? 'green' : 'amber'}"></span> ${extText}</span>`);
    pills.push(`<span class="pill"><span class="dot ${ufsOk ? 'green' : 'amber'}"></span> ${ufsOk ? t('status_ufs_ok') : t('status_ufs_missing')}</span>`);
    pills.push(`<span class="pill"><span class="dot ${hvOk ? 'green' : 'gray'}"></span> ${hvOk ? t('status_hvf_active') : t('status_hvf_off')}</span>`);
  }

  const pillsEl = document.getElementById('statusPills');
  if (pillsEl) pillsEl.innerHTML = pills.join('');

  const locTime = new Date().toLocaleTimeString(currentLang === 'id' ? 'id-ID' : 'en-US');
  const scanEl = document.getElementById('lastScanTime');
  if (scanEl) scanEl.textContent = t('update_time_prefix') + locTime;

  const banner = document.getElementById('setupBanner');
  const engineSetupBox = document.getElementById('engineSetupBox');

  if (isWin) {
    if (eng.fast_startup_enabled) {
      banner.innerHTML = `
        <div class="alert-banner">
          <div>
            <strong>Multi-Boot Warning: Windows Fast Startup is Enabled</strong>
            <div style="font-size:12px;color:var(--text-secondary);margin-top:2px;">Fast Startup (HiberbootEnabled=1) leaves NTFS partitions dirty when booting into macOS or Linux. Disable it for 100% safe multi-booting.</div>
          </div>
          <button class="btn btn-primary" onclick="disableFastStartup()">Disable Fast Startup</button>
        </div>
      `;
    } else if (!daemonActive) {
      banner.innerHTML = `
        <div class="alert-banner">
          <div>
            <strong>UniMount Windows Service Not Running as SYSTEM</strong>
            <div style="font-size:12px;color:var(--text-secondary);margin-top:2px;">Install via UniMount MSI or click Setup to enable the privileged Windows Service (PRESHUTDOWN Guard) and optional Non-WSL drivers (WinFsp, WinBtrfs, QEMU WHPX).</div>
          </div>
          <button class="btn btn-primary" onclick="runOneClickSetup()">Install Drivers &amp; Enable Service</button>
        </div>
      `;
    } else {
      banner.innerHTML = '';
    }
    const winfspOk = Boolean(eng.winfsp && eng.winfsp.installed);
    const qemuOk = Boolean(eng.hvf_bridge_engine && eng.hvf_bridge_engine.qemu_installed);
    const btnSetup = document.getElementById('btnEngineSetup');
    if (engineSetupBox) {
      engineSetupBox.style.display = 'flex';
      if (btnSetup) {
        if (daemonActive && winfspOk && qemuOk) {
          btnSetup.textContent = currentLang === 'id' ? '✓ Sudah Terinstall' : '✓ Installed';
          btnSetup.disabled = true;
          btnSetup.className = 'btn btn-secondary';
          btnSetup.onclick = null;
        } else if (daemonActive && winfspOk) {
          btnSetup.textContent = currentLang === 'id' ? '✓ WinFsp Terinstall (Tambah QEMU/Opsional)' : '✓ WinFsp Installed (Add Optional Tools)';
          btnSetup.disabled = false;
          btnSetup.className = 'btn btn-secondary';
          btnSetup.onclick = () => runOneClickSetup(true);
        } else {
          btnSetup.textContent = currentLang === 'id' ? 'Install WinFsp & Drivers' : 'Install WinFsp & Drivers';
          btnSetup.disabled = false;
          btnSetup.className = 'btn btn-primary';
          btnSetup.onclick = () => runOneClickSetup(false);
        }
      }
    }
  } else if (isLin) {
    const alerts = data.storage_alerts || [];
    let linBanner = '';
    if (alerts.length > 0) {
      const latest = alerts[alerts.length - 1];
      const latestMsg = latest.summary || latest.raw_line || 'Kernel storage error detected';
      linBanner += `
        <div class="alert-banner" style="border-color:var(--accent-red,#ef4444);margin-bottom:10px;">
          <div>
            <strong>🚨 Kernel Storage Alert (/dev/kmsg) — ${alerts.length} Event(s) Detected</strong>
            <div style="font-size:12px;color:var(--text-secondary);margin-top:2px;">Latest [${escapeHtml(latest.category || 'KERNEL')}]: <span class="mono">${escapeHtml(latestMsg.slice(0, 160))}</span></div>
          </div>
          <button class="btn btn-danger-soft" onclick="openStorageAlertsModal()">Inspect Alerts</button>
        </div>
      `;
    }
    if (!daemonActive) {
      linBanner += `
        <div class="alert-banner">
          <div>
            <strong>${currentLang === 'id' ? 'UniMount Linux Daemon (unimountd) Belum Aktif sebagai Root' : 'UniMount Linux Daemon (unimountd) Not Running as Root'}</strong>
            <div style="font-size:12px;color:var(--text-secondary);margin-top:2px;">${currentLang === 'id'
              ? 'Klik Setup untuk memasang dependensi filesystem & mengaktifkan service unimountd (60s Pre-Shutdown Guard, 15s syncfs Watchdog & BLKROSET Write-Blocker).'
              : 'Click Setup to install filesystem tools & enable the root unimountd service (60s Pre-Shutdown Guard, 15s syncfs Watchdog & BLKROSET Write-Blocker).'}</div>
          </div>
          <button class="btn btn-primary" onclick="runOneClickSetup(false)">${currentLang === 'id' ? 'Install Tools & Aktifkan Daemon' : 'Install Tools & Enable Daemon'}</button>
        </div>
      `;
    }
    banner.innerHTML = linBanner;
    const btnSetup = document.getElementById('btnEngineSetup');
    const qemuOk = Boolean(eng.hvf_bridge_engine && eng.hvf_bridge_engine.qemu_installed);
    if (engineSetupBox) {
      engineSetupBox.style.display = 'flex';
      if (btnSetup) {
        if (daemonActive && fuse3Ok && ntfsOk && cryptoOk && qemuOk) {
          btnSetup.textContent = currentLang === 'id' ? '✓ Semua Engine & Daemon Siap' : '✓ All Engines & Daemon Ready';
          btnSetup.disabled = true;
          btnSetup.className = 'btn btn-secondary';
          btnSetup.onclick = null;
        } else if (daemonActive && fuse3Ok && ntfsOk) {
          btnSetup.textContent = currentLang === 'id' ? '✓ Core Siap (Tambah Tools Opsional)' : '✓ Core Ready (Add Optional Tools)';
          btnSetup.disabled = false;
          btnSetup.className = 'btn btn-secondary';
          btnSetup.onclick = () => runOneClickSetup(true);
        } else {
          btnSetup.textContent = currentLang === 'id' ? 'Install Tools & Aktifkan Service' : 'Install Tools & Enable Service';
          btnSetup.disabled = false;
          btnSetup.className = 'btn btn-primary';
          btnSetup.onclick = () => runOneClickSetup(false);
        }
      }
    }
  } else if (isBsdPlatform(data)) {
    const bsdRootActive = Boolean((data && data.is_root) || (data && data.daemon && data.daemon.is_root));
    const hasNtfs = Boolean(eng && eng.ntfs_3g);
    const hasExt2 = Boolean(eng && eng.fuse_ext2);
    if (!bsdRootActive) {
      banner.innerHTML = `
        <div class="alert-banner">
          <div>
            <strong>${currentLang === 'id' ? 'UniMount BSD Daemon (unimountd) Belum Aktif sebagai Root' : 'UniMount BSD Daemon (unimountd) Not Running as Root'}</strong>
            <div style="font-size:12px;color:var(--text-secondary);margin-top:2px;">${currentLang === 'id'
              ? 'Aktifkan service root unimountd lewat rc.d / rcctl agar mount & proteksi shutdown berjalan penuh.'
              : 'Enable the root unimountd service via rc.d / rcctl for full mount & shutdown guard support.'}</div>
          </div>
          <button class="btn btn-primary" onclick="runOneClickSetup(false)">${currentLang === 'id' ? 'Pasang Paket BSD' : 'Install BSD Engines'}</button>
        </div>
      `;
    } else {
      banner.innerHTML = '';
    }
    const btnSetup = document.getElementById('btnEngineSetup');
    if (engineSetupBox) {
      engineSetupBox.style.display = 'flex';
      if (btnSetup) {
        if (bsdRootActive && hasNtfs && hasExt2) {
          btnSetup.textContent = currentLang === 'id' ? '✓ BSD Daemon & FUSE Siap' : '✓ BSD Daemon & FUSE Ready';
          btnSetup.disabled = false;
          btnSetup.className = 'btn btn-secondary';
          btnSetup.onclick = () => runOneClickSetup(true);
        } else {
          btnSetup.textContent = currentLang === 'id' ? 'Install Paket FUSE BSD (pkg)' : 'Install BSD FUSE Packages';
          btnSetup.disabled = false;
          btnSetup.className = 'btn btn-primary';
          btnSetup.onclick = () => runOneClickSetup(false);
        }
      }
    }
  } else if (!daemonActive || !macfuseOk || !sys.plist_installed) {
    banner.innerHTML = `
      <div class="alert-banner">
        <div>
          <strong>${t('banner_setup_title')}</strong>
          <div style="font-size:12px;color:var(--text-secondary);margin-top:2px;">${t('banner_setup_desc')}</div>
        </div>
        <button class="btn btn-primary" onclick="runOneClickSetup()">${t('banner_setup_btn')}</button>
      </div>
    `;
    if (engineSetupBox) engineSetupBox.style.display = 'flex';
  } else if (macfuseReboot) {
    banner.innerHTML = `
      <div class="alert-banner success">
        <div>
          <strong>${t('banner_reboot_title')}</strong>
          <div style="font-size:12px;color:var(--text-secondary);margin-top:2px;">${t('banner_reboot_desc')}</div>
        </div>
      </div>
    `;
    if (engineSetupBox) engineSetupBox.style.display = 'flex';
  } else {
    banner.innerHTML = '';
    if (engineSetupBox) engineSetupBox.style.display = 'none';
  }
}

function toggleMetaPanel(uuid) {
  if (_expandedMetaIds.has(uuid)) {
    _expandedMetaIds.delete(uuid);
  } else {
    _expandedMetaIds.add(uuid);
  }
  const panel = document.getElementById('meta_' + uuid);
  const arrow = document.getElementById('meta_arrow_' + uuid);
  if (panel) panel.classList.toggle('open', _expandedMetaIds.has(uuid));
  if (arrow) arrow.textContent = _expandedMetaIds.has(uuid) ? '▴' : '▾';
}

function copyGptUuid(uuid) {
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(uuid).then(() => {
      showToast('Copied GPT UUID: ' + uuid, 2200);
    }).catch(() => showToast(uuid, 2200));
  } else {
    showToast(uuid, 2200);
  }
}

function renderProfileSwitcher(data) {
  const activeProfile = data.mount_profile || (data.config && data.config.global_settings && data.config.global_settings.mount_profile) || 'normal';
  const btns = document.querySelectorAll('#profileSwitcherBar .profile-btn');
  btns.forEach(btn => {
    btn.classList.toggle('active', btn.dataset.profile === activeProfile);
  });
}

async function setMountProfile(profile) {
  const res = await callApi('set_mount_profile', { profile });
  if (res && res.success) {
    showToast(res.message || `Profile switched to ${profile}`);
    await refreshStatus();
  } else {
    showToast((res && res.message) || 'Gagal mengubah Mount Profile.');
  }
}

function renderPartitions(data) {
  const list = document.getElementById('partitionList');
  const allParts = data.partitions || [];
  const activeProfile = data.mount_profile || (data.config && data.config.global_settings && data.config.global_settings.mount_profile) || 'normal';
  const parts = allParts.filter(p => {
    if (p.rule && p.rule.ignored === true) return false;
    if (activeProfile === 'minimalist' && p.is_system_partition === true) return false;
    return true;
  });
  const hiddenCount = allParts.length - parts.length;
  if (!hasStateChanged('partitions', { parts, hiddenCount, activeProfile, ufs: data.engines?.ufs_engine?.rw_capable, expanded: [..._expandedMetaIds] })) return;
  if (parts.length === 0) {
    const emptyMsg = hiddenCount > 0
      ? `${hiddenCount} partition(s) hidden by Per-UUID Rules.`
      : (isWindowsPlatform(data)
        ? (currentLang === 'id' ? 'Tidak ada partisi eksternal / non-sistem yang terdeteksi.' : 'No external or non-system partitions detected.')
        : t('no_partitions'));
    list.innerHTML = `<div class="empty-card">${emptyMsg}</div>`;
    return;
  }

  const ufsRwCapable = Boolean(data.engines && data.engines.ufs_engine && data.engines.ufs_engine.rw_capable);

  list.innerHTML = parts.map(p => {
    const fsClass = fsBadgeClass(p.filesystem);
    const fsUpper = escapeHtml((p.filesystem || 'DISK').toUpperCase());
    const rule = p.rule || {};
    const autoBootOn = Boolean(rule.auto_mount_boot);

    let statusClass = 'off';
    let statusLabel = t('unmounted');
    let pathLabel = p.target_mount_point || '';

    if (p.mounted && p.read_write) {
      statusClass = 'rw';
      statusLabel = t('mount_rw');
      pathLabel = p.mount_point || p.target_mount_point;
    } else if (p.mounted && p.apple_ro_trap) {
      statusClass = 'ro';
      statusLabel = t('apple_ro_trap');
      pathLabel = p.mount_point || p.target_mount_point;
    } else if (p.mounted) {
      statusClass = 'ro';
      statusLabel = t('mount_ro');
      pathLabel = p.mount_point || p.target_mount_point;
    } else if (p.encrypted) {
      statusClass = 'ro';
      statusLabel = t('locked_encrypted');
    }

    const totalBytes = p.size_bytes || 0;
    const freeBytes = p.free_bytes || 0;
    const hasFree = totalBytes > 0 && freeBytes > 0 && freeBytes <= totalBytes;
    const usedBytes = hasFree ? (totalBytes - freeBytes) : 0;
    const usedPct = hasFree ? Math.min(100, Math.max(2, Math.round((usedBytes / totalBytes) * 100))) : (p.mounted ? 100 : 0);

    const storageText = hasFree
      ? `<span><strong>${formatBytes(usedBytes)}</strong> ${t('meta_used_of')} ${formatBytes(totalBytes)}</span><span>${formatBytes(freeBytes)} ${t('meta_free')}</span>`
      : `<span><strong>${formatBytes(totalBytes)}</strong></span><span>${p.mounted ? (p.read_write ? 'R/W' : 'R/O') : t('unmounted')}</span>`;

    const isHostOs = Boolean(p.is_host_os_drive);
    const apfsRwCapable = Boolean(data.engines && data.engines.apfs_engine && data.engines.apfs_engine.rw_capable);
    const isUfsLocked = p.filesystem === 'ufs' && !ufsRwCapable;
    const isApfsLocked = isLinuxPlatform(data) && p.filesystem === 'apfs' && !apfsRwCapable;
    const isBfsLocked = isLinuxPlatform(data) && p.filesystem === 'bfs';
    const isRoOnlyDriver = isUfsLocked || isApfsLocked || isBfsLocked;
    const roOnlyTip = isApfsLocked
      ? 'apfs-fuse is Read-Only (safe for macOS APFS containers)'
      : (isBfsLocked ? 'Linux kernel BeFS driver is Read-Only' : 'Install fuse-ufs for UFS R/W');
    const isWriteBlocked = rule.write_blocker === true;
    const rwBtnText = (p.mounted && p.apple_ro_trap) ? t('btn_remount_rw') : t('btn_mount_rw');
    const rwBtn = isWriteBlocked
      ? `<button class="btn btn-secondary" disabled title="Strict Write-Blocker Active (0-bit Read-Only)">🛡 ${t('wb_active_badge')}</button>`
      : (isRoOnlyDriver
        ? `<button class="btn btn-secondary" disabled title="${roOnlyTip}">${t('btn_ro_only')}</button>`
        : `<button class="btn btn-success" onclick="mountPart('${escapeJsAttr(p.gpt_uuid)}', 'rw')">${rwBtnText}</button>`);

    let primaryRowHtml = '';
    let secondaryRowHtml = '';

    if (isHostOs) {
      // Active Host OS Drive (Windows C:\ or Linux /, /boot, /home): NEVER show mount/unmount/R/O/write-blocker!
      const isLinHost = isLinuxPlatform(data);
      primaryRowHtml = `
        <button class="btn btn-primary" onclick="checkHealth('${escapeJsAttr(p.gpt_uuid)}', '${escapeJsAttr(p.bsd_name)}')">🔍 ${isLinHost ? (currentLang === 'id' ? 'Cek Superblock' : 'Check Superblock') : (currentLang === 'id' ? 'Cek Dirty Bit' : 'Check Dirty Bit')}</button>
        <button class="btn btn-secondary" onclick="openFinder('${escapeJsAttr(p.mount_point)}')">${openLabel(data)}</button>
      `;
      secondaryRowHtml = `
        ${isLinHost ? '' : `<button class="btn btn-amber" onclick="repairDisk('${escapeJsAttr(p.gpt_uuid)}', '${escapeJsAttr(p.bsd_name)}')">🩺 ${currentLang === 'id' ? 'Online CheckDisk' : 'CheckDisk (/scan)'}</button>`}
        <button class="btn btn-secondary" onclick="runBenchmark('${escapeJsAttr(p.gpt_uuid)}', '${escapeJsAttr(p.bsd_name)}')">⚡ Quick I/O</button>
        <button class="btn btn-secondary" onclick="checkLockingApps('${escapeJsAttr(p.gpt_uuid)}', '${escapeJsAttr(p.bsd_name)}')">${locksLabel(data)}</button>
      `;
    } else if (p.mounted && p.read_write) {
      primaryRowHtml = `
        <button class="btn btn-secondary" onclick="unmountPart('${escapeJsAttr(p.gpt_uuid)}', false)">${t('btn_unmount')}</button>
        <button class="btn btn-secondary" onclick="openFinder('${escapeJsAttr(p.mount_point)}')">${openLabel(data)}</button>
      `;
      secondaryRowHtml = `
        <button class="btn btn-secondary" onclick="mountPart('${escapeJsAttr(p.gpt_uuid)}', 'ro')">${t('btn_mount_ro')}</button>
        <button class="btn btn-secondary" onclick="checkHealth('${escapeJsAttr(p.gpt_uuid)}', '${escapeJsAttr(p.bsd_name)}')">${t('btn_check_health')}</button>
        <button class="btn btn-secondary" onclick="runBenchmark('${escapeJsAttr(p.gpt_uuid)}', '${escapeJsAttr(p.bsd_name)}')">⚡ Quick I/O</button>
        <button class="btn btn-secondary" onclick="checkLockingApps('${escapeJsAttr(p.gpt_uuid)}', '${escapeJsAttr(p.bsd_name)}')">${locksLabel(data)}</button>
      `;
    } else if (p.mounted) {
      primaryRowHtml = `
        ${rwBtn}
        <button class="btn btn-secondary" onclick="openFinder('${escapeJsAttr(p.mount_point)}')">${openLabel(data)}</button>
      `;
      secondaryRowHtml = `
        <button class="btn btn-danger-soft" onclick="unmountPart('${escapeJsAttr(p.gpt_uuid)}', false)">${t('btn_unmount')}</button>
        <button class="btn btn-secondary" onclick="checkHealth('${escapeJsAttr(p.gpt_uuid)}', '${escapeJsAttr(p.bsd_name)}')">${t('btn_check_health')}</button>
        <button class="btn btn-secondary" onclick="runBenchmark('${escapeJsAttr(p.gpt_uuid)}', '${escapeJsAttr(p.bsd_name)}')">⚡ Quick I/O</button>
        <button class="btn btn-secondary" onclick="checkLockingApps('${escapeJsAttr(p.gpt_uuid)}', '${escapeJsAttr(p.bsd_name)}')">${locksLabel(data)}</button>
      `;
    } else if (p.encrypted) {
      primaryRowHtml = `
        <button class="btn btn-primary" onclick="openUnlockModal('${escapeJsAttr(p.gpt_uuid)}', '${escapeJsAttr(p.resolved_name)}', '${escapeJsAttr(p.encryption_type || p.filesystem)}')">${t('btn_unlock_mount')}</button>
        <button class="btn btn-secondary" disabled>${openLabel(data)}</button>
      `;
      secondaryRowHtml = `
        <button class="btn btn-secondary" onclick="checkHealth('${escapeJsAttr(p.gpt_uuid)}', '${escapeJsAttr(p.bsd_name)}')">${t('btn_check_health')}</button>
        <button class="btn btn-secondary" onclick="switchTab('engines')">Engines</button>
      `;
    } else {
      primaryRowHtml = `
        ${rwBtn}
        <button class="btn btn-secondary" onclick="mountPart('${escapeJsAttr(p.gpt_uuid)}', 'ro')">${t('btn_mount_ro')}</button>
      `;
      secondaryRowHtml = `
        <button class="btn btn-secondary" onclick="checkHealth('${escapeJsAttr(p.gpt_uuid)}', '${escapeJsAttr(p.bsd_name)}')">${t('btn_check_health')}</button>
        <button class="btn btn-secondary" disabled>${openLabel(data)}</button>
      `;
    }

    const isMetaOpen = _expandedMetaIds.has(p.gpt_uuid);
    const engineBadge = p.engine_label ? `<span class="engine-mini-badge">${escapeHtml(p.engine_label)}</span>` : '';
    const smartBadge = (p.smart_temp_c !== null && p.smart_temp_c !== undefined)
      ? `<span class="smart-mini-badge" title="S.M.A.R.T. Temperature${p.smart_health ? ' · ' + escapeHtml(p.smart_health) : ''}">🌡 ${p.smart_temp_c}°C</span>`
      : '';
    const usbBadge = ((isLinuxPlatform(data) || !isWindowsPlatform(data)) && p.usb_bottleneck)
      ? `<span class="smart-mini-badge" style="border-color:var(--accent-amber,#f59e0b);color:var(--accent-amber,#f59e0b);" title="USB 2.0 Bottleneck Detected (${escapeHtml(String(p.usb_speed_mbps || 480))} Mbps) — Connect to a USB 3.x port for full NVMe/SSD speed">⚡ USB 2.0</span>`
      : '';
    const luksTokensBadge = (isLinuxPlatform(data) && Array.isArray(p.luks_tokens) && p.luks_tokens.length > 0)
      ? `<span class="engine-mini-badge" title="LUKS2 Hardware Token Enrolled: ${escapeHtml(p.luks_tokens.join(', '))}">🔑 ${escapeHtml(p.luks_tokens.map(tk => tk.replace('systemd-', '').toUpperCase()).join('/'))}</span>`
      : '';
    if (isLinuxPlatform(data) && !isHostOs) {
      const linExtras = [];
      if (['ext4', 'ext3', 'btrfs', 'xfs', 'f2fs'].includes(p.filesystem) && !p.encrypted) {
        linExtras.push(`<button class="btn btn-secondary" title="1-Click Linux OS Rescue & Chroot Mount" onclick="mountLinuxRescue('${escapeJsAttr(p.gpt_uuid)}', '${escapeJsAttr(p.resolved_name)}')">🚑 Rescue</button>`);
      }
      if (p.filesystem === 'btrfs') {
        linExtras.push(`<button class="btn btn-secondary" title="Btrfs Subvolumes, Snapper & Timeshift Time-Travel" onclick="openBtrfsSubvolsModal('${escapeJsAttr(p.gpt_uuid)}', '${escapeJsAttr(p.resolved_name)}')">🌿 Subvols</button>`);
      }
      if (p.filesystem === 'ntfs') {
        linExtras.push(`<button class="btn btn-secondary" title="Configure Steam & Proton NTFS Library Guard (compatdata symlink)" onclick="setupSteamNtfs('${escapeJsAttr(p.gpt_uuid)}', '${escapeJsAttr(p.resolved_name)}')">🎮 Steam Guard</button>`);
      }
      if (!p.encrypted) {
        linExtras.push(`<button class="btn btn-secondary" title="0-Bit-Intact RAM Copy-on-Write Sandbox (overlayfs + tmpfs)" onclick="mountLinuxCowSandbox('${escapeJsAttr(p.gpt_uuid)}', '${escapeJsAttr(p.resolved_name)}')">🧪 CoW</button>`);
      }
      if (p.mounted && p.read_write) {
        linExtras.push(`<button class="btn btn-secondary" title="Safe SSD TRIM (fstrim -v)" onclick="runLinuxFstrim('${escapeJsAttr(p.gpt_uuid)}', '${escapeJsAttr(p.resolved_name)}')">✂️ fstrim</button>`);
      }
      if (p.mounted) {
        linExtras.push(`<button class="btn btn-secondary" title="Expose mounted partition to QEMU/KVM via virtiofsd" onclick="openVirtiofsModal('${escapeJsAttr(p.gpt_uuid)}', '${escapeJsAttr(p.resolved_name)}')">🖥 virtiofs</button>`);
      }
      const smartBad = Boolean(p.smart_health && !/^(passed|ok|healthy)$/i.test(String(p.smart_health).trim()));
      linExtras.push(`<button class="btn ${smartBad ? 'btn-amber' : 'btn-secondary'}" title="GNU ddrescue Bad-Sector Cloning & Live Mount R/O (BLKROSET)" onclick="openDdrescueModal('${escapeJsAttr(p.gpt_uuid)}', '${escapeJsAttr(p.resolved_name)}')">🛟 Clone</button>`);
      linExtras.push(`<button class="btn btn-secondary" title="Forensic Chain-of-Custody BLAKE3 + SHA-256 Hash" onclick="runForensicHash('${escapeJsAttr(p.gpt_uuid)}', '${escapeJsAttr(p.resolved_name)}', ${isWriteBlocked})">🔐 Hash</button>`);
      secondaryRowHtml += linExtras.join('');
    } else if (!isWindowsPlatform(data) && !isLinuxPlatform(data) && !isHostOs && data.capabilities) {
      secondaryRowHtml += `<button class="btn btn-secondary" title="Forensic Chain-of-Custody BLAKE3 + SHA-256 Hash (F_NOCACHE)" onclick="runForensicHash('${escapeJsAttr(p.gpt_uuid)}', '${escapeJsAttr(p.resolved_name)}', ${isWriteBlocked})">🔐 Hash</button>`;
      if (!p.internal) {
        secondaryRowHtml += `<button class="btn btn-secondary" title="Software USB/Thunderbolt Port Reset" onclick="runMacosUsbReset('${escapeJsAttr(p.bsd_name)}', '${escapeJsAttr(p.resolved_name)}')">🔌 USB Reset</button>`;
      }
    }
    const siblingOsBadge = (!isHostOs && p.sibling_os_root)
      ? `<span class="engine-mini-badge" style="border-color:var(--accent-amber,#f59e0b);color:var(--accent-amber,#f59e0b);" title="Sibling ${escapeHtml(p.sibling_os_root)} OS Root Partition — Root-directory hygiene clutter writes blocked automatically">🛡 Sibling ${escapeHtml(p.sibling_os_root)} OS</span>`
      : '';
    const isDirtySb = p.superblock_state === 'dirty' || p.superblock_state === 'hibernated' || p.superblock_state === 'corrupted';
    const dirtyWarningHtml = isDirtySb ? `
      <div class="dirty-warning-strip">
        <span>⚠️ ${p.superblock_state === 'corrupted' ? 'Superblock CRC32C Check-Hash Corrupted' : `Dirty Bit / Fast Startup (${escapeHtml(p.superblock_state)})`}</span>
        <button class="btn btn-amber btn-sm" onclick="checkHealth('${escapeJsAttr(p.gpt_uuid)}', '${escapeJsAttr(p.bsd_name)}')">Quick Check</button>
      </div>` : '';

    return `
      <article class="part-card">
        <div class="part-card-head">
          <div class="part-card-identity">
            <div class="part-name" title="${escapeHtml(p.resolved_name)}">${escapeHtml(p.resolved_name)}</div>
            <div class="part-bsd">${escapeHtml(formatDevicePath(p.bsd_name, data))}</div>
          </div>
          <div class="part-head-badges">
            ${siblingOsBadge}
            ${engineBadge}
            ${luksTokensBadge}
            ${usbBadge}
            ${smartBadge}
            <span class="fs-badge ${fsClass}">${fsUpper}</span>
            ${isHostOs
              ? `<span class="boot-pill on" title="Active Host OS System Partition — Protected">🛡 SYSTEM OS</span>`
              : `<span class="boot-pill ${autoBootOn ? 'on' : 'off'}">${autoBootOn ? t('auto_boot_on') : t('auto_boot_off')}</span>`}
          </div>
        </div>

        ${dirtyWarningHtml}

        <div class="part-status-row">
          <span class="mount-state ${statusClass}">
            <span class="dot ${statusClass === 'rw' ? 'green' : (statusClass === 'ro' ? 'amber' : 'gray')}"></span>
            ${isHostOs ? (currentLang === 'id' ? 'Sistem OS Aktif (Dilindungi)' : 'Active System OS (Protected)') : statusLabel}
          </span>
          <span class="mount-path-chip" title="${escapeHtml(pathLabel)}">${escapeHtml(pathLabel)}</span>
        </div>

        <div class="storage-bar-wrap">
          <div class="storage-track">
            <div class="storage-fill ${fsClass}" style="width: ${usedPct}%"></div>
          </div>
          <div class="storage-stats">${storageText}</div>
        </div>

        ${isHostOs ? `
        <div class="write-blocker-row" style="cursor:default;opacity:0.9;">
          <span class="wb-label-group">
            <span>🛡️</span>
            <span>${isLinuxPlatform(data)
              ? (currentLang === 'id' ? 'Partisi Sistem Linux Aktif Dilindungi (Unmount / R/O Dinonaktifkan)' : 'Active Linux OS Partition Protected (Mount/Unmount Disabled)')
              : isWindowsPlatform(data)
                ? (currentLang === 'id' ? 'Partisi Sistem Windows Dilindungi (Unmount / R/O Dinonaktifkan)' : 'Protected Windows System Drive (Mount/Unmount Disabled)')
                : (currentLang === 'id' ? 'Partisi Sistem macOS / Bootloader Dilindungi (Unmount / R/O Dinonaktifkan)' : 'Active macOS System / Bootloader Partition Protected')}</span>
          </span>
        </div>` : `
        <label class="write-blocker-row ${isWriteBlocked ? 'active' : ''}">
          <span class="wb-label-group">
            <span>🛡</span>
            <span>${t('wb_label')}</span>
          </span>
          <div class="switch-wrap" style="transform:scale(0.84);transform-origin:right center;">
            <input type="checkbox" ${isWriteBlocked ? 'checked' : ''} onchange="toggleWriteBlocker('${escapeJsAttr(p.gpt_uuid)}', this.checked)">
            <span class="switch-slider"></span>
          </div>
        </label>`}

        <button class="part-details-toggle" onclick="toggleMetaPanel('${escapeJsAttr(p.gpt_uuid)}')">
          <span>${t('meta_details_toggle')}</span>
          <span id="meta_arrow_${escapeHtml(p.gpt_uuid)}">${isMetaOpen ? '▴' : '▾'}</span>
        </button>

        <div class="part-meta-panel ${isMetaOpen ? 'open' : ''}" id="meta_${escapeHtml(p.gpt_uuid)}">
          <div class="meta-row">
            <span class="meta-label">${t('meta_target_mount')}</span>
            <span class="meta-val mono">${escapeHtml(p.target_mount_point)}</span>
          </div>
          <div class="meta-row">
            <span class="meta-label">${t('meta_name_source')}</span>
            <span class="meta-val">${escapeHtml(p.naming_source)}</span>
          </div>
          <div class="meta-row">
            <span class="meta-label">${t('meta_gpt_name')}</span>
            <span class="meta-val mono">${escapeHtml(p.gpt_name || '-')}</span>
          </div>
          <div class="meta-row">
            <span class="meta-label">${t('meta_fs_label')}</span>
            <span class="meta-val mono">${escapeHtml(p.fs_label || '-')}</span>
          </div>
          <div class="meta-row">
            <span class="meta-label">${t('meta_gpt_uuid')}</span>
            <button class="copy-uuid-btn" onclick="copyGptUuid('${escapeJsAttr(p.gpt_uuid)}')" title="Click to copy UUID">${escapeHtml(p.gpt_uuid)}</button>
          </div>
          ${isHostOs ? '' : `
          <div class="meta-row">
            <span class="meta-label">Symlink Pin</span>
            <button class="copy-uuid-btn" onclick="editSymlinkPin('${escapeJsAttr(p.gpt_uuid)}', '${escapeJsAttr(rule.symlink_path || '')}')">${escapeHtml(rule.symlink_path || (isWindowsPlatform(data) ? 'Set C:\\mnt\\... (optional)' : 'Set ~/mnt/... (optional)'))}</button>
          </div>`}
        </div>

        <div class="part-actions">
          <div class="action-row-primary">${primaryRowHtml}</div>
          <div class="action-row-secondary">${secondaryRowHtml}</div>
        </div>
      </article>
    `;
  }).join('');
}

function toggleCustomNameInput(uid) {
  const sel = document.getElementById('naming_' + uid);
  const inp = document.getElementById('cname_' + uid);
  if (sel && inp) {
    inp.disabled = sel.value !== 'custom';
  }
}

function renderRules(data) {
  const container = document.getElementById('rulesContainer');
  if (!container) return;
  if (currentTabId === 'rules' && (_rulesDirty || (document.activeElement && container.contains(document.activeElement)))) {
    return;
  }
  const parts = (data.partitions || []).filter(p => !p.is_host_os_drive);
  const ufsRwCapable = Boolean(data.engines && data.engines.ufs_engine && data.engines.ufs_engine.rw_capable);
  const apfsRwCapable = Boolean(data.engines && data.engines.apfs_engine && data.engines.apfs_engine.rw_capable);
  const isWin = isWindowsPlatform(data);
  const isLin = isLinuxPlatform(data);
  if (!hasStateChanged('rules', {
    parts: parts.map(p => ({ u: p.gpt_uuid, n: p.resolved_name, fs: p.filesystem, r: p.rule })),
    ufsRwCapable,
    apfsRwCapable,
    isWin,
    isLin
  })) {
    return;
  }

  const namingLabel = isWin
    ? (currentLang === 'id' ? 'Mode Label Volume di File Explorer' : 'Volume Naming Mode in File Explorer')
    : isLin
      ? (currentLang === 'id' ? 'Mode Label Volume di File Manager' : 'Volume Naming Mode in File Manager')
      : t('rule_naming_mode');
  const antiJunkLabel = isWin
    ? (currentLang === 'id' ? 'Aktifkan Proteksi Anti-Sampah Windows (Thumbs.db & desktop.ini)' : 'Enable Anti-Windows Junk Protection (Thumbs.db & desktop.ini)')
    : isLin
      ? (currentLang === 'id' ? 'Aktifkan Proteksi Anti-Sampah & Indexer (.nomedia / .trackerignore)' : 'Enable Anti-OS Junk & Indexer Protection (.nomedia / .trackerignore)')
      : t('rule_anti_junk');
  const defaultDiskLabel = isWin
    ? (currentLang === 'id' ? 'Ikon Disk Default Sistem' : 'Default System Disk')
    : isLin
      ? (currentLang === 'id' ? 'Ikon Disk Default Linux' : 'Default Linux Disk')
      : 'Default macOS Disk';

  container.innerHTML = parts.map(p => {
    const r = p.rule || {};
    const uid = p.gpt_uuid;
    const uidEsc = escapeHtml(uid);
    const uidJs = escapeJsAttr(uid);
    const isLinux = isLin
      ? ['ntfs', 'exfat', 'fat32', 'fat16', 'hfs+', 'ext4', 'ext3', 'ext2', 'btrfs'].includes(p.filesystem)
      : ['ext4', 'ext3', 'ext2', 'btrfs'].includes(p.filesystem);
    const isUfsLocked = (p.filesystem === 'ufs' && !ufsRwCapable)
      || (isLin && p.filesystem === 'apfs' && !apfsRwCapable)
      || (isLin && p.filesystem === 'bfs');
    const namingMode = r.naming_mode || 'auto_gparted';

    return `
      <div class="rule-card">
        <div class="rule-card-header">
          <div class="rule-card-title">
            <span class="fs-badge ${fsBadgeClass(p.filesystem)}">${escapeHtml(p.filesystem.toUpperCase())}</span>
            <strong>${escapeHtml(p.resolved_name)}</strong>
            <span class="part-bsd">${escapeHtml(formatDevicePath(p.bsd_name, data))}</span>
          </div>
          <span class="rule-uuid-tag">UUID: ${uidEsc}</span>
        </div>

        <div class="settings-rows">
          <label class="toggle-row">
            <div class="toggle-row-text">
              <strong>${t('rule_auto_mount_boot')}</strong>
            </div>
            <div class="switch-wrap">
              <input type="checkbox" id="boot_${uidEsc}" ${r.auto_mount_boot ? 'checked' : ''}>
              <span class="switch-slider"></span>
            </div>
          </label>

          <div class="setting-row">
            <div class="setting-label">
              <strong>${t('rule_mount_mode')}</strong>
            </div>
            <select class="ui-select" id="mode_${uidEsc}">
              ${isUfsLocked ? `
              <option value="ro" selected>${t('rule_mode_ro')}</option>
              ` : `
              <option value="rw" ${(r.mount_mode || 'rw') === 'rw' ? 'selected' : ''}>${t('rule_mode_rw')}</option>
              <option value="ro" ${r.mount_mode === 'ro' ? 'selected' : ''}>${t('rule_mode_ro')}</option>
              `}
            </select>
          </div>

          <div class="setting-row">
            <div class="setting-label">
              <strong>${namingLabel}</strong>
            </div>
            <select class="ui-select" id="naming_${uidEsc}" onchange="toggleCustomNameInput('${uidJs}')">
              <option value="auto_gparted" ${namingMode === 'auto_gparted' ? 'selected' : ''}>${t('rule_naming_auto')}</option>
              <option value="custom" ${namingMode === 'custom' ? 'selected' : ''}>${t('rule_naming_custom')}</option>
            </select>
          </div>

          <div class="setting-row">
            <div class="setting-label">
              <strong>${t('rule_custom_name')}</strong>
              <span>${t('rule_custom_name_hint')}</span>
            </div>
            <input type="text" class="ui-input" id="cname_${uidEsc}" placeholder="e.g. WINDOWS_11 / FREEBSD" value="${escapeHtml(r.custom_name || '')}" style="width:220px;" ${namingMode !== 'custom' ? 'disabled' : ''}>
          </div>

          ${isWin ? `
          <div class="setting-row">
            <div class="setting-label">
              <strong>Preferred Drive Letter</strong>
              <span>Assign a fixed Windows drive letter (Auto or E:–Z:)</span>
            </div>
            <select class="ui-select" id="dletter_${uidEsc}">
              <option value="" ${!r.drive_letter ? 'selected' : ''}>Auto (Next Available)</option>
              ${'EFGHIJKLMNOPQRSTUVWXYZ'.split('').map(l => `<option value="${l}:" ${(r.drive_letter || '').toUpperCase().startsWith(l) ? 'selected' : ''}>${l}:\\</option>`).join('')}
            </select>
          </div>` : ''}

          <label class="toggle-row">
            <div class="toggle-row-text">
              <strong>${antiJunkLabel}</strong>
            </div>
            <div class="switch-wrap">
              <input type="checkbox" id="junk_${uidEsc}" ${r.anti_macos_junk !== false ? 'checked' : ''}>
              <span class="switch-slider"></span>
            </div>
          </label>

          <div class="setting-row">
            <div class="setting-label">
              <strong>${t('rule_custom_icon')}</strong>
            </div>
            <select class="ui-select" id="icon_${uidEsc}">
              <option value="auto" ${(r.custom_icon || 'auto') === 'auto' ? 'selected' : ''}>Auto (Match OS / Filesystem)</option>
              <option value="windows" ${r.custom_icon === 'windows' ? 'selected' : ''}>Windows Emblem</option>
              <option value="linux" ${r.custom_icon === 'linux' ? 'selected' : ''}>Linux Tux</option>
              <option value="freebsd" ${r.custom_icon === 'freebsd' ? 'selected' : ''}>FreeBSD Daemon</option>
              <option value="haiku" ${r.custom_icon === 'haiku' ? 'selected' : ''}>Haiku Leaf</option>
              <option value="none" ${r.custom_icon === 'none' ? 'selected' : ''}>${defaultDiskLabel}</option>
            </select>
          </div>

          <label class="toggle-row">
            <div class="toggle-row-text">
              <strong>${t('rule_ignore_part')}</strong>
            </div>
            <div class="switch-wrap">
              <input type="checkbox" id="ignore_${uidEsc}" ${r.ignored === true ? 'checked' : ''}>
              <span class="switch-slider"></span>
            </div>
          </label>

          ${isLinux ? `
          <div class="setting-row">
            <div class="setting-label">
              <strong>${t('rule_fsck_premount')}</strong>
              <span>${t('rule_uid_gid')}</span>
            </div>
            <div class="linux-inline-controls">
              <label style="display:flex;align-items:center;gap:6px;font-size:12px;">
                <input type="checkbox" id="fsck_${uidEsc}" ${r.run_fsck_premount !== false ? 'checked' : ''}> Auto e2fsck (EXT)
              </label>
              <input type="number" class="ui-input" id="uid_${uidEsc}" value="${escapeHtml(r.linux_uid ?? 0)}" min="0" style="width:74px;" title="Linux UID (0 = Auto)">
              <input type="number" class="ui-input" id="gid_${uidEsc}" value="${escapeHtml(r.linux_gid ?? 0)}" min="0" style="width:74px;" title="Linux GID (0 = Auto)">
            </div>
          </div>
          ` : ''}
          ${isLin ? `
          <label class="toggle-row">
            <div class="toggle-row-text">
              <strong>ID-Mapped Mount (Kernel 5.12+ — No <code>chown</code>)</strong>
              <span>Maps foreign Linux UIDs to your current desktop user transparently without modifying disk permissions</span>
            </div>
            <div class="switch-wrap">
              <input type="checkbox" id="idmap_${uidEsc}" ${r.idmap_current_user === true ? 'checked' : ''}>
              <span class="switch-slider"></span>
            </div>
          </label>
          <label class="toggle-row">
            <div class="toggle-row-text">
              <strong>SELinux Container Context (<code>container_file_t</code>)</strong>
              <span>Applies SELinux mount context on Enforcing Fedora/RHEL/CentOS hosts for Docker/Podman bind mounts</span>
            </div>
            <div class="switch-wrap">
              <input type="checkbox" id="selinux_${uidEsc}" ${r.selinux_container_context === true ? 'checked' : ''}>
              <span class="switch-slider"></span>
            </div>
          </label>
          ` : ''}
        </div>

        <div class="rule-card-footer">
          <button class="btn btn-primary" onclick="savePartitionRule('${uidJs}', '${escapeJsAttr(p.filesystem)}')">${t('btn_save_rule')}</button>
        </div>
      </div>
    `;
  }).join('');
}

function renderEngines(data) {
  const eng = data.engines || {};
  const isLin = isLinuxPlatform(data);
  const linToolkitState = isLin ? {
    lvm: (data.lvm_vgs || []).length,
    rescue: (data.rescue_sessions || []).length,
    mdadm: (data.mdadm_arrays || []).length,
    clones: (data.clone_jobs || []).length,
    alerts: (data.storage_alerts || []).length,
    remotes: (data.remote_mounts || []).length,
    virtio: (data.virtiofs_bridges || []).length
  } : null;
  if (!hasStateChanged('engines', { eng, linToolkitState })) return;
  const grid = document.getElementById('engineGrid');

  const cards = isWindowsPlatform(data) ? [
    {
      title: '1. WinFsp User-Mode FS Layer (Strict Non-WSL)',
      ok: Boolean(eng.winfsp && eng.winfsp.installed),
      badge: eng.winfsp && eng.winfsp.installed ? (currentLang === 'id' ? 'Sudah Terinstall' : 'Installed') : 'Optional',
      binary: eng.winfsp && eng.winfsp.path ? eng.winfsp.path : 'C:\\Program Files (x86)\\WinFsp',
      desc: eng.winfsp ? eng.winfsp.description : 'WinFsp open-source FUSE framework for Windows without WSL2.',
      actionBtn: (eng.winfsp && eng.winfsp.installed)
        ? `<button class="btn btn-secondary btn-sm" disabled style="opacity:0.85;cursor:default;">&#10003; ${currentLang === 'id' ? 'Sudah Terinstall' : 'Installed'}</button>`
        : `<button class="btn btn-primary btn-sm" onclick="installEngine('winfsp', 'WinFsp (MS-Signed Non-WSL)')">${currentLang === 'id' ? '1-Click Install WinFsp' : '1-Click Install WinFsp'}</button>`
    },
    {
      title: '2. Apple APFS & HFS+/HFSX Engine (macOS Drives on Windows)',
      ok: Boolean((eng.apfs_engine && eng.apfs_engine.installed) || (eng.hfs_engine && eng.hfs_engine.installed)),
      badge: (eng.apfs_engine && eng.apfs_engine.rw_capable) || (eng.hfs_engine && eng.hfs_engine.rw_capable)
        ? 'Native R/W Ready'
        : ((eng.apfs_engine && eng.apfs_engine.installed) || (eng.hfs_engine && eng.hfs_engine.installed) ? 'Read-Only Active' : 'APFS / HFS+ Ready via Bridge'),
      binary: [
        eng.apfs_engine?.binary ? `APFS: ${eng.apfs_engine.binary}` : 'APFS: apfs-fuse / Paragon / WHPX',
        eng.hfs_engine?.binary ? `HFS+: ${eng.hfs_engine.binary}` : 'HFS+: AppleHFS.sys / Paragon / WHPX'
      ].join(' | '),
      desc: currentLang === 'id'
        ? 'Mount & baca-tulis partisi macOS APFS (termasuk FileVault) & HFS+/HFSX di Windows tanpa WSL2 — mendukung Paragon APFS/HFS+, MacDrive, Apple Boot Camp (AppleHFS.sys), WinFsp apfs-fuse, dan QEMU WHPX Bridge.'
        : 'Mount macOS APFS (including FileVault) & HFS+/HFSX partitions on Windows without WSL2 — supports Paragon APFS/HFS+, MacDrive, Apple Boot Camp (AppleHFS.sys), WinFsp apfs-fuse, and QEMU WHPX Bridge.',
      actionBtn: ''
    },
    {
      title: '3. Direct EXT2/3/4 Engine (Ext2Fsd / WinFsp fuse2fs)',
      ok: Boolean(eng.ext4_engine && eng.ext4_engine.installed),
      badge: eng.ext4_engine && eng.ext4_engine.installed ? (currentLang === 'id' ? 'Siap' : 'Ready') : 'Optional',
      binary: eng.ext4_engine && eng.ext4_engine.binary ? eng.ext4_engine.binary : 'Not Installed',
      desc: eng.ext4_engine ? eng.ext4_engine.description : '',
      actionBtn: (eng.ext4_engine && eng.ext4_engine.installed) ? '' : `<button class="btn btn-secondary btn-sm" onclick="installEngine('ext4', 'Non-WSL EXT2/3/4 Engine')">${currentLang === 'id' ? '1-Click Install EXT4 Drivers' : '1-Click Install EXT4 Drivers'}</button>`
    },
    {
      title: '4. WinBtrfs & FreeBSD UFS2 Engine',
      ok: Boolean((eng.btrfs_engine && eng.btrfs_engine.installed) || (eng.ufs_engine && eng.ufs_engine.installed)),
      badge: (eng.btrfs_engine && eng.btrfs_engine.installed) ? 'WinBtrfs Ready' : ((eng.ufs_engine && eng.ufs_engine.installed) ? 'UFS2 Ready' : 'Optional'),
      binary: [
        eng.btrfs_engine?.binary ? `btrfs: ${eng.btrfs_engine.binary}` : 'WinBtrfs: missing',
        eng.ufs_engine?.binary ? `ufs: ${eng.ufs_engine.binary}` : 'fuse-ufs: missing'
      ].join(' | '),
      desc: currentLang === 'id'
        ? 'WinBtrfs signed kernel driver untuk Btrfs R/W native di File Explorer, serta WinFsp fuse-ufs untuk FreeBSD UFS2.'
        : 'WinBtrfs signed kernel driver for native Btrfs R/W in File Explorer, plus WinFsp fuse-ufs for FreeBSD UFS2.',
      actionBtn: (eng.btrfs_engine && eng.btrfs_engine.installed) ? '' : `<button class="btn btn-secondary btn-sm" onclick="installEngine('btrfs', 'WinBtrfs Signed Kernel Driver')">${currentLang === 'id' ? '1-Click Install WinBtrfs' : '1-Click Install WinBtrfs'}</button>`
    },
    {
      title: '5. OpenZFS on Windows Pool Engine (ZFS)',
      ok: Boolean(eng.zfs_engine && eng.zfs_engine.installed),
      badge: eng.zfs_engine && eng.zfs_engine.installed ? 'zpool Ready' : 'Optional',
      binary: eng.zfs_engine && eng.zfs_engine.binary ? eng.zfs_engine.binary : 'Not Installed',
      desc: eng.zfs_engine ? eng.zfs_engine.description : 'Native OpenZFS on Windows kernel driver.',
      actionBtn: (eng.zfs_engine && eng.zfs_engine.installed) ? '' : `<button class="btn btn-secondary btn-sm" onclick="installEngine('zfs', 'OpenZFS on Windows')">${currentLang === 'id' ? '1-Click Install OpenZFS' : '1-Click Install OpenZFS'}</button>`
    },
    {
      title: '6. Crypto & QEMU WHPX Bridge (BitLocker / LUKS2 / VeraCrypt)',
      ok: Boolean(eng.hvf_bridge_engine && (eng.hvf_bridge_engine.installed || eng.hvf_bridge_engine.bitlocker_native || eng.hvf_bridge_engine.veracrypt_binary)),
      badge: (eng.hvf_bridge_engine && eng.hvf_bridge_engine.installed) ? 'WHPX VM Ready' : 'Native BitLocker Ready',
      binary: [
        eng.hvf_bridge_engine?.dislocker_binary ? `bitlocker: manage-bde.exe` : 'bitlocker: missing',
        eng.hvf_bridge_engine?.veracrypt_binary ? `veracrypt: ${eng.hvf_bridge_engine.veracrypt_binary}` : 'veracrypt: optional',
        eng.hvf_bridge_engine?.qemu_binary ? `qemu: ${eng.hvf_bridge_engine.qemu_binary}` : 'qemu-whpx: optional'
      ].join(' | '),
      desc: eng.hvf_bridge_engine ? eng.hvf_bridge_engine.description : '',
      actionBtn: (eng.hvf_bridge_engine && eng.hvf_bridge_engine.qemu_installed)
        ? `<button class="btn btn-secondary btn-sm" disabled style="opacity:0.85;cursor:default;">&#10003; ${currentLang === 'id' ? 'QEMU WHPX Terinstall' : 'QEMU WHPX Installed'}</button>`
        : `<button class="btn btn-secondary btn-sm" onclick="installEngine('qemu', 'QEMU WHPX, VeraCrypt &amp; 7-Zip')">${currentLang === 'id' ? '1-Click Install QEMU / VeraCrypt' : '1-Click Install QEMU / VeraCrypt'}</button>`
    }
  ] : isLinuxPlatform(data) ? [
    {
      title: '1. Native Linux Kernel Filesystems + FUSE3 + Storage Utilities',
      ok: Boolean((eng.kernel_fs && eng.kernel_fs.installed) && (eng.fuse3 && eng.fuse3.installed)),
      badge: (eng.fuse3 && eng.fuse3.installed) ? (currentLang === 'id' ? 'Kernel + FUSE3 Aktif' : 'Kernel + FUSE3 Active') : 'FUSE3 Missing',
      binary: `EXT4/Btrfs/XFS/F2FS: native | FUSE3: ${eng.fuse3?.binary || 'missing'} | efibootmgr: ${eng.system_tools?.efibootmgr ? 'ok' : 'opt'}`,
      desc: currentLang === 'id'
        ? 'Mount langsung di kernel Linux (zero micro-VM overhead) untuk EXT2/3/4, Btrfs, XFS, F2FS, exFAT, FAT32 dengan FUSE3, kernel BLKROSET 0-bit write-blocker, dan utilitas LVM2/mdadm/efibootmgr/sgdisk.'
        : 'Direct Linux kernel mounting (zero micro-VM overhead) for EXT2/3/4, Btrfs, XFS, F2FS, exFAT, FAT32 with FUSE3, kernel BLKROSET 0-bit write-blocker, and LVM2/mdadm/efibootmgr/sgdisk utilities.',
      actionBtn: [
        (eng.fuse3 && eng.fuse3.installed) ? '' : `<button class="btn btn-primary btn-sm" onclick="runOneClickSetup(false)">${currentLang === 'id' ? 'Install FUSE3 &amp; Core Tools' : 'Install FUSE3 &amp; Core Tools'}</button>`,
        `<button class="btn btn-secondary btn-sm" onclick="installEngine('linux_fs', 'Linux FS &amp; Multi-Boot Tools')">${currentLang === 'id' ? '1-Click Install Btrfs/XFS/LVM/UEFI Tools' : '1-Click Install Btrfs/XFS/LVM/UEFI Tools'}</button>`
      ].filter(Boolean).join(' ')
    },
    {
      title: '2. Windows NTFS & exFAT Engine (ntfs3 / ntfs-3g)',
      ok: Boolean(eng.ntfs_engine && eng.ntfs_engine.installed),
      badge: eng.ntfs_engine && eng.ntfs_engine.installed
        ? (eng.ntfs_engine.ntfs3g_installed ? 'Kernel NTFS3 + ntfs-3g' : 'Kernel NTFS3 (ntfs-3g Optional)')
        : 'Missing',
      binary: [
        eng.ntfs_engine?.kernel_ntfs3 ? 'kernel:ntfs3' : 'ntfs3: off',
        eng.ntfs_engine?.ntfs3g_installed ? `ntfs-3g: ${eng.ntfs_engine.ntfs3g_binary}` : 'ntfs-3g: missing',
        eng.ntfs_engine?.ntfsfix_binary ? `ntfsfix: ${eng.ntfs_engine.ntfsfix_binary}` : 'ntfsfix: optional'
      ].join(' | '),
      desc: currentLang === 'id'
        ? 'Driver kernel ntfs3 + fallback ntfs-3g otomatis, proteksi fail-closed Windows Fast Startup ($Volume MFT + ntfs-3g.probe), dan repair aman ntfsfix.'
        : 'Kernel ntfs3 with automatic ntfs-3g fallback, fail-closed Windows Fast Startup guard ($Volume MFT + ntfs-3g.probe), and safe ntfsfix repair.',
      actionBtn: (eng.ntfs_engine && eng.ntfs_engine.ntfs3g_installed)
        ? `<button class="btn btn-secondary btn-sm" disabled style="opacity:0.85;cursor:default;">&#10003; ${currentLang === 'id' ? 'ntfs-3g Terinstall' : 'ntfs-3g Installed'}</button>`
        : `<button class="btn btn-primary btn-sm" onclick="installEngine('ntfs', 'NTFS-3G, exFAT &amp; DOS Tools')">${currentLang === 'id' ? '1-Click Install ntfs-3g &amp; exfatprogs' : '1-Click Install ntfs-3g &amp; exfatprogs'}</button>`
    },
    {
      title: '3. Apple APFS & HFS+/HFSX Engine (apfs-fuse / libfsapfs / hfsplus)',
      ok: Boolean((eng.apfs_engine && eng.apfs_engine.installed) || (eng.hfs_engine && eng.hfs_engine.installed)),
      badge: (eng.apfs_engine && eng.apfs_engine.apfs_fuse_installed)
        ? 'apfs-fuse + HFS+ Ready'
        : ((eng.apfs_engine && eng.apfs_engine.installed) ? 'APFS + HFS+ Ready' : ((eng.hfs_engine && eng.hfs_engine.installed) ? 'HFS+ Kernel Only' : 'Optional')),
      binary: [
        eng.apfs_engine?.apfs_fuse_installed ? `apfs-fuse: ${eng.apfs_engine.binary}` : 'apfs-fuse: not built',
        eng.apfs_engine?.fsapfsmount_installed ? `libfsapfs: ${eng.apfs_engine.fsapfsmount_binary}` : 'libfsapfs: opt',
        eng.hfs_engine?.hfsprogs_installed ? `hfsprogs: ${eng.hfs_engine.binary}` : 'hfsprogs: missing'
      ].join(' | '),
      desc: currentLang === 'id'
        ? 'Mount drive macOS APFS & FileVault via apfs-fuse / libfsapfs (R/O aman) atau linux-apfs-rw, plus HFS+/HFSX dengan deteksi journal otomatis.'
        : 'Mount macOS APFS & FileVault via apfs-fuse / libfsapfs (Safe R/O) or linux-apfs-rw, plus HFS+/HFSX with pre-mount journal state detection.',
      actionBtn: [
        (eng.apfs_engine && eng.apfs_engine.apfs_fuse_installed)
          ? `<button class="btn btn-secondary btn-sm" disabled style="opacity:0.85;cursor:default;">&#10003; apfs-fuse</button>`
          : `<button class="btn btn-primary btn-sm" onclick="installEngine('apfs_fuse', 'Build &amp; Install apfs-fuse')">${currentLang === 'id' ? '1-Click Build apfs-fuse' : '1-Click Build apfs-fuse'}</button>`,
        (eng.hfs_engine && eng.hfs_engine.hfsprogs_installed)
          ? `<button class="btn btn-secondary btn-sm" disabled style="opacity:0.85;cursor:default;">&#10003; hfsprogs</button>`
          : `<button class="btn btn-secondary btn-sm" onclick="installEngine('hfs', 'HFS+ Tools (hfsprogs)')">${currentLang === 'id' ? '1-Click Install hfsprogs' : '1-Click Install hfsprogs'}</button>`,
        (eng.apfs_engine && eng.apfs_engine.rw_capable) ? '' : `<button class="btn btn-secondary btn-sm" onclick="openDriverBridgeModal('apfs')">APFS Guide</button>`
      ].filter(Boolean).join(' ')
    },
    {
      title: '4. FreeBSD UFS2 (Dual-Tier Safe-RW), Haiku BeFS & OpenZFS',
      ok: Boolean((eng.ufs_engine && eng.ufs_engine.installed) || (eng.zfs_engine && eng.zfs_engine.installed)),
      badge: (eng.ufs_engine?.freebsd_bridge?.ready && eng.ufs_engine?.fuse_ufs_ng_capable)
        ? 'Dual-Tier UFS2 Ready'
        : (eng.ufs_engine?.freebsd_bridge?.ready ? 'Tier 2 Bridge Ready' : (eng.ufs_engine?.fuse_ufs_ng_capable ? 'Tier 1 CRC32C Ready' : ((eng.ufs_engine && eng.ufs_engine.installed) ? 'Kernel UFS R/O' : 'Optional'))),
      binary: [
        eng.ufs_engine?.fuse_ufs_ng_capable ? 'Tier 1: fuse-ufs2-ng (CRC32C)' : (eng.ufs_engine?.fuse_ufs_installed ? 'Tier 1: legacy fuse-ufs (RO-gated)' : 'Tier 1: not built'),
        eng.ufs_engine?.freebsd_bridge?.ready ? `Tier 2: Bridge Ready (${eng.ufs_engine.freebsd_bridge.accel})` : 'Tier 2: Bridge not built',
        eng.zfs_engine?.binary ? `ZFS: ${eng.zfs_engine.binary}` : 'ZFS: optional'
      ].join(' | '),
      desc: currentLang === 'id'
        ? 'Proteksi CRC32C FreeBSD 12-15 penuh: Tier 1 fuse-ufs2-ng (non-SU+J R/W), Tier 2 Micro-FreeBSD Bridge (SU+J native R/W), OpenZFS (isolated altroot + checkpoint), dan Haiku BeFS.'
        : 'Full FreeBSD 12-15 CRC32C protection: Tier 1 fuse-ufs2-ng (non-SU+J R/W), Tier 2 Micro-FreeBSD Bridge (native SU+J R/W), OpenZFS (isolated altroot + checkpoints), and Haiku BeFS.',
      actionBtn: [
        (eng.ufs_engine && eng.ufs_engine.fuse_ufs_ng_capable)
          ? `<button class="btn btn-secondary btn-sm" disabled style="opacity:0.85;cursor:default;">&#10003; fuse-ufs2-ng</button>`
          : `<button class="btn btn-primary btn-sm" onclick="installEngine('fuse_ufs_ng', 'Build fuse-ufs2-ng (CRC32C)')">${currentLang === 'id' ? '1-Click Build fuse-ufs2-ng' : '1-Click Build fuse-ufs2-ng'}</button>`,
        (eng.ufs_engine?.freebsd_bridge?.ready)
          ? `<button class="btn btn-secondary btn-sm" disabled style="opacity:0.85;cursor:default;">&#10003; Micro-FreeBSD Bridge</button>`
          : `<button class="btn btn-primary btn-sm" onclick="installEngine('freebsd_bridge', 'Micro-FreeBSD Bridge (SU+J R/W)')">${currentLang === 'id' ? '1-Click Setup Micro-FreeBSD Bridge' : '1-Click Setup Micro-FreeBSD Bridge'}</button>`,
        (eng.zfs_engine && eng.zfs_engine.installed) ? '' : `<button class="btn btn-secondary btn-sm" onclick="installEngine('zfs', 'OpenZFS')">${currentLang === 'id' ? '1-Click Install OpenZFS' : '1-Click Install OpenZFS'}</button>`,
        `<button class="btn btn-secondary btn-sm" onclick="openDriverBridgeModal('ufs')">UFS2 Guide</button>`
      ].filter(Boolean).join(' ')
    },
    {
      title: '5. Cross-OS UID/GID Mapper (Kernel idmap + bindfs Fallback)',
      ok: Boolean((eng.bindfs_engine && eng.bindfs_engine.idmap_kernel) || (eng.bindfs_engine && eng.bindfs_engine.installed)),
      badge: (eng.bindfs_engine && eng.bindfs_engine.installed)
        ? 'idmap + bindfs Ready'
        : ((eng.bindfs_engine && eng.bindfs_engine.idmap_kernel) ? 'Kernel idmap (bindfs Optional)' : 'bindfs Recommended'),
      binary: [
        eng.bindfs_engine?.idmap_kernel ? 'kernel:idmap (5.12+)' : 'kernel:idmap off',
        eng.bindfs_engine?.installed ? `bindfs: ${eng.bindfs_engine.binary}` : 'bindfs: missing'
      ].join(' | '),
      desc: currentLang === 'id'
        ? 'Pemetaan kepemilikan UID/GID non-destruktif lintas distro Linux/BSD tanpa mengubah inode disk (memakai kernel X-mount.idmap dengan fallback otomatis ke bindfs).'
        : 'Non-destructive cross-OS UID/GID ownership mapping without modifying disk inodes (uses kernel X-mount.idmap with automatic bindfs fallback).',
      actionBtn: (eng.bindfs_engine && eng.bindfs_engine.installed)
        ? `<button class="btn btn-secondary btn-sm" disabled style="opacity:0.85;cursor:default;">&#10003; bindfs Installed</button>`
        : `<button class="btn btn-secondary btn-sm" onclick="installEngine('bindfs', 'bindfs UID Mapper')">${currentLang === 'id' ? '1-Click Install bindfs' : '1-Click Install bindfs'}</button>`
    },
    {
      title: '6. Unified Crypto Engine (LUKS2 / BitLocker / VeraCrypt)',
      ok: Boolean(eng.crypto_engine && eng.crypto_engine.installed),
      badge: (eng.crypto_engine && eng.crypto_engine.cryptsetup_binary) ? 'dm-crypt Ready' : 'Optional',
      binary: [
        eng.crypto_engine?.cryptsetup_binary ? `cryptsetup: ${eng.crypto_engine.cryptsetup_binary}` : 'cryptsetup: missing',
        eng.crypto_engine?.dislocker_binary ? `dislocker: ${eng.crypto_engine.dislocker_binary}` : 'dislocker: optional',
        eng.crypto_engine?.veracrypt_binary ? `veracrypt: ${eng.crypto_engine.veracrypt_binary}` : 'veracrypt: optional'
      ].join(' | '),
      desc: currentLang === 'id'
        ? 'Dekripsi langsung di kernel Linux via cryptsetup (LUKS/LUKS2, BitLocker bitlk, VeraCrypt tcrypt) melalui stdin pipe dengan proteksi Fast Startup & swsusp penuh.'
        : 'Direct Linux kernel decryption via cryptsetup (LUKS/LUKS2, BitLocker bitlk, VeraCrypt tcrypt) via stdin pipe with full Fast Startup & swsusp guards.',
      actionBtn: (eng.crypto_engine && eng.crypto_engine.cryptsetup_binary)
        ? `<button class="btn btn-secondary btn-sm" disabled style="opacity:0.85;cursor:default;">&#10003; cryptsetup Ready</button>`
        : `<button class="btn btn-primary btn-sm" onclick="installEngine('crypto', 'cryptsetup &amp; BitLocker')">${currentLang === 'id' ? '1-Click Install cryptsetup' : '1-Click Install cryptsetup'}</button>`
    },
    {
      title: '7. Virtual Disks, QEMU-NBD, Forensics (E01/AFF) & Disk Images',
      ok: Boolean(eng.hvf_bridge_engine && eng.hvf_bridge_engine.installed),
      badge: (eng.hvf_bridge_engine?.qemu_installed && eng.forensics_engine?.installed) ? 'QEMU + Forensics Ready' : 'Partial (Optional Tools)',
      binary: [
        eng.hvf_bridge_engine?.qemu_binary ? `qemu: ${eng.hvf_bridge_engine.qemu_binary}` : 'qemu-nbd: opt',
        eng.forensics_engine?.ewfmount_binary ? 'ewfmount: ok' : 'ewfmount: opt',
        eng.forensics_engine?.affuse_binary ? 'affuse: ok' : 'affuse: opt',
        eng.hvf_bridge_engine?.hv_hardware_ready ? 'KVM: /dev/kvm' : 'KVM: TCG fallback'
      ].join(' | '),
      desc: currentLang === 'id'
        ? 'Mount .qcow2/.vmdk/.vdi/.vhdx/.e01/.aff/.dmg/.wim/.squashfs/.erofs/.zip/.tar dengan qemu-nbd, ewfmount, affuse, squashfuse, dan CoW Overlay.'
        : 'Mount .qcow2/.vmdk/.vdi/.vhdx/.e01/.aff/.dmg/.wim/.squashfs/.erofs/.zip/.tar with qemu-nbd, ewfmount, affuse, squashfuse, and CoW Overlay.',
      actionBtn: [
        (eng.hvf_bridge_engine?.qemu_installed && eng.hvf_bridge_engine?.qemu_system_installed)
          ? `<button class="btn btn-secondary btn-sm" disabled style="opacity:0.85;cursor:default;">&#10003; QEMU</button>`
          : `<button class="btn btn-secondary btn-sm" onclick="installEngine('qemu', 'QEMU, NFS &amp; Bridge Tools')">${currentLang === 'id' ? '1-Click Install QEMU &amp; NFS' : '1-Click Install QEMU &amp; NFS'}</button>`,
        (eng.forensics_engine?.installed && eng.forensics_engine?.ewfmount_binary)
          ? `<button class="btn btn-secondary btn-sm" disabled style="opacity:0.85;cursor:default;">&#10003; Forensics</button>`
          : `<button class="btn btn-secondary btn-sm" onclick="installEngine('forensics', 'Forensics (ddrescue, E01, AFF)')">${currentLang === 'id' ? '1-Click Install Forensics Suite' : '1-Click Install Forensics Suite'}</button>`,
        `<button class="btn btn-secondary btn-sm" onclick="installEngine('images', 'Disk Images &amp; Archive Engines')">${currentLang === 'id' ? '1-Click Install Image/Archive Tools' : '1-Click Install Image/Archive Tools'}</button>`
      ].filter(Boolean).join(' ')
    },
    {
      title: '8. Remote Storage Engines (SSHFS / NBD / iSCSI / SMB / NFS)',
      ok: Boolean(eng.remote_engine && eng.remote_engine.installed),
      badge: (eng.remote_engine && eng.remote_engine.installed) ? 'Remote Ready' : 'Optional',
      binary: [
        eng.remote_engine?.sshfs_binary ? 'sshfs: ok' : 'sshfs: opt',
        eng.remote_engine?.nbd_client_binary ? 'nbd: ok' : 'nbd: opt',
        eng.remote_engine?.iscsiadm_binary ? 'iscsi: ok' : 'iscsi: opt',
        eng.remote_engine?.nfs_binary ? 'nfs: ok' : 'nfs: opt'
      ].join(' | '),
      desc: currentLang === 'id'
        ? 'Mount remote server & SAN via SSHFS, NBD, iSCSI, SMB/CIFS, dan NFSv4 (juga dipakai untuk loopback Tier 2 Micro-FreeBSD Bridge).'
        : 'Mount remote servers & SAN via SSHFS, NBD, iSCSI, SMB/CIFS, and NFSv4 (also powers the Tier 2 Micro-FreeBSD Bridge loopback export).',
      actionBtn: (eng.remote_engine && eng.remote_engine.sshfs_binary && eng.remote_engine.nbd_client_binary && eng.remote_engine.nfs_binary)
        ? `<button class="btn btn-secondary btn-sm" disabled style="opacity:0.85;cursor:default;">&#10003; Remote Engines Ready</button>`
        : `<button class="btn btn-secondary btn-sm" onclick="installEngine('remote', 'Remote Storage (SSHFS/NBD/iSCSI/NFS)')">${currentLang === 'id' ? '1-Click Install Remote Engines' : '1-Click Install Remote Engines'}</button>`
    }
  ] : isBsdPlatform(data) ? [
    {
      title: '1. Native BSD Kernel UFS1/UFS2 + OpenZFS',
      ok: true,
      badge: eng.zfs_native ? 'UFS2 + ZFS Native' : 'UFS/FFS Native',
      binary: `UFS/FFS: kernel native | OpenZFS: ${eng.zfs_native ? 'zfs/zpool' : 'optional'}`,
      desc: currentLang === 'id'
        ? 'Mount UFS1/UFS2/FFS & OpenZFS langsung di kernel BSD (0 overhead FUSE) lengkap dengan verifikator Castagnoli CRC32C & Sibling OS-Root Shield.'
        : 'Direct BSD kernel UFS1/UFS2/FFS & OpenZFS mounting (zero FUSE overhead) with Castagnoli CRC32C verifier & Sibling OS-Root Shield.',
      actionBtn: `<button class="btn btn-secondary btn-sm" disabled style="opacity:0.85;cursor:default;">&#10003; ${currentLang === 'id' ? 'Built-in Kernel' : 'Built-in Kernel'}</button>`
    },
    {
      title: '2. Apple APFS Engine (apfs-fuse + libfsapfs)',
      ok: Boolean(eng.apfs_fuse_native),
      badge: eng.apfs_fuse_native ? (currentLang === 'id' ? 'apfs-fuse Siap (R/O)' : 'apfs-fuse Ready (R/O)') : (eng.fsapfsmount ? 'libfsapfs only (Needs apfs-fuse)' : 'Not Installed'),
      binary: `apfs-fuse: ${eng.apfs_fuse_native ? '/usr/local/bin/apfs-fuse' : 'missing'} | fsapfsmount: ${eng.fsapfsmount ? 'installed' : 'missing'}`,
      desc: currentLang === 'id'
        ? 'Mount langsung partisi mentah macOS APFS (/dev/ada*p*) di FreeBSD/BSD via apfs-fuse (melewati limitasi EINVAL raw GEOM pada libfsapfs).'
        : 'Mount raw macOS APFS partitions (/dev/ada*p*) directly on FreeBSD/BSD via apfs-fuse (bypasses libfsapfs raw GEOM EINVAL limitation).',
      actionBtn: eng.apfs_fuse_native
        ? `<button class="btn btn-secondary btn-sm" disabled style="opacity:0.85;cursor:default;">&#10003; ${currentLang === 'id' ? 'apfs-fuse Terinstall' : 'apfs-fuse Installed'}</button>`
        : `<button class="btn btn-primary btn-sm" onclick="installEngine('apfs-fuse', 'apfs-fuse (Apple APFS)')">${currentLang === 'id' ? '1-Click Install apfs-fuse' : '1-Click Install apfs-fuse'}</button>`
    },
    {
      title: '3. Windows NTFS & exFAT Engine (ntfs-3g + fusefs-exfat)',
      ok: Boolean(eng.ntfs_3g && eng.fuse_exfat),
      badge: eng.ntfs_3g ? 'NTFS R/W Ready' : 'Missing',
      binary: `ntfs-3g: ${eng.ntfs_3g ? 'installed' : 'missing'} | exfat: ${eng.fuse_exfat ? 'installed' : 'missing'}`,
      desc: currentLang === 'id'
        ? 'Akses Read-Write partisi Windows NTFS & exFAT melalui FUSE dengan opsi allow_other & UID/GID desktop otomatis.'
        : 'Read-Write access to Windows NTFS & exFAT partitions over FUSE with automatic allow_other & desktop UID/GID mapping.',
      actionBtn: (eng.ntfs_3g && eng.fuse_exfat)
        ? `<button class="btn btn-secondary btn-sm" disabled style="opacity:0.85;cursor:default;">&#10003; ${currentLang === 'id' ? 'Sudah Terinstall' : 'Installed'}</button>`
        : `<button class="btn btn-secondary btn-sm" onclick="installEngine('ntfs-3g', 'fusefs-ntfs')">${currentLang === 'id' ? '1-Click Install NTFS' : '1-Click Install NTFS'}</button> <button class="btn btn-secondary btn-sm" onclick="installEngine('exfat', 'fusefs-exfat')">${currentLang === 'id' ? '1-Click Install exFAT' : '1-Click Install exFAT'}</button>`
    },
    {
      title: '4. Linux EXT2/3/4 Engine (ext2fs + fuse-ext2)',
      ok: Boolean(eng.fuse_ext2),
      badge: eng.fuse_ext2 ? 'EXT2/3/4 Ready' : 'Kernel ext2fs',
      binary: `ext2fs: kernel | fuse-ext2: ${eng.fuse_ext2 ? 'installed' : 'missing'}`,
      desc: currentLang === 'id'
        ? 'Dukungan partisi Linux EXT2/3/4 native kernel ext2fs dengan fallback FUSE fuse-ext2.'
        : 'Linux EXT2/3/4 support via native BSD ext2fs kernel module with fuse-ext2 FUSE fallback.',
      actionBtn: eng.fuse_ext2
        ? `<button class="btn btn-secondary btn-sm" disabled style="opacity:0.85;cursor:default;">&#10003; ${currentLang === 'id' ? 'Sudah Terinstall' : 'Installed'}</button>`
        : `<button class="btn btn-secondary btn-sm" onclick="installEngine('fuse-ext2', 'fusefs-ext2')">${currentLang === 'id' ? '1-Click Install fuse-ext2' : '1-Click Install fuse-ext2'}</button>`
    },
    {
      title: '5. Cross-OS Linux UID Mapper (fusefs-bindfs)',
      ok: Boolean(eng.bindfs),
      badge: eng.bindfs ? (currentLang === 'id' ? 'UID 1000 ↔ BSD Aktif' : 'UID 1000 ↔ BSD Ready') : (currentLang === 'id' ? 'Disarankan' : 'Recommended'),
      binary: `bindfs: ${eng.bindfs ? '/usr/local/bin/bindfs' : 'missing'}`,
      desc: currentLang === 'id'
        ? 'Memetakan otomatis UID 1000 (Linux/Kali/Ubuntu) ↔ UID desktop FreeBSD (1001+) secara non-destruktif agar /home Linux (mode 0700) langsung bisa dibuka R/W tanpa mengubah kepemilikan file Linux.'
        : 'Non-destructively maps Linux UID 1000 ↔ FreeBSD desktop UID (1001+) so Linux /home directories (0700) open R/W immediately without altering on-disk Linux ownership.',
      actionBtn: eng.bindfs
        ? `<button class="btn btn-secondary btn-sm" disabled style="opacity:0.85;cursor:default;">&#10003; ${currentLang === 'id' ? 'bindfs Terinstall' : 'bindfs Installed'}</button>`
        : `<button class="btn btn-primary btn-sm" onclick="installEngine('bindfs', 'fusefs-bindfs (Linux UID Mapper)')">${currentLang === 'id' ? '1-Click Install fusefs-bindfs' : '1-Click Install fusefs-bindfs'}</button>`
    },
    {
      title: '6. Apple HFS+/HFSX Engine (hfsfuse)',
      ok: Boolean(eng.fuse_hfs),
      badge: eng.fuse_hfs ? 'hfsfuse Ready' : 'Optional',
      binary: `hfsfuse: ${eng.fuse_hfs ? 'installed' : 'missing'}`,
      desc: currentLang === 'id'
        ? 'Driver FUSE open-source untuk membaca partisi macOS HFS+/HFSX lawas secara aman.'
        : 'Open-source FUSE driver for safely reading legacy macOS HFS+/HFSX partitions.',
      actionBtn: eng.fuse_hfs
        ? `<button class="btn btn-secondary btn-sm" disabled style="opacity:0.85;cursor:default;">&#10003; ${currentLang === 'id' ? 'Sudah Terinstall' : 'Installed'}</button>`
        : `<button class="btn btn-secondary btn-sm" onclick="installEngine('hfsfuse', 'fusefs-hfsfuse')">${currentLang === 'id' ? '1-Click Install hfsfuse' : '1-Click Install hfsfuse'}</button>`
    },
    {
      title: '7. BSD Hypervisor, Crypto & Forensics (bhyve / GELI / fstat)',
      ok: Boolean(eng.fstat && (eng.bhyve || eng.openbsd_vmm || eng.qemu)),
      badge: eng.bhyve ? 'bhyve + GELI Ready' : (eng.openbsd_vmm ? 'OpenBSD vmm Ready' : 'POSIX Base'),
      binary: `bhyve: ${eng.bhyve ? 'yes' : 'no'} | geli: ${eng.geli ? 'yes' : 'no'} | fstat: ${eng.fstat ? 'yes' : 'no'} | smartctl: ${eng.smartctl ? 'yes' : 'no'}`,
      desc: currentLang === 'id'
        ? 'Inspektor lock zero-lsof (fstat base OS), enkripsi native BSD (GELI/OpenZFS/softraid), dan hypervisor bhyve/vmm/QEMU.'
        : 'Zero-lsof lock inspector (base OS fstat), native BSD encryption (GELI/OpenZFS/softraid), and bhyve/vmm/QEMU hypervisors.',
      actionBtn: eng.smartctl
        ? `<button class="btn btn-secondary btn-sm" disabled style="opacity:0.85;cursor:default;">&#10003; ${currentLang === 'id' ? 'Tools Siap' : 'Tools Ready'}</button>`
        : `<button class="btn btn-secondary btn-sm" onclick="installEngine('forensics', 'smartmontools')">${currentLang === 'id' ? '1-Click Install smartmontools' : '1-Click Install smartmontools'}</button>`
    }
  ] : [
    {
      title: '1. FUSE Backend Layer (FUSE-T Kext-less / macFUSE)',
      ok: Boolean((eng.fuse_t && eng.fuse_t.available) || (eng.macfuse && eng.macfuse.installed && !eng.macfuse.needs_reboot)),
      badge: (eng.fuse_t && eng.fuse_t.available) ? 'FUSE-T Active' : (eng.macfuse && eng.macfuse.installed ? (currentLang === 'id' ? 'macFUSE Aktif' : 'macFUSE Active') : 'Not Installed'),
      binary: eng.macfuse && eng.macfuse.path ? eng.macfuse.path : '/Library/Filesystems/macfuse.fs | FUSE-T',
      desc: eng.macfuse ? eng.macfuse.description : 'Install kext-less FUSE-T (recommended for Apple Silicon) or optional macFUSE.',
      actionBtn: ((eng.fuse_t && eng.fuse_t.available) || (eng.macfuse && eng.macfuse.installed))
        ? ''
        : `<button class="btn btn-primary btn-sm" onclick="installEngine('fuse_t', 'FUSE-T (Kext-less)')">${currentLang === 'id' ? '1-Click Install FUSE-T (Kext-less)' : '1-Click Install FUSE-T (Kext-less)'}</button> <button class="btn btn-secondary btn-sm" onclick="runOneClickSetup()">${t('engine_macfuse_btn')}</button>`
    },
    {
      title: '2. Direct NTFS Engine (ntfs-3g + ntfsprogs)',
      ok: Boolean(eng.ntfs_engine && eng.ntfs_engine.installed),
      badge: eng.ntfs_engine && eng.ntfs_engine.installed ? (currentLang === 'id' ? 'Full R/W Teruji' : 'Full R/W Verified') : 'Missing',
      binary: eng.ntfs_engine && eng.ntfs_engine.binary ? eng.ntfs_engine.binary : '-',
      desc: currentLang === 'id'
        ? 'Deteksi otomatis Windows Fast Startup (ntfs-3g.probe) & pemulihan journal (ntfsfix). Teruji Read-Write pada partisi Windows.'
        : 'Auto-detects Windows Fast Startup (ntfs-3g.probe) & journal recovery (ntfsfix). Verified Read-Write mount on Windows partitions.',
      actionBtn: (eng.ntfs_engine && eng.ntfs_engine.installed) ? '' : `<button class="btn btn-secondary btn-sm" onclick="installEngine('ntfs', 'NTFS-3G (Homebrew)')">${currentLang === 'id' ? '1-Click Install ntfs-3g' : '1-Click Install ntfs-3g'}</button>`
    },
    {
      title: '3. Direct EXT2/3/4 Engine (e2fsprogs + fuse2fs)',
      ok: Boolean(eng.ext4_engine && eng.ext4_engine.installed),
      badge: eng.ext4_engine && eng.ext4_engine.fuse2fs_binary ? (currentLang === 'id' ? 'Full R/W Teruji' : 'Full R/W Verified') : 'e2fsck Ready',
      binary: eng.ext4_engine && eng.ext4_engine.binary ? eng.ext4_engine.binary : '-',
      desc: eng.ext4_engine ? eng.ext4_engine.description : '',
      actionBtn: (eng.ext4_engine && eng.ext4_engine.fuse2fs_binary) ? '' : `<button class="btn btn-success btn-sm" onclick="compileFuse2fs()">${t('engine_fuse2fs_btn')}</button>`
    },
    {
      title: '4. FreeBSD UFS2 Dual-Tier Safe-RW (fuse-ufs2-ng + Micro-FreeBSD Bridge)',
      ok: Boolean(eng.ufs_engine && eng.ufs_engine.installed),
      badge: eng.ufs_engine && eng.ufs_engine.installed ? (currentLang === 'id' ? 'CRC32C Guard Aktif' : 'CRC32C Guard Active') : 'Missing',
      binary: eng.ufs_engine && eng.ufs_engine.binary ? eng.ufs_engine.binary : '-',
      desc: currentLang === 'id'
        ? 'Hardened fuse-ufs2-ng (CRC32C FreeBSD 12-15 untuk non-SU+J R/W) + Tier 2 Micro-FreeBSD Bridge (native SU+J R/W) dengan Sibling OS-Root Shield.'
        : 'Hardened fuse-ufs2-ng (FreeBSD 12-15 CRC32C for non-SU+J R/W) + Tier 2 Micro-FreeBSD Bridge (native SU+J R/W) with Sibling OS-Root Shield.',
      actionBtn: `<button class="btn btn-primary btn-sm" onclick="installEngine('freebsd_bridge', 'Micro-FreeBSD Bridge (SU+J R/W)')">${currentLang === 'id' ? '1-Click Setup Micro-FreeBSD Bridge' : '1-Click Setup Micro-FreeBSD Bridge'}</button> <button class="btn btn-secondary btn-sm" onclick="installEngine('fuse_ufs_ng', 'Rebuild fuse-ufs2-ng')">${currentLang === 'id' ? 'Rebuild fuse-ufs2-ng' : 'Rebuild fuse-ufs2-ng'}</button>`
    },
    {
      title: '5. OpenZFS Kernel Pool Engine (ZFS)',
      ok: Boolean(eng.zfs_engine && eng.zfs_engine.installed),
      badge: eng.zfs_engine && eng.zfs_engine.installed ? (currentLang === 'id' ? 'zpool Siap' : 'zpool Ready') : (currentLang === 'id' ? 'Opsional' : 'Optional'),
      binary: eng.zfs_engine && eng.zfs_engine.binary ? eng.zfs_engine.binary : 'Not Installed',
      desc: currentLang === 'id'
        ? 'Dukungan pool ZFS native via OpenZFS on OS X (zpool import/export). Memerlukan paket OpenZFS terpisah.'
        : 'Native ZFS storage pool support via OpenZFS on OS X (zpool import/export). Requires separate OpenZFS package.',
      actionBtn: (eng.zfs_engine && eng.zfs_engine.installed) ? '' : `<button class="btn btn-secondary btn-sm" onclick="installOpenZFS()">${t('engine_zfs_btn')}</button>`
    },
    {
      title: '6. Crypto & HVF Bridge (BitLocker / LUKS2 / VeraCrypt / QEMU)',
      ok: Boolean(eng.hvf_bridge_engine && (eng.hvf_bridge_engine.installed || eng.hvf_bridge_engine.dislocker_binary || eng.hvf_bridge_engine.veracrypt_binary)),
      badge: (eng.hvf_bridge_engine && eng.hvf_bridge_engine.installed) ? 'HVF VM Ready' : ((eng.hvf_bridge_engine && eng.hvf_bridge_engine.hv_hardware_ready) ? 'HVF Hardware Ready' : 'Optional'),
      binary: [
        eng.hvf_bridge_engine?.dislocker_binary ? `dislocker: ${eng.hvf_bridge_engine.dislocker_binary}` : 'dislocker: missing',
        eng.hvf_bridge_engine?.veracrypt_binary ? `veracrypt: ${eng.hvf_bridge_engine.veracrypt_binary}` : 'veracrypt: missing',
        eng.hvf_bridge_engine?.qemu_binary ? `qemu: ${eng.hvf_bridge_engine.qemu_binary}` : 'qemu: missing'
      ].join(' | '),
      desc: currentLang === 'id'
        ? 'Unlock & mount Windows BitLocker (dislocker / HVF), Linux LUKS/LUKS2 (cryptsetup di Micro-Linux HVF), dan container VeraCrypt (.hc/.tc).'
        : 'Unlock & mount Windows BitLocker (dislocker / HVF), Linux LUKS/LUKS2 (cryptsetup in Micro-Linux HVF), and VeraCrypt (.hc/.tc) containers.',
      actionBtn: (eng.hvf_bridge_engine && eng.hvf_bridge_engine.dislocker_binary && eng.hvf_bridge_engine.qemu_binary)
        ? ''
        : `<button class="btn btn-secondary btn-sm" onclick="installEngine('crypto', 'QEMU &amp; Dislocker (Homebrew)')">${currentLang === 'id' ? '1-Click Install QEMU &amp; Dislocker' : '1-Click Install QEMU &amp; Dislocker'}</button>`
    }
  ];

  grid.innerHTML = cards.map(c => `
    <div class="engine-card">
      <div class="engine-card-head">
        <h3>${c.title}</h3>
        <span class="pill"><span class="dot ${c.ok ? 'green' : 'amber'}"></span> ${c.badge}</span>
      </div>
      <p>${escapeHtml(c.desc)}</p>
      <div class="engine-binary-path" title="${escapeHtml(c.binary)}">${escapeHtml(c.binary)}</div>
      ${c.actionBtn ? `<div>${c.actionBtn}</div>` : ''}
    </div>
  `).join('');

  if (isLin) {
    renderLinuxToolkitPanel(data);
  } else if (!isWin && data.capabilities) {
    renderMacosNextGenPanel(data);
  }
}

let _cachedLogs = [];

function renderLogLines(logs) {
  const logEl = document.getElementById('logConsole');
  if (!logEl) return;
  const filter = (document.getElementById('logFilterInput')?.value || '').trim().toLowerCase();
  const filtered = filter ? logs.filter(l => l.toLowerCase().includes(filter)) : logs;

  if (filtered.length === 0) {
    logEl.textContent = t('log_empty');
    return;
  }

  logEl.innerHTML = filtered.map(line => {
    let cls = 'log-line-info';
    if (line.includes('[ERROR]')) cls = 'log-line-error';
    else if (line.includes('[WARN]')) cls = 'log-line-warn';
    else if (line.includes('SUKSES') || line.includes('[INSTALLER]')) cls = 'log-line-ok';
    return `<div class="${cls}">${escapeHtml(line)}</div>`;
  }).join('');
  logEl.scrollTop = logEl.scrollHeight;
}

function filterLogs() {
  renderLogLines(_cachedLogs);
}

function renderGuardAndLogs(data) {
  const g = (data.config && data.config.global_settings) || {};
  const isWin = isWindowsPlatform(data);
  if (hasStateChanged('guard', { g, isWin })) {
    document.getElementById('chkBootMount').checked = Boolean(g.auto_mount_on_boot);
    document.getElementById('chkShutdownUnmount').checked = g.safe_unmount_on_shutdown !== false;
    const sleepEl = document.getElementById('chkSleepUnmount');
    if (sleepEl) sleepEl.checked = Boolean(g.unmount_on_sleep);
    document.getElementById('chkAntiJunk').checked = isWin
      ? (g.anti_windows_junk !== false && g.anti_macos_junk !== false)
      : (g.anti_macos_junk !== false);
  }

  const logs = data.recent_logs || [];
  if (hasStateChanged('logs', logs)) {
    _cachedLogs = logs;
    renderLogLines(_cachedLogs);
  }
}

// ============================================================================
// Pre-Mount & Auto-Boot Mandatory Engine/Library Prerequisite Guard + Confirm
// ============================================================================
async function fetchMountPrereqs(part, mode) {
  const fs = (part && part.filesystem) || '';
  const id = (part && (part.gpt_uuid || part.bsd_name)) || '';
  const suj = Boolean(part && part.ufs2_has_suj);
  const res = await callApi('check_mount_prereqs', {
    id,
    filesystem: fs,
    mode: mode || 'ro',
    ufs2_has_suj: suj,
  });
  if (res && res.success && Array.isArray(res.items)) {
    return res;
  }
  // Safe fallback if connected to an older daemon without check_mount_prereqs
  return {
    success: true,
    ready: true,
    filesystem: fs,
    mode: mode || 'ro',
    items: [{ name: 'Host OS Mount Engine', installed: true, required: true, engine_id: '', detail: 'Verified by daemon' }],
    missing: [],
    message: 'Host OS mount stack ready.',
  };
}

function renderPrereqChecklistHtml(prereq) {
  const items = Array.isArray(prereq && prereq.items) ? prereq.items : [];
  if (items.length === 0) return '';
  return `
    <div class="prereq-list">
      ${items.map(it => {
        const ok = Boolean(it.installed);
        const engId = (it.engine_id || '').trim();
        const installBtn = (!ok && engId)
          ? `<button class="btn btn-primary btn-sm" onclick="closeModal(); installEngine('${escapeJsAttr(engId)}', '${escapeJsAttr(it.name || engId)}')">&#9889; ${currentLang === 'id' ? '1-Click Install' : '1-Click Install'}</button>`
          : '';
        return `
          <div class="prereq-row ${ok ? 'ok' : 'missing'}">
            <div class="prereq-row-info">
              <div class="prereq-row-title">
                <span class="prereq-icon">${ok ? '&#10004;' : '&#10006;'}</span>
                <strong>${escapeHtml(it.name || 'Engine')}</strong>
                <span class="prereq-badge ${ok ? 'ok' : 'missing'}">${ok ? (currentLang === 'id' ? 'Terinstall' : 'Installed') : (currentLang === 'id' ? 'Belum Terinstall' : 'Missing')}</span>
              </div>
              ${it.detail ? `<div class="prereq-row-detail">${escapeHtml(it.detail)}</div>` : ''}
            </div>
            ${installBtn ? `<div class="prereq-row-action">${installBtn}</div>` : ''}
          </div>
        `;
      }).join('')}
    </div>
  `;
}

async function executeConfirmedMount(id, mode) {
  closeModal();
  showToast(`${String(mode || 'ro').toUpperCase()} Mount: ${id}...`);
  const res = await callApi('mount', { id, mode });
  showToast(res.message || 'Mount complete.', 5000);
  await refreshStatus(true);
}

// User Actions
async function mountPart(id, mode) {
  const m = String(mode || 'ro').toLowerCase() === 'rw' ? 'rw' : 'ro';
  const part = (currentState?.partitions || []).find(
    p => p.gpt_uuid === id || p.bsd_name === id
  ) || { gpt_uuid: id, bsd_name: id, resolved_name: id, filesystem: '' };

  const devLabel = formatDevicePath(part.bsd_name || id);
  const nameLabel = part.resolved_name || devLabel;
  const fsUpper = (part.filesystem || 'DISK').toUpperCase();
  const modeLabel = m === 'rw' ? 'READ-WRITE (R/W)' : 'READ-ONLY (R/O)';

  const prereq = await fetchMountPrereqs(part, m);
  const ready = Boolean(prereq && prereq.ready);
  const checklistHtml = renderPrereqChecklistHtml(prereq);

  const extraWarn = (m === 'rw' && (part.is_dirty || part.hibernated))
    ? `<div class="prereq-warn-box">&#9888;&#65039; ${currentLang === 'id'
        ? 'Terdeteksi status dirty/Fast Startup pada partisi ini. UniMount akan menerapkan proteksi Safe R/O Fallback bila diperlukan.'
        : 'Dirty journal or Fast Startup state detected on this partition. UniMount will enforce Safe R/O Fallback if required.'}</div>`
    : '';

  if (!ready) {
    openModal(
      currentLang === 'id' ? `Prasyarat Engine Belum Terpenuhi — ${nameLabel}` : `Missing Required Engines — ${nameLabel}`,
      currentLang === 'id' ? 'MOUNT DIBLOKIR' : 'MOUNT BLOCKED',
      'warn',
      `<p>${currentLang === 'id'
        ? `Sebelum me-mount partisi <strong>${escapeHtml(nameLabel)}</strong> (<code>${escapeHtml(devLabel)}</code>, <strong>${escapeHtml(fsUpper)}</strong>) dalam mode <strong>${modeLabel}</strong>, semua engine/library wajib berikut harus terinstall terlebih dahulu untuk mencegah kegagalan mount atau korupsi filesystem:`
        : `Before mounting partition <strong>${escapeHtml(nameLabel)}</strong> (<code>${escapeHtml(devLabel)}</code>, <strong>${escapeHtml(fsUpper)}</strong>) in <strong>${modeLabel}</strong> mode, all required engines/libraries below must be installed first to prevent mount failures or filesystem corruption:`}</p>
       ${checklistHtml}
       <div class="prereq-modal-footer">
         <button class="btn btn-secondary" onclick="closeModal()">${currentLang === 'id' ? 'Tutup' : 'Close'}</button>
         <button class="btn btn-secondary" onclick="mountPart('${escapeJsAttr(id)}', '${m}')">&#128260; ${currentLang === 'id' ? 'Cek Ulang Engine' : 'Re-check Engines'}</button>
         <button class="btn btn-primary" disabled style="opacity:0.45;cursor:not-allowed;">${currentLang === 'id' ? 'Mount Diblokir (Install Engine Dulu)' : 'Mount Blocked (Install Engines First)'}</button>
       </div>`
    );
    return;
  }

  openModal(
    currentLang === 'id' ? `Konfirmasi Mount Partisi — ${nameLabel}` : `Confirm Partition Mount — ${nameLabel}`,
    currentLang === 'id' ? 'ENGINE SIAP' : 'ENGINES READY',
    'ok',
    `<p>${currentLang === 'id'
      ? `Apakah Anda yakin ingin me-mount partisi <strong>${escapeHtml(nameLabel)}</strong> (<code>${escapeHtml(devLabel)}</code>, format <strong>${escapeHtml(fsUpper)}</strong>) dalam mode <strong>${modeLabel}</strong>?`
      : `Are you sure you want to mount partition <strong>${escapeHtml(nameLabel)}</strong> (<code>${escapeHtml(devLabel)}</code>, format <strong>${escapeHtml(fsUpper)}</strong>) in <strong>${modeLabel}</strong> mode?`}</p>
     ${extraWarn}
     <div style="font-size:12px;color:var(--text-secondary);margin-bottom:6px;font-weight:600;">
       ${currentLang === 'id' ? 'Verifikasi Engine / Library Host OS:' : 'Host OS Engine / Library Readiness:'}
     </div>
     ${checklistHtml}
     <div class="prereq-modal-footer">
       <button class="btn btn-secondary" onclick="closeModal()">${currentLang === 'id' ? 'Batal' : 'Cancel'}</button>
       <button class="btn ${m === 'rw' ? 'btn-primary' : 'btn-success'}" onclick="executeConfirmedMount('${escapeJsAttr(id)}', '${m}')">&#10004; ${currentLang === 'id' ? `Ya, Mount ${m.toUpperCase()}` : `Yes, Mount ${m.toUpperCase()}`}</button>
     </div>`
  );
}

async function unmountPart(id, force = false) {
  showToast(`Safe Unmounting: ${id}...`);
  const res = await callApi('unmount', { id, force });
  showToast(res.message || 'Unmount complete.');
  if (!res.success && res.locked_by && res.locked_by.length > 0) {
    const part = (currentState?.partitions || []).find(p => p.gpt_uuid === id || p.bsd_name === id);
    await checkLockingApps(id, part ? part.bsd_name : id);
  }
  await refreshStatus();
}

async function triggerMountAll() {
  const parts = (currentState?.partitions || []).filter(
    p => !p.is_host_os_drive && !p.mounted && p.rule && p.rule.enabled && !p.rule.ignored && p.rule.auto_mount_boot
  );
  if (parts.length === 0) {
    showToast(
      currentLang === 'id'
        ? 'Belum ada partisi dengan Auto-Mount aktif. Aktifkan di tab Auto-Mount atau mount manual per partisi.'
        : 'No partitions have Auto-Mount enabled yet. Enable per-partition rules or mount individually.',
      5000
    );
    return;
  }
  for (const p of parts) {
    const mode = (p.rule && p.rule.mount_mode) || 'ro';
    const prereq = await fetchMountPrereqs(p, mode);
    if (!prereq.ready) {
      openModal(
        currentLang === 'id' ? `Engine Wajib Belum Terinstall — ${p.resolved_name || p.bsd_name}` : `Missing Required Engines — ${p.resolved_name || p.bsd_name}`,
        currentLang === 'id' ? 'MOUNT ALL DIBLOKIR' : 'MOUNT ALL BLOCKED',
        'warn',
        `<p>${currentLang === 'id'
          ? `Partisi <strong>${escapeHtml(p.resolved_name || p.bsd_name)}</strong> (${escapeHtml((p.filesystem || '').toUpperCase())}) membutuhkan engine berikut sebelum dapat di-mount:`
          : `Partition <strong>${escapeHtml(p.resolved_name || p.bsd_name)}</strong> (${escapeHtml((p.filesystem || '').toUpperCase())}) requires the following engines before mounting:`}</p>
         ${renderPrereqChecklistHtml(prereq)}
         <div class="prereq-modal-footer">
           <button class="btn btn-secondary" onclick="closeModal()">${currentLang === 'id' ? 'Tutup' : 'Close'}</button>
         </div>`
      );
      return;
    }
  }
  showToast('Mounting all verified auto-mount partitions...');
  const res = await callApi('mount_all');
  showToast(res.message || 'Mount All complete.');
  await refreshStatus(true);
}

async function triggerUnmountAll() {
  showToast('Safe unmounting all partitions & flushing buffers...');
  const res = await callApi('unmount_all', { shutdown: false });
  showToast(res.message || 'Unmount All complete.');
  await refreshStatus();
}

async function checkHealth(id, bsd) {
  const devLabel = formatDevicePath(bsd);
  showToast(`Inspecting filesystem health for ${devLabel}...`);
  const res = await callApi('health', { id });
  const isClean = Boolean(res.healthy || res.clean || res.status === 'clean');
  const partObj = (currentState?.partitions || []).find(p => p.gpt_uuid === id || p.bsd_name === bsd);
  const isHostOs = Boolean(partObj && partObj.is_host_os_drive);
  const repairBtn = isHostOs ? '' : `<div style="margin-top:12px;display:flex;justify-content:flex-end;">
    <button class="btn btn-amber" onclick="repairDisk('${escapeJsAttr(id)}', '${escapeJsAttr(bsd)}')">${t('btn_repair_disk')}</button>
  </div>`;

  if (isClean) {
    openModal(
      `Health Check — ${devLabel}`,
      'CLEAN JOURNAL',
      'ok',
      `<p>${currentLang === 'id'
        ? `Partisi <strong>${escapeHtml(devLabel)}</strong> dalam keadaan <strong>BERSIH</strong>. Tidak ada indikasi journal kotor atau korupsi filesystem.`
        : `Partition <strong>${escapeHtml(devLabel)}</strong> is <strong>CLEAN</strong>. No dirty journal or filesystem corruption detected.`}</p>
       <div class="modal-pre">${escapeHtml(res.message || 'Probe passed with exit code 0.')}</div>
       ${repairBtn}`
    );
  } else {
    openModal(
      `Health Check — ${devLabel}`,
      res.hibernated ? 'FAST STARTUP / HIBERNATED' : 'DIRTY / ATTENTION',
      'warn',
      `<p>${currentLang === 'id'
        ? `Status inspeksi untuk <strong>${escapeHtml(devLabel)}</strong>:`
        : `Inspection result for <strong>${escapeHtml(devLabel)}</strong>:`}</p>
       <div class="modal-pre">${escapeHtml(res.message || 'Dirty state / fsck recommended.')}</div>
       ${repairBtn}`
    );
  }
}

async function repairDisk(id, bsd) {
  const devLabel = formatDevicePath(bsd);
  showToast(`Running Smart Disk Doctor on ${devLabel}...`, 8000);
  const res = await callApi('repair', { id });
  openModal(
    `Smart Disk Doctor — ${devLabel}`,
    res.success ? 'REPAIRED' : 'INFO',
    res.success ? 'ok' : 'warn',
    `<p>${escapeHtml(res.message || 'Repair finished.')}</p>
     ${res.output ? `<div class="modal-pre">${escapeHtml(res.output)}</div>` : ''}`
  );
  await refreshStatus();
}

async function checkLockingApps(id, bsd) {
  const devLabel = formatDevicePath(bsd);
  const res = await callApi('lsof', { id });
  const locks = res.locks || [];
  if (locks.length === 0) {
    openModal(
      `Who's Locking My Drive? — ${devLabel}`,
      'NO LOCKS',
      'ok',
      `<p>${currentLang === 'id'
        ? `Tidak ada aplikasi atau proses yang menahan file di <strong>${escapeHtml(devLabel)}</strong>. Partisi aman untuk di-unmount kapan saja.`
        : `No applications or processes are holding open files on <strong>${escapeHtml(devLabel)}</strong>. Safe to unmount anytime.`}</p>`
    );
  } else {
    const list = locks.map(l => `PID ${l.pid} (${l.command}) -> ${l.path || l.name || ''}`).join('\n');
    openModal(
      `Who's Locking My Drive? — ${devLabel}`,
      `${locks.length} LOCK(S)`,
      'warn',
      `<p>${currentLang === 'id'
        ? `Proses berikut sedang mengakses <strong>${escapeHtml(devLabel)}</strong>:`
        : `The following processes currently hold open handles on <strong>${escapeHtml(devLabel)}</strong>:`}</p>
       <div class="modal-pre">${escapeHtml(list)}</div>
       <div style="margin-top:12px;display:flex;justify-content:flex-end;">
         <button class="btn btn-danger-soft" onclick="killLocksAndEject('${escapeJsAttr(id)}', '${escapeJsAttr(bsd)}')">${t('btn_kill_eject')}</button>
       </div>`
    );
  }
}

async function killLocksAndEject(id, bsd) {
  const devLabel = formatDevicePath(bsd);
  showToast(`Terminating locks & safely ejecting ${devLabel}...`, 6000);
  const res = await callApi('kill_locks_and_eject', { id });
  closeModal();
  showToast(res.message || 'Ejected!');
  await refreshStatus();
}

async function openFinder(mp) {
  if (!mp) {
    showToast('Mount point unavailable.');
    return;
  }
  if (IS_TAURI) {
    try {
      await window.__TAURI__.core.invoke('open_in_explorer', { path: mp });
    } catch (e) {
      showToast(String(e || 'Failed to open path in Explorer.'));
    }
    return;
  }
  const res = await callApi('open_finder', { mount_point: mp });
  if (res && res.delegated_to_client) {
    showToast(`Mount point: ${res.mount_point || mp}`, 5000);
  } else if (res && !res.success && res.message) {
    showToast(res.message);
  }
}

async function savePartitionRule(gpt_uuid, filesystem) {
  const existingPart = (currentState?.partitions || []).find(p => p.gpt_uuid === gpt_uuid);
  const prev = (existingPart && existingPart.rule) || {};
  const modeVal = document.getElementById('mode_' + gpt_uuid).value;
  const uidEl = document.getElementById('uid_' + gpt_uuid);
  const gidEl = document.getElementById('gid_' + gpt_uuid);
  const uidRaw = uidEl ? parseInt(uidEl.value, 10) : 0;
  const gidRaw = gidEl ? parseInt(gidEl.value, 10) : 0;

  const bootEl = document.getElementById('boot_' + gpt_uuid);
  const wantAutoBoot = Boolean(bootEl && bootEl.checked);
  const ignoredChecked = document.getElementById('ignore_' + gpt_uuid) ? document.getElementById('ignore_' + gpt_uuid).checked : false;

  if (wantAutoBoot && !ignoredChecked) {
    const targetPart = existingPart || { gpt_uuid, filesystem, resolved_name: gpt_uuid };
    const prereq = await fetchMountPrereqs(targetPart, modeVal);
    if (!prereq.ready) {
      if (bootEl) bootEl.checked = false;
      openModal(
        currentLang === 'id' ? `Auto-Boot Diblokir — Engine Belum Siap` : `Auto-Boot Blocked — Missing Required Engines`,
        currentLang === 'id' ? 'PRASYARAT WAJIB' : 'PREREQUISITES REQUIRED',
        'warn',
        `<p>${currentLang === 'id'
          ? `Auto-Mount on Boot untuk <strong>${escapeHtml(targetPart.resolved_name || gpt_uuid)}</strong> (<strong>${escapeHtml((filesystem || '').toUpperCase())}</strong>, mode <strong>${escapeHtml(modeVal.toUpperCase())}</strong>) tidak dapat diaktifkan sebelum seluruh engine/library wajib berikut terinstall:`
          : `Auto-Mount on Boot for <strong>${escapeHtml(targetPart.resolved_name || gpt_uuid)}</strong> (<strong>${escapeHtml((filesystem || '').toUpperCase())}</strong>, <strong>${escapeHtml(modeVal.toUpperCase())}</strong> mode) cannot be enabled until all required engines/libraries below are installed:`}</p>
         ${renderPrereqChecklistHtml(prereq)}
         <div class="prereq-modal-footer">
           <button class="btn btn-secondary" onclick="closeModal()">${currentLang === 'id' ? 'Tutup' : 'Close'}</button>
         </div>`
      );
      return;
    }
  }

  const rule = {
    ...prev,
    gpt_uuid,
    filesystem,
    enabled: true,
    auto_mount_boot: wantAutoBoot,
    mount_mode: modeVal,
    auto_mount_policy: prev.auto_mount_policy && prev.auto_mount_policy === 'ask' ? 'ask' : modeVal,
    naming_mode: document.getElementById('naming_' + gpt_uuid).value,
    custom_name: document.getElementById('cname_' + gpt_uuid).value.trim(),
    drive_letter: document.getElementById('dletter_' + gpt_uuid) ? (document.getElementById('dletter_' + gpt_uuid).value || null) : (prev.drive_letter ?? null),
    safe_ro_fallback: true,
    anti_macos_junk: document.getElementById('junk_' + gpt_uuid).checked,
    custom_icon: document.getElementById('icon_' + gpt_uuid) ? document.getElementById('icon_' + gpt_uuid).value : 'auto',
    ignored: document.getElementById('ignore_' + gpt_uuid) ? document.getElementById('ignore_' + gpt_uuid).checked : false,
    run_fsck_premount: document.getElementById('fsck_' + gpt_uuid) ? document.getElementById('fsck_' + gpt_uuid).checked : false,
    linux_uid: Number.isFinite(uidRaw) ? uidRaw : 0,
    linux_gid: Number.isFinite(gidRaw) ? gidRaw : 0,
    idmap_current_user: document.getElementById('idmap_' + gpt_uuid) ? document.getElementById('idmap_' + gpt_uuid).checked : Boolean(prev.idmap_current_user),
    selinux_container_context: document.getElementById('selinux_' + gpt_uuid) ? document.getElementById('selinux_' + gpt_uuid).checked : Boolean(prev.selinux_container_context),
    write_blocker: Boolean(prev.write_blocker),
    symlink_path: prev.symlink_path || null,
    notes: prev.notes || ''
  };

  _rulesDirty = false;
  const res = await callApi('save_rule', { gpt_uuid, rule });
  showToast(res.message || 'Rule saved!');
  await refreshStatus();
}

async function saveGlobalToggles() {
  const bootChk = document.getElementById('chkBootMount');
  const wantBoot = Boolean(bootChk && bootChk.checked);
  if (wantBoot) {
    const autoParts = (currentState?.partitions || []).filter(
      p => !p.is_host_os_drive && p.rule && p.rule.enabled && !p.rule.ignored && p.rule.auto_mount_boot
    );
    for (const p of autoParts) {
      const prereq = await fetchMountPrereqs(p, (p.rule && p.rule.mount_mode) || 'rw');
      if (!prereq.ready) {
        if (bootChk) bootChk.checked = false;
        openModal(
          currentLang === 'id' ? 'Auto-Mount on Boot Diblokir — Engine Belum Siap' : 'Auto-Mount on Boot Blocked — Missing Engines',
          currentLang === 'id' ? 'PRASYARAT WAJIB' : 'PREREQUISITES REQUIRED',
          'warn',
          `<p>${currentLang === 'id'
            ? `Auto-Mount on Boot Global tidak bisa diaktifkan karena partisi <strong>${escapeHtml(p.resolved_name || p.bsd_name)}</strong> (${escapeHtml((p.filesystem || '').toUpperCase())}) masih kekurangan engine wajib:`
            : `Global Auto-Mount on Boot cannot be enabled because partition <strong>${escapeHtml(p.resolved_name || p.bsd_name)}</strong> (${escapeHtml((p.filesystem || '').toUpperCase())}) is missing required engines:`}</p>
           ${renderPrereqChecklistHtml(prereq)}
           <div class="prereq-modal-footer">
             <button class="btn btn-secondary" onclick="closeModal()">${currentLang === 'id' ? 'Tutup' : 'Close'}</button>
           </div>`
        );
        return;
      }
    }
  }

  const antiJunk = document.getElementById('chkAntiJunk').checked;
  const sleepEl = document.getElementById('chkSleepUnmount');
  const global_settings = {
    auto_mount_on_boot: wantBoot,
    safe_unmount_on_shutdown: document.getElementById('chkShutdownUnmount').checked,
    unmount_on_sleep: sleepEl ? sleepEl.checked : false,
    anti_macos_junk: antiJunk,
    anti_windows_junk: antiJunk,
    disable_spotlight_indexing: antiJunk
  };
  const res = await callApi('save_global', { global_settings });
  if (res && res.success === false && res.missing_engine && bootChk) {
    bootChk.checked = false;
  }
  showToast(res.message || 'Global settings saved!', 5000);
}

async function runOneClickSetup(includeOptional = false) {
  const title = isWindowsPlatform()
    ? (includeOptional ? 'Windows Non-WSL Drivers & Optional Tools' : 'Windows WinFsp & Core Non-WSL Drivers')
    : isLinuxPlatform()
      ? 'Linux Filesystem Tools & unimountd Service'
      : isBsdPlatform()
        ? 'BSD FUSE Engines & Core Tools'
        : 'macOS Drivers & Root LaunchDaemon Setup';
  ensureInstallConsoleDom();
  const tempId = `sync_setup_${Date.now()}`;
  _installConsole.activeJobId = tempId;
  _installConsole.open = true;
  _installConsole.cursor = 0;
  _installConsole.lines = [];
  const logBox = document.getElementById('icLogBox');
  if (logBox) logBox.textContent = '';

  updateInstallConsoleHeader({
    id: tempId,
    engine: 'install_system',
    label: title,
    status: 'running',
    command_preview: `Requesting 1-Click setup: ${title}...`,
    elapsed_secs: 0,
  });
  appendInstallConsoleLines([
    `[ui] Starting 1-Click System Setup: ${title}...`,
    '[ui] You can click "Minimize (Background)" at any time to keep using UniMount while this runs.'
  ]);
  const ov = document.getElementById('installConsoleOverlay');
  if (ov) ov.classList.add('open');

  const payload = { include_optional: Boolean(includeOptional), async_job: true, label: title };
  const res = await callApi('install_system', payload);
  if (res && res.async && res.job_id) {
    _installConsole.activeJobId = res.job_id;
    _installConsole.cursor = 0;
    _installConsole.lines = [];
    if (logBox) logBox.textContent = '';
    if (res.job) _installConsole.jobsMap[res.job_id] = res.job;
    _installConsole.dismissedFinished.delete(res.job_id);
    await pollInstallJobOnce();
    const latest = _installConsole.jobsMap[res.job_id];
    if (latest && (latest.status === 'running' || latest.status === 'queued')) {
      startInstallJobPoller();
    }
    return;
  }

  const ok = Boolean(res && res.success);
  const detail = (res && (res.output || res.message)) || 'Setup completed.';
  appendInstallConsoleLines(String(detail).split(/\r?\n/));
  updateInstallConsoleHeader({
    id: tempId,
    engine: 'install_system',
    label: title,
    status: ok ? 'succeeded' : 'failed',
    command_preview: '1-Click System Setup',
    elapsed_secs: 0,
  });
  await refreshStatus(true);
}

async function compileFuse2fs() {
  return installEngine('fuse2fs', 'Compile fuse2fs (EXT4 Read-Write)');
}

async function installOpenZFS() {
  return installEngine('zfs', 'OpenZFS on macOS');
}

// ============================================================================
// Live Streaming 1-Click Engine Installer Console + Minimizable Background Dock
// ============================================================================
const _installConsole = {
  activeJobId: null,
  open: false,
  autoScroll: true,
  cursor: 0,
  lines: [],
  pollTimer: null,
  jobsMap: {},
  dismissedFinished: new Set(),
};

function formatElapsedMMSS(secs) {
  const s = Math.max(0, Math.floor(Number(secs) || 0));
  const m = Math.floor(s / 60);
  const r = s % 60;
  return `${String(m).padStart(2, '0')}:${String(r).padStart(2, '0')}`;
}

function ensureInstallConsoleDom() {
  if (!document.getElementById('installConsoleOverlay')) {
    const ov = document.createElement('div');
    ov.id = 'installConsoleOverlay';
    ov.className = 'install-console-overlay';
    ov.innerHTML = `
      <div class="install-console-sheet" onclick="event.stopPropagation()">
        <div class="install-console-header">
          <div class="install-console-title-wrap">
            <span id="icSpinner" class="install-spinner"></span>
            <span id="icTitle" class="install-console-title">1-Click Engine Installer</span>
            <span id="icBadge" class="install-status-badge running">RUNNING</span>
          </div>
          <div style="display:flex;align-items:center;gap:6px;">
            <button class="btn btn-secondary btn-sm" id="icMinBtn" onclick="minimizeInstallConsole()">&#8211; ${currentLang === 'id' ? 'Minimize (Background)' : 'Minimize (Background)'}</button>
            <button class="btn btn-secondary btn-sm" id="icCloseXBtn" onclick="closeInstallConsole()" title="Close">&times;</button>
          </div>
        </div>
        <div class="install-console-meta">
          <span id="icCmd" class="install-console-cmd">Preparing installer...</span>
          <span><strong id="icElapsed">00:00</strong> &bull; <span id="icLineCount">0 lines</span></span>
        </div>
        <pre id="icLogBox" class="install-console-log"></pre>
        <div class="install-console-footer">
          <label style="display:flex;align-items:center;gap:6px;font-size:12px;color:var(--text-secondary);cursor:pointer;">
            <input type="checkbox" id="icAutoScroll" checked onchange="_installConsole.autoScroll = this.checked" />
            ${currentLang === 'id' ? 'Auto-scroll log' : 'Auto-scroll logs'}
          </label>
          <div style="display:flex;gap:8px;flex-wrap:wrap;">
            <button class="btn btn-secondary btn-sm" onclick="copyInstallConsoleLogs()">📋 ${currentLang === 'id' ? 'Salin Log' : 'Copy Logs'}</button>
            <button class="btn btn-danger btn-sm" id="icCancelBtn" onclick="cancelActiveInstallJob()">⛔ ${currentLang === 'id' ? 'Batalkan' : 'Cancel Job'}</button>
            <button class="btn btn-primary btn-sm" id="icDoneBtn" style="display:none;" onclick="closeInstallConsole()">&#10003; ${currentLang === 'id' ? 'Selesai & Tutup' : 'Done & Close'}</button>
          </div>
        </div>
      </div>
    `;
    ov.addEventListener('click', () => minimizeInstallConsole());
    document.body.appendChild(ov);
  }
  if (!document.getElementById('installBgDock')) {
    const dock = document.createElement('div');
    dock.id = 'installBgDock';
    dock.className = 'install-bg-dock';
    document.body.appendChild(dock);
  }
}

function updateInstallConsoleHeader(job) {
  ensureInstallConsoleDom();
  const st = (job && job.status) || 'running';
  const isActive = st === 'running' || st === 'queued';
  const titleEl = document.getElementById('icTitle');
  const badgeEl = document.getElementById('icBadge');
  const spinEl = document.getElementById('icSpinner');
  const cmdEl = document.getElementById('icCmd');
  const elEl = document.getElementById('icElapsed');
  const lcEl = document.getElementById('icLineCount');
  const cancelBtn = document.getElementById('icCancelBtn');
  const doneBtn = document.getElementById('icDoneBtn');
  const minBtn = document.getElementById('icMinBtn');

  if (titleEl) titleEl.textContent = `${job.label || job.engine || 'Engine'} — 1-Click Installer`;
  if (badgeEl) {
    badgeEl.textContent = st.toUpperCase();
    badgeEl.className = `install-status-badge ${st}`;
  }
  if (spinEl) spinEl.style.display = isActive ? 'inline-block' : 'none';
  if (cmdEl) cmdEl.textContent = job.command_preview || '';
  if (elEl) elEl.textContent = formatElapsedMMSS(job.elapsed_secs || 0);
  if (lcEl) lcEl.textContent = `${_installConsole.lines.length} line(s)`;
  if (cancelBtn) cancelBtn.style.display = (isActive && job.id && !String(job.id).startsWith('sync_')) ? '' : 'none';
  if (doneBtn) doneBtn.style.display = isActive ? 'none' : '';
  if (minBtn) minBtn.style.display = isActive ? '' : 'none';
}

function appendInstallConsoleLines(newLines) {
  if (!newLines || newLines.length === 0) return;
  const logBox = document.getElementById('icLogBox');
  for (const l of newLines) {
    _installConsole.lines.push(l);
  }
  if (_installConsole.lines.length > 2500) {
    _installConsole.lines = _installConsole.lines.slice(-2500);
  }
  if (logBox) {
    logBox.textContent = _installConsole.lines.join('\n');
    if (_installConsole.autoScroll) {
      logBox.scrollTop = logBox.scrollHeight;
    }
  }
}

async function pollInstallJobOnce() {
  const jid = _installConsole.activeJobId;
  if (!jid || String(jid).startsWith('sync_')) return;
  const res = await callApi('install_job_status', { job_id: jid, since_line: _installConsole.cursor });
  if (!res || !res.success || !res.job) return;

  const job = res.job;
  _installConsole.jobsMap[job.id] = job;
  if (Array.isArray(res.logs) && res.logs.length > 0) {
    appendInstallConsoleLines(res.logs);
  }
  if (typeof res.next_line === 'number') {
    _installConsole.cursor = res.next_line;
  }
  updateInstallConsoleHeader(job);
  renderInstallJobsDock();

  const isActive = job.status === 'running' || job.status === 'queued';
  if (!isActive) {
    stopInstallJobPoller();
    showToast(
      job.status === 'succeeded'
        ? `✅ ${job.label} installed successfully!`
        : (job.status === 'cancelled' ? `⛔ ${job.label} cancelled.` : `❌ ${job.label} failed — check installer logs.`),
      6000
    );
    await refreshStatus(true);
  }
}

function startInstallJobPoller() {
  stopInstallJobPoller();
  _installConsole.pollTimer = setInterval(() => {
    pollInstallJobOnce().catch(() => {});
  }, 750);
}

function stopInstallJobPoller() {
  if (_installConsole.pollTimer) {
    clearInterval(_installConsole.pollTimer);
    _installConsole.pollTimer = null;
  }
}

async function openInstallJobConsole(jobId) {
  ensureInstallConsoleDom();
  const switching = _installConsole.activeJobId !== jobId;
  _installConsole.activeJobId = jobId;
  _installConsole.open = true;
  if (switching) {
    _installConsole.cursor = 0;
    _installConsole.lines = [];
    const logBox = document.getElementById('icLogBox');
    if (logBox) logBox.textContent = '';
  }
  const job = _installConsole.jobsMap[jobId] || { id: jobId, label: jobId, status: 'running', elapsed_secs: 0 };
  updateInstallConsoleHeader(job);
  const ov = document.getElementById('installConsoleOverlay');
  if (ov) ov.classList.add('open');
  renderInstallJobsDock();
  await pollInstallJobOnce();
  const latest = _installConsole.jobsMap[jobId];
  if (latest && (latest.status === 'running' || latest.status === 'queued')) {
    startInstallJobPoller();
  }
}

function minimizeInstallConsole() {
  _installConsole.open = false;
  const ov = document.getElementById('installConsoleOverlay');
  if (ov) ov.classList.remove('open');
  renderInstallJobsDock();
}

function closeInstallConsole() {
  const jid = _installConsole.activeJobId;
  const job = jid ? _installConsole.jobsMap[jid] : null;
  if (job && (job.status === 'running' || job.status === 'queued')) {
    // Never silently kill a running job on X — minimize it to the floating background dock!
    minimizeInstallConsole();
    return;
  }
  if (jid) _installConsole.dismissedFinished.add(jid);
  _installConsole.open = false;
  stopInstallJobPoller();
  const ov = document.getElementById('installConsoleOverlay');
  if (ov) ov.classList.remove('open');
  renderInstallJobsDock();
}

async function cancelActiveInstallJob() {
  const jid = _installConsole.activeJobId;
  if (!jid || String(jid).startsWith('sync_')) return;
  const res = await callApi('cancel_install_job', { job_id: jid });
  if (res && res.message) showToast(res.message, 4000);
  await pollInstallJobOnce();
}

function copyInstallConsoleLogs() {
  const txt = _installConsole.lines.join('\n');
  if (navigator.clipboard && txt) {
    navigator.clipboard.writeText(txt).then(() => showToast('Installer logs copied!')).catch(() => {});
  }
}

function dismissDockJob(jobId, ev) {
  if (ev) ev.stopPropagation();
  _installConsole.dismissedFinished.add(jobId);
  renderInstallJobsDock();
}

function syncInstallJobsDock(jobsList) {
  if (!Array.isArray(jobsList)) return;
  for (const j of jobsList) {
    if (j && j.id) {
      _installConsole.jobsMap[j.id] = j;
    }
  }
  renderInstallJobsDock();
}

function renderInstallJobsDock() {
  ensureInstallConsoleDom();
  const dock = document.getElementById('installBgDock');
  if (!dock) return;
  const jobs = Object.values(_installConsole.jobsMap).filter(j => {
    if (!j || !j.id) return false;
    const isActive = j.status === 'running' || j.status === 'queued';
    if (_installConsole.open && _installConsole.activeJobId === j.id) return false;
    if (!isActive && _installConsole.dismissedFinished.has(j.id)) return false;
    return isActive || (!_installConsole.dismissedFinished.has(j.id));
  });
  if (jobs.length === 0) {
    dock.innerHTML = '';
    return;
  }
  dock.innerHTML = jobs.slice(0, 4).map(j => {
    const isActive = j.status === 'running' || j.status === 'queued';
    const icon = isActive
      ? '<span class="install-spinner"></span>'
      : (j.status === 'succeeded' ? '<span>✅</span>' : (j.status === 'cancelled' ? '<span>⛔</span>' : '<span>❌</span>'));
    const dismissBtn = isActive
      ? ''
      : `<button class="btn btn-secondary btn-sm" style="padding:2px 6px;font-size:11px;" onclick="dismissDockJob('${escapeJsAttr(j.id)}', event)">&times;</button>`;
    return `
      <div class="install-bg-pill" onclick="openInstallJobConsole('${escapeJsAttr(j.id)}')">
        ${icon}
        <div class="install-bg-pill-info">
          <div class="install-bg-pill-title">
            <span>${escapeHtml(j.label || j.engine)}</span>
            <span class="install-status-badge ${escapeHtml(j.status)}" style="font-size:9.5px;padding:1px 6px;">${escapeHtml(j.status)} ${formatElapsedMMSS(j.elapsed_secs)}</span>
          </div>
          <div class="install-bg-pill-sub">${escapeHtml(j.last_line || j.command_preview || 'Click to view live logs...')}</div>
        </div>
        ${dismissBtn}
      </div>
    `;
  }).join('');
}

async function installEngine(engineId, label) {
  const title = label || engineId;
  ensureInstallConsoleDom();
  const tempId = `sync_${engineId}_${Date.now()}`;
  _installConsole.activeJobId = tempId;
  _installConsole.open = true;
  _installConsole.cursor = 0;
  _installConsole.lines = [];
  const logBox = document.getElementById('icLogBox');
  if (logBox) logBox.textContent = '';

  updateInstallConsoleHeader({
    id: tempId,
    engine: engineId,
    label: title,
    status: 'running',
    command_preview: `Requesting daemon 1-Click installer for '${engineId}'...`,
    elapsed_secs: 0,
  });
  appendInstallConsoleLines([
    `[ui] Starting 1-Click install for ${title} (${engineId})...`,
    '[ui] You can click "Minimize (Background)" at any time to keep using UniMount while this runs.'
  ]);
  const ov = document.getElementById('installConsoleOverlay');
  if (ov) ov.classList.add('open');

  const res = await callApi('install_engine', { engine: engineId, label: title, async_job: true });
  if (res && res.async && res.job_id) {
    _installConsole.activeJobId = res.job_id;
    _installConsole.cursor = 0;
    _installConsole.lines = [];
    if (logBox) logBox.textContent = '';
    if (res.job) _installConsole.jobsMap[res.job_id] = res.job;
    _installConsole.dismissedFinished.delete(res.job_id);
    await pollInstallJobOnce();
    const latest = _installConsole.jobsMap[res.job_id];
    if (latest && (latest.status === 'running' || latest.status === 'queued')) {
      startInstallJobPoller();
    }
    return;
  }

  // Fallback for synchronous daemons (macOS / Windows / BSD)
  const ok = Boolean(res && res.success);
  const detail = (res && (res.output || res.message)) || 'Done.';
  appendInstallConsoleLines(String(detail).split(/\r?\n/));
  updateInstallConsoleHeader({
    id: tempId,
    engine: engineId,
    label: title,
    status: ok ? 'succeeded' : 'failed',
    command_preview: `1-Click ${engineId}`,
    elapsed_secs: 0,
  });
  await refreshStatus(true);
}

// Theme Switcher (Default: Dark — Obsidian)
function applyTheme(theme) {
  document.documentElement.setAttribute('data-theme', theme);
  localStorage.setItem('unimount_theme', theme);
  const btn = document.getElementById('themeToggleBtn');
  if (btn) {
    btn.title = theme === 'dark' ? t('theme_tooltip_dark') : t('theme_tooltip_light');
  }
}

function toggleTheme() {
  const current = document.documentElement.getAttribute('data-theme') || 'dark';
  const next = current === 'dark' ? 'light' : 'dark';
  applyTheme(next);
}

function initTheme() {
  const saved = localStorage.getItem('unimount_theme') || 'dark';
  applyTheme(saved);
}

window.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') {
    if (_installConsole.open) {
      minimizeInstallConsole();
    } else {
      closeModal();
    }
  }
});

window.addEventListener('DOMContentLoaded', async () => {
  initTheme();
  const savedLang = localStorage.getItem('unimount_lang') || 'en';
  setLanguage(savedLang);
  switchTab('disks');
  const rulesContainer = document.getElementById('rulesContainer');
  if (rulesContainer) {
    rulesContainer.addEventListener('input', () => { _rulesDirty = true; });
    rulesContainer.addEventListener('change', () => { _rulesDirty = true; });
  }
  await refreshStatus();
  setInterval(() => {
    if (!document.hidden) refreshStatus();
  }, 10000);
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden) refreshStatus();
  });
  if (IS_TAURI) {
    try {
      const initialArg = await window.__TAURI__.core.invoke('take_initial_file_arg');
      if (initialArg) {
        switchTab('images');
        onImageFileSelected(initialArg);
        await mountSelectedImage();
      }
    } catch (_) {}
  }
});

// ============================================================================
// Images & Archives + About Modal
// ============================================================================

function openExternalUrl(url) {
  if (IS_TAURI) {
    window.__TAURI__.core.invoke('open_external_url', { url }).catch(() => {});
    return;
  }
  if (IS_WEB_UI) {
    window.open(url, '_blank', 'noopener,noreferrer');
    return;
  }
  document.title = 'OPEN_URL:' + url;
}

async function disableFastStartup() {
  showToast('Disabling Windows Fast Startup (HiberbootEnabled=0)...');
  const res = await callApi('disable_fast_startup', {});
  showToast((res && res.message) || 'Fast Startup updated.');
  await refreshStatus();
}

function handleExternalImageArg(filePath) {
  if (!filePath) return;
  switchTab('images');
  onImageFileSelected(filePath);
  showToast('Selected from Finder: ' + filePath.split('/').pop());
}

function openAboutModal() {
  const isDark = document.documentElement.getAttribute('data-theme') !== 'light';
  const logoSrc = isDark ? 'logo_dark.png' : 'logo_light.png';
  const isWin = isWindowsPlatform();
  const isLin = isLinuxPlatform();
  const ver = (currentState && currentState.version) ? currentState.version : '2.1.0';
  const isMacRust = Boolean(!isWin && !isLin && currentState && currentState.capabilities);
  const osLabel = isWin
    ? `Version ${ver} — Windows 10/11 Native (Strict Non-WSL)`
    : isLin
      ? `Version ${ver} — Linux Native (Rust + Kernel/FUSE3 + systemd/OpenRC/runit)`
      : isMacRust
        ? `Version ${ver} — macOS Native Rust Universal2 (Big Sur 11 → macOS 27)`
        : `Version ${ver} — macOS Edition`;
  const desc = isWin
    ? (currentLang === 'id'
      ? 'Universal Partition Mounter, Forensic 0-Bit Write-Blocker, Multi-Engine Non-WSL (NTFS, EXT4, Btrfs, UFS2, ZFS), Images & CoW Overlay, serta Pre-Shutdown Multi-Boot Guard untuk Windows.'
      : 'Universal Partition Mounter, Forensic 0-Bit Write-Blocker, Strict Non-WSL Multi-Engine (NTFS, EXT4, Btrfs, UFS2, ZFS), Images & CoW Overlay, and Pre-Shutdown Multi-Boot Guard for Windows.')
    : isLin
      ? (currentLang === 'id'
        ? 'Universal Partition Mounter, Kernel BLKROSET 0-Bit Write-Blocker, Native Multi-FS (EXT4, Btrfs, XFS, NTFS3, APFS, HFS+, UFS2, ZFS), Unified dm-crypt Crypto, Zero-Copy Loop/QEMU-NBD Images & CoW Overlay, serta 60s Pre-Shutdown & Crash Sentinel Guard untuk Linux.'
        : 'Universal Partition Mounter, Kernel BLKROSET 0-Bit Write-Blocker, Native Multi-FS (EXT4, Btrfs, XFS, NTFS3, APFS, HFS+, UFS2, ZFS), Unified dm-crypt Crypto, Zero-Copy Loop/QEMU-NBD Images & CoW Overlay, and 60s Pre-Shutdown & Crash Sentinel Guard for Linux.')
      : (currentLang === 'id'
        ? 'Universal Partition Mounter, Multi-Engine Read-Write (NTFS, EXT4, FreeBSD UFS2), Images & Archives Mounter, APFS Snapshots, Forensic Hash, serta 4-Layer Multi-Boot Protection Daemon untuk macOS.'
        : 'Universal Partition Mounter, Multi-Engine Read-Write (NTFS, EXT4, FreeBSD UFS2), Images & Archives Mounter, APFS Snapshots, Forensic Hash, and 4-Layer Multi-Boot Protection Daemon for macOS.');

  openModal(
    'About UniMount',
    `v${ver}`,
    '',
    `
      <div class="about-hero">
        <div class="about-logo-box"><img src="${logoSrc}" alt="UniMount Logo"></div>
        <div style="font-size:18px;font-weight:700;color:var(--text-primary);">UniMount</div>
        <span class="about-version-pill">${osLabel}</span>
        <p class="about-desc">${escapeHtml(desc)}</p>
        <div class="about-creator-box">
          <div style="text-align:left;">
            <div style="font-size:11px;color:var(--text-muted);">Created &amp; Engineered by</div>
            <div style="font-size:13.5px;font-weight:600;color:var(--text-primary);">Mochamad Syaiful Anwar</div>
          </div>
          <button class="about-web-btn" onclick="openExternalUrl('https://mosyans.web.id')">
            <span>mosyans.web.id</span>
            <span>↗</span>
          </button>
        </div>
        <div class="about-creator-box" style="margin-top:8px;">
          <div style="text-align:left;">
            <div style="font-size:11px;color:var(--text-muted);">Official GitHub Repository</div>
            <div style="font-size:12px;color:var(--text-secondary);">Repository: <strong>mosyan/UniMount</strong></div>
          </div>
          <div style="display:flex;gap:6px;">
            <button class="about-web-btn" onclick="openExternalUrl('https://github.com/mosyan/UniMount')">
              <span>mosyan/UniMount</span>
              <span>↗</span>
            </button>
          </div>
        </div>
      </div>
    `
  );
}

async function pickImageFile() {
  if (IS_TAURI) {
    try {
      const picked = await window.__TAURI__.core.invoke('pick_image_file');
      if (picked) onImageFileSelected(picked);
    } catch (e) {
      showToast('File dialog cancelled.');
    }
    return;
  }
  if (IS_WEB_UI) {
    const inp = document.getElementById('imagePathInput');
    if (inp) {
      inp.focus();
      inp.select();
    }
    showToast(
      currentLang === 'id'
        ? 'Mode Web UI: Ketik atau tempel path lengkap file image (mis. /home/user/disk.iso).'
        : 'Web UI mode: Enter or paste the full image file path (e.g. /home/user/disk.iso).',
      4500
    );
    return;
  }
  document.title = 'PICK_IMAGE_FILE';
}

function onImageFileSelected(filePath) {
  const inp = document.getElementById('imagePathInput');
  if (inp && filePath) {
    inp.value = filePath;
    showToast('Selected: ' + filePath, 2500);
  }
}

async function mountSelectedImage() {
  const inp = document.getElementById('imagePathInput');
  const sel = document.getElementById('imageModeSelect');
  const filePath = (inp?.value || '').trim();
  const mode = sel?.value || 'ro';
  if (!filePath) {
    showToast(currentLang === 'id' ? 'Pilih file image atau archive terlebih dahulu!' : 'Please select an image or archive file first!');
    return;
  }
  showToast('Mounting: ' + filePath + '...');
  const res = mode === 'cow'
    ? await callApi('mount_image_overlay', { file_path: filePath })
    : mode === 'ram_overlay'
      ? await callApi('mount_image_ram_overlay', { file_path: filePath })
      : await callApi('mount_image', { file_path: filePath, mode });
  if (res.success) {
    showToast(res.message || 'Image mounted!');
  } else if (res.requires_password) {
    openUnlockModal(filePath, filePath.split(/[/\\]/).pop(), res.encryption_type || 'veracrypt');
    return;
  } else {
    openModal('Mount Image / Archive', 'INFO', 'warn', `<p>${escapeHtml(res.message || 'Unable to mount file.')}</p>`);
  }
  await refreshStatus();
}

async function unmountImage(id, isOverlay = false, canCommit = true) {
  if (isOverlay) {
    const isForensic = currentState?.mount_profile === 'forensic';
    const commitDisabled = isForensic || !canCommit;
    const note = !canCommit
      ? '<br><span style="color:var(--accent-amber);">RAM-Overlay / CoW Sandbox bersifat volatile (tmpfs) — perubahan hanya ada di RAM dan tidak bisa di-commit ke file asli.</span>'
      : (isForensic ? '<br><span style="color:var(--accent-amber);">Forensic / Safe Mode aktif — opsi Commit dinonaktifkan agar file asli tetap utuh (0-bit intact).</span>' : '');
    openModal(
      'Unmount CoW Overlay',
      'COPY-ON-WRITE',
      'warn',
      `<p>Image ini di-mount dengan <strong>Temporary Writable Overlay</strong>. Pilih apa yang harus dilakukan pada perubahan Anda:${note}</p>
       <div style="display:flex;gap:10px;margin-top:14px;">
         <button class="btn btn-secondary" onclick="confirmUnmountOverlay('${escapeJsAttr(id)}', 'discard')">🗑 Discard Changes (File Asli Utuh)</button>
         <button class="btn btn-primary" ${commitDisabled ? `disabled title="${!canCommit ? 'Volatile RAM overlay cannot be committed' : 'Disabled in Forensic Mode'}"` : ''} onclick="confirmUnmountOverlay('${escapeJsAttr(id)}', 'commit')">💾 Commit ke File Asli</button>
       </div>`
    );
    return;
  }
  showToast('Unmounting image...');
  const res = await callApi('unmount_image', { id });
  showToast(res.message || 'Unmounted.');
  await refreshStatus();
}

async function confirmUnmountOverlay(id, overlayAction) {
  closeModal();
  showToast(`Unmounting overlay (${overlayAction})...`);
  const res = await callApi('unmount_image', { id, overlay_action: overlayAction });
  showToast(res.message || 'Overlay unmounted.');
  await refreshStatus();
}

function renderImagesTab(data) {
  const listEl = document.getElementById('mountedImagesList');
  const recentEl = document.getElementById('recentImagesList');
  const matrixEl = document.getElementById('imageFormatsMatrix');
  if (!listEl || !matrixEl) return;
  if (!hasStateChanged('images', {
    mounted: data.mounted_images || [],
    recent: data.recent_images || [],
    ie: data.image_engines || {},
    profile: data.mount_profile || 'normal',
    isWin: isWindowsPlatform(data),
    isLin: isLinuxPlatform(data)
  })) return;

  if (recentEl) {
    const recents = data.recent_images || [];
    if (recents.length === 0) {
      recentEl.innerHTML = '<div class="empty-card" style="padding:14px;">Belum ada riwayat image yang di-mount.</div>';
    } else {
      recentEl.innerHTML = recents.map(item => `
        <div class="recent-img-row ${item.pinned ? 'pinned' : ''}">
          <div class="recent-img-info">
            <span class="fs-badge fs-apfs">${escapeHtml(item.format || 'IMG')}</span>
            <div style="min-width:0;">
              <div class="recent-img-name">${item.pinned ? '📌 ' : ''}${escapeHtml(item.file_name)}</div>
              <div class="recent-img-path mono">${escapeHtml(item.file_path)}</div>
            </div>
          </div>
          <div class="recent-img-actions">
            <button class="btn btn-secondary btn-sm" onclick="pinRecentImage('${escapeJsAttr(item.file_path)}')" title="${item.pinned ? 'Unpin' : 'Pin'}">${item.pinned ? 'Unpin' : '📌 Pin'}</button>
            <button class="btn btn-primary btn-sm" onclick="mountRecentImage('${escapeJsAttr(item.file_path)}')">Mount</button>
            <button class="btn btn-danger-soft btn-sm" onclick="removeRecentImage('${escapeJsAttr(item.file_path)}')" title="Remove">✕</button>
          </div>
        </div>
      `).join('');
    }
  }

  const mounted = data.mounted_images || [];
  if (mounted.length === 0) {
    listEl.innerHTML = `<div class="empty-card">${t('img_none_mounted')}</div>`;
  } else {
    listEl.innerHTML = mounted.map(item => `
      <article class="part-card">
        <div class="part-card-head">
          <div class="part-card-identity">
            <div class="part-name" title="${escapeHtml(item.file_name)}">${escapeHtml(item.file_name)}</div>
            <div class="part-bsd" title="${escapeHtml(item.mount_point)}">${escapeHtml(item.mount_point)}</div>
          </div>
          <div class="part-head-badges">
            <span class="fs-badge fs-apfs">${escapeHtml(item.format || 'IMG')}</span>
            <span class="boot-pill on">${escapeHtml((item.mode || 'ro').toUpperCase())}</span>
          </div>
        </div>
        <div style="font-size:11.5px;color:var(--text-secondary);">Engine: <span class="mono">${escapeHtml(item.engine || 'native')}</span></div>
        <div class="action-row-primary">
          <button class="btn btn-secondary" onclick="openFinder('${escapeJsAttr(item.mount_point)}')">${openLabel(data)}</button>
          ${isLinuxPlatform(data) ? `<button class="btn btn-secondary" title="Share mounted image/CoW to QEMU/KVM via virtiofsd" onclick="openVirtiofsModal('${escapeJsAttr(item.mount_point)}', '${escapeJsAttr(item.file_name)}')">🖥 virtiofs</button>` : ''}
          <button class="btn btn-danger-soft" onclick="unmountImage('${escapeJsAttr(item.id)}', ${item.overlay === true}, ${Boolean(item.overlay_path)})">${t('btn_unmount')}</button>
        </div>
      </article>
    `).join('');
  }

  const ie = data.image_engines || {};
  const isWin = isWindowsPlatform(data);
  const isLin = isLinuxPlatform(data);
  if (isLin || (!isWin && data.capabilities)) {
    const modeSel = document.getElementById('imageModeSelect');
    if (modeSel && !modeSel.querySelector('option[value="ram_overlay"]')) {
      const opt = document.createElement('option');
      opt.value = 'ram_overlay';
      opt.textContent = isLin ? 'RAM-Overlay (tmpfs Live ISO)' : 'RAM-Overlay (Volatile RAM Disk — 0 SSD Writes)';
      modeSel.appendChild(opt);
    }
  }
  const categories = isWin ? [
    {
      title: 'Native VirtDisk + VM Disks',
      ready: Boolean(ie.virtdisk || ie.hdiutil),
      badge: ie.qemu_img ? 'VirtDisk + QEMU Ready' : 'VirtDisk Ready (QEMU Optional)',
      tags: ['.iso', '.vhd', '.vhdx', '.qcow2', '.vmdk', '.vdi', '.img', '.raw', '.dd', '.dmg'],
      note: ie.qemu_img ? 'Windows Native VirtDisk & qemu-img active (CoW Differencing VHDX Ready).' : 'Native ISO/VHD/VHDX active. Install qemu-img / Arsenal Image Mounter for QCOW2/VMDK/VDI/RAW.'
    },
    {
      title: 'Archives, WIM & Linux FS',
      ready: Boolean(ie.bsdtar || ie.dism),
      badge: ie.sevenzip || ie.fuse_archive ? 'DISM + bsdtar + 7z Ready' : 'Native tar.exe + DISM Ready',
      tags: ['.zip', '.tar', '.tar.gz', '.tar.xz', '.tar.zst', '.7z', '.rar', '.wim', '.esd', '.squashfs', '.erofs'],
      note: 'Windows tar.exe (bsdtar) & DISM native active. Optional: 7-Zip, WinFsp fuse-archive, squashfuse.'
    },
    {
      title: 'Optical & Emulator',
      ready: Boolean(ie.optical || ie.chdman),
      badge: (ie.optical || ie.chdman) ? 'Tools Ready' : 'Optional Engines',
      tags: ['.bin+.cue', '.nrg', '.mdf', '.ccd', '.chd'],
      note: 'Requires bchunk.exe / iat / mdf2iso / nrg2iso or chdman.exe (MAME).'
    },
    {
      title: 'Forensic & Compound',
      ready: Boolean(ie.bsdtar || ie.aim_cli || ie.ewfmount),
      badge: (ie.aim_cli || ie.ewfmount || ie.affuse) ? 'Full Forensic Ready' : 'IPSW/OVA Native Ready',
      tags: ['.ipsw', '.ova', '.hc', '.tc', '.e01', '.ex01', '.aff'],
      note: '.ipsw & .ova native. .hc/.tc via VeraCrypt. .e01 via Arsenal Image Mounter / libewf.'
    }
  ] : isLin ? [
    {
      title: 'Native Loop + Zero-Copy VM Disks',
      ready: Boolean(ie.losetup),
      badge: ie.qemu_nbd ? 'losetup + QEMU-NBD Ready' : 'losetup Ready (qemu-nbd Optional)',
      tags: ['.iso', '.img', '.raw', '.dd', '.simg', '.qcow2', '.vmdk', '.vdi', '.vhd', '.vhdx', '.dmg'],
      note: ie.qemu_nbd ? 'Kernel losetup --partscan, Android Sparse (.simg), Live ISO RAM-Overlay & qemu-nbd active (Native CoW qcow2 Overlay Ready).' : 'Kernel losetup, Android Sparse (.simg) & Live ISO RAM-Overlay active. Install qemu-utils for zero-copy VM disks & CoW.'
    },
    {
      title: 'Archives & Linux RootFS',
      ready: Boolean(ie.bsdtar || ie.squashfuse),
      badge: (ie.fuse_archive || ie.squashfuse) ? 'Native + FUSE3 Ready' : 'tar/bsdtar Ready (FUSE Optional)',
      tags: ['.zip', '.tar', '.tar.gz', '.tar.xz', '.tar.zst', '.7z', '.rar', '.squashfs', '.erofs', '.appimage', '.wim'],
      note: 'Kernel SquashFS/EROFS + bsdtar active. Optional: fuse-archive, squashfuse, erofsfuse, 7z, wimlib.'
    },
    {
      title: 'Optical & Emulator',
      ready: Boolean(ie.optical || ie.chdman),
      badge: (ie.optical || ie.chdman) ? 'Tools Ready' : 'Optional Engines',
      tags: ['.bin+.cue', '.nrg', '.mdf', '.ccd', '.chd'],
      note: 'Requires bchunk / iat / mdf2iso / nrg2iso or chdman (MAME).'
    },
    {
      title: 'Forensic & Encrypted Containers',
      ready: Boolean(ie.bsdtar || ie.ewfmount || ie.affuse),
      badge: (ie.ewfmount || ie.affuse) ? 'Full Forensic Ready' : 'LUKS/VeraCrypt/OVA Ready',
      tags: ['.ipsw', '.ova', '.hc', '.tc', '.luks', '.e01', '.ex01', '.aff'],
      note: '.hc/.tc/.luks via native cryptsetup/veracrypt. .e01/.aff via ewfmount / affuse.'
    }
  ] : [
    {
      title: 'Native + VM Disks',
      ready: Boolean(ie.hdiutil),
      badge: ie.qemu_img ? 'Native + QEMU Ready' : 'Native Ready (QEMU Optional)',
      tags: ['.dmg', '.iso', '.cdr', '.sparseimage', '.img', '.raw', '.dd', '.qcow2', '.vmdk', '.vdi', '.vhd', '.vhdx'],
      note: ie.qemu_img ? 'hdiutil & qemu-img active.' : 'hdiutil active out-of-the-box. Install qemu-img for QCOW2/VMDK/VDI/VHDX.'
    },
    {
      title: 'Archives & Linux FS',
      ready: Boolean(ie.bsdtar),
      badge: ie.fuse_archive || ie.squashfuse ? 'Native + FUSE Ready' : 'bsdtar Ready (FUSE Optional)',
      tags: ['.zip', '.tar', '.tar.gz', '.tar.xz', '.tar.zst', '.7z', '.rar', '.squashfs', '.appimage', '.erofs', '.wim', '.esd'],
      note: 'bsdtar native active. Optional: fuse-archive, squashfuse, erofs-fuse, wimlib.'
    },
    {
      title: 'Optical & Emulator',
      ready: Boolean(ie.optical || ie.chdman),
      badge: (ie.optical || ie.chdman) ? 'Tools Ready' : 'Optional Engines',
      tags: ['.bin+.cue', '.nrg', '.mdf', '.ccd', '.chd'],
      note: 'Requires bchunk / iat / mdf2iso / nrg2iso or chdman (MAME).'
    },
    {
      title: 'Forensic & Compound',
      ready: Boolean(ie.bsdtar),
      badge: (ie.ewfmount || ie.affuse) ? 'Full Forensic Ready' : 'IPSW/OVA Native Ready',
      tags: ['.ipsw', '.ova', '.hc', '.tc', '.e01', '.ex01', '.aff'],
      note: '.ipsw & .ova native. .hc/.tc via VeraCrypt. .e01/.aff require libewf / afflib.'
    }
  ];

  matrixEl.innerHTML = categories.map(cat => `
    <div class="format-cat-card">
      <div class="format-cat-head">
        <h4>${cat.title}</h4>
        <span class="pill"><span class="dot ${cat.ready ? 'green' : 'amber'}"></span> ${cat.badge}</span>
      </div>
      <div class="format-tags">
        ${cat.tags.map(tg => `<span class="format-tag">${tg}</span>`).join('')}
      </div>
      <div class="format-cat-note">${cat.note}</div>
    </div>
  `).join('');
}

// ============================================================================
// Encrypted Drive Unlock Modal (BitLocker, LUKS/LUKS2, VeraCrypt)
// ============================================================================

function togglePwVisibility(inputId, btn) {
  const inp = document.getElementById(inputId);
  if (!inp) return;
  const isHidden = inp.type === 'password';
  inp.type = isHidden ? 'text' : 'password';
  if (btn) btn.textContent = isHidden ? 'Hide' : 'Show';
}

function openUnlockModal(target, label, encType) {
  const encUpper = (encType || 'encrypted').toUpperCase();
  const isBitLocker = (encType || '').toLowerCase() === 'bitlocker';

  openModal(
    `Unlock ${encUpper} — ${label}`,
    encUpper,
    'warn',
    `
      <div class="unlock-form">
        <p style="font-size:12px;color:var(--text-secondary);">
          ${currentLang === 'id'
            ? `Masukkan password untuk mendekripsi dan me-mount <strong>${escapeHtml(label)}</strong> ke ${fileManagerName()}.`
            : `Enter your password to decrypt and mount <strong>${escapeHtml(label)}</strong> in ${fileManagerName()}.`}
        </p>
        <div class="unlock-field">
          <label for="unlockPwInput">Password</label>
          <div class="pw-input-wrap">
            <input type="password" id="unlockPwInput" class="ui-input" placeholder="Enter encryption password..." autofocus />
            <button type="button" class="btn btn-secondary btn-sm" onclick="togglePwVisibility('unlockPwInput', this)">Show</button>
          </div>
        </div>
        ${isBitLocker ? `
        <div class="unlock-field">
          <label for="unlockRecoveryInput">BitLocker 48-Digit Recovery Key (Optional)</label>
          <input type="text" id="unlockRecoveryInput" class="ui-input mono" placeholder="XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX" />
        </div>` : ''}
        <div class="unlock-field">
          <label for="unlockModeSelect">${currentLang === 'id' ? 'Mode Mount' : 'Mount Mode'}</label>
          <select id="unlockModeSelect" class="ui-select">
            <option value="rw">Read-Write (Full Access)</option>
            <option value="ro">Read-Only (Safe Mode)</option>
          </select>
        </div>
        <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:6px;flex-wrap:wrap;">
          ${(isLinuxPlatform() && (encType || '').toLowerCase().includes('luks')) ? `
          <button type="button" class="btn btn-secondary" onclick="submitUnlockEncryptedToken('${escapeJsAttr(target)}', '${escapeJsAttr(encType)}')">
            🔑 Unlock via TPM2 / FIDO2 Token
          </button>` : ''}
          <button type="button" class="btn btn-primary" onclick="submitUnlockEncrypted('${escapeJsAttr(target)}', '${escapeJsAttr(encType)}')">
            ${t('btn_unlock_mount')}
          </button>
        </div>
      </div>
    `
  );
  setTimeout(() => {
    const inp = document.getElementById('unlockPwInput');
    if (inp) inp.focus();
  }, 60);
}

async function submitUnlockEncrypted(target, encType) {
  const pw = document.getElementById('unlockPwInput')?.value || '';
  const rk = document.getElementById('unlockRecoveryInput')?.value || '';
  const mode = document.getElementById('unlockModeSelect')?.value || 'rw';
  if (!pw && !rk) {
    showToast(currentLang === 'id' ? 'Masukkan password atau recovery key!' : 'Please enter a password or recovery key!');
    return;
  }
  showToast('Unlocking encrypted volume...');
  const res = await callApi('unlock_encrypted', { target, password: pw, recovery_key: rk, mode, encryption_type: encType });
  if (res.success) {
    closeModal();
    showToast(res.message || 'Unlocked & Mounted!');
    await refreshStatus();
  } else {
    openModal('Unlock Failed / Engine Required', (encType || 'CRYPTO').toUpperCase(), 'warn', `<p>${escapeHtml(res.message || 'Failed to unlock.')}</p>`);
  }
}

async function toggleWriteBlocker(uuid, enabled) {
  showToast(enabled ? 'Enabling Strict Write-Blocker (0-bit Read-Only)...' : 'Disabling Write-Blocker...');
  const res = await callApi('toggle_write_blocker', { gpt_uuid: uuid, enabled });
  showToast(res.message || 'Write-Blocker updated.');
  await refreshStatus();
}

// In-App Drag & Drop support on Images & Archives dropzone
window.addEventListener('DOMContentLoaded', () => {
  const dropCard = document.querySelector('.image-picker-card');
  if (dropCard) {
    dropCard.addEventListener('dragover', (e) => {
      e.preventDefault();
      dropCard.classList.add('drag-over');
    });
    dropCard.addEventListener('dragleave', () => {
      dropCard.classList.remove('drag-over');
    });
    dropCard.addEventListener('drop', (e) => {
      e.preventDefault();
      dropCard.classList.remove('drag-over');
      const files = e.dataTransfer && e.dataTransfer.files;
      if (files && files.length > 0 && files[0].path) {
        onImageFileSelected(files[0].path);
      }
    });
  }
  // Tauri v2 Native OS File Drag & Drop (provides real Windows absolute paths)
  if (IS_TAURI && window.__TAURI__.event && typeof window.__TAURI__.event.listen === 'function') {
    window.__TAURI__.event.listen('tauri://drag-drop', (event) => {
      const paths = event && event.payload && event.payload.paths;
      if (Array.isArray(paths) && paths.length > 0) {
        switchTab('images');
        onImageFileSelected(paths[0]);
      }
    }).catch(() => {});
  }
});


// ============================================================================
// Recent & Pinned Images + Export Debug Bundle
// ============================================================================

async function mountRecentImage(filePath) {
  showToast('Mounting image...');
  const res = await callApi('mount_image', { file_path: filePath, mode: 'ro' });
  showToast((res && res.message) || 'Image processed.');
  await refreshStatus();
}

async function pinRecentImage(filePath) {
  const res = await callApi('pin_recent_image', { file_path: filePath });
  if (res && res.success) {
    showToast(res.message || 'Pin status updated.');
    await refreshStatus();
  } else {
    showToast((res && res.message) || 'Gagal mengubah pin status.');
  }
}

async function removeRecentImage(filePath) {
  const res = await callApi('remove_recent_image', { file_path: filePath });
  if (res && res.success) {
    showToast(res.message || 'Removed from recent images.');
    await refreshStatus();
  }
}

async function clearRecentImages() {
  const res = await callApi('clear_recent_images', {});
  if (res && res.success) {
    showToast(res.message || 'Unpinned recent images cleared.');
    await refreshStatus();
  }
}

async function exportDebugBundle() {
  showToast('Mengumpulkan log & diagnosa ke Debug Bundle (.zip)...');
  const res = await callApi('export_debug_bundle', {});
  if (res && res.success) {
    showToast(res.message || 'Debug Bundle berhasil diekspor.');
  } else {
    showToast((res && res.message) || 'Gagal mengekspor Debug Bundle.');
  }
}


// ============================================================================
// Image Inspector, Quick Convert, Quick I/O Benchmark & Symlink Pin
// ============================================================================

async function inspectSelectedImage() {
  const filePath = (document.getElementById('imagePathInput')?.value || '').trim();
  if (!filePath) {
    showToast('Pilih file image atau archive terlebih dahulu!');
    return;
  }
  showToast('Inspecting image...');
  const res = await callApi('inspect_image', { file_path: filePath });
  if (res && res.success) {
    openModal('Image Inspector', (res.format || 'INFO').toUpperCase(), 'ok', `<pre class="mono" style="white-space:pre-wrap;font-size:11.5px;max-height:380px;overflow:auto;">${escapeHtml(res.report || '')}</pre>`);
  } else {
    showToast((res && res.message) || 'Gagal inspect image.');
  }
}

function openConvertModal() {
  const filePath = (document.getElementById('imagePathInput')?.value || '').trim();
  if (!filePath) {
    showToast('Pilih file image terlebih dahulu!');
    return;
  }
  openModal(
    'Quick Image Convert',
    'CONVERT',
    'info',
    `<p>Konversi <strong class="mono">${escapeHtml(filePath)}</strong> ke format target:</p>
     <div style="display:flex;gap:10px;align-items:center;margin-top:12px;">
       <select id="convertTargetFmt" class="ui-select" style="flex:1;">
         <option value="qcow2">QCOW2 (QEMU Copy-on-Write)</option>
         <option value="vhdx">VHDX (Windows Hyper-V / Native)</option>
         <option value="raw">RAW / IMG</option>
         <option value="vmdk">VMDK (VMware)</option>
         <option value="vdi">VDI (VirtualBox)</option>
         <option value="iso">ISO (Optical / UDTO)</option>
       </select>
       <button class="btn btn-primary" onclick="runConvertImage()">Start Convert</button>
     </div>`
  );
}

async function runConvertImage() {
  const filePath = (document.getElementById('imagePathInput')?.value || '').trim();
  const targetFormat = document.getElementById('convertTargetFmt')?.value || 'qcow2';
  closeModal();
  showToast(`Converting to .${targetFormat}...`);
  const res = await callApi('convert_image', { file_path: filePath, target_format: targetFormat });
  if (res && res.success) {
    openModal('Convert Complete', 'SUCCESS', 'ok', `<p>${escapeHtml(res.message)}</p>`);
  } else {
    openModal('Convert Failed', 'ERROR', 'warn', `<p>${escapeHtml((res && res.message) || 'Gagal mengonversi image.')}</p>`);
  }
}

async function runBenchmark(id, bsd) {
  showToast(`Menjalankan Quick I/O Benchmark pada ${bsd}...`);
  const res = await callApi('benchmark_partition', { id });
  if (res && res.success) {
    const writeTxt = res.seq_write_mbps !== null && res.seq_write_mbps !== undefined
      ? `<div><strong>Sequential Write (64MB):</strong> ${res.seq_write_mbps} MB/s</div>`
      : '<div><strong>Sequential Write:</strong> Skipped (Read-Only)</div>';
    openModal(
      `Quick I/O Benchmark (${bsd})`,
      'SPEED TEST',
      'ok',
      `${writeTxt}
       <div style="margin-top:6px;"><strong>Sequential Read:</strong> ${res.seq_read_mbps} MB/s</div>
       <p style="margin-top:10px;font-size:12px;color:var(--text-secondary);">Mount Point: <span class="mono">${escapeHtml(res.mount_point)}</span></p>`
    );
  } else {
    showToast((res && res.message) || 'Benchmark gagal.');
  }
}

function editSymlinkPin(uuid, currentSym) {
  const isWin = isWindowsPlatform();
  const isLin = isLinuxPlatform();
  const example = isWin ? 'C:\\mnt\\kali' : '~/mnt/windows';
  const baseDir = isWin ? 'Drive Letter' : (isLin ? '/run/media/' : '/Volumes/');
  openModal(
    'Custom Symlink Pin',
    isWin ? 'JUNCTION' : 'SYMLINK',
    'info',
    `<p>${currentLang === 'id'
      ? `Pasang symlink / junction tambahan di luar <code>${baseDir}</code> (contoh: <code>${example}</code>):`
      : `Create an additional symlink / junction outside <code>${baseDir}</code> (example: <code>${example}</code>):`}</p>
     <div style="display:flex;gap:8px;margin-top:12px;">
       <input type="text" id="symlinkPinInput" class="ui-input mono" style="flex:1;" value="${escapeHtml(currentSym || '')}" placeholder="${example}" />
       <button class="btn btn-primary" onclick="saveSymlinkPin('${escapeJsAttr(uuid)}')">Save</button>
     </div>`
  );
}

async function saveSymlinkPin(uuid) {
  const sym = (document.getElementById('symlinkPinInput')?.value || '').trim();
  closeModal();
  const res = await callApi('set_symlink_pin', { gpt_uuid: uuid, symlink_path: sym });
  showToast((res && res.message) || 'Symlink updated.');
  await refreshStatus();
}

// ============================================================================
// Linux-Exclusive Control Center Toolkit (Phases E–J — Strictly Linux-Only)
// ============================================================================

function renderLinuxToolkitPanel(data) {
  const tabEngines = document.getElementById('tab-engines');
  if (!tabEngines) return;
  let host = document.getElementById('linuxExclusiveToolkit');
  if (!host) {
    host = document.createElement('div');
    host.id = 'linuxExclusiveToolkit';
    host.style.marginTop = '20px';
    tabEngines.appendChild(host);
  }
  const lvmCount = (data.lvm_vgs || []).length;
  const rescueCount = (data.rescue_sessions || []).length;
  const raidCount = (data.mdadm_arrays || []).length;
  const remoteCount = (data.remote_mounts || []).length;
  const virtioCount = (data.virtiofs_bridges || []).length;
  const alertCount = (data.storage_alerts || []).length;
  const cloneCount = (data.clone_jobs || []).length;
  const mutationCount = data.mutation_audit_count || 0;
  const udevGuardActive = Boolean(data.udev_guard && data.udev_guard.active);

  host.innerHTML = `
    <div class="settings-card">
      <div class="settings-card-header" style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;">
        <h3>🐧 Linux-Exclusive Power &amp; Forensics Toolkit</h3>
        <div style="display:flex;gap:6px;flex-wrap:wrap;font-size:11.5px;">
          <span class="pill"><span class="dot ${udevGuardActive ? 'green' : 'gray'}"></span> udev Guard: ${udevGuardActive ? 'ON' : 'IDLE'}</span>
          <span class="pill"><span class="dot ${mutationCount > 0 ? 'amber' : 'green'}"></span> Foreign Writes: ${mutationCount}</span>
          <span class="pill"><span class="dot ${lvmCount > 0 ? 'green' : 'gray'}"></span> LVM2 VGs: ${lvmCount}</span>
          <span class="pill"><span class="dot ${rescueCount > 0 ? 'amber' : 'gray'}"></span> Rescue: ${rescueCount}</span>
          <span class="pill"><span class="dot ${raidCount > 0 ? 'green' : 'gray'}"></span> mdadm: ${raidCount}</span>
          <span class="pill"><span class="dot ${cloneCount > 0 ? 'amber' : 'gray'}"></span> Clones: ${cloneCount}</span>
          <span class="pill"><span class="dot ${remoteCount > 0 ? 'green' : 'gray'}"></span> Remotes: ${remoteCount}</span>
          <span class="pill"><span class="dot ${virtioCount > 0 ? 'green' : 'gray'}"></span> virtiofs: ${virtioCount}</span>
          <span class="pill"><span class="dot ${alertCount > 0 ? 'amber' : 'green'}"></span> kmsg Alerts: ${alertCount}</span>
        </div>
      </div>
      <div style="display:flex;flex-wrap:wrap;gap:8px;padding:14px 16px;">
        <button class="btn btn-secondary btn-sm" onclick="openUefiBootModal()">🚀 UEFI BootNext Switcher</button>
        <button class="btn btn-secondary btn-sm" onclick="openPtableBackupModal()">🕰 Partition Table Time-Machine</button>
        <button class="btn btn-secondary btn-sm" onclick="openMutationAuditModal()">👁 Foreign-OS Mutation Audit (${mutationCount})</button>
        <button class="btn btn-secondary btn-sm" onclick="runScsiRescan()">🔄 Zero-Reboot SCSI/SATA Rescan</button>
        <button class="btn btn-secondary btn-sm" onclick="openLvmModal()">📦 LVM2 Volume Groups</button>
        <button class="btn btn-secondary btn-sm" onclick="openActiveRescueModal()">🚑 OS Rescue Sessions (${rescueCount})</button>
        <button class="btn btn-secondary btn-sm" onclick="openActiveVirtiofsModal()">🖥 virtiofs Bridges (${virtioCount})</button>
        <button class="btn btn-secondary btn-sm" onclick="openRaidModal()">🛡 Forensic mdadm RAID (R/O)</button>
        <button class="btn btn-secondary btn-sm" onclick="openDdrescueModal('', '')">🛟 ddrescue Bad-Sector Clone</button>
        <button class="btn btn-secondary btn-sm" onclick="openSafeFstabModal()">📝 Safe /etc/fstab Sync</button>
        <button class="btn btn-secondary btn-sm" onclick="openZfsModal()">💎 OpenZFS Altroot &amp; Checkpoints</button>
        <button class="btn btn-secondary btn-sm" onclick="openOciModal()">🐳 Docker / Podman OCI</button>
        <button class="btn btn-secondary btn-sm" onclick="openRemoteStorageModal()">🌐 Remote (SSHFS/NBD/iSCSI/RBD)</button>
        <button class="btn btn-secondary btn-sm" onclick="openFlatpakBridgeModal()">📱 Flatpak FS Bridge</button>
        <button class="btn btn-secondary btn-sm" onclick="openStorageAlertsModal()">🚨 Kernel /dev/kmsg Alerts</button>
        <button class="btn btn-secondary btn-sm" onclick="openLinuxCliSnippetsModal()">⌨️ TUI / Waybar / Starship</button>
      </div>
    </div>
  `;
}

async function openUefiBootModal() {
  const res = await callApi('efi_list', {});
  const entries = (res && res.entries) || [];
  let body = '';
  if (!res || !res.uefi) {
    body = `<p>${escapeHtml((res && res.message) || 'Legacy BIOS mode detected (/sys/firmware/efi absent).')}</p>`;
  } else if (entries.length === 0) {
    body = `<p>${escapeHtml((res && res.message) || 'No UEFI boot entries found.')}</p>`;
  } else {
    body = `<p style="font-size:12px;color:var(--text-secondary);">Arm a one-shot <code>BootNext</code> without altering permanent BootOrder:</p>`
      + entries.map(e => `
        <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;padding:8px 0;border-bottom:1px solid var(--border);">
          <div>
            <strong>Boot${escapeHtml(e.boot_num)}</strong> — ${escapeHtml(e.label)}
            ${e.is_current ? '<span class="badge ok">CURRENT</span>' : ''}
            ${e.is_next ? '<span class="badge warn">NEXT</span>' : ''}
          </div>
          <button class="btn btn-secondary btn-sm" onclick="armUefiBootNext('${escapeJsAttr(e.boot_num)}')">Set BootNext</button>
        </div>
      `).join('');
  }
  openModal('UEFI Multi-Boot Manager (efibootmgr)', 'UEFI BOOTNEXT', 'info', body);
}

async function armUefiBootNext(bootNum) {
  const res = await callApi('efi_set_next_boot', { boot_num: bootNum });
  showToast((res && res.message) || 'BootNext updated.');
  if (res && res.success) openUefiBootModal();
}

async function openPtableBackupModal() {
  const res = await callApi('ptable_list', {});
  const backups = (res && res.backups) || [];
  const disks = [...new Set(((lastStatus && lastStatus.partitions) || []).map(p => p.parent_disk).filter(Boolean))];
  const diskOpts = disks.map(d => `<option value="/dev/${escapeHtml(d)}">/dev/${escapeHtml(d)}</option>`).join('');
  const listHtml = backups.length === 0
    ? '<p style="font-size:12px;color:var(--text-secondary);">No snapshots captured yet.</p>'
    : backups.map(b => `<div class="mono" style="font-size:12px;padding:4px 0;border-bottom:1px solid var(--border);">${escapeHtml(b.name)} (${b.size_bytes} B)</div>`).join('');
  const body = `
    <p style="font-size:12px;color:var(--text-secondary);">Atomically snapshot GPT/MBR partition tables via <code>sfdisk</code> &amp; <code>sgdisk</code> before risky multi-boot operations.</p>
    <div style="display:flex;gap:8px;margin:10px 0;">
      <select id="ptableDiskSelect" class="ui-input" style="flex:1;">${diskOpts || '<option value="/dev/sda">/dev/sda</option>'}</select>
      <button class="btn btn-primary btn-sm" onclick="capturePtableSnapshot()">Capture Snapshot</button>
    </div>
    <div style="max-height:220px;overflow:auto;margin-top:8px;">${listHtml}</div>
  `;
  openModal('Partition Table Time-Machine', `${backups.length} SNAPSHOT(S)`, 'info', body);
}

async function capturePtableSnapshot() {
  const disk = document.getElementById('ptableDiskSelect')?.value || '';
  const res = await callApi('ptable_backup', { disk });
  showToast((res && res.message) || 'Snapshot captured.');
  if (res && res.success) openPtableBackupModal();
}

async function openMutationAuditModal() {
  const res = await callApi('mutation_audit_list', { limit: 100 });
  const events = (res && res.events) || [];
  const body = events.length === 0
    ? `<p>✅ Zero host process writes recorded on mounted foreign OS partitions (fanotify active: <code>${Boolean(res && res.active)}</code>).</p>`
    : `<div style="margin-bottom:8px;"><button class="btn btn-secondary btn-sm" onclick="clearMutationAudit()">Clear Ring Buffer</button></div>`
      + `<div class="modal-pre">${escapeHtml(events.map(e => `[${e.timestamp}] PID=${e.pid} (${e.process}) [${e.mask}] ${e.path}`).join('\n'))}</div>`;
  openModal('Real-Time Foreign-OS Mutation Audit (fanotify)', `${events.length} EVENT(S)`, events.length > 0 ? 'warn' : 'ok', body);
}

async function clearMutationAudit() {
  await callApi('mutation_audit_clear', {});
  openMutationAuditModal();
}

async function runScsiRescan() {
  showToast('Rescanning SCSI/SATA host buses...');
  const res = await callApi('scsi_rescan', {});
  showToast((res && res.message) || 'Bus rescan complete.');
  await refreshStatus();
}

async function submitUnlockEncryptedToken(target, encType) {
  const mode = document.getElementById('unlockModeSelect')?.value || 'rw';
  showToast('Unlocking LUKS2 volume via hardware token (TPM2 / FIDO2)...');
  const res = await callApi('unlock_encrypted', {
    target,
    password: '',
    recovery_key: '',
    mode,
    encryption_type: encType,
    token_mode: 'token_only'
  });
  if (res && res.success) {
    closeModal();
    showToast(res.message || 'Unlocked via Hardware Token!');
    await refreshStatus();
  } else {
    openModal('Hardware Token Unlock', 'LUKS2 TOKEN', 'warn', `<p>${escapeHtml((res && res.message) || 'Hardware token unlock failed.')}</p>`);
  }
}

async function mountLinuxRescue(id, name) {
  showToast(`Mounting Linux OS Rescue hierarchy for ${name}...`);
  const res = await callApi('mount_rescue', { id });
  if (res && res.success) {
    const rootMp = res.rescue_root || res.root_mount || '';
    const chrootCmd = res.chroot_cmd || `sudo chroot ${rootMp} /bin/bash`;
    openModal(
      `1-Click OS Rescue — ${name}`,
      'RESCUE READY',
      'ok',
      `<p>${escapeHtml(res.message || 'OS Rescue hierarchy mounted.')}</p>
       <div class="modal-pre"># Mounted Rescue Root: ${escapeHtml(rootMp)}\n${escapeHtml(chrootCmd)}\n\n# Or interactive auto-cleanup CLI:\nsudo unimount rescue ${escapeHtml(id)}</div>
       <div style="margin-top:12px;display:flex;justify-content:flex-end;gap:8px;flex-wrap:wrap;">
         <button class="btn btn-primary" onclick="launchLinuxRescueTerminal('${escapeJsAttr(id)}')">🚀 Launch Root Chroot Terminal</button>
         <button class="btn btn-danger-soft" onclick="cleanupLinuxRescue('${escapeJsAttr(id)}')">Cleanup Rescue Mounts</button>
       </div>`
    );
  } else {
    openModal(`OS Rescue — ${name}`, 'INFO', 'warn', `<p>${escapeHtml((res && res.message) || 'Failed to mount OS Rescue.')}</p>`);
  }
  await refreshStatus();
}

async function launchLinuxRescueTerminal(id) {
  showToast('Opening desktop root terminal inside OS Rescue chroot...');
  const res = await callApi('launch_rescue_terminal', { id });
  showToast((res && res.message) || 'Terminal launched.', 5000);
}

async function cleanupLinuxRescue(id) {
  closeModal();
  showToast('Cleaning up OS Rescue mounts...');
  const res = await callApi('cleanup_rescue', { id });
  showToast((res && res.message) || 'Rescue cleanup done.');
  await refreshStatus();
}

async function mountLinuxCowSandbox(id, name) {
  showToast(`Mounting ${name} inside 0-Bit-Intact RAM CoW Sandbox (overlayfs + tmpfs)...`);
  const res = await callApi('mount_cow_sandbox', { id });
  if (res && res.success) {
    openModal(
      `RAM CoW Sandbox — ${name}`,
      '0-BIT INTACT',
      'ok',
      `<p>${escapeHtml(res.message || 'CoW Sandbox mounted.')}</p>
       <div class="modal-pre">Mount Point: ${escapeHtml(res.mount_point || '')}\nPhysical Disk: Locked Read-Only (BLKROSET=1)\nWrites go exclusively to volatile tmpfs RAM!</div>
       <div style="margin-top:12px;display:flex;justify-content:flex-end;gap:8px;">
         <button class="btn btn-secondary" onclick="openFinder('${escapeJsAttr(res.mount_point || '')}')">Open in File Manager</button>
       </div>`
    );
  } else {
    openModal(`RAM CoW Sandbox — ${name}`, 'INFO', 'warn', `<p>${escapeHtml((res && res.message) || 'CoW Sandbox failed.')}</p>`);
  }
  await refreshStatus();
}

async function openBtrfsSubvolsModal(id, name) {
  showToast(`Scanning Btrfs subvolumes & Snapper/Timeshift snapshots on ${name}...`);
  const res = await callApi('btrfs_list', { id });
  const subvols = (res && res.subvolumes) || [];
  if (!res || !res.success || subvols.length === 0) {
    openModal(`Btrfs Subvolumes — ${name}`, 'BTRFS', 'info', `<p>${escapeHtml((res && res.message) || 'No Btrfs subvolumes detected.')}</p>`);
    return;
  }
  const rows = subvols.map(sv => {
    const path = sv.path || '';
    const kindTag = sv.kind && sv.kind !== 'standard' ? `[${sv.kind.toUpperCase()}] ` : '';
    const metaBits = [sv.snapshot_date, sv.description].filter(Boolean).join(' — ');
    return `
      <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;padding:6px 0;border-bottom:1px solid var(--border-subtle,rgba(255,255,255,0.08));">
        <div style="min-width:0;">
          <div class="mono" style="font-size:12px;font-weight:600;">${escapeHtml(kindTag + path)}</div>
          ${metaBits ? `<div style="font-size:11px;color:var(--text-secondary);">${escapeHtml(metaBits)}</div>` : ''}
        </div>
        <div style="display:flex;gap:6px;flex-shrink:0;">
          <button class="btn btn-secondary btn-sm" onclick="mountBtrfsSubvol('${escapeJsAttr(id)}', '${escapeJsAttr(path)}', 'ro')">Mount R/O</button>
          <button class="btn btn-primary btn-sm" onclick="cloneBtrfsSnap('${escapeJsAttr(id)}', '${escapeJsAttr(path)}')">Clone</button>
        </div>
      </div>`;
  }).join('');
  openModal(
    `Btrfs Time-Travel — ${name}`,
    `${subvols.length} SUBVOL(S)`,
    'ok',
    `<div style="max-height:360px;overflow:auto;">${rows}</div>`
  );
}

async function mountBtrfsSubvol(id, subvol, mode) {
  showToast(`Mounting Btrfs subvolume ${subvol} (${mode})...`);
  const res = await callApi('btrfs_mount', { id, subvol, mode });
  showToast((res && res.message) || 'Subvolume mount processed.');
  await refreshStatus();
}

async function cloneBtrfsSnap(id, snapshot) {
  const safeSuffix = 'restore_' + Math.floor(Date.now() / 1000);
  showToast(`Cloning Btrfs snapshot ${snapshot} -> ${safeSuffix}...`);
  const res = await callApi('btrfs_clone', { id, snapshot, new_name: safeSuffix });
  showToast((res && res.message) || 'Snapshot cloned.');
  await refreshStatus();
}

async function setupSteamNtfs(id, name) {
  showToast(`Applying Steam & Proton NTFS Guard on ${name}...`);
  const res = await callApi('setup_steam_ntfs', { id });
  openModal(
    `Steam & Proton NTFS Guard — ${name}`,
    res && res.success ? 'READY' : 'INFO',
    res && res.success ? 'ok' : 'warn',
    `<p>${escapeHtml((res && res.message) || 'Done.')}</p>`
  );
  await refreshStatus();
}

async function runLinuxFstrim(id, name) {
  showToast(`Running safe SSD fstrim on ${name}...`);
  const res = await callApi('fstrim_partition', { id });
  openModal(
    `Safe SSD TRIM (fstrim) — ${name}`,
    res && res.success ? 'TRIMMED' : 'INFO',
    res && res.success ? 'ok' : 'warn',
    `<p>${escapeHtml((res && res.message) || 'Done.')}</p>
     ${res && res.output ? `<div class="modal-pre">${escapeHtml(res.output)}</div>` : ''}`
  );
}

async function runForensicHash(id, name, isWriteBlocked) {
  showToast(`Computing Chain-of-Custody BLAKE3 + SHA-256 on ${name}...`, 10000);
  const requireBlkRo = Boolean(isWriteBlocked || currentState?.mount_profile === 'forensic');
  const res = await callApi('hash_device', { id, require_blkroset: requireBlkRo, save_report: true });
  if (res && res.success) {
    const rep = res.report || {};
    const dev = res.device || rep.device || id;
    const bytes = res.bytes_hashed ?? rep.bytes_hashed;
    const mbps = res.throughput_mbps ?? rep.throughput_mbps;
    const out = [
      `Device:     ${dev}`,
      `Bytes:      ${bytes !== undefined ? `${bytes} (${formatBytes(bytes)})` : '-'}`,
      mbps !== undefined ? `Speed:      ${mbps} MB/s` : '',
      `BLKROSET:   ${res.blkroset_verified ? 'VERIFIED (0-Bit Read-Only)' : 'Unlocked'}`,
      `SHA-256:    ${res.sha256 || rep.sha256 || '-'}`,
      `BLAKE3:     ${res.blake3 || rep.blake3 || '-'}`,
      res.report_path ? `JSON Audit: ${res.report_path}` : ''
    ].filter(Boolean).join('\n');
    openModal(`Chain-of-Custody Hash — ${name}`, 'VERIFIED', 'ok', `<div class="modal-pre">${escapeHtml(out)}</div>`);
  } else {
    openModal(`Chain-of-Custody Hash — ${name}`, 'BLOCKED / INFO', 'warn', `<p>${escapeHtml((res && res.message) || 'Hash failed. Enable Write-Blocker first for strict forensic mode.')}</p>`);
  }
}

async function openVirtiofsModal(id, name) {
  showToast(`Starting virtiofsd bridge for ${name}...`);
  const res = await callApi('virtiofs_start', { id });
  if (res && res.success) {
    const b = res.bridge || res;
    const snippet = [
      `# Socket: ${b.socket_path || ''}`,
      `# Tag:    ${b.tag || ''}`,
      `# Guest:  sudo mount -t virtiofs ${b.tag || 'share'} /mnt`,
      '',
      '# QEMU CLI Snippet:',
      b.qemu_args || '',
      '',
      '# libvirt XML Snippet:',
      b.libvirt_xml || ''
    ].join('\n');
    openModal(
      `QEMU/KVM virtiofs Bridge — ${name}`,
      'ACTIVE',
      'ok',
      `<div class="modal-pre">${escapeHtml(snippet)}</div>
       <div style="margin-top:12px;display:flex;justify-content:flex-end;">
         <button class="btn btn-danger-soft" onclick="stopVirtiofsBridge('${escapeJsAttr(b.id || b.tag || id)}')">Stop virtiofsd Bridge</button>
       </div>`
    );
  } else {
    openModal(`virtiofs Bridge — ${name}`, 'INFO', 'warn', `<p>${escapeHtml((res && res.message) || 'Install virtiofsd to share mounted drives/CoW images with QEMU/KVM guests.')}</p>`);
  }
  await refreshStatus();
}

async function stopVirtiofsBridge(target) {
  closeModal();
  const res = await callApi('virtiofs_stop', { target });
  showToast((res && res.message) || 'virtiofsd stopped.');
  await refreshStatus();
}

async function openActiveVirtiofsModal() {
  const res = await callApi('virtiofs_list', {});
  const bridges = (res && res.bridges) || (currentState && currentState.virtiofs_bridges) || [];
  const rows = bridges.length === 0
    ? '<p style="font-size:12px;color:var(--text-secondary);">No active QEMU/KVM <code>virtiofsd</code> bridges. Click <strong>virtiofs</strong> on any mounted partition or disk image to start one.</p>'
    : bridges.map(b => `
      <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;padding:6px 0;border-bottom:1px solid var(--border-subtle,rgba(255,255,255,0.08));">
        <div style="min-width:0;">
          <div class="mono" style="font-size:12px;font-weight:600;">tag=${escapeHtml(b.tag || '')} (PID ${escapeHtml(String(b.pid || ''))})</div>
          <div class="mono" style="font-size:11px;color:var(--text-secondary);overflow:hidden;text-overflow:ellipsis;">${escapeHtml(b.shared_dir || '')} → ${escapeHtml(b.socket_path || '')}</div>
        </div>
        <button class="btn btn-danger-soft btn-sm" onclick="stopVirtiofsBridge('${escapeJsAttr(b.id || b.tag || '')}')">Stop</button>
      </div>`).join('');
  openModal('Active QEMU/KVM virtiofs Bridges', `${bridges.length} ACTIVE`, bridges.length > 0 ? 'ok' : 'info', `<div style="max-height:320px;overflow:auto;">${rows}</div>`);
}

async function openActiveRescueModal() {
  const res = await callApi('list_rescue', {});
  const sessions = (res && res.sessions) || (currentState && currentState.rescue_sessions) || [];
  const rows = sessions.length === 0
    ? '<p style="font-size:12px;color:var(--text-secondary);">No active OS Rescue / Chroot sessions. Click <strong>Rescue</strong> on any non-Host-OS Linux root partition to mount one.</p>'
    : sessions.map(s => `
      <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;padding:6px 0;border-bottom:1px solid var(--border-subtle,rgba(255,255,255,0.08));">
        <div style="min-width:0;">
          <div class="mono" style="font-size:12px;font-weight:600;">${escapeHtml(s.resolved_name || '')} (${escapeHtml(s.device_node || '')})</div>
          <div class="mono" style="font-size:11px;color:var(--text-secondary);overflow:hidden;text-overflow:ellipsis;">${escapeHtml(s.rescue_root || '')}</div>
        </div>
        <div style="display:flex;gap:6px;">
          <button class="btn btn-secondary btn-sm" onclick="launchLinuxRescueTerminal('${escapeJsAttr(s.partition_uuid || s.device_node || '')}')">Terminal</button>
          <button class="btn btn-danger-soft btn-sm" onclick="cleanupLinuxRescue('${escapeJsAttr(s.id || s.rescue_root || '')}')">Cleanup</button>
        </div>
      </div>`).join('');
  openModal('Active OS Rescue / Chroot Sessions', `${sessions.length} ACTIVE`, sessions.length > 0 ? 'amber' : 'info', `<div style="max-height:320px;overflow:auto;">${rows}</div>`);
}

async function openLvmModal() {
  const res = await callApi('lvm_list', {});
  const vgs = (res && res.volume_groups) || (currentState && currentState.lvm_vgs) || [];
  const rows = vgs.length === 0
    ? '<p style="font-size:12px;color:var(--text-secondary);">No LVM2 Volume Groups currently detected. Plug an LVM drive or click Activate All to scan with <code>vgchange -ay</code>.</p>'
    : vgs.map(vg => `
      <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;padding:6px 0;border-bottom:1px solid var(--border-subtle,rgba(255,255,255,0.08));">
        <div>
          <div class="mono" style="font-size:12px;font-weight:600;">VG: ${escapeHtml(vg.name || '')} (${vg.lv_count || 0} LV)</div>
          <div style="font-size:11px;color:var(--text-secondary);">Size: ${formatBytes(vg.size_bytes || 0)} · Free: ${formatBytes(vg.free_bytes || 0)} · Attr: ${escapeHtml(vg.attrs || '-')}</div>
        </div>
        <button class="btn btn-secondary btn-sm" onclick="activateLinuxLvm('${escapeJsAttr(vg.name || '')}')">Activate VG</button>
      </div>`).join('');
  openModal(
    'LVM2 Volume Groups (PV / VG / LV)',
    `${vgs.length} VG(S)`,
    vgs.length > 0 ? 'ok' : 'info',
    `<div style="max-height:300px;overflow:auto;">${rows}</div>
     <div style="margin-top:12px;display:flex;justify-content:flex-end;">
       <button class="btn btn-primary btn-sm" onclick="activateLinuxLvm('')">Activate All VGs (vgchange -ay)</button>
     </div>`
  );
}

async function activateLinuxLvm(vgName = '') {
  showToast(`Activating LVM2 Volume Group(s) ${vgName || 'ALL'} (vgchange -ay)...`);
  const payload = vgName ? { vg: vgName } : {};
  const res = await callApi('lvm_activate', payload);
  closeModal();
  showToast((res && res.message) || 'LVM2 activation complete.', 5000);
  await refreshStatus(true);
}

async function openRaidModal() {
  const res = await callApi('raid_list', {});
  const arrays = (res && res.arrays) || (currentState && currentState.mdadm_arrays) || [];
  const rows = arrays.length === 0
    ? '<p style="font-size:12px;color:var(--text-secondary);">No active <code>/dev/md*</code> software RAID arrays in <code>/proc/mdstat</code>. Click below to safely assemble external RAID members in Forensic Read-Only mode (zero superblock writes, zero resync).</p>'
    : arrays.map(arr => `
      <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;padding:6px 0;border-bottom:1px solid var(--border-subtle,rgba(255,255,255,0.08));">
        <div>
          <div class="mono" style="font-size:12px;font-weight:600;">${escapeHtml(arr.device_node || arr.name || '')} (${escapeHtml(arr.level || 'raid')})</div>
          <div style="font-size:11px;color:var(--text-secondary);">State: ${escapeHtml(arr.state || '-')} · Members: ${escapeHtml((arr.members || []).join(', '))}</div>
        </div>
        <button class="btn btn-danger-soft btn-sm" onclick="stopLinuxRaid('${escapeJsAttr(arr.device_node || arr.name || '')}')">Stop Array</button>
      </div>`).join('');
  openModal(
    'Forensic mdadm Software RAID Reassembler',
    `${arrays.length} ARRAY(S)`,
    arrays.length > 0 ? 'ok' : 'info',
    `<div style="max-height:300px;overflow:auto;">${rows}</div>
     <div style="margin-top:12px;display:flex;justify-content:flex-end;">
       <button class="btn btn-primary btn-sm" onclick="assembleLinuxRaidRo()">🛡 Forensic Assemble R/O (--scan --readonly)</button>
     </div>`
  );
}

async function assembleLinuxRaidRo() {
  showToast('Assembling Linux mdadm RAID arrays in Forensic Read-Only mode...');
  const res = await callApi('raid_assemble_ro', {});
  closeModal();
  showToast((res && res.message) || 'mdadm assembly complete.', 5000);
  await refreshStatus(true);
}

async function stopLinuxRaid(device) {
  showToast(`Stopping mdadm array ${device}...`);
  const res = await callApi('raid_stop', { device });
  closeModal();
  showToast((res && res.message) || 'mdadm array stopped.');
  await refreshStatus(true);
}

function openDdrescueModal(preselectedId, preselectedName) {
  const parts = (currentState?.partitions || []).filter(p => !p.is_host_os_drive);
  const jobs = (currentState && currentState.clone_jobs) || [];
  const opts = parts.map(p => {
    const sel = preselectedId && (p.gpt_uuid === preselectedId || p.bsd_name === preselectedId) ? 'selected' : '';
    return `<option value="${escapeHtml(p.gpt_uuid)}" ${sel}>${escapeHtml(p.resolved_name)} (${escapeHtml(p.device_node || p.bsd_name)}) — ${formatBytes(p.size_bytes || 0)}</option>`;
  }).join('');
  const defaultOut = `/var/tmp/UniMount_Recovery_${(preselectedName || 'disk').replace(/[^A-Za-z0-9_-]/g, '_')}.img`;
  const jobsHtml = jobs.length === 0
    ? '<p style="font-size:11.5px;color:var(--text-secondary);margin-top:10px;">No active ddrescue jobs.</p>'
    : `<div style="margin-top:10px;"><strong style="font-size:12px;">Active / Recent Clone Jobs:</strong>` + jobs.map(j => `
        <div class="mono" style="font-size:11px;padding:4px 0;border-bottom:1px solid var(--border-subtle,rgba(255,255,255,0.08));">
          [${escapeHtml((j.status || '').toUpperCase())}] ${escapeHtml(j.source_device || '')} → ${escapeHtml(j.output_path || '')} · ${escapeHtml(j.message || '')}
        </div>`).join('') + '</div>';

  openModal(
    'GNU ddrescue Bad-Sector Cloning & Live Mount',
    'DISASTER RECOVERY',
    'warn',
    `<p style="font-size:12px;color:var(--text-secondary);">Safely clone a failing/bad-sector partition into a healthy <code>.img</code> file using <code>ddrescue -f -n</code> (with resumable <code>.mapfile</code>) and optionally auto-mount Read-Only with <code>BLKROSET</code>.</p>
     <div style="display:flex;flex-direction:column;gap:8px;margin-top:10px;">
       <select id="ddrescueSourceSelect" class="ui-select">${opts || '<option value="">No eligible non-Host-OS partitions</option>'}</select>
       <input type="text" id="ddrescueOutInput" class="ui-input mono" value="${escapeHtml(defaultOut)}" placeholder="/path/to/recovered.img" />
       <label style="display:flex;align-items:center;gap:6px;font-size:12px;">
         <input type="checkbox" id="ddrescueAutoMountChk" checked /> Auto-Mount recovered <code>.img</code> strictly Read-Only with Kernel <code>BLKROSET=1</code>
       </label>
       <div style="display:flex;justify-content:flex-end;">
         <button class="btn btn-amber btn-sm" onclick="submitDdrescueClone()">🛟 Start ddrescue Clone</button>
       </div>
     </div>
     ${jobsHtml}`
  );
}

async function submitDdrescueClone() {
  const id = document.getElementById('ddrescueSourceSelect')?.value || '';
  const output_path = (document.getElementById('ddrescueOutInput')?.value || '').trim();
  const auto_mount_ro = Boolean(document.getElementById('ddrescueAutoMountChk')?.checked);
  if (!id || !output_path) {
    showToast('Select a source partition and output .img path.');
    return;
  }
  showToast(`Starting ddrescue bad-sector clone to ${output_path}...`);
  const res = await callApi('ddrescue_clone', { id, output_path, auto_mount_ro });
  closeModal();
  showToast((res && res.message) || 'ddrescue job started.', 6000);
  await refreshStatus();
}

async function openSafeFstabModal() {
  showToast('Running Safe /etc/fstab Dry-Run & findmnt --verify...');
  const res = await callApi('fstab_sync', { dry_run: true, lazy: false });
  const blockText = (res && (res.managed_block || res.preview)) || '# No managed partitions configured for boot auto-mount.';
  const verifyNote = (res && res.verify_output) ? `\n\n# findmnt --verify:\n${res.verify_output}` : '';
  openModal(
    'Safe /etc/fstab Generator (nofail + findmnt --verify)',
    res && res.success ? 'DRY-RUN OK' : 'INFO',
    res && res.success ? 'ok' : 'warn',
    `<p>${escapeHtml((res && res.message) || 'Preview generated.')}</p>
     <div class="modal-pre">${escapeHtml(blockText + verifyNote)}</div>
     <div style="margin-top:12px;display:flex;justify-content:flex-end;gap:8px;flex-wrap:wrap;">
       <button class="btn btn-secondary" onclick="runSafeFstabRollback()">↩ Rollback Backup</button>
       <button class="btn btn-secondary" onclick="runSafeFstabApply(true)">Apply (Lazy Automount + NAS)</button>
       <button class="btn btn-primary" onclick="runSafeFstabApply(false)">Apply Safe /etc/fstab</button>
     </div>`
  );
}

async function runSafeFstabApply(lazy) {
  const res = await callApi('fstab_sync', { dry_run: false, lazy: Boolean(lazy) });
  closeModal();
  showToast((res && res.message) || '/etc/fstab updated.', 5000);
}

async function runSafeFstabRollback() {
  const res = await callApi('fstab_rollback', {});
  closeModal();
  showToast((res && res.message) || '/etc/fstab restored from backup.');
}

async function openZfsModal() {
  showToast('Inspecting OpenZFS Datasets & Boot Environments...');
  const res = await callApi('zfs_datasets', {});
  const list = (res && res.datasets) || [];
  if (!res || !res.success || list.length === 0) {
    openModal('OpenZFS Boot Environments', 'ZFS', 'info', `<p>${escapeHtml((res && res.message) || 'No ZFS datasets or zfs binary detected on this host.')}</p>`);
    return;
  }
  const rows = list.map(d => {
    const tags = [
      d.is_boot_env ? 'BOOT-ENV' : '',
      d.locked ? '🔒 LOCKED' : '',
      d.mounted ? 'MOUNTED' : ''
    ].filter(Boolean).join(' · ');
    return `
      <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;padding:6px 0;border-bottom:1px solid var(--border-subtle,rgba(255,255,255,0.08));">
        <div>
          <div class="mono" style="font-size:12px;font-weight:600;">${escapeHtml(d.name || '')} ${tags ? `<span style="color:var(--accent-amber,#f59e0b);font-size:10.5px;">[${escapeHtml(tags)}]</span>` : ''}</div>
          <div style="font-size:11px;color:var(--text-secondary);">canmount=${escapeHtml(d.canmount || '-')} · enc=${escapeHtml(d.encryption || 'off')} · key=${escapeHtml(d.keystatus || '-')} · ${escapeHtml(d.mountpoint || '-')}</div>
        </div>
        <button class="btn ${d.locked ? 'btn-primary' : 'btn-secondary'} btn-sm" onclick="promptOrMountZfs('${escapeJsAttr(d.name || '')}', ${Boolean(d.locked)})">${d.locked ? '🔑 Unlock & Mount' : 'Mount Hierarchy'}</button>
      </div>`;
  }).join('');
  openModal('OpenZFS Native Encryption & Boot Environments', `${list.length} DATASET(S)`, 'ok', `<div style="max-height:360px;overflow:auto;">${rows}</div>`);
}

function promptOrMountZfs(dataset, locked) {
  if (!locked) {
    mountZfsDataset(dataset, '', 'ro');
    return;
  }
  openModal(
    `Unlock ZFS Native Encryption — ${dataset}`,
    'ZFS LOAD-KEY',
    'warn',
    `<p style="font-size:12px;color:var(--text-secondary);">Enter the native ZFS encryption passphrase for <strong class="mono">${escapeHtml(dataset)}</strong> (sent strictly via stdin pipe + zeroized in memory).</p>
     <div style="display:flex;flex-direction:column;gap:8px;margin-top:10px;">
       <input type="password" id="zfsPassphraseInput" class="ui-input" placeholder="ZFS dataset passphrase..." autofocus />
       <select id="zfsModeSelect" class="ui-select">
         <option value="ro">Read-Only (Safe Inspection)</option>
         <option value="rw">Read-Write</option>
       </select>
       <div style="display:flex;justify-content:flex-end;">
         <button class="btn btn-primary btn-sm" onclick="submitZfsUnlock('${escapeJsAttr(dataset)}')">🔑 Load Key &amp; Mount Hierarchy</button>
       </div>
     </div>`
  );
}

async function submitZfsUnlock(dataset) {
  const pw = document.getElementById('zfsPassphraseInput')?.value || '';
  const mode = document.getElementById('zfsModeSelect')?.value || 'ro';
  closeModal();
  await mountZfsDataset(dataset, pw, mode);
}

async function mountZfsDataset(dataset, password, mode) {
  showToast(`Mounting ZFS hierarchy ${dataset}...`);
  const res = await callApi('zfs_unlock_mount', { dataset, password, mode });
  if (res && res.requires_password) {
    promptOrMountZfs(dataset, true);
    return;
  }
  showToast((res && res.message) || 'ZFS mount processed.', 5000);
  await refreshStatus();
}

async function openOciModal() {
  showToast('Scanning Docker & Podman overlay2 layers...');
  const res = await callApi('oci_list', {});
  const layers = (res && res.layers) || [];
  const rows = layers.length === 0
    ? '<p style="font-size:12px;color:var(--text-secondary);">No local Docker (<code>/var/lib/docker/overlay2</code>) or Podman overlay directories detected.</p>'
    : layers.slice(0, 40).map(l => `
      <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;padding:6px 0;border-bottom:1px solid var(--border-subtle,rgba(255,255,255,0.08));">
        <div class="mono" style="font-size:11.5px;overflow:hidden;text-overflow:ellipsis;">[${escapeHtml((l.runtime || 'OCI').toUpperCase())}] ${escapeHtml(l.id || '')} ${l.has_merged ? '(merged)' : '(diff)'}</div>
        <button class="btn btn-secondary btn-sm" onclick="mountOciLayer('${escapeJsAttr(l.id || '')}')">Mount R/O</button>
      </div>`).join('');
  openModal(
    'Docker / Podman / OCI Layer Inspector (Strict R/O)',
    `${layers.length} LAYER(S)`,
    'info',
    `<div style="max-height:260px;overflow:auto;">${rows}</div>
     <div style="margin-top:12px;padding-top:10px;border-top:1px solid var(--border-subtle,rgba(255,255,255,0.08));">
       <div style="font-size:11.5px;color:var(--text-secondary);margin-bottom:6px;">Or inspect an exported Docker / Podman OCI tarball (<code>docker save -o img.tar ...</code>):</div>
       <div style="display:flex;gap:8px;">
         <input type="text" id="ociTarPathInput" class="ui-input mono" style="flex:1;" placeholder="/path/to/container-image.tar" />
         <button class="btn btn-primary btn-sm" onclick="mountOciTarballInput()">Inspect Tarball</button>
       </div>
     </div>`
  );
}

async function mountOciTarballInput() {
  const tar = (document.getElementById('ociTarPathInput')?.value || '').trim();
  if (!tar) {
    showToast('Enter a container .tar path first.');
    return;
  }
  closeModal();
  await mountOciLayer(tar);
}

async function mountOciLayer(target) {
  showToast(`Mounting OCI container target ${target} strictly Read-Only...`);
  const res = await callApi('oci_mount', { target });
  showToast((res && res.message) || 'OCI layer mounted R/O.', 5000);
  await refreshStatus();
}

function openRemoteStorageModal() {
  const remotes = (currentState && currentState.remote_mounts) || [];
  const activeHtml = remotes.length === 0
    ? '<p style="font-size:12px;color:var(--text-secondary);">No active SSHFS / NBD / iSCSI / Ceph RBD mounts.</p>'
    : remotes.map(r => `
      <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;padding:6px 0;border-bottom:1px solid var(--border-subtle,rgba(255,255,255,0.08));">
        <div class="mono" style="font-size:11.5px;">[${escapeHtml((r.protocol || 'REMOTE').toUpperCase())}] ${escapeHtml(r.target || '')} → ${escapeHtml(r.mount_point || r.dev_node || '')} (${escapeHtml((r.mode || 'rw').toUpperCase())})</div>
        <button class="btn btn-danger-soft btn-sm" onclick="unmountRemoteMount('${escapeJsAttr(r.id || r.mount_point || r.dev_node || '')}')">Unmount</button>
      </div>`).join('');
  openModal(
    'Homelab Remote Storage (SSHFS / NBD / iSCSI / Ceph RBD)',
    `${remotes.length} ACTIVE`,
    'info',
    `<div style="max-height:160px;overflow:auto;margin-bottom:10px;">${activeHtml}</div>
     <div style="display:flex;flex-direction:column;gap:8px;">
       <div style="display:flex;gap:6px;">
         <input type="text" id="remoteSshfsSpec" class="ui-input mono" style="flex:1;" placeholder="SSHFS: user@host:/remote/path" />
         <button class="btn btn-primary btn-sm" onclick="submitRemoteSshfs()">Mount SSHFS</button>
       </div>
       <div style="display:flex;gap:6px;">
         <input type="text" id="remoteNbdHost" class="ui-input mono" style="flex:1;" placeholder="NBD Host (e.g. 192.168.1.10)" />
         <input type="number" id="remoteNbdPort" class="ui-input mono" style="width:82px;" value="10809" />
         <input type="text" id="remoteNbdExport" class="ui-input mono" style="width:110px;" placeholder="export (opt)" />
         <button class="btn btn-secondary btn-sm" onclick="submitRemoteNbd()">Attach NBD</button>
       </div>
       <div style="display:flex;gap:6px;">
         <input type="text" id="remoteIscsiPortal" class="ui-input mono" style="width:150px;" placeholder="iSCSI Portal IP" />
         <input type="text" id="remoteIscsiIqn" class="ui-input mono" style="flex:1;" placeholder="Target IQN (leave blank to Discover)" />
         <button class="btn btn-secondary btn-sm" onclick="submitRemoteIscsi()">iSCSI Go</button>
         <button class="btn btn-danger-soft btn-sm" onclick="submitRemoteIscsiLogout()" title="Logout iSCSI target IQN">Logout</button>
       </div>
       <div style="display:flex;gap:6px;">
         <input type="text" id="remoteRbdSpec" class="ui-input mono" style="flex:1;" placeholder="Ceph RBD: pool/image" />
         <button class="btn btn-secondary btn-sm" onclick="submitRemoteRbd()">Map RBD</button>
       </div>
     </div>`
  );
}

async function submitRemoteSshfs() {
  const spec = (document.getElementById('remoteSshfsSpec')?.value || '').trim();
  if (!spec) { showToast('Enter user@host:/path first.'); return; }
  showToast(`Mounting SSHFS ${spec}...`);
  const res = await callApi('remote_mount_sshfs', { spec, mode: 'rw' });
  closeModal();
  showToast((res && res.message) || 'SSHFS complete.', 5000);
  await refreshStatus();
}

async function submitRemoteNbd() {
  const host = (document.getElementById('remoteNbdHost')?.value || '').trim();
  const port = parseInt(document.getElementById('remoteNbdPort')?.value || '10809', 10) || 10809;
  const export_name = (document.getElementById('remoteNbdExport')?.value || '').trim() || null;
  if (!host) { showToast('Enter NBD server host first.'); return; }
  showToast(`Attaching NBD ${host}:${port}...`);
  const res = await callApi('remote_attach_nbd', { host, port, export_name, mode: 'rw' });
  closeModal();
  showToast((res && res.message) || 'NBD attach complete.', 5000);
  await refreshStatus(true);
}

async function submitRemoteIscsi() {
  const portal = (document.getElementById('remoteIscsiPortal')?.value || '').trim();
  const iqn = (document.getElementById('remoteIscsiIqn')?.value || '').trim();
  if (!portal) { showToast('Enter iSCSI portal IP/host first.'); return; }
  if (!iqn) {
    showToast(`Discovering iSCSI targets on ${portal}...`);
    const res = await callApi('iscsi_discover', { portal });
    const targets = (res && res.targets) || [];
    openModal(
      `iSCSI Discovery — ${portal}`,
      `${targets.length} TARGET(S)`,
      res && res.success ? 'ok' : 'warn',
      `<p>${escapeHtml((res && res.message) || 'Discovery finished.')}</p>
       ${targets.length > 0 ? `<div class="modal-pre">${escapeHtml(targets.join('\n'))}</div>` : ''}`
    );
  } else {
    showToast(`Logging into iSCSI target ${iqn}...`);
    const res = await callApi('iscsi_login', { portal, iqn });
    closeModal();
    showToast((res && res.message) || 'iSCSI login complete.', 5000);
    await refreshStatus(true);
  }
}

async function submitRemoteIscsiLogout() {
  const iqn = (document.getElementById('remoteIscsiIqn')?.value || '').trim();
  if (!iqn) { showToast('Enter Target IQN to log out.'); return; }
  showToast(`Logging out iSCSI target ${iqn}...`);
  const res = await callApi('iscsi_logout', { iqn });
  closeModal();
  showToast((res && res.message) || 'iSCSI logout complete.', 5000);
  await refreshStatus(true);
}

async function submitRemoteRbd() {
  const spec = (document.getElementById('remoteRbdSpec')?.value || '').trim();
  if (!spec) { showToast('Enter Ceph RBD pool/image first.'); return; }
  showToast(`Mapping Ceph RBD ${spec}...`);
  const res = await callApi('rbd_map', { spec, mode: 'rw' });
  closeModal();
  showToast((res && res.message) || 'Ceph RBD map complete.', 5000);
  await refreshStatus(true);
}

async function unmountRemoteMount(target) {
  closeModal();
  const res = await callApi('remote_unmount', { target });
  showToast((res && res.message) || 'Remote unmounted.');
  await refreshStatus(true);
}

function openFlatpakBridgeModal() {
  const mounted = (currentState?.partitions || []).filter(p => p.mounted && !p.is_host_os_drive);
  const opts = mounted.map(p => `<option value="${escapeHtml(p.mount_point)}">${escapeHtml(p.resolved_name)} (${escapeHtml(p.mount_point)})</option>`).join('');
  openModal(
    'Flatpak Permission Bridge',
    'FLATPAK OVERRIDE',
    'info',
    `<p style="font-size:12px;color:var(--text-secondary);">Expose a UniMount mount point to sandboxed Flatpak apps (Steam, Heroic, Lutris, VLC) via <code>flatpak override --user --filesystem=&lt;path&gt;</code>.</p>
     <div style="display:flex;flex-direction:column;gap:8px;margin-top:10px;">
       <select id="flatpakMpSelect" class="ui-select">${opts || '<option value="">No external drives currently mounted</option>'}</select>
       <input type="text" id="flatpakAppIdInput" class="ui-input mono" placeholder="Optional App ID (blank = all Flatpaks, or com.valvesoftware.Steam)" />
       <div style="display:flex;justify-content:flex-end;">
         <button class="btn btn-primary btn-sm" onclick="submitFlatpakBridge()">Apply Flatpak Override</button>
       </div>
     </div>`
  );
}

async function submitFlatpakBridge() {
  const mount_point = document.getElementById('flatpakMpSelect')?.value || '';
  const app_id = (document.getElementById('flatpakAppIdInput')?.value || '').trim() || null;
  if (!mount_point) {
    showToast('Mount an external partition first.');
    return;
  }
  const res = await callApi('bridge_flatpak', { mount_point, app_id });
  closeModal();
  showToast((res && res.message) || 'Flatpak permission applied.');
}

function openStorageAlertsModal() {
  const alerts = (currentState && currentState.storage_alerts) || [];
  const body = alerts.length === 0
    ? '<p>✅ Zero kernel storage panic / I/O errors detected in <code>/dev/kmsg</code>.</p>'
    : `<div class="modal-pre">${escapeHtml(alerts.map(a => `[${a.timestamp || ''}] [${(a.severity || 'WARN').toUpperCase()}] [${a.category || 'KERNEL'}]\n  Summary: ${a.summary || ''}\n  Advice:  ${a.advice || ''}\n  Kernel:  ${a.raw_line || ''}`).join('\n\n'))}</div>`;
  openModal('Real-Time Kernel /dev/kmsg Storage Alerts', `${alerts.length} EVENT(S)`, alerts.length > 0 ? 'warn' : 'ok', body);
}

function openDriverBridgeModal(kind) {
  const isApfs = kind === 'apfs';
  const title = isApfs ? 'Apple APFS Driver Bridge (apfs-fuse / libfsapfs / linux-apfs-rw)' : 'FreeBSD 12-15 UFS2 Dual-Tier Safe-RW Bridge';
  const cmd = isApfs
    ? [
        '# 1. Recommended Safe Read-Only APFS & FileVault (1-Click Build in Engines tab):',
        'sudo /usr/share/unimount/scripts/build-apfs-fuse-linux.sh',
        '# Installs /usr/local/bin/apfs-fuse (GPL-2.0 standalone subprocess).',
        '',
        '# 2. Optional Experimental Read-Write APFS Kernel Module (DKMS):',
        'git clone https://github.com/linux-apfs/linux-apfs-rw.git',
        'cd linux-apfs-rw && make && sudo make install && sudo modprobe apfs',
        '',
        '# UniMount automatically detects apfs-fuse, fsapfsmount, or kernel:apfs!'
      ].join('\n')
    : [
        '# NEVER use legacy upstream alperakcan/fuse-ufs on FreeBSD 12-15 UFS2!',
        '# Legacy fuse-ufs lacks Castagnoli CRC32C check-hash recomputation and corrupts FreeBSD roots.',
        '',
        '# Tier 1 — Hardened fuse-ufs2-ng (CRC32C sb/cg/inode, non-SU+J R/W):',
        'sudo /usr/share/unimount/scripts/build-fuse-ufs2-ng-linux.sh',
        '',
        '# Tier 2 — Micro-FreeBSD Bridge (100% Native FreeBSD 15.1 Kernel SU+J R/W):',
        'sudo /usr/share/unimount/scripts/build-freebsd-bridge.sh',
        '',
        '# Or click the 1-Click buttons directly on Card #4 in the Engines tab!'
      ].join('\n');
  openModal(title, 'DRIVER BRIDGE', 'info', `<div class="modal-pre">${escapeHtml(cmd)}</div>`);
}

function openLinuxCliSnippetsModal() {
  const snippet = [
    '# 1. Interactive Keyboard TUI (SSH / TTY / Hyprland / i3)',
    'unimount tui',
    '',
    '# 2. Waybar Custom Module (~/.config/waybar/config)',
    '"custom/unimount": {',
    '  "exec": "unimount status --waybar",',
    '  "return-type": "json",',
    '  "interval": 5,',
    '  "on-click": "unimount web"',
    '}',
    '',
    '# 3. Ultra-Fast (< 2ms) Starship Prompt (~/.config/starship.toml)',
    '[custom.unimount]',
    'command = "unimount prompt"',
    'when = "test -f /run/unimount/prompt.state"',
    'style = "bold cyan"',
    '',
    '# 4. Interactive Hotplug Desktop Notifier (Mount R/W | Forensic R/O | CoW Sandbox)',
    'unimount notify-watch'
  ].join('\n');
  openModal('Linux Power-User Integrations (TUI / Waybar / Starship)', 'CLI & WM', 'ok', `<div class="modal-pre">${escapeHtml(snippet)}</div>`);
}

// ============================================================================
// macOS Native Rust v2.0 Next-Gen Toolkit (Strictly macOS v2 Only)
// ============================================================================

function renderMacosNextGenPanel(data) {
  const tabEngines = document.getElementById('tab-engines');
  if (!tabEngines) return;
  let host = document.getElementById('macosNextGenToolkit');
  if (!host) {
    host = document.createElement('div');
    host.id = 'macosNextGenToolkit';
    host.style.marginTop = '20px';
    tabEngines.appendChild(host);
  }
  const c = data.capabilities || {};
  const mutCount = (data.fsevents_mutations || []).length;
  host.innerHTML = `
    <div class="settings-card">
      <div class="settings-card-header" style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;">
        <h3>🍎 macOS Native Rust v2.0 Next-Gen Toolkit</h3>
        <div style="display:flex;gap:6px;flex-wrap:wrap;font-size:11.5px;">
          <span class="pill"><span class="dot green"></span> macOS ${escapeHtml(c.os_version || '?')} (${escapeHtml(c.os_codename || '')})</span>
          <span class="pill"><span class="dot ${c.is_amd_hackintosh ? 'amber' : 'green'}"></span> ${escapeHtml(c.hardware_class || 'mac')} · ${escapeHtml(c.arch || '')}</span>
          <span class="pill"><span class="dot ${c.gpu_tier === 'metal' ? 'green' : 'amber'}"></span> GPU: ${escapeHtml(c.gpu_tier || 'metal')}</span>
          ${c.is_oclp ? `<span class="pill"><span class="dot amber"></span> OCLP ${escapeHtml(c.oclp_version || '')}</span>` : ''}
        </div>
      </div>
      <div style="display:flex;flex-wrap:wrap;gap:8px;padding:14px 16px;">
        <button class="btn btn-secondary btn-sm" onclick="openMacosCapabilitiesModal()">🖥 Hardware &amp; OS Audit</button>
        <button class="btn btn-secondary btn-sm" onclick="openMacosDoctorModal()">🩺 12-Point macOS Doctor</button>
        <button class="btn btn-secondary btn-sm" onclick="openApfsSnapshotsModal()">🕰 APFS Snapshots Time-Travel</button>
        <button class="btn btn-secondary btn-sm" onclick="openSparsebundleDoctorModal()">🧰 Time Machine .sparsebundle Doctor</button>
        <button class="btn btn-secondary btn-sm" onclick="openMacosBootInspectorModal()">🧭 Boot &amp; SSV Inspector</button>
        <button class="btn btn-secondary btn-sm" onclick="openMacosLegacyStorageModal()">💿 CoreStorage &amp; AppleRAID</button>
        <button class="btn btn-secondary btn-sm" onclick="openMacosCliSnippetsModal()">⚡ TUI / SketchyBar / Starship (${mutCount})</button>
      </div>
    </div>
  `;
}

async function openMacosCapabilitiesModal() {
  const res = await callApi('get_platform_capabilities', {});
  openModal('macOS Hardware & OS Capability Audit', 'UNIVERSAL2', 'info', `<div class="modal-pre">${escapeHtml(JSON.stringify(res.capabilities || res, null, 2))}</div>`);
}

async function openMacosDoctorModal() {
  showToast('Running 12-point macOS System Doctor...');
  const res = await callApi('doctor', {});
  const checks = res.checks || [];
  const rows = checks.map(c => `${c.ok ? '✅' : '⚠️'} ${c.check}: ${c.detail}`).join('\n');
  openModal('macOS System Doctor', res.success ? 'ALL OK' : 'ATTENTION', res.success ? 'ok' : 'warn', `<div class="modal-pre">${escapeHtml((res.message || '') + '\n\n' + rows)}</div>`);
}

async function openApfsSnapshotsModal() {
  showToast('Querying APFS local snapshots...');
  const res = await callApi('list_apfs_snapshots', { volume: '/System/Volumes/Data' });
  const snaps = res.snapshots || [];
  const body = snaps.length === 0
    ? '<div class="empty-card">No APFS local snapshots found on /System/Volumes/Data.</div>'
    : snaps.map(s => `
        <div class="settings-row" style="padding:10px 0;border-bottom:1px solid var(--border-subtle);display:flex;justify-content:space-between;align-items:center;gap:8px;">
          <div class="mono" style="font-size:12px;">${escapeHtml(s.name)}</div>
          <button class="btn btn-secondary btn-sm" onclick="mountApfsSnapshotUi('${escapeJsAttr(s.name)}')">Mount R/O</button>
        </div>
      `).join('');
  openModal('APFS Local Snapshots Time-Travel', `${snaps.length} SNAPSHOTS`, 'info', body);
}

async function mountApfsSnapshotUi(snapName) {
  showToast('Mounting APFS snapshot ' + snapName + ' (Strict R/O)...');
  const res = await callApi('mount_apfs_snapshot', { volume: '/System/Volumes/Data', snapshot: snapName });
  showToast((res && res.message) || 'Done');
  if (res && res.success && res.mount_point) {
    openFinder(res.mount_point);
  }
}

async function openSparsebundleDoctorModal() {
  const path = window.prompt('Enter full path to Time Machine .sparsebundle directory:');
  if (!path) return;
  showToast('Scanning .sparsebundle bands & locks...');
  const res = await callApi('repair_sparsebundle', { path: path.trim(), fix_locks: false });
  openModal(
    'Time Machine .sparsebundle Doctor',
    res.success ? (res.verification_state || 'OK') : 'ERROR',
    res.success ? 'ok' : 'err',
    `<div class="modal-pre">${escapeHtml(JSON.stringify(res, null, 2))}</div>` +
    (res.success ? `<div style="margin-top:12px;"><button class="btn btn-amber btn-sm" onclick="repairSparsebundleNow('${escapeJsAttr(path.trim())}')">🔧 Fix Immutable Flags &amp; Stale Locks</button></div>` : '')
  );
}

async function repairSparsebundleNow(path) {
  const res = await callApi('repair_sparsebundle', { path, fix_locks: true });
  showToast((res && res.message) || 'Sparsebundle repair finished.');
}

async function openMacosBootInspectorModal() {
  const res = await callApi('inspect_boot_environment', {});
  openModal('macOS Boot, SSV & Multi-Boot Inspector', 'BOOT', 'info', `<div class="modal-pre">${escapeHtml(JSON.stringify(res, null, 2))}</div>`);
}

async function openMacosLegacyStorageModal() {
  const res = await callApi('inspect_legacy_apple_storage', {});
  openModal('CoreStorage & AppleRAID Storage Inspector', 'STORAGE', 'info', `<div class="modal-pre">${escapeHtml(JSON.stringify(res, null, 2))}</div>`);
}

async function runMacosUsbReset(bsdName, label) {
  if (!window.confirm(`Force-unmount & reset USB/Thunderbolt bus for ${label} (${bsdName})?`)) return;
  showToast(`Resetting USB port for ${label}...`);
  const res = await callApi('reset_usb_port', { id: bsdName });
  showToast((res && res.message) || 'USB reset completed.');
  await refreshStatus(true);
}

function openMacosCliSnippetsModal() {
  const snippet = [
    '# 1. Interactive Keyboard TUI (Terminal / SSH)',
    'unimount tui',
    '',
    '# 2. Embedded Authenticated Web Control Center',
    'unimount web',
    '',
    '# 3. SketchyBar / Raycast JSON Status',
    'unimount status --sketchybar',
    '',
    '# 4. Ultra-Fast (< 2ms) Starship / tmux Prompt',
    'unimount prompt',
    'unimount prompt --format tmux',
    '',
    '# 5. Chain-of-Custody Forensic Dual Hash (SHA-256 + BLAKE3, F_NOCACHE)',
    'unimount hash /path/to/evidence.dmg --allow-unlocked'
  ].join('\n');
  openModal('macOS Power-User Integrations (TUI / Web / SketchyBar / Starship)', 'CLI & SHELL', 'ok', `<div class="modal-pre">${escapeHtml(snippet)}</div>`);
}
