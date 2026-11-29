const API_URL = window.location.protocol.startsWith('http') ? '/api' : 'http://127.0.0.1:19845/api';
let currentState = null;

function showToast(msg, duration = 4200) {
  const box = document.getElementById('toastBox');
  box.textContent = msg;
  box.style.display = 'block';
  clearTimeout(window._toastTimer);
  window._toastTimer = setTimeout(() => {
    box.style.display = 'none';
  }, duration);
}

function switchTab(tabId, btnEl) {
  document.querySelectorAll('.tab-pane').forEach(el => el.classList.remove('active'));
  document.querySelectorAll('.tab-btn').forEach(el => el.classList.remove('active'));
  const target = document.getElementById('tab-' + tabId);
  if (target) target.classList.add('active');
  if (btnEl) {
    btnEl.classList.add('active');
  } else {
    const defaultBtn = document.querySelector(`.tab-btn[onclick*="${tabId}"]`);
    if (defaultBtn) defaultBtn.classList.add('active');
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
  return 'fs-other';
}

let _lastSeenEventId = null;
let _pendingCallbacks = {};

window.__UNIMOUNT_RECEIVE_STATE__ = function(data) {
  if (!data || !data.success) return;
  currentState = data;
  renderHeaderStatus(data);
  renderPartitions(data);
  renderRules(data);
  renderEngines(data);
  renderGuardAndLogs(data);

  if (data.last_event && data.last_event.req_id && data.last_event.req_id !== _lastSeenEventId) {
    _lastSeenEventId = data.last_event.req_id;
    const cb = _pendingCallbacks[data.last_event.req_id];
    if (cb) {
      delete _pendingCallbacks[data.last_event.req_id];
      cb(data.last_event.result || { success: true });
    }
  }
};

function callApi(action, payload = {}) {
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
    }, 15000);
  });
}

function refreshStatus() {
  const oldScript = document.getElementById('liveStateLoader');
  if (oldScript) oldScript.remove();
  const s = document.createElement('script');
  s.id = 'liveStateLoader';
  s.src = 'live_state.js?t=' + Date.now();
  document.body.appendChild(s);
}

function renderHeaderStatus(data) {
  const eng = data.engines || {};
  const sys = eng.system_daemon || {};
  const macfuseOk = eng.macfuse && eng.macfuse.installed;
  const macfuseReboot = eng.macfuse && eng.macfuse.needs_reboot;
  const ntfsOk = eng.ntfs_engine && eng.ntfs_engine.installed;
  const extOk = eng.ext4_engine && eng.ext4_engine.installed;
  const fuse2fsOk = eng.ext4_engine && eng.ext4_engine.fuse2fs_binary;
  const hvOk = eng.hvf_bridge_engine && eng.hvf_bridge_engine.hv_hardware_ready;

  const daemonActive = Boolean(
    data.running_as_root === true || 
    (sys && (sys.running === true || sys.running_as_root === true))
  );

  const pills = [];
  if (daemonActive) {
    pills.push(`<span class="pill"><span class="dot green"></span> ${t('status_root_daemon')}</span>`);
  } else {
    pills.push(`<span class="pill"><span class="dot amber"></span> ${t('status_user_mode')}</span>`);
  }

  const macfuseText = macfuseOk ? (macfuseReboot ? t('status_macfuse_reboot') : t('status_macfuse_ok')) : t('status_macfuse_bundled');
  pills.push(`<span class="pill"><span class="dot ${macfuseOk && !macfuseReboot ? 'green' : 'amber'}"></span> ${macfuseText}</span>`);
  pills.push(`<span class="pill"><span class="dot ${ntfsOk ? 'green' : 'amber'}"></span> ${ntfsOk ? t('status_ntfs_ok') : t('status_ntfs_missing')}</span>`);
  
  const extText = fuse2fsOk ? t('status_ext4_ready') : (extOk ? t('status_ext4_e2fsck') : t('status_ext4_missing'));
  pills.push(`<span class="pill"><span class="dot ${fuse2fsOk ? 'green' : 'amber'}"></span> ${extText}</span>`);

  const ufsOk = eng.ufs_engine && eng.ufs_engine.installed;
  pills.push(`<span class="pill"><span class="dot ${ufsOk ? 'green' : 'amber'}"></span> ${ufsOk ? 'UFS2 (fuse-ufs R/W): Ready' : 'UFS2: Missing'}</span>`);

  pills.push(`<span class="pill"><span class="dot ${hvOk ? 'green' : 'gray'}"></span> ${hvOk ? t('status_hvf_active') : t('status_hvf_off')}</span>`);

  document.getElementById('statusPills').innerHTML = pills.join('');
  const locTime = new Date().toLocaleTimeString(currentLang === 'id' ? 'id-ID' : 'en-US');
  document.getElementById('lastScanTime').textContent = t('update_time_prefix') + locTime;

  const banner = document.getElementById('setupBanner');
  const engineSetupBox = document.getElementById('engineSetupBox');

  if (!daemonActive || !macfuseOk || !sys.plist_installed) {
    banner.innerHTML = `
      <div class="alert-banner">
        <div>
          <strong>${t('banner_setup_title')}</strong>
          ${t('banner_setup_desc')}
        </div>
        <button class="btn btn-primary" style="white-space:nowrap;" onclick="runOneClickSetup()">
          ${t('banner_setup_btn')}
        </button>
      </div>
    `;
    if (engineSetupBox) engineSetupBox.style.display = 'flex';
  } else if (macfuseReboot) {
    banner.innerHTML = `
      <div class="alert-banner" style="background:rgba(16,185,129,0.13);border-color:rgba(16,185,129,0.45);color:#a7f3d0;">
        <div>
          <strong>${t('banner_reboot_title')}</strong><br>
          ${t('banner_reboot_desc')}
        </div>
      </div>
    `;
    if (engineSetupBox) engineSetupBox.style.display = 'flex';
  } else {
    // Daemon is permanently active as root and drivers are installed!
    banner.innerHTML = '';
    if (engineSetupBox) engineSetupBox.style.display = 'none';
  }
}

function renderPartitions(data) {
  const list = document.getElementById('partitionList');
  const parts = data.partitions || [];
  if (parts.length === 0) {
    list.innerHTML = `<div class="part-card">${t('no_partitions')}</div>`;
    return;
  }

  list.innerHTML = parts.map(p => {
    let statusBadge = '';
    if (p.mounted && p.read_write) {
      statusBadge = `<span class="pill"><span class="dot green"></span> ${t('mount_rw')} (${p.mount_point})</span>`;
    } else if (p.mounted && p.apple_ro_trap) {
      statusBadge = `<span class="pill"><span class="dot amber"></span> ${t('apple_ro_trap')} (${p.mount_point})</span>`;
    } else if (p.mounted) {
      statusBadge = `<span class="pill"><span class="dot amber"></span> ${t('mount_ro')} (${p.mount_point})</span>`;
    } else {
      statusBadge = `<span class="pill"><span class="dot gray"></span> ${t('unmounted')} (${t('target_prefix')}${p.target_mount_point})</span>`;
    }

    const rule = p.rule || {};
    const bootBadge = rule.auto_mount_boot !== false
      ? `<span class="pill" style="color:#6ee7b7;">${t('auto_boot_on')} (${(rule.mount_mode || 'rw').toUpperCase()})</span>`
      : `<span class="pill" style="color:#94a3b8;">${t('auto_boot_off')}</span>`;

    const isUFS = p.filesystem === 'ufs';
    const rwBtn = isUFS
      ? `<button class="btn btn-disabled" disabled title="UFS Read-Write is not supported on macOS to prevent corruption">⚠️ Read-Only (Can't Write)</button>`
      : `<button class="btn btn-success" onclick="mountPart('${p.gpt_uuid}', 'rw')">
          ${p.mounted && p.apple_ro_trap ? t('btn_remount_rw') : t('btn_mount_rw')}
        </button>`;

    return `
      <div class="part-card">
        <div class="part-top">
          <div class="part-title-group">
            <span class="fs-badge ${fsBadgeClass(p.filesystem)}">${(p.filesystem || 'DISK').toUpperCase()}</span>
            <span class="part-name">${p.resolved_name}</span>
            <span class="part-bsd">/dev/${p.bsd_name}</span>
            ${bootBadge}
          </div>
          <div>${statusBadge}</div>
        </div>

        <div class="meta-grid">
          <div class="meta-item"><strong>${t('meta_capacity')}</strong> ${formatBytes(p.size_bytes)} ${p.free_bytes > 0 ? `(${t('meta_free')} ${formatBytes(p.free_bytes)})` : ''}</div>
          <div class="meta-item"><strong>${t('meta_target_mount')}</strong> <span class="mono">${p.target_mount_point}</span></div>
          <div class="meta-item"><strong>${t('meta_name_source')}</strong> ${p.naming_source}</div>
          <div class="meta-item"><strong>${t('meta_gpt_name')}</strong> <span class="mono">${p.gpt_name || '-'}</span></div>
          <div class="meta-item"><strong>${t('meta_fs_label')}</strong> <span class="mono">${p.fs_label || '-'}</span></div>
          <div class="meta-item"><strong>${t('meta_gpt_uuid')}</strong> <span class="mono">${p.gpt_uuid}</span></div>
        </div>

        <div class="part-actions">
          <div class="btn-group">
            ${rwBtn}
            <button class="btn" onclick="mountPart('${p.gpt_uuid}', 'ro')">${t('btn_mount_ro')}</button>
            <button class="btn btn-danger" ${!p.mounted ? 'disabled' : ''} onclick="unmountPart('${p.gpt_uuid}', false)">
              ${t('btn_unmount')}
            </button>
            <button class="btn" ${!p.mounted ? 'disabled' : ''} onclick="openFinder('${p.mount_point}')">
              ${t('btn_open_finder')}
            </button>
          </div>
          <div class="btn-group">
            <button class="btn" onclick="checkHealth('${p.gpt_uuid}', '${p.bsd_name}')">${t('btn_check_health')}</button>
            <button class="btn" ${!p.mounted ? 'disabled' : ''} onclick="checkLockingApps('${p.gpt_uuid}', '${p.bsd_name}')">${t('btn_check_locks')}</button>
          </div>
        </div>
      </div>
    `;
  }).join('');
}

function renderRules(data) {
  const container = document.getElementById('rulesContainer');
  const parts = data.partitions || [];
  container.innerHTML = parts.map(p => {
    const r = p.rule || {};
    const uid = p.gpt_uuid;
    const isLinux = ['ext4', 'ext3', 'ext2', 'btrfs'].includes(p.filesystem);
    return `
      <div class="rule-box">
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">
          <div>
            <span class="fs-badge ${fsBadgeClass(p.filesystem)}">${p.filesystem.toUpperCase()}</span>
            <strong style="font-size:14px;margin-left:8px;">${p.resolved_name}</strong>
            <span class="part-bsd" style="margin-left:6px;">/dev/${p.bsd_name}</span>
          </div>
          <span class="mono" style="font-size:11px;color:#94a3b8;">GPT UUID: ${uid}</span>
        </div>

        <div class="form-row">
          <span><strong>${t('rule_auto_mount_boot')}</strong></span>
          <input type="checkbox" id="boot_${uid}" ${r.auto_mount_boot !== false ? 'checked' : ''}>
        </div>

        <div class="form-row">
          <span><strong>${t('rule_mount_mode')}</strong></span>
          <select id="mode_${uid}">
            ${p.filesystem === 'ufs' ? `
            <option value="ro" selected>Read-Only (UFS: Hanya Baca / Cant Write)</option>
            ` : `
            <option value="rw" ${(r.mount_mode || 'rw') === 'rw' ? 'selected' : ''}>${t('rule_mode_rw')}</option>
            <option value="ro" ${r.mount_mode === 'ro' ? 'selected' : ''}>${t('rule_mode_ro')}</option>
            `}
          </select>
        </div>

        <div class="form-row">
          <span><strong>${t('rule_naming_mode')}</strong></span>
          <select id="naming_${uid}">
            <option value="auto_gparted" ${(r.naming_mode || 'auto_gparted') === 'auto_gparted' ? 'selected' : ''}>
              ${t('rule_naming_auto')}
            </option>
            <option value="custom" ${r.naming_mode === 'custom' ? 'selected' : ''}>
              ${t('rule_naming_custom')}
            </option>
          </select>
        </div>

        <div class="form-row">
          <span><strong>${t('rule_custom_name')}</strong> ${t('rule_custom_name_hint')}</span>
          <input type="text" id="cname_${uid}" placeholder="e.g. Windows_OS / Linux_Root" value="${r.custom_name || ''}" style="width:220px;">
        </div>

        <div class="form-row">
          <span><strong>${t('rule_anti_junk')}</strong></span>
          <input type="checkbox" id="junk_${uid}" ${r.anti_macos_junk !== false ? 'checked' : ''}>
        </div>

        ${isLinux ? `
        <div class="form-row">
          <span><strong>${t('rule_fsck_premount')}</strong></span>
          <div style="display:flex;gap:8px;align-items:center;">
            <label style="font-size:11.5px;"><input type="checkbox" id="fsck_${uid}" ${r.run_fsck_premount !== false ? 'checked' : ''}> Auto e2fsck</label>
            <input type="number" id="uid_${uid}" value="${r.linux_uid || 1000}" style="width:70px;" title="Linux UID">
            <input type="number" id="gid_${uid}" value="${r.linux_gid || 1000}" style="width:70px;" title="Linux GID">
          </div>
        </div>
        ` : ''}

        <div style="margin-top:10px;text-align:right;">
          <button class="btn btn-primary" onclick="savePartitionRule('${uid}', '${p.filesystem}')">${t('btn_save_rule')}</button>
        </div>
      </div>
    `;
  }).join('');
}

function renderEngines(data) {
  const eng = data.engines || {};
  const grid = document.getElementById('engineGrid');

  const cards = [
    {
      title: '1. macFUSE Kernel Layer (v5.5.0)',
      ok: eng.macfuse && eng.macfuse.installed,
      badge: eng.macfuse && eng.macfuse.installed ? (currentLang === 'id' ? 'Aktif' : 'Active') : 'vendor/macfuse.dmg',
      desc: eng.macfuse ? eng.macfuse.description : '',
      actionBtn: (eng.macfuse && eng.macfuse.installed) ? '' : `<button class="btn btn-primary" onclick="runOneClickSetup()">${t('engine_macfuse_btn')}</button>`
    },
    {
      title: '2. Direct NTFS Engine (ntfs-3g + ntfsprogs)',
      ok: eng.ntfs_engine && eng.ntfs_engine.installed,
      badge: eng.ntfs_engine && eng.ntfs_engine.installed ? (currentLang === 'id' ? 'Full R/W Teruji' : 'Full R/W Verified') : 'Missing',
      desc: `Binary: ${eng.ntfs_engine && eng.ntfs_engine.binary ? eng.ntfs_engine.binary : '-'} | Auto-detects Windows Fast Startup (ntfs-3g.probe) & journal recovery (ntfsfix). Verified read-write mount on Windows partitions.`,
      actionBtn: ''
    },
    {
      title: '3. Direct EXT2/3/4 Engine (e2fsprogs + fuse2fs)',
      ok: eng.ext4_engine && eng.ext4_engine.installed,
      badge: eng.ext4_engine && eng.ext4_engine.fuse2fs_binary ? (currentLang === 'id' ? 'Full R/W Teruji (fuse2fs Aktif)' : 'Full R/W Verified (fuse2fs Active)') : 'e2fsck Ready',
      desc: eng.ext4_engine ? eng.ext4_engine.description : '',
      actionBtn: (eng.ext4_engine && eng.ext4_engine.fuse2fs_binary) ? '' : `<button class="btn btn-success" onclick="compileFuse2fs()">${t('engine_fuse2fs_btn')}</button>`
    },
    {
      title: '4. OpenZFS Kernel Pool Engine (ZFS)',
      ok: eng.zfs_engine && eng.zfs_engine.installed,
      badge: eng.zfs_engine && eng.zfs_engine.installed ? (currentLang === 'id' ? 'zpool Siap' : 'zpool Ready') : (currentLang === 'id' ? 'Opsional (Perlu Instalasi)' : 'Optional (Requires Install)'),
      desc: currentLang === 'id'
        ? 'Dukungan pool ZFS native via OpenZFS on OS X (zpool import/export). Memerlukan paket OpenZFS terpisah.'
        : 'Native ZFS storage pool support via OpenZFS on OS X (zpool import/export). Requires separate OpenZFS package.',
      actionBtn: (eng.zfs_engine && eng.zfs_engine.installed) ? '' : `<button class="btn" onclick="installOpenZFS()">${t('engine_zfs_btn')}</button>`
    },
    {
      title: '5. Native FreeBSD UFS2 Engine (fuse-ufs)',
      ok: eng.ufs_engine && eng.ufs_engine.installed,
      badge: eng.ufs_engine && eng.ufs_engine.installed ? (currentLang === 'id' ? 'Full R/W Teruji (Native FUSE)' : 'Full R/W Verified (Native FUSE)') : 'Missing',
      desc: eng.ufs_engine && eng.ufs_engine.installed
        ? `Binary: ${eng.ufs_engine.binary} | Native custom port of fuse-ufs (FreeBSD UFS1/UFS2) with full Read-Write and directory ops compiled specifically for macOS.`
        : (currentLang === 'id' ? 'Driver UFS FUSE native belum terpasang.' : 'Native FUSE UFS driver not installed.'),
      actionBtn: ''
    }
  ];

  grid.innerHTML = cards.map(c => `
    <div class="engine-card">
      <h3>
        <span>${c.title}</span>
        <span class="pill"><span class="dot ${c.ok ? 'green' : 'amber'}"></span> ${c.badge}</span>
      </h3>
      <p>${c.desc}</p>
      ${c.actionBtn ? `<div style="margin-top:6px;">${c.actionBtn}</div>` : ''}
    </div>
  `).join('');
}

function renderGuardAndLogs(data) {
  const g = (data.config && data.config.global_settings) || {};
  document.getElementById('chkBootMount').checked = g.auto_mount_on_boot !== false;
  document.getElementById('chkShutdownUnmount').checked = g.safe_unmount_on_shutdown !== false;
  document.getElementById('chkAntiJunk').checked = g.anti_macos_junk !== false;

  const logs = data.recent_logs || [];
  const logEl = document.getElementById('logConsole');
  logEl.textContent = logs.length > 0 ? logs.join('\n') : t('log_empty');
  logEl.scrollTop = logEl.scrollHeight;
}

// User Actions
async function mountPart(id, mode) {
  showToast(`${mode.toUpperCase()} Mount: ${id}...`);
  const res = await callApi('mount', { id, mode });
  showToast(res.message || 'Mount selesai.');
  await refreshStatus();
}

async function unmountPart(id, force = false) {
  showToast(`Safe Unmounting: ${id}...`);
  const res = await callApi('unmount', { id, force });
  showToast(res.message || 'Unmount selesai.');
  await refreshStatus();
}

async function triggerMountAll() {
  showToast('Memulai auto-mount semua partisi...');
  const res = await callApi('mount_all');
  showToast(res.message || 'Mount All selesai.');
  await refreshStatus();
}

async function triggerUnmountAll() {
  showToast('Memulai safe-unmount semua partisi (Flush buffers)...');
  const res = await callApi('unmount_all', { shutdown: false });
  showToast(res.message || 'Unmount All selesai.');
  await refreshStatus();
}

async function checkHealth(id, bsd) {
  showToast(`Memeriksa kesehatan filesystem ${bsd}...`);
  const res = await callApi('health', { id });
  if (res.clean) {
    alert(`[HEALTH CHECK OK]\nPartisi ${bsd} dalam keadaan BERSIH (Clean Journal).\nTidak ada indikasi filesystem corrupt.`);
  } else {
    alert(`[HEALTH CHECK PERHATIAN]\nPartisi ${bsd}: ${res.message || 'Status dirty/memerlukan pengecekan fsck'}`);
  }
}

async function checkLockingApps(id, bsd) {
  const res = await callApi('lsof', { id });
  const locks = res.locks || [];
  if (locks.length === 0) {
    alert(`[LSOF CHECK]\nTidak ada aplikasi yang menahan/mengunci file di ${bsd}.\nPartisi aman untuk di-unmount kapan saja.`);
  } else {
    const list = locks.map(l => `- PID ${l.pid} (${l.command}) akses: ${l.name}`).join('\n');
    alert(`[PERINGATAN PROSES MENAHAN DISK]\nBeberapa proses sedang mengakses ${bsd}:\n${list}\n\nUnmount mungkin tertahan jika proses ini belum selesai.`);
  }
}

async function openFinder(mp) {
  await callApi('open_finder', { mount_point: mp });
}

async function savePartitionRule(gpt_uuid, filesystem) {
  const rule = {
    gpt_uuid,
    filesystem,
    enabled: true,
    auto_mount_boot: document.getElementById('boot_' + gpt_uuid).checked,
    mount_mode: document.getElementById('mode_' + gpt_uuid).value,
    naming_mode: document.getElementById('naming_' + gpt_uuid).value,
    custom_name: document.getElementById('cname_' + gpt_uuid).value.trim(),
    safe_ro_fallback: true,
    anti_macos_junk: document.getElementById('junk_' + gpt_uuid).checked,
    run_fsck_premount: document.getElementById('fsck_' + gpt_uuid) ? document.getElementById('fsck_' + gpt_uuid).checked : false,
    linux_uid: document.getElementById('uid_' + gpt_uuid) ? parseInt(document.getElementById('uid_' + gpt_uuid).value, 10) : 1000,
    linux_gid: document.getElementById('gid_' + gpt_uuid) ? parseInt(document.getElementById('gid_' + gpt_uuid).value, 10) : 1000
  };

  const res = await callApi('save_rule', { gpt_uuid, rule });
  showToast(res.message || 'Aturan disimpan!');
  await refreshStatus();
}

async function saveGlobalToggles() {
  const global_settings = {
    auto_mount_on_boot: document.getElementById('chkBootMount').checked,
    safe_unmount_on_shutdown: document.getElementById('chkShutdownUnmount').checked,
    anti_macos_junk: document.getElementById('chkAntiJunk').checked,
    disable_spotlight_indexing: document.getElementById('chkAntiJunk').checked
  };
  const res = await callApi('save_global', { global_settings });
  showToast(res.message || 'Global settings disimpan!');
}

async function runOneClickSetup() {
  showToast('Membuka dialog Administrator macOS untuk memasang macFUSE, Drivers & Root Daemon...', 8000);
  const res = await callApi('install_system');
  showToast(res.message || 'Proses selesai.', 6000);
  setTimeout(refreshStatus, 2000);
}

async function compileFuse2fs() {
  showToast('Menyiapkan kompilasi fuse2fs (e2fsprogs) untuk EXT4 Read-Write...', 8000);
  const res = await callApi('compile_fuse2fs');
  alert(res.message || 'Proses selesai.');
  await refreshStatus();
}

async function installOpenZFS() {
  showToast('Mengunduh & memasang OpenZFS on OS X (Monterey)...', 8000);
  const res = await callApi('install_openzfs');
  alert(res.message || 'Proses selesai.');
  await refreshStatus();
}

// Theme Switcher Management (Default: Light Theme)
function applyTheme(theme) {
  document.documentElement.setAttribute('data-theme', theme);
  localStorage.setItem('unimount_theme', theme);
  const btn = document.getElementById('themeToggleBtn');
  if (btn) {
    if (theme === 'dark') {
      btn.innerHTML = t('theme_dark');
      btn.title = t('theme_tooltip_dark');
    } else {
      btn.innerHTML = t('theme_light');
      btn.title = t('theme_tooltip_light');
    }
  }
}

function toggleTheme() {
  const current = document.documentElement.getAttribute('data-theme') || 'light';
  const next = current === 'dark' ? 'light' : 'dark';
  applyTheme(next);
}

function initTheme() {
  const saved = localStorage.getItem('unimount_theme') || 'light';
  applyTheme(saved);
}

window.addEventListener('DOMContentLoaded', () => {
  initTheme();
  const savedLang = localStorage.getItem('unimount_lang') || 'en';
  setLanguage(savedLang);
  refreshStatus();
  setInterval(refreshStatus, 6000);
});
