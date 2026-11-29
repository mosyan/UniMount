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
  document.getElementById('tab-' + tabId).classList.add('active');
  if (btnEl) btnEl.classList.add('active');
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
  if (f === 'btrfs') return 'fs-btrfs';
  if (f === 'zfs') return 'fs-zfs';
  if (f === 'bfs') return 'fs-bfs';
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

  const pills = [];
  if (data.running_as_root || sys.running) {
    pills.push(`<span class="pill"><span class="dot green"></span> Root Daemon: Aktif Permanen (Boot &amp; Shutdown Guard ON)</span>`);
  } else {
    pills.push(`<span class="pill"><span class="dot amber"></span> Mode User (Klik "Install Drivers &amp; Aktifkan Daemon" untuk Auto-Boot)</span>`);
  }

  pills.push(`<span class="pill"><span class="dot ${macfuseOk && !macfuseReboot ? 'green' : 'amber'}"></span> macFUSE: ${macfuseOk ? (macfuseReboot ? 'Terpasang (Butuh 1x Restart Mac)' : 'Aktif') : 'Bundled (Siap Install)'}</span>`);
  pills.push(`<span class="pill"><span class="dot ${ntfsOk ? 'green' : 'amber'}"></span> NTFS-3G (R/W): ${ntfsOk ? 'Ready' : 'Missing'}</span>`);
  pills.push(`<span class="pill"><span class="dot ${fuse2fsOk ? 'green' : 'amber'}"></span> EXT4 (${fuse2fsOk ? 'fuse2fs R/W Ready' : 'e2fsck Ready'}): ${extOk ? 'Ready' : 'Missing'}</span>`);
  pills.push(`<span class="pill"><span class="dot ${hvOk ? 'green' : 'gray'}"></span> Intel HVF: ${hvOk ? 'Aktif' : 'Off'}</span>`);

  document.getElementById('statusPills').innerHTML = pills.join('');
  document.getElementById('lastScanTime').textContent = 'Update: ' + new Date().toLocaleTimeString('id-ID');

  const banner = document.getElementById('setupBanner');
  if (!macfuseOk || !sys.plist_installed) {
    banner.innerHTML = `
      <div class="alert-banner">
        <div>
          <strong>⚡ Satu Langkah Lagi untuk Auto-Mount Permanen:</strong>
          Binary <code>ntfs-3g</code>, <code>fuse2fs (EXT4 R/W)</code>, <code>e2fsck</code>, dan installer <code>macFUSE 5.5.0</code> sudah dibundel di dalam project ini.
          Klik tombol di kanan untuk memasang <code>macFUSE</code> + mengaktifkan <strong>Root LaunchDaemon</strong>!
        </div>
        <button class="btn btn-primary" style="white-space:nowrap;" onclick="runOneClickSetup()">
          🔐 Install Drivers &amp; Aktifkan Daemon
        </button>
      </div>
    `;
  } else if (macfuseReboot) {
    banner.innerHTML = `
      <div class="alert-banner" style="background:rgba(16,185,129,0.13);border-color:rgba(16,185,129,0.45);color:#a7f3d0;">
        <div>
          <strong>✅ Semua Driver (macFUSE 5.5.0 + ntfs-3g R/W + fuse2fs EXT4 R/W) &amp; Root LaunchDaemon Sudah Aktif!</strong><br>
          Karena macOS Monterey baru saja mendaftarkan kernel extension <code>io.macfuse.filesystems.macfuse.21</code> ke AuxKC kernel, silakan <strong>Restart Mac 1x</strong> agar kernel macOS memuat <code>macFUSE</code> dan langsung menjalankan <strong>Auto-Mount Read-Write</strong> saat nyala!
        </div>
      </div>
    `;
  } else {
    banner.innerHTML = '';
  }
}

function renderPartitions(data) {
  const list = document.getElementById('partitionList');
  const parts = data.partitions || [];
  if (parts.length === 0) {
    list.innerHTML = `<div class="part-card">Tidak ada partisi eksternal / non-APFS yang terdeteksi.</div>`;
    return;
  }

  list.innerHTML = parts.map(p => {
    let statusBadge = '';
    if (p.mounted && p.read_write) {
      statusBadge = `<span class="pill"><span class="dot green"></span> Mounted Read-Write (${p.mount_point})</span>`;
    } else if (p.mounted && p.apple_ro_trap) {
      statusBadge = `<span class="pill"><span class="dot amber"></span> Apple Read-Only Trap (${p.mount_point}) — Klik Remount R/W</span>`;
    } else if (p.mounted) {
      statusBadge = `<span class="pill"><span class="dot amber"></span> Mounted Read-Only (${p.mount_point})</span>`;
    } else {
      statusBadge = `<span class="pill"><span class="dot gray"></span> Unmounted (Target: ${p.target_mount_point})</span>`;
    }

    const rule = p.rule || {};
    const bootBadge = rule.auto_mount_boot !== false
      ? `<span class="pill" style="color:#6ee7b7;">⚡ Auto-Boot: ON (${(rule.mount_mode || 'rw').toUpperCase()})</span>`
      : `<span class="pill" style="color:#94a3b8;">Auto-Boot: OFF</span>`;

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
          <div class="meta-item"><strong>Kapasitas:</strong> ${formatBytes(p.size_bytes)} ${p.free_bytes > 0 ? `(Free: ${formatBytes(p.free_bytes)})` : ''}</div>
          <div class="meta-item"><strong>Target Mount:</strong> <span class="mono">${p.target_mount_point}</span></div>
          <div class="meta-item"><strong>Sumber Nama:</strong> ${p.naming_source}</div>
          <div class="meta-item"><strong>GParted GPT Name:</strong> <span class="mono">${p.gpt_name || '-'}</span></div>
          <div class="meta-item"><strong>Filesystem Label:</strong> <span class="mono">${p.fs_label || '(Kosong)'}</span></div>
          <div class="meta-item"><strong>GPT Partition UUID:</strong> <span class="mono">${p.gpt_uuid}</span></div>
        </div>

        <div class="part-actions">
          <div class="btn-group">
            <button class="btn btn-success" onclick="mountPart('${p.gpt_uuid}', 'rw')">
              ${p.mounted && p.apple_ro_trap ? '🔄 Remount Read-Write' : '▶ Mount Read-Write'}
            </button>
            <button class="btn" onclick="mountPart('${p.gpt_uuid}', 'ro')">🔒 Mount Read-Only</button>
            <button class="btn btn-danger" ${!p.mounted ? 'disabled' : ''} onclick="unmountPart('${p.gpt_uuid}', false)">
              ⏹ Stop Mount (Unmount)
            </button>
            <button class="btn" ${!p.mounted ? 'disabled' : ''} onclick="openFinder('${p.mount_point}')">
              📂 Buka di Finder
            </button>
          </div>
          <div class="btn-group">
            <button class="btn" onclick="checkHealth('${p.gpt_uuid}', '${p.bsd_name}')">🩺 Cek Kesehatan</button>
            <button class="btn" ${!p.mounted ? 'disabled' : ''} onclick="checkLockingApps('${p.gpt_uuid}', '${p.bsd_name}')">🔍 Cek Pengunci (lsof)</button>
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
    const isLinux = ['ext4', 'ext3', 'ext2', 'btrfs', 'xfs', 'f2fs', 'bfs'].includes(p.filesystem);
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
          <span><strong>Auto-Mount Saat System Startup (Booting)</strong></span>
          <input type="checkbox" id="boot_${uid}" ${r.auto_mount_boot !== false ? 'checked' : ''}>
        </div>

        <div class="form-row">
          <span><strong>Mode Mount Default</strong></span>
          <select id="mode_${uid}">
            <option value="rw" ${(r.mount_mode || 'rw') === 'rw' ? 'selected' : ''}>Read-Write (Baca &amp; Tulis Penuh)</option>
            <option value="ro" ${r.mount_mode === 'ro' ? 'selected' : ''}>Read-Only (Aman / Hanya Baca)</option>
          </select>
        </div>

        <div class="form-row">
          <span><strong>Mode Penamaan Volume di <code>/Volumes/</code></strong></span>
          <select id="naming_${uid}">
            <option value="auto_gparted" ${(r.naming_mode || 'auto_gparted') === 'auto_gparted' ? 'selected' : ''}>
              Otomatis Ikuti Partition Name / Label (GParted Auto-Sync)
            </option>
            <option value="custom" ${r.naming_mode === 'custom' ? 'selected' : ''}>
              Gunakan Nama Kustom Manual
            </option>
          </select>
        </div>

        <div class="form-row">
          <span><strong>Nama Kustom Manual</strong> (Opsional, jika pilih mode Kustom atau sebelum rename di GParted)</span>
          <input type="text" id="cname_${uid}" placeholder="Contoh: Windows_OS / Linux_Root" value="${r.custom_name || ''}" style="width:220px;">
        </div>

        <div class="form-row">
          <span><strong>Safe Read-Only Fallback</strong> (Otomatis turun ke Read-Only jika Windows Hibernate / Disk Dirty)</span>
          <input type="checkbox" id="fallback_${uid}" ${r.safe_ro_fallback !== false ? 'checked' : ''}>
        </div>

        <div class="form-row">
          <span><strong>Matikan Spotlight &amp; Blokir File Sampah macOS</strong> (<code>.metadata_never_index</code> &amp; <code>noappledouble</code>)</span>
          <input type="checkbox" id="junk_${uid}" ${r.anti_macos_junk !== false ? 'checked' : ''}>
        </div>

        ${isLinux ? `
        <div class="form-row">
          <span><strong>Pre-Mount Journal Check (<code>e2fsck -p</code>) &amp; Linux UID/GID</strong></span>
          <div style="display:flex;gap:8px;align-items:center;">
            <label style="font-size:11.5px;"><input type="checkbox" id="fsck_${uid}" ${r.run_fsck_premount !== false ? 'checked' : ''}> Auto e2fsck</label>
            <input type="number" id="uid_${uid}" value="${r.linux_uid || 1000}" style="width:70px;" title="Linux UID">
            <input type="number" id="gid_${uid}" value="${r.linux_gid || 1000}" style="width:70px;" title="Linux GID">
          </div>
        </div>
        ` : ''}

        <div style="margin-top:10px;text-align:right;">
          <button class="btn btn-primary" onclick="savePartitionRule('${uid}', '${p.filesystem}')">💾 Simpan Pengaturan Partisi Ini</button>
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
      badge: eng.macfuse && eng.macfuse.installed ? 'Terpasang' : 'Bundled di vendor/macfuse.dmg',
      desc: eng.macfuse ? eng.macfuse.description : '',
      actionBtn: `<button class="btn btn-primary" onclick="runOneClickSetup()">Pasang / Perbarui macFUSE</button>`
    },
    {
      title: '2. Direct NTFS Engine (ntfs-3g + ntfsprogs)',
      ok: eng.ntfs_engine && eng.ntfs_engine.installed,
      badge: eng.ntfs_engine && eng.ntfs_engine.installed ? 'Ready (Bundled 2022.10.3)' : 'Belum Terpasang',
      desc: `Binary: ${eng.ntfs_engine && eng.ntfs_engine.binary ? eng.ntfs_engine.binary : '-'} | Mendukung deteksi otomatis Windows Fast Startup (ntfs-3g.probe) &amp; perbaikan journal (ntfsfix).`,
      actionBtn: ''
    },
    {
      title: '3. Direct EXT2/3/4 Engine (e2fsprogs + fuse2fs)',
      ok: eng.ext4_engine && eng.ext4_engine.installed,
      badge: eng.ext4_engine && eng.ext4_engine.fuse2fs_binary ? 'Full R/W (fuse2fs Aktif)' : 'e2fsck Ready + ext4fuse/ext2fuse',
      desc: eng.ext4_engine ? eng.ext4_engine.description : '',
      actionBtn: `<button class="btn btn-success" onclick="compileFuse2fs()">🔨 Compile &amp; Pasang fuse2fs (EXT4 Full R/W)</button>`
    },
    {
      title: '4. OpenZFS Kernel Pool Engine (ZFS)',
      ok: eng.zfs_engine && eng.zfs_engine.installed,
      badge: eng.zfs_engine && eng.zfs_engine.installed ? 'zpool Ready' : 'Opsional (Monterey pkg)',
      desc: 'Mendukung auto-import ZFS pool saat startup (zpool import) dan safe export saat shutdown (zpool export).',
      actionBtn: `<button class="btn" onclick="installOpenZFS()">⬇️ Download &amp; Install OpenZFS Monterey</button>`
    },
    {
      title: '5. Micro-Linux HVF Bridge &amp; Haiku BFS Engine',
      ok: eng.hvf_bridge_engine && eng.hvf_bridge_engine.hv_hardware_ready,
      badge: eng.hvf_bridge_engine && eng.hvf_bridge_engine.hv_hardware_ready ? 'Hardware HVF Ready (kern.hv_support=1)' : 'Nonaktif',
      desc: 'Mendukung Btrfs, Haiku OS / BeOS (BFS/BeFS), XFS, F2FS, dan FreeBSD UFS melalui Superblock Scanner &amp; On-Demand Bridge.',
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
  const consoleEl = document.getElementById('logConsole');
  consoleEl.textContent = logs.length > 0
    ? logs.join('\n')
    : '[INFO] Belum ada aktivitas log. Klik Mount atau Install Daemon untuk memulai.';
  consoleEl.scrollTop = consoleEl.scrollHeight;
}

async function mountPart(uuid, mode) {
  showToast(`Sedang memproses mount (${mode.toUpperCase()})...`);
  const res = await callApi('mount', { id: uuid, mode });
  showToast(res.message || (res.success ? 'Mount berhasil!' : 'Mount gagal'));
  await refreshStatus();
}

async function unmountPart(uuid, force) {
  showToast('Menjalankan sync & safe unmount...');
  const res = await callApi('unmount', { id: uuid, force });
  showToast(res.message || (res.success ? 'Unmount berhasil!' : 'Unmount gagal'));
  await refreshStatus();
}

async function triggerMountAll() {
  showToast('Me-mount seluruh partisi aktif...');
  const res = await callApi('mount_all');
  showToast(res.message || 'Selesai.');
  await refreshStatus();
}

async function triggerUnmountAll() {
  showToast('Menjalankan /bin/sync & Safe Unmount untuk semua partisi...');
  const res = await callApi('unmount_all');
  showToast(res.message || 'Semua partisi berhasil dilepas dengan aman.');
  await refreshStatus();
}

async function openFinder(mp) {
  if (!mp) return;
  await callApi('open_finder', { mount_point: mp });
}

async function checkHealth(uuid, bsd) {
  showToast(`Memeriksa kesehatan filesystem /dev/${bsd}...`);
  const res = await callApi('health', { id: uuid });
  showToast(`[Health /dev/${bsd}] ${res.status || 'OK'}: ${res.message}`, 7000);
}

async function checkLockingApps(uuid, bsd) {
  const res = await callApi('lsof', { id: uuid });
  const locks = res.locks || [];
  if (locks.length === 0) {
    showToast(`Tidak ada aplikasi yang mengunci /dev/${bsd}. Aman untuk di-unmount!`, 5000);
  } else {
    const lines = locks.map(l => `${l.command} (PID ${l.pid})`).join(', ');
    showToast(`Dikunci oleh: ${lines}`, 8000);
  }
}

async function savePartitionRule(uuid, fs) {
  const namingMode = document.getElementById('naming_' + uuid).value;
  const customName = document.getElementById('cname_' + uuid).value.trim();
  const rule = {
    gpt_uuid: uuid,
    filesystem: fs,
    enabled: true,
    auto_mount_boot: document.getElementById('boot_' + uuid).checked,
    mount_mode: document.getElementById('mode_' + uuid).value,
    naming_mode: customName.length > 0 && namingMode === 'auto_gparted' ? 'custom' : namingMode,
    custom_name: customName,
    safe_ro_fallback: document.getElementById('fallback_' + uuid).checked,
    anti_macos_junk: document.getElementById('junk_' + uuid).checked,
    disable_spotlight: document.getElementById('junk_' + uuid).checked,
    run_fsck_premount: document.getElementById('fsck_' + uuid) ? document.getElementById('fsck_' + uuid).checked : true,
    linux_uid: document.getElementById('uid_' + uuid) ? parseInt(document.getElementById('uid_' + uuid).value, 10) || 1000 : 1000,
    linux_gid: document.getElementById('gid_' + uuid) ? parseInt(document.getElementById('gid_' + uuid).value, 10) || 1000 : 1000
  };

  const res = await callApi('save_rule', { gpt_uuid: uuid, rule });
  showToast(res.message || 'Pengaturan disimpan!');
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
      btn.innerHTML = '🌙 Dark';
      btn.title = 'Beralih ke Light Mode';
    } else {
      btn.innerHTML = '☀️ Light';
      btn.title = 'Beralih ke Dark Mode';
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

initTheme();

window.addEventListener('DOMContentLoaded', () => {
  initTheme();
  refreshStatus();
  setInterval(refreshStatus, 6000);
});
