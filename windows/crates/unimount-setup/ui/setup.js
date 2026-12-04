// ============================================================================
// UniMount Modern 4-Step Windows Setup Wizard Controller (Tauri v2)
// ============================================================================

const IS_TAURI = Boolean(
  window.__TAURI__ &&
  window.__TAURI__.core &&
  typeof window.__TAURI__.core.invoke === 'function'
);

const state = {
  step: 1,
  preset: 'workstation',
  modules: {
    gui: true,
    crypto: true,
    cli: true
  },
  installDir: 'C:\\Program Files\\UniMount',
  freeDiskGb: 0,
  installing: false,
  logPath: '',
  servicePid: null,
  postActions: {
    launchGui: true,
    openDocs: true
  }
};

const ICON_CHECK = '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>';
const ICON_ROCKET = '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M4.5 16.5c-1.5 1.26-2 5-2 5s3.74-.5 5-2c.71-.84.7-2.13-.09-2.91a2.18 2.18 0 0 0-2.91-.09z"/><path d="M12 15l-3-3a22 22 0 0 1 2-3.95A12.88 12.88 0 0 1 22 2c0 2.72-.78 7.5-6 11a22.35 22.35 0 0 1-4 2z"/></svg>';
const ICON_SPIN = '<svg class="spin" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#0037B0" stroke-width="2.3"><path d="M21 12a9 9 0 1 1-6.219-8.56"/></svg>';
const ICON_CLOCK = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#64748B" stroke-width="2"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>';
const ICON_ERR = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#BA1A1A" stroke-width="2.3"><circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/></svg>';
const ICON_ARROW_R = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><line x1="5" y1="12" x2="19" y2="12"/><polyline points="12 5 19 12 12 19"/></svg>';
const ICON_ARROW_L = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><line x1="19" y1="12" x2="5" y2="12"/><polyline points="12 19 5 12 12 5"/></svg>';

async function invokeCmd(cmd, args = {}) {
  if (!IS_TAURI) return null;
  return await window.__TAURI__.core.invoke(cmd, args);
}

function minimizeWindow() {
  invokeCmd('window_minimize').catch(() => {});
}

function closeWindow() {
  if (state.installing) return;
  invokeCmd('window_close').catch(() => {
    window.close();
  });
}

// ============================================================================
// Step 1: Preflight & Profile Presets
// ============================================================================

async function loadPreflight() {
  try {
    const pf = await invokeCmd('get_preflight');
    if (!pf) return;

    state.freeDiskGb = Number(pf.free_disk_gb || 0);
    if (pf.default_install_dir) {
      state.installDir = pf.default_install_dir;
      const dirInput = document.getElementById('installDirInput');
      if (dirInput) dirInput.value = pf.default_install_dir;
    }
    document.getElementById('headerBadgeText').textContent =
      (pf.already_installed ? 'Upgrade ' : '') + 'v' + pf.version + ' ' + pf.arch;

    document.getElementById('pfOsName').textContent = pf.os_name || 'Windows 10/11';
    document.getElementById('pfOsDetail').textContent = pf.os_detail || pf.arch;
    document.getElementById('pfOsStatus').textContent = 'OK';

    document.getElementById('pfMsiDetail').textContent = pf.msi_embedded
      ? `Embedded MSI (${pf.msi_size_mb} MB) verified`
      : (pf.msi_sha256 === 'unavailable' ? 'Embedded MSI missing or SHA-256 invalid!' : 'Adjacent dev MSI ready');
    document.getElementById('pfMsiStatus').textContent = pf.msi_embedded ? 'VALID' : (pf.msi_sha256 === 'unavailable' ? 'MISSING' : 'DEV');

    document.getElementById('pfWinfspDetail').textContent = pf.winfsp_installed
      ? 'WinFsp detected · Non-WSL FUSE active'
      : 'Native NTFS/VirtDisk active (WinFsp optional)';
    document.getElementById('pfWinfspStatus').textContent = pf.winfsp_installed ? 'ACTIVE' : 'READY';

    document.getElementById('pfDiskDetail').textContent =
      `${state.freeDiskGb.toFixed(1)} GB available on ${state.installDir.slice(0, 2)}\\`;
    document.getElementById('pfDiskStatus').textContent =
      `${state.freeDiskGb.toFixed(1)}G`;

    document.getElementById('pfSha256').textContent = pf.msi_sha256_short || 'unavailable';
    document.getElementById('preflightBadgeText').textContent =
      pf.msi_sha256 === 'unavailable' ? 'Package Error' : '4/4 Passed';

    updateFootprint();
  } catch (err) {
    document.getElementById('preflightBadgeText').textContent = 'Ready';
  }
}

function selectPreset(preset) {
  state.preset = preset;
  document.querySelectorAll('.preset-card').forEach(card => {
    card.classList.toggle('selected', card.dataset.preset === preset);
  });

  if (preset === 'workstation') {
    setModuleState('gui', true);
    setModuleState('crypto', true);
    setModuleState('cli', true);
    document.getElementById('chkForensicDefault').checked = false;
  } else if (preset === 'forensic') {
    setModuleState('gui', true);
    setModuleState('crypto', true);
    setModuleState('cli', true);
    document.getElementById('chkForensicDefault').checked = true;
  } else if (preset === 'developer') {
    setModuleState('gui', false);
    setModuleState('crypto', true);
    setModuleState('cli', true);
    document.getElementById('chkForensicDefault').checked = false;
  }
  updateFootprint();
}

// ============================================================================
// Step 2: Modules & Install Path
// ============================================================================

function setModuleState(key, checked) {
  state.modules[key] = Boolean(checked);
  const sw = document.getElementById('sw-' + key);
  if (sw) sw.setAttribute('aria-checked', String(Boolean(checked)));

  if (key === 'gui') {
    const chkCtx = document.getElementById('chkContextMenu');
    if (chkCtx) {
      chkCtx.disabled = !state.modules.gui;
      if (!state.modules.gui) chkCtx.checked = false;
    }
    state.postActions.launchGui = Boolean(state.modules.gui);
    const swLaunch = document.getElementById('sw-launchGui');
    if (swLaunch) swLaunch.setAttribute('aria-checked', String(state.postActions.launchGui));
  }
}

function toggleModule(key) {
  setModuleState(key, !state.modules[key]);
  updateFootprint();
}

function updateFootprint() {
  let total = 8; // Required core + service
  document.querySelectorAll('.module-row[data-mod]').forEach(row => {
    const key = row.dataset.mod;
    if (state.modules[key]) {
      total += parseInt(row.dataset.size || '0', 10);
    }
  });
  const elTotal = document.getElementById('totalFootprint');
  const elSum = document.getElementById('summaryFootprint');
  if (elTotal) elTotal.textContent = total + ' MB';
  if (elSum) {
    const freeStr = state.freeDiskGb > 0 ? `${state.freeDiskGb.toFixed(1)} GB free` : 'ready';
    elSum.textContent = `${total} MB / ${freeStr}`;
  }
}

async function refreshTargetDriveSpace(pathStr) {
  try {
    const info = await invokeCmd('get_drive_free_gb', { path: pathStr });
    if (info && typeof info.free_disk_gb === 'number') {
      state.freeDiskGb = info.free_disk_gb;
      updateFootprint();
    }
  } catch (_) {}
}

async function browseInstallDir() {
  try {
    const picked = await invokeCmd('pick_install_dir');
    if (picked) {
      let clean = picked.replace(/[\\/]+$/, '');
      if (!clean.toLowerCase().endsWith('\\unimount')) {
        clean = clean + '\\UniMount';
      }
      state.installDir = clean;
      document.getElementById('installDirInput').value = clean;
      await refreshTargetDriveSpace(clean);
    }
  } catch (e) {
    // User cancelled
  }
}

// ============================================================================
// Navigation & Step Rail
// ============================================================================

function goToStep(stepNum) {
  state.step = stepNum;
  document.querySelectorAll('.step-view').forEach(v => v.classList.remove('active'));
  const target = document.getElementById('step-' + stepNum);
  if (target) target.classList.add('active');

  for (let i = 1; i <= 4; i++) {
    const pill = document.getElementById('rail-' + i);
    const num = document.getElementById('rail-num-' + i);
    pill.classList.remove('active', 'done');
    if (i < stepNum) {
      pill.classList.add('done');
      num.innerHTML = ICON_CHECK;
    } else if (i === stepNum) {
      pill.classList.add('active');
      num.innerHTML = i === 4 ? ICON_ROCKET : ('0' + i);
    } else {
      num.textContent = '0' + i;
    }
  }

  const closeBtn = document.getElementById('btnClose');
  if (closeBtn) closeBtn.disabled = state.installing;

  renderFooter(stepNum);
}

function renderFooter(stepNum) {
  const left = document.getElementById('footerLeft');
  const right = document.getElementById('footerRight');

  if (stepNum === 1) {
    left.innerHTML = `
      <button type="button" class="btn btn-tertiary" onclick="closeWindow()">Cancel Setup</button>
      <span class="body-sm">MIT Open Source · github.com/mosyans/UniMount</span>
    `;
    right.innerHTML = `
      <button type="button" class="btn btn-primary" onclick="goToStep(2)">
        <span>Configure Components</span>
        ${ICON_ARROW_R}
      </button>
    `;
  } else if (stepNum === 2) {
    left.innerHTML = `
      <button type="button" class="btn btn-tertiary" onclick="closeWindow()">Cancel Setup</button>
    `;
    right.innerHTML = `
      <button type="button" class="btn btn-secondary" onclick="goToStep(1)">
        ${ICON_ARROW_L}
        <span>Back</span>
      </button>
      <button type="button" class="btn btn-primary" onclick="startInstallation()">
        <span>Install UniMount</span>
        ${ICON_ARROW_R}
      </button>
    `;
  } else if (stepNum === 3) {
    left.innerHTML = `
      <span class="body-sm" id="footerInstallHint">Please keep Windows awake while UniMount Service &amp; components register.</span>
    `;
    right.innerHTML = `
      <button type="button" class="btn btn-primary" id="btnInstallProgress" disabled>
        <span>Installing (0%)...</span>
      </button>
    `;
  } else if (stepNum === 4) {
    left.innerHTML = `
      <button type="button" class="btn btn-tertiary" onclick="viewInstallLog()">View Install Log</button>
    `;
    const btnLbl = state.modules.gui ? 'Launch UniMount' : 'Finish Setup';
    right.innerHTML = `
      <button type="button" class="btn btn-primary" id="btnFinishLaunch" onclick="finishSetup()">
        <span>${btnLbl}</span>
        ${ICON_ROCKET}
      </button>
    `;
  }
}

// ============================================================================
// Step 3: Real MSI Installation & Live Event Streaming
// ============================================================================

function appendLog(msg, level = 'info') {
  const box = document.getElementById('liveLogStream');
  if (!box) return;
  const now = new Date();
  const ts = now.toTimeString().slice(0, 8);
  const row = document.createElement('div');
  row.className = 'term-line';
  const cls = level === 'ok' ? 'term-ok' : (level === 'err' ? 'term-err' : (level === 'active' ? 'term-active' : 'term-info'));
  row.innerHTML = `<span class="term-ts">[${ts}]</span><span class="${cls}"></span>`;
  row.querySelector('span:last-child').textContent = msg;
  box.appendChild(row);
  box.scrollTop = box.scrollHeight;
}

function setStageState(stageIdx, status, tagText) {
  const card = document.getElementById('stage-' + stageIdx);
  const icon = document.getElementById('stage-icon-' + stageIdx);
  const tag = document.getElementById('stage-tag-' + stageIdx);
  if (!card || !icon || !tag) return;

  card.classList.remove('done', 'running', 'failed');
  tag.className = 'mono';
  if (status === 'done') {
    card.classList.add('done');
    icon.innerHTML = ICON_CHECK;
    icon.className = 'check-ok';
    tag.classList.add('tag-ok');
    tag.textContent = tagText || 'DONE';
  } else if (status === 'running') {
    card.classList.add('running');
    icon.innerHTML = ICON_SPIN;
    icon.className = 'check-info';
    tag.classList.add('tag-primary');
    tag.textContent = tagText || 'RUN';
  } else if (status === 'failed') {
    card.classList.add('failed');
    icon.innerHTML = ICON_ERR;
    tag.classList.add('tag-warn');
    tag.textContent = 'FAIL';
  } else {
    icon.innerHTML = ICON_CLOCK;
    tag.classList.add('tag-muted');
    tag.textContent = 'WAIT';
  }
}

function updateProgressUi(pct, headline, subtext, eta) {
  const clamped = Math.max(0, Math.min(100, Math.round(pct)));
  document.getElementById('progressPct').textContent = clamped + '%';
  document.getElementById('progressFill').style.width = clamped + '%';
  document.getElementById('progressTrack').setAttribute('aria-valuenow', String(clamped));
  if (headline) document.getElementById('installHeadline').textContent = headline;
  if (subtext) document.getElementById('installSubtext').textContent = subtext;
  if (eta) document.getElementById('progressEta').textContent = eta;
  const btn = document.getElementById('btnInstallProgress');
  if (btn) btn.querySelector('span').textContent = `Installing (${clamped}%)...`;
}

async function startInstallation() {
  state.installDir = (document.getElementById('installDirInput').value || 'C:\\Program Files\\UniMount').trim();
  const forensic = document.getElementById('chkForensicDefault').checked || state.preset === 'forensic';
  const bootDaemon = document.getElementById('chkBootDaemon').checked;
  const contextMenu = document.getElementById('chkContextMenu').checked;

  state.installing = true;
  document.getElementById('liveLogStream').innerHTML = '';
  const errBanner = document.getElementById('installErrorBanner');
  errBanner.classList.remove('show');
  errBanner.textContent = '';

  for (let i = 1; i <= 4; i++) setStageState(i, 'wait', 'WAIT');
  goToStep(3);
  updateProgressUi(8, 'Preparing UniMount Enterprise MSI...', 'Verifying SHA-256 package integrity & UAC elevation...', '~15s left');
  appendLog('Starting UniMount Setup v1.0.0 x64...', 'active');

  try {
    const res = await invokeCmd('run_installation', {
      options: {
        install_dir: state.installDir,
        preset: state.preset,
        install_gui: state.modules.gui,
        install_cli: state.modules.cli,
        boot_daemon: bootDaemon,
        context_menu: contextMenu,
        forensic_default: forensic
      }
    });

    state.installing = false;
    document.getElementById('btnClose').disabled = false;

    if (res && res.success) {
      state.logPath = res.log_path || '';
      state.servicePid = res.service_pid || null;
      state.installDir = res.install_dir || state.installDir;

      // Update Step 4 Verified Runtime panel
      const badge = document.getElementById('headerBadge');
      badge.classList.add('success');
      document.getElementById('headerBadgeText').textContent = 'Installed v1.0.0';
      document.getElementById('rtServiceStatus').textContent = res.service_pid
        ? `ACTIVE (PID ${res.service_pid})`
        : 'ACTIVE (SYSTEM)';
      document.getElementById('rtInstallPath').textContent = state.installDir;
      document.getElementById('rtProfile').textContent = forensic ? 'FORENSIC (0-BIT)' : 'NORMAL (R/W)';

      const rbBadge = document.getElementById('rtRebootBadge');
      const subStep4 = document.getElementById('step4Subtext');
      if (rbBadge) {
        if (res.reboot_required) {
          rbBadge.className = 'mono tag-warn';
          rbBadge.textContent = 'REBOOT NEEDED';
          if (subStep4) subStep4.textContent = 'Core binaries and UniMountService installed. A Windows restart is recommended to finalize driver state.';
        } else {
          rbBadge.className = 'mono tag-ok';
          rbBadge.textContent = 'NO REBOOT';
        }
      }

      const rowGui = document.getElementById('rowLaunchGui');
      if (rowGui) {
        rowGui.style.opacity = state.modules.gui ? '1' : '0.5';
        rowGui.style.pointerEvents = state.modules.gui ? 'auto' : 'none';
      }

      goToStep(4);
    } else {
      const msg = (res && res.message) || 'Installation was cancelled or failed.';
      showInstallFailure(msg);
    }
  } catch (err) {
    state.installing = false;
    document.getElementById('btnClose').disabled = false;
    showInstallFailure(String(err));
  }
}

function showInstallFailure(msg) {
  const errBanner = document.getElementById('installErrorBanner');
  errBanner.textContent = 'Installation Error: ' + msg;
  errBanner.classList.add('show');
  appendLog('ERROR: ' + msg, 'err');
  document.getElementById('installHeadline').textContent = 'Installation Did Not Complete';
  document.getElementById('progressEta').textContent = 'stopped';

  const left = document.getElementById('footerLeft');
  const right = document.getElementById('footerRight');
  left.innerHTML = `<button type="button" class="btn btn-tertiary" onclick="closeWindow()">Cancel Setup</button>`;
  right.innerHTML = `
    <button type="button" class="btn btn-secondary" onclick="goToStep(2)">${ICON_ARROW_L}<span>Back to Components</span></button>
    <button type="button" class="btn btn-primary" onclick="startInstallation()"><span>Retry Install</span>${ICON_ARROW_R}</button>
  `;
}

// ============================================================================
// Step 4: Post-Install Actions
// ============================================================================

function togglePost(key) {
  if (key === 'launchGui' && !state.modules.gui) return;
  state.postActions[key] = !state.postActions[key];
  const sw = document.getElementById('sw-' + key);
  if (sw) sw.setAttribute('aria-checked', String(state.postActions[key]));
}

function copyCliCommand() {
  const text = document.getElementById('cliSnippetCode').textContent || 'unimount ls';
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).catch(() => {});
  }
  const lbl = document.getElementById('copyBtnLabel');
  lbl.textContent = 'Copied';
  setTimeout(() => { lbl.textContent = 'Copy'; }, 1600);
}

function viewInstallLog() {
  invokeCmd('open_install_log', { logPath: state.logPath }).catch(() => {});
}

async function finishSetup() {
  if (state.modules.gui && state.postActions.launchGui) {
    await invokeCmd('launch_unimount', { installDir: state.installDir }).catch(() => {});
  }
  closeWindow();
}

// ============================================================================
// Bootstrap & Tauri Event Subscription
// ============================================================================

window.addEventListener('DOMContentLoaded', () => {
  loadPreflight();
  updateFootprint();
  goToStep(1);

  document.querySelectorAll('.preset-card, .module-row[data-mod]').forEach(el => {
    el.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        el.click();
      }
    });
  });
  const dirInput = document.getElementById('installDirInput');
  if (dirInput) {
    dirInput.addEventListener('change', () => refreshTargetDriveSpace(dirInput.value));
  }

  if (IS_TAURI && window.__TAURI__.event && typeof window.__TAURI__.event.listen === 'function') {
    window.__TAURI__.event.listen('setup-progress', (ev) => {
      const p = ev && ev.payload;
      if (!p) return;
      if (typeof p.percent === 'number') {
        updateProgressUi(p.percent, p.headline, p.subtext, p.eta);
      }
      if (p.stage && p.stage_status) {
        setStageState(p.stage, p.stage_status, p.stage_tag);
      }
      if (p.log) {
        appendLog(p.log, p.level || 'info');
      }
    }).catch(() => {});
  }
});

