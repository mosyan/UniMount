let currentStep = 1;
let selectedPreset = 'workstation';

function invokeCmd(cmd, args = {}) {
  if (window.__TAURI__?.core?.invoke) {
    return window.__TAURI__.core.invoke(cmd, args);
  }
  return Promise.resolve({});
}

function setStep(step) {
  currentStep = step;
  for (let i = 1; i <= 4; i++) {
    document.getElementById('step-' + i).classList.toggle('active', i === step);
    const rail = document.getElementById('rail-' + i);
    rail.classList.remove('active', 'done');
    if (i < step) rail.classList.add('done');
    if (i === step) rail.classList.add('active');
  }
  const btnBack = document.getElementById('btnBack');
  const btnNext = document.getElementById('btnNext');
  btnBack.style.display = step === 2 ? 'inline-flex' : 'none';
  if (step === 1) btnNext.textContent = 'Continue';
  else if (step === 2) btnNext.textContent = 'Install Now';
  else if (step === 3) {
    btnNext.textContent = 'Installing...';
    btnNext.disabled = true;
  } else {
    btnNext.disabled = false;
    btnNext.textContent = 'Launch UniMount';
  }
}

function selectPreset(preset) {
  selectedPreset = preset;
  document.querySelectorAll('.preset-card').forEach(el => {
    el.classList.toggle('selected', el.getAttribute('data-preset') === preset);
  });
  document.getElementById('chkForensic').checked = preset === 'forensic';
  document.getElementById('chkBoot').checked = preset !== 'forensic';
  document.getElementById('chkDrivers').checked = true;
}

function toggleMod() {}

function goBack() {
  if (currentStep === 2) setStep(1);
}

async function goNext() {
  if (currentStep === 1) {
    setStep(2);
  } else if (currentStep === 2) {
    setStep(3);
    await startInstall();
  } else if (currentStep === 4) {
    try {
      await invokeCmd('launch_unimount');
      await invokeCmd('window_close');
    } catch (e) {
      const btnNext = document.getElementById('btnNext');
      btnNext.textContent = 'Close';
      btnNext.onclick = () => invokeCmd('window_close');
      alert('Could not launch UniMount Control Center automatically: ' + String(e) + '\nRun `unimount-gui` or `unimount web` from your terminal.');
    }
  }
}

function appendLog(level, text) {
  const box = document.getElementById('termBox');
  const ts = new Date().toLocaleTimeString('en-US', { hour12: false });
  const div = document.createElement('div');
  div.className = 'term-line';
  const cls = level === 'ok' ? 'term-ok' : (level === 'err' ? 'term-err' : (level === 'active' ? 'term-active' : 'term-info'));
  div.innerHTML = `<span class="term-ts">[${ts}]</span><span class="${cls}"></span>`;
  div.querySelector('.' + cls).textContent = text;
  box.appendChild(div);
  box.scrollTop = box.scrollHeight;
}

function updateStage(stage, percent, level) {
  document.getElementById('progressPct').textContent = percent + '%';
  document.getElementById('progressFill').style.width = percent + '%';
  for (let i = 1; i <= 4; i++) {
    const card = document.getElementById('stg-' + i);
    const tag = document.getElementById('stg-' + i + '-tag');
    card.classList.remove('done', 'running', 'failed');
    if (i < stage) {
      card.classList.add('done');
      tag.textContent = 'DONE';
    } else if (i === stage) {
      if (level === 'err') {
        card.classList.add('failed');
        tag.textContent = 'FAIL';
      } else if (percent === 100 && stage === 4) {
        card.classList.add('done');
        tag.textContent = 'DONE';
      } else {
        card.classList.add('running');
        tag.textContent = 'RUN';
      }
    }
  }
}

async function startInstall() {
  const opts = {
    preset: selectedPreset,
    prefix: document.getElementById('inpPrefix').value.trim() || '/usr/local',
    install_daemon: document.getElementById('chkDaemon').checked,
    install_cli: document.getElementById('chkCli').checked,
    install_desktop: true,
    install_optional_drivers: document.getElementById('chkDrivers').checked,
    auto_boot_mount: document.getElementById('chkBoot').checked,
    forensic_default: document.getElementById('chkForensic').checked
  };
  try {
    const res = await invokeCmd('run_installation', { opts });
    document.getElementById('resProfile').textContent = (res.profile || 'normal').toUpperCase();
    document.getElementById('resInit').textContent = res.init_system || 'systemd';
    document.getElementById('resDaemon').textContent = res.daemon_running ? 'Active (root)' : 'Installed';
    document.getElementById('resEngines').textContent = `${res.fuse3 ? 'FUSE3' : '-'} / ${res.ntfs ? 'NTFS' : '-'} / ${res.crypto ? 'Crypto' : '-'}`;
    setStep(4);
  } catch (e) {
    appendLog('err', String(e));
    document.getElementById('installStatusLine').textContent = 'Installation failed: ' + String(e);
    const btnNext = document.getElementById('btnNext');
    btnNext.disabled = false;
    btnNext.textContent = 'Close';
    btnNext.onclick = () => invokeCmd('window_close');
  }
}

window.addEventListener('DOMContentLoaded', async () => {
  if (window.__TAURI__?.event?.listen) {
    window.__TAURI__.event.listen('setup-progress', (ev) => {
      const p = ev.payload || {};
      updateStage(p.stage || 1, p.percent || 0, p.level || 'info');
      document.getElementById('installStatusLine').textContent = p.line || '';
      appendLog(p.level || 'info', p.line || '');
    });
  }
  const pf = await invokeCmd('get_preflight');
  document.getElementById('pfArch').textContent = pf.arch || 'x86_64';
  document.getElementById('pfDistro').textContent = pf.distro_name || 'Linux';
  document.getElementById('pfPkg').textContent = pf.pkg_manager || 'Linux';
  document.getElementById('pfInit').textContent = pf.init_system || 'systemd';
  document.getElementById('pfKernel').textContent = pf.kernel || 'Linux';
  document.getElementById('pfFuse').textContent = pf.fuse3_ready ? 'Active' : 'Will Install';
  document.getElementById('pfPolkit').textContent = pf.is_root ? 'Root' : (pf.pkexec_available ? 'pkexec Ready' : 'sudo Required');
});
