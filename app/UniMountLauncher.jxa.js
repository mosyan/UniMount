ObjC.import('Cocoa');
ObjC.import('WebKit');
ObjC.import('stdlib');

function resolveProjectRoot() {
  const fm = $.NSFileManager.defaultManager;
  // 1. Check if running inside bundled UniMount.app/Contents/Resources
  try {
    const bundle = $.NSBundle.mainBundle;
    const res = ObjC.unwrap(bundle.resourcePath);
    if (res && fm.fileExistsAtPath($(res + '/app/ui/index.html'))) {
      return res;
    }
  } catch (e) {}

  // 2. Check /Applications/UniMount.app/Contents/Resources
  const appRes = '/Applications/UniMount.app/Contents/Resources';
  if (fm.fileExistsAtPath($(appRes + '/app/ui/index.html'))) {
    return appRes;
  }

  // 3. Fallback to developer workspace
  return '/Users/mosyans/Sites/UniMount';
}

const PROJECT_ROOT = resolveProjectRoot();
const DAEMON_SCRIPT = PROJECT_ROOT + '/daemon/unimountd.rb';
const UI_HTML_PATH = PROJECT_ROOT + '/app/ui/index.html';
const LIVE_STATE_JS = '/tmp/unimount_live_state.js';
const CMD_TMP_FILE = '/tmp/unimount_ui_cmd.json';

let syncInFlight = false;
const pendingTasks = [];

function runAsyncShell(cmd, onDone) {
  try {
    const task = $.NSTask.alloc.init;
    task.setLaunchPath($('/bin/sh'));
    task.setArguments($(['-c', cmd]));
    task.setStandardOutput($.NSFileHandle.fileHandleWithNullDevice);
    task.setStandardError($.NSFileHandle.fileHandleWithNullDevice);
    task.launch;
    if (onDone) {
      pendingTasks.push({ task: task, onDone: onDone });
    }
  } catch (e) {
    if (onDone) onDone(-1);
  }
}

function syncStateFromDaemonOrLocal(onDone) {
  if (syncInFlight) {
    if (onDone) onDone();
    return;
  }
  syncInFlight = true;
  const cmd = "TOK=\"$(cat /tmp/unimount_api.token 2>/dev/null)\"; /usr/bin/curl -sf --max-time 15 -X POST http://127.0.0.1:19845/api -H 'Content-Type: application/json' -H \"X-UniMount-Token: $TOK\" -d '{\"action\":\"status\"}' >/dev/null 2>&1 || /usr/bin/ruby '" + DAEMON_SCRIPT + "' write-state >/dev/null 2>&1";
  runAsyncShell(cmd, function() {
    syncInFlight = false;
    if (onDone) onDone();
  });
}

function sendCmdToDaemonOrLocal(cmdFile, onDone) {
  const cmd = "TOK=\"$(cat /tmp/unimount_api.token 2>/dev/null)\"; /usr/bin/curl -sf --max-time 30 -X POST http://127.0.0.1:19845/api -H 'Content-Type: application/json' -H \"X-UniMount-Token: $TOK\" --data-binary @'" + cmdFile + "' >/dev/null 2>&1 || /usr/bin/ruby '" + DAEMON_SCRIPT + "' exec-file '" + cmdFile + "' >/dev/null 2>&1";
  runAsyncShell(cmd, onDone);
}

const app = $.NSApplication.sharedApplication;
app.setActivationPolicy($.NSApplicationActivationPolicyRegular);

// Dynamic Theme-Aware Dock Icon (Default Light, Dark if OS Host Theme is Dark)
let lastKnownTheme = '';
function updateDockIconForTheme() {
  try {
    const style = $.NSUserDefaults.standardUserDefaults.stringForKey($('AppleInterfaceStyle'));
    const isDark = !style.isNil() && ObjC.unwrap(style) === 'Dark';
    const currentTheme = isDark ? 'dark' : 'light';
    if (currentTheme === lastKnownTheme) return;
    lastKnownTheme = currentTheme;

    const iconName = isDark ? 'AppIcon_dark.icns' : 'AppIcon_light.icns';
    const iconPath = PROJECT_ROOT + '/app/resources/' + iconName;
    const iconImg = $.NSImage.alloc.initWithContentsOfFile($(iconPath));
    if (iconImg) {
      app.setApplicationIconImage(iconImg);
    }
  } catch(e) {}
}

updateDockIconForTheme();

const frame = $.NSMakeRect(0, 0, 1180, 760);
const styleMask = $.NSWindowStyleMaskTitled |
                  $.NSWindowStyleMaskClosable |
                  $.NSWindowStyleMaskMiniaturizable |
                  $.NSWindowStyleMaskResizable |
                  $.NSWindowStyleMaskFullSizeContentView;

const mainWindow = $.NSWindow.alloc.initWithContentRectStyleMaskBackingDefer(
  frame,
  styleMask,
  $.NSBackingStoreBuffered,
  false
);
mainWindow.setTitle($('UniMount by Mosyans'));
mainWindow.setTitlebarAppearsTransparent(true);
mainWindow.setTitleVisibility($.NSWindowTitleHidden);
mainWindow.setMinSize($.NSMakeSize(960, 620));
mainWindow.setMovableByWindowBackground(true);
mainWindow.setBackgroundColor($.NSColor.colorWithRedGreenBlueAlpha(0.071, 0.078, 0.098, 1.0));
mainWindow.center;
mainWindow.setReleasedWhenClosed(false);

const webConfig = $.WKWebViewConfiguration.alloc.init;
const webView = $.WKWebView.alloc.initWithFrameConfiguration(frame, webConfig);
webView.setAutoresizingMask($.NSViewWidthSizable | $.NSViewHeightSizable);

const fileURL = $.NSURL.fileURLWithPath($(UI_HTML_PATH));
const dirURL = $.NSURL.fileURLWithPath($(PROJECT_ROOT));
webView.loadFileURLAllowingReadAccessToURL(fileURL, dirURL);

mainWindow.setContentView(webView);

// Kick off initial non-blocking state sync after window displays immediately
syncStateFromDaemonOrLocal(function() {
  webView.evaluateJavaScriptCompletionHandler($('if (typeof refreshStatus === "function") refreshStatus();'), null);
});

let tickCounter = 0;
let busyExecuting = false;

ObjC.registerSubclass({
  name: 'UniMountAppDelegate',
  superclass: 'NSObject',
  methods: {
    'pollBridgeTimer:': {
      types: ['void', ['id']],
      implementation: function(timer) {
        for (let i = pendingTasks.length - 1; i >= 0; i--) {
          const item = pendingTasks[i];
          if (!item.task.isRunning) {
            const st = item.task.terminationStatus;
            const cb = item.onDone;
            pendingTasks.splice(i, 1);
            try { if (cb) cb(st); } catch (e) {}
          }
        }
        if (!busyExecuting) {
          const currentTitle = ObjC.unwrap(webView.title) || '';
          if (currentTitle.indexOf('OPEN_URL:') === 0) {
            const targetUrl = currentTitle.substring(9);
            webView.evaluateJavaScriptCompletionHandler($("document.title = 'UniMount by Mosyans';"), null);
            try {
              $.NSWorkspace.sharedWorkspace.openURL($.NSURL.URLWithString($(targetUrl)));
            } catch (e) {}
            return;
          }
          if (currentTitle === 'PICK_IMAGE_FILE') {
            webView.evaluateJavaScriptCompletionHandler($("document.title = 'UniMount by Mosyans';"), null);
            const pickTmp = '/tmp/unimount_picked_file.txt';
            const pickCmd = "rm -f '" + pickTmp + "' && /usr/bin/osascript -e 'activate' -e 'try' -e 'POSIX path of (choose file with prompt \"Select Disk Image or Archive — UniMount\")' -e 'end try' > '" + pickTmp + "' 2>/dev/null";
            runAsyncShell(pickCmd, function() {
              try {
                const picked = $.NSString.stringWithContentsOfFileEncodingError($(pickTmp), $.NSUTF8StringEncoding, null);
                if (picked && !picked.isNil()) {
                  const cleanPath = ObjC.unwrap(picked).trim();
                  if (cleanPath.length > 0) {
                    const jsCall = 'if (typeof onImageFileSelected === "function") onImageFileSelected(' + JSON.stringify(cleanPath) + ');';
                    webView.evaluateJavaScriptCompletionHandler($(jsCall), null);
                  }
                }
              } catch (e) {}
              mainWindow.makeKeyAndOrderFront(null);
              app.activateIgnoringOtherApps(true);
            });
            return;
          }
          if (currentTitle.indexOf('CMD:') === 0) {
            busyExecuting = true;
            const cmdJson = currentTitle.substring(4);
            webView.evaluateJavaScriptCompletionHandler($("document.title = 'UniMount by Mosyans';"), null);

            let flattened = cmdJson;
            try {
              const parsed = JSON.parse(cmdJson);
              const merged = Object.assign({}, parsed.payload || {}, {
                id: parsed.payload && parsed.payload.id ? parsed.payload.id : parsed.id,
                req_id: parsed.id,
                action: parsed.action,
                payload: parsed.payload || {}
              });
              flattened = JSON.stringify(merged);
            } catch (e) {}

            const nsStr = $(flattened);
            nsStr.writeToFileAtomicallyEncodingError($(CMD_TMP_FILE), true, $.NSUTF8StringEncoding, null);
            sendCmdToDaemonOrLocal(CMD_TMP_FILE, function() {
              syncStateFromDaemonOrLocal(function() {
                webView.evaluateJavaScriptCompletionHandler($('refreshStatus();'), null);
                busyExecuting = false;
              });
            });
            return;
          }
        }

        tickCounter++;
        if (tickCounter % 20 === 0) {
          updateDockIconForTheme();
        }
        if (tickCounter % 60 === 0 && !busyExecuting && mainWindow.isVisible) {
          syncStateFromDaemonOrLocal(function() {
            webView.evaluateJavaScriptCompletionHandler($('refreshStatus();'), null);
          });
        }
      }
    },
    'showDashboard:': {
      types: ['void', ['id']],
      implementation: function(sender) {
        mainWindow.makeKeyAndOrderFront(null);
        app.activateIgnoringOtherApps(true);
        syncStateFromDaemonOrLocal(function() {
          webView.evaluateJavaScriptCompletionHandler($('refreshStatus();'), null);
        });
      }
    },
    'mountAllAction:': {
      types: ['void', ['id']],
      implementation: function(sender) {
        mainWindow.makeKeyAndOrderFront(null);
        runAsyncShell("TOK=\"$(cat /tmp/unimount_api.token 2>/dev/null)\"; /usr/bin/curl -sf --max-time 30 -X POST http://127.0.0.1:19845/api -H 'Content-Type: application/json' -H \"X-UniMount-Token: $TOK\" -d '{\"action\":\"mount_all\"}' >/dev/null 2>&1 || /usr/bin/ruby '" + DAEMON_SCRIPT + "' mount-all >/dev/null 2>&1", function() {
          syncStateFromDaemonOrLocal(function() {
            webView.evaluateJavaScriptCompletionHandler($('refreshStatus();'), null);
          });
        });
      }
    },
    'unmountAllAction:': {
      types: ['void', ['id']],
      implementation: function(sender) {
        runAsyncShell("TOK=\"$(cat /tmp/unimount_api.token 2>/dev/null)\"; /usr/bin/curl -sf --max-time 30 -X POST http://127.0.0.1:19845/api -H 'Content-Type: application/json' -H \"X-UniMount-Token: $TOK\" -d '{\"action\":\"unmount_all\"}' >/dev/null 2>&1 || /usr/bin/ruby '" + DAEMON_SCRIPT + "' unmount-all >/dev/null 2>&1", function() {
          syncStateFromDaemonOrLocal(function() {
            webView.evaluateJavaScriptCompletionHandler($('refreshStatus();'), null);
          });
        });
      }
    },
    'refreshAction:': {
      types: ['void', ['id']],
      implementation: function(sender) {
        syncStateFromDaemonOrLocal(function() {
          webView.evaluateJavaScriptCompletionHandler($('refreshStatus();'), null);
        });
      }
    },
    'openVolumesAction:': {
      types: ['void', ['id']],
      implementation: function(sender) {
        runAsyncShell('/usr/bin/open /Volumes');
      }
    },
    'showDisksTab:': {
      types: ['void', ['id']],
      implementation: function(sender) {
        mainWindow.makeKeyAndOrderFront(null);
        app.activateIgnoringOtherApps(true);
        webView.evaluateJavaScriptCompletionHandler($("switchTab('disks');"), null);
      }
    },
    'showImagesTab:': {
      types: ['void', ['id']],
      implementation: function(sender) {
        mainWindow.makeKeyAndOrderFront(null);
        app.activateIgnoringOtherApps(true);
        webView.evaluateJavaScriptCompletionHandler($("switchTab('images');"), null);
      }
    },
    'showRulesTab:': {
      types: ['void', ['id']],
      implementation: function(sender) {
        mainWindow.makeKeyAndOrderFront(null);
        app.activateIgnoringOtherApps(true);
        webView.evaluateJavaScriptCompletionHandler($("switchTab('rules');"), null);
      }
    },
    'showEnginesTab:': {
      types: ['void', ['id']],
      implementation: function(sender) {
        mainWindow.makeKeyAndOrderFront(null);
        app.activateIgnoringOtherApps(true);
        webView.evaluateJavaScriptCompletionHandler($("switchTab('engines');"), null);
      }
    },
    'showLogsTab:': {
      types: ['void', ['id']],
      implementation: function(sender) {
        mainWindow.makeKeyAndOrderFront(null);
        app.activateIgnoringOtherApps(true);
        webView.evaluateJavaScriptCompletionHandler($("switchTab('guard');"), null);
      }
    },
    'showAboutAction:': {
      types: ['void', ['id']],
      implementation: function(sender) {
        mainWindow.makeKeyAndOrderFront(null);
        app.activateIgnoringOtherApps(true);
        webView.evaluateJavaScriptCompletionHandler($('if (typeof openAboutModal === "function") openAboutModal();'), null);
      }
    },
    'menuNeedsUpdate:': {
      types: ['void', ['id']],
      implementation: function(menu) {
        if (typeof rebuildStatusMenu === 'function') rebuildStatusMenu();
      }
    },
    'setProfileNormal:': {
      types: ['void', ['id']],
      implementation: function(sender) { setMountProfileFromTray('normal'); }
    },
    'setProfileForensic:': {
      types: ['void', ['id']],
      implementation: function(sender) { setMountProfileFromTray('forensic'); }
    },
    'setProfileMinimalist:': {
      types: ['void', ['id']],
      implementation: function(sender) { setMountProfileFromTray('minimalist'); }
    },
    'mountRecentImageAction:': {
      types: ['void', ['id']],
      implementation: function(sender) {
        const pathObj = sender.representedObject;
        if (!pathObj || pathObj.isNil()) return;
        const fp = ObjC.unwrap(pathObj);
        const payload = JSON.stringify({ action: 'mount_image', file_path: fp, mode: 'ro' });
        const escaped = payload.replace(/'/g, "'\\''");
        runAsyncShell("TOK=\"$(cat /tmp/unimount_api.token 2>/dev/null)\"; /usr/bin/curl -sf --max-time 60 -X POST http://127.0.0.1:19845/api -H 'Content-Type: application/json' -H \"X-UniMount-Token: $TOK\" -d '" + escaped + "' >/dev/null 2>&1", function() {
          syncStateFromDaemonOrLocal(function() {
            webView.evaluateJavaScriptCompletionHandler($('refreshStatus();'), null);
          });
        });
      }
    },
    'clearRecentImagesAction:': {
      types: ['void', ['id']],
      implementation: function(sender) {
        runAsyncShell("TOK=\"$(cat /tmp/unimount_api.token 2>/dev/null)\"; /usr/bin/curl -sf --max-time 10 -X POST http://127.0.0.1:19845/api -H 'Content-Type: application/json' -H \"X-UniMount-Token: $TOK\" -d '{\"action\":\"clear_recent_images\"}' >/dev/null 2>&1", function() {
          syncStateFromDaemonOrLocal(function() {
            webView.evaluateJavaScriptCompletionHandler($('refreshStatus();'), null);
          });
        });
      }
    },
    'exportDebugBundleAction:': {
      types: ['void', ['id']],
      implementation: function(sender) {
        runAsyncShell("TOK=\"$(cat /tmp/unimount_api.token 2>/dev/null)\"; /usr/bin/curl -sf --max-time 30 -X POST http://127.0.0.1:19845/api -H 'Content-Type: application/json' -H \"X-UniMount-Token: $TOK\" -d '{\"action\":\"export_debug_bundle\"}' | /usr/bin/python3 -c \"import sys,json,subprocess; d=json.load(sys.stdin); p=d.get('zip_path',''); p and subprocess.run(['/usr/bin/open','-R',p])\" >/dev/null 2>&1", function() {
          syncStateFromDaemonOrLocal(function() {
            webView.evaluateJavaScriptCompletionHandler($('refreshStatus();'), null);
          });
        });
      }
    },
    'quitAppAction:': {
      types: ['void', ['id']],
      implementation: function(sender) {
        app.terminate(null);
      }
    },
    'windowShouldClose:': {
      types: ['bool', ['id']],
      implementation: function(win) {
        win.orderOut(null);
        return false;
      }
    },
    'applicationShouldHandleReopen:hasVisibleWindows:': {
      types: ['bool', ['id', 'bool']],
      implementation: function(theApp, flag) {
        mainWindow.makeKeyAndOrderFront(null);
        theApp.activateIgnoringOtherApps(true);
        syncStateFromDaemonOrLocal(function() {
          webView.evaluateJavaScriptCompletionHandler($('refreshStatus();'), null);
        });
        return true;
      }
    },
    'application:openFile:': {
      types: ['bool', ['id', 'id']],
      implementation: function(theApp, filename) {
        const pathStr = ObjC.unwrap(filename);
        mainWindow.makeKeyAndOrderFront(null);
        theApp.activateIgnoringOtherApps(true);
        const js = 'if (typeof switchTab === "function") switchTab("images"); if (typeof onImageFileSelected === "function") { onImageFileSelected(' + JSON.stringify(pathStr) + '); mountSelectedImage(); }';
        webView.evaluateJavaScriptCompletionHandler($(js), null);
        return true;
      }
    },
    'application:openFiles:': {
      types: ['void', ['id', 'id']],
      implementation: function(theApp, filenames) {
        try {
          if (filenames && filenames.count > 0) {
            const pathStr = ObjC.unwrap(filenames.objectAtIndex(0));
            mainWindow.makeKeyAndOrderFront(null);
            theApp.activateIgnoringOtherApps(true);
            const js = 'if (typeof switchTab === "function") switchTab("images"); if (typeof onImageFileSelected === "function") { onImageFileSelected(' + JSON.stringify(pathStr) + '); mountSelectedImage(); }';
            webView.evaluateJavaScriptCompletionHandler($(js), null);
          }
        } catch (e) {}
        theApp.replyToOpenOrPrint($.NSApplicationDelegateReplySuccess);
      }
    },
    'applicationWillTerminate:': {
      types: ['void', ['id']],
      implementation: function(notification) {
        $.system('/bin/sync');
      }
    }
  }
});

const delegate = $.UniMountAppDelegate.alloc.init;
app.setDelegate(delegate);
mainWindow.setDelegate(delegate);

// Setup Professional macOS System Menu Bar
function setupApplicationMenuBar() {
  const mainMenu = $.NSMenu.alloc.init;

  // 1. UniMount App Menu
  const appMenuItem = $.NSMenuItem.alloc.init;
  const appMenu = $.NSMenu.alloc.initWithTitle($('UniMount'));
  
  const aboutItem = $.NSMenuItem.alloc.initWithTitleActionKeyEquivalent($('About UniMount'), 'showAboutAction:', '');
  aboutItem.setTarget(delegate);
  appMenu.addItem(aboutItem);
  appMenu.addItem($.NSMenuItem.separatorItem);

  const hideItem = $.NSMenuItem.alloc.initWithTitleActionKeyEquivalent($('Hide UniMount'), 'hide:', 'h');
  appMenu.addItem(hideItem);
  const hideOthersItem = $.NSMenuItem.alloc.initWithTitleActionKeyEquivalent($('Hide Others'), 'hideOtherApplications:', '');
  appMenu.addItem(hideOthersItem);
  const showAllItem = $.NSMenuItem.alloc.initWithTitleActionKeyEquivalent($('Show All'), 'unhideAllApplications:', '');
  appMenu.addItem(showAllItem);
  appMenu.addItem($.NSMenuItem.separatorItem);

  const quitItem = $.NSMenuItem.alloc.initWithTitleActionKeyEquivalent($('Quit UniMount'), 'quitAppAction:', 'q');
  quitItem.setTarget(delegate);
  appMenu.addItem(quitItem);

  appMenuItem.setSubmenu(appMenu);
  mainMenu.addItem(appMenuItem);

  // 2. File Menu
  const fileMenuItem = $.NSMenuItem.alloc.init;
  const fileMenu = $.NSMenu.alloc.initWithTitle($('File'));
  
  const refreshItem = $.NSMenuItem.alloc.initWithTitleActionKeyEquivalent($('Refresh Disks & Mount Status'), 'refreshAction:', 'r');
  refreshItem.setTarget(delegate);
  fileMenu.addItem(refreshItem);
  fileMenu.addItem($.NSMenuItem.separatorItem);

  const mountItem = $.NSMenuItem.alloc.initWithTitleActionKeyEquivalent($('Mount All Partitions (Read-Write)'), 'mountAllAction:', 'm');
  mountItem.setTarget(delegate);
  fileMenu.addItem(mountItem);

  const unmountItem = $.NSMenuItem.alloc.initWithTitleActionKeyEquivalent($('Safe Unmount All (Sync & Flush)'), 'unmountAllAction:', 'u');
  unmountItem.setTarget(delegate);
  fileMenu.addItem(unmountItem);
  fileMenu.addItem($.NSMenuItem.separatorItem);

  const openVolItem = $.NSMenuItem.alloc.initWithTitleActionKeyEquivalent($('Open /Volumes in Finder'), 'openVolumesAction:', 'o');
  openVolItem.setTarget(delegate);
  fileMenu.addItem(openVolItem);
  fileMenu.addItem($.NSMenuItem.separatorItem);

  const closeWinItem = $.NSMenuItem.alloc.initWithTitleActionKeyEquivalent($('Close Window'), 'performClose:', 'w');
  fileMenu.addItem(closeWinItem);

  fileMenuItem.setSubmenu(fileMenu);
  mainMenu.addItem(fileMenuItem);

  // 3. View Menu (Quick Jump to Tabs)
  const viewMenuItem = $.NSMenuItem.alloc.init;
  const viewMenu = $.NSMenu.alloc.initWithTitle($('View'));

  const viewDisks = $.NSMenuItem.alloc.initWithTitleActionKeyEquivalent($('Disks & Partitions'), 'showDisksTab:', '1');
  viewDisks.setTarget(delegate);
  viewMenu.addItem(viewDisks);

  const viewImages = $.NSMenuItem.alloc.initWithTitleActionKeyEquivalent($('Images & Archives'), 'showImagesTab:', '2');
  viewImages.setTarget(delegate);
  viewMenu.addItem(viewImages);

  const viewRules = $.NSMenuItem.alloc.initWithTitleActionKeyEquivalent($('Auto-Mount & Rules'), 'showRulesTab:', '3');
  viewRules.setTarget(delegate);
  viewMenu.addItem(viewRules);

  const viewEngines = $.NSMenuItem.alloc.initWithTitleActionKeyEquivalent($('Multi-Engine & Drivers'), 'showEnginesTab:', '4');
  viewEngines.setTarget(delegate);
  viewMenu.addItem(viewEngines);

  const viewLogs = $.NSMenuItem.alloc.initWithTitleActionKeyEquivalent($('Shutdown Guard & Logs'), 'showLogsTab:', '5');
  viewLogs.setTarget(delegate);
  viewMenu.addItem(viewLogs);

  viewMenuItem.setSubmenu(viewMenu);
  mainMenu.addItem(viewMenuItem);

  // 4. Window Menu
  const winMenuItem = $.NSMenuItem.alloc.init;
  const winMenu = $.NSMenu.alloc.initWithTitle($('Window'));
  winMenu.addItem($.NSMenuItem.alloc.initWithTitleActionKeyEquivalent($('Minimize'), 'performMiniaturize:', 'm'));
  winMenu.addItem($.NSMenuItem.alloc.initWithTitleActionKeyEquivalent($('Zoom'), 'performZoom:', ''));
  winMenu.addItem($.NSMenuItem.separatorItem);
  winMenu.addItem($.NSMenuItem.alloc.initWithTitleActionKeyEquivalent($('Bring All to Front'), 'arrangeInFront:', ''));
  winMenuItem.setSubmenu(winMenu);
  mainMenu.addItem(winMenuItem);

  app.setMainMenu(mainMenu);
}

setupApplicationMenuBar();

$.NSTimer.scheduledTimerWithTimeIntervalTargetSelectorUserInfoRepeats(
  0.25,
  delegate,
  'pollBridgeTimer:',
  null,
  true
);

const statusBar = $.NSStatusBar.systemStatusBar;
const statusItem = statusBar.statusItemWithLength($.NSVariableStatusItemLength);
statusItem.button.setTitle($('💿 UniMount'));

const statusMenu = $.NSMenu.alloc.initWithTitle($('UniMount by Mosyans'));
statusMenu.setDelegate(delegate);

function readLatestStateForTray() {
  try {
    const fm = $.NSFileManager.defaultManager;
    const statePath = fm.fileExistsAtPath($(LIVE_STATE_JS)) ? LIVE_STATE_JS : (PROJECT_ROOT + '/app/ui/live_state.js');
    const raw = $.NSString.stringWithContentsOfFileEncodingError($(statePath), $.NSUTF8StringEncoding, null);
    if (!raw || raw.isNil()) return {};
    const rawStr = ObjC.unwrap(raw).trim();
    const str = rawStr
      .replace(/^window\.__UNIMOUNT_RECEIVE_STATE__\s*\(/, '')
      .replace(/\)\s*;?\s*$/, '')
      .replace(/^window\.__UNIMOUNT_LIVE_STATE__\s*=\s*/, '')
      .replace(/;\s*$/, '');
    return JSON.parse(str) || {};
  } catch (e) {
    return {};
  }
}

function setMountProfileFromTray(profile) {
  const payload = JSON.stringify({ action: 'set_mount_profile', profile: profile });
  runAsyncShell("TOK=\"$(cat /tmp/unimount_api.token 2>/dev/null)\"; /usr/bin/curl -sf --max-time 15 -X POST http://127.0.0.1:19845/api -H 'Content-Type: application/json' -H \"X-UniMount-Token: $TOK\" -d '" + payload + "' >/dev/null 2>&1", function() {
    syncStateFromDaemonOrLocal(function() {
      webView.evaluateJavaScriptCompletionHandler($('refreshStatus();'), null);
    });
  });
}

function addMenuItemTo(menu, title, actionName, keyEq, repObj, checked) {
  const item = $.NSMenuItem.alloc.initWithTitleActionKeyEquivalent(
    $(title),
    actionName,
    $(keyEq || '')
  );
  if (actionName) item.setTarget(delegate);
  if (repObj !== undefined && repObj !== null) item.setRepresentedObject($(repObj));
  if (checked) item.setState($.NSControlStateValueOn);
  menu.addItem(item);
  return item;
}

function rebuildStatusMenu() {
  while (Number(statusMenu.numberOfItems) > 0) {
    statusMenu.removeItemAtIndex(0);
  }
  const st = readLatestStateForTray();
  const activeProfile = st.mount_profile || (st.config && st.config.global_settings && st.config.global_settings.mount_profile) || 'normal';
  const recents = Array.isArray(st.recent_images) ? st.recent_images : [];

  const profBadge = activeProfile === 'forensic' ? ' [🛡 Forensic]' : (activeProfile === 'minimalist' ? ' [🧹 Minimalist]' : '');
  statusItem.button.setTitle($('💿 UniMount' + profBadge));

  addMenuItemTo(statusMenu, '🖥️ Buka Control Center (UniMount)', 'showDashboard:', 'u');
  statusMenu.addItem($.NSMenuItem.separatorItem);

  // Mount Profiles Submenu
  const profRoot = $.NSMenuItem.alloc.initWithTitleActionKeyEquivalent($('⚡ Mount Profiles'), null, $(''));
  const profSub = $.NSMenu.alloc.initWithTitle($('Mount Profiles'));
  addMenuItemTo(profSub, '🟢 Normal Mode (Auto-Mount RW)', 'setProfileNormal:', '', null, activeProfile === 'normal');
  addMenuItemTo(profSub, '🛡 Forensic / Safe Mode (Strict R/O)', 'setProfileForensic:', '', null, activeProfile === 'forensic');
  addMenuItemTo(profSub, '🧹 Minimalist Mode (Hide EFI/MSR/Recovery)', 'setProfileMinimalist:', '', null, activeProfile === 'minimalist');
  profRoot.setSubmenu(profSub);
  statusMenu.addItem(profRoot);

  // Recent & Pinned Images Submenu
  const recRoot = $.NSMenuItem.alloc.initWithTitleActionKeyEquivalent($('📌 Recent & Pinned Images (' + recents.length + ')'), null, $(''));
  const recSub = $.NSMenu.alloc.initWithTitle($('Recent & Pinned Images'));
  if (recents.length === 0) {
    const emptyItem = $.NSMenuItem.alloc.initWithTitleActionKeyEquivalent($('Belum ada image yang di-mount'), null, $(''));
    emptyItem.setEnabled(false);
    recSub.addItem(emptyItem);
  } else {
    recents.slice(0, 10).forEach(function(img) {
      const prefix = img.pinned ? '📌 ' : '💿 ';
      addMenuItemTo(recSub, prefix + img.file_name + ' [' + (img.format || 'IMG') + ']', 'mountRecentImageAction:', '', img.file_path, false);
    });
    recSub.addItem($.NSMenuItem.separatorItem);
    addMenuItemTo(recSub, '🧹 Bersihkan Unpinned Recent', 'clearRecentImagesAction:', '');
  }
  recRoot.setSubmenu(recSub);
  statusMenu.addItem(recRoot);

  statusMenu.addItem($.NSMenuItem.separatorItem);
  addMenuItemTo(statusMenu, '▶ Mount All Partitions (Read-Write)', 'mountAllAction:', '');
  addMenuItemTo(statusMenu, '⏹ Safe Unmount All (Sync & Flush)', 'unmountAllAction:', '');
  addMenuItemTo(statusMenu, '📂 Buka Folder /Volumes di Finder', 'openVolumesAction:', '');
  statusMenu.addItem($.NSMenuItem.separatorItem);
  addMenuItemTo(statusMenu, '📦 Export Debug Bundle (.zip)', 'exportDebugBundleAction:', '');
  addMenuItemTo(statusMenu, 'ℹ️ About UniMount by Mosyans', 'showAboutAction:', '');
  addMenuItemTo(statusMenu, 'Keluar UI (Daemon Tetap Jaga Disk)', 'quitAppAction:', 'q');
}

rebuildStatusMenu();

statusItem.setMenu(statusMenu);

mainWindow.makeKeyAndOrderFront(null);
app.activateIgnoringOtherApps(true);
app.run;
