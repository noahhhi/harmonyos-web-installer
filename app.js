/**
 * Browser DOM Controller for On-Device Wireless Pairing & Signing Console (app.html).
 * Runs seamlessly in Live Mode (http://127.0.0.1:41761/) and Demo Mode (?demo=1).
 */

import { createVault } from './vault.js';
import { loadSigner } from './signer_loader.js';
import { initInfoPopovers, initThemeSelector } from './info_popover.js';
import {
  InstallerController,
  createDemoHapFile,
  createDemoTransport,
  createLiveTransport,
  isValidHuaweiLoginUrl,
} from './state_machine.js';

const AUTH_CHANNEL_NAME = 'sb-installer-auth-v1';
const PENDING_AUTH_KEY = 'sb_pending_auth_state_id';
const POLL_MS = 700;

function byId(id) {
  return document.getElementById(id);
}

function formatBytes(bytes) {
  const n = Number(bytes);
  if (!Number.isFinite(n) || n <= 0) return '0 B';
  if (n < 1024) return `${Math.round(n)} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
}

function formatPairCode(code) {
  const clean = String(code || '').trim();
  if (clean.length === 6) {
    return `${clean.slice(0, 3)} ${clean.slice(3)}`;
  }
  return clean || '--- ---';
}

function setStatus(el, text, tone = '') {
  if (!el) return;
  el.textContent = text;
  el.className = tone ? `status-text is-${tone}` : 'status-text';
}

function getSelectedAuthSite() {
  const checked = document.querySelector('input[name="auth-site"]:checked');
  return checked && checked.value === 'global' ? 'global' : 'cn';
}

async function bootstrapApp() {
  if (typeof document === 'undefined') return;

  initThemeSelector(document);
  initInfoPopovers(document);

  const params = new URLSearchParams(location.search);
  const isDemo = params.get('demo') === '1' || location.protocol === 'file:';

  const dom = {
    demoBanner: byId('demo-banner'),
    btnDemoReset: byId('btn-demo-reset'),
    btnDemoReloadVault: byId('btn-demo-reload-vault'),
    bridgeStatusText: byId('bridge-status-text'),
    noticeBanner: byId('notice-banner'),
    noticeBox: byId('notice-box'),
    noticeText: byId('notice-text'),
    btnNoticeClose: byId('btn-notice-close'),
    overallStageChip: byId('overall-stage-chip'),

    navBtns: {
      pair: byId('nav-step-pair'),
      hdc: byId('nav-step-hdc'),
      auth: byId('nav-step-auth'),
      install: byId('nav-step-install'),
    },
    navDescs: {
      pair: byId('nav-desc-pair'),
      hdc: byId('nav-desc-hdc'),
      auth: byId('nav-desc-auth'),
      install: byId('nav-desc-install'),
    },

    sidebarDeviceCard: byId('sidebar-device-card'),
    sideDevModel: byId('side-dev-model'),
    sideDevOs: byId('side-dev-os'),
    sideDevAbi: byId('side-dev-abi'),
    sideDevUdid: byId('side-dev-udid'),

    vaultPersistState: byId('vault-persist-state'),
    vaultModeStatus: byId('vault-mode-status'),
    vaultKeysStatus: byId('vault-keys-status'),
    vaultAuthCertStatus: byId('vault-auth-cert-status'),
    vaultCachePersistStatus: byId('vault-cache-persist-status'),
    vaultPassphraseForm: byId('vault-passphrase-form'),
    vaultPassphraseLabel: byId('vault-passphrase-label'),
    vaultPassphraseInput: byId('vault-passphrase-input'),
    vaultPassphraseError: byId('vault-passphrase-error'),
    btnVaultUnlock: byId('btn-vault-unlock'),
    btnVaultLock: byId('btn-vault-lock'),
    btnVaultLogout: byId('btn-vault-logout'),
    btnVaultWipeOpen: byId('btn-vault-wipe-open'),
    vaultWipeConfirm: byId('vault-wipe-confirm'),
    chkWipeRemoteCert: byId('chk-wipe-remote-cert'),
    btnVaultWipeConfirm: byId('btn-vault-wipe-confirm'),
    btnVaultWipeCancel: byId('btn-vault-wipe-cancel'),

    panels: {
      pair: byId('panel-pair'),
      hdc: byId('panel-hdc'),
      auth: byId('panel-auth'),
      install: byId('panel-install'),
    },

    // Step 1
    pairStatusText: byId('pair-status-text'),
    pairCodeValue: byId('pair-code-value'),
    pairCodeHint: byId('pair-code-hint'),
    pairError: byId('pair-error'),
    btnPairRequest: byId('btn-pair-request'),
    btnDemoPairApprove: byId('btn-demo-pair-approve'),
    btnPairNext: byId('btn-pair-next'),

    // Step 2
    hdcStatusText: byId('hdc-status-text'),
    hdcForm: byId('hdc-form'),
    hdcTargetInput: byId('hdc-target-input'),
    hdcError: byId('hdc-error'),
    btnHdcConnect: byId('btn-hdc-connect'),
    btnDemoHdcTrust: byId('btn-demo-hdc-trust'),
    hdcTrustBox: byId('hdc-trust-box'),
    hdcTrustTitle: byId('hdc-trust-title'),
    hdcTrustDesc: byId('hdc-trust-desc'),
    hdcDeviceCard: byId('hdc-device-card'),
    devModel: byId('dev-model'),
    devOs: byId('dev-os'),
    devAbi: byId('dev-abi'),
    devUdid: byId('dev-udid'),
    btnHdcNext: byId('btn-hdc-next'),
    btnHdcSkipToInstall: byId('btn-hdc-skip-to-install'),

    // Step 3
    authStatusText: byId('auth-status-text'),
    authAuthorizedBox: byId('auth-authorized-box'),
    authReusedBadge: byId('auth-reused-badge'),
    authStorageDesc: byId('auth-storage-desc'),
    authUserMasked: byId('auth-user-masked'),
    authSiteLabel: byId('auth-site-label'),
    btnAuthNext: byId('btn-auth-next'),
    btnAuthRefresh: byId('btn-auth-refresh'),
    btnAuthLogout: byId('btn-auth-logout'),
    authLockedBox: byId('auth-locked-box'),
    authUnlockForm: byId('auth-unlock-form'),
    authUnlockPassphrase: byId('auth-unlock-passphrase'),
    btnAuthForgetLocked: byId('btn-auth-forget-locked'),
    authLoginBox: byId('auth-login-box'),
    chkAuthPersist: byId('chk-auth-persist'),
    authPassphraseWrap: byId('auth-passphrase-wrap'),
    authSavePassphrase: byId('auth-save-passphrase'),
    btnAuthEnablePersist: byId('btn-auth-enable-persist'),
    authPersistHint: byId('auth-persist-hint'),
    authError: byId('auth-error'),
    authReadyHint: byId('auth-ready-hint'),
    btnAuthStart: byId('btn-auth-start'),
    btnAuthSkipOffline: byId('btn-auth-skip-offline'),
    btnOpenHuaweiLogin: byId('btn-open-huawei-login'),
    btnDemoAuthComplete: byId('btn-demo-auth-complete'),

    // Step 4
    installStatusText: byId('install-status-text'),
    dropZone: byId('drop-zone'),
    hapFileInput: byId('hap-file-input'),
    btnPickHap: byId('btn-pick-hap'),
    demoHapPresets: byId('demo-hap-presets'),
    btnDemoHapPlaceholder: byId('btn-demo-hap-placeholder'),
    btnDemoHapThird: byId('btn-demo-hap-third'),
    btnDemoHapMismatch: byId('btn-demo-hap-mismatch'),
    installError: byId('install-error'),
    hapInspectCard: byId('hap-inspect-card'),
    hapAppName: byId('hap-app-name'),
    hapVersionBadge: byId('hap-version-badge'),
    hapAbiBadge: byId('hap-abi-badge'),
    hapFilename: byId('hap-filename'),
    hapBundle: byId('hap-bundle'),
    hapVersion: byId('hap-version'),
    hapExistingVersion: byId('hap-existing-version'),
    hapSize: byId('hap-size'),
    hapAbi: byId('hap-abi'),
    hapBeforeSha: byId('hap-before-sha'),
    hapAcls: byId('hap-acls'),
    signProgressWrap: byId('sign-progress-wrap'),
    signProgressPhase: byId('sign-progress-phase'),
    signProgressPct: byId('sign-progress-pct'),
    signProgressBar: byId('sign-progress-bar'),
    btnSignHap: byId('btn-sign-hap'),
    btnRepickHap: byId('btn-repick-hap'),
    hapSignedCard: byId('hap-signed-card'),
    signedCacheBadge: byId('signed-cache-badge'),
    signedDurationBadge: byId('signed-duration-badge'),
    signedFilename: byId('signed-filename'),
    signedSize: byId('signed-size'),
    signedBeforeSha: byId('signed-before-sha'),
    signedAfterSha: byId('signed-after-sha'),
    btnInstallHap: byId('btn-install-hap'),
    btnResignHap: byId('btn-resign-hap'),
    hapReceiptCard: byId('hap-receipt-card'),
    receiptShaBadge: byId('receipt-sha-badge'),
    receiptBundle: byId('receipt-bundle'),
    receiptVersion: byId('receipt-version'),
    receiptAbility: byId('receipt-ability'),
    receiptLaunchStatus: byId('receipt-launch-status'),
    btnLaunchApp: byId('btn-launch-app'),
    btnInstallAnother: byId('btn-install-another'),
  };

  if (isDemo) {
    dom.demoBanner.hidden = false;
    dom.demoHapPresets.hidden = false;
  } else {
    dom.demoBanner.hidden = true;
    dom.demoHapPresets.hidden = true;
  }

  let pairPollTimer = null;
  let hdcPollTimer = null;
  let authPollTimer = null;
  let controller = null;
  let transport = null;
  let storagePersistLabel = '检测中';
  let authPrepareInFlight = false;

  function stopTimer(name) {
    if (name === 'pair' && pairPollTimer) {
      clearInterval(pairPollTimer);
      pairPollTimer = null;
    }
    if (name === 'hdc' && hdcPollTimer) {
      clearInterval(hdcPollTimer);
      hdcPollTimer = null;
    }
    if (name === 'auth' && authPollTimer) {
      clearInterval(authPollTimer);
      authPollTimer = null;
    }
  }

  function stopAllTimers() {
    stopTimer('pair');
    stopTimer('hdc');
    stopTimer('auth');
  }

  function render(snap) {
    // Bridge health header
    if (snap.health?.ok) {
      dom.bridgeStatusText.textContent = isDemo ? '演练桥接已就绪' : '本机桥接已就绪';
    } else if (snap.health && snap.health.ok === false) {
      dom.bridgeStatusText.textContent = '未检测到本机桥接';
    }

    // Notice banner
    if (snap.notice && snap.notice.message) {
      dom.noticeBanner.hidden = false;
      dom.noticeText.textContent = snap.notice.message;
      dom.noticeBox.className = `notice-box tone-${snap.notice.tone || 'accent'}`;
    } else {
      dom.noticeBanner.hidden = true;
    }

    // Stepper states
    const stepOrder = ['pair', 'hdc', 'auth', 'install'];
    const activeIdx = Math.max(0, stepOrder.indexOf(snap.activeStep));
    dom.overallStageChip.textContent = `${activeIdx + 1} / 4`;

    const doneFlags = {
      pair: snap.pair.status === 'approved',
      hdc: snap.hdc.status === 'connected',
      auth: snap.auth.status === 'authorized',
      install: snap.install.status === 'installed' || snap.install.status === 'launched',
    };

    for (const key of stepOrder) {
      const btn = dom.navBtns[key];
      const panel = dom.panels[key];
      const isActive = snap.activeStep === key;
      const isDone = doneFlags[key];

      if (btn) {
        btn.classList.toggle('is-active', isActive);
        btn.classList.toggle('is-done', isDone);
      }
      if (panel) {
        panel.hidden = !isActive;
      }
    }

    dom.navDescs.pair.textContent =
      snap.pair.status === 'approved' ? '已配对' : '核对 6 位配对码';
    dom.navDescs.hdc.textContent =
      snap.hdc.device ? snap.hdc.device.model : '输入 5 位端口';
    dom.navDescs.auth.textContent =
      snap.auth.status === 'authorized'
        ? '已登录'
        : snap.auth.status === 'locked'
          ? '待口令解锁'
          : '未登录';
    dom.navDescs.install.textContent =
      snap.install.receipt
        ? '已安装'
        : snap.install.hap
          ? snap.install.hap.appName
          : '本地 .hap / 占位包';

    // Sidebar device card
    if (snap.hdc.device) {
      dom.sidebarDeviceCard.hidden = false;
      dom.sideDevModel.textContent = snap.hdc.device.model;
      dom.sideDevOs.textContent = snap.hdc.device.osVersion || '-';
      dom.sideDevAbi.textContent = snap.hdc.device.abiList.join(', ') || '-';
      dom.sideDevUdid.textContent = snap.hdc.device.udidMasked || '-';
    } else {
      dom.sidebarDeviceCard.hidden = true;
    }

    // Vault summary
    const v = snap.vaultSummary;
    if (v) {
      const pState = v.persistenceState || 'session-only';
      if (pState === 'unlocked') {
        dom.vaultModeStatus.textContent = '口令已解锁';
        setStatus(dom.vaultPersistState, '已解锁', 'good');
      } else if (pState === 'locked') {
        dom.vaultModeStatus.textContent = '待口令解封';
        setStatus(dom.vaultPersistState, '已锁定', 'warn');
      } else {
        dom.vaultModeStatus.textContent = '仅内存';
        setStatus(dom.vaultPersistState, '仅本次会话');
      }

      if (dom.vaultPassphraseLabel) {
        if (pState === 'locked') {
          dom.vaultPassphraseLabel.textContent = '输入本地保险库口令以解封私钥与缓存';
        } else if (pState === 'unlocked') {
          dom.vaultPassphraseLabel.textContent = '持久化保险库已解锁（IndexedDB 无裸私钥句柄）';
        } else {
          dom.vaultPassphraseLabel.textContent =
            '此口令直接保护你的调试签名私钥（至少 10 位或 4 词）';
        }
      }
      if (dom.vaultPassphraseInput) {
        dom.vaultPassphraseInput.hidden = pState === 'unlocked';
      }
      if (dom.btnVaultUnlock) {
        dom.btnVaultUnlock.hidden = pState === 'unlocked';
        dom.btnVaultUnlock.textContent = pState === 'locked' ? '解锁保险库' : '启用口令持久化';
      }
      if (dom.btnVaultLock) {
        dom.btnVaultLock.hidden = pState !== 'unlocked';
      }

      const hdcTag = v.hasHdcKey ? (pState === 'locked' ? '已封装' : '已就绪') : '未生成';
      const signTag = v.hasSigningKey ? (pState === 'locked' ? '已封装' : '已就绪') : '未生成';
      dom.vaultKeysStatus.textContent = `${hdcTag} / ${signTag}`;

      const authTag = v.hasPersistedAuthSession
        ? pState === 'locked'
          ? '已加密'
          : '已保存'
        : snap.auth.status === 'authorized'
          ? '仅内存'
          : '未保存';
      const certTag =
        pState === 'locked' ? '已加密' : v.cert ? v.cert.certIdMasked || '已缓存' : '未签发';
      dom.vaultAuthCertStatus.textContent = `${authTag} · ${certTag}`;

      dom.vaultCachePersistStatus.textContent = `${v.profileCount} 份 · ${storagePersistLabel}`;
    }

    // ---- Step 1: Pair ----
    const pairLabels = {
      idle: ['未开始', ''],
      pending: ['等待确认', 'accent'],
      approved: ['已配对', 'good'],
      denied: ['已拒绝', 'danger'],
      expired: ['已过期', 'warn'],
      error: ['失败', 'danger'],
    };
    const [pText, pTone] = pairLabels[snap.pair.status] || ['等待配对', 'accent'];
    setStatus(dom.pairStatusText, pText, pTone);
    dom.pairCodeValue.textContent = formatPairCode(snap.pair.code);
    if (snap.pair.status === 'approved') {
      dom.pairCodeHint.textContent = '终端已放行本次会话。';
    } else if (snap.pair.status === 'pending' && snap.pair.code) {
      dom.pairCodeHint.textContent = '核对一致后在终端按回车确认…';
    } else {
      dom.pairCodeHint.textContent = '点击重新获取 6 位配对码。';
    }
    dom.pairError.hidden = !snap.pair.error;
    dom.pairError.textContent = snap.pair.error || '';
    dom.btnDemoPairApprove.hidden = !(isDemo && snap.pair.status === 'pending');
    dom.btnPairNext.hidden = snap.pair.status !== 'approved';

    // ---- Step 2: HDC ----
    const hdcLabels = {
      idle: ['待连接', ''],
      connecting: ['握手中…', 'accent'],
      awaiting_trust: ['等待信任', 'warn'],
      signing: ['认证中…', 'accent'],
      connected: ['已连接', 'good'],
      error: ['连接失败', 'danger'],
    };
    const [hText, hTone] = hdcLabels[snap.hdc.status] || ['待连接', ''];
    setStatus(dom.hdcStatusText, hText, hTone);
    dom.hdcError.hidden = !snap.hdc.error;
    dom.hdcError.textContent = snap.hdc.error || '';
    dom.btnHdcConnect.disabled =
      snap.hdc.status === 'connecting' || snap.hdc.status === 'signing';

    const showTrust = snap.hdc.status === 'awaiting_trust' || snap.hdc.status === 'signing';
    dom.hdcTrustBox.hidden = !showTrust;
    if (snap.hdc.status === 'signing') {
      dom.hdcTrustTitle.textContent = '正在完成本机私钥认证…';
      dom.hdcTrustDesc.textContent = '浏览器正在对无线调试挑战执行本地签名。';
    } else {
      dom.hdcTrustTitle.textContent = '请在系统弹窗点击「信任」';
      dom.hdcTrustDesc.textContent = '核对设备名称 ShellBroker_Web 后点击信任，本页将自动完成握手。';
    }
    dom.btnDemoHdcTrust.hidden = !(isDemo && snap.hdc.status === 'awaiting_trust');

    if (snap.hdc.device) {
      dom.hdcDeviceCard.hidden = false;
      dom.devModel.textContent = snap.hdc.device.model;
      dom.devOs.textContent = snap.hdc.device.osVersion || '-';
      dom.devAbi.textContent = snap.hdc.device.abiList.join(', ') || '-';
      dom.devUdid.textContent = snap.hdc.device.udidMasked || '-';
    } else {
      dom.hdcDeviceCard.hidden = true;
    }

    // ---- Step 3: Auth ----
    const authLabels = {
      idle: [authPrepareInFlight ? '准备链接…' : '未登录', authPrepareInFlight ? 'accent' : ''],
      checking: ['检测中…', 'accent'],
      locked: ['待解锁', 'warn'],
      pending: ['授权已就绪', 'accent'],
      authorized: ['已登录', 'good'],
      expired: ['链接已过期', 'warn'],
      error: ['准备失败', 'danger'],
    };
    const [aText, aTone] = authLabels[snap.auth.status] || ['未登录', ''];
    setStatus(dom.authStatusText, aText, aTone);

    const isAuthed = snap.auth.status === 'authorized';
    const isLocked = snap.auth.status === 'locked';
    dom.authAuthorizedBox.hidden = !isAuthed;
    dom.authLockedBox.hidden = !isLocked;
    dom.authLoginBox.hidden = isAuthed || isLocked;

    if (isAuthed) {
      dom.authUserMasked.textContent = snap.auth.userIdMasked || '已验证开发者';
      dom.authSiteLabel.textContent = snap.auth.site === 'global' ? '海外 Global' : '中国大陆';
      if (snap.auth.persistedInVault) {
        setStatus(
          dom.authReusedBadge,
          snap.auth.reusedSingleLogin ? '已自动续期' : '口令加密保存',
          'good'
        );
        dom.authStorageDesc.textContent = '令牌已通过保险库口令加密保存，约 30 天内可静默续期。';
      } else {
        setStatus(dom.authReusedBadge, '仅本次会话', 'good');
        dom.authStorageDesc.textContent = '令牌仅驻留于当前页面内存，关闭页面自动销毁。';
      }
    }
    dom.authError.hidden = !snap.auth.error;
    dom.authError.textContent = snap.auth.error || '';

    const validLoginHref = isValidHuaweiLoginUrl(snap.auth.loginUrl);
    const isAuthReady = snap.auth.status === 'pending' && validLoginHref;
    if (dom.authReadyHint) {
      dom.authReadyHint.hidden = !isAuthReady;
    }
    if (dom.btnOpenHuaweiLogin) {
      dom.btnOpenHuaweiLogin.hidden = !isAuthReady;
      if (isAuthReady) {
        dom.btnOpenHuaweiLogin.href = isDemo ? '#demo-huawei-login' : snap.auth.loginUrl;
        if (isDemo) {
          dom.btnOpenHuaweiLogin.removeAttribute('target');
        } else {
          dom.btnOpenHuaweiLogin.setAttribute('target', '_blank');
        }
      } else {
        dom.btnOpenHuaweiLogin.href = '#';
      }
    }
    if (dom.btnAuthStart) {
      dom.btnAuthStart.disabled = authPrepareInFlight;
      if (isAuthReady) {
        dom.btnAuthStart.className = 'btn-link';
        dom.btnAuthStart.textContent = '刷新授权链接';
      } else {
        dom.btnAuthStart.className = 'btn btn-primary';
        dom.btnAuthStart.textContent = authPrepareInFlight ? '正在准备授权链接…' : '刷新授权链接';
      }
    }
    dom.btnDemoAuthComplete.hidden = !(isDemo && isAuthReady);

    // Sync persistence passphrase box visibility when vault unlock state changes
    if (dom.chkAuthPersist && dom.authPassphraseWrap) {
      const wantPersist = Boolean(dom.chkAuthPersist.checked);
      const vaultUnlocked = snap.vaultSummary?.persistenceState === 'unlocked';
      dom.authPassphraseWrap.hidden = !wantPersist || vaultUnlocked;
      if (dom.authPersistHint) {
        dom.authPersistHint.textContent = wantPersist && vaultUnlocked ? '口令保险库已就绪' : '';
      }
    }

    // Auto-prepare 1-tap Huawei auth URL as soon as Step 3 activates while paired & idle
    if (
      snap.activeStep === 'auth' &&
      snap.pair.status === 'approved' &&
      snap.auth.status === 'idle' &&
      !authPrepareInFlight
    ) {
      queueMicrotask(() => {
        prepareAuthLink({ auto: true });
      });
    }

    // ---- Step 4: Install ----
    const instLabels = {
      idle: ['待选包', ''],
      inspecting: ['解析中…', 'accent'],
      ready_to_sign: ['待签名', 'accent'],
      provisioning: ['准备证书…', 'accent'],
      signing: ['签名中…', 'accent'],
      signed: ['已签名', 'good'],
      installing: ['安装中…', 'accent'],
      installed: ['已安装', 'good'],
      launching: ['启动中…', 'accent'],
      launched: ['已启动', 'good'],
      error: ['失败', 'danger'],
    };
    const [iText, iTone] = instLabels[snap.install.status] || ['待选包', ''];
    setStatus(dom.installStatusText, iText, iTone);
    dom.installError.hidden = !snap.install.error;
    dom.installError.textContent = snap.install.error || '';

    const hap = snap.install.hap;
    dom.hapInspectCard.hidden = !hap;
    if (hap) {
      dom.hapAppName.textContent = hap.appName;
      dom.hapFilename.textContent = hap.filename;
      dom.hapBundle.textContent = hap.bundleName;
      dom.hapVersion.textContent = `${hap.versionName} (${hap.versionCode})`;
      dom.hapSize.textContent = formatBytes(hap.size);
      dom.hapAbi.textContent = hap.abiList.join(', ');
      dom.hapBeforeSha.textContent = hap.sha256 || '-';
      dom.hapAcls.textContent =
        hap.requiredAcls && hap.requiredAcls.length > 0 ? hap.requiredAcls.join(', ') : '无';

      const ex = snap.install.existingBundle;
      if (ex && ex.installed) {
        dom.hapExistingVersion.textContent = `${ex.versionName || '-'} (${ex.versionCode ?? '-'})`;
        if (Number(hap.versionCode) > Number(ex.versionCode || 0)) {
          setStatus(dom.hapVersionBadge, '原地升级', 'accent');
        } else {
          setStatus(dom.hapVersionBadge, '同版本覆盖', 'warn');
        }
      } else {
        dom.hapExistingVersion.textContent = '未安装';
        setStatus(dom.hapVersionBadge, '首次安装', 'accent');
      }

      if (snap.install.abiCheck && !snap.install.abiCheck.compatible) {
        setStatus(dom.hapAbiBadge, '架构不兼容', 'danger');
      } else {
        setStatus(dom.hapAbiBadge, '架构兼容', 'good');
      }

      const busySign =
        snap.install.status === 'provisioning' || snap.install.status === 'signing';
      dom.signProgressWrap.hidden = !busySign && snap.install.signProgress.percent === 0;
      dom.signProgressPhase.textContent = snap.install.signProgress.phase || '';
      dom.signProgressPct.textContent = `${snap.install.signProgress.percent || 0}%`;
      dom.signProgressBar.value = snap.install.signProgress.percent || 0;
      dom.btnSignHap.disabled =
        busySign ||
        snap.install.status === 'installing' ||
        (snap.install.abiCheck && !snap.install.abiCheck.compatible);
    }

    const signed = snap.install.signed;
    dom.hapSignedCard.hidden = !signed;
    if (signed) {
      dom.signedCacheBadge.hidden = !signed.usedCachedProfile;
      dom.signedDurationBadge.textContent = `${signed.durationMs} ms`;
      dom.signedFilename.textContent = signed.filename;
      dom.signedSize.textContent = formatBytes(signed.size);
      dom.signedBeforeSha.textContent = hap?.sha256 || '-';
      dom.signedAfterSha.textContent = signed.sha256 || '-';
      dom.btnInstallHap.disabled = snap.install.status === 'installing';
      dom.btnInstallHap.textContent =
        snap.install.status === 'installing' ? '正在安装…' : '确认安装到本机';
    }

    const receipt = snap.install.receipt;
    dom.hapReceiptCard.hidden = !receipt;
    if (receipt) {
      setStatus(
        dom.receiptShaBadge,
        receipt.sha256Verified ? 'SHA-256 校验通过' : '安装已返回',
        receipt.sha256Verified ? 'good' : 'warn'
      );
      dom.receiptBundle.textContent = receipt.bundleName;
      dom.receiptVersion.textContent = `${receipt.versionName} (${receipt.versionCode})`;
      dom.receiptAbility.textContent = receipt.abilityName || 'EntryAbility';
      if (snap.install.launch?.running) {
        dom.receiptLaunchStatus.textContent = `已启动 (PID ${snap.install.launch.pid || '-'})`;
      } else if (snap.install.status === 'launching') {
        dom.receiptLaunchStatus.textContent = '正在启动…';
      } else {
        dom.receiptLaunchStatus.textContent = '就绪';
      }
      dom.btnLaunchApp.disabled = snap.install.status === 'launching';
    }
  }

  function startPairPolling() {
    stopTimer('pair');
    pairPollTimer = setInterval(async () => {
      try {
        const res = await controller.pollPairOnce();
        if (res.status === 'approved') {
          stopTimer('pair');
          await resumePendingAuthIfPresent();
        } else if (res.status === 'denied' || res.status === 'expired') {
          stopTimer('pair');
        }
      } catch {
        // Keep polling gracefully on transient hiccups
      }
    }, POLL_MS);
  }

  function startHdcPolling() {
    stopTimer('hdc');
    hdcPollTimer = setInterval(async () => {
      try {
        const res = await controller.pollHdcOnce();
        if (res.status === 'connected' || res.status === 'error') {
          stopTimer('hdc');
        }
      } catch {
        stopTimer('hdc');
      }
    }, POLL_MS);
  }

  function startAuthPolling(explicitStateId = '') {
    stopTimer('auth');
    authPollTimer = setInterval(async () => {
      try {
        const res = await controller.pollAuthOnce(explicitStateId);
        if (res.status === 'authorized' || res.status === 'expired' || res.status === 'error') {
          stopTimer('auth');
          try {
            sessionStorage.removeItem(PENDING_AUTH_KEY);
          } catch {
            // ignore storage errors
          }
        }
      } catch {
        // keep polling until expiry
      }
    }, POLL_MS);
  }

  async function resumePendingAuthIfPresent() {
    let pendingId = '';
    try {
      pendingId = sessionStorage.getItem(PENDING_AUTH_KEY) || '';
    } catch {
      pendingId = '';
    }
    if (pendingId && location.hash === '#auth-done') {
      try {
        const res = await controller.pollAuthOnce(pendingId);
        if (res.status === 'authorized') {
          sessionStorage.removeItem(PENDING_AUTH_KEY);
          controller.setNotice('good', '华为授权已完成并同步至本机。');
          history.replaceState(null, '', location.pathname + location.search);
        }
      } catch {
        // ignore
      }
    }
  }

  async function initController({ keepVault = true } = {}) {
    stopAllTimers();
    const vault = createVault({
      dbName: isDemo ? 'shellbroker_demo_vault_v1' : undefined,
      originLabel: isDemo ? `${location.origin} (演练)` : location.origin,
    });
    if (!keepVault) {
      await vault.wipeAllIdentity({ deleteRemoteCert: false });
    }
    const signer = await loadSigner({ demo: isDemo });
    transport = isDemo ? createDemoTransport() : createLiveTransport();

    controller = new InstallerController({
      mode: isDemo ? 'demo' : 'live',
      transport,
      vault,
      signer,
      onChange: render,
    });

    const health = await controller.init();
    if (location.hash === '#auth-done') {
      controller.setNotice('accent', '正在同步华为授权结果…');
    }
    if (health?.ok) {
      try {
        await controller.requestPair();
        startPairPolling();
      } catch {
        // error already displayed in state
      }
    }
  }

  // Cross-tab #auth-done coordination
  let authChannel = null;
  if (typeof BroadcastChannel === 'function') {
    authChannel = new BroadcastChannel(AUTH_CHANNEL_NAME);
    authChannel.addEventListener('message', async (ev) => {
      if (ev.data?.type === 'sb-auth-done' && controller) {
        authChannel.postMessage({ type: 'sb-auth-ack' });
        if (controller.state.auth.stateId) {
          await controller.pollAuthOnce();
        }
      } else if (ev.data?.type === 'sb-auth-ack' && location.hash === '#auth-done') {
        controller?.setNotice('good', '授权结果已同步至原标签页，可返回继续操作。');
      }
    });
    if (location.hash === '#auth-done') {
      authChannel.postMessage({ type: 'sb-auth-done' });
    }
  }

  // Wire Stepper Navigation
  for (const [step, btn] of Object.entries(dom.navBtns)) {
    btn?.addEventListener('click', () => {
      if (!controller) return;
      if (step !== 'pair' && controller.state.pair.status !== 'approved') {
        controller.setNotice('warn', '请先完成第 1 步本机配对。');
        return;
      }
      controller.setActiveStep(step);
    });
  }

  dom.btnNoticeClose?.addEventListener('click', () => controller?.clearNotice());

  // Step 1 events
  dom.btnPairRequest?.addEventListener('click', async () => {
    if (!controller) return;
    try {
      await controller.requestPair();
      startPairPolling();
    } catch {
      // shown in state
    }
  });

  dom.btnDemoPairApprove?.addEventListener('click', async () => {
    if (!isDemo || !transport || !controller) return;
    transport.approveDemoPair(controller.state.pair.requestId);
    const res = await controller.pollPairOnce();
    if (res.status === 'approved') {
      stopTimer('pair');
      if (dom.hdcTargetInput && !dom.hdcTargetInput.value) {
        dom.hdcTargetInput.value = '38921';
      }
    }
  });

  dom.btnPairNext?.addEventListener('click', () => controller?.setActiveStep('hdc'));

  // Step 2 events
  dom.hdcForm?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if (!controller) return;
    try {
      const res = await controller.connectHdc(dom.hdcTargetInput?.value || '');
      if (res.status === 'awaiting_trust') {
        startHdcPolling();
      }
    } catch {
      // shown in state
    }
  });

  dom.btnDemoHdcTrust?.addEventListener('click', async () => {
    if (!isDemo || !transport || !controller) return;
    transport.approveDemoTrust(controller.state.hdc.connectId);
    const res = await controller.pollHdcOnce();
    if (res.status === 'connected') {
      stopTimer('hdc');
    }
  });

  dom.btnHdcNext?.addEventListener('click', () => controller?.setActiveStep('auth'));
  dom.btnHdcSkipToInstall?.addEventListener('click', () => controller?.setActiveStep('install'));

  // Request persistent storage so the browser does not silently evict encrypted vault blobs
  async function checkAndRequestStoragePersistence() {
    if (!navigator.storage) {
      storagePersistLabel = '默认';
      return;
    }
    try {
      let persisted =
        typeof navigator.storage.persisted === 'function'
          ? await navigator.storage.persisted()
          : false;
      if (!persisted && typeof navigator.storage.persist === 'function') {
        persisted = await navigator.storage.persist();
      }
      storagePersistLabel = persisted ? '持久存储' : '默认策略';
    } catch {
      storagePersistLabel = '默认策略';
    }
    if (controller) {
      render(controller.getSnapshot());
    }
  }

  async function prepareAuthLink({ auto = false } = {}) {
    if (!controller || authPrepareInFlight) return null;
    if (controller.state.pair.status !== 'approved') return null;
    if (
      auto &&
      (controller.state.activeStep !== 'auth' || controller.state.auth.status !== 'idle')
    ) {
      return null;
    }

    authPrepareInFlight = true;
    render(controller.getSnapshot());
    try {
      const site = getSelectedAuthSite();
      const wantPersist = Boolean(dom.chkAuthPersist?.checked);
      const vaultUnlocked = controller.vault.isPersistentUnlocked();
      const passphrase = !auto && wantPersist && !vaultUnlocked ? dom.authSavePassphrase?.value || '' : '';
      const persistTokens = wantPersist && (vaultUnlocked || Boolean(passphrase));
      const res = await controller.startAuth(site, { persistTokens, passphrase });
      try {
        sessionStorage.setItem(PENDING_AUTH_KEY, res.stateId);
      } catch {
        // ignore storage errors
      }
      startAuthPolling(res.stateId);
      return res;
    } catch {
      // Error state is rendered via controller.state.auth.error
      return null;
    } finally {
      authPrepareInFlight = false;
      if (controller) render(controller.getSnapshot());
    }
  }

  // Step 3 site radio change -> auto-refresh 1-tap auth URL for the newly chosen site
  for (const radio of document.querySelectorAll('input[name="auth-site"]')) {
    radio.addEventListener('change', () => {
      if (!controller) return;
      if (
        controller.state.pair.status === 'approved' &&
        controller.state.auth.status !== 'authorized' &&
        controller.state.auth.status !== 'locked'
      ) {
        prepareAuthLink({ auto: false });
      }
    });
  }

  // Step 3 persistence & passphrase events
  dom.chkAuthPersist?.addEventListener('change', () => {
    const enabled = Boolean(dom.chkAuthPersist.checked);
    const unlocked = Boolean(controller?.vault?.isPersistentUnlocked());
    if (dom.authPassphraseWrap) {
      dom.authPassphraseWrap.hidden = !enabled || unlocked;
    }
    if (controller) {
      controller.setAuthPersistenceOptions({ persist: enabled && unlocked });
      render(controller.getSnapshot());
    }
  });

  dom.btnAuthEnablePersist?.addEventListener('click', async () => {
    if (!controller) return;
    const pass = dom.authSavePassphrase?.value || '';
    try {
      await controller.unlockOrEnableVault(pass);
      controller.setAuthPersistenceOptions({ persist: true });
      if (dom.authSavePassphrase) dom.authSavePassphrase.value = '';
      if (dom.authError) {
        dom.authError.hidden = true;
        dom.authError.textContent = '';
      }
      render(controller.getSnapshot());
    } catch (err) {
      if (dom.authError) {
        dom.authError.hidden = false;
        dom.authError.textContent = err instanceof Error ? err.message : String(err);
      }
    }
  });

  dom.authUnlockForm?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if (!controller) return;
    const pass = dom.authUnlockPassphrase?.value || '';
    const res = await controller.restoreAuthFromVault({ silent: false, passphrase: pass });
    if (res.restored) {
      if (dom.authUnlockPassphrase) dom.authUnlockPassphrase.value = '';
      controller.setNotice('good', '已解锁并完成静默续期。');
    }
  });

  dom.btnAuthForgetLocked?.addEventListener('click', () => controller?.logout());

  dom.btnAuthStart?.addEventListener('click', async () => {
    await prepareAuthLink({ auto: false });
  });

  dom.btnOpenHuaweiLogin?.addEventListener('click', (ev) => {
    if (isDemo) {
      ev.preventDefault();
      controller?.setNotice('accent', '演练模式不跳转真实页面，请点击「模拟完成授权」。');
      return;
    }
    if (dom.chkAuthPersist?.checked && controller && !controller.vault.isPersistentUnlocked()) {
      ev.preventDefault();
      if (dom.authError) {
        dom.authError.hidden = false;
        dom.authError.textContent = '请先输入口令并点击「确认口令并启用」，或取消勾选跨重启记住登录。';
      }
      return;
    }
    if (controller?.state.auth.stateId && !authPollTimer) {
      startAuthPolling(controller.state.auth.stateId);
    }
  });

  dom.btnDemoAuthComplete?.addEventListener('click', async () => {
    if (!isDemo || !transport || !controller) return;
    transport.completeDemoAuth(controller.state.auth.stateId);
    const res = await controller.pollAuthOnce();
    if (res.status === 'authorized') {
      stopTimer('auth');
    }
  });

  dom.btnAuthRefresh?.addEventListener('click', async () => {
    if (!controller) return;
    const res = await controller.restoreAuthFromVault({ silent: false });
    if (res.restored) {
      controller.setNotice('good', '静默续期成功。');
    }
  });

  dom.btnAuthLogout?.addEventListener('click', () => controller?.logout());
  dom.btnAuthNext?.addEventListener('click', () => controller?.setActiveStep('install'));
  dom.btnAuthSkipOffline?.addEventListener('click', () => controller?.setActiveStep('install'));

  // Vault passphrase enable / unlock / lock controls
  dom.vaultPassphraseForm?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if (!controller) return;
    const pass = dom.vaultPassphraseInput?.value || '';
    if (dom.vaultPassphraseError) {
      dom.vaultPassphraseError.hidden = true;
      dom.vaultPassphraseError.textContent = '';
    }
    try {
      await controller.unlockOrEnableVault(pass);
      if (dom.vaultPassphraseInput) dom.vaultPassphraseInput.value = '';
    } catch (err) {
      if (dom.vaultPassphraseError) {
        dom.vaultPassphraseError.hidden = false;
        dom.vaultPassphraseError.textContent = err instanceof Error ? err.message : String(err);
      }
    }
  });

  dom.btnVaultLock?.addEventListener('click', () => controller?.lockVaultSession());

  // Vault privacy buttons
  dom.btnVaultLogout?.addEventListener('click', () => controller?.logout());
  dom.btnVaultWipeOpen?.addEventListener('click', () => {
    dom.vaultWipeConfirm.hidden = !dom.vaultWipeConfirm.hidden;
  });
  dom.btnVaultWipeCancel?.addEventListener('click', () => {
    dom.vaultWipeConfirm.hidden = true;
  });
  dom.btnVaultWipeConfirm?.addEventListener('click', async () => {
    if (!controller) return;
    dom.vaultWipeConfirm.hidden = true;
    await controller.wipeIdentity({
      deleteRemoteCert: Boolean(dom.chkWipeRemoteCert?.checked),
    });
  });

  // Step 4 events
  dom.btnPickHap?.addEventListener('click', () => dom.hapFileInput?.click());
  dom.btnRepickHap?.addEventListener('click', () => dom.hapFileInput?.click());

  dom.hapFileInput?.addEventListener('change', async () => {
    const file = dom.hapFileInput.files?.[0];
    if (file && controller) {
      await controller.selectHap(file).catch(() => {});
      dom.hapFileInput.value = '';
    }
  });

  dom.dropZone?.addEventListener('dragover', (ev) => {
    ev.preventDefault();
    dom.dropZone.classList.add('is-dragover');
  });
  dom.dropZone?.addEventListener('dragleave', () => {
    dom.dropZone.classList.remove('is-dragover');
  });
  dom.dropZone?.addEventListener('drop', async (ev) => {
    ev.preventDefault();
    dom.dropZone.classList.remove('is-dragover');
    const file = ev.dataTransfer?.files?.[0];
    if (file && controller) {
      await controller.selectHap(file).catch(() => {});
    }
  });

  // Demo Placeholder HAP presets
  dom.btnDemoHapPlaceholder?.addEventListener('click', () =>
    controller?.selectHap(createDemoHapFile('placeholder')).catch(() => {})
  );
  dom.btnDemoHapThird?.addEventListener('click', () =>
    controller?.selectHap(createDemoHapFile('thirdparty')).catch(() => {})
  );
  dom.btnDemoHapMismatch?.addEventListener('click', () =>
    controller?.selectHap(createDemoHapFile('abi_mismatch')).catch(() => {})
  );

  dom.btnSignHap?.addEventListener('click', () =>
    controller?.prepareAndSignHap().catch(() => {})
  );
  dom.btnResignHap?.addEventListener('click', () =>
    controller?.prepareAndSignHap().catch(() => {})
  );
  dom.btnInstallHap?.addEventListener('click', () =>
    controller?.installSignedHap().catch(() => {})
  );
  dom.btnLaunchApp?.addEventListener('click', () =>
    controller?.launchInstalledApp().catch(() => {})
  );
  dom.btnInstallAnother?.addEventListener('click', () =>
    controller?.resetForNextPackage()
  );

  // Demo Bar Controls
  dom.btnDemoReset?.addEventListener('click', async () => {
    await initController({ keepVault: false });
    controller?.setNotice('accent', '已重置演练状态与保险库。');
  });
  dom.btnDemoReloadVault?.addEventListener('click', async () => {
    await initController({ keepVault: true });
    controller?.setNotice('good', '已模拟重载：配对并连上无线调试后可验证口令保险库续期。');
  });

  await checkAndRequestStoragePersistence();
  await initController({ keepVault: true });
}

bootstrapApp();
