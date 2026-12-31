/**
 * Browser DOM Controller for On-Device Wireless Pairing & Signing Console (app.html).
 * Runs seamlessly in Live Mode (http://127.0.0.1:41761/) and Demo Mode (?demo=1).
 */

import { assessPassphraseStrength, createVault } from './vault.js';
import { loadSigner } from './signer_loader.js';
import { applyThemeMode, initInfoPopovers, initOriginGuard, initThemeSelector } from './info_popover.js';
import {
  HUAWEI_VERIFIED_ENROLLMENT_URL,
  InstallerController,
  createDemoHapFile,
  createDemoTransport,
  createHostBridgeAdapter,
  createLiveTransport,
  isValidHuaweiEnrollmentUrl,
  isValidHuaweiLoginUrl,
  parseHostEnvSnapshot,
} from './state_machine.js';

const AUTH_CHANNEL_NAME = 'sb-installer-auth-v1';
const PENDING_AUTH_KEY = 'sb_pending_auth_state_id';
const POLL_MS = 700;

export const VAULT_CREDENTIAL_ID = 'PineTerm-Local-Vault';
export const VAULT_CREDENTIAL_NAME = 'PineTerm 本地签名保险箱';
export const PASSPHRASE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
export const PASSPHRASE_LABEL_CREATE = '本地口令（建议 8 位以上字母或数字，支持系统密码保险箱记住）';
export const PASSPHRASE_PLACEHOLDER_CREATE = '设置本地口令（建议 8 位以上，不强制）';
export const PASSPHRASE_PLACEHOLDER_UNLOCK = '输入已保存的本地口令（可自动填充）';
export const HAP_RESIGN_BADGE_TEXT = '已签名安装包 · 将自动剥离旧签名并重新签发';

/**
 * Generates an unbiased random strong passphrase via WebCrypto CSPRNG with rejection sampling.
 * Eliminates modulo bias across the 57-character alphabet (limit = floor(256 / 57) * 57 = 228).
 */
export function generateStrongPassphrase(
  length = 16,
  {
    getRandomValues = (buf) => crypto.getRandomValues(buf),
    alphabet = PASSPHRASE_ALPHABET,
  } = {}
) {
  const targetLen = Math.max(1, Math.floor(Number(length) || 16));
  const alphaLen = alphabet.length;
  if (alphaLen < 2 || alphaLen > 256) {
    throw new Error('Invalid passphrase alphabet length');
  }
  const maxUnbiased = Math.floor(256 / alphaLen) * alphaLen;
  const buf = new Uint8Array(Math.max(targetLen * 2, 32));
  let out = '';
  while (out.length < targetLen) {
    getRandomValues(buf);
    for (let i = 0; i < buf.length && out.length < targetLen; i++) {
      if (buf[i] < maxUnbiased) {
        out += alphabet[buf[i] % alphaLen];
      }
    }
  }
  return out;
}

/**
 * Epoch-guarded coordinator for post-creation passphrase backup confirmation.
 * Prevents stale async `credentials.store()` promises from re-displaying plaintext
 * passphrases after lockVault, logout, wipeIdentity, controller re-init, or confirm-clear.
 */
export function createPassphraseBackupGuard({
  storeCredential = maybeStoreVaultCredential,
  isSessionStillActive = () => true,
  onShow = () => {},
  onClear = () => {},
} = {}) {
  let epoch = 0;

  return {
    currentEpoch() {
      return epoch;
    },
    invalidate() {
      epoch += 1;
      onClear();
      return epoch;
    },
    async handleCreated(pass, { generated = false, expectedEpoch = null } = {}) {
      const clean = String(pass || '');
      if (!clean) {
        return { shown: false, cancelled: true, stored: false };
      }
      if (expectedEpoch !== null && expectedEpoch !== epoch) {
        return { shown: false, cancelled: true, stored: false };
      }
      if (!isSessionStillActive()) {
        return { shown: false, cancelled: true, stored: false };
      }
      const myEpoch = ++epoch;
      let stored = false;
      try {
        stored = Boolean(await storeCredential(clean));
      } catch {
        stored = false;
      }
      if (epoch !== myEpoch || !isSessionStillActive()) {
        return { shown: false, cancelled: true, stored };
      }
      if (generated || !stored) {
        onShow(clean, { generated: Boolean(generated), stored });
        return { shown: true, cancelled: false, stored };
      }
      return { shown: false, cancelled: false, stored };
    },
  };
}

/**
 * Progressively stores the local vault passphrase into the browser/OS password manager
 * via Credential Management API (`PasswordCredential`), silently ignoring unsupported environments.
 */
export async function maybeStoreVaultCredential(
  passphrase,
  { win = typeof window !== 'undefined' ? window : null, nav = typeof navigator !== 'undefined' ? navigator : null } = {}
) {
  const clean = String(passphrase || '');
  if (!clean) return false;
  try {
    if (win?.PasswordCredential && typeof nav?.credentials?.store === 'function') {
      await nav.credentials.store(
        new win.PasswordCredential({
          id: VAULT_CREDENTIAL_ID,
          name: VAULT_CREDENTIAL_NAME,
          password: clean,
        })
      );
      return true;
    }
  } catch {
    // Progressive enhancement: ignore unsupported WebViews/browsers silently
  }
  return false;
}

/**
 * Dynamically keeps password-manager `autocomplete` and placeholder aligned with
 * whether the passphrase input is creating a new vault (`new-password`) or unlocking (`current-password`).
 */
export function syncPassphraseInputAutocomplete(inputEl, { locked = false } = {}) {
  if (!inputEl) return;
  const ac = locked ? 'current-password' : 'new-password';
  if (typeof inputEl.setAttribute === 'function') {
    inputEl.setAttribute('autocomplete', ac);
  }
  inputEl.autocomplete = ac;
  inputEl.placeholder = locked ? PASSPHRASE_PLACEHOLDER_UNLOCK : PASSPHRASE_PLACEHOLDER_CREATE;
}

/**
 * Renders live non-blocking passphrase strength guidance using pure textContent + CSS classes.
 */
export function renderPassphraseStrengthHint(hintEl, passphrase, { creating = true } = {}) {
  if (!hintEl) return null;
  if (!creating) {
    hintEl.hidden = true;
    hintEl.textContent = '';
    hintEl.className = 'field-hint';
    return null;
  }
  const raw = String(passphrase || '');
  if (!raw) {
    hintEl.hidden = true;
    hintEl.textContent = '';
    hintEl.className = 'field-hint';
    return { ok: false, strong: false, level: 'empty', hint: '' };
  }
  const assessment = assessPassphraseStrength(raw);
  hintEl.hidden = false;
  hintEl.textContent = assessment.hint;
  hintEl.className = assessment.level === 'good' ? 'field-hint is-good' : 'field-hint is-warn';
  return assessment;
}

/**
 * Renders the Step 4 reassuring badge when a user selects an already-signed HAP that will be auto-stripped & re-signed.
 */
export function renderHapResignBadge(badgeEl, hap) {
  if (!badgeEl) return false;
  const show = Boolean(hap && hap.wasPreviouslySigned === true);
  badgeEl.hidden = !show;
  badgeEl.textContent = show ? HAP_RESIGN_BADGE_TEXT : '';
  return show;
}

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

export function renderQuotaRecovery(elements, quotaRecovery, { doc = globalThis.document, onDelete, prevKey = '' } = {}) {
  const { box, title, count, hint, list, empty } = elements || {};
  if (!box) return '';
  if (!quotaRecovery) {
    box.hidden = true;
    if (list) {
      list.hidden = true;
      if (typeof list.replaceChildren === 'function') {
        list.replaceChildren();
      } else {
        while (list.firstChild) list.removeChild(list.firstChild);
      }
    }
    if (empty) {
      empty.hidden = true;
      empty.textContent = '';
    }
    return '';
  }

  const isCert = quotaRecovery.kind === 'cert';
  const rawCandidates = Array.isArray(quotaRecovery.candidates) ? quotaRecovery.candidates : [];
  const candidates = isCert
    ? rawCandidates.filter(
        (c) =>
          c &&
          c.id &&
          (c.verifiedOwnedExpired === true ||
            c.verifiedOwnedNearExpiry === true ||
            (c.verifiedOwnedExpired !== false &&
              c.verifiedOwnedNearExpiry !== false &&
              String(c.certName || '').startsWith('SBWeb_')))
      )
    : rawCandidates.filter((c) => c && c.id);
  const deletingId = String(quotaRecovery.deletingId || '');

  box.hidden = false;
  if (title) {
    title.textContent = isCert ? '证书配额已满' : 'Profile 配额已满';
  }
  if (count) {
    count.textContent = candidates.length > 0 ? `${candidates.length} 条可清理` : '需手动清理';
  }

  const nextKey = JSON.stringify({
    kind: quotaRecovery.kind,
    teamId: quotaRecovery.teamId || '',
    deletingId,
    candidates: candidates.map((c) => [c.id, c.certName || c.provisionName || '', c.packageName || '']),
  });

  if (candidates.length === 0) {
    if (hint) {
      hint.hidden = true;
    }
    if (list) {
      list.hidden = true;
      if (typeof list.replaceChildren === 'function') {
        list.replaceChildren();
      } else {
        while (list.firstChild) list.removeChild(list.firstChild);
      }
    }
    if (empty) {
      empty.hidden = false;
      empty.textContent = isCert
        ? '未发现可安全清理的本机已过期或即将到期证书，请前往华为 AGC 开发者后台手动删除闲置调试证书后重试。'
        : '未获取到可清理的 Profile，请前往华为 AGC 开发者后台手动删除闲置 Profile 后重试。';
    }
    return nextKey;
  }

  const allSbWeb = isCert || candidates.every((c) => String(c.provisionName || '').startsWith('SBWeb_'));
  if (hint) {
    hint.hidden = false;
    hint.textContent = allSbWeb ? '可删除一条旧的 SBWeb 记录后重试' : '可删除一条旧的调试 Profile 后重试';
  }
  if (empty) {
    empty.hidden = true;
    empty.textContent = '';
  }
  if (list) {
    list.hidden = false;
    if (nextKey !== prevKey && doc) {
      const items = [];
      for (const cand of candidates) {
        const li = doc.createElement('li');
        li.className = 'quota-recovery-item';

        const meta = doc.createElement('div');
        meta.className = 'quota-recovery-meta';

        const displayName = isCert ? cand.certName || cand.id : cand.provisionName || cand.id;
        const nameEl = doc.createElement('span');
        nameEl.className = 'quota-recovery-name mono';
        nameEl.textContent = displayName;
        meta.appendChild(nameEl);

        if (!isCert && cand.packageName) {
          const pkgEl = doc.createElement('span');
          pkgEl.className = 'quota-recovery-sub mono';
          pkgEl.textContent = cand.packageName;
          meta.appendChild(pkgEl);
        } else if (isCert && cand.verifiedOwnedNearExpiry && !cand.verifiedOwnedExpired) {
          const nearEl = doc.createElement('span');
          nearEl.className = 'quota-recovery-sub';
          nearEl.textContent = '即将到期';
          meta.appendChild(nearEl);
        }

        const btn = doc.createElement('button');
        btn.type = 'button';
        btn.className = 'btn btn-danger btn-sm quota-delete-btn';
        btn.disabled = Boolean(deletingId);
        btn.textContent = deletingId === cand.id ? '删除中…' : '删除并重试';
        btn.setAttribute('aria-label', `删除 ${displayName} 并重试`);
        btn.setAttribute('data-candidate-id', cand.id);
        btn.addEventListener('click', () => {
          if (typeof onDelete === 'function') {
            onDelete(cand.id);
          }
        });

        li.appendChild(meta);
        li.appendChild(btn);
        items.push(li);
      }

      if (typeof list.replaceChildren === 'function') {
        list.replaceChildren(...items);
      } else {
        while (list.firstChild) list.removeChild(list.firstChild);
        for (const item of items) list.appendChild(item);
      }
    }
  }

  return nextKey;
}

/**
 * Renders the Rosé Pine verification guidance callout (Step 3 / Step 4).
 * Unverified 14-day accounts (realName === false) are NOT blocked here — this callout
 * only surfaces when backend explicitly requires real-name enrollment (`needsDeveloperVerification`).
 */
export function renderDeveloperVerifyCallout(elements, authState) {
  const { box, enrollLink, refreshBtn } = elements || {};
  if (!box) return false;
  const shouldShow = Boolean(authState && authState.needsDeveloperVerification);
  box.hidden = !shouldShow;
  if (!shouldShow) return false;

  const targetUrl = isValidHuaweiEnrollmentUrl(authState.enrollmentUrl)
    ? authState.enrollmentUrl
    : HUAWEI_VERIFIED_ENROLLMENT_URL;
  if (enrollLink) {
    enrollLink.href = targetUrl;
  }
  if (refreshBtn) {
    refreshBtn.disabled = false;
  }
  return true;
}

/**
 * Renders the Account Tier Badge (`未实名账号 · 14 天调试签名` vs `个人开发者 · 180 天调试签名`).
 */
export function renderAccountTierBadge(el, authState) {
  if (!el) return '';
  if (!authState || authState.status !== 'authorized') {
    el.hidden = true;
    el.textContent = '';
    return '';
  }
  if (authState.realName === false) {
    el.hidden = false;
    setStatus(el, '未实名账号 · 14 天调试签名', 'accent');
    return 'unverified-14d';
  }
  if (authState.realName === true) {
    el.hidden = false;
    setStatus(el, '个人开发者 · 180 天调试签名', 'good');
    return 'verified-180d';
  }
  el.hidden = true;
  el.textContent = '';
  return 'unknown';
}

/**
 * Renders Adaptive Prep Card state in Step 2 (Developer Mode 7-tap vs Wireless Debugging).
 */
export function renderAdaptivePrepUi(elements, { env, devModeConfirmed } = {}) {
  const {
    devModeCard,
    devModeDoneBar,
    wirelessCard,
    wirelessBadge,
  } = elements || {};
  const isDevReady = Boolean(
    devModeConfirmed || env?.devMode === 'on' || env?.devMode === 'likely_on'
  );
  if (devModeCard) {
    devModeCard.hidden = isDevReady;
  }
  if (devModeDoneBar) {
    devModeDoneBar.hidden = !isDevReady;
  }
  if (wirelessCard) {
    if (typeof wirelessCard.classList?.toggle === 'function') {
      wirelessCard.classList.toggle('is-highlighted', isDevReady);
    } else {
      wirelessCard.className = isDevReady ? 'prep-card is-highlighted' : 'prep-card';
    }
  }
  if (wirelessBadge) {
    setStatus(wirelessBadge, isDevReady ? '当前步骤' : '下一步', isDevReady ? 'accent' : '');
  }
  return { isDevReady };
}

/**
 * Renders cached .cer / .p7b Profile expiry badge & dynamic renewal prompt in Step 4.
 * Clarifies that as long as the vaulted P-256 keypair is intact and bundle-info.appId matches,
 * re-issuing a new 14-day .cer + .p7b with the same keypair preserves appId so `bm install -r`
 * keeps all app data; warns about uninstall ONLY if the signing keypair was lost or appId mismatches.
 */
export function renderProfileExpiryUi(
  elements,
  profileExpiry,
  {
    busy = false,
    certNotReusable = false,
    hasSigningKey = true,
    signatureMismatch = false,
  } = {}
) {
  const { badge, signedBadge, renewalBox, renewalText, renewBtn } = elements || {};
  const hasBadge = Boolean(profileExpiry && profileExpiry.badgeText);

  if (badge) {
    badge.hidden = !hasBadge;
    if (hasBadge) {
      setStatus(badge, profileExpiry.badgeText, profileExpiry.tone || '');
    } else {
      badge.textContent = '';
    }
  }
  if (signedBadge) {
    signedBadge.hidden = !hasBadge;
    if (hasBadge) {
      setStatus(signedBadge, profileExpiry.badgeText, profileExpiry.tone || '');
    } else {
      signedBadge.textContent = '';
    }
  }

  const showCertNotReusable = Boolean(certNotReusable);
  const showRenewal = showCertNotReusable || Boolean(profileExpiry && profileExpiry.needsRenewal);
  if (!showRenewal) {
    if (renewalBox) {
      renewalBox.hidden = true;
    }
    return false;
  }

  const canReuseCert = !showCertNotReusable && Boolean(profileExpiry && profileExpiry.canReuseCert);
  const canSameKeyReissue = !canReuseCert && Boolean(hasSigningKey) && !signatureMismatch;

  if (renewalBox) {
    renewalBox.hidden = false;
    renewalBox.className =
      signatureMismatch || (!canReuseCert && !hasSigningKey) || profileExpiry?.isExpired
        ? 'inline-callout is-danger'
        : 'inline-callout is-warn';
  }
  if (renewalText) {
    if (signatureMismatch) {
      renewalText.textContent =
        '检测到已装应用的签名密钥（appId）与本机密钥不匹配（9568332），需先手动备份并卸载旧版后重新安装。';
    } else if (!canReuseCert && !hasSigningKey) {
      renewalText.textContent =
        '本机未找到原 P-256 签名私钥，无法同源续签；若重新生成密钥并签发新证书，更新同包名应用需先手动卸载旧版。';
    } else if (showCertNotReusable || !canReuseCert) {
      renewalText.textContent =
        '当前调试证书已过期或不可直接复用，但本机同源 P-256 签名私钥完好：用同一私钥重新签发新证书与 Profile 并原位覆盖安装（bm install -r），可保留应用全部数据与授权，无需卸载。';
    } else if (profileExpiry.isExpired) {
      renewalText.textContent =
        '当前调试 Profile 已过期，点击下方续签将保留原密钥与证书，原位覆盖安装不丢应用数据。';
    } else if (profileExpiry.remainingDays < 1) {
      renewalText.textContent =
        '当前调试 Profile 有效期不足 1 天，建议立即续签（保留原密钥与证书）。';
    } else {
      renewalText.textContent = `当前调试 Profile 仅剩 ${profileExpiry.remainingDays} 天，建议提前续签（保留原密钥与证书）。`;
    }
  }
  if (renewBtn) {
    renewBtn.disabled = Boolean(busy);
    if (canReuseCert) {
      renewBtn.textContent = '续签 Profile（保留原密钥，应用数据不丢失）';
      renewBtn.setAttribute?.('data-renew-action', 'renew-profile');
    } else if (canSameKeyReissue) {
      renewBtn.textContent = '用同源密钥重签证书并续期（保留数据）';
      renewBtn.setAttribute?.('data-renew-action', 'reissue-same-key');
    } else {
      renewBtn.textContent = '重新签发证书并签名';
      renewBtn.setAttribute?.('data-renew-action', 'reissue-cert');
    }
  }
  return true;
}

/**
 * Formats and renders the Expiry Reminder toggle UI.
 * ONLY marks the toggle ON when enabled === true; otherwise keeps checkbox OFF and
 * displays the exact failure reason returned by `window.__pinetermHost.scheduleExpiryReminder`.
 */
export function renderExpiryReminderUi(
  elements,
  { enabled = false, error = '', hostSupported = false } = {}
) {
  const { checkbox, statusEl, errorEl } = elements || {};
  const isOn = Boolean(enabled);
  const errMsg = String(error || '').trim();
  if (checkbox) {
    checkbox.checked = isOn;
  }
  if (statusEl) {
    if (isOn) {
      statusEl.textContent = '已开启 · 按实际证书有效期临期触发本地系统通知';
    } else if (errMsg) {
      statusEl.textContent = '未开启（调度失败，已自动回退关闭）';
    } else {
      statusEl.textContent = hostSupported ? '默认关闭' : '默认关闭（需在松端内调度系统通知）';
    }
  }
  if (errorEl) {
    errorEl.hidden = !errMsg;
    errorEl.textContent = errMsg ? `开启到期提醒失败：${errMsg}` : '';
  }
  return { enabled: isOn, error: errMsg };
}

/**
 * Handles Expiry Reminder checkbox toggle changes with strict `{ ok: true, scheduled: true }` check.
 * Reverts checkbox to OFF and displays exact failure reason on any error or unconfirmed schedule.
 */
export async function applyExpiryReminderToggle({
  wantOn,
  controller,
  elements,
  hostSupported = false,
} = {}) {
  const { checkbox } = elements || {};
  if (!controller) return { enabled: false, ok: false, scheduled: false, error: 'NO_CONTROLLER' };
  const target = Boolean(wantOn);
  try {
    const res = await controller.setExpiryReminderEnabled(target);
    if (target) {
      const confirmed = Boolean(res?.ok === true && res?.scheduled === true);
      if (!confirmed) {
        const reason = String(
          res?.error || res?.hostResult?.error || res?.reason || 'SCHEDULE_FAILED'
        );
        if (checkbox) checkbox.checked = false;
        renderExpiryReminderUi(elements, { enabled: false, error: reason, hostSupported });
        return { enabled: false, ok: false, scheduled: false, error: reason, result: res };
      }
      renderExpiryReminderUi(elements, { enabled: true, error: '', hostSupported });
      return { enabled: true, ok: true, scheduled: true, error: '', result: res };
    }
    renderExpiryReminderUi(elements, { enabled: false, error: '', hostSupported });
    return { enabled: false, ok: true, scheduled: false, error: '', result: res };
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    if (checkbox) checkbox.checked = false;
    renderExpiryReminderUi(elements, { enabled: false, error: reason, hostSupported });
    return { enabled: false, ok: false, scheduled: false, error: reason };
  }
}

/**
 * Manages auth & reauth polling timers plus pending stateId storage with strict
 * per-timer / per-stateId ownership guards so an older stale poll response can
 * NEVER cancel a newer auth's timer or delete a newer persisted stateId.
 */
export function createAuthPollManager({
  getController,
  storage = typeof globalThis.sessionStorage !== 'undefined' ? globalThis.sessionStorage : null,
  setIntervalFn = (...args) => globalThis.setInterval(...args),
  clearIntervalFn = (id) => globalThis.clearInterval(id),
  pollMs = POLL_MS,
  pendingAuthKey = PENDING_AUTH_KEY,
} = {}) {
  let authPollTimer = null;
  let reauthPollTimer = null;

  function getPendingStateId() {
    try {
      return storage?.getItem(pendingAuthKey) || '';
    } catch {
      return '';
    }
  }

  function setPendingStateId(stateId) {
    if (!stateId) return;
    try {
      storage?.setItem(pendingAuthKey, stateId);
    } catch {
      // ignore storage errors
    }
  }

  function clearPendingAuthStorage(expectedStateId = '') {
    try {
      if (!storage) return false;
      if (expectedStateId) {
        if (storage.getItem(pendingAuthKey) !== expectedStateId) {
          return false;
        }
      }
      storage.removeItem(pendingAuthKey);
      return true;
    } catch {
      // ignore storage errors
      return false;
    }
  }

  function clearPendingAuthStorageIfMatches(expectedStateId) {
    if (!expectedStateId) return false;
    return clearPendingAuthStorage(expectedStateId);
  }

  function stopTimer(name) {
    if (name === 'auth' && authPollTimer !== null) {
      clearIntervalFn(authPollTimer);
      authPollTimer = null;
    }
    if (name === 'reauth' && reauthPollTimer !== null) {
      clearIntervalFn(reauthPollTimer);
      reauthPollTimer = null;
    }
  }

  function stopTimerIfCurrent(name, expectedTimer) {
    if (expectedTimer === null || expectedTimer === undefined) return false;
    if (name === 'auth' && authPollTimer === expectedTimer) {
      clearIntervalFn(authPollTimer);
      authPollTimer = null;
      return true;
    }
    if (name === 'reauth' && reauthPollTimer === expectedTimer) {
      clearIntervalFn(reauthPollTimer);
      reauthPollTimer = null;
      return true;
    }
    return false;
  }

  function stopAuthTimers() {
    stopTimer('auth');
    stopTimer('reauth');
  }

  function startAuthPolling(explicitStateId = '', { reauth = false } = {}) {
    const currentCtrl = getController?.();
    if (reauth) {
      stopTimer('reauth');
      const activeStateId = explicitStateId || currentCtrl?.state?.auth?.reauthStateId || '';
      let timerRef = null;
      timerRef = setIntervalFn(async () => {
        const myTimer = timerRef;
        const myStateId = activeStateId;
        try {
          if (reauthPollTimer !== myTimer) {
            return;
          }
          const ctrl = getController?.();
          if (!ctrl || ctrl.state.auth.status !== 'authorized' || !ctrl.state.auth.reauthStateId) {
            stopTimerIfCurrent('reauth', myTimer);
            return;
          }
          const res = await ctrl.pollReauthOnce(myStateId);
          if (
            res.status === 'authorized' ||
            res.status === 'expired' ||
            res.status === 'error' ||
            res.cancelled ||
            res.stale
          ) {
            stopTimerIfCurrent('reauth', myTimer);
            clearPendingAuthStorageIfMatches(myStateId);
          }
        } catch {
          // keep polling until expiry
        }
      }, pollMs);
      reauthPollTimer = timerRef;
      return timerRef;
    }

    stopTimer('auth');
    const activeStateId = explicitStateId || currentCtrl?.state?.auth?.stateId || '';
    let timerRef = null;
    timerRef = setIntervalFn(async () => {
      const myTimer = timerRef;
      const myStateId = activeStateId;
      try {
        if (authPollTimer !== myTimer) {
          return;
        }
        const ctrl = getController?.();
        if (!ctrl || ctrl.state.auth.status === 'locked' || ctrl.state.auth.status === 'authorized') {
          stopTimerIfCurrent('auth', myTimer);
          return;
        }
        const res = await ctrl.pollAuthOnce(myStateId);
        if (
          res.status === 'authorized' ||
          res.status === 'expired' ||
          res.status === 'error' ||
          res.cancelled ||
          res.stale
        ) {
          stopTimerIfCurrent('auth', myTimer);
          clearPendingAuthStorageIfMatches(myStateId);
        }
      } catch {
        // keep polling until expiry
      }
    }, pollMs);
    authPollTimer = timerRef;
    return timerRef;
  }

  async function handleBroadcastAuthDone() {
    const ctrl = getController?.();
    if (!ctrl) return null;
    if (ctrl.state.auth.status === 'locked') {
      stopAuthTimers();
      return { status: 'locked' };
    }
    try {
      if (ctrl.state.auth.status === 'authorized' && ctrl.state.auth.reauthStateId) {
        const myTimer = reauthPollTimer;
        const myStateId = ctrl.state.auth.reauthStateId;
        const res = await ctrl.pollReauthOnce(myStateId);
        if (
          res?.status === 'authorized' ||
          res?.status === 'expired' ||
          res?.status === 'error' ||
          res?.cancelled ||
          res?.stale
        ) {
          stopTimerIfCurrent('reauth', myTimer);
          clearPendingAuthStorageIfMatches(myStateId);
        }
        return res;
      }
      if (ctrl.state.auth.stateId) {
        const myTimer = authPollTimer;
        const myStateId = ctrl.state.auth.stateId;
        const res = await ctrl.pollAuthOnce(myStateId);
        if (
          res?.status === 'authorized' ||
          res?.status === 'expired' ||
          res?.status === 'error' ||
          res?.cancelled ||
          res?.stale
        ) {
          stopTimerIfCurrent('auth', myTimer);
          clearPendingAuthStorageIfMatches(myStateId);
        }
        return res;
      }
    } catch {
      // keep timer active on transient network errors
    }
    return null;
  }

  return {
    startAuthPolling,
    stopTimer,
    stopTimerIfCurrent,
    stopAuthTimers,
    getPendingStateId,
    setPendingStateId,
    clearPendingAuthStorage,
    clearPendingAuthStorageIfMatches,
    handleBroadcastAuthDone,
    getActiveTimers: () => ({ auth: authPollTimer, reauth: reauthPollTimer }),
  };
}

async function bootstrapApp() {
  if (typeof document === 'undefined') return;

  initThemeSelector(document);
  initInfoPopovers(document);
  initOriginGuard(document);

  const params = new URLSearchParams(location.search);
  const isDemo = params.get('demo') === '1' || location.protocol === 'file:';

  const hostBridge = createHostBridgeAdapter(
    typeof window !== 'undefined' ? window.__pinetermHost : null
  );
  const initialEnv = parseHostEnvSnapshot({
    host: typeof window !== 'undefined' ? window.__pinetermHost : null,
    hash: typeof location !== 'undefined' ? location.hash : '',
  });
  if (initialEnv.theme === 'light' || initialEnv.theme === 'dark') {
    applyThemeMode(initialEnv.theme, document);
  }

  const dom = {
    demoBanner: byId('demo-banner'),
    btnDemoReset: byId('btn-demo-reset'),
    btnDemoReloadVault: byId('btn-demo-reload-vault'),
    bridgeStatusText: byId('bridge-status-text'),
    btnOpenRescue: byId('btn-open-rescue'),
    noticeBanner: byId('notice-banner'),
    noticeBox: byId('notice-box'),
    noticeText: byId('notice-text'),
    btnNoticeClose: byId('btn-notice-close'),
    overallStageChip: byId('overall-stage-chip'),

    // ShellBroker Rescue Card
    rescueCard: byId('shellbroker-rescue-card'),
    rescueStatusBadge: byId('rescue-status-badge'),
    rescueStatusDesc: byId('rescue-status-desc'),
    rescueExpiredCertWrap: byId('rescue-expired-cert-wrap'),
    chkRescueDeleteExpiredCert: byId('chk-rescue-delete-expired-cert'),
    rescueProgressText: byId('rescue-progress-text'),
    rescueError: byId('rescue-error'),
    btnRescueRun: byId('btn-rescue-run'),
    btnRescuePickHap: byId('btn-rescue-pick-hap'),
    btnRescueRecheck: byId('btn-rescue-recheck'),
    btnRescueClose: byId('btn-rescue-close'),

    // Advanced Opt-In Toggles (Default OFF)
    chkExpiryReminder: byId('chk-expiry-reminder'),
    expiryReminderStatus: byId('expiry-reminder-status'),
    expiryReminderError: byId('expiry-reminder-error'),
    chkForegroundAutoRenew: byId('chk-foreground-autorenew'),
    autoRenewJwtStatus: byId('autorenew-jwt-status'),
    autoRenewStatusText: byId('autorenew-status-text'),
    autoRenewError: byId('autorenew-error'),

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
    vaultPassphraseHint: byId('vault-passphrase-hint'),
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

    // Step 2 + Adaptive Prep Cards
    prepDevmodeDoneBar: byId('prep-devmode-done-bar'),
    btnReopenDevmode: byId('btn-reopen-devmode'),
    prepDevmodeCard: byId('prep-devmode-card'),
    btnOpenAboutDevice: byId('btn-open-about-device'),
    btnConfirmDevmode: byId('btn-confirm-devmode'),
    prepDevmodeHint: byId('prep-devmode-hint'),
    prepWirelessCard: byId('prep-wireless-card'),
    prepWirelessBadge: byId('prep-wireless-badge'),
    btnOpenWirelessSettings: byId('btn-open-wireless-settings'),
    btnScanWirelessPorts: byId('btn-scan-wireless-ports'),
    wirelessScanStatus: byId('wireless-scan-status'),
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
    authTierBadge: byId('auth-tier-badge'),
    authReusedBadge: byId('auth-reused-badge'),
    authStorageDesc: byId('auth-storage-desc'),
    authUserMasked: byId('auth-user-masked'),
    authSiteLabel: byId('auth-site-label'),
    authExpiryRow: byId('auth-expiry-row'),
    authExpiryText: byId('auth-expiry-text'),
    authVerifyCallout: byId('auth-verify-callout'),
    btnAuthEnroll: byId('btn-auth-enroll'),
    btnAuthVerifyRefresh: byId('btn-auth-verify-refresh'),
    btnAuthReauth: byId('btn-auth-reauth'),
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
    authSavePassphraseLabel: byId('auth-save-passphrase-label'),
    authSavePassphrase: byId('auth-save-passphrase'),
    authSavePassphraseHint: byId('auth-save-passphrase-hint'),
    btnAuthEnablePersist: byId('btn-auth-enable-persist'),
    authPersistHint: byId('auth-persist-hint'),
    authError: byId('auth-error'),
    authReadyHint: byId('auth-ready-hint'),
    btnAuthStart: byId('btn-auth-start'),
    btnAuthSkipOffline: byId('btn-auth-skip-offline'),
    btnOpenHuaweiLogin: byId('btn-open-huawei-login'),
    btnDemoAuthComplete: byId('btn-demo-auth-complete'),

    // Step 4
    installTierBadge: byId('install-tier-badge'),
    installStatusText: byId('install-status-text'),
    dropZone: byId('drop-zone'),
    hapFileInput: byId('hap-file-input'),
    btnPickHap: byId('btn-pick-hap'),
    demoHapPresets: byId('demo-hap-presets'),
    btnDemoHapPlaceholder: byId('btn-demo-hap-placeholder'),
    btnDemoHapThird: byId('btn-demo-hap-third'),
    btnDemoHapMismatch: byId('btn-demo-hap-mismatch'),
    installError: byId('install-error'),
    quotaRecoveryBox: byId('quota-recovery-box'),
    quotaRecoveryTitle: byId('quota-recovery-title'),
    quotaRecoveryCount: byId('quota-recovery-count'),
    quotaRecoveryHint: byId('quota-recovery-hint'),
    quotaRecoveryList: byId('quota-recovery-list'),
    quotaRecoveryEmpty: byId('quota-recovery-empty'),
    installVerifyCallout: byId('install-verify-callout'),
    btnInstallEnroll: byId('btn-install-enroll'),
    btnInstallVerifyRefresh: byId('btn-install-verify-refresh'),
    installReauthCallout: byId('install-reauth-callout'),
    btnInstallReauthLink: byId('btn-install-reauth-link'),
    btnInstallGoAuth: byId('btn-install-go-auth'),
    hapInspectCard: byId('hap-inspect-card'),
    hapAppName: byId('hap-app-name'),
    hapResignBadge: byId('hap-resign-badge'),
    hapProfileExpiryBadge: byId('hap-profile-expiry-badge'),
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
    hapSigCheckBox: byId('hap-sig-check-box'),
    hapSigCheckText: byId('hap-sig-check-text'),
    unverifiedConsentRow: byId('unverified-consent-row'),
    chkUnverifiedAgreement: byId('chk-unverified-agreement'),
    unverifiedAgreementBox: byId('unverified-agreement-box'),
    btnAcceptUnverifiedAgreement: byId('btn-accept-unverified-agreement'),
    profileRenewalBox: byId('profile-renewal-box'),
    profileRenewalText: byId('profile-renewal-text'),
    btnRenewProfile: byId('btn-renew-profile'),
    vaultRequiredCallout: byId('vault-required-callout'),
    vaultRequiredTitle: byId('vault-required-title'),
    vaultRequiredDesc: byId('vault-required-desc'),
    installVaultForm: byId('install-vault-form'),
    installVaultPassphraseLabel: byId('install-vault-passphrase-label'),
    installVaultPassphrase: byId('install-vault-passphrase'),
    installVaultPassphraseHint: byId('install-vault-passphrase-hint'),
    btnInstallUnlockVault: byId('btn-install-unlock-vault'),
    btnInstallGenPassphrase: byId('btn-install-gen-passphrase'),
    btnAuthGenPassphrase: byId('btn-auth-gen-passphrase'),
    btnVaultGenPassphrase: byId('btn-vault-gen-passphrase'),
    passphraseBackupCard: byId('passphrase-backup-card'),
    passphraseBackupTitle: byId('passphrase-backup-title'),
    passphraseBackupDesc: byId('passphrase-backup-desc'),
    passphraseBackupValue: byId('passphrase-backup-value'),
    btnPassphraseBackupToggle: byId('btn-passphrase-backup-toggle'),
    btnPassphraseBackupCopy: byId('btn-passphrase-backup-copy'),
    passphraseBackupCopyStatus: byId('passphrase-backup-copy-status'),
    btnPassphraseBackupConfirm: byId('btn-passphrase-backup-confirm'),
    installVaultError: byId('install-vault-error'),
    signProgressWrap: byId('sign-progress-wrap'),
    signProgressPhase: byId('sign-progress-phase'),
    signProgressPct: byId('sign-progress-pct'),
    signProgressBar: byId('sign-progress-bar'),
    btnSignHap: byId('btn-sign-hap'),
    btnRepickHap: byId('btn-repick-hap'),
    hapSignedCard: byId('hap-signed-card'),
    signedExpiryBadge: byId('signed-expiry-badge'),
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

  if (initialEnv.scannedPorts.length > 0 && dom.hdcTargetInput && !dom.hdcTargetInput.value) {
    dom.hdcTargetInput.value = String(initialEnv.scannedPorts[0]);
  }

  if (isDemo) {
    dom.demoBanner.hidden = false;
    dom.demoHapPresets.hidden = false;
  } else {
    dom.demoBanner.hidden = true;
    dom.demoHapPresets.hidden = true;
  }

  let pairPollTimer = null;
  let hdcPollTimer = null;
  let controller = null;
  let transport = null;
  let storagePersistLabel = '检测中';
  let authPrepareInFlight = false;
  let reauthPrepareInFlight = false;
  let reauthAutoAttempted = false;
  let installReauthAutoAttempted = false;
  let suppressAutoPrepareAuth = false;
  let lastInstallError = '';
  let lastQuotaRecoveryKey = '';

  const authPollManager = createAuthPollManager({
    getController: () => controller,
  });

  function clearPendingAuthStorage(expectedStateId = '') {
    return authPollManager.clearPendingAuthStorage(expectedStateId);
  }

  function stopTimer(name) {
    if (name === 'pair' && pairPollTimer) {
      clearInterval(pairPollTimer);
      pairPollTimer = null;
    }
    if (name === 'hdc' && hdcPollTimer) {
      clearInterval(hdcPollTimer);
      hdcPollTimer = null;
    }
    if (name === 'auth' || name === 'reauth') {
      authPollManager.stopTimer(name);
    }
  }

  function stopAuthTimers() {
    authPollManager.stopAuthTimers();
  }

  function stopAllTimers() {
    stopTimer('pair');
    stopTimer('hdc');
    stopAuthTimers();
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
          dom.vaultPassphraseLabel.textContent = '本地口令（已锁定，支持系统密码保险箱自动填充）';
        } else if (pState === 'unlocked') {
          dom.vaultPassphraseLabel.textContent = '持久化保险库已解锁（IndexedDB 无裸私钥句柄）';
        } else {
          dom.vaultPassphraseLabel.textContent = PASSPHRASE_LABEL_CREATE;
        }
      }
      if (dom.vaultPassphraseInput) {
        dom.vaultPassphraseInput.hidden = pState === 'unlocked';
        syncPassphraseInputAutocomplete(dom.vaultPassphraseInput, { locked: pState === 'locked' });
      }
      renderPassphraseStrengthHint(
        dom.vaultPassphraseHint,
        dom.vaultPassphraseInput?.value || '',
        { creating: pState === 'session-only' }
      );
      if (dom.btnVaultUnlock) {
        dom.btnVaultUnlock.hidden = pState === 'unlocked';
        dom.btnVaultUnlock.textContent = pState === 'locked' ? '解锁保险库' : '启用口令持久化';
      }
      if (dom.btnVaultGenPassphrase) {
        dom.btnVaultGenPassphrase.hidden = pState !== 'session-only';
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

    // ShellBroker 到期急救卡片
    const rescue = snap.rescue;
    if (dom.rescueCard && rescue) {
      dom.rescueCard.hidden = !rescue.visible;
      if (rescue.visible) {
        const rStatusMap = {
          idle: ['待核验同源密钥', 'warn'],
          checking: ['正在核验…', 'accent'],
          vault_locked: ['请先解锁保险库', 'warn'],
          hdc_disconnected: ['请先连接无线调试', 'warn'],
          matched: ['同源密钥已匹配 · 一键原地复活', 'good'],
          not_installed: ['未安装目标应用', 'warn'],
          unknown: ['签名状态未知', 'warn'],
          mismatch: ['9568332 签名不匹配', 'danger'],
          key_missing: ['原签名私钥缺失', 'danger'],
          running: ['正在原地复活…', 'accent'],
          rescued: ['已原地复活', 'good'],
          installed_launch_failed: ['已安装 · 唤醒失败', 'warn'],
          error: ['续签中断', 'danger'],
        };
        const [rText, rTone] = rStatusMap[rescue.status] || ['待核验同源密钥', 'warn'];
        setStatus(dom.rescueStatusBadge, rText, rTone);

        if (dom.rescueStatusDesc) {
          if (rescue.status === 'vault_locked') {
            dom.rescueStatusDesc.textContent =
              '口令保险库已锁定，请先在右侧输入口令解锁以验证原 P-256 签名私钥（绝不会静默生成新密钥）。';
          } else if (rescue.status === 'hdc_disconnected') {
            dom.rescueStatusDesc.textContent =
              '请先在第 2 步连接无线调试，本页将自动调用 bundle-info 核验已装应用签名与本机密钥是否同源。';
          } else if (rescue.status === 'matched') {
            dom.rescueStatusDesc.textContent = snap.install.hap
              ? '请勿卸载！同源 P-256 签名私钥与已装应用匹配，使用同源密钥原位覆盖安装可保留应用数据与授权。'
              : '同源 P-256 签名私钥已匹配！请选择 ShellBroker .hap 安装包（未签名或已签名均可）后点击「同源密钥已匹配 · 一键原地复活」。';
          } else if (rescue.status === 'not_installed') {
            dom.rescueStatusDesc.textContent =
              '当前设备未安装目标 ShellBroker 应用，无需原地急救，请直接使用第 4 步首次安装。';
          } else if (rescue.status === 'unknown') {
            dom.rescueStatusDesc.textContent =
              '未能确认已装 ShellBroker 的签名身份（appId 缺失或不可读），出于安全已禁止原位急救，请重新检测。';
          } else if (rescue.status === 'mismatch' || rescue.status === 'key_missing') {
            dom.rescueStatusDesc.textContent =
              rescue.error ||
              '已装应用签名密钥（appId）与本机不匹配（9568332），需手动卸载旧版后重装（本工具绝不自动卸载）。';
          } else if (rescue.status === 'installed_launch_failed') {
            dom.rescueStatusDesc.textContent =
              '原位覆盖安装已成功，但自动唤醒应用失败，请在桌面手动点击打开应用。';
          } else if (rescue.status === 'rescued') {
            dom.rescueStatusDesc.textContent =
              '已完成同源密钥原位覆盖安装并唤醒应用，原有授权与数据已保留。';
          }
        }
        if (dom.rescueExpiredCertWrap) {
          dom.rescueExpiredCertWrap.hidden = !rescue.hasExpiredCert;
        }
        if (dom.rescueProgressText) {
          dom.rescueProgressText.hidden = !rescue.progress;
          dom.rescueProgressText.textContent = rescue.progress || '';
        }
        if (dom.rescueError) {
          dom.rescueError.hidden = !rescue.error;
          dom.rescueError.textContent = rescue.error || '';
        }
        if (dom.btnRescueRun) {
          const canRunRescue =
            rescue.status === 'matched' &&
            Boolean(snap.install.hap) &&
            rescue.status !== 'running';
          dom.btnRescueRun.disabled = !canRunRescue;
          dom.btnRescueRun.textContent =
            rescue.status === 'running'
              ? '正在执行原地复活…'
              : '同源密钥已匹配 · 一键原地复活';
        }
      }
    }

    // Advanced Opt-In Toggles (BOTH Default OFF)
    renderExpiryReminderUi(
      {
        checkbox: dom.chkExpiryReminder,
        statusEl: dom.expiryReminderStatus,
        errorEl: dom.expiryReminderError,
      },
      {
        enabled: Boolean(snap.preferences?.expiryReminderEnabled),
        error: snap.expiryReminderError || '',
        hostSupported: hostBridge.hasMethod('scheduleExpiryReminder'),
      }
    );
    if (dom.chkForegroundAutoRenew) {
      dom.chkForegroundAutoRenew.checked = Boolean(snap.preferences?.autoRenewEnabled);
      dom.chkForegroundAutoRenew.disabled = snap.vaultSummary?.persistenceState !== 'unlocked';
    }
    if (dom.autoRenewJwtStatus) {
      if (snap.auth.status === 'authorized' && snap.auth.sessionExpiry) {
        dom.autoRenewJwtStatus.textContent = `当前华为会话：${snap.auth.sessionExpiry.label}（不承诺跨过期自动免登）`;
      } else if (snap.auth.status === 'locked') {
        dom.autoRenewJwtStatus.textContent = '当前华为会话：保险库已锁定（锁定期间绝不后台运行）';
      } else {
        dom.autoRenewJwtStatus.textContent = '当前华为会话：未登录';
      }
    }
    if (dom.autoRenewStatusText) {
      if (!snap.preferences?.autoRenewEnabled) {
        dom.autoRenewStatusText.textContent =
          snap.vaultSummary?.persistenceState !== 'unlocked'
            ? '默认关闭 · 需先启用并解锁口令保险库'
            : '默认关闭';
      } else if (snap.autoRenew?.status === 'running') {
        dom.autoRenewStatusText.textContent = '前台自动同密钥续签执行中…';
      } else if (snap.autoRenew?.status === 'done') {
        dom.autoRenewStatusText.textContent = snap.autoRenew.lastResult || '已完成前台同源密钥续签';
      } else if (snap.autoRenew?.lastResult) {
        dom.autoRenewStatusText.textContent = snap.autoRenew.lastResult;
      } else {
        dom.autoRenewStatusText.textContent = '已开启 · 仅在前台解锁且临期时自动续签';
      }
    }
    if (dom.autoRenewError) {
      const arErr = snap.autoRenew?.error || '';
      dom.autoRenewError.hidden = !arErr;
      dom.autoRenewError.textContent = arErr;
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
    renderAdaptivePrepUi(
      {
        devModeCard: dom.prepDevmodeCard,
        devModeDoneBar: dom.prepDevmodeDoneBar,
        wirelessCard: dom.prepWirelessCard,
        wirelessBadge: dom.prepWirelessBadge,
      },
      {
        env: snap.env,
        devModeConfirmed: Boolean(snap.preferences?.devModeConfirmed),
      }
    );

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
    if (isLocked) {
      stopAuthTimers();
    } else if (isAuthed) {
      stopTimer('auth');
      if (!snap.auth.reauthStateId) {
        stopTimer('reauth');
      }
    } else {
      stopTimer('reauth');
    }
    dom.authAuthorizedBox.hidden = !isAuthed;
    dom.authLockedBox.hidden = !isLocked;
    dom.authLoginBox.hidden = isAuthed || isLocked;

    if (isAuthed) {
      renderAccountTierBadge(dom.authTierBadge, snap.auth);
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

      if (dom.authExpiryRow && dom.authExpiryText) {
        const exp = snap.auth.sessionExpiry;
        dom.authExpiryRow.hidden = !exp;
        if (exp) {
          dom.authExpiryText.textContent = exp.label;
          dom.authExpiryText.className = exp.tone
            ? `tabular status-text is-${exp.tone}`
            : 'tabular';
        }
      }

      renderDeveloperVerifyCallout(
        {
          box: dom.authVerifyCallout,
          enrollLink: dom.btnAuthEnroll,
          refreshBtn: dom.btnAuthVerifyRefresh,
        },
        snap.auth
      );

      const hasValidReauthUrl = isValidHuaweiLoginUrl(snap.auth.reauthLoginUrl);
      if (dom.btnAuthReauth) {
        dom.btnAuthReauth.hidden = !(snap.auth.needsReauth && hasValidReauthUrl);
        if (snap.auth.needsReauth && hasValidReauthUrl) {
          dom.btnAuthReauth.href = isDemo ? '#demo-huawei-reauth' : snap.auth.reauthLoginUrl;
          if (isDemo) {
            dom.btnAuthReauth.removeAttribute('target');
          } else {
            dom.btnAuthReauth.setAttribute('target', '_blank');
          }
        } else {
          dom.btnAuthReauth.href = '#';
        }
      }
      if (
        snap.auth.needsReauth &&
        !hasValidReauthUrl &&
        snap.pair.status === 'approved' &&
        !reauthPrepareInFlight &&
        !reauthAutoAttempted
      ) {
        reauthAutoAttempted = true;
        queueMicrotask(() => {
          prepareNearExpiryReauthLink();
        });
      }
      if (!snap.auth.needsReauth) {
        reauthAutoAttempted = false;
      }
    } else {
      reauthAutoAttempted = false;
      if (dom.authVerifyCallout) dom.authVerifyCallout.hidden = true;
      if (dom.btnAuthReauth) dom.btnAuthReauth.hidden = true;
    }
    dom.authError.hidden = !snap.auth.error;
    dom.authError.textContent = snap.auth.error || '';

    const validLoginHref = isValidHuaweiLoginUrl(snap.auth.loginUrl);
    const isAuthReady = snap.auth.status === 'pending' && validLoginHref;
    const isRenewalFlow = Boolean(snap.auth.needsReauth || snap.auth.status === 'expired');
    if (dom.authReadyHint) {
      dom.authReadyHint.hidden = !isAuthReady;
      if (isAuthReady) {
        dom.authReadyHint.textContent = isRenewalFlow
          ? '续约授权通道已就绪，点击下方按钮重新授权后将自动返回。'
          : '授权通道已就绪，点击下方按钮完成授权后将自动返回。';
      }
    }
    if (dom.btnOpenHuaweiLogin) {
      dom.btnOpenHuaweiLogin.hidden = !isAuthReady;
      dom.btnOpenHuaweiLogin.textContent = isRenewalFlow
        ? '重新授权续约 ↗'
        : '一键跳转华为账号授权 ↗';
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
      const pState = snap.vaultSummary?.persistenceState || 'session-only';
      const vaultUnlocked = pState === 'unlocked';
      dom.authPassphraseWrap.hidden = !wantPersist || vaultUnlocked;
      syncPassphraseInputAutocomplete(dom.authSavePassphrase, { locked: pState === 'locked' });
      if (dom.btnAuthGenPassphrase) {
        dom.btnAuthGenPassphrase.hidden = pState !== 'session-only';
      }
      renderPassphraseStrengthHint(
        dom.authSavePassphraseHint,
        dom.authSavePassphrase?.value || '',
        { creating: !dom.authPassphraseWrap.hidden && pState !== 'locked' }
      );
      if (dom.authPersistHint) {
        dom.authPersistHint.textContent = wantPersist && vaultUnlocked ? '口令保险库已就绪' : '';
      }
    }

    // Auto-prepare 1-tap Huawei auth URL as soon as Step 3 activates while paired & idle/expired
    if (
      !suppressAutoPrepareAuth &&
      snap.activeStep === 'auth' &&
      snap.pair.status === 'approved' &&
      (snap.auth.status === 'idle' || snap.auth.status === 'expired') &&
      !authPrepareInFlight
    ) {
      queueMicrotask(() => {
        prepareAuthLink({ auto: true });
      });
    }

    // ---- Step 4: Install ----
    renderAccountTierBadge(dom.installTierBadge, snap.auth);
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
    const installErrText = snap.install.error || '';
    dom.installError.hidden = !installErrText;
    dom.installError.textContent = installErrText;
    if (installErrText && installErrText !== lastInstallError) {
      if (typeof dom.installError.scrollIntoView === 'function') {
        dom.installError.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      }
    }
    lastInstallError = installErrText;

    const prevQuotaKey = lastQuotaRecoveryKey;
    lastQuotaRecoveryKey = renderQuotaRecovery(
      {
        box: dom.quotaRecoveryBox,
        title: dom.quotaRecoveryTitle,
        count: dom.quotaRecoveryCount,
        hint: dom.quotaRecoveryHint,
        list: dom.quotaRecoveryList,
        empty: dom.quotaRecoveryEmpty,
      },
      snap.quotaRecovery,
      {
        doc: document,
        prevKey: prevQuotaKey,
        onDelete: (candidateId) => {
          controller?.deleteQuotaCandidateAndRetry(candidateId).catch(() => {});
        },
      }
    );
    if (snap.quotaRecovery && !prevQuotaKey) {
      if (typeof dom.quotaRecoveryBox?.scrollIntoView === 'function') {
        dom.quotaRecoveryBox.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      }
    }

    renderDeveloperVerifyCallout(
      {
        box: dom.installVerifyCallout,
        enrollLink: dom.btnInstallEnroll,
        refreshBtn: dom.btnInstallVerifyRefresh,
      },
      snap.auth
    );

    const showInstallReauth =
      snap.install.errorCode === 'TOKEN_EXPIRED' ||
      (snap.activeStep === 'install' &&
        (snap.auth.status === 'expired' ||
          (snap.auth.status === 'pending' && snap.auth.needsReauth)));
    if (dom.installReauthCallout) {
      dom.installReauthCallout.hidden = !showInstallReauth;
      if (showInstallReauth) {
        const armedUrl = isValidHuaweiLoginUrl(snap.auth.loginUrl)
          ? snap.auth.loginUrl
          : isValidHuaweiLoginUrl(snap.auth.reauthLoginUrl)
            ? snap.auth.reauthLoginUrl
            : '';
        if (dom.btnInstallReauthLink) {
          dom.btnInstallReauthLink.hidden = !armedUrl;
          dom.btnInstallReauthLink.href = armedUrl
            ? isDemo
              ? '#demo-huawei-reauth'
              : armedUrl
            : '#';
        }
        if (
          !armedUrl &&
          snap.pair.status === 'approved' &&
          snap.auth.status === 'expired' &&
          !authPrepareInFlight &&
          !installReauthAutoAttempted
        ) {
          installReauthAutoAttempted = true;
          queueMicrotask(() => {
            prepareAuthLink({ auto: false });
          });
        }
      } else {
        installReauthAutoAttempted = false;
      }
    }

    const hap = snap.install.hap;
    dom.hapInspectCard.hidden = !hap;
    renderHapResignBadge(dom.hapResignBadge, hap);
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
      const isSignError = snap.install.status === 'error';
      const signPct = isSignError ? 0 : snap.install.signProgress.percent || 0;
      const signPhase = isSignError ? '' : snap.install.signProgress.phase || '';
      dom.signProgressWrap.hidden = isSignError || (!busySign && signPct === 0);
      dom.signProgressPhase.textContent = signPhase;
      dom.signProgressPct.textContent = `${signPct}%`;
      dom.signProgressBar.value = signPct;
      const disableSignActions =
        busySign ||
        Boolean(snap.quotaRecovery?.deletingId) ||
        snap.install.status === 'installing' ||
        (snap.install.abiCheck && !snap.install.abiCheck.compatible);
      dom.btnSignHap.disabled = disableSignActions;

      // Pre-flight signature match / 9568332 prediction banner
      if (dom.hapSigCheckBox && dom.hapSigCheckText) {
        const sc = snap.install.signatureCheck;
        if (sc && sc.status === 'mismatch') {
          dom.hapSigCheckBox.hidden = false;
          dom.hapSigCheckBox.className = 'inline-callout is-danger';
          dom.hapSigCheckText.textContent =
            '预检警告（9568332）：已装应用的签名公钥（appId）与本机 P-256 密钥不匹配，覆盖安装会被拦截；如需安装请先手动备份并卸载旧版。';
        } else if (sc && sc.status === 'match') {
          dom.hapSigCheckBox.hidden = false;
          dom.hapSigCheckBox.className = 'inline-callout is-good';
          dom.hapSigCheckText.textContent =
            '签名预检通过：已装应用与本机同源 P-256 私钥匹配，原位覆盖安装（bm install -r）可保留全部数据与授权。';
        } else {
          dom.hapSigCheckBox.hidden = true;
          dom.hapSigCheckText.textContent = '';
        }
      }

      // Unverified 14-day pre-sign consent checkbox & AGREEMENT_REQUIRED confirmation card
      if (dom.unverifiedConsentRow) {
        dom.unverifiedConsentRow.hidden = snap.auth.realName !== false;
      }
      if (dom.chkUnverifiedAgreement) {
        dom.chkUnverifiedAgreement.checked = Boolean(snap.auth.unverifiedAgreementAccepted);
      }
      if (dom.unverifiedAgreementBox) {
        dom.unverifiedAgreementBox.hidden = !snap.install.agreementRequired;
      }

      if (dom.vaultRequiredCallout) {
        const pState = snap.vaultSummary?.persistenceState || 'session-only';
        const needVault =
          Boolean(snap.install.vaultRequiredForSigning) ||
          snap.install.errorCode === 'VAULT_REQUIRED_FOR_SIGNING' ||
          pState !== 'unlocked';
        dom.vaultRequiredCallout.hidden = !needVault;
        if (needVault) {
          const isLocked = pState === 'locked';
          if (dom.vaultRequiredTitle) {
            dom.vaultRequiredTitle.textContent = isLocked
              ? '请先解锁本地口令保险库后再签名'
              : '首次签名需先创建并解锁本地口令保险库';
          }
          if (dom.vaultRequiredDesc) {
            dom.vaultRequiredDesc.textContent = isLocked
              ? '本地口令保险库当前处于锁定状态，输入已保存的本地口令（可由系统密码保险箱自动填充）解锁后，即可使用同源 P-256 私钥签名与续签。'
              : '请勿卸载！设置本地口令保存同源 P-256 私钥后，调试证书到期续签时可直接原位覆盖并尽量保留应用数据与授权。不强制复杂度，可输入简短数字 PIN，也可交给系统密码保险箱记住。';
          }
          if (dom.installVaultPassphraseLabel) {
            dom.installVaultPassphraseLabel.textContent = isLocked
              ? '本地口令（已锁定，支持系统密码保险箱自动填充）'
              : PASSPHRASE_LABEL_CREATE;
          }
          syncPassphraseInputAutocomplete(dom.installVaultPassphrase, { locked: isLocked });
          renderPassphraseStrengthHint(
            dom.installVaultPassphraseHint,
            dom.installVaultPassphrase?.value || '',
            { creating: !isLocked }
          );
          if (dom.btnInstallUnlockVault) {
            dom.btnInstallUnlockVault.textContent = isLocked ? '解锁保险库' : '创建并解锁保险库';
          }
          if (dom.btnInstallGenPassphrase) {
            dom.btnInstallGenPassphrase.hidden = pState !== 'session-only';
          }
        }
      }

      renderProfileExpiryUi(
        {
          badge: dom.hapProfileExpiryBadge,
          signedBadge: dom.signedExpiryBadge,
          renewalBox: dom.profileRenewalBox,
          renewalText: dom.profileRenewalText,
          renewBtn: dom.btnRenewProfile,
        },
        snap.install.profileExpiry,
        {
          busy: disableSignActions,
          certNotReusable: snap.install.errorCode === 'CERT_NOT_REUSABLE',
          hasSigningKey: Boolean(snap.vaultSummary?.hasSigningKey),
          signatureMismatch: snap.install.signatureCheck?.status === 'mismatch',
        }
      );
    } else {
      if (dom.vaultRequiredCallout) {
        dom.vaultRequiredCallout.hidden = true;
      }

      renderProfileExpiryUi(
        {
          badge: dom.hapProfileExpiryBadge,
          signedBadge: dom.signedExpiryBadge,
          renewalBox: dom.profileRenewalBox,
          renewalText: dom.profileRenewalText,
          renewBtn: dom.btnRenewProfile,
        },
        null
      );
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
    let timerRef = null;
    timerRef = setInterval(async () => {
      const myTimer = timerRef;
      try {
        if (pairPollTimer !== myTimer) return;
        const res = await controller.pollPairOnce();
        if (res.status === 'approved') {
          if (pairPollTimer === myTimer) stopTimer('pair');
          await resumePendingAuthIfPresent();
        } else if (res.status === 'denied' || res.status === 'expired') {
          if (pairPollTimer === myTimer) stopTimer('pair');
        }
      } catch {
        // Keep polling gracefully on transient hiccups
      }
    }, POLL_MS);
    pairPollTimer = timerRef;
  }

  function startHdcPolling() {
    stopTimer('hdc');
    let timerRef = null;
    timerRef = setInterval(async () => {
      const myTimer = timerRef;
      try {
        if (hdcPollTimer !== myTimer) return;
        const res = await controller.pollHdcOnce();
        if (res.status === 'connected' || res.status === 'error') {
          if (hdcPollTimer === myTimer) stopTimer('hdc');
        }
      } catch {
        if (hdcPollTimer === myTimer) stopTimer('hdc');
      }
    }, POLL_MS);
    hdcPollTimer = timerRef;
  }

  function startAuthPolling(explicitStateId = '', { reauth = false } = {}) {
    return authPollManager.startAuthPolling(explicitStateId, { reauth });
  }

  // Explicit backup confirmation state for newly created / generated vault passphrases (P1 #1)
  const generatedPassphraseMap = new WeakMap();
  let backupPassphrasePlain = '';
  let backupPassphraseRevealed = false;
  let activeBackupController = null;

  function clearPassphraseBackupDom() {
    backupPassphrasePlain = '';
    backupPassphraseRevealed = false;
    if (dom.passphraseBackupValue) {
      dom.passphraseBackupValue.textContent = '••••••••••••••••';
    }
    if (dom.btnPassphraseBackupToggle) {
      dom.btnPassphraseBackupToggle.textContent = '显示口令';
    }
    if (dom.passphraseBackupCopyStatus) {
      dom.passphraseBackupCopyStatus.textContent = '';
    }
    if (dom.passphraseBackupCard) {
      dom.passphraseBackupCard.hidden = true;
    }
  }

  function showPassphraseBackupCard(passphrase, { generated = false, stored = false } = {}) {
    if (!passphrase || !dom.passphraseBackupCard) return;
    backupPassphrasePlain = String(passphrase);
    backupPassphraseRevealed = Boolean(generated);
    if (dom.passphraseBackupTitle) {
      dom.passphraseBackupTitle.textContent = stored
        ? '已新建本地口令（请确认密码管理器已记住）'
        : '请立即复制备份本次新建的本地口令';
    }
    if (dom.passphraseBackupDesc) {
      dom.passphraseBackupDesc.textContent = stored
        ? '已请求系统/浏览器密码保险箱保存此口令；为防环境未接管保存，仍建议先核对或复制备份后再关闭此提示。'
        : '当前浏览器环境未自动接管密码保存。请立即复制或手动记下此口令，否则下次锁定后将无法解封同源 P-256 签名私钥！';
    }
    if (dom.passphraseBackupValue) {
      dom.passphraseBackupValue.textContent = backupPassphraseRevealed
        ? backupPassphrasePlain
        : '••••••••••••••••';
    }
    if (dom.btnPassphraseBackupToggle) {
      dom.btnPassphraseBackupToggle.textContent = backupPassphraseRevealed ? '隐藏口令' : '显示口令';
    }
    if (dom.passphraseBackupCopyStatus) {
      dom.passphraseBackupCopyStatus.textContent = '';
    }
    dom.passphraseBackupCard.hidden = false;
    if (typeof dom.passphraseBackupCard.scrollIntoView === 'function') {
      dom.passphraseBackupCard.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }
  }

  const passphraseBackupGuard = createPassphraseBackupGuard({
    storeCredential: maybeStoreVaultCredential,
    isSessionStillActive: () =>
      Boolean(
        controller &&
          controller === activeBackupController &&
          controller.vault?.isPersistentUnlocked?.()
      ),
    onShow: showPassphraseBackupCard,
    onClear: clearPassphraseBackupDom,
  });

  function clearPassphraseBackupCard() {
    passphraseBackupGuard.invalidate();
  }

  dom.btnPassphraseBackupToggle?.addEventListener('click', () => {
    if (!backupPassphrasePlain || !dom.passphraseBackupValue) return;
    backupPassphraseRevealed = !backupPassphraseRevealed;
    dom.passphraseBackupValue.textContent = backupPassphraseRevealed
      ? backupPassphrasePlain
      : '••••••••••••••••';
    if (dom.btnPassphraseBackupToggle) {
      dom.btnPassphraseBackupToggle.textContent = backupPassphraseRevealed ? '隐藏口令' : '显示口令';
    }
  });

  dom.btnPassphraseBackupCopy?.addEventListener('click', async () => {
    const plainSnapshot = backupPassphrasePlain;
    const copyEpoch = passphraseBackupGuard.currentEpoch();
    if (!plainSnapshot) return;
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        await navigator.clipboard.writeText(plainSnapshot);
        if (passphraseBackupGuard.currentEpoch() !== copyEpoch) return;
        if (dom.passphraseBackupCopyStatus) {
          dom.passphraseBackupCopyStatus.textContent = '已复制';
        }
        return;
      }
    } catch {
      // Fallback hint below
    }
    if (passphraseBackupGuard.currentEpoch() !== copyEpoch || !backupPassphrasePlain) return;
    backupPassphraseRevealed = true;
    if (dom.passphraseBackupValue) {
      dom.passphraseBackupValue.textContent = backupPassphrasePlain;
    }
    if (dom.btnPassphraseBackupToggle) {
      dom.btnPassphraseBackupToggle.textContent = '隐藏口令';
    }
    if (dom.passphraseBackupCopyStatus) {
      dom.passphraseBackupCopyStatus.textContent = '请长按上方明文手动复制';
    }
  });

  dom.btnPassphraseBackupConfirm?.addEventListener('click', () => {
    clearPassphraseBackupCard();
  });

  async function finalizeCreatedVaultPassphrase(inputEl, pass, res, submitEpoch, submitController) {
    const wasGenerated = Boolean(inputEl && generatedPassphraseMap.get(inputEl) === pass);
    if (inputEl) {
      generatedPassphraseMap.delete(inputEl);
      inputEl.type = 'password';
      inputEl.value = '';
    }
    if (res?.created) {
      if (controller !== submitController || passphraseBackupGuard.currentEpoch() !== submitEpoch) {
        return;
      }
      activeBackupController = submitController;
      await passphraseBackupGuard.handleCreated(pass, {
        generated: wasGenerated,
        expectedEpoch: submitEpoch,
      });
    }
  }

  async function handleLockVault() {
    clearPassphraseBackupCard();
    suppressAutoPrepareAuth = true;
    stopAuthTimers();
    clearPendingAuthStorage();
    if (!controller) return;
    await controller.lockVaultSession();
  }

  async function handleLogout() {
    clearPassphraseBackupCard();
    suppressAutoPrepareAuth = true;
    stopAuthTimers();
    clearPendingAuthStorage();
    if (!controller) return;
    await controller.logout();
  }

  async function handleWipeIdentity({ deleteRemoteCert = false } = {}) {
    clearPassphraseBackupCard();
    suppressAutoPrepareAuth = true;
    stopAuthTimers();
    clearPendingAuthStorage();
    if (!controller) return;
    await controller.wipeIdentity({ deleteRemoteCert });
  }

  async function resumePendingAuthIfPresent() {
    const pendingId = authPollManager.getPendingStateId();
    if (pendingId && location.hash === '#auth-done') {
      try {
        const res = await controller.pollAuthOnce(pendingId);
        if (res.status === 'authorized') {
          authPollManager.clearPendingAuthStorageIfMatches(pendingId);
          controller.setNotice('good', '华为授权已完成并同步至本机。');
          history.replaceState(null, '', location.pathname + location.search);
        }
      } catch {
        // ignore
      }
    }
  }

  async function initController({ keepVault = true } = {}) {
    clearPassphraseBackupCard();
    stopAllTimers();
    suppressAutoPrepareAuth = false;
    controller?.reset();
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
      hostBridge,
      initialEnv,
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
        await authPollManager.handleBroadcastAuthDone();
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
      if (step === 'auth') {
        suppressAutoPrepareAuth = false;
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

  // Step 2 Adaptive Prep Card events (openSettings / confirmDevMode / scanPorts)
  dom.btnOpenAboutDevice?.addEventListener('click', async () => {
    const res = await hostBridge.openSettings('about_device');
    if (dom.prepDevmodeHint) {
      dom.prepDevmodeHint.hidden = false;
      dom.prepDevmodeHint.textContent = res.ok
        ? '已尝试打开系统「关于本机」，连点 7 次软件版本并重启后即可继续。'
        : '请手动打开手机「设置 → 关于本机」，连续点击 7 次「软件版本」并重启手机。';
    }
  });

  dom.btnConfirmDevmode?.addEventListener('click', async () => {
    await controller?.confirmDevModeEnabled();
  });

  dom.btnReopenDevmode?.addEventListener('click', async () => {
    await controller?.reopenDevModeGuide();
  });

  dom.btnOpenWirelessSettings?.addEventListener('click', async () => {
    const res = await hostBridge.openSettings('system_wireless_commissioning');
    if (dom.wirelessScanStatus) {
      dom.wirelessScanStatus.hidden = false;
      dom.wirelessScanStatus.textContent = res.ok
        ? '已尝试打开「无线调试」，开启开关后点击「自动探测端口」或手动填入 5 位端口。'
        : '请手动前往「设置 → 系统 → 开发者选项 → 无线调试」开启开关并查看 5 位端口号。';
    }
  });

  dom.btnScanWirelessPorts?.addEventListener('click', async () => {
    if (dom.wirelessScanStatus) {
      dom.wirelessScanStatus.hidden = false;
      dom.wirelessScanStatus.textContent = '正在探测本机无线调试端口…';
    }
    if (isDemo && !hostBridge.hasMethod('scanPorts')) {
      if (dom.hdcTargetInput) dom.hdcTargetInput.value = '38921';
      if (dom.wirelessScanStatus) {
        dom.wirelessScanStatus.textContent = '演练模式已探测并自动填入端口 38921。';
      }
      return;
    }
    const res = await hostBridge.scanPorts();
    if (res.ok && res.ports.length > 0) {
      if (dom.hdcTargetInput) {
        dom.hdcTargetInput.value = String(res.ports[0]);
      }
      if (dom.wirelessScanStatus) {
        dom.wirelessScanStatus.textContent =
          res.ports.length === 1
            ? `已自动探测并填入无线调试端口 ${res.ports[0]}。`
            : `已探测到端口 ${res.ports.join('、')}，已自动填入 ${res.ports[0]}。`;
      }
    } else if (dom.wirelessScanStatus) {
      dom.wirelessScanStatus.textContent =
        res.error === 'UNAVAILABLE'
          ? '当前普通浏览器不支持本机端口探测，请手动输入「无线调试」页面显示的 5 位端口号。'
          : res.readable === false
            ? '当前系统限制自动读取端口列表，请点击左侧「打开无线调试设置」查看 5 位端口号后手动填入。'
            : '未探测到活跃无线调试端口，请确认已开启「无线调试」开关或手动输入 5 位端口。';
    }
  });

  // ShellBroker Rescue Card events
  dom.btnOpenRescue?.addEventListener('click', () => {
    controller?.openShellBrokerRescue().catch(() => {});
  });

  dom.btnRescueClose?.addEventListener('click', () => {
    controller?.closeShellBrokerRescue();
  });

  dom.btnRescueRecheck?.addEventListener('click', () => {
    controller?.refreshShellBrokerRescue({ userOpened: true }).catch(() => {});
  });

  dom.btnRescuePickHap?.addEventListener('click', () => {
    dom.hapFileInput?.click();
  });

  dom.btnRescueRun?.addEventListener('click', () => {
    controller
      ?.runShellBrokerRescue({
        deleteExpiredCert: Boolean(dom.chkRescueDeleteExpiredCert?.checked),
        acceptUnverifiedAgreement: Boolean(dom.chkUnverifiedAgreement?.checked),
      })
      .catch(() => {});
  });

  // P0-5: Abort in-flight signing/install/auto-renew immediately on tab backgrounding
  document.addEventListener('visibilitychange', () => {
    controller?.handleVisibilityChange(document.visibilityState);
  });

  // Advanced Opt-In Toggles (BOTH Default OFF)
  dom.chkExpiryReminder?.addEventListener('change', async () => {
    if (!controller) return;
    await applyExpiryReminderToggle({
      wantOn: Boolean(dom.chkExpiryReminder.checked),
      controller,
      elements: {
        checkbox: dom.chkExpiryReminder,
        statusEl: dom.expiryReminderStatus,
        errorEl: dom.expiryReminderError,
      },
      hostSupported: hostBridge.hasMethod('scheduleExpiryReminder'),
    });
  });

  // Inline Step 4 vault unlock/create form (P0-3 VAULT_REQUIRED_FOR_SIGNING prompt)
  dom.installVaultPassphrase?.addEventListener('input', () => {
    if (generatedPassphraseMap.get(dom.installVaultPassphrase) !== dom.installVaultPassphrase.value) {
      generatedPassphraseMap.delete(dom.installVaultPassphrase);
    }
    const pState = controller?.state?.vaultSummary?.persistenceState || 'session-only';
    renderPassphraseStrengthHint(dom.installVaultPassphraseHint, dom.installVaultPassphrase.value, {
      creating: pState !== 'locked',
    });
  });

  dom.installVaultForm?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if (!controller) return;
    const submitController = controller;
    const submitEpoch = passphraseBackupGuard.currentEpoch();
    const pass = dom.installVaultPassphrase?.value || '';
    if (dom.installVaultError) {
      dom.installVaultError.hidden = true;
      dom.installVaultError.textContent = '';
    }
    try {
      const res = await submitController.unlockOrEnableVault(pass);
      await finalizeCreatedVaultPassphrase(dom.installVaultPassphrase, pass, res, submitEpoch, submitController);
      renderPassphraseStrengthHint(dom.installVaultPassphraseHint, '', { creating: false });
    } catch (err) {
      if (dom.installVaultError) {
        dom.installVaultError.hidden = false;
        dom.installVaultError.textContent = err instanceof Error ? err.message : String(err);
      }
    }
  });

  dom.chkForegroundAutoRenew?.addEventListener('change', async () => {
    if (!controller) return;
    const wantOn = Boolean(dom.chkForegroundAutoRenew.checked);
    if (dom.autoRenewError) {
      dom.autoRenewError.hidden = true;
      dom.autoRenewError.textContent = '';
    }
    try {
      await controller.setAutoRenewEnabled(wantOn);
      if (wantOn) {
        await controller.runForegroundAutoRenewIfEligible({
          isForeground: document.visibilityState !== 'hidden',
          acceptUnverifiedAgreement: Boolean(dom.chkUnverifiedAgreement?.checked),
        });
      }
    } catch (err) {
      dom.chkForegroundAutoRenew.checked = false;
      if (dom.autoRenewError) {
        dom.autoRenewError.hidden = false;
        dom.autoRenewError.textContent = err instanceof Error ? err.message : String(err);
      }
    }
  });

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
      (controller.state.activeStep !== 'auth' ||
        (controller.state.auth.status !== 'idle' && controller.state.auth.status !== 'expired'))
    ) {
      return null;
    }

    if (!auto) {
      suppressAutoPrepareAuth = false;
    }
    authPrepareInFlight = true;
    render(controller.getSnapshot());
    try {
      const site = getSelectedAuthSite();
      const wantPersist = Boolean(dom.chkAuthPersist?.checked);
      const vaultUnlocked = controller.vault.isPersistentUnlocked();
      // Vault creation/unlocking happens strictly via explicit form submit; never read unsubmitted inputs here.
      const persistTokens = wantPersist && vaultUnlocked;
      const res = await controller.startAuth(site, { persistTokens });
      if (!res || res.cancelled || !res.stateId) {
        return null;
      }
      authPollManager.setPendingStateId(res.stateId);
      startAuthPolling(res.stateId, { reauth: false });
      return res;
    } catch {
      // Error state is rendered via controller.state.auth.error
      return null;
    } finally {
      authPrepareInFlight = false;
      if (controller) render(controller.getSnapshot());
    }
  }

  async function prepareNearExpiryReauthLink() {
    if (!controller || reauthPrepareInFlight) return null;
    if (controller.state.pair.status !== 'approved') return null;
    if (controller.state.auth.status !== 'authorized' || !controller.state.auth.needsReauth) {
      return null;
    }

    reauthPrepareInFlight = true;
    try {
      const res = await controller.prepareReauthLink(controller.state.auth.site || 'cn');
      if (!res || res.cancelled || !res.stateId) {
        return null;
      }
      authPollManager.setPendingStateId(res.stateId);
      startAuthPolling(res.stateId, { reauth: true });
      return res;
    } catch {
      return null;
    } finally {
      reauthPrepareInFlight = false;
      if (controller) render(controller.getSnapshot());
    }
  }

  async function handleRefreshVerificationStatus() {
    if (!controller) return;
    const res = await controller.refreshAuth({ silent: false });
    if (res.restored) {
      if (controller.state.auth.realName === false) {
        controller.setNotice(
          'warn',
          '当前仍显示未完成实名认证，请在认证页提交通过后稍候再点「认证完成，刷新状态」。'
        );
      } else {
        controller.setNotice('good', '开发者实名认证状态已刷新，可继续本机签名。');
      }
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

  dom.authSavePassphrase?.addEventListener('input', () => {
    if (generatedPassphraseMap.get(dom.authSavePassphrase) !== dom.authSavePassphrase.value) {
      generatedPassphraseMap.delete(dom.authSavePassphrase);
    }
    const pState = controller?.state?.vaultSummary?.persistenceState || 'session-only';
    renderPassphraseStrengthHint(dom.authSavePassphraseHint, dom.authSavePassphrase.value, {
      creating: pState !== 'locked',
    });
  });

  dom.authPassphraseWrap?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if (!controller) return;
    const submitController = controller;
    const submitEpoch = passphraseBackupGuard.currentEpoch();
    const pass = dom.authSavePassphrase?.value || '';
    try {
      const res = await submitController.unlockOrEnableVault(pass);
      await finalizeCreatedVaultPassphrase(dom.authSavePassphrase, pass, res, submitEpoch, submitController);
      if (controller === submitController) {
        submitController.setAuthPersistenceOptions({ persist: true });
      }
      renderPassphraseStrengthHint(dom.authSavePassphraseHint, '', { creating: false });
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
      controller
        .runForegroundAutoRenewIfEligible({
          isForeground: document.visibilityState !== 'hidden',
          acceptUnverifiedAgreement: Boolean(dom.chkUnverifiedAgreement?.checked),
        })
        .catch(() => {});
    }
  });

  dom.btnAuthForgetLocked?.addEventListener('click', () => {
    handleLogout().catch(() => {});
  });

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
    if (controller?.state.auth.stateId && !authPollManager.getActiveTimers().auth) {
      startAuthPolling(controller.state.auth.stateId, { reauth: false });
    }
  });

  dom.btnDemoAuthComplete?.addEventListener('click', async () => {
    if (!isDemo || !transport || !controller) return;
    const myTimer = authPollManager.getActiveTimers().auth;
    const myStateId = controller.state.auth.stateId;
    transport.completeDemoAuth(myStateId);
    const res = await controller.pollAuthOnce(myStateId);
    if (res.status === 'authorized') {
      authPollManager.stopTimerIfCurrent('auth', myTimer);
      authPollManager.clearPendingAuthStorageIfMatches(myStateId);
    }
  });

  dom.btnAuthRefresh?.addEventListener('click', async () => {
    if (!controller) return;
    const res = await controller.refreshAuth({ silent: false });
    if (res.restored) {
      controller.setNotice('good', '静默续期成功。');
    }
  });

  dom.btnAuthVerifyRefresh?.addEventListener('click', () => {
    handleRefreshVerificationStatus();
  });

  dom.btnInstallVerifyRefresh?.addEventListener('click', () => {
    handleRefreshVerificationStatus();
  });

  dom.btnAuthReauth?.addEventListener('click', (ev) => {
    if (isDemo) {
      ev.preventDefault();
      controller?.setNotice('accent', '演练模式不跳转真实页面。');
      return;
    }
    const sid = controller?.state.auth.reauthStateId;
    if (sid && !authPollManager.getActiveTimers().reauth) {
      startAuthPolling(sid, { reauth: true });
    }
  });

  dom.btnInstallReauthLink?.addEventListener('click', (ev) => {
    if (isDemo) {
      ev.preventDefault();
      controller?.setNotice('accent', '演练模式不跳转真实页面，请前往第 3 步完成演练授权。');
      return;
    }
    if (controller?.state.auth.stateId) {
      if (!authPollManager.getActiveTimers().auth) {
        startAuthPolling(controller.state.auth.stateId, { reauth: false });
      }
    } else if (controller?.state.auth.reauthStateId && !authPollManager.getActiveTimers().reauth) {
      startAuthPolling(controller.state.auth.reauthStateId, { reauth: true });
    }
  });

  dom.btnInstallGoAuth?.addEventListener('click', () => controller?.setActiveStep('auth'));

  dom.btnAuthLogout?.addEventListener('click', () => {
    handleLogout().catch(() => {});
  });
  dom.btnAuthNext?.addEventListener('click', () => controller?.setActiveStep('install'));
  dom.btnAuthSkipOffline?.addEventListener('click', () => controller?.setActiveStep('install'));

  // Vault passphrase enable / unlock / lock controls
  dom.vaultPassphraseInput?.addEventListener('input', () => {
    if (generatedPassphraseMap.get(dom.vaultPassphraseInput) !== dom.vaultPassphraseInput.value) {
      generatedPassphraseMap.delete(dom.vaultPassphraseInput);
    }
    const pState = controller?.state?.vaultSummary?.persistenceState || 'session-only';
    renderPassphraseStrengthHint(dom.vaultPassphraseHint, dom.vaultPassphraseInput.value, {
      creating: pState === 'session-only',
    });
  });

  dom.vaultPassphraseForm?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if (!controller) return;
    const submitController = controller;
    const submitEpoch = passphraseBackupGuard.currentEpoch();
    const pass = dom.vaultPassphraseInput?.value || '';
    if (dom.vaultPassphraseError) {
      dom.vaultPassphraseError.hidden = true;
      dom.vaultPassphraseError.textContent = '';
    }
    try {
      const res = await submitController.unlockOrEnableVault(pass);
      await finalizeCreatedVaultPassphrase(dom.vaultPassphraseInput, pass, res, submitEpoch, submitController);
      renderPassphraseStrengthHint(dom.vaultPassphraseHint, '', { creating: false });
    } catch (err) {
      if (dom.vaultPassphraseError) {
        dom.vaultPassphraseError.hidden = false;
        dom.vaultPassphraseError.textContent = err instanceof Error ? err.message : String(err);
      }
    }
  });

  dom.btnVaultLock?.addEventListener('click', () => {
    handleLockVault().catch(() => {});
  });

  // Vault privacy buttons
  dom.btnVaultLogout?.addEventListener('click', () => {
    handleLogout().catch(() => {});
  });
  dom.btnVaultWipeOpen?.addEventListener('click', () => {
    dom.vaultWipeConfirm.hidden = !dom.vaultWipeConfirm.hidden;
  });
  dom.btnVaultWipeCancel?.addEventListener('click', () => {
    dom.vaultWipeConfirm.hidden = true;
  });
  dom.btnVaultWipeConfirm?.addEventListener('click', async () => {
    if (!controller) return;
    dom.vaultWipeConfirm.hidden = true;
    await handleWipeIdentity({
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
      controller
        .runForegroundAutoRenewIfEligible({
          isForeground: document.visibilityState !== 'hidden',
          acceptUnverifiedAgreement: Boolean(dom.chkUnverifiedAgreement?.checked),
        })
        .catch(() => {});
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

  dom.chkUnverifiedAgreement?.addEventListener('change', () => {
    controller?.setUnverifiedAgreementAccepted(Boolean(dom.chkUnverifiedAgreement.checked));
  });

  dom.btnAcceptUnverifiedAgreement?.addEventListener('click', () => {
    if (!controller) return;
    controller.setUnverifiedAgreementAccepted(true);
    controller.prepareAndSignHap({ acceptUnverifiedAgreement: true }).catch(() => {});
  });

  dom.btnSignHap?.addEventListener('click', () =>
    controller
      ?.prepareAndSignHap({
        acceptUnverifiedAgreement: Boolean(dom.chkUnverifiedAgreement?.checked),
      })
      .catch(() => {})
  );
  dom.btnRenewProfile?.addEventListener('click', () => {
    if (!controller) return;
    const action = dom.btnRenewProfile.getAttribute('data-renew-action') || '';
    const acceptAgreement = Boolean(dom.chkUnverifiedAgreement?.checked);
    if (action === 'reissue-same-key') {
      controller
        .prepareAndSignHap({
          reissueWithSameKey: true,
          acceptUnverifiedAgreement: acceptAgreement,
        })
        .catch(() => {});
    } else if (action === 'reissue-cert') {
      controller
        .prepareAndSignHap({
          forceRefreshProfile: false,
          acceptUnverifiedAgreement: acceptAgreement,
        })
        .catch(() => {});
    } else {
      controller
        .prepareAndSignHap({
          forceRefreshProfile: true,
          acceptUnverifiedAgreement: acceptAgreement,
        })
        .catch(() => {});
    }
  });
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

  // Wire unbiased CSPRNG random passphrase generator buttons (only visible in creating state)
  const wireRandomGenButton = (btnId, inputId) => {
    const btn = document.getElementById(btnId);
    const input = document.getElementById(inputId);
    if (!btn || !input) return;
    btn.addEventListener('click', () => {
      const pState = controller?.state?.vaultSummary?.persistenceState || 'session-only';
      if (pState !== 'session-only') return;
      const generated = generateStrongPassphrase(16);
      generatedPassphraseMap.set(input, generated);
      input.type = 'text';
      input.value = generated;
      input.focus();
      input.dispatchEvent(new Event('input', { bubbles: true }));
    });
  };
  wireRandomGenButton('btn-auth-gen-passphrase', 'auth-save-passphrase');
  wireRandomGenButton('btn-install-gen-passphrase', 'install-vault-passphrase');
  wireRandomGenButton('btn-vault-gen-passphrase', 'vault-passphrase-input');

  // Soft-keyboard (IME) viewport auto-lift: scroll focused inputs cleanly above IME without redundant bottom padding
  const isEditableField = (el) => {
    if (!el || typeof el.tagName !== 'string') return false;
    const tag = el.tagName.toUpperCase();
    if (tag === 'TEXTAREA' || tag === 'SELECT') return true;
    if (tag !== 'INPUT') return false;
    if (el.readOnly) return false;
    const t = String(el.type || 'text').toLowerCase();
    return !['checkbox', 'radio', 'button', 'submit', 'reset', 'file', 'hidden', 'range'].includes(t);
  };
  let imeScrollTimer = null;
  const scrollFocusedFieldAboveIme = (delayMs = 120) => {
    if (imeScrollTimer) {
      clearTimeout(imeScrollTimer);
      imeScrollTimer = null;
    }
    imeScrollTimer = setTimeout(() => {
      imeScrollTimer = null;
      const active = document.activeElement;
      if (isEditableField(active) && typeof active.scrollIntoView === 'function') {
        try {
          active.scrollIntoView({ behavior: 'smooth', block: 'center', inline: 'nearest' });
        } catch {
          active.scrollIntoView();
        }
      }
    }, delayMs);
  };
  document.addEventListener('focusin', (ev) => {
    if (isEditableField(ev.target)) {
      scrollFocusedFieldAboveIme(140);
    }
  });
  window.addEventListener('resize', () => {
    if (isEditableField(document.activeElement)) {
      scrollFocusedFieldAboveIme(60);
    }
  });
  if (window.visualViewport && typeof window.visualViewport.addEventListener === 'function') {
    window.visualViewport.addEventListener('resize', () => {
      if (isEditableField(document.activeElement)) {
        scrollFocusedFieldAboveIme(60);
      }
    });
  }

  await checkAndRequestStoragePersistence();
  await initController({ keepVault: true });
}

bootstrapApp();
