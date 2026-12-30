/**
 * Post-Callback Helper Page Script for auth-done.html.
 * Strict CSP compliant (default-src 'none'; script-src 'self'), zero inline styles, zero innerHTML, zero localStorage.
 * Inspects ?status=error vs ?status=ok, notifies Tab 1 via BroadcastChannel('sb-installer-auth-v1'),
 * and attempts window.close() only when not displaying an explicit failure hint.
 */

import { initThemeSelector } from './info_popover.js';

export const AUTH_CHANNEL_NAME = 'sb-installer-auth-v1';

export function parseAuthDoneStatus(search = '') {
  try {
    const params = new URLSearchParams(String(search || ''));
    const raw = String(params.get('status') || '').trim().toLowerCase();
    if (raw === 'error') return 'error';
    if (raw === 'ok') return 'ok';
  } catch {
    // Fall back to neutral copy on malformed query string
  }
  return 'neutral';
}

export function notifyAuthDone({
  BroadcastChannelCtor = globalThis.BroadcastChannel,
  win = globalThis.window,
  doc = globalThis.document,
  search = win?.location?.search || '',
} = {}) {
  const statusKind = parseAuthDoneStatus(search);
  const titleEl = doc?.getElementById?.('auth-done-title') || null;
  const leadEl = doc?.getElementById?.('auth-done-lead') || null;
  const statusEl = doc?.getElementById?.('auth-done-status') || null;
  const iconBox = doc?.getElementById?.('auth-done-icon') || null;
  const iconNeutral = doc?.getElementById?.('auth-done-icon-neutral') || null;
  const iconOk = doc?.getElementById?.('auth-done-icon-ok') || null;
  const iconError = doc?.getElementById?.('auth-done-icon-error') || null;
  const closeBtn = doc?.getElementById?.('btn-close-tab') || null;

  function setStatus(msg, tone = '') {
    if (!statusEl) return;
    statusEl.textContent = msg;
    statusEl.className = tone ? `auth-done-status is-${tone}` : 'auth-done-status';
  }

  function applyOutcomeUi() {
    if (statusKind === 'error') {
      if (doc && typeof doc.title === 'string') {
        doc.title = '授权回传失败 · HarmonyOS 无线调试控制台';
      }
      if (titleEl) titleEl.textContent = '华为账号授权未完成';
      if (leadEl) {
        leadEl.textContent = '授权回传失败或未能完成令牌校验，请返回安装台查看错误详情并重试。';
      }
      if (iconBox) iconBox.className = 'auth-done-icon is-error';
      if (iconNeutral) iconNeutral.hidden = true;
      if (iconOk) iconOk.hidden = true;
      if (iconError) iconError.hidden = false;
      setStatus('授权失败，正在通知原安装台标签页显示错误详情…', 'error');
      return;
    }

    if (statusKind === 'ok') {
      if (doc && typeof doc.title === 'string') {
        doc.title = '授权已完成 · HarmonyOS 无线调试控制台';
      }
      if (titleEl) titleEl.textContent = '华为账号授权已完成';
      if (leadEl) leadEl.textContent = '请返回安装台标签页继续操作（可直接关闭此页）。';
      if (iconBox) iconBox.className = 'auth-done-icon is-ok';
      if (iconNeutral) iconNeutral.hidden = true;
      if (iconOk) iconOk.hidden = false;
      if (iconError) iconError.hidden = true;
      setStatus('正在通知原安装台标签页…', 'ok');
      return;
    }

    if (titleEl) titleEl.textContent = '授权回传已处理';
    if (leadEl) leadEl.textContent = '授权回传已处理，请返回安装台查看结果（可直接关闭此页）。';
    if (iconBox) iconBox.className = 'auth-done-icon';
    if (iconNeutral) iconNeutral.hidden = false;
    if (iconOk) iconOk.hidden = true;
    if (iconError) iconError.hidden = true;
    setStatus('正在通知原安装台标签页…');
  }

  applyOutcomeUi();

  function tryClose() {
    let attempted = false;
    if (win && typeof win.close === 'function') {
      attempted = true;
      try {
        win.close();
      } catch {
        // Ignore browser restrictions on closing non-script-opened tabs
      }
    }
    return attempted;
  }

  let channel = null;
  let acked = false;

  if (typeof BroadcastChannelCtor === 'function') {
    try {
      channel = new BroadcastChannelCtor(AUTH_CHANNEL_NAME);
      channel.addEventListener?.('message', (ev) => {
        if (ev?.data?.type === 'sb-auth-ack') {
          acked = true;
          if (statusKind === 'error') {
            setStatus('失败状态已同步至安装台标签页，请返回安装台查看错误并重试。', 'error');
          } else if (statusKind === 'ok') {
            setStatus('已同步至安装台标签页，可直接关闭此页。', 'ok');
            tryClose();
          } else {
            setStatus('已同步至安装台标签页，请返回安装台查看结果。');
            tryClose();
          }
        }
      });
      channel.postMessage({ type: 'sb-auth-done', status: statusKind });
    } catch {
      channel = null;
    }
  } else if (statusKind === 'error') {
    setStatus('授权失败，请返回安装台标签页查看错误详情并重试。', 'error');
  } else {
    setStatus('授权回传已处理，请返回安装台查看结果。', statusKind === 'ok' ? 'ok' : '');
  }

  closeBtn?.addEventListener?.('click', () => {
    tryClose();
    setStatus(
      statusKind === 'error'
        ? '若页面未自动关闭，请手动关闭本页并返回安装台重试授权。'
        : '若页面未自动关闭，请直接切换回安装台标签页或手动关闭本页。',
      statusKind === 'error' ? 'error' : ''
    );
  });

  // Attempt auto-close cleanly for script-opened callback tabs when not reporting an error
  if (typeof win?.setTimeout === 'function') {
    win.setTimeout(() => {
      if (!acked) {
        if (statusKind === 'error') {
          setStatus('授权失败，请返回安装台标签页查看错误详情并重试。', 'error');
        } else {
          setStatus(
            '已发送同步通知，请返回安装台标签页查看结果。',
            statusKind === 'ok' ? 'ok' : ''
          );
        }
      }
      if (statusKind !== 'error') {
        tryClose();
      }
    }, 350);
  }

  return {
    status: statusKind,
    channel,
    isAcked: () => acked,
    tryClose,
  };
}

if (typeof document !== 'undefined') {
  initThemeSelector(document);
  notifyAuthDone();
}
