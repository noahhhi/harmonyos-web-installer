/**
 * Post-Callback Helper Page Script for auth-done.html.
 * Strict CSP compliant (default-src 'none'; script-src 'self'), zero inline styles, zero localStorage.
 * Notifies Tab 1 via BroadcastChannel('sb-installer-auth-v1') and attempts window.close().
 */

import { initThemeSelector } from './info_popover.js';

export const AUTH_CHANNEL_NAME = 'sb-installer-auth-v1';

export function notifyAuthDone({
  BroadcastChannelCtor = globalThis.BroadcastChannel,
  win = globalThis.window,
  doc = globalThis.document,
} = {}) {
  const statusEl = doc?.getElementById?.('auth-done-status') || null;
  const closeBtn = doc?.getElementById?.('btn-close-tab') || null;

  function setStatus(msg) {
    if (statusEl) statusEl.textContent = msg;
  }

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
          setStatus('已同步至安装台标签页，可直接关闭此页。');
          tryClose();
        }
      });
      channel.postMessage({ type: 'sb-auth-done' });
    } catch {
      channel = null;
    }
  } else {
    setStatus('授权已回传本机，请返回安装台标签页继续操作。');
  }

  closeBtn?.addEventListener?.('click', () => {
    tryClose();
    setStatus('若页面未自动关闭，请直接切换回安装台标签页或手动关闭本页。');
  });

  // Attempt auto-close cleanly for script-opened callback tabs after signaling Tab 1
  if (typeof win?.setTimeout === 'function') {
    win.setTimeout(() => {
      if (!acked) {
        setStatus('已发送同步通知，请返回安装台标签页继续操作。');
      }
      tryClose();
    }, 350);
  }

  return {
    channel,
    isAcked: () => acked,
    tryClose,
  };
}

if (typeof document !== 'undefined') {
  initThemeSelector(document);
  notifyAuthDone();
}
