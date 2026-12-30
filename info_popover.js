/**
 * Shared accessible (i) Info Popover controller and in-memory Theme Selector.
 * Zero external dependencies, zero localStorage, zero inline styles (strict CSP).
 */

export const THEME_MODES = ['auto', 'light', 'dark'];
export const OFFICIAL_PAGES_HOST = 'noahhhi.github.io';
export const OFFICIAL_LOOPBACK_HOST = '127.0.0.1';
export const OFFICIAL_LOOPBACK_PORT = '41761';

/**
 * Classifies the current browser origin against the official GitHub Pages origin
 * (https://noahhhi.github.io) and official local console loopback (http://127.0.0.1:41761).
 * Strictly rejects lookalike subdomains, wrong schemes, and cloned third-party domains.
 */
export function classifyPageOrigin(loc = globalThis.location) {
  let protocol = '';
  let hostname = '';
  let port = '';

  try {
    if (typeof loc === 'string') {
      const parsed = new URL(loc);
      protocol = parsed.protocol.toLowerCase();
      hostname = parsed.hostname.toLowerCase();
      port = parsed.port || '';
    } else if (loc && typeof loc === 'object') {
      protocol = String(loc.protocol || '').toLowerCase();
      hostname = String(loc.hostname || '').toLowerCase();
      port = String(loc.port || '');
    }
  } catch {
    protocol = '';
    hostname = '';
    port = '';
  }

  if (
    protocol === 'https:' &&
    hostname === OFFICIAL_PAGES_HOST &&
    (!port || port === '443')
  ) {
    return {
      trusted: true,
      kind: 'official-pages',
      tone: 'good',
      hostLabel: OFFICIAL_PAGES_HOST,
      statusText: `官方静态页 · ${OFFICIAL_PAGES_HOST}`,
    };
  }

  if (
    protocol === 'http:' &&
    hostname === OFFICIAL_LOOPBACK_HOST &&
    port === OFFICIAL_LOOPBACK_PORT
  ) {
    return {
      trusted: true,
      kind: 'official-loopback',
      tone: 'good',
      hostLabel: `${OFFICIAL_LOOPBACK_HOST}:${OFFICIAL_LOOPBACK_PORT}`,
      statusText: `本机控制台 · ${OFFICIAL_LOOPBACK_HOST}:${OFFICIAL_LOOPBACK_PORT}`,
    };
  }

  if (
    protocol === 'http:' &&
    (hostname === OFFICIAL_LOOPBACK_HOST || hostname === 'localhost')
  ) {
    const label = port ? `${hostname}:${port}` : hostname;
    return {
      trusted: false,
      kind: 'loopback-nonstandard',
      tone: 'warn',
      hostLabel: label,
      statusText: `本机非默认端口（${label}）· 请确认由本机终端启动`,
    };
  }

  if (protocol === 'file:') {
    return {
      trusted: false,
      kind: 'local-file',
      tone: 'warn',
      hostLabel: '本地文件',
      statusText: '本地文件预览 · 切勿在陌生域名配对或输入口令',
    };
  }

  const hostLabel = hostname || '未知来源';
  return {
    trusted: false,
    kind: 'untrusted',
    tone: 'danger',
    hostLabel,
    statusText: `非官方域名（${hostLabel}）· 谨防钓鱼克隆，切勿配对或输入口令`,
  };
}

/**
 * Updates the subtle anti-phishing verified-origin indicator in index.html & app.html.
 * Uses strictly textContent + className (zero innerHTML, zero inline styles).
 */
export function initOriginGuard(doc = globalThis.document, loc = globalThis.location) {
  const info = classifyPageOrigin(loc);
  if (!doc) return info;
  const container = doc.getElementById('origin-guard');
  const textEl = doc.getElementById('origin-guard-text');
  if (container) {
    container.className = `origin-guard is-${info.tone}`;
    container.setAttribute('data-origin-kind', info.kind);
    container.setAttribute('data-origin-trusted', info.trusted ? 'true' : 'false');
  }
  if (textEl) {
    textEl.textContent = info.statusText;
  }
  return info;
}

/**
 * Applies theme mode strictly in memory (zero localStorage/sessionStorage).
 * @param {'auto'|'light'|'dark'} mode
 * @param {Document} doc
 */
export function applyThemeMode(mode, doc = globalThis.document) {
  const safeMode = THEME_MODES.includes(mode) ? mode : 'auto';
  if (!doc?.documentElement) return safeMode;
  if (safeMode === 'auto') {
    doc.documentElement.removeAttribute('data-theme');
  } else {
    doc.documentElement.setAttribute('data-theme', safeMode);
  }
  const buttons = doc.querySelectorAll('[data-theme-choice]');
  for (const btn of buttons) {
    const isSelected = btn.getAttribute('data-theme-choice') === safeMode;
    btn.setAttribute('aria-pressed', isSelected ? 'true' : 'false');
  }
  return safeMode;
}

/**
 * Wires the unified Auto / Dawn / Rosé Pine theme segmented control.
 * Supports optional ?theme=light|dark query param for deterministic previews/tests.
 */
export function initThemeSelector(doc = globalThis.document, search = '') {
  if (!doc) return null;
  let initial = 'auto';
  try {
    const query = search || (typeof globalThis.location === 'object' ? globalThis.location.search : '');
    const param = new URLSearchParams(query).get('theme');
    if (param === 'light' || param === 'dawn') initial = 'light';
    else if (param === 'dark' || param === 'rosepine') initial = 'dark';
  } catch {
    initial = 'auto';
  }

  let current = applyThemeMode(initial, doc);
  const buttons = Array.from(doc.querySelectorAll('[data-theme-choice]'));
  for (const btn of buttons) {
    btn.addEventListener('click', () => {
      const choice = btn.getAttribute('data-theme-choice') || 'auto';
      current = applyThemeMode(choice, doc);
    });
  }

  return {
    getTheme: () => current,
    setTheme: (mode) => {
      current = applyThemeMode(mode, doc);
      return current;
    },
  };
}

/**
 * Wires accessible (i) info buttons (`button.info-btn[aria-controls]`) with
 * Escape, outside-click/backdrop dismiss, close button, and focus restoration.
 */
export function initInfoPopovers(doc = globalThis.document) {
  if (!doc) return null;

  const backdrop = doc.getElementById('info-backdrop');
  const triggers = Array.from(doc.querySelectorAll('button.info-btn[aria-controls]'));
  let activeTrigger = null;
  let activePopover = null;

  function closeActive({ restoreFocus = true } = {}) {
    if (!activePopover && !activeTrigger) return false;
    const prevTrigger = activeTrigger;
    if (activePopover) {
      activePopover.hidden = true;
    }
    if (activeTrigger) {
      activeTrigger.setAttribute('aria-expanded', 'false');
    }
    if (backdrop) {
      backdrop.hidden = true;
    }
    activePopover = null;
    activeTrigger = null;
    if (restoreFocus && prevTrigger && typeof prevTrigger.focus === 'function') {
      prevTrigger.focus();
    }
    return true;
  }

  function openPopover(trigger) {
    const targetId = trigger.getAttribute('aria-controls');
    if (!targetId) return false;
    const popover = doc.getElementById(targetId);
    if (!popover) return false;

    if (activeTrigger === trigger && activePopover === popover && !popover.hidden) {
      closeActive({ restoreFocus: true });
      return false;
    }

    closeActive({ restoreFocus: false });
    activeTrigger = trigger;
    activePopover = popover;
    trigger.setAttribute('aria-expanded', 'true');
    popover.hidden = false;
    if (backdrop) {
      backdrop.hidden = false;
    }

    const closeBtn = popover.querySelector('.info-popover-close');
    if (closeBtn && typeof closeBtn.focus === 'function') {
      closeBtn.focus();
    }
    return true;
  }

  for (const trigger of triggers) {
    trigger.setAttribute('aria-expanded', 'false');
    trigger.addEventListener('click', (ev) => {
      ev.stopPropagation();
      openPopover(trigger);
    });
  }

  const popovers = Array.from(doc.querySelectorAll('.info-popover'));
  for (const popover of popovers) {
    popover.hidden = true;
    const closeBtn = popover.querySelector('.info-popover-close');
    closeBtn?.addEventListener('click', (ev) => {
      ev.stopPropagation();
      closeActive({ restoreFocus: true });
    });
  }

  backdrop?.addEventListener('click', () => {
    closeActive({ restoreFocus: true });
  });

  doc.addEventListener('click', (ev) => {
    if (!activePopover) return;
    const target = ev.target;
    if (
      activePopover.contains(target) ||
      (activeTrigger && activeTrigger.contains(target))
    ) {
      return;
    }
    closeActive({ restoreFocus: true });
  });

  doc.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape' && activePopover) {
      ev.preventDefault();
      closeActive({ restoreFocus: true });
    }
  });

  return {
    openById(popoverId) {
      const trigger = triggers.find((t) => t.getAttribute('aria-controls') === popoverId);
      return trigger ? openPopover(trigger) : false;
    },
    close: (opts) => closeActive(opts),
    getActiveId: () => activePopover?.id || null,
    getTriggerCount: () => triggers.length,
  };
}
