/**
 * Shared accessible (i) Info Popover controller and in-memory Theme Selector.
 * Zero external dependencies, zero localStorage, zero inline styles (strict CSP).
 */

export const THEME_MODES = ['auto', 'light', 'dark'];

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
