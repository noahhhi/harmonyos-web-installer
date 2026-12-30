/**
 * GitHub Pages Landing Helper (Zero network requests — strictly compliant with CSP default-src 'none').
 * NEVER fetches http://127.0.0.1:41761 in the background (avoids Chrome 144 LNA prompt).
 */

import { applyThemeMode, initInfoPopovers, initOriginGuard, initThemeSelector } from './info_popover.js';

const SHA256_RE = /^[a-f0-9]{64}$/i;

/**
 * Safely parses optional read-only docs hints from URL hash (#edition=store&theme=dark or JSON).
 * Zero network calls, zero localStorage, zero untrusted HTML injection.
 */
export function parseDocsHashHints(rawHash = '') {
  const trimmed = String(rawHash || '').replace(/^#/, '').trim();
  if (!trimmed) return null;
  let obj = null;
  let decoded = trimmed;
  try {
    decoded = decodeURIComponent(trimmed);
  } catch {
    decoded = trimmed;
  }
  if (decoded.startsWith('{')) {
    try {
      const parsed = JSON.parse(decoded);
      if (parsed && typeof parsed === 'object') obj = parsed;
    } catch {
      obj = null;
    }
  } else if (trimmed.includes('=')) {
    try {
      const sp = new URLSearchParams(trimmed);
      const map = {};
      for (const [k, v] of sp.entries()) map[k] = v;
      if (Object.keys(map).length > 0) obj = map;
    } catch {
      obj = null;
    }
  }
  if (!obj) return null;
  const rawTheme = String(obj.theme || '').trim().toLowerCase();
  const theme =
    rawTheme === 'dark' || rawTheme === 'rose-pine-moon' || rawTheme === 'rosepine'
      ? 'dark'
      : rawTheme === 'light' || rawTheme === 'dawn' || rawTheme === 'rose-pine-dawn'
        ? 'light'
        : 'auto';
  const rawEdition = String(obj.edition || '').trim().toLowerCase();
  const edition = rawEdition === 'store' || rawEdition === 'default' ? rawEdition : '';
  const osVer = typeof obj.osVer === 'string' ? obj.osVer.trim().slice(0, 32) : '';
  return { edition, theme, osVer };
}

export function isValidHttpsReleaseUrl(rawUrl) {
  const clean = String(rawUrl || '').trim();
  if (!clean || /['"\s]/.test(clean)) return false;
  let parsed;
  try {
    parsed = new URL(clean);
  } catch {
    return false;
  }
  return parsed.protocol === 'https:' && Boolean(parsed.hostname) && !parsed.username && !parsed.password;
}

/**
 * Builds the HiSH QEMU bootstrap command safely:
 * - Returns '' when baseUrl is unset or not a valid https:// URL.
 * - With a valid 64-hex SHA-256 pin: verifies hash strictly before chmod +x and execution.
 * - Without a SHA-256 pin: download + print sha256sum ONLY (NEVER executes unverified binary).
 */
export function buildBootstrapCommand(baseUrl, sha256 = '') {
  if (!isValidHttpsReleaseUrl(baseUrl)) {
    return '';
  }
  const cleanBase = String(baseUrl).trim().replace(/\/+$/, '');
  const binaryUrl = `${cleanBase}/sb-bridge-linux-arm64`;
  const cleanSha = String(sha256 || '').trim().toLowerCase();
  if (SHA256_RE.test(cleanSha)) {
    return `wget -O sb-bridge '${binaryUrl}' && echo '${cleanSha}  sb-bridge' | sha256sum -c - && chmod +x sb-bridge && ./sb-bridge`;
  }
  return `wget -O sb-bridge '${binaryUrl}' && sha256sum sb-bridge`;
}

function copyTextFallback(text) {
  const area = document.createElement('textarea');
  area.value = text;
  area.setAttribute('readonly', '');
  area.className = 'sr-only';
  document.body.appendChild(area);
  area.select();
  let ok = false;
  try {
    ok = document.execCommand('copy');
  } catch {
    ok = false;
  }
  document.body.removeChild(area);
  return ok;
}

function initPages() {
  if (typeof document === 'undefined') return;

  initThemeSelector(document);
  initInfoPopovers(document);
  initOriginGuard(document);

  // Apply optional read-only URL hash hints (e.g., when opened from PineTerm Store docs viewer)
  const hashHints = parseDocsHashHints(typeof location === 'object' ? location.hash : '');
  if (hashHints) {
    if (hashHints.theme === 'light' || hashHints.theme === 'dark') {
      applyThemeMode(hashHints.theme, document);
    }
    const docsBanner = document.getElementById('docs-env-banner');
    const docsText = document.getElementById('docs-env-text');
    if (docsBanner && docsText && hashHints.edition === 'store') {
      const osSuffix = hashHints.osVer ? `（HarmonyOS ${hashHints.osVer}）` : '';
      docsText.textContent = `当前在松端商店纯净版文档模式浏览${osSuffix}：仅提供终端与文档指引，完整单机签装需配合本地桥接或全功能终端。`;
      docsBanner.hidden = false;
    }
  }

  const root = document.getElementById('pages-root');
  if (!root) return;

  // Collapsible manual/HiSH fallback section (collapsed by default)
  const toggleHishBtn = document.getElementById('btn-toggle-hish');
  const hishBody = document.getElementById('hish-fallback-body');
  if (toggleHishBtn && hishBody) {
    toggleHishBtn.addEventListener('click', () => {
      const willOpen = hishBody.hidden;
      hishBody.hidden = !willOpen;
      toggleHishBtn.setAttribute('aria-expanded', willOpen ? 'true' : 'false');
      toggleHishBtn.textContent = willOpen ? '收起备用入口' : '展开备用入口';
    });
  }

  const rawDefaultBase = (root.getAttribute('data-release-base-url') || '').trim();
  const defaultBaseUrl = isValidHttpsReleaseUrl(rawDefaultBase) ? rawDefaultBase : '';
  const rawDefaultSha = (root.getAttribute('data-bridge-sha256') || '').trim();
  const defaultSha256 = SHA256_RE.test(rawDefaultSha) ? rawDefaultSha.toLowerCase() : '';

  const placeholderWrapEl = document.getElementById('cmd-placeholder-wrap');
  const cmdReadyWrapEl = document.getElementById('cmd-ready-wrap');
  const unpinnedWarningEl = document.getElementById('unpinned-sha-warning');
  const cmdEl = document.getElementById('bootstrap-cmd');
  const shaDisplayEl = document.getElementById('sha-display');
  const shaStatusEl = document.getElementById('sha-status');
  const inputBaseUrl = document.getElementById('input-base-url');
  const inputSha256 = document.getElementById('input-sha256');
  const configErrorEl = document.getElementById('config-error');
  const copyBtn = document.getElementById('btn-copy-cmd');
  const copyFeedback = document.getElementById('copy-feedback');
  const applyBtn = document.getElementById('btn-apply-config');
  const resetBtn = document.getElementById('btn-reset-config');

  let currentBaseUrl = defaultBaseUrl;
  let currentSha256 = defaultSha256;
  let currentCommand = '';

  function setConfigError(msg) {
    if (!configErrorEl) return;
    configErrorEl.hidden = !msg;
    configErrorEl.textContent = msg || '';
  }

  function renderCommand() {
    const hasUrl = isValidHttpsReleaseUrl(currentBaseUrl);
    const validSha = SHA256_RE.test(currentSha256.trim());
    currentCommand = hasUrl ? buildBootstrapCommand(currentBaseUrl, currentSha256) : '';

    if (placeholderWrapEl) placeholderWrapEl.hidden = hasUrl;
    if (cmdReadyWrapEl) cmdReadyWrapEl.hidden = !hasUrl;
    if (unpinnedWarningEl) unpinnedWarningEl.hidden = !hasUrl || validSha;
    if (cmdEl) cmdEl.textContent = currentCommand;

    if (shaDisplayEl) {
      shaDisplayEl.textContent = validSha
        ? currentSha256.trim().toLowerCase()
        : '未固定（仅下载并打印 sha256sum）';
    }
    if (shaStatusEl) {
      if (!hasUrl) {
        shaStatusEl.textContent = '仅网页配对模式';
        shaStatusEl.className = 'status-tag';
      } else if (validSha) {
        shaStatusEl.textContent = 'SHA-256 强制校验';
        shaStatusEl.className = 'status-tag is-good';
      } else {
        shaStatusEl.textContent = '仅下载校验';
        shaStatusEl.className = 'status-tag';
      }
    }
  }

  if (inputBaseUrl) inputBaseUrl.value = defaultBaseUrl;
  if (inputSha256) inputSha256.value = defaultSha256;
  renderCommand();

  if (applyBtn) {
    applyBtn.addEventListener('click', () => {
      const nextUrl = (inputBaseUrl?.value || '').trim();
      const nextSha = (inputSha256?.value || '').trim();

      if (!nextUrl) {
        setConfigError('请填写可信的 https:// 发布基础 URL。');
        return;
      }
      if (!isValidHttpsReleaseUrl(nextUrl)) {
        setConfigError('仅允许 https:// 地址，且不可包含空格或引号。');
        return;
      }
      if (nextSha && !SHA256_RE.test(nextSha)) {
        setConfigError('SHA-256 必须为 64 位十六进制字符（或留空）。');
        return;
      }
      setConfigError('');
      currentBaseUrl = nextUrl;
      currentSha256 = nextSha.toLowerCase();
      renderCommand();
      if (copyFeedback) {
        copyFeedback.textContent = currentSha256 ? '已更新校验启动命令' : '已更新下载校验命令';
      }
    });
  }

  if (resetBtn) {
    resetBtn.addEventListener('click', () => {
      setConfigError('');
      currentBaseUrl = defaultBaseUrl;
      currentSha256 = defaultSha256;
      if (inputBaseUrl) inputBaseUrl.value = defaultBaseUrl;
      if (inputSha256) inputSha256.value = defaultSha256;
      renderCommand();
      if (copyFeedback) copyFeedback.textContent = '';
    });
  }

  if (copyBtn) {
    copyBtn.addEventListener('click', async () => {
      if (!currentCommand) return;
      let copied = false;
      if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        try {
          await navigator.clipboard.writeText(currentCommand);
          copied = true;
        } catch {
          copied = copyTextFallback(currentCommand);
        }
      } else {
        copied = copyTextFallback(currentCommand);
      }
      if (copyFeedback) {
        copyFeedback.textContent = copied
          ? SHA256_RE.test(currentSha256)
            ? '已复制，前往终端粘贴运行'
            : '已复制，核对 SHA-256 后再运行'
          : '请长按命令框手动复制';
      }
    });
  }
}

initPages();
