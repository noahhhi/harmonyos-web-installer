/**
 * 4-Step Self-Install Console State Machine & Live/Demo Transports.
 *
 * Works identically in:
 * - Live Mode: same-origin http://127.0.0.1:41761/ served by sb-bridge (Day 1)
 *   or ShellBroker Native WebBridge (Day 2+).
 * - Demo Mode: ?demo=1 on GitHub Pages (realistic interactive simulator).
 *
 * Security invariants:
 * - X-SB-Session stays in RAM only (NEVER localStorage/sessionStorage).
 * - Huawei auth tokens live ONLY in vault.js AES-256-GCM IndexedDB store (or
 *   short-lived RAM during an active AGC call).
 */

import {
  base64ToBytes,
  bytesToBase64,
  checkBundleSignatureMatch,
  computeAuthSessionExpiry,
  computeExpectedAppId,
  computeExpiryStatus,
  computeSigningExpiryStatus,
  exportPublicKeySpkiBase64,
  maskIdentifier,
  normalizeAuthRegion,
  normalizeEpochMs,
  isProfileUsable,
} from './vault.js';
import { normalizeHapInspection, normalizeSignResult } from './signer_loader.js';
import { createHdcClientManager, createHttpTcpClient } from './hdc_protocol.js';
import {
  computeCertNearExpiryWindowMs,
  createGenericHttpAndCallbackAdapters,
  createHuaweiAgcClient,
} from './huawei_agc.js';

export { normalizeAuthRegion };

export const STEP_KEYS = ['pair', 'hdc', 'auth', 'install'];

export const SHELLBROKER_PRIMARY_BUNDLE = 'dev.t3code.shellbroker';
export const SHELLBROKER_BUNDLES = Object.freeze([
  'dev.t3code.shellbroker',
  'dev.t3code.shellbroker.trial',
]);
export const ALLOWED_SETTINGS_TARGETS = Object.freeze([
  'about_device',
  'system_and_updates',
  'developer_options_settings',
  'system_wireless_commissioning',
]);

export const HUAWEI_VERIFIED_ENROLLMENT_URL =
  'https://developer.huawei.com/consumer/cn/verified/enrollment';

const MS_PER_DAY = 24 * 60 * 60 * 1000;
const REMINDER_LEAD_DAYS = 3;

const BMS_NUM_TO_CODE = Object.freeze({
  '9568332': 'SIGNATURE_INCONSISTENT',
  '9568423': 'UDID_UNAUTHORIZED',
  '9568401': 'DEV_MODE_REQUIRED',
  '9568327': 'SIGNATURE_INVALID',
  '9568329': 'SIGNATURE_INVALID',
  '9568448': 'SIGNATURE_INVALID',
  '9568289': 'ACL_DENIED',
  '9568286': 'PROVISION_TYPE_MISMATCH',
  '9568336': 'PROVISION_TYPE_MISMATCH',
  '9568322': 'UNTRUSTED_APP_SOURCE',
  '9568347': 'ABI_MISMATCH',
});

/**
 * Maps typed backend / BMS error codes (or raw `code:9568xxx` strings) into clear,
 * actionable Chinese messages without ever silently auto-uninstalling.
 */
export function formatApiError(rawCode, fallbackMessage = '', details = null) {
  let code = String(rawCode || '').trim();
  const msg = String(fallbackMessage || '').trim();
  const detailBms = details?.bmsCode ? String(details.bmsCode).trim() : '';

  if (!code || /^\d+$/.test(code)) {
    const numMatch =
      (code && BMS_NUM_TO_CODE[code] ? code : '') ||
      (detailBms && BMS_NUM_TO_CODE[detailBms] ? detailBms : '') ||
      (/code[:\s=]*(\d{6,8})/i.exec(msg)?.[1] || '');
    if (numMatch && BMS_NUM_TO_CODE[numMatch]) {
      code = BMS_NUM_TO_CODE[numMatch];
    }
  }

  const messages = {
    SIGNATURE_INCONSISTENT:
      '签名不一致（9568332）：已安装应用的签名密钥（appId）与本机 P-256 密钥不匹配，已拦截原位覆盖；如需安装当前版本，请先手动备份数据并卸载旧版后重装（本工具绝不自动卸载）。',
    UDID_UNAUTHORIZED:
      '设备 UDID 未授权（9568423）：当前设备 UDID 未包含在调试 Profile 中，请重新签发包含本机 UDID 的 Profile 后重试。',
    DEV_MODE_REQUIRED:
      '未开启开发者模式（9568401）：调试签名应用仅可在开发者模式下安装，请先在「设置 → 关于本机」连点 7 次软件版本并重启手机。',
    SIGNATURE_INVALID:
      '签名校验未通过（9568327/9568329/9568448）：调试证书有效期或代码签名块校验失败，请使用有效证书重新签名后重试。',
    ACL_DENIED:
      '受限权限未获批（9568289）：安装包声明的受限权限（ACL）未获调试 Profile 授权，请重新签发包含所需 ACL 的 Profile。',
    PROVISION_TYPE_MISMATCH:
      '安装包签名类型冲突（9568286/9568336）：已装应用与待装版本的调试/发布类型不一致，请先手动卸载旧版后重装。',
    UNTRUSTED_APP_SOURCE:
      '应用来源不受信任（9568322）：系统拒绝该证书链来源，请使用官方华为调试证书重新签发并签名。',
    ABI_MISMATCH:
      '应用架构与当前设备不兼容（9568347）：安装包的原生库 ABI 与当前设备不匹配，请更换适配架构的安装包。',
    AGREEMENT_REQUIRED:
      '当前为未实名华为账号，需先点击同意华为 14 天调试签名协议后才能继续签发证书。',
    SIGNING_KEY_MISSING:
      '未找到原签名私钥（P-256）：为防止触发 9568332 签名冲突，已停止续签且未自动生成新密钥。若之前启用过口令保险库请先解锁；若密钥已丢失，需手动卸载旧版后重新首次签装。',
    VAULT_REQUIRED_FOR_SIGNING:
      '首次签名需先启用并解锁本地口令保险库（加密持久化保存 P-256 私钥），确保调试证书到期后始终可用同源密钥原位续签以尽量保留应用数据与授权。请先创建或解锁口令保险库后再继续签名。',
    IDB_UNAVAILABLE:
      '当前浏览器环境不支持持久化 IndexedDB，无法启用可恢复口令保险库（已拒绝降级到易失内存模式）。',
    VAULT_ENABLE_IN_PROGRESS:
      '本地口令保险库正在初始化，请等待当前操作完成后重试。',
    VAULT_ALREADY_INITIALIZED:
      '检测到本地口令保险库已由其他窗口初始化，已拒绝覆盖原有口令，请直接使用已有口令解锁。',
    ACCOUNT_CHANGED:
      '当前登录的华为账号在签名过程中发生变更（ACCOUNT_CHANGED），已立即中止签名并清除未实名协议确认状态，请核对账号后重试。',
    CERT_OWNERSHIP_MISMATCH:
      '目标调试证书与本地记录的 certObjectId 所有权校验不匹配（CERT_OWNERSHIP_MISMATCH），已拒绝删除。',
    CERT_NOT_EXPIRED:
      '目标调试证书尚未过期（CERT_NOT_EXPIRED），出于防误删保护已拒绝删除。',
    BUNDLE_INFO_FAILED:
      '查询已装应用签名信息失败（BUNDLE_INFO_FAILED），请确认无线调试连接正常后重试。',
    POST_INSTALL_NOT_FOUND:
      '安装命令返回后未在设备上查到该包（POST_INSTALL_NOT_FOUND），请确认无线调试连接及存储空间后重试。',
    POST_INSTALL_VERIFY_FAILED:
      '安装后校验应用信息失败（POST_INSTALL_VERIFY_FAILED），请重新核验已装版本。',
    POST_INSTALL_VERIFY_MISMATCH:
      '安装后应用核验与预期不一致（POST_INSTALL_VERIFY_MISMATCH）：设备返回的版本号、签名身份或更新时间未通过核验，请确认安装包是否成功生效。',
    INVALID_REGION:
      '华为账号服务区域与令牌不匹配（INVALID_REGION），请退出后重新选择对应服务区域登录。',
    TEAM_LIST_FAILED:
      '获取华为开发者团队信息失败（TEAM_LIST_FAILED），请稍后重试或重新登录华为账号。',
    VAULT_LOCKED:
      '本地口令保险库已锁定，请先输入口令解锁后再继续同源密钥续签。',
    OPERATION_ABORTED:
      '登录态、保险库锁定状态或前后台状态已变更，当前签名/安装操作已安全中止。',
    EXPIRY_NOT_EXTENDED:
      '续签后有效截止日期 min(证书, Profile) 未延后（EXPIRY_NOT_EXTENDED），请使用同源密钥重新签发新证书与 Profile。',
    CERT_DELETION_NOT_PERMITTED:
      '安全策略拒绝删除该证书（CERT_DELETION_NOT_PERMITTED）：仅允许删除经账号、团队、本机私钥/指纹归属核验且已过期的调试证书。',
    RESCUE_BUNDLE_MISMATCH:
      '所选安装包与当前 ShellBroker 急救目标包名不一致，已拒绝执行原位急救。',
    RESCUE_TARGET_NOT_INSTALLED:
      '当前设备未安装目标 ShellBroker 应用，无需急救续签，请直接使用第 4 步首次安装。',
    RESCUE_SIGNATURE_UNKNOWN:
      '未能确认已装 ShellBroker 的签名身份（appId 缺失或未知），出于安全已禁止原位急救，请重新检测。',
    INVALID_RESCUE_TARGET:
      '急救目标包名不在允许的 ShellBroker 白名单内，已拒绝执行。',
    INSTALLED_LAUNCH_FAILED:
      '原位覆盖安装已成功，但自动唤醒应用失败，请在设备桌面手动打开应用。',
  };

  return {
    code,
    message: messages[code] || msg || (code ? `操作失败（${code}）` : '操作失败'),
  };
}

/**
 * Translates raw English HAP / ZIP inspection errors from `inspectUnsignedHap`
 * into clear, actionable Chinese messages for users.
 */
export function formatHapInspectError(err, filename = '') {
  const rawMsg = (err instanceof Error ? err.message : String(err || '')).trim();
  const cleanName = String(filename || '').trim();
  const lowerName = cleanName.toLowerCase();
  const dotIdx = lowerName.lastIndexOf('.');
  const ext = dotIdx > 0 && dotIdx < lowerName.length - 1 ? lowerName.slice(dotIdx + 1) : '';

  if (rawMsg && /[\u4e00-\u9fff]/.test(rawMsg)) {
    return rawMsg;
  }

  if (lowerName.endsWith('.app') || /app\s*pack|multi[-\s]?hap|\.app\b/i.test(rawMsg)) {
    return '你选择的是 .app 多包合集（App Pack），暂不支持直接签名；请先解压提取其中的单个 .hap 安装包后再选择。';
  }

  if (/hnp|appplugin|plugin signing/i.test(rawMsg)) {
    return '暂不支持包含 HNP 原生包或 appPlugin 插件的 .hap 安装包进行浏览器端签名。';
  }

  if (/expected unsigned hap|already signed/i.test(rawMsg)) {
    return '检测到该 .hap 已包含旧签名且当前签名模块不支持自动剥离；请刷新页面加载最新签名器，或改选未签名 .hap 文件。';
  }

  if (
    /invalid hap manifest|invalid module\.json|invalid pack\.info|invalid permissions|malformed permission/i.test(
      rawMsg
    )
  ) {
    return '无法读取 .hap 应用清单（缺少或损坏的 module.json / pack.info）：请确认所选为标准 HarmonyOS Stage 模型 .hap 文件，而非 .app 多包合集或普通压缩包。';
  }

  if (/multi-disk|unsupported zip flags or method/i.test(rawMsg)) {
    return '不支持该 .hap 的 ZIP 压缩方式（分卷、加密或非常规压缩算法），请使用标准未加密 .hap 安装包。';
  }

  if (/exceeds size limit|zip32 output limit|too large/i.test(rawMsg)) {
    return '该 .hap 安装包或内部条目体积超出浏览器本地签名上限，无法继续处理。';
  }

  const isZipStructErr =
    /zip eocd not found|invalid or oversized zip|central directory|truncated zip|local zip|overlapping zip|duplicate or unsafe zip|trailing zip|zip64|zip descriptor|deflate|huffman|inflat|crc mismatch|stored entry/i.test(
      rawMsg
    );

  if (isZipStructErr) {
    if (ext && ext !== 'hap' && ext !== 'zip') {
      return `不支持的文件格式（.${ext}）：仅支持 HarmonyOS .hap 安装包，请重新选择后缀为 .hap 的文件。`;
    }
    return '安装包文件损坏或不完整（非有效 ZIP/.hap 压缩结构），请确认文件完整下载或重新构建 .hap 后再试。';
  }

  if (ext && ext !== 'hap') {
    return `不支持的文件格式（.${ext}）：请选择有效的 HarmonyOS .hap 安装包文件。`;
  }

  return rawMsg
    ? `解析 .hap 安装包失败：请确认文件完整且为受支持的 HarmonyOS .hap 安装包（${rawMsg}）。`
    : '解析 .hap 安装包失败，请确认所选为有效的 .hap 安装包。';
}

function parseOptionalBool(val) {
  if (typeof val === 'boolean') return val;
  if (val === 'true' || val === '1' || val === 1) return true;
  if (val === 'false' || val === '0' || val === 0) return false;
  return null;
}

function normalizeThemeHint(raw) {
  const clean = String(raw || '').trim().toLowerCase();
  if (clean === 'dark' || clean === 'rosepine' || clean === 'rose-pine' || clean === 'rose-pine-moon') {
    return 'dark';
  }
  if (clean === 'light' || clean === 'dawn' || clean === 'rose-pine-dawn') {
    return 'light';
  }
  return 'auto';
}

function normalizePortArray(raw) {
  let list = [];
  if (Array.isArray(raw)) {
    list = raw;
  } else if (typeof raw === 'string' && raw.trim()) {
    list = raw.split(',');
  }
  const out = [];
  const seen = new Set();
  for (const item of list) {
    const n = Number(item);
    if (Number.isInteger(n) && n >= 1 && n <= 65535 && !seen.has(n)) {
      seen.add(n);
      out.push(n);
    }
  }
  return out;
}

function safeParseJsonOrObj(raw) {
  if (raw && typeof raw === 'object') return raw;
  if (typeof raw === 'string' && raw.trim()) {
    try {
      const parsed = JSON.parse(raw);
      return parsed && typeof parsed === 'object' ? parsed : null;
    } catch {
      return null;
    }
  }
  return null;
}

/**
 * Reads structured read-only environment hints from either `window.__pinetermHost.getEnvSnapshot()`
 * (inside PineTerm's verified System WebView) OR URL hash `#...` (docs mode), with safe fallback
 * when opened in a normal browser.
 */
export function parseHostEnvSnapshot({ host = null, hash = '' } = {}) {
  let raw = null;
  let source = 'browser';
  const hasHostBridge = Boolean(
    host &&
      typeof host === 'object' &&
      (typeof host.getEnvSnapshot === 'function' ||
        typeof host.openSettings === 'function' ||
        typeof host.scanPorts === 'function')
  );

  if (host && typeof host.getEnvSnapshot === 'function') {
    try {
      const snap = safeParseJsonOrObj(host.getEnvSnapshot());
      if (snap && snap.ok !== false) {
        raw = snap;
        source = 'host';
      }
    } catch {
      raw = null;
    }
  }

  if (!raw && typeof hash === 'string') {
    const trimmed = hash.replace(/^#/, '').trim();
    if (trimmed && trimmed !== 'auth-done') {
      let decoded = trimmed;
      try {
        decoded = decodeURIComponent(trimmed);
      } catch {
        decoded = trimmed;
      }
      if (decoded.startsWith('{')) {
        const parsedJson = safeParseJsonOrObj(decoded);
        if (parsedJson) {
          raw = parsedJson;
          source = 'hash';
        }
      } else if (trimmed.includes('=')) {
        try {
          const sp = new URLSearchParams(trimmed);
          const obj = {};
          for (const [k, v] of sp.entries()) {
            obj[k] = v;
          }
          if (Object.keys(obj).length > 0) {
            raw = obj;
            source = 'hash';
          }
        } catch {
          raw = null;
        }
      }
    }
  }

  const rawEdition = String(raw?.edition || '').trim().toLowerCase();
  const edition =
    rawEdition === 'default' || rawEdition === 'store'
      ? rawEdition
      : source === 'host'
        ? 'default'
        : 'browser';
  const rawDevMode = String(raw?.devMode || '').trim().toLowerCase();
  const devMode =
    rawDevMode === 'on' || rawDevMode === 'likely_on' || rawDevMode === 'unknown'
      ? rawDevMode
      : 'unknown';
  const rawDeviceType = String(raw?.deviceType || '').trim().toLowerCase();
  const deviceType =
    rawDeviceType === 'phone' || rawDeviceType === 'tablet' || rawDeviceType === '2in1'
      ? rawDeviceType
      : 'unknown';
  const rawBrokerState = String(raw?.shellBrokerState || raw?.brokerState || '').trim().toUpperCase();
  const shellBrokerState = /^S[0-4]$/.test(rawBrokerState) ? rawBrokerState : '';
  const osApiNum = Number(raw?.osApi);

  return {
    v: 1,
    source,
    hasHostBridge,
    edition,
    deviceType,
    osApi: Number.isFinite(osApiNum) && osApiNum > 0 ? Math.floor(osApiNum) : null,
    osVer: typeof raw?.osVer === 'string' ? raw.osVer.trim().slice(0, 32) : '',
    theme: normalizeThemeHint(raw?.theme),
    devMode,
    scannedPorts: normalizePortArray(raw?.scannedPorts),
    shellBrokerInstalled: parseOptionalBool(raw?.shellBrokerInstalled),
    // In S0 (opt-in disabled / zero probing), shellBrokerReachable MUST stay null (unprobed)
    shellBrokerReachable:
      shellBrokerState === 'S0' ? null : parseOptionalBool(raw?.shellBrokerReachable),
    shellBrokerState,
    notificationsEnabled: parseOptionalBool(raw?.notificationsEnabled),
    reminderScheduled: Boolean(parseOptionalBool(raw?.reminderScheduled)),
  };
}

/**
 * Wraps optional `window.__pinetermHost` native System WebView proxy with strict allowlists
 * and JSON string/object normalization. Gracefully degrades to `{ ok: false, error: 'UNAVAILABLE' }`.
 */
export function createHostBridgeAdapter(hostObj = null) {
  const host = hostObj && typeof hostObj === 'object' ? hostObj : null;

  async function invoke(methodName, ...args) {
    if (!host || typeof host[methodName] !== 'function') {
      return { ok: false, error: 'UNAVAILABLE' };
    }
    try {
      const res = await host[methodName](...args);
      if (res === undefined || res === null) {
        return { ok: true };
      }
      if (typeof res === 'boolean') {
        return { ok: res };
      }
      const parsed = safeParseJsonOrObj(res);
      if (parsed) {
        return { ok: parsed.ok !== false, ...parsed };
      }
      return { ok: true, value: res };
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : String(err) };
    }
  }

  return {
    isAvailable: () => Boolean(host),
    hasMethod: (name) => Boolean(host && typeof host[name] === 'function'),
    getEnvSnapshot: (hash = '') => parseHostEnvSnapshot({ host, hash }),
    async openSettings(target) {
      const clean = String(target || '').trim();
      if (!ALLOWED_SETTINGS_TARGETS.includes(clean)) {
        return { ok: false, error: 'INVALID_SETTINGS_TARGET' };
      }
      return invoke('openSettings', clean);
    },
    async scanPorts() {
      const res = await invoke('scanPorts');
      return {
        ok: Boolean(res.ok),
        readable: typeof res.readable === 'boolean' ? res.readable : null,
        ports: normalizePortArray(res.ports),
        elapsedMs: Number.isFinite(res.elapsedMs) ? res.elapsedMs : 0,
        error: res.ok ? '' : String(res.error || 'SCAN_FAILED'),
      };
    },
    async openApp(bundleName) {
      const clean = String(bundleName || '').trim();
      if (!SHELLBROKER_BUNDLES.includes(clean)) {
        return { ok: false, running: false, error: 'DISALLOWED_BUNDLE' };
      }
      return invoke('openApp', clean);
    },
    async scheduleExpiryReminder(warnAtMs, title, body) {
      const safeTs = Number.isFinite(warnAtMs) ? Math.floor(warnAtMs) : 0;
      const safeTitle = String(title || '').trim().slice(0, 120);
      const safeBody = String(body || '').trim().slice(0, 120);
      if (safeTs <= 0 || !safeTitle) {
        return { ok: false, scheduled: false, error: 'INVALID_REMINDER_ARGS' };
      }
      if (!host || typeof host.scheduleExpiryReminder !== 'function') {
        return { ok: false, scheduled: false, error: 'UNAVAILABLE' };
      }
      try {
        const rawRes = await host.scheduleExpiryReminder(safeTs, safeTitle, safeBody);
        const parsed = safeParseJsonOrObj(rawRes);
        if (!parsed) {
          return { ok: false, scheduled: false, error: 'INVALID_HOST_RESPONSE' };
        }
        const ok = parsed.ok === true;
        const scheduled = ok && parsed.scheduled === true;
        return {
          ...parsed,
          ok,
          scheduled,
          error: scheduled
            ? ''
            : String(parsed.error || (ok ? 'SCHEDULE_NOT_CONFIRMED' : 'SCHEDULE_FAILED')),
        };
      } catch (err) {
        return {
          ok: false,
          scheduled: false,
          error: err instanceof Error ? err.message : String(err),
        };
      }
    },
    async cancelExpiryReminder() {
      return invoke('cancelExpiryReminder');
    },
    async closeWorkspace() {
      return invoke('closeWorkspace');
    },
  };
}

/**
 * Determines whether the ShellBroker 到期打不开急救预案卡片 should be surfaced automatically.
 * Never auto-surfaces in S0 (opt-in disabled / zero probing), when ShellBroker is not installed,
 * or when shellBrokerReachable === null.
 * Only surfaces on confirmed shellBrokerReachable === false in S1+, an expired cached record
 * belonging to SHELLBROKER_BUNDLES (`dev.t3code.shellbroker` / `.trial`), or explicit user click.
 */
export function shouldSurfaceShellBrokerRescue({
  env = null,
  shellBrokerExpiry = null,
  userOpened = false,
} = {}) {
  const brokerState = String(env?.shellBrokerState || '').trim().toUpperCase();
  const isS1Plus = /^S[1-4]$/.test(brokerState);
  const isS0 = brokerState === 'S0';
  const explicitlyNotInstalled = env?.shellBrokerInstalled === false;

  if (
    env &&
    isS1Plus &&
    !isS0 &&
    env.shellBrokerInstalled === true &&
    env.shellBrokerReachable === false
  ) {
    return { show: true, reason: 'unreachable' };
  }

  if (shellBrokerExpiry && !isS0 && !explicitlyNotInstalled) {
    const expiryBundle = String(shellBrokerExpiry.bundleName || '').trim();
    const bundleAllowed = !expiryBundle || SHELLBROKER_BUNDLES.includes(expiryBundle);
    const hasShellBrokerBacking =
      shellBrokerExpiry.hasCachedProfile !== false || env?.shellBrokerInstalled === true;
    // P2-2: Never surface ShellBroker rescue if the expiry cert does not match ShellBroker's profile certId
    const profileCertId = String(shellBrokerExpiry.profileCertId || '').trim();
    const expiryCertId = String(shellBrokerExpiry.certId || '').trim();
    const certMatchesProfile = !expiryCertId || !profileCertId || expiryCertId === profileCertId;
    if (
      bundleAllowed &&
      hasShellBrokerBacking &&
      certMatchesProfile &&
      (shellBrokerExpiry.isExpired ||
        (Number.isFinite(shellBrokerExpiry.remainingDays) && shellBrokerExpiry.remainingDays <= 0))
    ) {
      return { show: true, reason: 'expired' };
    }
  }
  if (userOpened) {
    return { show: true, reason: 'manual' };
  }
  return { show: false, reason: '' };
}

const CERT_NEAR_EXPIRY_WINDOW_MS = 3 * MS_PER_DAY;

/**
 * Strictly verifies whether a certificate is permitted for automated/quota/rescue/wipe deletion.
 * NEVER relies on `SBWeb_` prefix alone: requires matching account (`userId === ownerUserId`),
 * `teamId`, exact `certId`, local key/cert ownership proof including non-empty `expectedCertObjectId`,
 * AND verified expired (or near-expiry within 3 days when `allowNearExpiry === true`) status.
 */
export function verifyOwnedCertDeletionCandidate({
  candidate,
  activeUserId = '',
  teamId = '',
  localCert = null,
  ownedCerts = [],
  localSigningKey = null,
  nowMs = Date.now(),
  allowNearExpiry = false,
} = {}) {
  if (!candidate || typeof candidate !== 'object') {
    return { allowed: false, reason: 'invalid_candidate' };
  }
  const certId = String(candidate.id || candidate.certId || '').trim();
  const cleanUserId = String(activeUserId || '').trim();
  const cleanTeamId = String(teamId || candidate.teamId || '').trim();
  if (!certId) return { allowed: false, reason: 'missing_cert_id' };
  if (!cleanUserId) return { allowed: false, reason: 'missing_user_id' };
  if (!cleanTeamId) return { allowed: false, reason: 'missing_team_id' };

  const candUserId = String(candidate.ownerUserId || candidate.userId || '').trim();
  if (candUserId && candUserId !== cleanUserId) {
    return { allowed: false, reason: 'user_mismatch' };
  }
  const candTeamId = String(candidate.teamId || '').trim();
  if (candTeamId && candTeamId !== cleanTeamId) {
    return { allowed: false, reason: 'team_mismatch' };
  }

  const localRecords = [];
  if (localCert && typeof localCert === 'object' && localCert.certId) {
    localRecords.push(localCert);
  }
  if (Array.isArray(ownedCerts)) {
    for (const rec of ownedCerts) {
      if (rec && typeof rec === 'object' && rec.certId) {
        localRecords.push(rec);
      }
    }
  }
  const matchedLocal = localRecords.find((r) => String(r.certId || '').trim() === certId);
  if (!matchedLocal) {
    return { allowed: false, reason: 'not_locally_owned' };
  }

  const localUserId = String(matchedLocal.userId || '').trim();
  if (!localUserId || localUserId !== cleanUserId) {
    return { allowed: false, reason: 'local_user_mismatch' };
  }

  const localTeamId = String(matchedLocal.teamId || '').trim();
  if (!localTeamId || localTeamId !== cleanTeamId) {
    return { allowed: false, reason: 'local_team_mismatch' };
  }

  const localKeySpki = String(localSigningKey?.publicKeySpkiBase64 || '').trim();
  const localKeyFp = String(localSigningKey?.fingerprint || '').trim();
  const recSpki = String(matchedLocal.spkiBase64 || '').trim();
  const recKeyFp = String(matchedLocal.keyFingerprint || '').trim();
  const recCertFp = String(matchedLocal.fingerprintSha256 || '').trim().toLowerCase();
  const recCertObjId = String(matchedLocal.certObjectId || '').trim();

  const candCertFp = String(candidate.certFingerprint || candidate.fingerprintSha256 || '')
    .trim()
    .toLowerCase();
  const candSpki = String(candidate.spkiBase64 || candidate.publicKeySpkiBase64 || '').trim();
  const candCertObjId = String(
    candidate.certObjectId || candidate.expectedCertObjectId || ''
  ).trim();

  if (candCertFp && recCertFp && candCertFp !== recCertFp) {
    return { allowed: false, reason: 'cert_fingerprint_mismatch' };
  }
  if (candSpki && localKeySpki && candSpki !== localKeySpki) {
    return { allowed: false, reason: 'spki_mismatch' };
  }
  if (candCertObjId && recCertObjId && candCertObjId !== recCertObjId) {
    return { allowed: false, reason: 'cert_object_id_mismatch' };
  }

  if (!recCertObjId) {
    return { allowed: false, reason: 'missing_local_cert_object_id' };
  }
  const expectedCertObjectId = recCertObjId;

  // If local signing key exists and record bound a key, it MUST match strictly
  if (localKeySpki && recSpki && localKeySpki !== recSpki) {
    return { allowed: false, reason: 'local_spki_mismatch' };
  }
  if (localKeyFp && recKeyFp && localKeyFp !== recKeyFp) {
    return { allowed: false, reason: 'local_key_fingerprint_mismatch' };
  }

  const hasKeyMatch = Boolean(
    (localKeySpki && recSpki && localKeySpki === recSpki) ||
      (localKeyFp && recKeyFp && localKeyFp === recKeyFp)
  );
  if (!hasKeyMatch && !recCertFp) {
    return { allowed: false, reason: 'missing_local_ownership_proof' };
  }

  const candNotAfterMs = normalizeEpochMs(candidate.notAfter);
  const localNotAfterMs = normalizeEpochMs(matchedLocal.notAfter);
  const effectiveNotAfterMs = candNotAfterMs ?? localNotAfterMs;

  const candNotBeforeMs = normalizeEpochMs(candidate.notBefore);
  const localNotBeforeMs = normalizeEpochMs(matchedLocal.notBefore);
  const effectiveNotBeforeMs =
    candNotBeforeMs !== null && effectiveNotAfterMs !== null && candNotBeforeMs < effectiveNotAfterMs
      ? candNotBeforeMs
      : localNotBeforeMs !== null && effectiveNotAfterMs !== null && localNotBeforeMs < effectiveNotAfterMs
        ? localNotBeforeMs
        : null;

  if (
    (candidate.expired === true && candNotAfterMs !== null && candNotAfterMs > nowMs) ||
    (candidate.expired === false && candNotAfterMs !== null && candNotAfterMs <= nowMs)
  ) {
    return { allowed: false, reason: 'conflicting_expiry' };
  }

  const explicitlyNotExpired =
    candidate.expired === false || (candNotAfterMs !== null && candNotAfterMs > nowMs);
  const expiredByCandidate =
    candidate.expired === true || (candNotAfterMs !== null && candNotAfterMs <= nowMs);
  const expiredByLocal = localNotAfterMs !== null && localNotAfterMs <= nowMs;
  const isExpired = !explicitlyNotExpired && (expiredByCandidate || expiredByLocal);

  const dynamicNearExpiryWindowMs =
    effectiveNotAfterMs !== null
      ? computeCertNearExpiryWindowMs({
          notBefore: effectiveNotBeforeMs,
          notAfter: effectiveNotAfterMs,
        })
      : CERT_NEAR_EXPIRY_WINDOW_MS;

  const isNearExpiry =
    !isExpired &&
    effectiveNotAfterMs !== null &&
    effectiveNotAfterMs > nowMs &&
    effectiveNotAfterMs <= nowMs + dynamicNearExpiryWindowMs;

  if (!isExpired && !(allowNearExpiry && isNearExpiry)) {
    return { allowed: false, reason: 'not_expired' };
  }

  return {
    allowed: true,
    reason: isExpired ? 'verified_owned_expired' : 'verified_owned_near_expiry',
    certId,
    teamId: cleanTeamId,
    userId: cleanUserId,
    ownerUserId: localUserId,
    certName: String(candidate.certName || '').trim(),
    certObjectId: expectedCertObjectId,
    expectedCertObjectId,
    notAfter: effectiveNotAfterMs,
    certNotBefore: effectiveNotBeforeMs,
    expired: isExpired,
    nearExpiry: isNearExpiry,
    allowNearExpiryReissue: !isExpired && isNearExpiry,
    verifiedOwnedExpired: isExpired,
    verifiedOwnedNearExpiry: isNearExpiry,
  };
}

/**
 * Verifies post-install `installedBundleInfo` returned by `/api/hdc/install` against
 * expected versionCode, appId / appIdentifier, and updateTimeMs progression.
 */
export function verifyInstalledBundleInfo({
  installedBundleInfo = null,
  expectedVersionCode = null,
  expectedAppId = '',
  expectedAppIdentifier = '',
  wasPreviouslyInstalled = false,
  preUpdateTimeMs = null,
} = {}) {
  if (!installedBundleInfo || typeof installedBundleInfo !== 'object') {
    return {
      ok: false,
      reason: 'missing_bundle_info',
      detail: '安装回执缺少 installedBundleInfo 核验数据',
    };
  }
  if (installedBundleInfo.installed !== true) {
    return {
      ok: false,
      reason: 'not_installed',
      detail: '安装后核验显示应用未处于已安装状态',
    };
  }
  if (Number.isInteger(expectedVersionCode) && expectedVersionCode > 0) {
    if (Number(installedBundleInfo.versionCode) !== expectedVersionCode) {
      return {
        ok: false,
        reason: 'version_code_mismatch',
        detail: `期望 versionCode=${expectedVersionCode}，设备实际返回 ${installedBundleInfo.versionCode}`,
      };
    }
  }
  const cleanExpectedAppId = String(expectedAppId || '').trim();
  const cleanExpectedAppIdentifier = String(expectedAppIdentifier || '').trim();
  const actualAppId = String(installedBundleInfo.appId || '').trim();
  const actualAppIdentifier = String(installedBundleInfo.appIdentifier || '').trim();

  if (cleanExpectedAppId || cleanExpectedAppIdentifier) {
    const appIdMatches = Boolean(
      cleanExpectedAppId && actualAppId && actualAppId === cleanExpectedAppId
    );
    const appIdentifierMatches = Boolean(
      cleanExpectedAppIdentifier &&
        actualAppIdentifier &&
        actualAppIdentifier === cleanExpectedAppIdentifier
    );
    if (!appIdMatches && !appIdentifierMatches) {
      return {
        ok: false,
        reason: 'app_id_mismatch',
        detail: '安装后核验的 appId / appIdentifier 与本地签名私钥不匹配',
      };
    }
  }

  if (wasPreviouslyInstalled) {
    const preMs = Number(preUpdateTimeMs);
    const actualUpdateMs = Number(installedBundleInfo.updateTimeMs);
    if (!Number.isFinite(preMs) || preMs <= 0) {
      return {
        ok: false,
        reason: 'missing_pre_update_time',
        detail: `覆盖安装缺少有效的安装前更新时间（preUpdateTimeMs=${preUpdateTimeMs}）`,
      };
    }
    if (!Number.isFinite(actualUpdateMs) || actualUpdateMs <= 0) {
      return {
        ok: false,
        reason: 'missing_post_update_time',
        detail: `覆盖安装缺少有效的安装后更新时间（updateTimeMs=${installedBundleInfo.updateTimeMs}）`,
      };
    }
    if (actualUpdateMs <= preMs) {
      return {
        ok: false,
        reason: 'update_time_not_advanced',
        detail: `安装后更新时间（${actualUpdateMs}）未晚于安装前时间（${preMs}）`,
      };
    }
  }

  return { ok: true, reason: 'verified', detail: '' };
}

const ALLOWED_HUAWEI_LOGIN_HOSTS = new Set([
  'devecostudio.huawei.com',
  'cn.devecostudio.huawei.com',
]);

const ALLOWED_HUAWEI_ENROLLMENT_HOST = 'developer.huawei.com';
const ALLOWED_HUAWEI_ENROLLMENT_PATH_RE =
  /^\/consumer\/[a-z]{2}(?:-[a-z]{2})?\/verified\/enrollment\/?$/i;

/**
 * Strictly validates the official Huawei Personal Developer real-name verification URL.
 */
export function isValidHuaweiEnrollmentUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl || '').trim());
  } catch {
    return false;
  }
  if (parsed.username !== '' || parsed.password !== '') {
    return false;
  }
  return (
    parsed.protocol === 'https:' &&
    parsed.port === '' &&
    parsed.hostname.toLowerCase() === ALLOWED_HUAWEI_ENROLLMENT_HOST &&
    ALLOWED_HUAWEI_ENROLLMENT_PATH_RE.test(parsed.pathname)
  );
}

function normalizeRealName(val) {
  return typeof val === 'boolean' ? val : null;
}

function normalizeNationalCode(val) {
  if (typeof val !== 'string') return null;
  const trimmed = val.trim();
  return trimmed || null;
}

/**
 * Strictly validates Huawei DevEco IDE OAuth login URLs before rendering or navigation.
 * Allowlists only https://(cn.)?devecostudio.huawei.com/console/DevEcoIDE/apply (default HTTPS port only)
 * (plus loopback http://127.0.0.1:<port>/console/DevEcoIDE/apply ONLY when allowLoopbackMock=true).
 */
export function isValidHuaweiLoginUrl(rawUrl, { allowLoopbackMock = false } = {}) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl || '').trim());
  } catch {
    return false;
  }
  if (parsed.username !== '' || parsed.password !== '') {
    return false;
  }
  if (parsed.pathname !== '/console/DevEcoIDE/apply') {
    return false;
  }
  if (
    parsed.protocol === 'https:' &&
    parsed.port === '' &&
    ALLOWED_HUAWEI_LOGIN_HOSTS.has(parsed.hostname.toLowerCase())
  ) {
    return true;
  }
  if (
    allowLoopbackMock &&
    parsed.protocol === 'http:' &&
    (parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost')
  ) {
    return true;
  }
  return false;
}

export function normalizeWirelessTargetInput(raw) {
  const cleaned = String(raw || '')
    .trim()
    .replace(/[：]/g, ':')
    .replace(/[。]/g, '.')
    .replace(/[０-９]/g, (ch) => String.fromCharCode(ch.charCodeAt(0) - 0xfee0))
    .replace(/\s+/g, '');

  if (!cleaned) {
    return { ok: false, error: '请输入无线调试的 5 位端口号（或可选 IP:端口）。' };
  }

  if (!cleaned.includes(':')) {
    if (!/^\d{1,5}$/.test(cleaned)) {
      return { ok: false, error: '端口号必须为 1–65535 之间的数字。' };
    }
    const port = Number(cleaned);
    if (port < 1 || port > 65535) {
      return { ok: false, error: '端口号超出范围（1–65535）。' };
    }
    return { ok: true, host: '', port, display: String(port) };
  }

  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3}):(\d{1,5})$/.exec(cleaned);
  if (!m) {
    return { ok: false, error: '格式应为 5 位端口（如 38921）或 IPv4:端口。' };
  }
  for (let i = 1; i <= 4; i++) {
    const oct = Number(m[i]);
    if (oct < 0 || oct > 255 || (m[i].length > 1 && m[i].startsWith('0'))) {
      return { ok: false, error: 'IPv4 地址段无效（每段需在 0–255）。' };
    }
  }
  const port = Number(m[5]);
  if (port < 1 || port > 65535) {
    return { ok: false, error: '端口号超出范围（1–65535）。' };
  }
  const host = `${m[1]}.${m[2]}.${m[3]}.${m[4]}`;
  return { ok: true, host, port, display: `${host}:${port}` };
}

export function normalizeAbiList(raw) {
  if (Array.isArray(raw)) {
    return raw.map((x) => String(x).trim()).filter(Boolean);
  }
  return String(raw || '')
    .split(/[,\s]+/)
    .map((x) => x.trim())
    .filter(Boolean);
}

export function checkAbiCompatibility(hapAbis, deviceAbis) {
  const pkg = normalizeAbiList(hapAbis);
  const dev = normalizeAbiList(deviceAbis);
  if (pkg.length === 0 || dev.length === 0) {
    return { compatible: true, overlap: [] };
  }
  const devSet = new Set(dev);
  const overlap = pkg.filter((abi) => devSet.has(abi));
  return {
    compatible: overlap.length > 0,
    overlap,
    hapAbis: pkg,
    deviceAbis: dev,
  };
}

export function createDemoHapFile(preset = 'standard') {
  const presets = {
    placeholder: {
      filename: 'DemoPlaceholder-1.0.0-arm64-unsigned.hap',
      bundleName: 'org.demo.placeholder',
      appName: '占位示例应用',
      versionName: '1.0.0',
      versionCode: 10000,
      moduleName: 'entry',
      abilityName: 'EntryAbility',
      abiList: ['arm64-v8a'],
      requiredAcls: [],
      size: 6_291_456,
      payload: 'DEMO_UNSIGNED_PLACEHOLDER_HAP_1.0.0',
    },
    standard: {
      filename: 'ShellBroker-0.4.0-arm64-unsigned.hap',
      bundleName: 'dev.t3code.shellbroker',
      appName: '权限中枢（标准版）',
      versionName: '0.4.0',
      versionCode: 40000,
      moduleName: 'entry',
      abilityName: 'EntryAbility',
      abiList: ['arm64-v8a'],
      requiredAcls: ['ohos.permission.KEEP_BACKGROUND_RUNNING'],
      size: 20_971_520,
      payload: 'DEMO_UNSIGNED_SHELLBROKER_STANDARD_HAP_0.4.0',
    },
    trial: {
      filename: 'ShellBroker-Trial-0.4.0-arm64-unsigned.hap',
      bundleName: 'dev.t3code.shellbroker.trial',
      appName: '权限中枢体验版',
      versionName: '0.4.0-trial',
      versionCode: 40001,
      moduleName: 'entry',
      abilityName: 'EntryAbility',
      abiList: ['arm64-v8a'],
      requiredAcls: ['ohos.permission.KEEP_BACKGROUND_RUNNING'],
      size: 21_012_480,
      payload: 'DEMO_UNSIGNED_SHELLBROKER_TRIAL_HAP_0.4.0',
    },
    thirdparty: {
      filename: 'SampleReader-2.1.0-arm64-unsigned.hap',
      bundleName: 'org.demo.samplereader',
      appName: '开源阅读器示例',
      versionName: '2.1.0',
      versionCode: 20100,
      moduleName: 'entry',
      abilityName: 'EntryAbility',
      abiList: ['arm64-v8a'],
      requiredAcls: [],
      size: 8_412_160,
      payload: 'DEMO_UNSIGNED_THIRDPARTY_HAP_2.1.0',
    },
    abi_mismatch: {
      filename: 'DesktopTool-1.0.0-x86_64-unsigned.hap',
      bundleName: 'org.demo.x86tool',
      appName: 'x86_64 架构示例包',
      versionName: '1.0.0',
      versionCode: 10000,
      moduleName: 'entry',
      abilityName: 'EntryAbility',
      abiList: ['x86_64'],
      requiredAcls: [],
      size: 5_242_880,
      payload: 'DEMO_UNSIGNED_X86_HAP_1.0.0',
    },
  };
  const chosen = presets[preset] || presets.standard;
  const blob = new Blob([chosen.payload], { type: 'application/octet-stream' });
  Object.defineProperty(blob, 'name', { value: chosen.filename });
  blob.__demoMeta = {
    filename: chosen.filename,
    bundleName: chosen.bundleName,
    appName: chosen.appName,
    versionName: chosen.versionName,
    versionCode: chosen.versionCode,
    moduleName: chosen.moduleName,
    abilityName: chosen.abilityName,
    abiList: [...chosen.abiList],
    requiredAcls: [...chosen.requiredAcls],
    size: chosen.size,
  };
  return blob;
}

/**
 * Live HTTP transport talking strictly same-origin to sb-bridge on 127.0.0.1:41761.
 */
export function createLiveTransport({
  fetchFn = globalThis.fetch.bind(globalThis),
  baseUrl = '',
  bridgePort = null,
} = {}) {
  let activeSessionToken = '';
  let useGenericTcp = false;
  let useGenericAgc = false;
  let hdcManager = null;
  let agcClient = null;

  function resolveBridgePort() {
    if (Number.isInteger(bridgePort) && bridgePort >= 1 && bridgePort <= 65535) {
      return bridgePort;
    }
    const raw = String(baseUrl || '').trim();
    if (raw) {
      try {
        const u = new URL(raw);
        if (u.port) {
          const p = Number.parseInt(u.port, 10);
          if (Number.isInteger(p) && p >= 1 && p <= 65535) return p;
        }
      } catch {
        // ignore invalid baseUrl
      }
    }
    if (typeof globalThis.location?.port === 'string' && globalThis.location.port) {
      const p = Number.parseInt(globalThis.location.port, 10);
      if (Number.isInteger(p) && p >= 1 && p <= 65535) return p;
    }
    return 41761;
  }

  function ensureHdcManager() {
    if (!hdcManager) {
      const port = resolveBridgePort();
      const tcpClient = createHttpTcpClient({
        fetchFn,
        baseUrl,
        getSessionToken: () => activeSessionToken,
        selfPort: port,
      });
      hdcManager = createHdcClientManager({ tcpClient, selfPort: port });
    }
    return hdcManager;
  }

  function ensureAgcClient() {
    if (!agcClient) {
      const port = resolveBridgePort();
      const { httpRelay, callbackBridge } = createGenericHttpAndCallbackAdapters({
        fetchFn,
        baseUrl,
        getSessionToken: () => activeSessionToken,
      });
      agcClient = createHuaweiAgcClient({
        httpRelay,
        callbackBridge,
        bridgePort: port,
      });
    }
    return agcClient;
  }

  async function requestJson(
    path,
    { method = 'GET', sessionToken = '', body = null, signal = undefined } = {}
  ) {
    const headers = { Accept: 'application/json' };
    if (sessionToken) {
      headers['X-SB-Session'] = sessionToken;
    }
    const init = { method, headers, cache: 'no-store' };
    if (signal) {
      init.signal = signal;
    }
    if (body !== null && method !== 'GET') {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
    const res = await fetchFn(`${baseUrl}${path}`, init);
    const text = await res.text();
    let data = {};
    if (text) {
      try {
        data = JSON.parse(text);
      } catch {
        data = { error: text };
      }
    }
    if (!res.ok) {
      const err = new Error(data.error || data.message || `请求失败（HTTP ${res.status}）`);
      err.status = res.status;
      if (typeof data.code === 'string' && data.code) {
        err.code = data.code;
      }
      if (data.details && typeof data.details === 'object') {
        err.details = data.details;
      }
      err.data = data;
      throw err;
    }
    return data;
  }

  return {
    mode: 'live',
    async health() {
      const data = await requestJson('/api/health');
      const caps = Array.isArray(data?.capabilities) ? data.capabilities : [];
      useGenericTcp = caps.includes('net.tcp');
      useGenericAgc = caps.includes('net.http') && caps.includes('net.callback');
      return data;
    },
    webBootOk: (sessionToken) =>
      requestJson('/api/web/boot-ok', { method: 'POST', sessionToken, body: {} }),
    pairRequest: (sessionToken = '') =>
      requestJson('/api/pair/request', {
        method: 'POST',
        sessionToken: sessionToken || activeSessionToken,
        body: {},
      }),
    async pairPoll(requestId) {
      const data = await requestJson(`/api/pair/poll?requestId=${encodeURIComponent(requestId)}`);
      if (data?.status === 'approved' && typeof data.sessionToken === 'string' && data.sessionToken) {
        const changed = activeSessionToken && activeSessionToken !== data.sessionToken;
        activeSessionToken = data.sessionToken;
        if (changed) {
          if (hdcManager) {
            await hdcManager.closeAll().catch(() => {});
          }
          if (agcClient) {
            await agcClient.authLogout(activeSessionToken).catch(() => {});
          }
        }
      }
      return data;
    },
    hdcConnect(sessionToken, payload) {
      if (sessionToken) activeSessionToken = sessionToken;
      if (useGenericTcp) {
        return ensureHdcManager().hdcConnect(sessionToken, payload);
      }
      return requestJson('/api/hdc/connect', { method: 'POST', sessionToken, body: payload });
    },
    hdcPoll(sessionToken, connectId) {
      if (sessionToken) activeSessionToken = sessionToken;
      if (useGenericTcp) {
        return ensureHdcManager().hdcPoll(sessionToken, connectId);
      }
      return requestJson(`/api/hdc/poll?connectId=${encodeURIComponent(connectId)}`, { sessionToken });
    },
    hdcSign(sessionToken, payload) {
      if (sessionToken) activeSessionToken = sessionToken;
      if (useGenericTcp) {
        return ensureHdcManager().hdcSign(sessionToken, payload);
      }
      return requestJson('/api/hdc/sign', { method: 'POST', sessionToken, body: payload });
    },
    hdcCheckBundle(sessionToken, bundleName, { signal } = {}) {
      if (sessionToken) activeSessionToken = sessionToken;
      if (useGenericTcp) {
        return ensureHdcManager().hdcCheckBundle(sessionToken, bundleName, { signal });
      }
      return requestJson('/api/hdc/check-bundle', {
        method: 'POST',
        sessionToken,
        body: { bundleName },
        signal,
      });
    },
    hdcBundleInfo(sessionToken, bundleName, { signal } = {}) {
      if (sessionToken) activeSessionToken = sessionToken;
      if (useGenericTcp) {
        return ensureHdcManager().hdcBundleInfo(sessionToken, bundleName, { signal });
      }
      return requestJson(`/api/hdc/bundle-info?bundleName=${encodeURIComponent(bundleName)}`, {
        method: 'GET',
        sessionToken,
        signal,
      });
    },
    async hdcInstall(
      sessionToken,
      {
        signedBlob,
        bundleName,
        sha256,
        filename,
        expectedVersionCode = null,
        expectedAppId = '',
        expectedAppIdentifier = '',
        preUpdateTimeMs = null,
        signal = undefined,
      }
    ) {
      if (sessionToken) activeSessionToken = sessionToken;
      if (useGenericTcp) {
        return ensureHdcManager().hdcInstall(sessionToken, {
          signedBlob,
          bundleName,
          sha256,
          filename,
          expectedVersionCode,
          expectedAppId,
          expectedAppIdentifier,
          preUpdateTimeMs,
          signal,
        });
      }
      const headers = {
        'X-SB-Session': sessionToken,
        'X-SB-Bundle': bundleName,
        'X-SB-Bundle-Name': bundleName,
        'X-SB-Sha256': sha256,
        'X-SB-Filename': filename,
        'Content-Type': 'application/octet-stream',
        Accept: 'application/json',
      };
      if (Number.isInteger(expectedVersionCode) && expectedVersionCode > 0) {
        headers['X-SB-Expected-Version-Code'] = String(expectedVersionCode);
      }
      const cleanAppId = String(expectedAppId || '').trim();
      if (cleanAppId && !/[\s\x00-\x1f\x7f]/.test(cleanAppId)) {
        headers['X-SB-Expected-App-Id'] = cleanAppId;
      }
      const cleanAppIdentifier = String(expectedAppIdentifier || '').trim();
      if (cleanAppIdentifier && /^[A-Za-z0-9]+$/.test(cleanAppIdentifier)) {
        headers['X-SB-Expected-App-Identifier'] = cleanAppIdentifier;
      }
      if (Number.isFinite(preUpdateTimeMs) && preUpdateTimeMs >= 0) {
        headers['X-SB-Pre-Update-Time'] = String(Math.floor(preUpdateTimeMs));
      }
      const fetchInit = {
        method: 'POST',
        cache: 'no-store',
        headers,
        body: signedBlob,
      };
      if (signal) {
        fetchInit.signal = signal;
      }
      const res = await fetchFn(`${baseUrl}/api/hdc/install`, fetchInit);
      const text = await res.text();
      let data = {};
      try {
        data = text ? JSON.parse(text) : {};
      } catch {
        data = { error: text };
      }
      if (!res.ok) {
        const err = new Error(data.error || data.message || `安装失败（HTTP ${res.status}）`);
        err.status = res.status;
        if (typeof data.code === 'string' && data.code) {
          err.code = data.code;
        }
        if (data.details && typeof data.details === 'object') {
          err.details = data.details;
        }
        err.data = data;
        throw err;
      }
      return data;
    },
    hdcLaunch(sessionToken, payload, { signal } = {}) {
      if (sessionToken) activeSessionToken = sessionToken;
      if (useGenericTcp) {
        return ensureHdcManager().hdcLaunch(sessionToken, payload, { signal });
      }
      return requestJson('/api/hdc/launch', { method: 'POST', sessionToken, body: payload, signal });
    },
    authStart(sessionToken, site) {
      if (sessionToken) activeSessionToken = sessionToken;
      if (useGenericAgc) {
        return ensureAgcClient().authStart(sessionToken, site);
      }
      return requestJson('/api/auth/start', { method: 'POST', sessionToken, body: { site } });
    },
    authPoll(sessionToken, stateId) {
      if (sessionToken) activeSessionToken = sessionToken;
      if (useGenericAgc) {
        return ensureAgcClient().authPoll(sessionToken, stateId);
      }
      return requestJson(`/api/auth/poll?stateId=${encodeURIComponent(stateId)}`, { sessionToken });
    },
    authRefresh(sessionToken, payload, { signal } = {}) {
      if (sessionToken) activeSessionToken = sessionToken;
      if (useGenericAgc) {
        return ensureAgcClient().authRefresh(sessionToken, payload, { signal });
      }
      return requestJson('/api/auth/refresh', { method: 'POST', sessionToken, body: payload, signal });
    },
    authLogout(sessionToken) {
      if (sessionToken) activeSessionToken = sessionToken;
      if (useGenericAgc) {
        return ensureAgcClient().authLogout(sessionToken);
      }
      return requestJson('/api/auth/logout', { method: 'POST', sessionToken, body: {} });
    },
    agcProvision(sessionToken, payload, { signal } = {}) {
      if (sessionToken) activeSessionToken = sessionToken;
      if (useGenericAgc) {
        return ensureAgcClient().agcProvision(sessionToken, payload, { signal });
      }
      return requestJson('/api/agc/provision', { method: 'POST', sessionToken, body: payload, signal });
    },
    agcCertDelete(sessionToken, payload, { signal } = {}) {
      if (sessionToken) activeSessionToken = sessionToken;
      if (useGenericAgc) {
        return ensureAgcClient().agcCertDelete(sessionToken, payload, { signal });
      }
      return requestJson('/api/agc/cert-delete', { method: 'POST', sessionToken, body: payload, signal });
    },
    agcProfileDelete(sessionToken, payload, { signal } = {}) {
      if (sessionToken) activeSessionToken = sessionToken;
      if (useGenericAgc) {
        return ensureAgcClient().agcProfileDelete(sessionToken, payload, { signal });
      }
      return requestJson('/api/agc/profile-delete', { method: 'POST', sessionToken, body: payload, signal });
    },
    async closeAll() {
      if (hdcManager) {
        await hdcManager.closeAll().catch(() => {});
      }
      if (agcClient) {
        await agcClient.authLogout(activeSessionToken).catch(() => {});
      }
    },
  };
}

/**
 * Realistic offline Demo transport (?demo=1 on GitHub Pages + automated tests).
 */
export function createDemoTransport({ cryptoObj = globalThis.crypto } = {}) {
  const encoder = new TextEncoder();
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const state = {
    pairRequests: new Map(),
    hdcSessions: new Map(),
    authStates: new Map(),
    installedBundles: new Map([
      [
        'dev.t3code.shellbroker',
        {
          installed: true,
          versionName: '0.3.2',
          versionCode: 30200,
          abilityName: 'EntryAbility',
          appProvisionType: 'debug',
        },
      ],
    ]),
    stats: {
      pairRequests: 0,
      hdcConnects: 0,
      hdcSigns: 0,
      authStarts: 0,
      authRefreshes: 0,
      provisionCalls: 0,
      certsCreated: 0,
      certDeleteCalls: 0,
      profileDeleteCalls: 0,
      installCalls: 0,
      launchCalls: 0,
    },
    demoAuthMeta: {
      realName: true,
      nationalCode: 'CN',
    },
    demoRequireAgreement: false,
    activeSessionToken: '',
    demoDevice: {
      udid: 'd00000000000000000000000000000000000000000000000000000000000demo',
      udidMasked: 'd00000…demo',
      model: 'HUAWEI Mate XTs (演示机)',
      osVersion: 'HarmonyOS 7.0.0 (API 26)',
      abiList: ['arm64-v8a'],
    },
  };

  function randomCode(len) {
    const buf = new Uint8Array(len);
    cryptoObj.getRandomValues(buf);
    let out = '';
    for (let i = 0; i < len; i++) {
      out += alphabet[buf[i] % alphabet.length];
    }
    return out;
  }

  function requireSession(token) {
    if (!token || token !== state.activeSessionToken) {
      const err = new Error('未配对或会话已失效，请重新完成第 1 步配对');
      err.status = 401;
      throw err;
    }
  }

  return {
    mode: 'demo',
    stats: state.stats,

    approveDemoPair(requestId) {
      const rec = requestId
        ? state.pairRequests.get(requestId)
        : Array.from(state.pairRequests.values()).at(-1);
      if (!rec) return false;
      rec.status = 'approved';
      rec.sessionToken = `demo_sess_${randomCode(16)}`;
      state.activeSessionToken = rec.sessionToken;
      return true;
    },

    approveDemoTrust(connectId) {
      const rec = connectId
        ? state.hdcSessions.get(connectId)
        : Array.from(state.hdcSessions.values()).at(-1);
      if (!rec) return false;
      rec.status = 'need_signature';
      return true;
    },

    setDemoAuthMeta({ realName, nationalCode } = {}) {
      if (realName !== undefined) {
        state.demoAuthMeta.realName = normalizeRealName(realName);
      }
      if (nationalCode !== undefined) {
        state.demoAuthMeta.nationalCode = normalizeNationalCode(nationalCode);
      }
    },

    setDemoRequireAgreement(required) {
      state.demoRequireAgreement = Boolean(required);
    },

    setDemoInstalledBundle(bundleName, info) {
      if (!info || info.installed === false) {
        state.installedBundles.delete(bundleName);
        return;
      }
      state.installedBundles.set(bundleName, {
        installed: true,
        bundleName,
        versionName: info.versionName || '0.4.0',
        versionCode: info.versionCode ?? 40000,
        abilityName: info.abilityName || 'EntryAbility',
        appProvisionType: info.appProvisionType || 'debug',
        appId: info.appId || '',
        appIdentifier: info.appIdentifier || '',
        fingerprint: info.fingerprint || '',
        firstInstallTimeMs: info.firstInstallTimeMs || Date.now() - 86_400_000,
        updateTimeMs: info.updateTimeMs || Date.now(),
      });
    },

    completeDemoAuth(stateId, opts = {}) {
      const rec = stateId
        ? state.authStates.get(stateId)
        : Array.from(state.authStates.values()).at(-1);
      if (!rec) return false;
      const realName =
        opts.realName !== undefined ? normalizeRealName(opts.realName) : state.demoAuthMeta.realName;
      const nationalCode =
        opts.nationalCode !== undefined
          ? normalizeNationalCode(opts.nationalCode)
          : state.demoAuthMeta.nationalCode;
      rec.status = 'authorized';
      rec.session = {
        jwtToken: opts.jwtToken || `demo_jwt_${randomCode(20)}`,
        accessToken: `demo_atk_${randomCode(20)}`,
        userId: '8800123456789001',
        siteId: rec.site === 'global' ? '7' : '1',
        site: rec.site,
        obtainedAt: Number.isFinite(opts.obtainedAt) ? opts.obtainedAt : Date.now(),
        ...(realName !== null ? { realName } : {}),
        ...(nationalCode !== null ? { nationalCode } : {}),
      };
      return true;
    },

    async health() {
      return {
        ok: true,
        bridgeVersion: '0.2.0-demo',
        mode: 'hish',
        paired: Boolean(state.activeSessionToken),
        needsPairing: !state.activeSessionToken,
      };
    },

    async pairRequest() {
      state.stats.pairRequests += 1;
      const requestId = `pair_${randomCode(10)}`;
      const code = randomCode(6);
      state.pairRequests.set(requestId, {
        requestId,
        code,
        status: 'pending',
        sessionToken: '',
      });
      return { requestId, code };
    },

    async pairPoll(requestId) {
      const rec = state.pairRequests.get(requestId);
      if (!rec) return { status: 'expired' };
      if (rec.status === 'approved') {
        return { status: 'approved', sessionToken: rec.sessionToken };
      }
      return { status: rec.status };
    },

    async hdcConnect(sessionToken, payload) {
      requireSession(sessionToken);
      state.stats.hdcConnects += 1;
      if (!payload?.publicKeyPem?.includes('BEGIN PUBLIC KEY')) {
        throw new Error('缺少有效的 RSA-3072 公钥 PEM');
      }
      const connectId = `hdc_${randomCode(10)}`;
      const challenge = new Uint8Array(20);
      cryptoObj.getRandomValues(challenge);
      state.hdcSessions.set(connectId, {
        connectId,
        port: payload.port,
        host: payload.host || '10.0.2.2',
        status: 'awaiting_trust',
        challengeBase64: bytesToBase64(challenge),
      });
      return { connectId, status: 'awaiting_trust' };
    },

    async hdcPoll(sessionToken, connectId) {
      requireSession(sessionToken);
      const rec = state.hdcSessions.get(connectId);
      if (!rec) return { status: 'error', error: '连接会话不存在' };
      if (rec.status === 'need_signature') {
        return { status: 'need_signature', challengeBase64: rec.challengeBase64 };
      }
      if (rec.status === 'connected') {
        return { status: 'connected', device: { ...state.demoDevice } };
      }
      return { status: rec.status };
    },

    async hdcSign(sessionToken, { connectId, signatureBase64 }) {
      requireSession(sessionToken);
      state.stats.hdcSigns += 1;
      const rec = state.hdcSessions.get(connectId);
      if (!rec) throw new Error('无效的 HDC 连接会话');
      const sigBytes = base64ToBytes(signatureBase64);
      if (sigBytes.length < 256) {
        throw new Error('RSA-3072 签名长度异常');
      }
      rec.status = 'connected';
      return { status: 'connected', device: { ...state.demoDevice } };
    },

    async hdcCheckBundle(sessionToken, bundleName) {
      requireSession(sessionToken);
      const existing = state.installedBundles.get(bundleName);
      if (!existing) {
        return { installed: false };
      }
      return { ...existing };
    },

    async hdcBundleInfo(sessionToken, bundleName) {
      requireSession(sessionToken);
      const existing = state.installedBundles.get(bundleName);
      if (!existing || existing.installed === false) {
        return { ok: true, installed: false, bundleName };
      }
      return {
        ok: true,
        installed: true,
        bundleName,
        appId: existing.appId || '',
        appIdentifier: existing.appIdentifier || '',
        fingerprint: existing.fingerprint || '',
        versionCode: existing.versionCode ?? 0,
        versionName: existing.versionName || '',
        appProvisionType: existing.appProvisionType || 'debug',
        firstInstallTimeMs: existing.firstInstallTimeMs || Date.now() - 86_400_000,
        updateTimeMs: existing.updateTimeMs || Date.now(),
      };
    },

    async hdcInstall(
      sessionToken,
      {
        signedBlob,
        bundleName,
        sha256,
        filename,
        expectedVersionCode = null,
        expectedAppId = '',
        expectedAppIdentifier = '',
        preUpdateTimeMs = null,
        signal = undefined,
      }
    ) {
      requireSession(sessionToken);
      if (signal?.aborted) {
        const abortErr = new Error('The operation was aborted.');
        abortErr.name = 'AbortError';
        throw abortErr;
      }
      state.stats.installCalls += 1;
      if (!signedBlob || signedBlob.size === 0) {
        throw new Error('签名包为空');
      }
      const prev = state.installedBundles.get(bundleName);
      const nextCode =
        Number.isInteger(expectedVersionCode) && expectedVersionCode > 0
          ? expectedVersionCode
          : prev
            ? prev.versionCode + 1
            : 40000;
      const nowMs = Date.now();
      const basePrevUpdate = Math.max(
        Number.isFinite(prev?.updateTimeMs) ? prev.updateTimeMs : 0,
        Number.isFinite(preUpdateTimeMs) ? preUpdateTimeMs : 0
      );
      const nextUpdateTimeMs = Math.max(nowMs, basePrevUpdate + 1000);
      const installedBundleInfo = {
        installed: true,
        bundleName,
        versionName: bundleName.endsWith('.trial') ? '0.4.0-trial' : '0.4.0',
        versionCode: nextCode,
        abilityName: 'EntryAbility',
        appProvisionType: 'debug',
        appId: String(expectedAppId || prev?.appId || ''),
        appIdentifier: String(expectedAppIdentifier || prev?.appIdentifier || ''),
        firstInstallTimeMs: prev?.firstInstallTimeMs || nextUpdateTimeMs,
        updateTimeMs: nextUpdateTimeMs,
      };
      const receipt = {
        ok: true,
        bundleName,
        versionName: installedBundleInfo.versionName,
        versionCode: installedBundleInfo.versionCode,
        abilityName: installedBundleInfo.abilityName,
        filename,
        sha256,
        sha256Verified: true,
        installedBundleInfo,
      };
      state.installedBundles.set(bundleName, installedBundleInfo);
      return receipt;
    },

    async hdcLaunch(sessionToken, { bundleName, abilityName }) {
      requireSession(sessionToken);
      state.stats.launchCalls += 1;
      return {
        ok: true,
        running: true,
        bundleName,
        abilityName: abilityName || 'EntryAbility',
        pid: 24180 + state.stats.launchCalls,
      };
    },

    async authStart(sessionToken, site = 'cn') {
      requireSession(sessionToken);
      state.stats.authStarts += 1;
      const stateId = `auth_${randomCode(12)}`;
      const expiresAt = Date.now() + 5 * 60 * 1000;
      state.authStates.set(stateId, {
        stateId,
        site,
        status: 'pending',
        expiresAt,
        session: null,
      });
      const host = site === 'global' ? 'devecostudio.huawei.com' : 'cn.devecostudio.huawei.com';
      return {
        stateId,
        expiresAt,
        loginUrl: `https://${host}/console/DevEcoIDE/apply?port=41761&appid=1007&code=${randomCode(16)}`,
      };
    },

    async authPoll(sessionToken, stateId) {
      requireSession(sessionToken);
      const rec = state.authStates.get(stateId);
      if (!rec) return { status: 'expired' };
      if (rec.status === 'authorized' && rec.session) {
        const session = rec.session;
        rec.session = null;
        state.authStates.delete(stateId);
        return { status: 'authorized', session };
      }
      return { status: rec.status };
    },

    async authRefresh(sessionToken, { jwtToken, siteId }, { signal } = {}) {
      requireSession(sessionToken);
      if (signal?.aborted) {
        const abortErr = new Error('The operation was aborted.');
        abortErr.name = 'AbortError';
        throw abortErr;
      }
      state.stats.authRefreshes += 1;
      if (!jwtToken || !String(jwtToken).startsWith('demo_jwt_')) {
        const err = new Error('令牌已失效，请重新登录华为开发者账号');
        err.status = 401;
        err.code = 'TOKEN_EXPIRED';
        throw err;
      }
      const res = {
        accessToken: `demo_atk_ref_${randomCode(16)}`,
        userId: '8800123456789001',
        siteId: siteId || '1',
      };
      if (state.demoAuthMeta.realName !== null) {
        res.realName = state.demoAuthMeta.realName;
      }
      if (state.demoAuthMeta.nationalCode !== null) {
        res.nationalCode = state.demoAuthMeta.nationalCode;
      }
      return res;
    },

    async authLogout(sessionToken) {
      if (sessionToken && sessionToken === state.activeSessionToken) {
        return { ok: true };
      }
      return { ok: true };
    },

    async agcProvision(sessionToken, payload) {
      requireSession(sessionToken);
      state.stats.provisionCalls += 1;
      if (!payload?.accessToken) {
        const err = new Error('未提供有效的华为开发者 accessToken');
        err.status = 401;
        throw err;
      }
      if (payload.requireReuseCert && !payload.reuseCertId) {
        const err = new Error('原调试证书已失效或不存在，无法保密钥续签；请重新签发新证书。');
        err.status = 409;
        err.code = 'CERT_NOT_REUSABLE';
        throw err;
      }
      if (
        (state.demoRequireAgreement || state.demoAuthMeta.realName === false) &&
        state.demoRequireAgreement &&
        !payload.acceptUnverifiedAgreement
      ) {
        const err = new Error('未实名华为账号需先同意 14 天调试签名协议');
        err.status = 403;
        err.code = 'AGREEMENT_REQUIRED';
        throw err;
      }
      const now = Date.now();
      if (!payload.reuseCertId) {
        state.stats.certsCreated += 1;
      }
      const certId = payload.reuseCertId || `cert_demo_${randomCode(8)}`;
      const teamId = 'team_demo_001';
      const validityDays = state.demoAuthMeta.realName === false ? 14 : 180;
      const certChainPem = [
        '-----BEGIN CERTIFICATE-----',
        bytesToBase64(encoder.encode(`DEMO_DEV_CERT:${certId}:${payload.csrPem.slice(0, 48)}`)),
        '-----END CERTIFICATE-----',
        '-----BEGIN CERTIFICATE-----',
        bytesToBase64(encoder.encode('DEMO_HUAWEI_SUB_CA')),
        '-----END CERTIFICATE-----',
      ].join('\n');
      const profileJson = JSON.stringify({
        bundleName: payload.bundleName,
        deviceIds: [payload.udid],
        allowedAcls: Array.isArray(payload.requiredAcls) ? payload.requiredAcls : [],
        notBefore: now - 60_000,
        notAfter: now + validityDays * 24 * 3600 * 1000,
      });
      return {
        teamId,
        certId,
        certObjectId: `obj_${certId}`,
        certChainPem,
        deviceId: `dev_demo_${randomCode(6)}`,
        profileId: `prof_demo_${randomCode(8)}`,
        profileCreatedInCall: true,
        profileP7bBase64: bytesToBase64(encoder.encode(profileJson)),
        remoteProfileCleaned: false,
      };
    },

    async agcCertDelete(sessionToken, payload) {
      requireSession(sessionToken);
      if (!String(payload?.expectedCertObjectId || '').trim()) {
        const err = new Error('缺少本地所有权校验标识 (expectedCertObjectId)');
        err.status = 403;
        err.code = 'CERT_OWNERSHIP_MISMATCH';
        throw err;
      }
      state.stats.certDeleteCalls += 1;
      return { ok: true, certId: payload?.certId || '', deletedCertId: payload?.certId || '' };
    },

    async agcProfileDelete(sessionToken, payload) {
      requireSession(sessionToken);
      state.stats.profileDeleteCalls += 1;
      return { ok: true, profileId: payload?.profileId || '' };
    },
  };
}

export class InstallerController {
  constructor({
    mode = 'live',
    transport,
    vault,
    signer,
    onChange = null,
    nowFn = null,
    hostBridge = null,
    initialEnv = null,
  } = {}) {
    if (!transport) throw new Error('transport is required');
    if (!vault) throw new Error('vault is required');
    if (!signer) throw new Error('signer is required');

    this.mode = mode;
    this.transport = transport;
    this.vault = vault;
    this.signer = signer;
    this.onChange = typeof onChange === 'function' ? onChange : () => {};
    this._now = typeof nowFn === 'function' ? nowFn : () => Date.now();
    this.hostBridge =
      hostBridge && typeof hostBridge.openSettings === 'function'
        ? hostBridge
        : createHostBridgeAdapter(hostBridge);
    this._initialEnv = initialEnv
      ? parseHostEnvSnapshot({ host: { getEnvSnapshot: () => initialEnv } })
      : this.hostBridge.getEnvSnapshot('');

    // Memory-only sensitive runtime state (NEVER persisted in localStorage/sessionStorage)
    this._sessionToken = '';
    this._activeJwtToken = '';
    this._activeAccessToken = '';
    this._activeUserId = '';
    this._activeSiteId = '1';
    this._activeSite = 'cn';
    this._activeRegion = 'CN';
    this._unverifiedAgreementUserId = '';
    this._foregroundOverride = null;
    this._persistAuthTokens = false;
    this._selectedFile = null;
    this._signedBlob = null;
    this._signedAppIdentifier = '';
    this._autoRenewAttemptedKey = '';

    // Monotonic epoch invalidating in-flight async auth/signing/install/auto-renew ops on
    // lock/logout/wipe/reset/background plus single-flight map coalescing concurrent auth polls
    // and active AbortController registry for immediate fetch cancellation.
    this._authOpEpoch = 0;
    this._lastAuthEpochReason = '';
    this._inFlightAuthPolls = new Map();
    this._activeOpControllers = new Set();

    this.state = this._createInitialState();
  }

  _createOpAbortController() {
    const controller = new AbortController();
    this._activeOpControllers.add(controller);
    return controller;
  }

  _releaseOpAbortController(controller) {
    if (controller) {
      this._activeOpControllers.delete(controller);
    }
  }

  _abortAllActiveOps(reason = 'aborted') {
    for (const ctrl of Array.from(this._activeOpControllers)) {
      try {
        if (!ctrl.signal.aborted) {
          ctrl.abort(reason);
        }
      } catch {
        // ignore abort errors
      }
    }
    this._activeOpControllers.clear();
  }

  _bumpAuthOpEpoch(reason = '') {
    this._authOpEpoch += 1;
    this._lastAuthEpochReason = reason;
    this._inFlightAuthPolls.clear();
    this._abortAllActiveOps(reason || 'aborted');
    return this._authOpEpoch;
  }

  _isForegroundActive({ explicitForeground = null } = {}) {
    if (explicitForeground === false) return false;
    if (this._foregroundOverride === false) return false;
    if (typeof document !== 'undefined' && document && document.visibilityState === 'hidden') {
      return false;
    }
    return true;
  }

  handleVisibilityChange(
    visibilityState = typeof document !== 'undefined' && document ? document.visibilityState : 'visible'
  ) {
    const isHidden = visibilityState === 'hidden';
    this._foregroundOverride = !isHidden;
    if (isHidden) {
      this._bumpAuthOpEpoch('background');
      if (this.state.autoRenew.status === 'running') {
        this.state.autoRenew = {
          ...this.state.autoRenew,
          status: 'skipped',
          reason: 'backgrounded',
          error: '',
        };
      }
      if (
        this.state.install.status === 'provisioning' ||
        this.state.install.status === 'signing' ||
        this.state.install.status === 'installing'
      ) {
        this._signedBlob = null;
        this.state.install.signed = null;
        this.state.install.status = this.state.install.hap ? 'ready_to_sign' : 'idle';
        this.state.install.signProgress = { percent: 0, phase: '' };
      }
      if (this.state.rescue.status === 'running') {
        this.state.rescue.status = 'idle';
        this.state.rescue.progress = '';
      }
      this._emit();
    }
    return !isHidden;
  }

  _capturePipelineGuard({ requireForeground = true, explicitForeground = null, signal = null } = {}) {
    return {
      authOpEpoch: this._authOpEpoch,
      vaultEpoch: this.vault.getVaultEpoch(),
      requireForeground,
      explicitForeground,
      signal,
    };
  }

  _isPipelineAborted(guard) {
    if (!guard) return false;
    if (guard.signal?.aborted) return true;
    if (this._authOpEpoch !== guard.authOpEpoch) return true;
    if (this.vault.getVaultEpoch() !== guard.vaultEpoch) return true;
    if (!this._sessionToken) return true;
    if (!this.vault.isVaultUnlocked() || !this.vault.isRecoverableVault()) return true;
    if (this.state.auth.status === 'locked') return true;
    if (
      guard.requireForeground &&
      !this._isForegroundActive({ explicitForeground: guard.explicitForeground })
    ) {
      return true;
    }
    return false;
  }

  _assertPipelineActive(guard, stage = '') {
    if (!this._isPipelineAborted(guard)) return;
    const reason =
      !this.vault.isVaultUnlocked() || this.state.auth.status === 'locked'
        ? 'vault_locked'
        : guard.requireForeground &&
            !this._isForegroundActive({ explicitForeground: guard.explicitForeground })
          ? 'backgrounded'
          : this._lastAuthEpochReason || 'session_changed';
    const msg =
      reason === 'vault_locked'
        ? '保险库已锁定，当前签名/安装任务已立即中止。'
        : reason === 'backgrounded'
          ? '页面已切入后台，当前签名/续签任务已立即中止。'
          : formatApiError('OPERATION_ABORTED').message;
    const err = new Error(msg);
    err.code = 'OPERATION_ABORTED';
    err.aborted = true;
    err.reason = reason;
    err.stage = stage;
    throw err;
  }

  _isAuthOpStale(opEpoch, { wasVaultUnlocked = false } = {}) {
    if (this._authOpEpoch !== opEpoch) return true;
    if (!this._sessionToken) return true;
    if (this.state.auth.status === 'locked') return true;
    if (wasVaultUnlocked && !this.vault.isPersistentUnlocked()) return true;
    return false;
  }

  reset() {
    this._bumpAuthOpEpoch('reset');
    this._sessionToken = '';
    this._activeJwtToken = '';
    this._activeAccessToken = '';
    this._activeUserId = '';
    this._activeSiteId = '1';
    this._activeSite = 'cn';
    this._activeRegion = 'CN';
    this._unverifiedAgreementUserId = '';
    this._foregroundOverride = null;
    this._persistAuthTokens = false;
    this._selectedFile = null;
    this._signedBlob = null;
    this._autoRenewAttemptedKey = '';
    this.state = this._createInitialState();
    this._emit();
  }

  _createInitialState() {
    const env = { ...this._initialEnv };
    const rescueTrig = shouldSurfaceShellBrokerRescue({ env });
    return {
      mode: this.mode,
      activeStep: 'pair',
      busy: false,
      notice: null,
      health: null,
      env,
      preferences: {
        devModeConfirmed: false,
        expiryReminderEnabled: false,
        autoRenewEnabled: false,
      },
      pair: {
        status: 'idle', // idle | pending | approved | denied | expired | error
        requestId: '',
        code: '',
        error: '',
      },
      hdc: {
        status: 'idle', // idle | connecting | awaiting_trust | signing | connected | error
        connectId: '',
        targetDisplay: '',
        keyFingerprint: '',
        device: null,
        error: '',
      },
      auth: {
        status: 'idle', // idle | checking | locked | pending | authorized | expired | error
        site: 'cn',
        region: 'CN',
        stateId: '',
        loginUrl: '',
        expiresAt: 0,
        reauthStateId: '',
        reauthLoginUrl: '',
        reauthExpiresAt: 0,
        userIdMasked: '',
        siteId: '1',
        obtainedAt: 0,
        realName: null, // boolean | null
        nationalCode: null, // string | null
        accountTier: 'unknown', // 'unverified-14d' | 'verified-180d' | 'unknown'
        unverifiedAgreementAccepted: false,
        needsDeveloperVerification: false,
        verificationReason: '',
        enrollmentUrl: HUAWEI_VERIFIED_ENROLLMENT_URL,
        sessionExpiry: null,
        needsReauth: false,
        reusedSingleLogin: false,
        persistedInVault: false,
        passphraseProtected: false,
        error: '',
      },
      expiryReminderError: '',
      install: {
        status: 'idle', // idle | inspecting | ready_to_sign | provisioning | signing | signed | installing | installed | launching | launched | error
        hap: null,
        existingBundle: null,
        abiCheck: null,
        signatureCheck: null,
        profileExpiry: null,
        agreementRequired: false,
        vaultRequiredForSigning: false,
        usedCachedProfile: false,
        signProgress: { percent: 0, phase: '' },
        signed: null,
        receipt: null,
        launch: null,
        error: '',
        errorCode: '',
      },
      rescue: {
        visible: rescueTrig.show,
        userOpened: false,
        reason: rescueTrig.reason,
        bundleName: SHELLBROKER_PRIMARY_BUNDLE,
        status: 'idle', // idle | checking | matched | mismatch | not_installed | unknown | key_missing | vault_locked | hdc_disconnected | running | rescued | installed_launch_failed | error
        signatureCheck: null,
        bundleInfo: null,
        expiry: null,
        hasExpiredCert: false,
        expiredCertId: '',
        progress: '',
        error: '',
        errorCode: '',
      },
      autoRenew: {
        status: 'idle', // idle | eligible | running | done | skipped | error
        reason: '',
        lastCheckedAt: 0,
        lastResult: '',
        error: '',
      },
      quotaRecovery: null,
      vaultSummary: null,
    };
  }

  _emit() {
    this.onChange(this.getSnapshot());
  }

  getSnapshot() {
    return {
      ...this.state,
      env: { ...this.state.env, scannedPorts: [...(this.state.env.scannedPorts || [])] },
      preferences: { ...this.state.preferences },
      auth: {
        ...this.state.auth,
        sessionExpiry: this.state.auth.sessionExpiry
          ? { ...this.state.auth.sessionExpiry }
          : null,
      },
      install: {
        ...this.state.install,
        signatureCheck: this.state.install.signatureCheck
          ? { ...this.state.install.signatureCheck }
          : null,
        profileExpiry: this.state.install.profileExpiry
          ? { ...this.state.install.profileExpiry }
          : null,
      },
      rescue: {
        ...this.state.rescue,
        signatureCheck: this.state.rescue.signatureCheck
          ? { ...this.state.rescue.signatureCheck }
          : null,
        expiry: this.state.rescue.expiry ? { ...this.state.rescue.expiry } : null,
      },
      autoRenew: { ...this.state.autoRenew },
      quotaRecovery: this.state.quotaRecovery
        ? {
            ...this.state.quotaRecovery,
            candidates: this.state.quotaRecovery.candidates.map((item) => ({ ...item })),
          }
        : null,
      hasSessionToken: Boolean(this._sessionToken),
    };
  }

  setNotice(tone, message) {
    this.state.notice = message ? { tone, message } : null;
    this._emit();
  }

  clearNotice() {
    this.state.notice = null;
    this._emit();
  }

  setActiveStep(step) {
    if (STEP_KEYS.includes(step)) {
      this.state.activeStep = step;
      this._emit();
    }
  }

  async refreshVaultSummary() {
    this.state.vaultSummary = await this.vault.getVaultSummary();
    if (this.state.vaultSummary?.preferences) {
      this.state.preferences = {
        ...this.state.preferences,
        ...this.state.vaultSummary.preferences,
      };
    }
    this._emit();
    return this.state.vaultSummary;
  }

  async init() {
    try {
      this.state.health = await this.transport.health();
    } catch (err) {
      this.state.health = { ok: false, error: err instanceof Error ? err.message : String(err) };
    }
    await this.refreshVaultSummary();
    await this.refreshShellBrokerRescue({ userOpened: this.state.rescue.userOpened });
    this._emit();
    return this.state.health;
  }

  setHostEnv(envInput) {
    const next =
      envInput && typeof envInput === 'object' && envInput.source
        ? { ...envInput }
        : parseHostEnvSnapshot({
            host: typeof envInput === 'object' ? { getEnvSnapshot: () => envInput } : null,
            hash: typeof envInput === 'string' ? envInput : '',
          });
    this.state.env = next;
    const trig = shouldSurfaceShellBrokerRescue({
      env: next,
      shellBrokerExpiry: this.state.rescue.expiry,
      userOpened: this.state.rescue.userOpened,
    });
    this.state.rescue.visible = trig.show;
    this.state.rescue.reason = trig.reason;
    this._emit();
    return next;
  }

  async confirmDevModeEnabled() {
    this.state.preferences.devModeConfirmed = true;
    await this.vault.savePreferences({ devModeConfirmed: true }).catch(() => {});
    this._emit();
    return true;
  }

  async reopenDevModeGuide() {
    this.state.preferences.devModeConfirmed = false;
    await this.vault.savePreferences({ devModeConfirmed: false }).catch(() => {});
    this._emit();
    return true;
  }

  setUnverifiedAgreementAccepted(accepted) {
    const want = Boolean(accepted);
    if (want && this._activeUserId) {
      this._unverifiedAgreementUserId = this._activeUserId;
      this.state.auth.unverifiedAgreementAccepted = true;
    } else {
      this._unverifiedAgreementUserId = '';
      this.state.auth.unverifiedAgreementAccepted = false;
    }
    if (want && this._activeUserId && this.state.install.errorCode === 'AGREEMENT_REQUIRED') {
      this.state.install.agreementRequired = false;
      this.state.install.error = '';
      this.state.install.errorCode = '';
      if (this.state.install.status === 'error' && this.state.install.hap) {
        this.state.install.status = 'ready_to_sign';
      }
    }
    this._emit();
  }

  // ==================== Step 1: Pairing ====================

  async requestPair() {
    this.state.pair = { status: 'pending', requestId: '', code: '', error: '' };
    this.clearNotice();
    this._emit();
    try {
      const res = await this.transport.pairRequest(this._sessionToken);
      this.state.pair = {
        status: 'pending',
        requestId: res.requestId,
        code: res.code,
        error: '',
      };
      this._emit();
      return res;
    } catch (err) {
      this._syncHdcOfflineIfLost(err);
      const msg = err instanceof Error ? err.message : String(err);
      this.state.pair = { status: 'error', requestId: '', code: '', error: msg };
      this._emit();
      throw err;
    }
  }

  async pollPairOnce() {
    const reqId = this.state.pair.requestId;
    if (!reqId) return { status: 'idle' };
    const res = await this.transport.pairPoll(reqId);
    if (res.status === 'approved' && res.sessionToken) {
      const rotated = Boolean(this._sessionToken && this._sessionToken !== res.sessionToken);
      this._sessionToken = res.sessionToken;
      this.state.pair.status = 'approved';
      this.state.pair.error = '';
      if (rotated) {
        this._bumpAuthOpEpoch('repair');
        this.state.hdc = {
          status: 'idle',
          connectId: '',
          challengeBase64: '',
          device: null,
          error: '',
        };
        if (this.state.auth.status === 'pending') {
          this.state.auth = {
            ...this.state.auth,
            status: 'idle',
            stateId: '',
            loginUrl: '',
            error: '',
          };
        }
      }
      this.state.activeStep = 'hdc';
      this._emit();
      const caps = Array.isArray(this.state.health?.capabilities)
        ? this.state.health.capabilities
        : [];
      if (caps.includes('web.bootOk') && typeof this.transport?.webBootOk === 'function') {
        Promise.resolve(this.transport.webBootOk(this._sessionToken)).catch(() => {});
      }
      return res;
    }
    if (res.status === 'denied' || res.status === 'expired') {
      this.state.pair.status = res.status;
      this.state.pair.error =
        res.status === 'denied' ? '终端已拒绝本次配对请求。' : '配对码已过期，请重新获取。';
      this._emit();
    }
    return res;
  }

  // ==================== Step 2: Wireless HDC ====================

  async connectHdc(rawTarget, hostname = 'ShellBroker_Web') {
    if (!this._sessionToken) {
      throw new Error('请先完成第 1 步本机配对');
    }
    const parsed = normalizeWirelessTargetInput(rawTarget);
    if (!parsed.ok) {
      this.state.hdc.status = 'error';
      this.state.hdc.error = parsed.error;
      this._emit();
      throw new Error(parsed.error);
    }

    this.state.hdc = {
      status: 'connecting',
      connectId: '',
      targetDisplay: parsed.display,
      keyFingerprint: '',
      device: null,
      error: '',
    };
    this._emit();

    try {
      const keyRec = await this.vault.getOrCreateHdcKeyPair();
      this.state.hdc.keyFingerprint = keyRec.fingerprint;
      await this.refreshVaultSummary();

      const payload = {
        port: parsed.port,
        hostname,
        publicKeyPem: keyRec.publicKeyPem,
      };
      if (parsed.host) {
        payload.host = parsed.host;
      }

      const res = await this.transport.hdcConnect(this._sessionToken, payload);
      this.state.hdc.connectId = res.connectId || '';
      return await this._handleHdcTransition(res);
    } catch (err) {
      this._syncHdcOfflineIfLost(err);
      const msg = err instanceof Error ? err.message : String(err);
      this.state.hdc.status = 'error';
      this.state.hdc.error = msg;
      this._emit();
      throw err;
    }
  }

  async pollHdcOnce() {
    if (!this._sessionToken || !this.state.hdc.connectId) {
      return { status: this.state.hdc.status };
    }
    try {
      const res = await this.transport.hdcPoll(this._sessionToken, this.state.hdc.connectId);
      return await this._handleHdcTransition(res);
    } catch (err) {
      this._syncHdcOfflineIfLost(err);
      const msg = err instanceof Error ? err.message : String(err);
      this.state.hdc.status = 'error';
      this.state.hdc.error = msg;
      this._emit();
      throw err;
    }
  }

  async _handleHdcTransition(res) {
    if (res.status === 'awaiting_trust') {
      this.state.hdc.status = 'awaiting_trust';
      this.state.hdc.error = '';
      this._emit();
      return res;
    }
    if (res.status === 'need_signature' && res.challengeBase64) {
      this.state.hdc.status = 'signing';
      this._emit();
      const signatureBase64 = await this.vault.signHdcChallenge(res.challengeBase64);
      const signRes = await this.transport.hdcSign(this._sessionToken, {
        connectId: this.state.hdc.connectId,
        signatureBase64,
      });
      return await this._handleHdcTransition(signRes);
    }
    if (res.status === 'connected' && res.device) {
      const dev = res.device;
      this.state.hdc.status = 'connected';
      this.state.hdc.device = {
        udid: String(dev.udid || ''),
        udidMasked: String(dev.udidMasked || maskIdentifier(dev.udid, 6, 4)),
        model: String(dev.model || 'HarmonyOS 设备'),
        osVersion: String(dev.osVersion || ''),
        abiList: normalizeAbiList(dev.abiList),
      };
      this.state.hdc.error = '';
      this.state.activeStep = 'auth';
      this._emit();
      // Proactively check vault for existing single-login token & update ShellBroker rescue preflight
      await this.restoreAuthFromVault({ silent: true });
      await this.refreshShellBrokerRescue({ userOpened: this.state.rescue.userOpened });
      return res;
    }
    if (res.status === 'error') {
      const msg = res.error || '无线调试连接失败，请确认端口无误并已在弹窗点击「信任」。';
      this.state.hdc.status = 'error';
      this.state.hdc.error = msg;
      this._emit();
      throw new Error(msg);
    }
    this._emit();
    return res;
  }

  // ==================== Vault Passphrase Lifecycle (PBKDF2 Key Wrapping) ====================

  async unlockOrEnableVault(passphrase) {
    const res = await this.vault.unlockVault(passphrase);
    if (this.vault.isVaultUnlocked()) {
      this.state.install.vaultRequiredForSigning = false;
      if (this.state.install.errorCode === 'VAULT_REQUIRED_FOR_SIGNING') {
        this.state.install.error = '';
        this.state.install.errorCode = '';
        if (this.state.install.status === 'error' && this.state.install.hap) {
          this.state.install.status = 'ready_to_sign';
        }
      }
    }
    await this.refreshVaultSummary();
    if (this._sessionToken) {
      await this.restoreAuthFromVault({ silent: true });
    }
    await this.refreshSelectedProfileExpiry();
    await this.refreshShellBrokerRescue({ userOpened: this.state.rescue.userOpened });
    if (res.orphanedSessionCert) {
      this.setNotice(
        'warn',
        '已启用持久化保险箱，但旧会话中的外部不可导出密钥无法迁移，已清理不匹配的旧证书缓存；后续将使用新加密密钥重新签发。'
      );
    } else if (res.created && res.migratedSigningKey) {
      this.setNotice(
        'good',
        res.passphraseWeakWarning
          ? '已启用本地口令保险库并无损迁移当前 P-256 签名私钥与缓存（提示：口令偏短，可交由系统密码保险箱保管）。'
          : '已启用口令保险库并无损迁移当前 P-256 签名私钥与缓存（同源 appId 不变，原地续签保留应用数据）。'
      );
    } else {
      this.setNotice(
        'good',
        res.created
          ? res.passphraseWeakWarning
            ? '已启用本地口令保险库（PBKDF2-SHA256 + AES-256-GCM 封装私钥与缓存；提示：当前口令偏短，可交由系统密码保险箱记住）。'
            : '已启用口令保护的持久化保险箱（PBKDF2-SHA256 + AES-256-GCM 封装私钥与缓存，IndexedDB 无裸密钥句柄）。'
          : '本地保险箱已解锁：已解封不可导出私钥与缓存 Profile。'
      );
    }
    return res;
  }

  async lockVault() {
    return this.lockVaultSession();
  }

  async lockVaultSession() {
    const lockEpoch = this._bumpAuthOpEpoch('lock');
    this.vault.lockVault();
    this._activeJwtToken = '';
    this._activeAccessToken = '';
    this._activeUserId = '';
    this._unverifiedAgreementUserId = '';
    this._signedBlob = null;
    this._autoRenewAttemptedKey = '';
    this.state.auth = {
      ...this.state.auth,
      status: 'locked',
      stateId: '',
      loginUrl: '',
      expiresAt: 0,
      reauthStateId: '',
      reauthLoginUrl: '',
      reauthExpiresAt: 0,
      userIdMasked: '',
      obtainedAt: 0,
      unverifiedAgreementAccepted: false,
      sessionExpiry: null,
      needsReauth: false,
      reusedSingleLogin: false,
      error: '',
    };
    this.state.install.profileExpiry = null;
    this.state.install.signed = null;
    if (
      this.state.install.status === 'provisioning' ||
      this.state.install.status === 'signing' ||
      this.state.install.status === 'signed' ||
      this.state.install.status === 'installing'
    ) {
      this.state.install.status = this.state.install.hap ? 'ready_to_sign' : 'idle';
      this.state.install.signProgress = { percent: 0, phase: '' };
    }
    this.state.quotaRecovery = null;
    this.state.autoRenew = {
      status: 'idle',
      reason: 'vault_locked',
      lastCheckedAt: this._now(),
      lastResult: '',
      error: '',
    };
    const pState = await this.vault.getPersistenceState();
    if (this._authOpEpoch !== lockEpoch) {
      return;
    }
    this.state.auth.status = pState === 'locked' ? 'locked' : 'idle';
    await this.refreshVaultSummary();
    await this.refreshShellBrokerRescue({ userOpened: this.state.rescue.userOpened });
    this.setNotice('accent', '已锁定保险箱并清除内存中解封的密钥与令牌句柄。');
  }

  // ==================== Step 3: Huawei Developer Account (One-Time Login) ====================

  setAuthPersistenceOptions({ persist = false } = {}) {
    this._persistAuthTokens = Boolean(persist);
  }

  async refreshAuth({ silent = false, passphrase = '' } = {}) {
    return this.restoreAuthFromVault({ silent, passphrase, explicitRefresh: !silent });
  }

  async restoreAuthFromVault({
    silent = false,
    passphrase = '',
    explicitRefresh = false,
    signal = undefined,
  } = {}) {
    if (!this._sessionToken) return { restored: false, reason: 'not_paired' };
    if (signal?.aborted) return { restored: false, reason: 'cancelled', aborted: true };
    const opEpoch = this._authOpEpoch;
    let wasVaultUnlocked = this.vault.isPersistentUnlocked();

    if (passphrase && !this.vault.isPersistentUnlocked()) {
      try {
        await this.vault.unlockVault(passphrase);
        if (signal?.aborted || this._authOpEpoch !== opEpoch || !this._sessionToken) {
          return { restored: false, reason: 'cancelled' };
        }
        wasVaultUnlocked = this.vault.isPersistentUnlocked();
        await this.refreshVaultSummary();
        if (signal?.aborted || this._authOpEpoch !== opEpoch || !this._sessionToken) {
          return { restored: false, reason: 'cancelled' };
        }
      } catch (err) {
        if (signal?.aborted || this._authOpEpoch !== opEpoch) {
          return { restored: false, reason: 'cancelled' };
        }
        this.state.auth.status = 'locked';
        this.state.auth.error = err instanceof Error ? err.message : String(err);
        this._emit();
        return { restored: false, reason: 'invalid_passphrase' };
      }
    }

    // Fast path: reuse RAM-only jwtToken within the same browser session
    if (this._activeJwtToken) {
      const jwtToken = this._activeJwtToken;
      const siteId = this._activeSiteId || '1';
      const activeUserId = this._activeUserId || '';
      const activeSite = this._activeSite || 'cn';
      const persistedFlag = this.state.auth.persistedInVault;
      try {
        const refreshed = await this.transport.authRefresh(
          this._sessionToken,
          {
            jwtToken,
            siteId,
          },
          { signal }
        );
        if (signal?.aborted || this._isAuthOpStale(opEpoch, { wasVaultUnlocked })) {
          return { restored: false, reason: 'cancelled' };
        }
        const realName =
          refreshed.realName !== undefined
            ? normalizeRealName(refreshed.realName)
            : this.state.auth.realName;
        const nationalCode =
          refreshed.nationalCode !== undefined
            ? normalizeNationalCode(refreshed.nationalCode)
            : this.state.auth.nationalCode;
        const resolvedRegion = normalizeAuthRegion({
          region: refreshed.region || this._activeRegion,
          siteId: refreshed.siteId || siteId,
          site: activeSite,
        });
        const updated = {
          jwtToken: refreshed.jwtToken || jwtToken,
          accessToken: refreshed.accessToken,
          userId: refreshed.userId || activeUserId,
          siteId: refreshed.siteId || siteId,
          site: activeSite,
          region: resolvedRegion,
          obtainedAt: this.state.auth.obtainedAt || this._now(),
          ...(realName !== null ? { realName } : {}),
          ...(nationalCode !== null ? { nationalCode } : {}),
        };
        if (persistedFlag && this.vault.isPersistentUnlocked()) {
          if (
            signal?.aborted ||
            this._authOpEpoch !== opEpoch ||
            this._isAuthOpStale(opEpoch, { wasVaultUnlocked })
          ) {
            return { restored: false, reason: 'cancelled' };
          }
          const saved = await this.vault.saveAuthSession(updated);
          if (
            signal?.aborted ||
            this._authOpEpoch !== opEpoch ||
            this._isAuthOpStale(opEpoch, { wasVaultUnlocked }) ||
            saved?.stale
          ) {
            return { restored: false, reason: 'cancelled' };
          }
        }
        if (
          signal?.aborted ||
          this._authOpEpoch !== opEpoch ||
          this._isAuthOpStale(opEpoch, { wasVaultUnlocked })
        ) {
          return { restored: false, reason: 'cancelled' };
        }
        this._applyAuthorizedSession(updated, true, {
          persistedInVault: persistedFlag,
          passphraseProtected: this.vault.isPersistentUnlocked(),
          clearVerificationOnRefresh: explicitRefresh && realName !== false,
          stayOnCurrentStep: this.state.activeStep === 'install',
        });
        return { restored: true, realName: this.state.auth.realName };
      } catch (err) {
        if (
          err?.name === 'AbortError' ||
          signal?.aborted ||
          this._isAuthOpStale(opEpoch, { wasVaultUnlocked })
        ) {
          return { restored: false, reason: 'cancelled', aborted: true };
        }
        this._markAuthExpired(
          silent
            ? '本次会话的华为登录态已过期，请重新授权一次。'
            : err instanceof Error
              ? err.message
              : String(err)
        );
        return { restored: false, reason: 'expired' };
      }
    }

    this.state.auth.status = 'checking';
    this.state.auth.error = '';
    this._emit();

    const pState = await this.vault.getPersistenceState();
    const hasStoredAuth = await this.vault.hasAuthSession();
    if (signal?.aborted || this._isAuthOpStale(opEpoch, { wasVaultUnlocked })) {
      return { restored: false, reason: 'cancelled' };
    }
    if (!hasStoredAuth) {
      this.state.auth.status = 'idle';
      this._emit();
      return { restored: false, reason: 'empty' };
    }

    if (pState === 'locked') {
      this.state.auth.status = 'locked';
      this.state.auth.persistedInVault = true;
      this.state.auth.passphraseProtected = true;
      this.state.auth.error = '';
      this._emit();
      return { restored: false, reason: 'locked' };
    }

    let stored = null;
    try {
      stored = await this.vault.loadAuthSession();
    } catch (err) {
      if (signal?.aborted || this._isAuthOpStale(opEpoch, { wasVaultUnlocked })) {
        return { restored: false, reason: 'cancelled' };
      }
      this.state.auth.status = 'error';
      this.state.auth.error = err instanceof Error ? err.message : String(err);
      this._emit();
      return { restored: false, reason: 'decrypt_failed' };
    }
    if (signal?.aborted || this._isAuthOpStale(opEpoch, { wasVaultUnlocked })) {
      return { restored: false, reason: 'cancelled' };
    }
    if (!stored || !stored.jwtToken) {
      this.state.auth.status = 'idle';
      this._emit();
      return { restored: false, reason: 'empty' };
    }

    try {
      const refreshed = await this.transport.authRefresh(
        this._sessionToken,
        {
          jwtToken: stored.jwtToken,
          siteId: stored.siteId || '1',
        },
        { signal }
      );
      if (signal?.aborted || this._isAuthOpStale(opEpoch, { wasVaultUnlocked })) {
        return { restored: false, reason: 'cancelled' };
      }
      const realName =
        refreshed.realName !== undefined
          ? normalizeRealName(refreshed.realName)
          : normalizeRealName(stored.realName);
      const nationalCode =
        refreshed.nationalCode !== undefined
          ? normalizeNationalCode(refreshed.nationalCode)
          : normalizeNationalCode(stored.nationalCode);
      const rawSiteId = String(refreshed.siteId || stored.siteId || '').trim();
      const rawSite = String(stored.site || '').trim().toLowerCase();
      const resolvedRegion = normalizeAuthRegion({
        region: refreshed.region || stored.region,
        siteId: rawSiteId,
        site: rawSite,
      });
      const updatedSession = {
        jwtToken: refreshed.jwtToken || stored.jwtToken,
        accessToken: refreshed.accessToken,
        userId: refreshed.userId || stored.userId || '',
        siteId: rawSiteId || (resolvedRegion === 'GLOBAL' ? '7' : '1'),
        site: rawSite === 'global' || rawSite === 'cn' ? rawSite : resolvedRegion === 'GLOBAL' ? 'global' : 'cn',
        region: resolvedRegion,
        obtainedAt: stored.obtainedAt || this._now(),
        ...(realName !== null ? { realName } : {}),
        ...(nationalCode !== null ? { nationalCode } : {}),
      };
      if (
        signal?.aborted ||
        this._authOpEpoch !== opEpoch ||
        this._isAuthOpStale(opEpoch, { wasVaultUnlocked })
      ) {
        return { restored: false, reason: 'cancelled' };
      }
      const saved = await this.vault.saveAuthSession(updatedSession);
      if (
        signal?.aborted ||
        this._authOpEpoch !== opEpoch ||
        this._isAuthOpStale(opEpoch, { wasVaultUnlocked }) ||
        saved?.stale
      ) {
        return { restored: false, reason: 'cancelled' };
      }
      this._applyAuthorizedSession(updatedSession, true, {
        persistedInVault: saved.persisted,
        passphraseProtected: saved.persisted,
        clearVerificationOnRefresh: explicitRefresh && realName !== false,
        stayOnCurrentStep: this.state.activeStep === 'install',
      });
      await this.refreshVaultSummary();
      if (!signal?.aborted) {
        await this.flushPendingProfileCleanups(null, { signal }).catch(() => {});
      }
      return { restored: true, realName: this.state.auth.realName };
    } catch (err) {
      if (
        err?.name === 'AbortError' ||
        signal?.aborted ||
        this._isAuthOpStale(opEpoch, { wasVaultUnlocked })
      ) {
        return { restored: false, reason: 'cancelled', aborted: true };
      }
      this._markAuthExpired(
        silent
          ? '本机保存的华为登录态已过期，请重新授权一次。'
          : err instanceof Error
            ? err.message
            : String(err)
      );
      return { restored: false, reason: 'expired' };
    }
  }

  _markAuthExpired(errorMessage) {
    this._activeAccessToken = '';
    this._activeJwtToken = '';
    this.state.auth = {
      ...this.state.auth,
      status: 'expired',
      needsReauth: true,
      reauthStateId: '',
      reauthLoginUrl: '',
      reauthExpiresAt: 0,
      sessionExpiry: {
        hasExpiry: true,
        expiresAtMs: this._now(),
        remainingMs: 0,
        remainingDays: 0,
        isExpired: true,
        isNearExpiry: false,
        estimated: false,
        needsReauth: true,
        label: '登录已过期 · 请重新授权',
        tone: 'danger',
      },
      error: errorMessage || '华为登录会话已过期，请重新授权续约。',
    };
    this._emit();
  }

  _applyAuthorizedSession(
    session,
    reusedSingleLogin,
    {
      persistedInVault = false,
      passphraseProtected = false,
      clearVerificationOnRefresh = false,
      stayOnCurrentStep = false,
    } = {}
  ) {
    const nextUserId = String(session.userId || '').trim();
    const rawSiteId = String(session.siteId || '').trim();
    const rawSite = String(session.site || '').trim().toLowerCase();
    const resolvedRegion = normalizeAuthRegion({
      region: session.region,
      siteId: rawSiteId,
      site: rawSite,
    });
    if (!nextUserId || nextUserId !== this._unverifiedAgreementUserId) {
      this._unverifiedAgreementUserId = '';
    }
    this._activeJwtToken = session.jwtToken || '';
    this._activeAccessToken = session.accessToken;
    this._activeUserId = nextUserId;
    this._activeRegion = resolvedRegion;
    this._activeSiteId = rawSiteId || (resolvedRegion === 'GLOBAL' ? '7' : '1');
    this._activeSite =
      rawSite === 'global' || rawSite === 'cn'
        ? rawSite
        : resolvedRegion === 'GLOBAL'
          ? 'global'
          : 'cn';

    const realName = normalizeRealName(session.realName);
    const nationalCode = normalizeNationalCode(session.nationalCode);
    const accountTier =
      realName === false ? 'unverified-14d' : realName === true ? 'verified-180d' : 'unknown';
    const obtainedAt = Number.isFinite(session.obtainedAt) ? session.obtainedAt : this._now();
    const sessionExpiry = computeAuthSessionExpiry(
      { ...session, obtainedAt },
      { nowMs: this._now() }
    );
    const needsReauth = Boolean(sessionExpiry && sessionExpiry.needsReauth);

    // Unverified accounts (realName === false) are first-class supported via 14-day debug signing!
    // Do NOT block or suppress auto-advance when realName === false.
    let needsDeveloperVerification = false;
    let verificationReason = '';
    if (realName === true || clearVerificationOnRefresh) {
      needsDeveloperVerification = false;
      verificationReason = '';
      if (
        this.state.install.status === 'error' &&
        (this.state.install.errorCode === 'NO_DEVELOPER_TEAM' ||
          this.state.install.errorCode === 'NOT_HARMONY_USER' ||
          this.state.install.errorCode === 'REAL_NAME_REQUIRED')
      ) {
        this.state.install.error = '';
        this.state.install.errorCode = '';
        this.state.install.status = this.state.install.hap ? 'ready_to_sign' : 'idle';
      }
    } else if (reusedSingleLogin && this.state.auth.needsDeveloperVerification) {
      needsDeveloperVerification = true;
      verificationReason = this.state.auth.verificationReason;
    }

    if (
      this.state.install.status === 'error' &&
      this.state.install.errorCode === 'TOKEN_EXPIRED'
    ) {
      this.state.install.error = '';
      this.state.install.errorCode = '';
      this.state.install.status = this.state.install.hap ? 'ready_to_sign' : 'idle';
    }

    const scopedAgreementAccepted = Boolean(
      nextUserId && this._unverifiedAgreementUserId === nextUserId
    );

    this.state.auth = {
      status: 'authorized',
      site: this._activeSite,
      region: this._activeRegion,
      stateId: '',
      loginUrl: '',
      expiresAt: 0,
      reauthStateId: '',
      reauthLoginUrl: '',
      reauthExpiresAt: 0,
      userIdMasked: maskIdentifier(nextUserId, 4, 4),
      siteId: this._activeSiteId,
      obtainedAt,
      realName,
      nationalCode,
      accountTier,
      unverifiedAgreementAccepted: scopedAgreementAccepted,
      needsDeveloperVerification,
      verificationReason,
      enrollmentUrl: HUAWEI_VERIFIED_ENROLLMENT_URL,
      sessionExpiry,
      needsReauth,
      reusedSingleLogin: Boolean(reusedSingleLogin),
      persistedInVault: Boolean(persistedInVault),
      passphraseProtected: Boolean(passphraseProtected),
      error: '',
    };
    if (this.state.hdc.status === 'connected' && !needsDeveloperVerification && !stayOnCurrentStep) {
      this.state.activeStep = 'install';
    }
    this._emit();
  }

  /**
   * Auto-arms a fresh /api/auth/start URL while keeping an existing authorized session active
   * (used when jwtToken is near expiry < 3 days so the user has a 1-tap renewal link).
   */
  async prepareReauthLink(site = this.state.auth.site || 'cn') {
    if (!this._sessionToken) {
      throw new Error('请先完成第 1 步本机配对');
    }
    if (this.state.auth.status !== 'authorized') {
      return { status: this.state.auth.status, cancelled: true };
    }
    const opEpoch = this._authOpEpoch;
    const wasVaultUnlocked = this.vault.isPersistentUnlocked();
    const chosenSite = site === 'global' ? 'global' : 'cn';
    const res = await this.transport.authStart(this._sessionToken, chosenSite);
    if (
      this._isAuthOpStale(opEpoch, { wasVaultUnlocked }) ||
      this.state.auth.status !== 'authorized'
    ) {
      return { status: this.state.auth.status, cancelled: true };
    }
    if (!isValidHuaweiLoginUrl(res.loginUrl)) {
      throw new Error('拒绝跳转非官方华为授权地址（仅允许 devecostudio.huawei.com）');
    }
    this.state.auth = {
      ...this.state.auth,
      reauthStateId: res.stateId,
      reauthLoginUrl: res.loginUrl,
      reauthExpiresAt: res.expiresAt || this._now() + 5 * 60 * 1000,
    };
    this._emit();
    return res;
  }

  async startAuth(site = 'cn', { persistTokens = this._persistAuthTokens, passphrase = '' } = {}) {
    if (!this._sessionToken) {
      throw new Error('请先完成第 1 步本机配对');
    }
    const opEpoch = this._authOpEpoch;
    let wasVaultUnlocked = this.vault.isPersistentUnlocked();

    this._persistAuthTokens = Boolean(persistTokens);
    if (this._persistAuthTokens && !this.vault.isPersistentUnlocked()) {
      if (!passphrase) {
        throw new Error('跨重启保存登录令牌必须先解锁或设置本地保险箱口令（PBKDF2-SHA256）');
      }
      await this.vault.unlockVault(passphrase);
      if (this._authOpEpoch !== opEpoch || !this._sessionToken) {
        return { status: this.state.auth.status, cancelled: true };
      }
      wasVaultUnlocked = this.vault.isPersistentUnlocked();
      await this.refreshVaultSummary();
      if (this._isAuthOpStale(opEpoch, { wasVaultUnlocked })) {
        return { status: this.state.auth.status, cancelled: true };
      }
    } else if (this.state.auth.status === 'locked') {
      return { status: 'locked', cancelled: true };
    }

    const chosenSite = site === 'global' ? 'global' : 'cn';
    const preserveReauth = this.state.auth.needsReauth || this.state.auth.status === 'expired';
    this.state.auth = {
      ...this.state.auth,
      status: 'pending',
      site: chosenSite,
      needsReauth: preserveReauth,
      error: '',
    };
    this._emit();
    try {
      const res = await this.transport.authStart(this._sessionToken, chosenSite);
      if (this._isAuthOpStale(opEpoch, { wasVaultUnlocked })) {
        return { status: this.state.auth.status, cancelled: true };
      }
      if (!isValidHuaweiLoginUrl(res.loginUrl)) {
        throw new Error('拒绝跳转非官方华为授权地址（仅允许 devecostudio.huawei.com）');
      }
      if (this.state.auth.status === 'authorized') {
        return { status: 'authorized', cancelled: true };
      }
      this.state.auth = {
        ...this.state.auth,
        status: 'pending',
        site: chosenSite,
        stateId: res.stateId,
        loginUrl: res.loginUrl,
        expiresAt: res.expiresAt || this._now() + 5 * 60 * 1000,
        needsReauth: preserveReauth,
        error: '',
      };
      this._emit();
      return res;
    } catch (err) {
      if (this._isAuthOpStale(opEpoch, { wasVaultUnlocked })) {
        return { status: this.state.auth.status, cancelled: true };
      }
      const msg = err instanceof Error ? err.message : String(err);
      this.state.auth.status = 'error';
      this.state.auth.error = msg;
      this._emit();
      throw err;
    }
  }

  pollReauthOnce(explicitStateId = '') {
    if (!this._sessionToken) return Promise.resolve({ status: 'idle' });
    if (this.state.auth.status === 'locked') return Promise.resolve({ status: 'locked' });
    if (this.state.auth.status !== 'authorized') {
      return Promise.resolve({ status: this.state.auth.status });
    }

    const activeReauthId = this.state.auth.reauthStateId;
    const stateId = explicitStateId || activeReauthId;
    if (!stateId || !activeReauthId || stateId !== activeReauthId) {
      return Promise.resolve({ status: this.state.auth.status, stale: true });
    }

    const opEpoch = this._authOpEpoch;
    const wasVaultUnlocked = this.vault.isPersistentUnlocked();
    const flightKey = `reauth:${opEpoch}:${stateId}`;
    const existing = this._inFlightAuthPolls.get(flightKey);
    if (existing) {
      return existing;
    }

    const promise = (async () => {
      try {
        const res = await this.transport.authPoll(this._sessionToken, stateId);
        if (this._isAuthOpStale(opEpoch, { wasVaultUnlocked })) {
          return { status: this.state.auth.status, cancelled: true };
        }
        // Ignore stale/expired response if reauthStateId was already cleared or superseded
        if (this.state.auth.status !== 'authorized' || this.state.auth.reauthStateId !== stateId) {
          return { status: this.state.auth.status, stale: true };
        }

        if (res.status === 'authorized' && res.session) {
          const realName = normalizeRealName(res.session.realName);
          const nationalCode = normalizeNationalCode(res.session.nationalCode);
          const resolvedRegion = normalizeAuthRegion({
            region: res.session.region,
            siteId: res.session.siteId,
            site: res.session.site || this.state.auth.site,
          });
          const resolvedSite =
            res.session.site === 'global' || res.session.site === 'cn'
              ? res.session.site
              : resolvedRegion === 'GLOBAL'
                ? 'global'
                : 'cn';
          const resolvedSiteId =
            String(res.session.siteId || '').trim() || (resolvedRegion === 'GLOBAL' ? '7' : '1');
          const session = {
            ...res.session,
            region: resolvedRegion,
            siteId: resolvedSiteId,
            site: resolvedSite,
            obtainedAt: Number.isFinite(res.session.obtainedAt)
              ? res.session.obtainedAt
              : this._now(),
            ...(realName !== null ? { realName } : {}),
            ...(nationalCode !== null ? { nationalCode } : {}),
          };
          let persistedInVault = false;
          const shouldPersist =
            (this._persistAuthTokens || this.state.auth.persistedInVault) &&
            this.vault.isPersistentUnlocked();
          if (shouldPersist) {
            if (this._authOpEpoch !== opEpoch || this._isAuthOpStale(opEpoch, { wasVaultUnlocked })) {
              return { status: this.state.auth.status, cancelled: true };
            }
            const saved = await this.vault.saveAuthSession(session);
            if (
              this._authOpEpoch !== opEpoch ||
              this._isAuthOpStale(opEpoch, { wasVaultUnlocked }) ||
              saved?.stale
            ) {
              return { status: this.state.auth.status, cancelled: true };
            }
            persistedInVault = saved.persisted;
          }
          if (this._authOpEpoch !== opEpoch || this._isAuthOpStale(opEpoch, { wasVaultUnlocked })) {
            return { status: this.state.auth.status, cancelled: true };
          }
          this._applyAuthorizedSession(session, false, {
            persistedInVault,
            passphraseProtected: persistedInVault,
            stayOnCurrentStep: this.state.activeStep === 'install',
          });
          await this.refreshVaultSummary();
          await this.flushPendingProfileCleanups().catch(() => {});
          return { status: 'authorized' };
        }

        if (res.status === 'expired' || res.status === 'error') {
          if (this.state.auth.reauthStateId === stateId) {
            this.state.auth.reauthStateId = '';
            this.state.auth.reauthLoginUrl = '';
            this.state.auth.reauthExpiresAt = 0;
            this._emit();
          }
        }
        return res;
      } finally {
        if (this._inFlightAuthPolls.get(flightKey) === promise) {
          this._inFlightAuthPolls.delete(flightKey);
        }
      }
    })();

    this._inFlightAuthPolls.set(flightKey, promise);
    return promise;
  }

  pollAuthOnce(explicitStateId = '') {
    if (!this._sessionToken) return Promise.resolve({ status: 'idle' });
    if (this.state.auth.status === 'locked') return Promise.resolve({ status: 'locked' });

    const activePrimaryId = this.state.auth.stateId;
    const activeReauthId = this.state.auth.reauthStateId;

    // Route reauth polling through single-flight pollReauthOnce
    if (
      this.state.auth.status === 'authorized' &&
      activeReauthId &&
      (!explicitStateId || explicitStateId === activeReauthId)
    ) {
      return this.pollReauthOnce(explicitStateId || activeReauthId);
    }

    // Primary auth already authorized: ignore stale/expired polls and never regress
    if (this.state.auth.status === 'authorized') {
      return Promise.resolve({ status: 'authorized' });
    }

    const stateId = explicitStateId || activePrimaryId;
    if (!stateId) return Promise.resolve({ status: this.state.auth.status });

    // Ignore stale explicitStateId superseded by a newer stateId
    if (explicitStateId && activePrimaryId && explicitStateId !== activePrimaryId) {
      return Promise.resolve({ status: this.state.auth.status, stale: true });
    }

    const opEpoch = this._authOpEpoch;
    const wasVaultUnlocked = this.vault.isPersistentUnlocked();
    const flightKey = `primary:${opEpoch}:${stateId}`;
    const existing = this._inFlightAuthPolls.get(flightKey);
    if (existing) {
      return existing;
    }

    const promise = (async () => {
      try {
        const res = await this.transport.authPoll(this._sessionToken, stateId);
        if (this._isAuthOpStale(opEpoch, { wasVaultUnlocked })) {
          return { status: this.state.auth.status, cancelled: true };
        }
        // Never regress once authorized or superseded by a newer stateId
        if (this.state.auth.status === 'authorized') {
          return { status: 'authorized' };
        }
        if (this.state.auth.stateId && this.state.auth.stateId !== stateId) {
          return { status: this.state.auth.status, stale: true };
        }

        if (res.status === 'authorized' && res.session) {
          const realName = normalizeRealName(res.session.realName);
          const nationalCode = normalizeNationalCode(res.session.nationalCode);
          const resolvedRegion = normalizeAuthRegion({
            region: res.session.region,
            siteId: res.session.siteId,
            site: res.session.site || this.state.auth.site,
          });
          const resolvedSite =
            res.session.site === 'global' || res.session.site === 'cn'
              ? res.session.site
              : resolvedRegion === 'GLOBAL'
                ? 'global'
                : 'cn';
          const resolvedSiteId =
            String(res.session.siteId || '').trim() || (resolvedRegion === 'GLOBAL' ? '7' : '1');
          const session = {
            ...res.session,
            region: resolvedRegion,
            siteId: resolvedSiteId,
            site: resolvedSite,
            obtainedAt: Number.isFinite(res.session.obtainedAt)
              ? res.session.obtainedAt
              : this._now(),
            ...(realName !== null ? { realName } : {}),
            ...(nationalCode !== null ? { nationalCode } : {}),
          };
          let persistedInVault = false;
          const shouldPersist =
            (this._persistAuthTokens || this.state.auth.persistedInVault) &&
            this.vault.isPersistentUnlocked();
          if (shouldPersist) {
            if (this._authOpEpoch !== opEpoch || this._isAuthOpStale(opEpoch, { wasVaultUnlocked })) {
              return { status: this.state.auth.status, cancelled: true };
            }
            const saved = await this.vault.saveAuthSession(session);
            if (
              this._authOpEpoch !== opEpoch ||
              this._isAuthOpStale(opEpoch, { wasVaultUnlocked }) ||
              saved?.stale
            ) {
              return { status: this.state.auth.status, cancelled: true };
            }
            persistedInVault = saved.persisted;
          }
          if (this._authOpEpoch !== opEpoch || this._isAuthOpStale(opEpoch, { wasVaultUnlocked })) {
            return { status: this.state.auth.status, cancelled: true };
          }
          this._applyAuthorizedSession(session, false, {
            persistedInVault,
            passphraseProtected: persistedInVault,
            stayOnCurrentStep: false,
          });
          await this.refreshVaultSummary();
          await this.flushPendingProfileCleanups().catch(() => {});
          return { status: 'authorized' };
        }

        if (res.status === 'expired' || res.status === 'error') {
          this.state.auth.status = res.status;
          this.state.auth.stateId = '';
          this.state.auth.loginUrl = '';
          this.state.auth.expiresAt = 0;
          this.state.auth.error = res.error || '华为授权会话已超时，请重新点击登录。';
          this._emit();
        }
        return res;
      } finally {
        if (this._inFlightAuthPolls.get(flightKey) === promise) {
          this._inFlightAuthPolls.delete(flightKey);
        }
      }
    })();

    this._inFlightAuthPolls.set(flightKey, promise);
    return promise;
  }

  async logout() {
    const logoutEpoch = this._bumpAuthOpEpoch('logout');
    this._activeJwtToken = '';
    this._activeAccessToken = '';
    this._activeUserId = '';
    this._activeRegion = 'CN';
    this._unverifiedAgreementUserId = '';
    this._signedBlob = null;
    this._autoRenewAttemptedKey = '';
    this.state.auth = {
      status: 'idle',
      site: this.state.auth.site || 'cn',
      region: 'CN',
      stateId: '',
      loginUrl: '',
      expiresAt: 0,
      reauthStateId: '',
      reauthLoginUrl: '',
      reauthExpiresAt: 0,
      userIdMasked: '',
      siteId: '1',
      obtainedAt: 0,
      realName: null,
      nationalCode: null,
      accountTier: 'unknown',
      unverifiedAgreementAccepted: false,
      needsDeveloperVerification: false,
      verificationReason: '',
      enrollmentUrl: HUAWEI_VERIFIED_ENROLLMENT_URL,
      sessionExpiry: null,
      needsReauth: false,
      reusedSingleLogin: false,
      persistedInVault: false,
      passphraseProtected: false,
      error: '',
    };
    this.state.install.signed = null;
    if (
      this.state.install.status === 'provisioning' ||
      this.state.install.status === 'signing' ||
      this.state.install.status === 'signed' ||
      this.state.install.status === 'installing'
    ) {
      this.state.install.status = this.state.install.hap ? 'ready_to_sign' : 'idle';
      this.state.install.signProgress = { percent: 0, phase: '' };
    }
    if (this.state.autoRenew.status === 'running') {
      this.state.autoRenew = {
        status: 'idle',
        reason: 'logged_out',
        lastCheckedAt: this._now(),
        lastResult: '',
        error: '',
      };
    }
    this.state.quotaRecovery = null;
    this._emit();
    const res = await this.vault.logoutClearTokens({
      notifyBridge: this._sessionToken
        ? () => this.transport.authLogout(this._sessionToken)
        : null,
    });
    if (this._authOpEpoch !== logoutEpoch) {
      return res;
    }
    await this.refreshVaultSummary();
    if (this._authOpEpoch !== logoutEpoch) {
      return res;
    }
    this.setNotice('good', '已退出登录并清除内存与本机令牌（已封装的签名密钥与缓存 Profile 保留）。');
    return res;
  }

  async wipeAllIdentity(opts = {}) {
    return this.wipeIdentity(opts);
  }

  async wipeVault(opts = {}) {
    return this.wipeIdentity(opts);
  }

  async wipeIdentity({ deleteRemoteCert = false } = {}) {
    this._bumpAuthOpEpoch('wipe');
    const snapAccessToken = this._activeAccessToken;
    const snapJwtToken = this._activeJwtToken;
    const snapUserId = this._activeUserId;
    const snapSiteId = this._activeSiteId;
    this._activeJwtToken = '';
    this._activeAccessToken = '';
    this._activeUserId = '';

    const res = await this.vault.wipeAllIdentity({
      deleteRemoteCert,
      onRemoteCertDelete: async ({
        certId,
        teamId,
        cert = null,
        ownedCerts = [],
        localSigningKey = null,
        authSession = null,
      }) => {
        if (!this._sessionToken) {
          throw new Error('当前未配对桥接服务，跳过远端证书删除');
        }
        let accessToken = snapAccessToken || authSession?.accessToken || '';
        let userId = snapUserId || authSession?.userId || '';
        const siteId = snapSiteId || authSession?.siteId || '1';
        const jwtToken = snapJwtToken || authSession?.jwtToken || '';
        if (!accessToken && jwtToken) {
          const refreshed = await this.transport.authRefresh(this._sessionToken, {
            jwtToken,
            siteId,
          });
          accessToken = refreshed.accessToken;
          userId = refreshed.userId || userId;
        }
        if (!accessToken) {
          throw new Error('缺少有效登录令牌，仅已清除本地密钥与缓存');
        }

        const verifyDeleteProof = (effectiveUserId) => {
          const candidate = {
            id: certId,
            teamId: teamId || cert?.teamId || '',
            ownerUserId: cert?.userId || '',
            userId: cert?.userId || '',
            certObjectId: cert?.certObjectId || '',
            fingerprintSha256: cert?.fingerprintSha256 || '',
            spkiBase64: cert?.spkiBase64 || '',
            notAfter: cert?.notAfter,
          };
          const verdict = verifyOwnedCertDeletionCandidate({
            candidate,
            activeUserId: effectiveUserId,
            teamId: candidate.teamId,
            localCert: cert,
            ownedCerts,
            localSigningKey,
            nowMs: this._now(),
            allowNearExpiry: true,
          });
          if (!verdict.allowed || !verdict.expectedCertObjectId || verdict.ownerUserId !== String(effectiveUserId || '').trim()) {
            const err = new Error(formatApiError('CERT_DELETION_NOT_PERMITTED').message);
            err.status = 403;
            err.code = 'CERT_DELETION_NOT_PERMITTED';
            err.details = { reason: verdict.reason || 'ownership_or_expiry_check_failed' };
            throw err;
          }
          return verdict;
        };

        const verdict = verifyDeleteProof(userId);
        const buildDeletePayload = (tok, uid, v) => ({
          accessToken: tok,
          userId: uid,
          siteId,
          teamId: v.teamId,
          certId: v.certId,
          expectedCertObjectId: v.expectedCertObjectId,
          ...(v.certNotBefore ? { certNotBefore: v.certNotBefore } : {}),
          ...(v.allowNearExpiryReissue ? { allowNearExpiryReissue: true } : {}),
        });

        try {
          await this.transport.agcCertDelete(
            this._sessionToken,
            buildDeletePayload(accessToken, userId, verdict)
          );
        } catch (err) {
          if (err && err.status === 401 && jwtToken) {
            const refreshed = await this.transport.authRefresh(this._sessionToken, {
              jwtToken,
              siteId,
            });
            const refreshedUserId = refreshed.userId || userId;
            const retryVerdict = verifyDeleteProof(refreshedUserId);
            await this.transport.agcCertDelete(
              this._sessionToken,
              buildDeletePayload(refreshed.accessToken, refreshedUserId, retryVerdict)
            );
          } else {
            throw err;
          }
        }
        return true;
      },
    });

    this._bumpAuthOpEpoch('wipe');
    this._activeJwtToken = '';
    this._activeAccessToken = '';
    this._activeUserId = '';
    this._activeRegion = 'CN';
    this._unverifiedAgreementUserId = '';
    this._signedBlob = null;
    this._autoRenewAttemptedKey = '';
    this.state.auth = {
      status: 'idle',
      site: 'cn',
      region: 'CN',
      stateId: '',
      loginUrl: '',
      expiresAt: 0,
      reauthStateId: '',
      reauthLoginUrl: '',
      reauthExpiresAt: 0,
      userIdMasked: '',
      siteId: '1',
      obtainedAt: 0,
      realName: null,
      nationalCode: null,
      accountTier: 'unknown',
      unverifiedAgreementAccepted: false,
      needsDeveloperVerification: false,
      verificationReason: '',
      enrollmentUrl: HUAWEI_VERIFIED_ENROLLMENT_URL,
      sessionExpiry: null,
      needsReauth: false,
      reusedSingleLogin: false,
      persistedInVault: false,
      passphraseProtected: false,
      error: '',
    };
    this.state.expiryReminderError = '';
    this.state.preferences = {
      devModeConfirmed: false,
      expiryReminderEnabled: false,
      autoRenewEnabled: false,
    };
    this.state.install.signed = null;
    this.state.install.signatureCheck = null;
    this.state.install.agreementRequired = false;
    this.state.install.vaultRequiredForSigning = false;
    this.state.install.profileExpiry = null;
    this.state.install.usedCachedProfile = false;
    this.state.install.errorCode = '';
    if (
      this.state.install.status === 'provisioning' ||
      this.state.install.status === 'signing' ||
      this.state.install.status === 'signed' ||
      this.state.install.status === 'installing'
    ) {
      this.state.install.status = this.state.install.hap ? 'ready_to_sign' : 'idle';
      this.state.install.signProgress = { percent: 0, phase: '' };
    }
    this.state.autoRenew = {
      status: 'idle',
      reason: 'wiped',
      lastCheckedAt: this._now(),
      lastResult: '',
      error: '',
    };
    this.state.quotaRecovery = null;
    await this.hostBridge.cancelExpiryReminder().catch(() => {});
    await this.refreshVaultSummary();
    const extra = res.remoteAttempted
      ? res.remoteDeleted
        ? '，并已删除 AGC 远端专用调试证书'
        : `（本地已彻底抹除；远端证书删除未完成：${res.remoteError || '未知原因'}）`
      : '';
    this.setNotice(
      'good',
      `已彻底抹除本机密钥、令牌与缓存${extra}。请前往手机「设置 → 系统 → 开发者选项 → 撤销无线调试授权」一并移除系统侧调试信任记录。`
    );
    return res;
  }

  // ==================== Step 4: Pick, Sign & Install ANY HAP ====================

  async refreshSelectedProfileExpiry() {
    const hap = this.state.install.hap;
    if (!hap) {
      this.state.install.profileExpiry = null;
      return null;
    }
    const pState = await this.vault.getPersistenceState();
    if (pState === 'locked') {
      this.state.install.profileExpiry = null;
      return null;
    }
    const certRec = await this.vault.loadDeveloperCert().catch(() => null);
    const udid = this.state.hdc.device?.udid || '';
    const profileRec = udid
      ? await this.vault.loadProfile(hap.bundleName, udid).catch(() => null)
      : null;
    const expiry = computeSigningExpiryStatus({
      certRec,
      profileRec,
      nowMs: this._now(),
      isUnverified: this.state.auth.realName === false,
    });
    this.state.install.profileExpiry = expiry;
    return expiry;
  }

  /**
   * Pre-flight check calling `GET /api/hdc/bundle-info?bundleName=<bundle>` and comparing
   * `installed.appId` against `<bundleName>_<Base64(SPKI)>` (plus `appIdentifier` if known)
   * using ONLY `getExistingSigningKeyPair()` (NEVER auto-generates a new keypair).
   */
  _syncHdcOfflineIfLost(err) {
    const code = String(err?.code || err?.data?.code || '').trim().toUpperCase();
    const lost =
      code === 'NOT_CONNECTED' ||
      code === 'HDC_OFFLINE' ||
      code === 'TCP_EOF' ||
      code === 'TCP_NOT_FOUND' ||
      code === 'TCP_IO_ERROR';
    if (lost && this.state.hdc.status === 'connected') {
      this.state.hdc = {
        ...this.state.hdc,
        status: 'error',
        connectId: '',
        device: null,
        error: '无线调试连接已超时或断开，请回到第 2 步重新连接。',
      };
      this._emit();
    }
    return lost;
  }

  async checkBundleSignaturePreflight(bundleName, { knownAppIdentifier = '', signal = undefined } = {}) {
    const cleanBundle = String(bundleName || '').trim();
    if (!cleanBundle) {
      return { bundleInfo: null, signatureCheck: null, hasSigningKey: false, localSpkiBase64: '' };
    }

    let bundleInfo = null;
    if (this._sessionToken && this.state.hdc.status === 'connected') {
      if (typeof this.transport.hdcBundleInfo === 'function') {
        try {
          bundleInfo = await this.transport.hdcBundleInfo(this._sessionToken, cleanBundle, { signal });
        } catch (err) {
          if (err?.name === 'AbortError' || signal?.aborted) {
            throw err;
          }
          this._syncHdcOfflineIfLost(err);
          if (err && err.status === 404 && typeof this.transport.hdcCheckBundle === 'function') {
            bundleInfo = await this.transport
              .hdcCheckBundle(this._sessionToken, cleanBundle, { signal })
              .catch((e2) => {
                this._syncHdcOfflineIfLost(e2);
                return null;
              });
          } else {
            const formatted = formatApiError(
              err?.code || err?.data?.code || 'BUNDLE_INFO_FAILED',
              err instanceof Error ? err.message : String(err),
              err?.details || err?.data?.details
            );
            const wrapped = new Error(formatted.message);
            wrapped.status = err?.status || 502;
            wrapped.code = formatted.code || 'BUNDLE_INFO_FAILED';
            throw wrapped;
          }
        }
      } else if (typeof this.transport.hdcCheckBundle === 'function') {
        bundleInfo = await this.transport
          .hdcCheckBundle(this._sessionToken, cleanBundle, { signal })
          .catch(() => null);
      }
    }

    const pState = await this.vault.getPersistenceState();
    const keyRec = pState === 'locked' ? null : await this.vault.getExistingSigningKeyPair();
    let localSpkiBase64 = '';
    if (keyRec) {
      localSpkiBase64 =
        keyRec.publicKeySpkiBase64 ||
        (await exportPublicKeySpkiBase64(keyRec, this.vault.crypto).catch(() => ''));
    }

    let resolvedKnownAppId = String(knownAppIdentifier || '').trim();
    if (!resolvedKnownAppId && pState !== 'locked' && this.state.hdc.device?.udid) {
      const cachedProf = await this.vault
        .loadProfile(cleanBundle, this.state.hdc.device.udid)
        .catch(() => null);
      if (cachedProf?.appIdentifier) {
        resolvedKnownAppId = String(cachedProf.appIdentifier);
      }
    }

    const signatureCheck = bundleInfo
      ? checkBundleSignatureMatch({
          bundleInfo,
          bundleName: cleanBundle,
          localSpkiBase64,
          knownAppIdentifier: resolvedKnownAppId,
        })
      : null;

    return {
      bundleInfo,
      signatureCheck,
      hasSigningKey: Boolean(keyRec),
      localSpkiBase64,
      expectedAppId: computeExpectedAppId(cleanBundle, localSpkiBase64),
    };
  }

  async selectHap(file) {
    if (!file) throw new Error('请选择一个 .hap 安装包文件');
    this._selectedFile = file;
    this._signedBlob = null;
    this.state.quotaRecovery = null;
    this.state.install = {
      status: 'inspecting',
      hap: null,
      existingBundle: null,
      abiCheck: null,
      signatureCheck: null,
      profileExpiry: null,
      agreementRequired: false,
      usedCachedProfile: false,
      signProgress: { percent: 0, phase: '正在解析 HAP 包信息与校验和…' },
      signed: null,
      receipt: null,
      launch: null,
      error: '',
      errorCode: '',
    };
    this._emit();

    try {
      const rawInfo = await this.signer.inspectUnsignedHap(file);
      const hap = normalizeHapInspection(rawInfo, file);
      if (!hap.bundleName) {
        throw new Error('未能从该 .hap 中解析到合法的 bundleName');
      }
      this.state.install.hap = {
        ...hap,
        wasPreviouslySigned: Boolean(hap.wasPreviouslySigned),
      };

      if (this.state.hdc.device) {
        this.state.install.abiCheck = checkAbiCompatibility(
          hap.abiList,
          this.state.hdc.device.abiList
        );
      }

      if (this._sessionToken && this.state.hdc.status === 'connected') {
        try {
          const preflight = await this.checkBundleSignaturePreflight(hap.bundleName);
          this.state.install.existingBundle = preflight.bundleInfo;
          this.state.install.signatureCheck = preflight.signatureCheck;
        } catch {
          this.state.install.existingBundle = null;
          this.state.install.signatureCheck = null;
        }
      }

      await this.refreshSelectedProfileExpiry();

      this.state.install.status = 'ready_to_sign';
      this.state.install.signProgress = { percent: 0, phase: '' };
      this._emit();
      return this.state.install.hap;
    } catch (err) {
      const msg = formatHapInspectError(err, file?.name || '');
      this.state.install.status = 'error';
      this.state.install.signProgress = { percent: 0, phase: '' };
      this.state.install.error = msg;
      this.state.install.errorCode = String(err?.code || err?.data?.code || '');
      this._emit();
      const wrapped = err instanceof Error && err.message === msg ? err : new Error(msg);
      if (err && typeof err === 'object' && err.code && !wrapped.code) {
        wrapped.code = err.code;
      }
      throw wrapped;
    }
  }

  async _ensureFreshAccessToken({ signal = undefined } = {}) {
    if (this._activeAccessToken) {
      return {
        accessToken: this._activeAccessToken,
        userId: this._activeUserId,
        siteId: this._activeSiteId,
        region: normalizeAuthRegion({
          region: this._activeRegion,
          siteId: this._activeSiteId,
          site: this._activeSite,
        }),
      };
    }
    const restored = await this.restoreAuthFromVault({ silent: true, signal });
    if (restored.restored && this._activeAccessToken) {
      return {
        accessToken: this._activeAccessToken,
        userId: this._activeUserId,
        siteId: this._activeSiteId,
        region: normalizeAuthRegion({
          region: this._activeRegion,
          siteId: this._activeSiteId,
          site: this._activeSite,
        }),
      };
    }
    if (restored.aborted || signal?.aborted) {
      const abortErr = new Error(formatApiError('OPERATION_ABORTED').message);
      abortErr.code = 'OPERATION_ABORTED';
      abortErr.aborted = true;
      throw abortErr;
    }
    const err = new Error('当前需要申请新的调试证书或 Profile，请先在第 3 步完成华为开发者一次登录。');
    if (restored.reason === 'expired') {
      err.code = 'TOKEN_EXPIRED';
      err.status = 401;
    }
    throw err;
  }

  /**
   * Retries any previously failed post-persistence remote profile deletions queued in
   * `pendingProfileCleanups` (scoped strictly to the active Huawei account `userId`).
   * P0-5: Checks `_authOpEpoch`, `_vaultEpoch`, `isVaultUnlocked()`, AND foreground
   * BEFORE and AFTER EVERY `await` inside the loop — immediately breaking out if
   * locked, backgrounded, or stale.
   */
  async flushPendingProfileCleanups(authCtxOverride = null, { signal: externalSignal = null } = {}) {
    if (!this._sessionToken || !this.vault.isVaultUnlocked() || !this.vault.isRecoverableVault()) {
      return { attempted: 0, cleaned: 0, remaining: 0, aborted: true };
    }
    if (!this._isForegroundActive()) {
      return { attempted: 0, cleaned: 0, remaining: 0, aborted: true };
    }

    const opController = externalSignal ? null : this._createOpAbortController();
    const signal = externalSignal || opController.signal;
    const guard = this._capturePipelineGuard({ requireForeground: true, signal });

    try {
      if (this._isPipelineAborted(guard)) {
        return { attempted: 0, cleaned: 0, remaining: 0, aborted: true };
      }

      const pending = await this.vault.loadPendingProfileCleanups().catch(() => []);
      if (this._isPipelineAborted(guard)) {
        return {
          attempted: 0,
          cleaned: 0,
          remaining: Array.isArray(pending) ? pending.length : 0,
          aborted: true,
        };
      }
      if (!Array.isArray(pending) || pending.length === 0) {
        return { attempted: 0, cleaned: 0, remaining: 0 };
      }
      const authCtx =
        authCtxOverride ||
        (this._activeAccessToken
          ? {
              accessToken: this._activeAccessToken,
              userId: this._activeUserId,
              siteId: this._activeSiteId,
            }
          : null);
      if (!authCtx || !authCtx.accessToken) {
        return { attempted: 0, cleaned: 0, remaining: pending.length };
      }

      let attempted = 0;
      let cleaned = 0;
      let aborted = false;
      for (const item of pending) {
        if (this._isPipelineAborted(guard)) {
          aborted = true;
          break;
        }
        if (item.userId && authCtx.userId && item.userId !== authCtx.userId) {
          continue;
        }
        attempted += 1;
        try {
          await this.transport.agcProfileDelete(
            this._sessionToken,
            {
              accessToken: authCtx.accessToken,
              userId: authCtx.userId,
              siteId: item.siteId || authCtx.siteId || this._activeSiteId,
              teamId: item.teamId,
              profileId: item.profileId,
            },
            { signal }
          );
          if (this._isPipelineAborted(guard)) {
            aborted = true;
            break;
          }
          await this.vault.removePendingProfileCleanup(item).catch(() => {});
          if (this._isPipelineAborted(guard)) {
            aborted = true;
            break;
          }
          cleaned += 1;
        } catch (err) {
          if (err?.name === 'AbortError' || this._isPipelineAborted(guard)) {
            aborted = true;
            break;
          }
          if (err && (err.status === 404 || err.code === 'PROFILE_NOT_FOUND')) {
            if (this._isPipelineAborted(guard)) {
              aborted = true;
              break;
            }
            await this.vault.removePendingProfileCleanup(item).catch(() => {});
            if (this._isPipelineAborted(guard)) {
              aborted = true;
              break;
            }
            cleaned += 1;
          }
        }
      }

      if (aborted || this._isPipelineAborted(guard)) {
        return {
          attempted,
          cleaned,
          remaining: Math.max(0, pending.length - cleaned),
          aborted: true,
        };
      }
      const after = await this.vault.loadPendingProfileCleanups().catch(() => []);
      if (this._isPipelineAborted(guard)) {
        return {
          attempted,
          cleaned,
          remaining: Math.max(0, pending.length - cleaned),
          aborted: true,
        };
      }
      return { attempted, cleaned, remaining: after.length };
    } finally {
      this._releaseOpAbortController(opController);
    }
  }

  async _cleanupRemoteProfileAfterVaultSave({
    teamId,
    profileId,
    authCtx,
    guard = null,
    signal = undefined,
  }) {
    const cleanTeam = String(teamId || '').trim();
    const cleanProfile = String(profileId || '').trim();
    if (!cleanTeam || !cleanProfile) {
      return { cleaned: false, queued: false };
    }
    if (guard && this._isPipelineAborted(guard)) {
      return { cleaned: false, queued: true, aborted: true };
    }
    try {
      await this.transport.agcProfileDelete(
        this._sessionToken,
        {
          accessToken: authCtx.accessToken,
          userId: authCtx.userId,
          siteId: authCtx.siteId,
          teamId: cleanTeam,
          profileId: cleanProfile,
        },
        { signal }
      );
      if (guard && this._isPipelineAborted(guard)) {
        return { cleaned: false, queued: true, aborted: true };
      }
      await this.vault
        .removePendingProfileCleanup({ teamId: cleanTeam, profileId: cleanProfile })
        .catch(() => {});
      return { cleaned: true, queued: false };
    } catch (err) {
      if (err?.name === 'AbortError' || (guard && this._isPipelineAborted(guard))) {
        // Pending cleanup was ALREADY persisted atomically inside saveCertAndProfile!
        return { cleaned: false, queued: true, aborted: true };
      }
      if (err && (err.status === 404 || err.code === 'PROFILE_NOT_FOUND')) {
        await this.vault
          .removePendingProfileCleanup({ teamId: cleanTeam, profileId: cleanProfile })
          .catch(() => {});
        return { cleaned: true, queued: false };
      }
      // Ensure queued even if a custom/mocked saveCertAndProfile omitted atomic pending cleanup
      await this.vault
        .addPendingProfileCleanup({
          teamId: cleanTeam,
          profileId: cleanProfile,
          userId: authCtx.userId,
          siteId: authCtx.siteId,
        })
        .catch(() => {});
      return { cleaned: false, queued: true };
    }
  }

  async renewProfileAndSign(opts = {}) {
    return this.prepareAndSignHap({ ...opts, forceRefreshProfile: true });
  }

  async prepareAndSignHap({
    forceRefreshProfile = false,
    reissueWithSameKey = false,
    acceptUnverifiedAgreement = false,
    minEffectiveNotAfterMs = null,
    hapFile = null,
    hapInfo = null,
    outArtifact = null,
    expectedUserId: expectedUserIdOverride = '',
    signal: externalSignal = null,
  } = {}) {
    const effectiveFile = hapFile || this._selectedFile;
    const rawHap = hapInfo || this.state.install.hap;
    if (!effectiveFile || !rawHap) {
      throw new Error('请先选择待签名的 .hap 文件');
    }
    if (this.state.hdc.status !== 'connected' || !this.state.hdc.device?.udid) {
      throw new Error('请先完成第 2 步无线调试连接');
    }

    const hap = {
      ...rawHap,
      abiList: Array.isArray(rawHap.abiList) ? [...rawHap.abiList] : [],
      requiredAcls: Array.isArray(rawHap.requiredAcls) ? [...rawHap.requiredAcls] : [],
    };
    const device = {
      ...this.state.hdc.device,
      abiList: Array.isArray(this.state.hdc.device.abiList) ? [...this.state.hdc.device.abiList] : [],
    };
    const abiCheck = checkAbiCompatibility(hap.abiList, device.abiList);
    this.state.install.abiCheck = abiCheck;
    if (!abiCheck.compatible) {
      const msg = `架构不兼容：安装包仅支持 [${abiCheck.hapAbis.join(', ')}]，当前设备支持 [${abiCheck.deviceAbis.join(', ')}]。`;
      this.state.install.status = 'error';
      this.state.install.error = msg;
      this.state.install.errorCode = 'ABI_MISMATCH';
      this._emit();
      throw new Error(msg);
    }

    // P0-3: First signing & all renewals MUST require an unlocked recoverable encrypted vault
    // (`persistenceMode === 'passphrase'`, real IndexedDB, and unlocked) so 14-day same-key renewal is ALWAYS recoverable.
    const initialPersistState = await this.vault.getPersistenceState();
    if (
      initialPersistState !== 'unlocked' ||
      !this.vault.isVaultUnlocked() ||
      !this.vault.isRecoverableVault()
    ) {
      const errCode = !this.vault.hasPersistentIndexedDB()
        ? 'IDB_UNAVAILABLE'
        : 'VAULT_REQUIRED_FOR_SIGNING';
      const msg = formatApiError(errCode).message;
      const vaultErr = new Error(msg);
      vaultErr.status = errCode === 'IDB_UNAVAILABLE' ? 503 : 423;
      vaultErr.code = errCode;
      vaultErr.details = { persistenceState: initialPersistState };
      this.state.install.status = 'error';
      this.state.install.vaultRequiredForSigning = true;
      this.state.install.signProgress = { percent: 0, phase: '' };
      this.state.install.error = msg;
      this.state.install.errorCode = errCode;
      this._emit();
      throw vaultErr;
    }

    // P0-5: Guard entire signing pipeline with authOpEpoch + vaultEpoch + isVaultUnlocked + foreground + AbortController
    const opController = externalSignal ? null : this._createOpAbortController();
    const signal = externalSignal || opController.signal;
    const guard = this._capturePipelineGuard({ requireForeground: true, signal });
    this._assertPipelineActive(guard, 'prepare-start');

    // P1-1: Snapshot expectedUserId at start of signing — abort with ACCOUNT_CHANGED if userId changes across any await!
    let expectedUserId = String(expectedUserIdOverride || this._activeUserId || '').trim();
    const assertSameSigningAccount = (actualUserId, stage = '') => {
      const cleanActual = String(actualUserId || '').trim();
      if (expectedUserId && cleanActual !== expectedUserId) {
        this._unverifiedAgreementUserId = '';
        this.state.auth.unverifiedAgreementAccepted = false;
        const acctErr = new Error(formatApiError('ACCOUNT_CHANGED').message);
        acctErr.status = 409;
        acctErr.code = 'ACCOUNT_CHANGED';
        acctErr.stage = stage;
        acctErr.details = { expectedUserId, actualUserId: cleanActual };
        throw acctErr;
      }
    };
    if (expectedUserId && this._activeUserId) {
      assertSameSigningAccount(this._activeUserId, 'prepare-start');
    }

    const strictSameKey = Boolean(forceRefreshProfile || reissueWithSameKey);
    const isAgreementScopedToActiveUser = Boolean(
      expectedUserId && this._unverifiedAgreementUserId === expectedUserId
    );
    const wantAgreement = Boolean(acceptUnverifiedAgreement || isAgreementScopedToActiveUser);
    // P1-1: Explicit per-signing-attempt agreement budget (NEVER re-submit acceptUnverifiedAgreement twice)
    let agreementSentInAttempt = false;

    this.state.install.status = 'provisioning';
    this.state.install.error = '';
    this.state.install.errorCode = '';
    this.state.install.agreementRequired = false;
    this.state.install.vaultRequiredForSigning = false;
    this.state.install.usedCachedProfile = false;
    this.state.quotaRecovery = null;
    this.state.install.signProgress = {
      percent: 5,
      phase: reissueWithSameKey
        ? '正在核验同源 P-256 私钥以重新签发证书与 Profile…'
        : forceRefreshProfile
          ? '正在准备续签 Profile（保留原签名密钥与证书）…'
          : '正在检查本地加密保险箱密钥与缓存 Profile…',
    };
    this._emit();

    let staleCertIdForCleanup = '';
    try {
      this._assertPipelineActive(guard, 'before-vault-load');
      let certRec = await this.vault.loadDeveloperCert();
      this._assertPipelineActive(guard, 'after-cert-load');
      let profileRec = await this.vault.loadProfile(hap.bundleName, device.udid);
      this._assertPipelineActive(guard, 'after-profile-load');

      const signingExpiry = computeSigningExpiryStatus({
        certRec,
        profileRec,
        nowMs: this._now(),
        isUnverified: this.state.auth.realName === false,
      });
      const certStatus = certRec
        ? computeExpiryStatus(certRec.notAfter, { nowMs: this._now() })
        : null;
      const certExpired = Boolean(certStatus?.hasExpiry && certStatus.isExpired);
      const certNearExpiry = Boolean(signingExpiry?.certNearExpiry);
      const canReuseCert = signingExpiry
        ? Boolean(signingExpiry.canReuseCert)
        : Boolean(certRec?.certId) && !certExpired && !certNearExpiry;

      // Fail closed immediately whenever forceRefreshProfile is requested without a reusable local
      // certificate (expired/near-expiry cert, missing cert/profile, or missing certId) before CSR / provision.
      if (forceRefreshProfile && !reissueWithSameKey && !canReuseCert) {
        const existingKey = await this.vault.getExistingSigningKeyPair();
        this._assertPipelineActive(guard, 'after-nonreusable-key-check');
        const nonReusableErr = new Error(
          certExpired || certNearExpiry
            ? existingKey
              ? '当前调试证书已过期或临近到期，但本机同源 P-256 私钥完好：请点击「用同源密钥重签证书并续期（保留数据）」，同源密钥原位覆盖安装以尽量保留应用数据与授权。'
              : '当前调试证书已过期或临近到期且未找到本机同源 P-256 私钥，需重新签发新证书（后续更新同包名应用可能需要先卸载旧版）。'
            : '当前无可用原证书，无法保密钥续签；请重新签发新证书。'
        );
        nonReusableErr.status = 409;
        nonReusableErr.code = 'CERT_NOT_REUSABLE';
        throw nonReusableErr;
      }

      // STRICT INVARIANT: All renewal / expiry rescue / same-key reissue paths MUST call
      // getExistingSigningKeyPair() — NEVER auto-generate a new keypair!
      let signingKeyRec = null;
      if (strictSameKey) {
        signingKeyRec = await this.vault.getExistingSigningKeyPair();
        this._assertPipelineActive(guard, 'after-existing-key-load');
        if (!signingKeyRec) {
          const missingKeyErr = new Error(formatApiError('SIGNING_KEY_MISSING').message);
          missingKeyErr.status = 409;
          missingKeyErr.code = 'SIGNING_KEY_MISSING';
          throw missingKeyErr;
        }
      } else {
        signingKeyRec = await this.vault.getOrCreateSigningKeyPair();
        this._assertPipelineActive(guard, 'after-get-or-create-key');
      }

      let certChainPem = '';
      let profileP7bBytes = null;
      let resolvedAppIdentifier = '';
      let usedCachedProfile = false;

      // 1. Validate cached cert + cached profile for offline 0-API-call updates
      //    (skipped when forceRefreshProfile/reissueWithSameKey or when local cert is expired/near-expiry)
      if (
        !strictSameKey &&
        canReuseCert &&
        certRec?.certChainPem &&
        profileRec?.profileP7bBase64
      ) {
        const certCheck = await this.signer.parseAndVerifyCertChain(certRec.certChainPem);
        this._assertPipelineActive(guard, 'after-cached-cert-verify');
        const certFp =
          certCheck?.leafFingerprintSha256 ||
          certCheck?.fingerprintSha256 ||
          certRec.fingerprintSha256;
        const cacheCheck = isProfileUsable(profileRec, {
          bundleName: hap.bundleName,
          udid: device.udid,
          requiredAcls: hap.requiredAcls,
          certId: certRec.certId,
          certFingerprint: certFp,
          nowMs: this._now(),
        });
        if (certCheck?.valid && cacheCheck.usable) {
          const candidateBytes = base64ToBytes(profileRec.profileP7bBase64);
          const profCheck = await this.signer.parseAndVerifyProfile(candidateBytes, {
            expectedBundleName: hap.bundleName,
            expectedUdid: device.udid,
            expectedLeafCertDer: certCheck.leafDer,
            requiredAcls: hap.requiredAcls,
            bundleName: hap.bundleName,
            udid: device.udid,
          });
          this._assertPipelineActive(guard, 'after-cached-profile-verify');
          if (profCheck?.valid) {
            certChainPem = certRec.certChainPem;
            profileP7bBytes = candidateBytes;
            resolvedAppIdentifier = String(
              profCheck.appIdentifier ||
                profCheck.payload?.['bundle-info']?.['app-identifier'] ||
                profileRec.appIdentifier ||
                ''
            ).trim();
            usedCachedProfile = true;
          }
        }
      }

      // 2. If cache miss/expired/missing-ACL/forceRefreshProfile/reissueWithSameKey, call POST /api/agc/provision
      if (!usedCachedProfile) {
        const reuseCertId = !reissueWithSameKey && canReuseCert ? certRec.certId : undefined;
        const requireReuseCert = Boolean(forceRefreshProfile && !reissueWithSameKey && canReuseCert);
        staleCertIdForCleanup = reuseCertId || '';

        this.state.install.signProgress = {
          percent: 12,
          phase: requireReuseCert
            ? '正在向华为 AGC 续签调试 Profile（严格复用原证书与密钥）…'
            : reissueWithSameKey
              ? '正在使用同一把 P-256 私钥向华为 AGC 重新签发证书与 Profile…'
              : certExpired || certNearExpiry
                ? '原调试证书已过期或临近到期，正在使用本机私钥向华为 AGC 重新签发证书与 Profile…'
                : '本地缓存未命中，正在向华为 AGC 签发专用调试证书与 Profile…',
        };
        this._emit();

        this._assertPipelineActive(guard, 'before-auth-token');
        let effectiveAuthCtx = await this._ensureFreshAccessToken({ signal });
        this._assertPipelineActive(guard, 'after-auth-token');
        if (!expectedUserId) {
          expectedUserId = String(effectiveAuthCtx.userId || this._activeUserId || '').trim();
        }
        assertSameSigningAccount(effectiveAuthCtx.userId, 'after-auth-token');
        assertSameSigningAccount(this._activeUserId, 'after-auth-token-active');

        // P1-2: Retry any previously queued pending remote profile cleanups best-effort
        await this.flushPendingProfileCleanups(effectiveAuthCtx, { signal }).catch(() => {});
        this._assertPipelineActive(guard, 'after-flush-cleanups');
        assertSameSigningAccount(this._activeUserId, 'after-flush-cleanups');

        const csrPem = await this.signer.buildCsrPem(signingKeyRec.keyPair, 'ShellBrokerDebugKey');
        this._assertPipelineActive(guard, 'after-csr');
        assertSameSigningAccount(this._activeUserId, 'after-csr');

        // P0-2 & P1-1: Always include validated region ('CN' | 'GLOBAL') and strictly enforce
        // per-signing-attempt agreement budget (`agreementSentInAttempt`).
        const buildProvisionPayload = (ctx) => {
          assertSameSigningAccount(ctx.userId, 'build-provision-payload');
          assertSameSigningAccount(this._activeUserId, 'build-provision-payload-active');
          const sendAgreementNow = wantAgreement && !agreementSentInAttempt;
          if (sendAgreementNow) {
            agreementSentInAttempt = true;
          }
          const region = normalizeAuthRegion({
            region: ctx.region || this._activeRegion,
            siteId: ctx.siteId || this._activeSiteId,
            site: this._activeSite,
          });
          return {
            accessToken: ctx.accessToken,
            userId: ctx.userId,
            siteId: ctx.siteId,
            region,
            csrPem,
            udid: device.udid,
            deviceName: device.model,
            bundleName: hap.bundleName,
            requiredAcls: hap.requiredAcls,
            reuseCertId,
            ...(requireReuseCert ? { requireReuseCert: true } : {}),
            ...(sendAgreementNow ? { acceptUnverifiedAgreement: true } : {}),
          };
        };

        let provisionRes;
        try {
          provisionRes = await this.transport.agcProvision(
            this._sessionToken,
            buildProvisionPayload(effectiveAuthCtx),
            { signal }
          );
          this._assertPipelineActive(guard, 'after-agc-provision');
          assertSameSigningAccount(this._activeUserId, 'after-agc-provision');
        } catch (err) {
          this._assertPipelineActive(guard, 'after-agc-provision-error');
          assertSameSigningAccount(this._activeUserId, 'after-agc-provision-error');
          // Automatic silent refresh once if accessToken expired mid-session (passes active AbortSignal!)
          if (err && (err.status === 401 || err.code === 'TOKEN_EXPIRED')) {
            const refreshed = await this.restoreAuthFromVault({ silent: true, signal });
            this._assertPipelineActive(guard, 'after-401-refresh');
            if (!refreshed.restored) {
              const expiredErr = new Error('华为登录会话已过期，请点击「重新授权续约」后重试。');
              expiredErr.status = 401;
              expiredErr.code = 'TOKEN_EXPIRED';
              throw expiredErr;
            }
            assertSameSigningAccount(this._activeUserId, 'after-401-refresh');
            effectiveAuthCtx = {
              accessToken: this._activeAccessToken,
              userId: this._activeUserId,
              siteId: this._activeSiteId,
              region: normalizeAuthRegion({
                region: this._activeRegion,
                siteId: this._activeSiteId,
                site: this._activeSite,
              }),
            };
            assertSameSigningAccount(effectiveAuthCtx.userId, 'after-401-refresh-ctx');
            provisionRes = await this.transport.agcProvision(
              this._sessionToken,
              buildProvisionPayload(effectiveAuthCtx),
              { signal }
            );
            this._assertPipelineActive(guard, 'after-agc-provision-retry');
            assertSameSigningAccount(this._activeUserId, 'after-agc-provision-retry');
          } else {
            throw err;
          }
        }

        assertSameSigningAccount(this._activeUserId, 'before-agreement-assign');
        assertSameSigningAccount(effectiveAuthCtx.userId, 'before-agreement-assign-ctx');
        const postProvVaultAuth = await this.vault.loadAuthSession().catch(() => null);
        this._assertPipelineActive(guard, 'before-agreement-assign-vault');
        const postProvVaultUserId = String(postProvVaultAuth?.userId || '').trim();
        const vaultSessionMismatch =
          (postProvVaultUserId && postProvVaultUserId !== expectedUserId) ||
          (this.state.auth.persistedInVault && postProvVaultUserId !== expectedUserId);
        if (expectedUserId && vaultSessionMismatch) {
          assertSameSigningAccount(postProvVaultUserId, 'before-agreement-assign-vault');
        }
        if (
          agreementSentInAttempt &&
          expectedUserId &&
          effectiveAuthCtx.userId === expectedUserId &&
          this._activeUserId === expectedUserId &&
          !vaultSessionMismatch
        ) {
          this._unverifiedAgreementUserId = expectedUserId;
          this.state.auth.unverifiedAgreementAccepted = true;
        }
        this.state.install.agreementRequired = false;

        certChainPem = provisionRes.certChainPem;
        profileP7bBytes = base64ToBytes(provisionRes.profileP7bBase64);

        const certVerify = await this.signer.parseAndVerifyCertChain(certChainPem);
        this._assertPipelineActive(guard, 'after-provision-cert-verify');
        assertSameSigningAccount(this._activeUserId, 'after-provision-cert-verify');
        if (!certVerify?.valid) {
          const detail = Array.isArray(certVerify?.errors) ? certVerify.errors.join('; ') : '';
          throw new Error(`AGC 返回的调试证书链校验失败${detail ? `（${detail}）` : ''}`);
        }
        const profVerify = await this.signer.parseAndVerifyProfile(profileP7bBytes, {
          expectedBundleName: hap.bundleName,
          expectedUdid: device.udid,
          expectedLeafCertDer: certVerify.leafDer,
          requiredAcls: hap.requiredAcls,
          bundleName: hap.bundleName,
          udid: device.udid,
        });
        this._assertPipelineActive(guard, 'after-provision-profile-verify');
        assertSameSigningAccount(this._activeUserId, 'after-provision-profile-verify');
        if (!profVerify?.valid) {
          const detail =
            (Array.isArray(profVerify?.errors) && profVerify.errors.length > 0
              ? profVerify.errors.join('; ')
              : profVerify?.reason) || 'unknown';
          throw new Error(`AGC 返回的调试 Profile 校验未通过（${detail}）`);
        }

        resolvedAppIdentifier = String(
          profVerify.appIdentifier ||
            profVerify.payload?.['bundle-info']?.['app-identifier'] ||
            provisionRes.appIdentifier ||
            ''
        ).trim();

        // P1-4: Verify effective expiry strictly increased when required by renewal / auto-renew
        const newExpiryPreview = computeSigningExpiryStatus({
          certRec: {
            certId: provisionRes.certId,
            notBefore: certVerify.notBefore,
            notAfter: certVerify.notAfter,
          },
          profileRec: {
            profileP7bBase64: provisionRes.profileP7bBase64,
            notBefore: profVerify.notBefore,
            notAfter: profVerify.notAfter,
          },
          nowMs: this._now(),
          isUnverified: this.state.auth.realName === false,
        });
        if (
          Number.isFinite(minEffectiveNotAfterMs) &&
          minEffectiveNotAfterMs > 0 &&
          (!newExpiryPreview?.effectiveNotAfterMs ||
            !(newExpiryPreview.effectiveNotAfterMs > minEffectiveNotAfterMs))
        ) {
          const extErr = new Error(formatApiError('EXPIRY_NOT_EXTENDED').message);
          extErr.status = 409;
          extErr.code = 'EXPIRY_NOT_EXTENDED';
          extErr.details = {
            previousEffectiveNotAfterMs: minEffectiveNotAfterMs,
            newEffectiveNotAfterMs: newExpiryPreview?.effectiveNotAfterMs ?? null,
          };
          throw extErr;
        }

        // P1-2: Strictly require `profileCreatedInCall === true` AND persist `{ teamId, profileId }`
        // into `pendingProfileCleanups` ATOMICALLY inside `saveCertAndProfile` BEFORE calling
        // `POST /api/agc/profile-delete`, removing it ONLY after delete succeeds!
        const shouldCleanupRemoteProfile = Boolean(
          provisionRes.profileId &&
            provisionRes.teamId &&
            provisionRes.remoteProfileCleaned !== true &&
            provisionRes.profileCreatedInCall === true
        );
        const pendingCleanupRecord = shouldCleanupRemoteProfile
          ? {
              teamId: provisionRes.teamId,
              profileId: provisionRes.profileId,
              userId: effectiveAuthCtx.userId,
              siteId: effectiveAuthCtx.siteId,
            }
          : null;

        this._assertPipelineActive(guard, 'before-vault-save');
        assertSameSigningAccount(this._activeUserId, 'before-vault-save');
        const certFp = certVerify.leafFingerprintSha256 || certVerify.fingerprintSha256 || '';
        const localKeySpki =
          signingKeyRec.publicKeySpkiBase64 ||
          (await exportPublicKeySpkiBase64(signingKeyRec, this.vault.crypto).catch(() => ''));
        this._assertPipelineActive(guard, 'before-vault-atomic-save');
        assertSameSigningAccount(this._activeUserId, 'before-vault-atomic-save');
        const existingCertObjId =
          certRec && certRec.certId === provisionRes.certId
            ? String(certRec.certObjectId || '').trim()
            : '';
        const resolvedCertObjectId = String(
          provisionRes.certObjectId || existingCertObjId || ''
        ).trim();
        const savedPair = await this.vault.saveCertAndProfile(
          {
            certId: provisionRes.certId,
            teamId: provisionRes.teamId,
            userId: effectiveAuthCtx.userId,
            certObjectId: resolvedCertObjectId,
            certChainPem,
            fingerprintSha256: certFp,
            spkiBase64: localKeySpki,
            keyFingerprint: signingKeyRec.fingerprint || '',
            notBefore: certVerify.notBefore,
            notAfter: certVerify.notAfter,
            site: this._activeSite,
          },
          hap.bundleName,
          device.udid,
          {
            profileId: provisionRes.profileId,
            certId: provisionRes.certId,
            certFingerprint: certFp,
            teamId: provisionRes.teamId,
            appIdentifier: resolvedAppIdentifier,
            profileP7bBase64: provisionRes.profileP7bBase64,
            notBefore: profVerify.notBefore,
            notAfter: profVerify.notAfter,
            allowedAcls: profVerify.allowedAcls || hap.requiredAcls,
          },
          { pendingProfileCleanup: pendingCleanupRecord }
        );
        certRec = savedPair.certRec;
        profileRec = savedPair.profileRec;
        this._assertPipelineActive(guard, 'after-vault-save');

        // P1-2: Best-effort remote profile cleanup AFTER verified atomic vault persistence!
        if (shouldCleanupRemoteProfile) {
          await this._cleanupRemoteProfileAfterVaultSave({
            teamId: provisionRes.teamId,
            profileId: provisionRes.profileId,
            authCtx: effectiveAuthCtx,
            guard,
            signal,
          });
          this._assertPipelineActive(guard, 'after-profile-cleanup');
        }

        this.state.auth.needsDeveloperVerification = false;
        this.state.auth.verificationReason = '';
        await this.refreshSelectedProfileExpiry();
        this._assertPipelineActive(guard, 'after-refresh-expiry');
        await this.refreshVaultSummary();
        this._assertPipelineActive(guard, 'after-refresh-summary');

        // P1-6: Check return value of scheduleExpiryReminder after renewal re-scheduling:
        // if !res?.ok || !res?.scheduled, flip toggle OFF and surface exact error!
        if (this.state.preferences.expiryReminderEnabled) {
          let syncRes = null;
          try {
            syncRes = await this._syncExpiryReminderSchedule();
          } catch (syncErr) {
            syncRes = {
              ok: false,
              scheduled: false,
              error: syncErr instanceof Error ? syncErr.message : String(syncErr),
            };
          }
          this._assertPipelineActive(guard, 'after-reminder-sync');
          if (!syncRes?.ok || !syncRes?.scheduled) {
            const reminderErr = String(
              syncRes?.error || syncRes?.hostResult?.error || syncRes?.reason || 'SCHEDULE_FAILED'
            );
            this.state.preferences.expiryReminderEnabled = false;
            this.state.expiryReminderError = reminderErr;
            await this.vault.savePreferences({ expiryReminderEnabled: false }).catch(() => {});
            this._assertPipelineActive(guard, 'after-reminder-revert');
            this._emit();
          } else {
            this.state.expiryReminderError = '';
          }
        }
      } else {
        await this.refreshSelectedProfileExpiry();
        this._assertPipelineActive(guard, 'after-cached-refresh-expiry');
      }

      // 3. Sign HAP natively in browser WebCrypto using snapshotted effectiveFile
      this._assertPipelineActive(guard, 'before-webcrypto-sign');
      assertSameSigningAccount(this._activeUserId, 'before-webcrypto-sign');
      this.state.install.status = 'signing';
      this.state.install.usedCachedProfile = usedCachedProfile;
      this.state.install.signProgress = {
        percent: 18,
        phase: usedCachedProfile
          ? '已命中本地有效 Profile（0 次云端请求），正在浏览器极速签名…'
          : '正在浏览器 WebCrypto 原生签名（HAP v3 + CodeSign）…',
      };
      this._emit();

      const stageLabels = {
        validate: '正在校验证书链与调试 Profile…',
        align: '正在零重压缩重排 ZIP 与 4096 字节对齐…',
        codesign: '正在生成 fs-verity Merkle 树与 CodeSign 代码签名块…',
        digest: '正在计算 HAP v3 整包摘要与 PKCS#7 签名…',
        checksum: '正在计算签名后文件 SHA-256 校验值…',
        done: '本机 WebCrypto 极速签名完成',
      };

      const rawSignResult = await this.signer.signHap({
        hapInput: effectiveFile,
        keyPair: signingKeyRec.keyPair,
        certChainPem,
        profileP7bBytes,
        onProgress: (prog) => {
          if (this._isPipelineAborted(guard)) return;
          const percent =
            typeof prog === 'number'
              ? prog
              : Number.isFinite(prog?.percent)
                ? prog.percent
                : Number.isFinite(prog?.fraction)
                  ? Math.round(prog.fraction * 100)
                  : this.state.install.signProgress.percent;
          const phase =
            (typeof prog === 'object' && (prog?.phase || stageLabels[prog?.stage])) ||
            this.state.install.signProgress.phase;
          this.state.install.signProgress = {
            percent: Math.max(0, Math.min(100, Math.round(percent))),
            phase,
          };
          this._emit();
        },
      });
      // P0-5: CRITICAL post-signing guard — NEVER commit signed artifact if vault locked / logged out / backgrounded!
      this._assertPipelineActive(guard, 'after-webcrypto-sign');
      assertSameSigningAccount(this._activeUserId, 'after-webcrypto-sign');

      const signedFilename = hap.filename.replace(/(-unsigned)?\.hap$/i, '') + '-signed.hap';
      const normalized = normalizeSignResult(rawSignResult, signedFilename);
      this._assertPipelineActive(guard, 'before-commit-signed');
      this._signedBlob = normalized.blob;
      this._signedAppIdentifier = resolvedAppIdentifier;
      const signedMeta = {
        filename: normalized.filename,
        sha256: normalized.sha256,
        size: normalized.size,
        durationMs: normalized.durationMs,
        usedCachedProfile,
      };
      if (outArtifact && typeof outArtifact === 'object') {
        outArtifact.blob = normalized.blob;
        outArtifact.signed = { ...signedMeta };
        outArtifact.hap = hap;
        outArtifact.appIdentifier = resolvedAppIdentifier;
      }
      this.state.install.signed = signedMeta;
      this.state.install.status = 'signed';
      this.state.install.signProgress = { percent: 100, phase: '本机极速签名完成，请核对摘要后确认安装' };
      this._emit();
      return this.state.install.signed;
    } catch (err) {
      if (err?.code === 'ACCOUNT_CHANGED') {
        this._signedBlob = null;
        this._signedAppIdentifier = '';
        this.state.install.signed = null;
        this.state.quotaRecovery = null;
        this.state.install.status = 'error';
        this.state.install.signProgress = { percent: 0, phase: '' };
        this.state.install.error = formatApiError('ACCOUNT_CHANGED', err.message).message;
        this.state.install.errorCode = 'ACCOUNT_CHANGED';
        this._emit();
        throw err;
      }
      if (
        err?.code === 'OPERATION_ABORTED' ||
        err?.name === 'AbortError' ||
        this._isPipelineAborted(guard)
      ) {
        this._signedBlob = null;
        this._signedAppIdentifier = '';
        this.state.install.signed = null;
        this.state.install.signProgress = { percent: 0, phase: '' };
        if (
          this.state.install.status === 'provisioning' ||
          this.state.install.status === 'signing'
        ) {
          this.state.install.status = this.state.install.hap ? 'ready_to_sign' : 'idle';
        }
        this._emit();
        if (err?.code === 'OPERATION_ABORTED') {
          throw err;
        }
        const abortedErr = new Error(formatApiError('OPERATION_ABORTED').message);
        abortedErr.code = 'OPERATION_ABORTED';
        abortedErr.aborted = true;
        throw abortedErr;
      }

      let msg = err instanceof Error ? err.message : String(err);
      const errCode = String(err?.code || err?.data?.code || '');
      const errDetails =
        (err?.details && typeof err.details === 'object' ? err.details : null) ||
        (err?.data?.details && typeof err.data?.details === 'object' ? err.data.details : null);

      if (errCode === 'AGREEMENT_REQUIRED') {
        this.state.install.agreementRequired = true;
        this.state.quotaRecovery = null;
        msg = formatApiError('AGREEMENT_REQUIRED', msg).message;
      } else if (
        errCode === 'SIGNING_KEY_MISSING' ||
        errCode === 'VAULT_LOCKED' ||
        errCode === 'VAULT_REQUIRED_FOR_SIGNING' ||
        errCode === 'IDB_UNAVAILABLE' ||
        errCode === 'INVALID_REGION' ||
        errCode === 'EXPIRY_NOT_EXTENDED'
      ) {
        this.state.quotaRecovery = null;
        if (errCode === 'VAULT_REQUIRED_FOR_SIGNING' || errCode === 'IDB_UNAVAILABLE') {
          this.state.install.vaultRequiredForSigning = true;
        }
        msg = formatApiError(errCode, msg).message;
      } else if (
        errCode === 'NO_DEVELOPER_TEAM' ||
        errCode === 'NOT_HARMONY_USER' ||
        errCode === 'REAL_NAME_REQUIRED'
      ) {
        this.state.auth.needsDeveloperVerification = true;
        this.state.auth.verificationReason = errCode;
        this.state.quotaRecovery = null;
      } else if (errCode === 'CERT_NOT_REUSABLE') {
        await this.vault.clearDeveloperCert().catch(() => {});
        if (hap?.bundleName && device?.udid) {
          const cachedProf = await this.vault.loadProfile(hap.bundleName, device.udid).catch(() => null);
          if (cachedProf && (!staleCertIdForCleanup || !cachedProf.certId || cachedProf.certId === staleCertIdForCleanup)) {
            await this.vault.deleteProfile(hap.bundleName, device.udid).catch(() => {});
          }
        }
        await this.refreshSelectedProfileExpiry();
        this.state.vaultSummary = await this.vault.getVaultSummary();
        this.state.quotaRecovery = null;
        const hasKey = Boolean(await this.vault.getExistingSigningKeyPair().catch(() => null));
        if (
          !msg.includes('重签证书') &&
          !msg.includes('重新签发证书并签名') &&
          !msg.includes('保留数据')
        ) {
          msg = hasKey
            ? `${msg ? `${msg}（` : ''}已清理失效的本地证书缓存；本机同源 P-256 私钥完好，请点击「用同源密钥重签证书并续期（保留数据）」，同源密钥原位覆盖安装以尽量保留应用数据与授权${msg ? '。）' : '。'}`
            : `${msg ? `${msg}（` : ''}已清理失效的本地证书缓存；请点击「重新签发证书并签名」签发新证书${msg ? '。）' : '。'}`;
        }
      } else if (errCode === 'TOKEN_EXPIRED' || err?.status === 401) {
        this._markAuthExpired(msg || '华为登录会话已过期，请重新授权续约。');
        this.state.quotaRecovery = null;
      } else if (errCode === 'TEAM_LIST_FAILED') {
        this.state.quotaRecovery = null;
        msg = formatApiError('TEAM_LIST_FAILED', msg).message;
      } else if (errCode === 'CERT_QUOTA_EXCEEDED' || errCode === 'PROFILE_QUOTA_EXCEEDED') {
        const teamId = String(errDetails?.teamId || '').trim();
        const rawCandidates = Array.isArray(errDetails?.candidates) ? errDetails.candidates : [];

        if (errCode === 'CERT_QUOTA_EXCEEDED') {
          // P1-3: NEVER rely on SBWeb_ prefix alone — verify account (userId), teamId,
          // exact certId, local key/cert ownership (expectedCertObjectId), and expired/near-expiry status!
          const localCert = await this.vault.loadDeveloperCert().catch(() => null);
          const ownedCerts = await this.vault.listOwnedCerts().catch(() => []);
          const localSigningKey = await this.vault.getExistingSigningKeyPair().catch(() => null);
          const nowMs = this._now();
          const candidates = [];
          for (const item of rawCandidates) {
            const verdict = verifyOwnedCertDeletionCandidate({
              candidate: item,
              activeUserId: this._activeUserId,
              teamId,
              localCert,
              ownedCerts,
              localSigningKey,
              nowMs,
              allowNearExpiry: true,
            });
            if (verdict.allowed) {
              candidates.push({
                id: verdict.certId,
                certName: verdict.certName,
                certObjectId: verdict.certObjectId,
                expectedCertObjectId: verdict.expectedCertObjectId,
                ownerUserId: verdict.ownerUserId,
                teamId: verdict.teamId,
                notBefore: verdict.certNotBefore,
                notAfter: verdict.notAfter,
                expired: verdict.expired,
                nearExpiry: verdict.nearExpiry,
                allowNearExpiryReissue: verdict.allowNearExpiryReissue,
                verifiedOwnedExpired: verdict.verifiedOwnedExpired,
                verifiedOwnedNearExpiry: verdict.verifiedOwnedNearExpiry,
              });
            }
          }
          this.state.quotaRecovery = {
            kind: 'cert',
            userId: this._activeUserId,
            teamId,
            candidates,
            deletingId: '',
            forceRefreshProfile: Boolean(forceRefreshProfile),
            ...(reissueWithSameKey ? { reissueWithSameKey: true } : {}),
          };
        } else {
          const allocatedCertId = String(errDetails?.certId || '').trim();
          const allocatedCertPem = String(errDetails?.certChainPem || '').trim();
          if (allocatedCertId && allocatedCertPem) {
            try {
              const certVerify = await this.signer.parseAndVerifyCertChain(allocatedCertPem);
              if (certVerify?.valid) {
                const certFp =
                  certVerify.leafFingerprintSha256 || certVerify.fingerprintSha256 || '';
                const existingKey = await this.vault.getExistingSigningKeyPair().catch(() => null);
                const prevCert = await this.vault.loadDeveloperCert().catch(() => null);
                const fallbackObjId =
                  prevCert && prevCert.certId === allocatedCertId
                    ? String(prevCert.certObjectId || '').trim()
                    : '';
                await this.vault.saveDeveloperCert({
                  certId: allocatedCertId,
                  teamId,
                  userId: this._activeUserId,
                  certObjectId: String(errDetails?.certObjectId || fallbackObjId || '').trim(),
                  certChainPem: allocatedCertPem,
                  fingerprintSha256: certFp,
                  spkiBase64: existingKey?.publicKeySpkiBase64 || '',
                  keyFingerprint: existingKey?.fingerprint || '',
                  notBefore: certVerify.notBefore,
                  notAfter: certVerify.notAfter,
                  site: this._activeSite,
                });
                await this.refreshSelectedProfileExpiry();
                this.state.vaultSummary = await this.vault.getVaultSummary();
              }
            } catch {
              // Keep quota recovery flow active even if optional cert metadata parsing throws
            }
          }

          const candidates = rawCandidates
            .filter((item) => item && typeof item === 'object')
            .map((item) => ({
              id: String(item.id || '').trim(),
              provisionName: String(item.provisionName || '').trim(),
              packageName: String(item.packageName || '').trim(),
            }))
            .filter((item) => item.id);
          this.state.quotaRecovery = {
            kind: 'profile',
            userId: this._activeUserId,
            teamId,
            candidates,
            deletingId: '',
            forceRefreshProfile: Boolean(forceRefreshProfile),
            ...(reissueWithSameKey ? { reissueWithSameKey: true } : {}),
          };
        }
      } else {
        this.state.quotaRecovery = null;
      }

      this.state.install.status = 'error';
      this.state.install.signProgress = { percent: 0, phase: '' };
      this.state.install.error = msg;
      this.state.install.errorCode = errCode || (err?.status === 401 ? 'TOKEN_EXPIRED' : '');
      this._emit();
      throw err;
    } finally {
      this._releaseOpAbortController(opController);
    }
  }

  async deleteQuotaCandidateAndRetry(candidateId) {
    const recovery = this.state.quotaRecovery;
    if (!recovery) {
      throw new Error('当前没有待处理的配额恢复项');
    }
    if (!this._sessionToken) {
      throw new Error('尚未完成配对');
    }
    const cleanId = String(candidateId || '').trim();
    const matched = recovery.candidates.find((item) => item.id === cleanId);
    if (!cleanId || !matched) {
      throw new Error('所选待删除记录不在当前安全候选列表中');
    }
    if (!recovery.teamId) {
      throw new Error('缺少开发者团队 ID（teamId），请重新尝试签名');
    }
    if (recovery.deletingId) {
      return null;
    }

    const { kind, teamId } = recovery;
    // P1-3: Snapshot expectedUserId at entry and re-verify right AFTER the final async vault/key read!
    const expectedUserId = String(
      recovery.userId || matched.ownerUserId || this._activeUserId || ''
    ).trim();

    const opController = this._createOpAbortController();
    const signal = opController.signal;

    const assertExpectedCertDeleteUser = (
      effectiveUserId,
      latestAuthSession = null,
      requireVaultSession = false
    ) => {
      const cleanEffective = String(effectiveUserId || '').trim();
      const currentActive = String(this._activeUserId || '').trim();
      const currentVaultUser = String(latestAuthSession?.userId || '').trim();
      if (
        !expectedUserId ||
        cleanEffective !== expectedUserId ||
        currentActive !== expectedUserId ||
        (requireVaultSession ? currentVaultUser !== expectedUserId : (currentVaultUser && currentVaultUser !== expectedUserId))
      ) {
        const err = new Error(formatApiError('CERT_DELETION_NOT_PERMITTED').message);
        err.code = 'CERT_DELETION_NOT_PERMITTED';
        err.status = 403;
        err.details = {
          reason: 'account_changed',
          expectedUserId,
          actualUserId: currentActive || currentVaultUser || cleanEffective,
        };
        throw err;
      }
    };

    const verifyCertDeleteForUser = async (effectiveUserId) => {
      assertExpectedCertDeleteUser(effectiveUserId);
      if (recovery.userId && recovery.userId !== expectedUserId) {
        const err = new Error(formatApiError('CERT_DELETION_NOT_PERMITTED').message);
        err.code = 'CERT_DELETION_NOT_PERMITTED';
        err.status = 403;
        throw err;
      }
      if (matched.ownerUserId && matched.ownerUserId !== expectedUserId) {
        const err = new Error(formatApiError('CERT_DELETION_NOT_PERMITTED').message);
        err.code = 'CERT_DELETION_NOT_PERMITTED';
        err.status = 403;
        throw err;
      }
      const localCert = await this.vault.loadDeveloperCert().catch(() => null);
      const ownedCerts = await this.vault.listOwnedCerts().catch(() => []);
      const localSigningKey = await this.vault.getExistingSigningKeyPair().catch(() => null);
      const latestAuthSession = await this.vault.loadAuthSession().catch(() => null);

      // P1-3: Re-verify authSession.userId === expectedUserId RIGHT AFTER the final async vault/key read
      // BEFORE allowing /api/agc/cert-delete!
      if (!this.vault.isVaultUnlocked() || signal.aborted) {
        const abortErr = new Error(formatApiError('OPERATION_ABORTED').message);
        abortErr.code = 'OPERATION_ABORTED';
        abortErr.aborted = true;
        throw abortErr;
      }
      const needPersistedAuth = Boolean(this.state.auth.persistedInVault);
      assertExpectedCertDeleteUser(effectiveUserId, latestAuthSession, needPersistedAuth);

      const verdict = verifyOwnedCertDeletionCandidate({
        candidate: matched,
        activeUserId: expectedUserId,
        teamId,
        localCert,
        ownedCerts,
        localSigningKey,
        nowMs: this._now(),
        allowNearExpiry: true,
      });
      if (
        !verdict.allowed ||
        !verdict.expectedCertObjectId ||
        verdict.ownerUserId !== expectedUserId
      ) {
        const err = new Error(formatApiError('CERT_DELETION_NOT_PERMITTED').message);
        err.code = 'CERT_DELETION_NOT_PERMITTED';
        err.status = 403;
        err.details = { reason: verdict.reason || 'ownership_or_expiry_check_failed' };
        throw err;
      }
      return verdict;
    };

    try {
      // P1-3: Re-verify full account/team/certId/expectedCertObjectId/expired-or-near-expiry proof BEFORE calling agcCertDelete!
      if (kind === 'cert') {
        await verifyCertDeleteForUser(this._activeUserId);
      }

      const preserveForceRefresh = Boolean(recovery.forceRefreshProfile);
      const preserveReissueSameKey = Boolean(recovery.reissueWithSameKey);
      this.state.quotaRecovery = {
        ...recovery,
        deletingId: cleanId,
      };
      this.state.install.error = '';
      this._emit();

      const invokeDelete = async (authCtx) => {
        if (kind === 'cert') {
          const verdict = await verifyCertDeleteForUser(authCtx.userId);
          // Final synchronous guard right before dispatching /api/agc/cert-delete
          assertExpectedCertDeleteUser(authCtx.userId);
          await this.transport.agcCertDelete(
            this._sessionToken,
            {
              accessToken: authCtx.accessToken,
              userId: authCtx.userId,
              siteId: authCtx.siteId,
              teamId: verdict.teamId,
              certId: verdict.certId,
              expectedCertObjectId: verdict.expectedCertObjectId,
              ...(verdict.certNotBefore ? { certNotBefore: verdict.certNotBefore } : {}),
              ...(verdict.allowNearExpiryReissue ? { allowNearExpiryReissue: true } : {}),
            },
            { signal }
          );
        } else if (kind === 'profile') {
          await this.transport.agcProfileDelete(
            this._sessionToken,
            {
              accessToken: authCtx.accessToken,
              userId: authCtx.userId,
              siteId: authCtx.siteId,
              teamId,
              profileId: cleanId,
            },
            { signal }
          );
        } else {
          throw new Error(`未知配额恢复类型：${kind}`);
        }
      };

      try {
        const authCtx = await this._ensureFreshAccessToken({ signal });
        if (kind === 'cert') {
          assertExpectedCertDeleteUser(authCtx.userId);
        }
        try {
          await invokeDelete(authCtx);
        } catch (err) {
          if (err && err.status === 401) {
            const refreshed = await this.restoreAuthFromVault({ silent: true, signal });
            if (!refreshed.restored) throw err;
            if (kind === 'cert') {
              assertExpectedCertDeleteUser(this._activeUserId);
            }
            await invokeDelete({
              accessToken: this._activeAccessToken,
              userId: this._activeUserId,
              siteId: this._activeSiteId,
            });
          } else {
            throw err;
          }
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (this.state.quotaRecovery) {
          this.state.quotaRecovery = {
            ...this.state.quotaRecovery,
            deletingId: '',
          };
        }
        this.state.install.status = 'error';
        this.state.install.error = msg;
        this.state.install.errorCode = String(err?.code || '');
        this._emit();
        throw err;
      }

      // Invalidate deleted remote artifact in local vault BEFORE retrying
      if (kind === 'profile') {
        const udid = this.state.hdc.device?.udid || '';
        const targetBundles = new Set();
        if (matched.packageName) {
          targetBundles.add(matched.packageName);
        }
        const activeBundle = this.state.install.hap?.bundleName || '';
        if (activeBundle) {
          const cachedActive = udid
            ? await this.vault.loadProfile(activeBundle, udid).catch(() => null)
            : null;
          if (!matched.packageName || cachedActive?.profileId === cleanId) {
            targetBundles.add(activeBundle);
          }
        }
        if (udid) {
          for (const bundle of targetBundles) {
            await this.vault.deleteProfile(bundle, udid).catch(() => {});
          }
        }
        await this.vault.deleteProfilesByProfileId(cleanId).catch(() => {});
        await this.refreshSelectedProfileExpiry();
        await this.refreshVaultSummary();
      } else if (kind === 'cert') {
        const cachedCert = await this.vault.loadDeveloperCert().catch(() => null);
        if (cachedCert && cachedCert.certId === cleanId) {
          await this.vault.clearDeveloperCert().catch(() => {});
          await this.refreshSelectedProfileExpiry();
          await this.refreshVaultSummary();
        }
      }

      this.state.quotaRecovery = null;
      this._emit();
      return await this.prepareAndSignHap({
        forceRefreshProfile: preserveForceRefresh,
        reissueWithSameKey: preserveReissueSameKey,
      });
    } finally {
      this._releaseOpAbortController(opController);
    }
  }

  async installSignedHap({
    signedBlob = null,
    signedMeta = null,
    hapInfo = null,
    signedAppIdentifier = '',
    requireInstalledMatch = false,
    signal: externalSignal = null,
  } = {}) {
    if (!this._sessionToken) throw new Error('尚未完成配对');
    const effectiveBlob = signedBlob || this._signedBlob;
    const effectiveSigned = signedMeta
      ? { ...signedMeta }
      : this.state.install.signed
        ? { ...this.state.install.signed }
        : null;
    const effectiveHap = hapInfo
      ? { ...hapInfo }
      : this.state.install.hap
        ? { ...this.state.install.hap }
        : null;
    if (!effectiveBlob || !effectiveSigned || !effectiveHap) {
      throw new Error('请先完成 HAP 签名');
    }

    // P0-3, P0-4 & P0-5: Block install immediately when vault is locked / non-recoverable or signing key is missing!
    const pState = await this.vault.getPersistenceState();
    if (
      pState !== 'unlocked' ||
      !this.vault.isVaultUnlocked() ||
      !this.vault.isRecoverableVault()
    ) {
      const errCode = !this.vault.hasPersistentIndexedDB()
        ? 'IDB_UNAVAILABLE'
        : pState === 'locked'
          ? 'VAULT_LOCKED'
          : 'VAULT_REQUIRED_FOR_SIGNING';
      const formatted = formatApiError(errCode);
      const err = new Error(formatted.message);
      err.status = errCode === 'IDB_UNAVAILABLE' ? 503 : 423;
      err.code = errCode;
      this.state.install.status = 'error';
      this.state.install.error = formatted.message;
      this.state.install.errorCode = errCode;
      this._emit();
      throw err;
    }

    const opController = externalSignal ? null : this._createOpAbortController();
    const signal = externalSignal || opController.signal;
    const guard = this._capturePipelineGuard({ requireForeground: true, signal });
    this._assertPipelineActive(guard, 'install-start');

    const bundleName = effectiveHap.bundleName;
    const expectedVersionCode =
      Number.isInteger(effectiveHap.versionCode) && effectiveHap.versionCode > 0
        ? effectiveHap.versionCode
        : null;

    this.state.install.status = 'installing';
    this.state.install.error = '';
    this.state.install.errorCode = '';
    this._emit();

    try {
      const existingKey = await this.vault.getExistingSigningKeyPair();
      this._assertPipelineActive(guard, 'install-after-key-load');
      if (!existingKey) {
        const formatted = formatApiError('SIGNING_KEY_MISSING');
        const missingErr = new Error(formatted.message);
        missingErr.status = 409;
        missingErr.code = 'SIGNING_KEY_MISSING';
        throw missingErr;
      }

      // Pre-flight bundle-info SPKI check to predict 9568332 BEFORE invoking bm install -r
      const preflight = await this.checkBundleSignaturePreflight(bundleName, { signal });
      this._assertPipelineActive(guard, 'install-after-preflight');
      this.state.install.existingBundle = preflight.bundleInfo || this.state.install.existingBundle;
      this.state.install.signatureCheck = preflight.signatureCheck;

      if (!preflight.hasSigningKey || preflight.signatureCheck?.status === 'key_missing') {
        const formatted = formatApiError('SIGNING_KEY_MISSING');
        const missingErr = new Error(formatted.message);
        missingErr.status = 409;
        missingErr.code = 'SIGNING_KEY_MISSING';
        throw missingErr;
      }
      if (preflight.signatureCheck?.status === 'mismatch') {
        const formatted = formatApiError('SIGNATURE_INCONSISTENT');
        const mismatchErr = new Error(formatted.message);
        mismatchErr.status = 409;
        mismatchErr.code = 'SIGNATURE_INCONSISTENT';
        mismatchErr.details = {
          bmsCode: 9568332,
          expectedAppId: preflight.signatureCheck.expectedAppId,
          installedAppId: preflight.signatureCheck.installedAppId,
        };
        throw mismatchErr;
      }
      if (requireInstalledMatch) {
        if (
          preflight.bundleInfo?.installed !== true ||
          preflight.signatureCheck?.status === 'not_installed'
        ) {
          const formatted = formatApiError('RESCUE_TARGET_NOT_INSTALLED');
          const notInstalledErr = new Error(formatted.message);
          notInstalledErr.status = 409;
          notInstalledErr.code = 'RESCUE_TARGET_NOT_INSTALLED';
          throw notInstalledErr;
        }
        if (preflight.signatureCheck?.status !== 'match') {
          const formatted = formatApiError('RESCUE_SIGNATURE_UNKNOWN');
          const unknownErr = new Error(formatted.message);
          unknownErr.status = 409;
          unknownErr.code = 'RESCUE_SIGNATURE_UNKNOWN';
          throw unknownErr;
        }
      }

      // P1-5: Compute expected headers & post-install verification targets
      const localSpkiBase64 =
        preflight.localSpkiBase64 ||
        existingKey.publicKeySpkiBase64 ||
        (await exportPublicKeySpkiBase64(existingKey, this.vault.crypto).catch(() => ''));
      this._assertPipelineActive(guard, 'install-after-spki');
      const expectedAppId = computeExpectedAppId(bundleName, localSpkiBase64);

      const udid = this.state.hdc.device?.udid || '';
      const cachedProf = udid
        ? await this.vault.loadProfile(bundleName, udid).catch(() => null)
        : null;
      this._assertPipelineActive(guard, 'install-after-profile-load');

      let expectedAppIdentifier = String(
        cachedProf?.appIdentifier || signedAppIdentifier || this._signedAppIdentifier || ''
      ).trim();
      if (!expectedAppIdentifier && cachedProf?.profileP7bBase64) {
        const parsedProfile = await this.signer
          .parseAndVerifyProfile(base64ToBytes(cachedProf.profileP7bBase64), {
            expectedBundleName: bundleName,
            expectedUdid: udid || undefined,
            bundleName,
            udid: udid || undefined,
          })
          .catch(() => null);
        this._assertPipelineActive(guard, 'install-after-profile-parse');
        expectedAppIdentifier = String(
          parsedProfile?.appIdentifier ||
            parsedProfile?.payload?.['bundle-info']?.['app-identifier'] ||
            ''
        ).trim();
      }

      const wasPreviouslyInstalled = Boolean(preflight.bundleInfo?.installed === true);
      const preUpdateTimeMs =
        wasPreviouslyInstalled &&
        Number.isFinite(preflight.bundleInfo?.updateTimeMs) &&
        preflight.bundleInfo.updateTimeMs > 0
          ? Math.floor(preflight.bundleInfo.updateTimeMs)
          : null;

      this._assertPipelineActive(guard, 'before-hdc-install');
      const receipt = await this.transport.hdcInstall(this._sessionToken, {
        signedBlob: effectiveBlob,
        bundleName,
        sha256: effectiveSigned.sha256,
        filename: effectiveSigned.filename,
        expectedVersionCode,
        expectedAppId,
        expectedAppIdentifier,
        preUpdateTimeMs,
        signal,
      });
      this._assertPipelineActive(guard, 'after-hdc-install');

      // P1-5: Strictly verify returned installedBundleInfo (including BOTH preUpdateTimeMs > 0
      // and postUpdateTimeMs > preUpdateTimeMs on overwrite installs!)
      const verify = verifyInstalledBundleInfo({
        installedBundleInfo: receipt?.installedBundleInfo,
        expectedVersionCode,
        expectedAppId,
        expectedAppIdentifier,
        wasPreviouslyInstalled,
        preUpdateTimeMs,
      });
      if (!verify.ok) {
        const formatted = formatApiError('POST_INSTALL_VERIFY_MISMATCH');
        const verifyErr = new Error(`${formatted.message}（${verify.detail}）`);
        verifyErr.status = 502;
        verifyErr.code = 'POST_INSTALL_VERIFY_MISMATCH';
        verifyErr.details = {
          reason: verify.reason,
          detail: verify.detail,
          expectedVersionCode,
          expectedAppId,
          expectedAppIdentifier,
          preUpdateTimeMs,
          installedBundleInfo: receipt?.installedBundleInfo || null,
        };
        throw verifyErr;
      }

      this.state.install.receipt = {
        ok: Boolean(receipt.ok),
        bundleName: receipt.bundleName || bundleName,
        versionName:
          receipt.installedBundleInfo?.versionName ||
          receipt.versionName ||
          effectiveHap.versionName,
        versionCode:
          receipt.installedBundleInfo?.versionCode ??
          receipt.versionCode ??
          effectiveHap.versionCode,
        abilityName: receipt.abilityName || effectiveHap.abilityName,
        sha256Verified: Boolean(receipt.sha256Verified),
        installedBundleInfo: receipt.installedBundleInfo,
      };
      this.state.install.status = 'installed';
      await this.refreshShellBrokerRescue({ userOpened: this.state.rescue.userOpened });
      this._assertPipelineActive(guard, 'install-complete');
      this._emit();
      return this.state.install.receipt;
    } catch (err) {
      if (
        err?.code === 'OPERATION_ABORTED' ||
        err?.name === 'AbortError' ||
        this._isPipelineAborted(guard)
      ) {
        if (!this.vault.isVaultUnlocked()) {
          this._signedBlob = null;
          this._signedAppIdentifier = '';
          this.state.install.signed = null;
        }
        if (this.state.install.status === 'installing') {
          this.state.install.status = this.state.install.signed
            ? 'signed'
            : this.state.install.hap
              ? 'ready_to_sign'
              : 'idle';
        }
        this._emit();
        if (err?.code === 'OPERATION_ABORTED') throw err;
        const abortedErr = new Error(formatApiError('OPERATION_ABORTED').message);
        abortedErr.code = 'OPERATION_ABORTED';
        abortedErr.aborted = true;
        throw abortedErr;
      }
      this._syncHdcOfflineIfLost(err);
      const rawCode = String(err?.code || err?.data?.code || '');
      const formatted = formatApiError(
        rawCode,
        err instanceof Error ? err.message : String(err),
        err?.details || err?.data?.details
      );
      this.state.install.status = 'error';
      this.state.install.error = formatted.message;
      this.state.install.errorCode = formatted.code;
      this._emit();
      throw err;
    } finally {
      this._releaseOpAbortController(opController);
    }
  }

  async launchInstalledApp({ signal = undefined } = {}) {
    if (!this._sessionToken) throw new Error('尚未完成配对');
    const receipt = this.state.install.receipt;
    if (!receipt || !receipt.bundleName) {
      throw new Error('尚未完成安装');
    }
    this.state.install.status = 'launching';
    this._emit();
    try {
      if (
        SHELLBROKER_BUNDLES.includes(receipt.bundleName) &&
        this.hostBridge.hasMethod('openApp')
      ) {
        const hostRes = await this.hostBridge.openApp(receipt.bundleName);
        if (hostRes?.ok === true && hostRes?.running === true) {
          this.state.install.launch = {
            ok: true,
            running: true,
            bundleName: receipt.bundleName,
            abilityName: receipt.abilityName || 'EntryAbility',
            via: 'pinetermHost',
          };
          this.state.install.status = 'launched';
          this._emit();
          return this.state.install.launch;
        }
      }
      const res = await this.transport.hdcLaunch(
        this._sessionToken,
        {
          bundleName: receipt.bundleName,
          abilityName: receipt.abilityName || undefined,
        },
        { signal }
      );
      this.state.install.launch = res;
      this.state.install.status = res?.ok === true && res?.running === true ? 'launched' : 'installed';
      this._emit();
      return res;
    } catch (err) {
      this._syncHdcOfflineIfLost(err);
      const msg = err instanceof Error ? err.message : String(err);
      this.state.install.status = 'installed';
      this.state.install.error = msg;
      this._emit();
      throw err;
    }
  }

  // ==================== ShellBroker 到期打不开急救预案 ====================

  async openShellBrokerRescue(bundleName = SHELLBROKER_PRIMARY_BUNDLE) {
    this.state.rescue.bundleName = SHELLBROKER_BUNDLES.includes(bundleName)
      ? bundleName
      : SHELLBROKER_PRIMARY_BUNDLE;
    this.state.rescue.userOpened = true;
    this.state.rescue.visible = true;
    return this.refreshShellBrokerRescue({ userOpened: true });
  }

  closeShellBrokerRescue() {
    this.state.rescue.userOpened = false;
    this.state.rescue.visible = false;
    this._emit();
  }

  async refreshShellBrokerRescue({ userOpened = this.state.rescue.userOpened } = {}) {
    const bundleName = SHELLBROKER_BUNDLES.includes(this.state.rescue.bundleName)
      ? this.state.rescue.bundleName
      : SHELLBROKER_PRIMARY_BUNDLE;
    const pState = await this.vault.getPersistenceState();
    let certRec = null;
    let profileRec = null;
    let existingKey = null;
    let ownedCerts = [];
    if (pState !== 'locked') {
      certRec = await this.vault.loadDeveloperCert().catch(() => null);
      ownedCerts = await this.vault.listOwnedCerts().catch(() => []);
      existingKey = await this.vault.getExistingSigningKeyPair().catch(() => null);
      const udid = this.state.hdc.device?.udid || '';
      if (udid) {
        profileRec = await this.vault.loadProfile(bundleName, udid).catch(() => null);
      }
      if (!profileRec) {
        const allProfiles = await this.vault.listProfiles().catch(() => []);
        profileRec =
          allProfiles.find((p) => p.bundleName === bundleName) ||
          allProfiles.find((p) => SHELLBROKER_BUNDLES.includes(p.bundleName)) ||
          null;
      }
    }

    // P2-2: ONLY inspect cached profiles belonging to SHELLBROKER_BUNDLES AND ONLY the specific
    // cert matching ShellBroker's own `profileRec.certId` — NEVER combine a valid ShellBroker profile
    // with an unrelated app's expired developer cert!
    const hasShellBrokerCachedProfile = Boolean(
      profileRec && SHELLBROKER_BUNDLES.includes(String(profileRec.bundleName || '').trim())
    );
    const profileCertId = hasShellBrokerCachedProfile
      ? String(profileRec.certId || '').trim()
      : '';
    let shellBrokerCertRec = null;
    if (hasShellBrokerCachedProfile && profileCertId) {
      if (certRec && String(certRec.certId || '').trim() === profileCertId) {
        shellBrokerCertRec = certRec;
      } else if (Array.isArray(ownedCerts)) {
        shellBrokerCertRec =
          ownedCerts.find((c) => c && String(c.certId || '').trim() === profileCertId) || null;
      }
    }
    const rawExpiry = hasShellBrokerCachedProfile
      ? computeSigningExpiryStatus({
          certRec: shellBrokerCertRec,
          profileRec,
          nowMs: this._now(),
          isUnverified: this.state.auth.realName === false,
        })
      : null;
    const expiry = rawExpiry
      ? {
          ...rawExpiry,
          bundleName: String(profileRec.bundleName).trim(),
          profileCertId,
        }
      : null;
    const trig = shouldSurfaceShellBrokerRescue({
      env: this.state.env,
      shellBrokerExpiry: expiry,
      userOpened,
    });

    // P1-3 / P2-2: When ShellBroker has a cached profile with certId, strictly bind cleanup
    // selection to that exact cert (`shellBrokerCertRec`), never an unrelated app's cert.
    // Only fall back to `certRec` when no cached ShellBroker profile exists and rescue is active.
    const rescueCertCandidate = hasShellBrokerCachedProfile
      ? shellBrokerCertRec
      : trig.show
        ? certRec
        : null;
    const certDeleteVerdict =
      rescueCertCandidate && rescueCertCandidate.certId
        ? verifyOwnedCertDeletionCandidate({
            candidate: {
              id: rescueCertCandidate.certId,
              teamId: rescueCertCandidate.teamId,
              ownerUserId: rescueCertCandidate.userId,
              userId: rescueCertCandidate.userId,
              certObjectId: rescueCertCandidate.certObjectId,
              fingerprintSha256: rescueCertCandidate.fingerprintSha256,
              spkiBase64: rescueCertCandidate.spkiBase64,
              notAfter: rescueCertCandidate.notAfter,
            },
            activeUserId: this._activeUserId || rescueCertCandidate.userId,
            teamId: rescueCertCandidate.teamId,
            localCert: rescueCertCandidate,
            ownedCerts,
            localSigningKey: existingKey,
            nowMs: this._now(),
            allowNearExpiry: true,
          })
        : { allowed: false };
    const hasExpiredCert = Boolean(certDeleteVerdict.allowed);

    let status = 'idle';
    let signatureCheck = null;
    let bundleInfo = null;
    let error = '';
    let errorCode = '';

    if (pState !== 'unlocked' || !this.vault.isVaultUnlocked() || !this.vault.isRecoverableVault()) {
      status = 'vault_locked';
    } else if (this.state.hdc.status !== 'connected') {
      status = 'hdc_disconnected';
    } else if (trig.show) {
      try {
        const preflight = await this.checkBundleSignaturePreflight(bundleName);
        bundleInfo = preflight.bundleInfo;
        signatureCheck = preflight.signatureCheck;
        // P0-4: ONLY allow 'matched' when bundle is installed AND signatureCheck.status === 'match'!
        // NEVER treat 'unknown', 'not_installed', or 'error' as 'matched'!
        if (!preflight.hasSigningKey || signatureCheck?.status === 'key_missing') {
          status = 'key_missing';
          errorCode = 'SIGNING_KEY_MISSING';
          error = formatApiError('SIGNING_KEY_MISSING').message;
        } else if (signatureCheck?.status === 'mismatch') {
          status = 'mismatch';
          errorCode = 'SIGNATURE_INCONSISTENT';
          error = formatApiError('SIGNATURE_INCONSISTENT').message;
        } else if (bundleInfo?.installed === true && signatureCheck?.status === 'match') {
          status = 'matched';
        } else if (signatureCheck?.status === 'not_installed' || bundleInfo?.installed === false) {
          status = 'not_installed';
          errorCode = 'RESCUE_TARGET_NOT_INSTALLED';
          error = formatApiError('RESCUE_TARGET_NOT_INSTALLED').message;
        } else {
          status = 'unknown';
          errorCode = 'RESCUE_SIGNATURE_UNKNOWN';
          error = formatApiError('RESCUE_SIGNATURE_UNKNOWN').message;
        }
      } catch (err) {
        status = 'error';
        const formatted = formatApiError(
          err?.code || 'BUNDLE_INFO_FAILED',
          err instanceof Error ? err.message : String(err)
        );
        errorCode = formatted.code;
        error = formatted.message;
      }
    }

    this.state.rescue = {
      ...this.state.rescue,
      visible: trig.show,
      userOpened: Boolean(userOpened),
      reason: trig.reason,
      bundleName,
      status,
      signatureCheck,
      bundleInfo,
      expiry,
      hasExpiredCert,
      expiredCertId: hasExpiredCert ? String(rescueCertCandidate.certId) : '',
      error,
      errorCode,
    };
    this._emit();
    return this.state.rescue;
  }

  /**
   * Executes in-place ShellBroker rescue (`bm install -r` with exact same P-256 keypair -> openApp).
   * Strictly binds target to ShellBroker (`dev.t3code.shellbroker` / `.trial`), requires exact HAP
   * bundleName match + `bundleStatus === 'matched'`, NEVER auto-generates a new keypair, NEVER
   * auto-uninstalls, and NEVER swallows launch failure (`installed_launch_failed`).
   */
  async runShellBrokerRescue({
    deleteExpiredCert = false,
    acceptUnverifiedAgreement = false,
  } = {}) {
    // P0-4: Strictly bind target bundleName to ShellBroker allowlist (NEVER adopt arbitrary HAP bundleName!)
    const targetBundleName = String(this.state.rescue.bundleName || '').trim();
    if (!SHELLBROKER_BUNDLES.includes(targetBundleName)) {
      const formatted = formatApiError('INVALID_RESCUE_TARGET');
      const err = new Error(formatted.message);
      err.status = 400;
      err.code = 'INVALID_RESCUE_TARGET';
      this.state.rescue.status = 'error';
      this.state.rescue.error = formatted.message;
      this.state.rescue.errorCode = 'INVALID_RESCUE_TARGET';
      this._emit();
      throw err;
    }

    // P1-1: Snapshot expectedUserId AT ENTRY before any async preflight!
    let expectedUserId = String(this._activeUserId || '').trim();
    const assertSameRescueAccount = (actualUserId, stage = '') => {
      const cleanActual = String(actualUserId || '').trim();
      if (expectedUserId && cleanActual !== expectedUserId) {
        this._unverifiedAgreementUserId = '';
        this.state.auth.unverifiedAgreementAccepted = false;
        const acctErr = new Error(formatApiError('ACCOUNT_CHANGED').message);
        acctErr.status = 409;
        acctErr.code = 'ACCOUNT_CHANGED';
        acctErr.stage = stage;
        acctErr.details = { expectedUserId, actualUserId: cleanActual };
        throw acctErr;
      }
    };

    // P0-4: Snapshot exact validated hapFile + inspected metadata at the VERY START
    // (NEVER re-read mutable `this._selectedFile` / `this.state.install.hap` later!)
    const snapshottedHapFile = this._selectedFile;
    const snapshottedInitialHap = this.state.install.hap
      ? {
          ...this.state.install.hap,
          abiList: Array.isArray(this.state.install.hap.abiList)
            ? [...this.state.install.hap.abiList]
            : [],
          requiredAcls: Array.isArray(this.state.install.hap.requiredAcls)
            ? [...this.state.install.hap.requiredAcls]
            : [],
        }
      : null;

    const pState = await this.vault.getPersistenceState();
    if (
      pState !== 'unlocked' ||
      !this.vault.isVaultUnlocked() ||
      !this.vault.isRecoverableVault()
    ) {
      const errCode = !this.vault.hasPersistentIndexedDB()
        ? 'IDB_UNAVAILABLE'
        : pState === 'locked'
          ? 'VAULT_LOCKED'
          : 'VAULT_REQUIRED_FOR_SIGNING';
      const err = new Error(formatApiError(errCode).message);
      err.status = errCode === 'IDB_UNAVAILABLE' ? 503 : 423;
      err.code = errCode;
      this.state.rescue.status = 'vault_locked';
      this.state.rescue.error = err.message;
      this.state.rescue.errorCode = errCode;
      this._emit();
      throw err;
    }
    if (this.state.hdc.status !== 'connected') {
      const err = new Error('请先连接无线调试后再执行一键原地复活。');
      err.code = 'HDC_DISCONNECTED';
      this.state.rescue.status = 'hdc_disconnected';
      this.state.rescue.error = err.message;
      this.state.rescue.errorCode = 'HDC_DISCONNECTED';
      this._emit();
      throw err;
    }

    // P0-5: Capture pipeline guard + active AbortController
    const opController = this._createOpAbortController();
    const signal = opController.signal;
    const guard = this._capturePipelineGuard({ requireForeground: true, signal });

    try {
      this._assertPipelineActive(guard, 'rescue-start');
      if (!expectedUserId) {
        const initialAuthSession = await this.vault.loadAuthSession().catch(() => null);
        this._assertPipelineActive(guard, 'rescue-after-auth-snapshot');
        expectedUserId = String(this._activeUserId || initialAuthSession?.userId || '').trim();
      } else if (this._activeUserId) {
        assertSameRescueAccount(this._activeUserId, 'rescue-start');
      }

      const existingKey = await this.vault.getExistingSigningKeyPair();
      this._assertPipelineActive(guard, 'rescue-after-key-load');
      if (!existingKey) {
        const formatted = formatApiError('SIGNING_KEY_MISSING');
        const err = new Error(formatted.message);
        err.status = 409;
        err.code = 'SIGNING_KEY_MISSING';
        this.state.rescue.status = 'key_missing';
        this.state.rescue.error = formatted.message;
        this.state.rescue.errorCode = 'SIGNING_KEY_MISSING';
        this._emit();
        throw err;
      }

      // P0-4: Inspect snapshotted hapFile and strictly reject if bundleName !== targetBundleName!
      if (!snapshottedHapFile || !snapshottedInitialHap) {
        const err = new Error('请先选择 ShellBroker .hap 安装包（未签名或已签名均可）以执行原位复活。');
        err.code = 'HAP_REQUIRED';
        this.state.rescue.error = err.message;
        this.state.rescue.errorCode = 'HAP_REQUIRED';
        this._emit();
        throw err;
      }
      let rawInspected;
      try {
        rawInspected = await this.signer.inspectUnsignedHap(snapshottedHapFile);
      } catch (inspectErr) {
        throw new Error(formatHapInspectError(inspectErr, snapshottedHapFile?.name || ''));
      }
      this._assertPipelineActive(guard, 'rescue-after-hap-inspect');
      const inspectedHap = normalizeHapInspection(rawInspected, snapshottedHapFile);
      const snapshottedHap = {
        ...snapshottedInitialHap,
        ...inspectedHap,
        bundleName: String(inspectedHap.bundleName || snapshottedInitialHap.bundleName || '').trim(),
        versionCode:
          Number.isInteger(inspectedHap.versionCode) && inspectedHap.versionCode > 0
            ? inspectedHap.versionCode
            : snapshottedInitialHap.versionCode,
      };
      const selectedHapBundle = snapshottedHap.bundleName;
      if (selectedHapBundle !== targetBundleName || !SHELLBROKER_BUNDLES.includes(selectedHapBundle)) {
        const formatted = formatApiError('RESCUE_BUNDLE_MISMATCH');
        const err = new Error(
          `${formatted.message}（当前所选：${selectedHapBundle || '未知'}，急救目标：${targetBundleName}）`
        );
        err.status = 400;
        err.code = 'RESCUE_BUNDLE_MISMATCH';
        this.state.rescue.status = 'error';
        this.state.rescue.error = err.message;
        this.state.rescue.errorCode = 'RESCUE_BUNDLE_MISMATCH';
        this._emit();
        throw err;
      }

      const assertRescuePreflightMatch = (pf) => {
        this.state.rescue.bundleInfo = pf.bundleInfo;
        this.state.rescue.signatureCheck = pf.signatureCheck;
        if (!pf.hasSigningKey || pf.signatureCheck?.status === 'key_missing') {
          const formatted = formatApiError('SIGNING_KEY_MISSING');
          const err = new Error(formatted.message);
          err.status = 409;
          err.code = 'SIGNING_KEY_MISSING';
          this.state.rescue.status = 'key_missing';
          this.state.rescue.error = formatted.message;
          this.state.rescue.errorCode = 'SIGNING_KEY_MISSING';
          this._emit();
          throw err;
        }
        if (pf.signatureCheck?.status === 'mismatch') {
          const formatted = formatApiError('SIGNATURE_INCONSISTENT');
          const err = new Error(formatted.message);
          err.status = 409;
          err.code = 'SIGNATURE_INCONSISTENT';
          this.state.rescue.status = 'mismatch';
          this.state.rescue.error = formatted.message;
          this.state.rescue.errorCode = 'SIGNATURE_INCONSISTENT';
          this._emit();
          throw err;
        }
        if (pf.signatureCheck?.status === 'not_installed' || pf.bundleInfo?.installed !== true) {
          const formatted = formatApiError('RESCUE_TARGET_NOT_INSTALLED');
          const err = new Error(formatted.message);
          err.status = 409;
          err.code = 'RESCUE_TARGET_NOT_INSTALLED';
          this.state.rescue.status = 'not_installed';
          this.state.rescue.error = formatted.message;
          this.state.rescue.errorCode = 'RESCUE_TARGET_NOT_INSTALLED';
          this._emit();
          throw err;
        }
        if (pf.signatureCheck?.status !== 'match') {
          const formatted = formatApiError('RESCUE_SIGNATURE_UNKNOWN');
          const err = new Error(formatted.message);
          err.status = 409;
          err.code = 'RESCUE_SIGNATURE_UNKNOWN';
          this.state.rescue.status = 'unknown';
          this.state.rescue.error = formatted.message;
          this.state.rescue.errorCode = 'RESCUE_SIGNATURE_UNKNOWN';
          this._emit();
          throw err;
        }
      };

      const preflight = await this.checkBundleSignaturePreflight(targetBundleName, { signal });
      this._assertPipelineActive(guard, 'rescue-after-preflight');
      assertSameRescueAccount(this._activeUserId, 'rescue-after-preflight');
      // P0-4: STRICTly require bundleStatus === 'matched' (installed === true && signatureCheck.status === 'match')
      assertRescuePreflightMatch(preflight);

      this.state.rescue.status = 'running';
      this.state.rescue.error = '';
      this.state.rescue.errorCode = '';
      this.state.rescue.progress = '同源密钥校验通过，准备续签证书与原位覆盖…';
      this._emit();

      const certRec = await this.vault.loadDeveloperCert().catch(() => null);
      const ownedCerts = await this.vault.listOwnedCerts().catch(() => []);
      const rescueUdid = this.state.hdc.device?.udid || '';
      let rescueProfileRec = rescueUdid
        ? await this.vault.loadProfile(targetBundleName, rescueUdid).catch(() => null)
        : null;
      if (!rescueProfileRec) {
        const allProfiles = await this.vault.listProfiles().catch(() => []);
        rescueProfileRec =
          allProfiles.find((p) => p.bundleName === targetBundleName) ||
          allProfiles.find((p) => SHELLBROKER_BUNDLES.includes(p.bundleName)) ||
          null;
      }
      this._assertPipelineActive(guard, 'rescue-after-cert-load');

      const hasRescueCachedProfile = Boolean(
        rescueProfileRec &&
          SHELLBROKER_BUNDLES.includes(String(rescueProfileRec.bundleName || '').trim())
      );
      const rescueProfileCertId = hasRescueCachedProfile
        ? String(rescueProfileRec.certId || '').trim()
        : '';
      let rescueCertRec = null;
      if (hasRescueCachedProfile) {
        if (rescueProfileCertId) {
          if (certRec && String(certRec.certId || '').trim() === rescueProfileCertId) {
            rescueCertRec = certRec;
          } else if (Array.isArray(ownedCerts)) {
            rescueCertRec =
              ownedCerts.find((c) => c && String(c.certId || '').trim() === rescueProfileCertId) ||
              null;
          }
        }
      } else {
        rescueCertRec = certRec;
      }

      // P1-3 / P2-2: Only delete the specific expired/near-expiry cert tied to ShellBroker's own profile
      // when user explicitly confirmed AND full account (active + persisted vault)/team/certId/expectedCertObjectId/expiry proof passes!
      if (deleteExpiredCert && rescueCertRec?.certId) {
        const authCtx = await this._ensureFreshAccessToken({ signal });
        this._assertPipelineActive(guard, 'rescue-after-delete-auth');
        assertSameRescueAccount(authCtx.userId, 'rescue-after-delete-auth');
        assertSameRescueAccount(this._activeUserId, 'rescue-after-delete-auth-active');
        const preDelVaultAuth = await this.vault.loadAuthSession().catch(() => null);
        this._assertPipelineActive(guard, 'rescue-before-cert-delete-vault');
        const authCtxUserId = String(authCtx.userId || '').trim();
        const activeUserIdNow = String(this._activeUserId || '').trim();
        const preDelVaultUserId = String(preDelVaultAuth?.userId || '').trim();
        if (
          !authCtxUserId ||
          !activeUserIdNow ||
          activeUserIdNow !== authCtxUserId ||
          (this.state.auth.persistedInVault && !preDelVaultUserId) ||
          (preDelVaultUserId && preDelVaultUserId !== authCtxUserId) ||
          (expectedUserId &&
            (authCtxUserId !== expectedUserId ||
              (preDelVaultUserId && preDelVaultUserId !== expectedUserId)))
        ) {
          this._unverifiedAgreementUserId = '';
          this.state.auth.unverifiedAgreementAccepted = false;
          const acctErr = new Error(formatApiError('ACCOUNT_CHANGED').message);
          acctErr.status = 409;
          acctErr.code = 'ACCOUNT_CHANGED';
          acctErr.stage = 'rescue-before-cert-delete-vault';
          throw acctErr;
        }
        const verdict = verifyOwnedCertDeletionCandidate({
          candidate: {
            id: rescueCertRec.certId,
            teamId: rescueCertRec.teamId,
            ownerUserId: rescueCertRec.userId,
            userId: rescueCertRec.userId,
            certObjectId: rescueCertRec.certObjectId,
            fingerprintSha256: rescueCertRec.fingerprintSha256,
            spkiBase64: rescueCertRec.spkiBase64,
            notAfter: rescueCertRec.notAfter,
          },
          activeUserId: authCtx.userId,
          teamId: rescueCertRec.teamId,
          localCert: rescueCertRec,
          ownedCerts,
          localSigningKey: existingKey,
          nowMs: this._now(),
          allowNearExpiry: true,
        });
        if (
          !verdict.allowed ||
          !verdict.expectedCertObjectId ||
          verdict.ownerUserId !== String(authCtx.userId || '').trim()
        ) {
          const delErr = new Error(formatApiError('CERT_DELETION_NOT_PERMITTED').message);
          delErr.status = 403;
          delErr.code = 'CERT_DELETION_NOT_PERMITTED';
          delErr.details = { reason: verdict.reason || 'ownership_or_expiry_check_failed' };
          throw delErr;
        }
        this.state.rescue.progress = '正在清理经核验已过期或临期的旧调试证书配额…';
        this._emit();
        await this.transport.agcCertDelete(
          this._sessionToken,
          {
            accessToken: authCtx.accessToken,
            userId: authCtx.userId,
            siteId: authCtx.siteId,
            teamId: verdict.teamId,
            certId: verdict.certId,
            expectedCertObjectId: verdict.expectedCertObjectId,
            ...(verdict.certNotBefore ? { certNotBefore: verdict.certNotBefore } : {}),
            ...(verdict.allowNearExpiryReissue ? { allowNearExpiryReissue: true } : {}),
          },
          { signal }
        );
        this._assertPipelineActive(guard, 'rescue-after-cert-delete');
        if (certRec && String(certRec.certId || '').trim() === verdict.certId) {
          await this.vault.clearDeveloperCert().catch(() => {});
        }
        this._assertPipelineActive(guard, 'rescue-after-cert-clear');
      }

      // P1-1: Re-verify authSession.userId === expectedUserId right BEFORE passing acceptUnverifiedAgreement!
      const preSignVaultAuth = await this.vault.loadAuthSession().catch(() => null);
      this._assertPipelineActive(guard, 'rescue-before-sign');
      const currentActiveUserId = String(this._activeUserId || '').trim();
      const currentVaultUserId = String(preSignVaultAuth?.userId || '').trim();
      const effectiveRescueUserId = currentActiveUserId || currentVaultUserId;
      if (expectedUserId) {
        assertSameRescueAccount(effectiveRescueUserId, 'rescue-before-sign');
        if (currentActiveUserId && currentActiveUserId !== expectedUserId) {
          assertSameRescueAccount(currentActiveUserId, 'rescue-before-sign-active');
        }
        if (currentVaultUserId && currentVaultUserId !== expectedUserId) {
          assertSameRescueAccount(currentVaultUserId, 'rescue-before-sign-vault');
        }
      } else if (
        currentActiveUserId &&
        currentVaultUserId &&
        currentActiveUserId !== currentVaultUserId
      ) {
        this._unverifiedAgreementUserId = '';
        this.state.auth.unverifiedAgreementAccepted = false;
        const acctErr = new Error(formatApiError('ACCOUNT_CHANGED').message);
        acctErr.status = 409;
        acctErr.code = 'ACCOUNT_CHANGED';
        acctErr.stage = 'rescue-before-sign-mismatch';
        throw acctErr;
      }
      const safeAcceptAgreement = Boolean(
        acceptUnverifiedAgreement &&
          (!expectedUserId || effectiveRescueUserId === expectedUserId)
      );

      this.state.rescue.progress = '正在用同一把 P-256 私钥续签并重新签名…';
      this._emit();
      const rescueArtifact = { blob: null, signed: null, hap: snapshottedHap, appIdentifier: '' };
      await this.prepareAndSignHap({
        reissueWithSameKey: true,
        acceptUnverifiedAgreement: safeAcceptAgreement,
        expectedUserId,
        hapFile: snapshottedHapFile,
        hapInfo: snapshottedHap,
        outArtifact: rescueArtifact,
        signal,
      });
      this._assertPipelineActive(guard, 'rescue-after-sign');

      // P0-4: Re-verify bundle-info.installed === true && signatureCheck.status === 'match'
      // IMMEDIATELY BEFORE installSignedHap (abort immediately if uninstalled or changed during async preflight!)
      const preInstallPreflight = await this.checkBundleSignaturePreflight(targetBundleName, { signal });
      this._assertPipelineActive(guard, 'rescue-before-install-reverify');
      assertRescuePreflightMatch(preInstallPreflight);

      this.state.rescue.progress = '正在原位覆盖安装（bm install -r，使用同源密钥以尽量保留应用数据与授权）…';
      this._emit();
      const receipt = await this.installSignedHap({
        signedBlob: rescueArtifact.blob,
        signedMeta: rescueArtifact.signed,
        hapInfo: snapshottedHap,
        signedAppIdentifier: rescueArtifact.appIdentifier,
        requireInstalledMatch: true,
        signal,
      });
      this._assertPipelineActive(guard, 'rescue-after-install');

      this.state.rescue.progress = '安装完成，正在唤醒应用…';
      this._emit();

      // P1-7: Check return value of openApp(bundleName) / launch — NEVER swallow launch failure!
      // Require BOTH ok === true AND running === true for native hostBridge.openApp AND hdcLaunch
      // (NEVER treat missing `running` as `true` — report 'installed_launch_failed' if running !== true!).
      let launchRes = null;
      let launchOk = false;
      let launchError = '';
      if (this.hostBridge.hasMethod('openApp')) {
        try {
          const hostRes = await this.hostBridge.openApp(targetBundleName);
          this._assertPipelineActive(guard, 'rescue-after-open-app');
          launchRes = hostRes;
          if (hostRes?.ok === true && hostRes?.running === true) {
            launchOk = true;
            this.state.install.launch = {
              ok: true,
              running: true,
              bundleName: targetBundleName,
              abilityName: receipt.abilityName || 'EntryAbility',
              via: 'pinetermHost',
            };
            this.state.install.status = 'launched';
          } else {
            launchError = String(
              hostRes?.error ||
                (hostRes?.running !== true ? 'APP_NOT_RUNNING' : 'OPEN_APP_FAILED')
            );
          }
        } catch (err) {
          if (err?.code === 'OPERATION_ABORTED' || err?.name === 'AbortError' || this._isPipelineAborted(guard)) {
            throw err;
          }
          launchError = err instanceof Error ? err.message : String(err);
          launchRes = { ok: false, running: false, error: launchError };
        }
      } else {
        try {
          launchRes = await this.launchInstalledApp({ signal });
          this._assertPipelineActive(guard, 'rescue-after-hdc-launch');
          launchOk = Boolean(launchRes?.ok === true && launchRes?.running === true);
          if (!launchOk) {
            launchError = String(
              launchRes?.error || (launchRes?.running === false ? 'APP_NOT_RUNNING' : 'LAUNCH_FAILED')
            );
          }
        } catch (err) {
          if (err?.code === 'OPERATION_ABORTED' || err?.name === 'AbortError' || this._isPipelineAborted(guard)) {
            throw err;
          }
          launchError = err instanceof Error ? err.message : String(err);
          launchRes = { ok: false, running: false, error: launchError };
        }
      }

      if (!launchOk) {
        this.state.rescue.status = 'installed_launch_failed';
        this.state.rescue.progress = '已完成同源密钥原位覆盖安装，但自动唤醒应用失败，请在桌面手动打开。';
        this.state.rescue.error = `原位安装成功，但唤醒应用失败（${launchError || 'LAUNCH_FAILED'}），请手动打开 ${targetBundleName}。`;
        this.state.rescue.errorCode = 'INSTALLED_LAUNCH_FAILED';
        this._emit();
        return {
          ok: false,
          status: 'installed_launch_failed',
          receipt,
          launch: launchRes,
          error: launchError || 'LAUNCH_FAILED',
        };
      }

      this.state.rescue.status = 'rescued';
      this.state.rescue.progress = '已完成同源密钥原位复活，应用已成功唤醒。';
      this._emit();
      return { ok: true, status: 'rescued', receipt, launch: launchRes };
    } catch (err) {
      if (
        err?.code === 'OPERATION_ABORTED' ||
        err?.name === 'AbortError' ||
        this._isPipelineAborted(guard)
      ) {
        this.state.rescue.status = !this.vault.isVaultUnlocked() ? 'vault_locked' : 'idle';
        this.state.rescue.progress = '';
        this._emit();
        if (err?.code === 'OPERATION_ABORTED') throw err;
        const abortedErr = new Error(formatApiError('OPERATION_ABORTED').message);
        abortedErr.code = 'OPERATION_ABORTED';
        abortedErr.aborted = true;
        throw abortedErr;
      }
      if (
        err?.code === 'SIGNING_KEY_MISSING' ||
        err?.code === 'SIGNATURE_INCONSISTENT' ||
        err?.code === 'RESCUE_TARGET_NOT_INSTALLED' ||
        err?.code === 'RESCUE_SIGNATURE_UNKNOWN' ||
        err?.code === 'RESCUE_BUNDLE_MISMATCH' ||
        err?.code === 'HAP_REQUIRED'
      ) {
        throw err;
      }
      const formatted = formatApiError(
        err?.code || err?.data?.code || '',
        err instanceof Error ? err.message : String(err),
        err?.details || err?.data?.details
      );
      this.state.rescue.status = 'error';
      this.state.rescue.error = formatted.message;
      this.state.rescue.errorCode = formatted.code;
      this.state.rescue.progress = '';
      this._emit();
      throw err;
    } finally {
      this._releaseOpAbortController(opController);
    }
  }

  // ==================== Opt-In Expiry Reminder & Foreground Auto-Renew (Default OFF) ====================

  async _syncExpiryReminderSchedule({ forceAttempt = false } = {}) {
    if (!forceAttempt && !this.state.preferences.expiryReminderEnabled) {
      return { ok: false, scheduled: false, reason: 'disabled', error: '' };
    }
    const expiry = this.state.install.profileExpiry || this.state.rescue.expiry;
    const effectiveNotAfterMs = expiry?.effectiveNotAfterMs || null;
    if (!effectiveNotAfterMs) {
      return {
        ok: false,
        scheduled: false,
        reason: 'no_expiry_yet',
        error: '尚无已缓存证书或 Profile 的到期时间，完成一次签名后再开启到期提醒。',
      };
    }
    const leadDays =
      Number.isFinite(expiry?.warnDays) && expiry.warnDays > 0
        ? Math.round(expiry.warnDays)
        : REMINDER_LEAD_DAYS;
    const warnAtMs = Math.max(
      this._now() + 60_000,
      effectiveNotAfterMs - leadDays * MS_PER_DAY
    );
    const title = '调试签名即将到期';
    const body = `本地调试签名将在 ${leadDays} 天内到期，打开应用安装助手即可同源密钥续签，无需卸载。`;
    const res = await this.hostBridge.scheduleExpiryReminder(warnAtMs, title, body);
    const confirmed = Boolean(res?.ok === true && res?.scheduled === true);
    return {
      ok: confirmed,
      scheduled: confirmed,
      reason: confirmed ? 'scheduled' : String(res?.error || 'SCHEDULE_FAILED'),
      error: confirmed ? '' : String(res?.error || 'SCHEDULE_FAILED'),
      warnAtMs,
      title,
      body,
      hostResult: res,
    };
  }

  async setExpiryReminderEnabled(enabled) {
    const next = Boolean(enabled);
    if (next) {
      // P1-6: ONLY mark reminder enabled if host returns { ok: true, scheduled: true }!
      // Otherwise revert toggle to OFF and preserve exact failure reason.
      const syncRes = await this._syncExpiryReminderSchedule({ forceAttempt: true });
      if (syncRes.ok === true && syncRes.scheduled === true) {
        this.state.preferences.expiryReminderEnabled = true;
        this.state.expiryReminderError = '';
        await this.vault.savePreferences({ expiryReminderEnabled: true }).catch(() => {});
        this._emit();
        return { enabled: true, ...syncRes };
      }
      this.state.preferences.expiryReminderEnabled = false;
      this.state.expiryReminderError = syncRes.error || syncRes.reason || 'SCHEDULE_FAILED';
      await this.vault.savePreferences({ expiryReminderEnabled: false }).catch(() => {});
      this._emit();
      return {
        enabled: false,
        ok: false,
        scheduled: false,
        reason: syncRes.reason,
        error: this.state.expiryReminderError,
        hostResult: syncRes.hostResult || null,
      };
    }
    this.state.preferences.expiryReminderEnabled = false;
    this.state.expiryReminderError = '';
    await this.vault.savePreferences({ expiryReminderEnabled: false }).catch(() => {});
    const cancelRes = await this.hostBridge.cancelExpiryReminder();
    this._emit();
    return { enabled: false, cancelled: Boolean(cancelRes.ok), hostResult: cancelRes };
  }

  async setAutoRenewEnabled(enabled) {
    const next = Boolean(enabled);
    if (next && !this.vault.isPersistentUnlocked()) {
      const err = new Error('前台自动续签要求先启用并解锁本地口令保险库（确保同源 P-256 私钥持久化保存）。');
      err.code = 'VAULT_PERSISTENCE_REQUIRED';
      this.state.preferences.autoRenewEnabled = false;
      this._emit();
      throw err;
    }
    this.state.preferences.autoRenewEnabled = next;
    await this.vault.savePreferences({ autoRenewEnabled: next }).catch(() => {});
    this._emit();
    return { enabled: next };
  }

  async evaluateAutoRenewEligibility({
    isForeground = true,
    bundleName = '',
    signal = undefined,
  } = {}) {
    if (!isForeground || !this._isForegroundActive({ explicitForeground: isForeground })) {
      return { eligible: false, reason: 'not_foreground' };
    }
    const pState = await this.vault.getPersistenceState();
    if (
      pState !== 'unlocked' ||
      !this.vault.isVaultUnlocked() ||
      !this.vault.isRecoverableVault()
    ) {
      return { eligible: false, reason: 'vault_not_unlocked' };
    }
    if (!this.state.preferences.autoRenewEnabled) {
      return { eligible: false, reason: 'disabled' };
    }
    if (!this._sessionToken || this.state.hdc.status !== 'connected') {
      return { eligible: false, reason: 'hdc_not_connected' };
    }
    const existingKey = await this.vault.getExistingSigningKeyPair();
    if (!existingKey) {
      return { eligible: false, reason: 'signing_key_missing' };
    }
    const targetBundle =
      bundleName || this.state.install.hap?.bundleName || SHELLBROKER_PRIMARY_BUNDLE;
    const certRec = await this.vault.loadDeveloperCert().catch(() => null);
    const udid = this.state.hdc.device?.udid || '';
    const profileRec = udid
      ? await this.vault.loadProfile(targetBundle, udid).catch(() => null)
      : null;
    const expiry = computeSigningExpiryStatus({
      certRec,
      profileRec,
      nowMs: this._now(),
      isUnverified: this.state.auth.realName === false,
    });
    if (!expiry || !expiry.needsRenewal) {
      return { eligible: false, reason: 'not_in_warn_window', expiry };
    }

    // P1-4: Check `!authExpiry.isExpired` explicitly (an expired auth session MUST fail eligibility!)
    const currentAuthExpiry =
      this.state.auth.sessionExpiry?.isExpired
        ? this.state.auth.sessionExpiry
        : computeAuthSessionExpiry(
            {
              jwtToken: this._activeJwtToken,
              jwtExpiresAt: this.state.auth.sessionExpiry?.expiresAtMs,
              obtainedAt: this.state.auth.obtainedAt,
            },
            { nowMs: this._now() }
          );
    if (currentAuthExpiry && currentAuthExpiry.isExpired) {
      return { eligible: false, reason: 'auth_session_expired', expiry, authExpiry: currentAuthExpiry };
    }

    if (this.state.auth.status !== 'authorized' || !this._activeAccessToken) {
      const refreshed = await this.restoreAuthFromVault({ silent: true, signal });
      if (!refreshed.restored) {
        return { eligible: false, reason: 'jwt_invalid_or_expired', expiry };
      }
      const postAuthExpiry = computeAuthSessionExpiry(
        {
          jwtToken: this._activeJwtToken,
          jwtExpiresAt: this.state.auth.sessionExpiry?.expiresAtMs,
          obtainedAt: this.state.auth.obtainedAt,
        },
        { nowMs: this._now() }
      );
      if (postAuthExpiry && postAuthExpiry.isExpired) {
        return { eligible: false, reason: 'auth_session_expired', expiry, authExpiry: postAuthExpiry };
      }
    }

    // P1-4: When cert itself is near-expiry OR expired, MUST reissue cert with same key!
    const requiresCertReissue = Boolean(
      expiry.certExpired || expiry.certNearExpiry || !expiry.canReuseCert
    );
    return {
      eligible: true,
      reason: 'ready',
      expiry,
      authExpiry: currentAuthExpiry,
      bundleName: targetBundle,
      canReuseCert: !requiresCertReissue,
      renewalAction: requiresCertReissue ? 'reissue-cert' : 'renew-profile',
    };
  }

  async runForegroundAutoRenewIfEligible({
    isForeground = true,
    acceptUnverifiedAgreement = false,
  } = {}) {
    this.state.autoRenew.lastCheckedAt = this._now();
    if (!isForeground || !this._isForegroundActive({ explicitForeground: isForeground })) {
      this.state.autoRenew.status = 'skipped';
      this.state.autoRenew.reason = 'not_foreground';
      this._emit();
      return { ran: false, eligible: false, reason: 'not_foreground' };
    }

    const pState = await this.vault.getPersistenceState();
    if (
      pState !== 'unlocked' ||
      !this.vault.isVaultUnlocked() ||
      !this.vault.isRecoverableVault()
    ) {
      this.state.autoRenew.status = 'skipped';
      this.state.autoRenew.reason = 'vault_not_unlocked';
      this._emit();
      return { ran: false, eligible: false, reason: 'vault_not_unlocked' };
    }

    // P0-5: Capture guard + active AbortController BEFORE eligibility check and re-check after EVERY await!
    const opController = this._createOpAbortController();
    const signal = opController.signal;
    const guard = this._capturePipelineGuard({
      requireForeground: true,
      explicitForeground: isForeground,
      signal,
    });

    try {
      const check = await this.evaluateAutoRenewEligibility({ isForeground, signal });
      if (this._isPipelineAborted(guard)) {
        this.state.autoRenew.status = 'skipped';
        this.state.autoRenew.reason = !this.vault.isVaultUnlocked() ? 'vault_locked' : 'aborted';
        this._emit();
        return { ran: false, aborted: true, reason: this.state.autoRenew.reason };
      }
      if (!check.eligible) {
        this.state.autoRenew.status = 'skipped';
        this.state.autoRenew.reason = check.reason;
        this._emit();
        return { ran: false, ...check };
      }
      if (!this._selectedFile || !this.state.install.hap) {
        this.state.autoRenew.status = 'eligible';
        this.state.autoRenew.reason = 'awaiting_hap_selection';
        this.state.autoRenew.lastResult = '已检测到临期签名与有效登录态，选择对应 .hap 即可自动同密钥续签。';
        this._emit();
        return { ran: false, eligible: true, reason: 'awaiting_hap_selection', expiry: check.expiry };
      }

      const oldEffectiveNotAfterMs = check.expiry.effectiveNotAfterMs;
      const attemptKey = `${check.bundleName}:${oldEffectiveNotAfterMs}`;
      if (this._autoRenewAttemptedKey === attemptKey) {
        return { ran: false, reason: 'already_attempted_this_session' };
      }
      this._autoRenewAttemptedKey = attemptKey;

      this.state.autoRenew.status = 'running';
      this.state.autoRenew.reason = 'renewing';
      this.state.autoRenew.error = '';
      this._emit();

      try {
        this._assertPipelineActive(guard, 'autorenew-before-sign');
        const needCertReissue =
          check.renewalAction === 'reissue-cert' ||
          Boolean(check.expiry.certExpired || check.expiry.certNearExpiry || !check.canReuseCert);
        const signed = await this.prepareAndSignHap({
          forceRefreshProfile: !needCertReissue,
          reissueWithSameKey: needCertReissue,
          acceptUnverifiedAgreement,
          minEffectiveNotAfterMs: oldEffectiveNotAfterMs,
          signal,
        });
        this._assertPipelineActive(guard, 'autorenew-after-sign');

        // P1-4: Double-check new effective min(cert.notAfter, profile.notAfter) > old effective expiry
        const newEffectiveNotAfterMs = this.state.install.profileExpiry?.effectiveNotAfterMs ?? null;
        if (
          Number.isFinite(oldEffectiveNotAfterMs) &&
          oldEffectiveNotAfterMs > 0 &&
          (!newEffectiveNotAfterMs || !(newEffectiveNotAfterMs > oldEffectiveNotAfterMs))
        ) {
          this._signedBlob = null;
          this._signedAppIdentifier = '';
          this.state.install.signed = null;
          const extErr = new Error(formatApiError('EXPIRY_NOT_EXTENDED').message);
          extErr.code = 'EXPIRY_NOT_EXTENDED';
          throw extErr;
        }

        this.state.autoRenew.status = 'done';
        this.state.autoRenew.lastResult = '已完成前台同源密钥续签，可点击「确认安装到本机」原位覆盖。';
        this._emit();
        return { ran: true, signed, renewalAction: check.renewalAction };
      } catch (err) {
        if (
          err?.code === 'OPERATION_ABORTED' ||
          err?.name === 'AbortError' ||
          this._isPipelineAborted(guard)
        ) {
          this._autoRenewAttemptedKey = '';
          const reason =
            err?.reason ||
            (!this.vault.isVaultUnlocked()
              ? 'vault_locked'
              : !this._isForegroundActive({ explicitForeground: isForeground })
                ? 'backgrounded'
                : 'aborted');
          this.state.autoRenew.status = 'skipped';
          this.state.autoRenew.reason = reason;
          this.state.autoRenew.error = '';
          this._emit();
          return { ran: false, aborted: true, reason, code: 'OPERATION_ABORTED' };
        }
        const msg = err instanceof Error ? err.message : String(err);
        this.state.autoRenew.status = 'error';
        this.state.autoRenew.error = msg;
        this._emit();
        return { ran: false, error: msg, code: err?.code || '' };
      }
    } finally {
      this._releaseOpAbortController(opController);
    }
  }

  resetForNextPackage() {
    this._selectedFile = null;
    this._signedBlob = null;
    this.state.quotaRecovery = null;
    this.state.install = {
      status: 'idle',
      hap: null,
      existingBundle: null,
      abiCheck: null,
      signatureCheck: null,
      profileExpiry: null,
      agreementRequired: false,
      vaultRequiredForSigning: false,
      usedCachedProfile: false,
      signProgress: { percent: 0, phase: '' },
      signed: null,
      receipt: null,
      launch: null,
      error: '',
      errorCode: '',
    };
    this._emit();
  }
}
