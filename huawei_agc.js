/**
 * Clean-room pure-JS Huawei DevEco IDE OAuth + AppGallery Connect (AGC) debug
 * signing REST client for Route-B generic HTTP relay & callback bridge.
 *
 * Zero external runtime dependencies. Zero token logging.
 * Security & protocol parity with web-installer/bridge/internal/huawei/{client,agc}.go.
 */

export const DEFAULT_CN_BASE_URL = 'https://cn.devecostudio.huawei.com';
export const DEFAULT_GLOBAL_BASE_URL = 'https://devecostudio.huawei.com';
export const DEFAULT_CLOUD_BASE_URL = 'https://connect-api.cloud.huawei.com';

export const AGC_API_HOST = 'connect-api.cloud.huawei.com';
export const AUTH_HOSTS = Object.freeze({
  CN: 'cn.devecostudio.huawei.com',
  GLOBAL: 'devecostudio.huawei.com',
});

export const TRUSTED_DOWNLOAD_SUFFIXES = Object.freeze([
  'huawei.com',
  'huawei.com.cn',
  'hicloud.com',
  'hicloud.cn',
  'dbankcloud.com',
  'dbankcloud.cn',
  'dbankcdn.com',
  'dbankcdn.cn',
  'dbankedge.cn',
  'dbankedge.net',
  'myhuaweicloud.com',
  'myhuaweicloud.cn',
  'huaweicloud.com',
  'huaweicloud.cn',
  'agconnect.link',
]);

const APP_ID = '1007';
const LOGIN_PROTOCOL_VERSION = '5.0.5';
const DEVECO_USER_AGENT = 'Chrome/49.0.2623.75';
const DEVECO_ACCEPT_LANGUAGE = 'zh-CN';
const DEFAULT_BRIDGE_PORT = 41761;
const DEFAULT_TIMEOUT_MS = 25_000;
const ROLLBACK_TIMEOUT_MS = 10_000;
const AUTH_PENDING_TTL_MS = 10 * 60 * 1000;
const MAX_PENDING_STATES = 16;
const MAX_REVOKED_STATES = 64;
const MAX_AUTH_BODY_BYTES = 128 * 1024;
const MAX_AGC_BODY_BYTES = 2 * 1024 * 1024;
const MAX_DOWNLOAD_BYTES = 4 * 1024 * 1024;
const MIN_PROFILE_P7B_BYTES = 64;
const MS_PER_DAY = 24 * 60 * 60 * 1000;
const SHORT_TERM_CERT_MAX_LIFESPAN_MS = 21 * MS_PER_DAY;
const SHORT_TERM_NEAR_EXPIRY_WINDOW_MS = 3 * MS_PER_DAY;
const LONG_TERM_NEAR_EXPIRY_MAX_WINDOW_MS = 14 * MS_PER_DAY;

const PATH_LOGIN_APPLY = '/console/DevEcoIDE/apply';
const PATH_TEMP_TOKEN_CHECK = '/authrouter/auth/api/temptoken/check';
const PATH_JW_TOKEN_CHECK = '/authrouter/auth/api/jwToken/check';
const PATH_UNREALNAME_AGREEMENT = '/authrouter/unrealname/agreement';
const PATH_USER_TEAM_LIST = '/api/ups/user-permission-service/v1/user-team-list';
const PATH_CERT_LIST = '/api/cps/harmony-cert-manage/v1/cert/list';
const PATH_CERT_ADD = '/api/cps/harmony-cert-manage/v1/cert/add';
const PATH_CERT_DELETE = '/api/cps/harmony-cert-manage/v1/cert/delete';
const PATH_DEVICE_LIST = '/api/cps/device-manage/v1/device/list';
const PATH_DEVICE_ADD = '/api/cps/device-manage/v1/device/add';
const PATH_PROVISION_LIST = '/api/cps/provision-manage/v1/provision/list';
const PATH_TEST_PROV_ADD = '/api/cps/provision-manage/v1/ide/test/provision/add';
const PATH_PROV_DELETE = '/api/cps/provision-manage/v1/provision/delete';
const PATH_REAPPLY_URL = '/api/amis/app-manage/v1/objects/url/reapply';

const DEVICE_TYPE_PHONE = '4';

const ERR_CODE_TOKEN_INVALID = 4000;
const ERR_CODE_NOT_HARMONY_USER = 205389904;
const ERR_CODE_CERT_EXCEED_LIMIT = 205389872;
const ERR_CODE_DEVICE_EXCEED_LIMIT = 205389859;
const ERR_CODE_DEVICE_DUPLICATE = 205389857;
const ERR_CODE_DEVICE_UDID_DUP = 205389858;
const ERR_CODE_PROV_EXCEED_LIMIT = 205389938;
const ERR_CODE_PROV_EXCEED_LIMIT2 = 205389845;

const UDID_HEX_RE = /^[0-9a-fA-F]{64}$/;
const BUNDLE_NAME_RE = /^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z0-9_]+)+$/;
const AGC_IDENT_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/;
const SAFE_HEADER_RE = /^[\x20-\x7e]{1,16384}$/;
const IPV4_LITERAL_RE = /^\d{1,3}(\.\d{1,3}){3}$/;
const HOST_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const JWT_SEGMENT_RE = /^[A-Za-z0-9_-]+$/;
const AUTH_HOST_SET = new Set([AUTH_HOSTS.CN, AUTH_HOSTS.GLOBAL]);

const OID_CMS_SIGNED_DATA = [1, 2, 840, 113549, 1, 7, 2];
const OID_CMS_DATA = [1, 2, 840, 113549, 1, 7, 1];

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder('utf-8');

const B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const B64_LOOKUP = (() => {
  const table = new Int16Array(128).fill(-1);
  for (let i = 0; i < B64_ALPHABET.length; i++) {
    table[B64_ALPHABET.charCodeAt(i)] = i;
  }
  return table;
})();

const SESSION_CALL_SYM = Symbol('huaweiAgcAdapterWithSession');

/**
 * Structured, secret-free API error matching state_machine.js and bridge/internal/huawei APIError.
 */
export class HuaweiApiError extends Error {
  constructor(status, code, message, details = null) {
    super(String(message || code || '华为接口请求失败'));
    this.name = 'HuaweiApiError';
    this.status = Number.isInteger(status) && status >= 100 && status <= 599 ? status : 502;
    this.code = String(code || 'HUAWEI_ERROR');
    if (details && typeof details === 'object') {
      this.details = details;
    }
    this.data = {
      error: this.message,
      code: this.code,
      ...(this.details ? { details: this.details } : {}),
    };
  }
}

function isAbortError(err, signal) {
  return Boolean(
    signal?.aborted ||
      (err && typeof err === 'object' && (err.name === 'AbortError' || err.code === 'ABORT_ERR'))
  );
}

function throwIfAborted(signal) {
  if (!signal?.aborted) return;
  const reason = signal.reason;
  if (reason instanceof Error && reason.name === 'AbortError') {
    throw reason;
  }
  const err = new Error('The operation was aborted.');
  err.name = 'AbortError';
  throw err;
}

export function bytesToBase64(input) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input || 0);
  if (bytes.length === 0) return '';
  let out = '';
  const len = bytes.length;
  for (let i = 0; i < len; i += 3) {
    const b0 = bytes[i];
    const has1 = i + 1 < len;
    const has2 = i + 2 < len;
    const b1 = has1 ? bytes[i + 1] : 0;
    const b2 = has2 ? bytes[i + 2] : 0;
    const triple = (b0 << 16) | (b1 << 8) | b2;
    out +=
      B64_ALPHABET[(triple >> 18) & 0x3f] +
      B64_ALPHABET[(triple >> 12) & 0x3f] +
      (has1 ? B64_ALPHABET[(triple >> 6) & 0x3f] : '=') +
      (has2 ? B64_ALPHABET[triple & 0x3f] : '=');
  }
  return out;
}

export function base64ToBytes(raw, { urlSafe = false } = {}) {
  const str = String(raw || '').replace(/[\r\n\t ]+/g, '');
  if (!str) return new Uint8Array(0);
  let normalized = urlSafe ? str.replace(/-/g, '+').replace(/_/g, '/') : str;
  const mod = normalized.length % 4;
  if (mod === 1) {
    throw new Error('invalid base64 length');
  }
  if (mod > 0) {
    if (!urlSafe) {
      throw new Error('invalid base64 padding');
    }
    normalized += '='.repeat(4 - mod);
  }
  const len = normalized.length;
  let pad = 0;
  if (normalized.endsWith('==')) pad = 2;
  else if (normalized.endsWith('=')) pad = 1;
  const outLen = (len / 4) * 3 - pad;
  const out = new Uint8Array(outLen);
  let outIdx = 0;
  for (let i = 0; i < len; i += 4) {
    const c0 = normalized.charCodeAt(i);
    const c1 = normalized.charCodeAt(i + 1);
    const c2 = normalized.charCodeAt(i + 2);
    const c3 = normalized.charCodeAt(i + 3);
    const v0 = c0 < 128 ? B64_LOOKUP[c0] : -1;
    const v1 = c1 < 128 ? B64_LOOKUP[c1] : -1;
    const isPad2 = c2 === 61 && i + 4 === len;
    const isPad3 = c3 === 61 && i + 4 === len;
    const v2 = isPad2 ? 0 : c2 < 128 ? B64_LOOKUP[c2] : -1;
    const v3 = isPad3 ? 0 : c3 < 128 ? B64_LOOKUP[c3] : -1;
    if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0 || (isPad2 && !isPad3)) {
      throw new Error('invalid base64 character');
    }
    const triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
    out[outIdx++] = (triple >> 16) & 0xff;
    if (!isPad2) out[outIdx++] = (triple >> 8) & 0xff;
    if (!isPad3) out[outIdx++] = triple & 0xff;
  }
  return out;
}

function utf8ToBytes(str) {
  return TEXT_ENCODER.encode(String(str ?? ''));
}

function bytesToUtf8(bytes) {
  return TEXT_DECODER.decode(bytes);
}

function constTimeEqual(a, b) {
  const sa = String(a ?? '');
  const sb = String(b ?? '');
  const maxLen = Math.max(sa.length, sb.length);
  let diff = sa.length ^ sb.length;
  for (let i = 0; i < maxLen; i++) {
    const ca = i < sa.length ? sa.charCodeAt(i) : 0;
    const cb = i < sb.length ? sb.charCodeAt(i) : 0;
    diff |= ca ^ cb;
  }
  return diff === 0;
}

function defaultRandomBytes(n) {
  const buf = new Uint8Array(n);
  if (!globalThis.crypto || typeof globalThis.crypto.getRandomValues !== 'function') {
    throw new HuaweiApiError(500, 'RNG_UNAVAILABLE', '当前运行环境缺少安全随机数生成器 (crypto.getRandomValues)。');
  }
  globalThis.crypto.getRandomValues(buf);
  return buf;
}

function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

function isValidAgcIdentifier(s) {
  return typeof s === 'string' && AGC_IDENT_RE.test(s);
}

function isSafeTokenHeader(s) {
  return typeof s === 'string' && SAFE_HEADER_RE.test(s);
}

function flexIdToString(val) {
  if (val === null || val === undefined) return '';
  if (typeof val === 'string') return val;
  if (typeof val === 'number' && Number.isFinite(val)) return String(val);
  if (typeof val === 'bigint') return val.toString();
  return '';
}

function parseFlexInt(val) {
  if (typeof val === 'number' && Number.isInteger(val)) {
    return { ok: true, value: val };
  }
  if (typeof val === 'string') {
    const trimmed = val.trim();
    if (/^[+-]?\d+$/.test(trimmed)) {
      const n = Number(trimmed);
      if (Number.isSafeInteger(n)) {
        return { ok: true, value: n };
      }
    }
  }
  return { ok: false, value: 0 };
}

function parseFlexTimeMs(val) {
  if (val === null || val === undefined) return null;
  if (typeof val === 'number') {
    if (!Number.isFinite(val) || val <= 0) return null;
    const n = Math.trunc(val);
    return n < 100_000_000_000 ? n * 1000 : n;
  }
  if (typeof val !== 'string') return null;
  const s = val.trim();
  if (!s) return null;
  if (/^\d+$/.test(s)) {
    const n = Number(s);
    if (!Number.isSafeInteger(n) || n <= 0) return null;
    return n < 100_000_000_000 ? n * 1000 : n;
  }
  const dtMatch =
    /^(\d{4})-(\d{2})-(\d{2})(?:[ T](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,3})\d*)?(Z|[+-](\d{2}):?(\d{2}))?)?$/i.exec(
      s
    );
  if (dtMatch) {
    const year = Number(dtMatch[1]);
    const month = Number(dtMatch[2]);
    const day = Number(dtMatch[3]);
    const hour = dtMatch[4] ? Number(dtMatch[4]) : 0;
    const min = dtMatch[5] ? Number(dtMatch[5]) : 0;
    const sec = dtMatch[6] ? Number(dtMatch[6]) : 0;
    const frac = dtMatch[7] ? Number(dtMatch[7].padEnd(3, '0')) : 0;
    if (
      month < 1 || month > 12 ||
      day < 1 || day > 31 ||
      hour > 23 || min > 59 || sec > 59
    ) {
      return null;
    }
    const utcBase = Date.UTC(year, month - 1, day, hour, min, sec, frac);
    const check = new Date(utcBase);
    if (
      check.getUTCFullYear() !== year ||
      check.getUTCMonth() !== month - 1 ||
      check.getUTCDate() !== day ||
      check.getUTCHours() !== hour ||
      check.getUTCMinutes() !== min ||
      check.getUTCSeconds() !== sec
    ) {
      return null;
    }
    let offsetMs = 0;
    if (dtMatch[8] && dtMatch[8].toUpperCase() !== 'Z') {
      const tzSign = dtMatch[8].startsWith('-') ? -1 : 1;
      const tzHour = Number(dtMatch[9]);
      const tzMin = Number(dtMatch[10]);
      if (tzHour > 23 || tzMin > 59) return null;
      offsetMs = tzSign * (tzHour * 60 + tzMin) * 60_000;
    }
    const ms = utcBase - offsetMs;
    return Number.isFinite(ms) && ms > 0 ? ms : null;
  }
  return null;
}

/**
 * Strictly validates Huawei authrouter region ('CN' | 'GLOBAL').
 */
export function validateRegion(region) {
  const upper = String(region ?? '').trim().toUpperCase();
  if (upper === 'CN' || upper === 'GLOBAL') {
    return upper;
  }
  throw new HuaweiApiError(400, 'INVALID_REGION', '无效的华为账号区域 (region)，仅支持 CN 或 GLOBAL。');
}

/**
 * Maps a known Huawei numeric or 2-letter siteId strictly to 'CN' or 'GLOBAL'.
 */
export function regionFromSiteId(siteId) {
  switch (String(siteId ?? '').trim().toUpperCase()) {
    case '1':
    case 'CN':
      return 'CN';
    case '5':
    case '7':
    case '8':
    case 'SG':
    case 'DE':
    case 'RU':
    case 'GLOBAL':
      return 'GLOBAL';
    default:
      throw new HuaweiApiError(400, 'INVALID_REGION', '无效的华为账号站点标识 (siteId)。');
  }
}

/**
 * Strictly validates and pins Huawei region from region and/or siteId.
 * Fails closed on missing, unknown, or contradictory values.
 */
export function resolveRegion(region, siteId) {
  const r = String(region ?? '').trim();
  const s = String(siteId ?? '').trim();
  if (r !== '') {
    const canon = validateRegion(r);
    if (s !== '') {
      const fromSite = regionFromSiteId(s);
      if (fromSite !== canon) {
        throw new HuaweiApiError(
          400,
          'INVALID_REGION',
          '华为账号区域 (region) 与站点标识 (siteId) 不一致，已拒绝跨区请求。'
        );
      }
    }
    return canon;
  }
  if (s !== '') {
    return regionFromSiteId(s);
  }
  throw new HuaweiApiError(400, 'INVALID_REGION', '缺少已校验的华为账号区域 (region/siteId)，已拒绝请求。');
}

function normalizeSiteStrict(site) {
  const raw = String(site ?? '').trim();
  if (!raw) return 'cn';
  const lower = raw.toLowerCase();
  if (lower === 'cn') return 'cn';
  if (lower === 'global') return 'global';
  throw new HuaweiApiError(400, 'INVALID_REGION', '无效的华为账号区域 (site)，仅支持 cn 或 global。');
}

function siteCountry(site, siteId) {
  switch (String(siteId ?? '').trim().toUpperCase()) {
    case '1':
    case 'CN':
      return 'CN';
    case '5':
    case 'SG':
      return 'SG';
    case '7':
    case 'DE':
      return 'DE';
    case '8':
    case 'RU':
      return 'RU';
    default:
      return String(site ?? '').trim().toLowerCase() === 'global' ? 'SG' : 'CN';
  }
}

function defaultSiteId(region) {
  return region === 'GLOBAL' ? '5' : '1';
}

function authBaseUrlForRegion(region) {
  const canon = validateRegion(region);
  return canon === 'GLOBAL' ? DEFAULT_GLOBAL_BASE_URL : DEFAULT_CN_BASE_URL;
}

/**
 * Checks whether a hostname belongs to the strict Huawei/OBS download suffix allowlist.
 * Rejects bare IP literals, trailing/leading dots, invalid labels, and spoofed suffixes.
 */
export function isTrustedDownloadHost(hostname) {
  const h = String(hostname ?? '').trim().toLowerCase();
  if (!h || h.length > 253) return false;
  if (h.startsWith('[') || h.includes(':') || h.endsWith('.')) return false;
  if (IPV4_LITERAL_RE.test(h)) return false;
  const labels = h.split('.');
  if (labels.length < 2) return false;
  for (const label of labels) {
    if (!HOST_LABEL_RE.test(label)) return false;
  }
  if (/^\d+$/.test(labels[labels.length - 1])) return false;
  for (const suffix of TRUSTED_DOWNLOAD_SUFFIXES) {
    if (h === suffix || h.endsWith('.' + suffix)) {
      return true;
    }
  }
  return false;
}

function parseStrictHttpsUrl(rawUrl, errCode, errMsg) {
  const raw = String(rawUrl ?? '').trim();
  if (!raw || /[\x00-\x1f\x7f\\]/.test(raw)) {
    throw new HuaweiApiError(502, errCode, errMsg);
  }
  const authMatch = /^https:\/\/([^/?#]+)/i.exec(raw);
  if (!authMatch || authMatch[1].includes('@')) {
    throw new HuaweiApiError(502, errCode, errMsg);
  }
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    throw new HuaweiApiError(502, errCode, errMsg);
  }
  if (parsed.protocol !== 'https:') {
    throw new HuaweiApiError(502, errCode, errMsg);
  }
  if (parsed.username !== '' || parsed.password !== '') {
    throw new HuaweiApiError(502, errCode, errMsg);
  }
  // WHATWG URL normalizes default :443 to ''; any non-empty port is non-443.
  if (parsed.port !== '') {
    throw new HuaweiApiError(502, errCode, errMsg);
  }
  return parsed;
}

/**
 * Strictly validates an object download URL returned by objects/url/reapply.
 */
export function validateDownloadUrl(rawUrl) {
  const parsed = parseStrictHttpsUrl(rawUrl, 'OBJECT_URL_INVALID', '拒绝无效或不受信任的签名材料下载地址。');
  if (!isTrustedDownloadHost(parsed.hostname)) {
    throw new HuaweiApiError(502, 'OBJECT_URL_INVALID', '拒绝不受信任域名的签名材料下载地址。');
  }
  return parsed.toString();
}

/**
 * Validates any outbound URL against the strict Huawei allowlist BEFORE calling httpRelay.fetch.
 * @param {string} rawUrl
 * @param {'auth' | 'agc' | 'object'} kind
 * @param {{ expectedRegion?: 'CN' | 'GLOBAL' }} [options]
 */
export function validateRelayUrl(rawUrl, kind, { expectedRegion = '' } = {}) {
  if (kind === 'object') {
    return validateDownloadUrl(rawUrl);
  }
  if (kind === 'agc') {
    const parsed = parseStrictHttpsUrl(rawUrl, 'AGC_NETWORK_ERROR', '拒绝非官方华为 AGC 接口地址。');
    if (parsed.hostname.toLowerCase() !== AGC_API_HOST) {
      throw new HuaweiApiError(502, 'AGC_NETWORK_ERROR', '拒绝非官方华为 AGC 接口地址。');
    }
    return parsed.toString();
  }
  if (kind === 'auth') {
    const parsed = parseStrictHttpsUrl(rawUrl, 'UPSTREAM_ERROR', '拒绝非官方华为授权接口地址。');
    const host = parsed.hostname.toLowerCase();
    if (!AUTH_HOST_SET.has(host)) {
      throw new HuaweiApiError(502, 'UPSTREAM_ERROR', '拒绝非官方华为授权接口地址。');
    }
    if (expectedRegion) {
      const canon = validateRegion(expectedRegion);
      const pinnedHost = AUTH_HOSTS[canon];
      if (host !== pinnedHost) {
        throw new HuaweiApiError(400, 'INVALID_REGION', '华为授权目标域名与账号区域不一致，已拒绝跨区请求。');
      }
    }
    return parsed.toString();
  }
  throw new HuaweiApiError(502, 'UPSTREAM_ERROR', '未知的网络请求类型。');
}

/**
 * Quotes unquoted integer literals with >= 16 digits outside JSON strings before
 * JSON.parse so 64-bit Huawei IDs (e.g. 9007199254740993) never lose IEEE-754 precision.
 */
function parseJsonPreservingBigIntIds(rawText) {
  const s = String(rawText ?? '');
  let out = '';
  let i = 0;
  let inStr = false;
  let escaped = false;
  const len = s.length;
  while (i < len) {
    const ch = s[i];
    if (inStr) {
      out += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inStr = false;
      }
      i++;
      continue;
    }
    if (ch === '"') {
      inStr = true;
      out += ch;
      i++;
      continue;
    }
    if (ch === '-' || (ch >= '0' && ch <= '9')) {
      const start = i;
      if (ch === '-') i++;
      const digitsStart = i;
      while (i < len && s[i] >= '0' && s[i] <= '9') i++;
      const digitCount = i - digitsStart;
      const isFloat = i < len && (s[i] === '.' || s[i] === 'e' || s[i] === 'E');
      if (!isFloat && digitCount >= 16) {
        out += `"${s.slice(start, i)}"`;
      } else {
        out += s.slice(start, i);
      }
      continue;
    }
    out += ch;
    i++;
  }
  return JSON.parse(out);
}

/**
 * Decodes the unverified middle JSON claims segment of a strict 3-segment JWT.
 */
export function decodeJwtClaims(jwtToken) {
  const token = String(jwtToken ?? '').trim();
  const parts = token.split('.');
  if (parts.length !== 3 || parts.some((p) => !p || !JWT_SEGMENT_RE.test(p))) {
    throw new Error('invalid 3-segment jwt format');
  }
  const payloadBytes = base64ToBytes(parts[1], { urlSafe: true });
  const parsed = parseJsonPreservingBigIntIds(bytesToUtf8(payloadBytes));
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('invalid jwt payload');
  }
  return {
    userId: flexIdToString(parsed.userId).trim(),
    userName: typeof parsed.userName === 'string' ? parsed.userName : '',
    siteId: flexIdToString(parsed.siteId).trim(),
  };
}

// --- Strict ASN.1 DER CMS SignedData validator for .p7b provisioning profiles ---

function readDerTlv(bytes, offset, end) {
  if (offset >= end) return null;
  const tagByte = bytes[offset];
  const tagNum = tagByte & 0x1f;
  // High-tag-number form (>= 31) is not valid in CMS SignedData structures we inspect.
  if (tagNum === 0x1f) return null;
  const tagClass = (tagByte >> 6) & 0x03;
  const constructed = (tagByte & 0x20) !== 0;

  let pos = offset + 1;
  if (pos >= end) return null;
  const lenFirst = bytes[pos++];
  let length = 0;
  if ((lenFirst & 0x80) === 0) {
    length = lenFirst;
  } else {
    const numOctets = lenFirst & 0x7f;
    // Reject indefinite length (0) and > 4-byte lengths.
    if (numOctets === 0 || numOctets > 4 || pos + numOctets > end) return null;
    // Strict DER: leading length octet must not be 0x00.
    if (bytes[pos] === 0x00) return null;
    for (let i = 0; i < numOctets; i++) {
      length = length * 256 + bytes[pos++];
    }
    // Strict DER: multi-byte length must be >= 128.
    if (length < 128) return null;
  }
  if (pos + length > end) return null;
  return {
    tagByte,
    tagClass,
    tagNum,
    constructed,
    contentStart: pos,
    contentEnd: pos + length,
    contentLen: length,
    nextOffset: pos + length,
  };
}

function decodeDerOid(bytes, start, end) {
  if (start >= end) return null;
  const firstByte = bytes[start];
  const arcs = [];
  if (firstByte < 40) {
    arcs.push(0, firstByte);
  } else if (firstByte < 80) {
    arcs.push(1, firstByte - 40);
  } else {
    arcs.push(2, firstByte - 80);
  }
  let pos = start + 1;
  while (pos < end) {
    if (bytes[pos] === 0x80) {
      // Non-minimal base-128 encoding forbidden in DER.
      return null;
    }
    let val = 0;
    let count = 0;
    while (true) {
      if (pos >= end) return null;
      const b = bytes[pos++];
      count++;
      if (count > 7) return null;
      val = val * 128 + (b & 0x7f);
      if ((b & 0x80) === 0) break;
    }
    arcs.push(val);
  }
  return arcs;
}

function oidEquals(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function decodeDerPositiveInt(bytes, start, end) {
  const len = end - start;
  if (len <= 0 || len > 4) return null;
  const b0 = bytes[start];
  if (len > 1) {
    const b1 = bytes[start + 1];
    if (b0 === 0x00 && (b1 & 0x80) === 0) return null;
    if (b0 === 0xff && (b1 & 0x80) !== 0) return null;
  }
  // Reject negative integers (high bit set).
  if ((b0 & 0x80) !== 0) return null;
  let val = 0;
  for (let i = start; i < end; i++) {
    val = val * 256 + bytes[i];
  }
  return val;
}

function isAllWhitespace(bytes) {
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    if (b !== 0x20 && b !== 0x09 && b !== 0x0a && b !== 0x0d && b !== 0x0b && b !== 0x0c) {
      return false;
    }
  }
  return true;
}

/**
 * Structurally validates downloaded .p7b bytes as a DER CMS SignedData SEQUENCE
 * (>= 64 bytes, 0x30, OID 1.2.840.113549.1.7.2, encapContentInfo 1.2.840.113549.1.7.1,
 * non-empty digestAlgorithms & signerInfos, zero trailing garbage).
 */
export function validateProfileP7B(rawInput) {
  const raw = rawInput instanceof Uint8Array ? rawInput : new Uint8Array(rawInput || 0);
  if (raw.length === 0 || isAllWhitespace(raw)) {
    throw new HuaweiApiError(502, 'PROVISION_DOWNLOAD_EMPTY', '下载到的调试 Profile (.p7b) 为空，请重试。');
  }
  const failInvalid = () => {
    throw new HuaweiApiError(
      502,
      'PROFILE_INVALID',
      '下载到的调试 Profile (.p7b) 格式异常（非有效 DER CMS 结构），请重试。'
    );
  };

  if (raw.length < MIN_PROFILE_P7B_BYTES || raw[0] !== 0x30) {
    failInvalid();
  }

  // ContentInfo ::= SEQUENCE { contentType OID, content [0] EXPLICIT SignedData }
  const top = readDerTlv(raw, 0, raw.length);
  if (!top || top.tagByte !== 0x30 || top.contentLen === 0 || top.nextOffset !== raw.length) {
    failInvalid();
  }

  const contentType = readDerTlv(raw, top.contentStart, top.contentEnd);
  if (!contentType || contentType.tagByte !== 0x06) failInvalid();
  const topOid = decodeDerOid(raw, contentType.contentStart, contentType.contentEnd);
  if (!oidEquals(topOid, OID_CMS_SIGNED_DATA)) failInvalid();

  const explicitContent = readDerTlv(raw, contentType.nextOffset, top.contentEnd);
  if (
    !explicitContent ||
    explicitContent.tagByte !== 0xa0 ||
    explicitContent.contentLen === 0 ||
    explicitContent.nextOffset !== top.contentEnd
  ) {
    failInvalid();
  }

  // SignedData ::= SEQUENCE { version, digestAlgorithms, encapContentInfo, [0] certs, [1] crls, signerInfos }
  const signedData = readDerTlv(raw, explicitContent.contentStart, explicitContent.contentEnd);
  if (
    !signedData ||
    signedData.tagByte !== 0x30 ||
    signedData.contentLen === 0 ||
    signedData.nextOffset !== explicitContent.contentEnd
  ) {
    failInvalid();
  }

  const verTlv = readDerTlv(raw, signedData.contentStart, signedData.contentEnd);
  if (!verTlv || verTlv.tagByte !== 0x02) failInvalid();
  const version = decodeDerPositiveInt(raw, verTlv.contentStart, verTlv.contentEnd);
  if (version === null || version < 1) failInvalid();

  // digestAlgorithms SET OF AlgorithmIdentifier (non-empty)
  const digestAlgs = readDerTlv(raw, verTlv.nextOffset, signedData.contentEnd);
  if (!digestAlgs || digestAlgs.tagByte !== 0x31 || digestAlgs.contentLen === 0) failInvalid();
  let algCount = 0;
  let algPos = digestAlgs.contentStart;
  while (algPos < digestAlgs.contentEnd) {
    const algSeq = readDerTlv(raw, algPos, digestAlgs.contentEnd);
    if (!algSeq || algSeq.tagByte !== 0x30 || algSeq.contentLen === 0) failInvalid();
    const algOidTlv = readDerTlv(raw, algSeq.contentStart, algSeq.contentEnd);
    if (!algOidTlv || algOidTlv.tagByte !== 0x06) failInvalid();
    const algOid = decodeDerOid(raw, algOidTlv.contentStart, algOidTlv.contentEnd);
    if (!algOid || algOid.length < 2) failInvalid();
    if (algOidTlv.nextOffset < algSeq.contentEnd) {
      const paramTlv = readDerTlv(raw, algOidTlv.nextOffset, algSeq.contentEnd);
      if (!paramTlv || paramTlv.nextOffset !== algSeq.contentEnd) failInvalid();
    }
    algCount++;
    algPos = algSeq.nextOffset;
  }
  if (algCount === 0) failInvalid();

  // encapContentInfo SEQUENCE { eContentType OID (id-data), eContent [0] EXPLICIT OCTET STRING }
  const encap = readDerTlv(raw, digestAlgs.nextOffset, signedData.contentEnd);
  if (!encap || encap.tagByte !== 0x30 || encap.contentLen === 0) failInvalid();
  const encapOidTlv = readDerTlv(raw, encap.contentStart, encap.contentEnd);
  if (!encapOidTlv || encapOidTlv.tagByte !== 0x06) failInvalid();
  const encapOid = decodeDerOid(raw, encapOidTlv.contentStart, encapOidTlv.contentEnd);
  if (!oidEquals(encapOid, OID_CMS_DATA)) failInvalid();
  const encapExplicit = readDerTlv(raw, encapOidTlv.nextOffset, encap.contentEnd);
  if (
    !encapExplicit ||
    encapExplicit.tagByte !== 0xa0 ||
    encapExplicit.contentLen === 0 ||
    encapExplicit.nextOffset !== encap.contentEnd
  ) {
    failInvalid();
  }
  const payloadOctet = readDerTlv(raw, encapExplicit.contentStart, encapExplicit.contentEnd);
  if (
    !payloadOctet ||
    payloadOctet.tagByte !== 0x04 ||
    payloadOctet.contentLen === 0 ||
    payloadOctet.nextOffset !== encapExplicit.contentEnd
  ) {
    failInvalid();
  }

  // Optional [0] certificates / [1] crls, followed by final non-empty SET signerInfos
  let remPos = encap.nextOffset;
  if (remPos >= signedData.contentEnd) failInvalid();
  let lastElem = null;
  while (remPos < signedData.contentEnd) {
    const elem = readDerTlv(raw, remPos, signedData.contentEnd);
    if (!elem) failInvalid();
    if (elem.nextOffset < signedData.contentEnd) {
      if (elem.tagClass !== 2 || (elem.tagNum !== 0 && elem.tagNum !== 1) || !elem.constructed) {
        failInvalid();
      }
    }
    lastElem = elem;
    remPos = elem.nextOffset;
  }
  if (!lastElem || lastElem.tagByte !== 0x31 || lastElem.contentLen === 0) failInvalid();

  let signerCount = 0;
  let siPos = lastElem.contentStart;
  while (siPos < lastElem.contentEnd) {
    const signerInfo = readDerTlv(raw, siPos, lastElem.contentEnd);
    if (!signerInfo || signerInfo.tagByte !== 0x30 || signerInfo.contentLen === 0) failInvalid();
    const siVerTlv = readDerTlv(raw, signerInfo.contentStart, signerInfo.contentEnd);
    if (!siVerTlv || siVerTlv.tagByte !== 0x02) failInvalid();
    const siVer = decodeDerPositiveInt(raw, siVerTlv.contentStart, siVerTlv.contentEnd);
    if (siVer === null || siVer < 1 || siVerTlv.nextOffset >= signerInfo.contentEnd) {
      failInvalid();
    }
    let fieldPos = siVerTlv.nextOffset;
    while (fieldPos < signerInfo.contentEnd) {
      const field = readDerTlv(raw, fieldPos, signerInfo.contentEnd);
      if (!field) failInvalid();
      fieldPos = field.nextOffset;
    }
    signerCount++;
    siPos = signerInfo.nextOffset;
  }
  if (signerCount === 0) failInvalid();
}

function normalizeCertPem(rawBytes) {
  const text = bytesToUtf8(rawBytes).trim();
  if (text.includes('-----BEGIN CERTIFICATE-----')) {
    return text + '\n';
  }
  const b64 = bytesToBase64(rawBytes);
  const lines = [];
  for (let i = 0; i < b64.length; i += 64) {
    lines.push(b64.slice(i, i + 64));
  }
  return `-----BEGIN CERTIFICATE-----\n${lines.join('\n')}\n-----END CERTIFICATE-----\n`;
}

function sanitizeDeviceName(raw, randomHexFn) {
  const s = String(raw ?? '').trim();
  let out = '';
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (/[a-zA-Z0-9_.\- ]/.test(ch)) {
      out += ch;
      if (out.length >= 32) break;
    }
  }
  out = out.trim();
  return out || `SBWeb_${randomHexFn(4)}`;
}

function sanitizeAcls(acls) {
  if (!Array.isArray(acls)) return [];
  const seen = new Set();
  const out = [];
  for (const item of acls) {
    const s = String(item ?? '').trim();
    if (!s || s.length > 128 || seen.has(s)) continue;
    seen.add(s);
    out.push(s);
  }
  return out;
}

function parseAgcEnvelope(rawBytes) {
  const text = bytesToUtf8(rawBytes);
  let obj;
  try {
    obj = parseJsonPreservingBigIntIds(text);
  } catch {
    return { ok: false, obj: null, hasCode: false, code: 0 };
  }
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
    return { ok: false, obj: null, hasCode: false, code: 0 };
  }
  if (obj.ret && typeof obj.ret === 'object' && obj.ret.code !== undefined && obj.ret.code !== null) {
    const parsed = parseFlexInt(obj.ret.code);
    if (!parsed.ok) {
      return { ok: false, obj: null, hasCode: false, code: 0 };
    }
    return { ok: true, obj, hasCode: true, code: parsed.value };
  }
  if (obj.code !== undefined && obj.code !== null) {
    const parsed = parseFlexInt(obj.code);
    if (!parsed.ok) {
      return { ok: false, obj: null, hasCode: false, code: 0 };
    }
    return { ok: true, obj, hasCode: true, code: parsed.value };
  }
  return { ok: true, obj, hasCode: false, code: 0 };
}

function resolveCertNotBeforeMs(item) {
  if (!item || typeof item !== 'object') return null;
  for (const key of ['notBefore', 'createTime', 'startTime', 'issueTime', 'certCreateTime', 'certStartTime']) {
    if (item[key] !== undefined && item[key] !== null) {
      const ms = parseFlexTimeMs(item[key]);
      if (ms !== null) return ms;
    }
  }
  return null;
}

/**
 * Dynamically derives the near-expiry reissue deletion window from the certificate's
 * actual lifespan rather than assuming 14-day/3-day lifespans for verified accounts:
 * - Missing/invalid notAfter -> 0 (fail closed; never delete unknown-expiry certs).
 * - Short-term certs (lifespan <= 21d) -> <= 3d (capped to half lifespan for tiny lifespans).
 * - Long-term certs (lifespan > 21d, e.g. 180d/365d verified) -> up to 14d (15% of lifespan,
 *   clamped to [3d, 14d]).
 * - When notBefore is unavailable from AGC/caller -> conservative 3d fallback.
 */
export function computeCertNearExpiryWindowMs({ notBefore = null, notAfter = null } = {}) {
  if (!Number.isFinite(notAfter) || notAfter <= 0) {
    return 0;
  }
  if (Number.isFinite(notBefore) && notBefore > 0 && notAfter > notBefore) {
    const lifespanMs = notAfter - notBefore;
    if (lifespanMs <= SHORT_TERM_CERT_MAX_LIFESPAN_MS) {
      return Math.min(SHORT_TERM_NEAR_EXPIRY_WINDOW_MS, Math.floor(lifespanMs / 2));
    }
    return Math.min(
      LONG_TERM_NEAR_EXPIRY_MAX_WINDOW_MS,
      Math.max(SHORT_TERM_NEAR_EXPIRY_WINDOW_MS, Math.floor(lifespanMs * 0.15))
    );
  }
  return SHORT_TERM_NEAR_EXPIRY_WINDOW_MS;
}

function toCertCandidate(item, nowMs) {
  const parsedTimes = [];
  let hasUnparseableExpiry = false;
  for (const key of ['notAfter', 'expireTime', 'certExpireTime', 'endTime', 'validTime']) {
    if (item && item[key] !== undefined && item[key] !== null) {
      const ms = parseFlexTimeMs(item[key]);
      if (ms === null) {
        hasUnparseableExpiry = true;
      } else {
        parsedTimes.push(ms);
      }
    }
  }
  const notBefore = resolveCertNotBeforeMs(item);
  const statusExpired = flexIdToString(item?.status).trim().toLowerCase() === 'expired';
  const flagSaysExpired = item?.expired === true || statusExpired;
  const flagSaysNotExpired = item?.expired === false;
  let notAfter = null;
  let expired = null;
  let metadataConflict = false;
  if (hasUnparseableExpiry) {
    metadataConflict = true;
  }
  if (parsedTimes.length > 1) {
    const minMs = Math.min(...parsedTimes);
    const maxMs = Math.max(...parsedTimes);
    if (maxMs !== minMs) {
      metadataConflict = true;
    }
  }
  if (!metadataConflict && parsedTimes.length > 0) {
    notAfter = parsedTimes[0];
    const timeExpired = notAfter <= nowMs;
    if ((!timeExpired && flagSaysExpired) || (timeExpired && flagSaysNotExpired)) {
      metadataConflict = true;
      expired = false;
    } else {
      expired = timeExpired;
    }
  } else if (metadataConflict) {
    notAfter = parsedTimes.length > 0 ? parsedTimes[0] : null;
    expired = false;
  } else if (typeof item?.expired === 'boolean') {
    expired = item.expired;
  } else if (statusExpired) {
    expired = true;
  }
  const cand = {
    id: flexIdToString(item?.id).trim(),
    certName: typeof item?.certName === 'string' ? item.certName.trim() : '',
    certObjectId: typeof item?.certObjectId === 'string' ? item.certObjectId.trim() : '',
    notAfter,
    expired,
    metadataConflict,
  };
  if (notBefore !== null) {
    cand.notBefore = notBefore;
  }
  return cand;
}

function extractProfileId(idVal, profileIdVal) {
  const idStr = flexIdToString(idVal).trim();
  const profStr = flexIdToString(profileIdVal).trim();
  if (idStr && profStr && idStr !== profStr) {
    return '';
  }
  const chosen = idStr || profStr;
  return isValidAgcIdentifier(chosen) ? chosen : '';
}

/**
 * Validates required identifiers and local ownership proof fields BEFORE any AGC call.
 */
export function validateDeleteCertRequest(req) {
  const accessToken = String(req?.accessToken ?? '').trim();
  const userId = String(req?.userId ?? '');
  const teamId = String(req?.teamId ?? '');
  const certId = String(req?.certId ?? '');

  if (!isSafeTokenHeader(accessToken) || !isValidAgcIdentifier(userId)) {
    throw new HuaweiApiError(400, 'INVALID_REQUEST', '无效的 accessToken 或 userId');
  }
  if (!isValidAgcIdentifier(teamId)) {
    throw new HuaweiApiError(400, 'INVALID_TEAM_ID', '无效的 teamId');
  }
  if (!isValidAgcIdentifier(certId)) {
    throw new HuaweiApiError(400, 'INVALID_CERT_ID', '无效的 certId');
  }
  const expectedObjId = String(req?.expectedCertObjectId ?? '').trim();
  if (!expectedObjId || !isSafeTokenHeader(expectedObjId)) {
    throw new HuaweiApiError(
      403,
      'CERT_OWNERSHIP_MISMATCH',
      '缺少有效的本地证书所有权校验标识 (expectedCertObjectId)，已拒绝删除远端证书。'
    );
  }
  const rawExpectedName = String(req?.expectedCertName ?? '');
  if (rawExpectedName !== '' && !isSafeTokenHeader(rawExpectedName.trim())) {
    throw new HuaweiApiError(
      403,
      'CERT_OWNERSHIP_MISMATCH',
      '本地证书名称校验标识 (expectedCertName) 格式无效，已拒绝删除远端证书。'
    );
  }
}

function normalizeHeadersObject(rawHeaders) {
  const out = {};
  if (!rawHeaders || typeof rawHeaders !== 'object') return out;
  for (const [k, v] of Object.entries(rawHeaders)) {
    if (typeof k === 'string' && v !== undefined && v !== null) {
      out[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : String(v);
    }
  }
  return out;
}

/**
 * Creates generic Route-B HTTP relay and OAuth callback bridge adapters talking to:
 * - POST /api/net/http/fetch
 * - POST /api/net/callback/register
 * - GET  /api/net/callback/poll?state=...
 */
export function createGenericHttpAndCallbackAdapters({
  fetchFn = globalThis.fetch?.bind(globalThis),
  baseUrl = '',
  getSessionToken = () => '',
} = {}) {
  if (typeof fetchFn !== 'function') {
    throw new HuaweiApiError(500, 'FETCH_UNAVAILABLE', '缺少可用的 fetch 实现。');
  }
  const cleanBase = String(baseUrl || '').replace(/\/+$/, '');

  function resolveToken(explicitToken) {
    const tok = String(explicitToken || '').trim();
    if (tok) return tok;
    return typeof getSessionToken === 'function' ? String(getSessionToken() || '').trim() : '';
  }

  async function postOrGetJson(path, { method = 'GET', body = null, signal, sessionToken } = {}) {
    throwIfAborted(signal);
    const headers = { Accept: 'application/json' };
    const tok = resolveToken(sessionToken);
    if (tok) {
      headers['X-SB-Session'] = tok;
    }
    const init = { method, headers, cache: 'no-store', redirect: 'manual' };
    if (signal) init.signal = signal;
    if (body !== null && method !== 'GET') {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
    const res = await fetchFn(`${cleanBase}${path}`, init);
    const text = await res.text();
    let data = {};
    if (text) {
      try {
        data = JSON.parse(text);
      } catch {
        data = {};
      }
    }
    if (!res.ok) {
      const code = typeof data.code === 'string' && data.code ? data.code : 'RELAY_HTTP_ERROR';
      const msg =
        typeof data.error === 'string' && data.error
          ? data.error
          : typeof data.message === 'string' && data.message
            ? data.message
            : `网络桥接请求失败 (HTTP ${res.status})。`;
      throw new HuaweiApiError(res.status, code, msg, data.details && typeof data.details === 'object' ? data.details : null);
    }
    return data;
  }

  async function doRelayFetch(opts, explicitSessionToken = '') {
    const {
      method = 'GET',
      url,
      headers = {},
      bodyBase64 = '',
      timeoutMs = DEFAULT_TIMEOUT_MS,
      signal,
      sessionToken,
    } = opts || {};
    const validatedUrl = validateDownloadUrl(url);
    const data = await postOrGetJson('/api/net/http/fetch', {
      method: 'POST',
      body: {
        method,
        url: validatedUrl,
        headers,
        bodyBase64: bodyBase64 || '',
        timeoutMs,
      },
      signal,
      sessionToken: explicitSessionToken || sessionToken,
    });
    if (typeof data.status !== 'number') {
      const code = typeof data.code === 'string' && data.code ? data.code : 'RELAY_NETWORK_ERROR';
      throw new HuaweiApiError(502, code, '网络中继请求失败，请检查网络连接。');
    }
    return {
      ok: data.ok !== false && data.status >= 200 && data.status < 300,
      status: data.status,
      headers: normalizeHeadersObject(data.headers),
      bodyBase64: typeof data.bodyBase64 === 'string' ? data.bodyBase64 : '',
    };
  }

  async function doCallbackRegister(opts, explicitSessionToken = '') {
    const { state, signal, sessionToken } = opts || {};
    const data = await postOrGetJson('/api/net/callback/register', {
      method: 'POST',
      body: { state },
      signal,
      sessionToken: explicitSessionToken || sessionToken,
    });
    return {
      ok: data.ok !== false,
      callbackPath: typeof data.callbackPath === 'string' && data.callbackPath ? data.callbackPath : '/callback',
    };
  }

  async function doCallbackPoll(opts, explicitSessionToken = '') {
    const { state, signal, sessionToken } = opts || {};
    const data = await postOrGetJson(`/api/net/callback/poll?state=${encodeURIComponent(String(state || ''))}`, {
      method: 'GET',
      signal,
      sessionToken: explicitSessionToken || sessionToken,
    });
    const status = data.status === 'completed' || data.status === 'expired' ? data.status : 'pending';
    const out = { status };
    if (data.params && typeof data.params === 'object' && !Array.isArray(data.params)) {
      const params = {};
      for (const [k, v] of Object.entries(data.params)) {
        if (v !== undefined && v !== null) {
          params[k] = String(v);
        }
      }
      out.params = params;
    }
    return out;
  }

  const httpRelay = {
    fetch: (opts) => doRelayFetch(opts),
    [SESSION_CALL_SYM]: (opts, sessionToken) => doRelayFetch(opts, sessionToken),
  };

  const callbackBridge = {
    register: (opts) => doCallbackRegister(opts),
    poll: (opts) => doCallbackPoll(opts),
    [SESSION_CALL_SYM]: {
      register: (opts, sessionToken) => doCallbackRegister(opts, sessionToken),
      poll: (opts, sessionToken) => doCallbackPoll(opts, sessionToken),
    },
  };

  return { httpRelay, callbackBridge };
}

/**
 * Creates a clean-room Huawei DevEco OAuth + AGC provisioning client implementing
 * the exact state_machine.js transport contract over injected generic httpRelay & callbackBridge.
 */
export function createHuaweiAgcClient({
  httpRelay,
  callbackBridge,
  bridgePort = DEFAULT_BRIDGE_PORT,
  nowFn = () => Date.now(),
  randomBytesFn = defaultRandomBytes,
} = {}) {
  if (!httpRelay || typeof httpRelay.fetch !== 'function') {
    throw new HuaweiApiError(500, 'INVALID_RELAY', '缺少有效的 httpRelay.fetch 实现。');
  }
  if (
    !callbackBridge ||
    typeof callbackBridge.register !== 'function' ||
    typeof callbackBridge.poll !== 'function'
  ) {
    throw new HuaweiApiError(500, 'INVALID_CALLBACK_BRIDGE', '缺少有效的 callbackBridge 实现。');
  }
  if (!Number.isInteger(bridgePort) || bridgePort < 1 || bridgePort > 65535) {
    throw new HuaweiApiError(400, 'INVALID_PORT', '无效的本地回调端口 (bridgePort)。');
  }

  const pendingStates = new Map();
  const revokedStates = new Set();

  function randomHex(nBytes) {
    return bytesToHex(randomBytesFn(nBytes));
  }

  function rememberRevoked(stateId) {
    if (!stateId) return;
    revokedStates.add(stateId);
    if (revokedStates.size > MAX_REVOKED_STATES) {
      const oldest = revokedStates.values().next().value;
      revokedStates.delete(oldest);
    }
  }

  function prunePendingStates(now) {
    for (const [id, entry] of pendingStates.entries()) {
      if (now > entry.expiresAt) {
        pendingStates.delete(id);
      }
    }
    if (pendingStates.size > MAX_PENDING_STATES) {
      pendingStates.clear();
    }
  }

  async function callCallbackRegister(state, { signal, sessionToken } = {}) {
    if (callbackBridge[SESSION_CALL_SYM]?.register) {
      return callbackBridge[SESSION_CALL_SYM].register({ state, signal }, sessionToken);
    }
    return callbackBridge.register({ state, signal });
  }

  async function callCallbackPoll(state, { signal, sessionToken } = {}) {
    if (callbackBridge[SESSION_CALL_SYM]?.poll) {
      return callbackBridge[SESSION_CALL_SYM].poll({ state, signal }, sessionToken);
    }
    return callbackBridge.poll({ state, signal });
  }

  async function relayRequest(
    kind,
    {
      method = 'GET',
      url,
      headers = {},
      bodyBytes = null,
      timeoutMs = DEFAULT_TIMEOUT_MS,
      maxResponseBytes = MAX_AGC_BODY_BYTES,
      expectedRegion = '',
      signal,
      sessionToken = '',
      networkErrCode = 'UPSTREAM_ERROR',
      networkErrMsg = '连接华为服务失败，请检查网络后重试。',
    }
  ) {
    throwIfAborted(signal);
    const validatedUrl = validateRelayUrl(url, kind, { expectedRegion });
    const reqOpts = {
      method,
      url: validatedUrl,
      headers,
      bodyBase64: bodyBytes && bodyBytes.length > 0 ? bytesToBase64(bodyBytes) : '',
      timeoutMs,
      signal,
    };

    let resp;
    try {
      resp =
        typeof httpRelay[SESSION_CALL_SYM] === 'function'
          ? await httpRelay[SESSION_CALL_SYM](reqOpts, sessionToken)
          : await httpRelay.fetch(reqOpts);
    } catch (err) {
      if (isAbortError(err, signal)) throw err;
      if (err instanceof HuaweiApiError) throw err;
      throw new HuaweiApiError(502, networkErrCode, networkErrMsg);
    }

    throwIfAborted(signal);
    if (!resp || typeof resp.status !== 'number') {
      throw new HuaweiApiError(502, networkErrCode, networkErrMsg);
    }

    let rawBytes = new Uint8Array(0);
    if (typeof resp.bodyBase64 === 'string' && resp.bodyBase64.length > 0) {
      try {
        rawBytes = base64ToBytes(resp.bodyBase64);
      } catch {
        throw new HuaweiApiError(502, networkErrCode, '读取华为服务响应失败。');
      }
    }
    if (rawBytes.length > maxResponseBytes) {
      throw new HuaweiApiError(502, networkErrCode, '华为服务响应体超出安全大小限制。');
    }
    return {
      status: resp.status,
      headers: normalizeHeadersObject(resp.headers),
      body: rawBytes,
    };
  }

  // --- Huawei DevEco Authrouter Helpers ---

  async function exchangeTempToken(tempToken, site, siteId, region, { signal, sessionToken } = {}) {
    const cleanToken = String(tempToken ?? '').trim();
    if (!cleanToken) {
      throw new HuaweiApiError(400, 'INVALID_TEMP_TOKEN', '回调缺少 tempToken');
    }
    const base = authBaseUrlForRegion(region);
    const params = new URLSearchParams();
    params.set('tempToken', cleanToken);
    params.set('site', siteCountry(site, siteId));
    params.set('version', LOGIN_PROTOCOL_VERSION);
    params.set('appid', APP_ID);

    const resp = await relayRequest('auth', {
      method: 'GET',
      url: `${base}${PATH_TEMP_TOKEN_CHECK}?${params.toString()}`,
      headers: {
        'User-Agent': DEVECO_USER_AGENT,
        'Accept-Language': DEVECO_ACCEPT_LANGUAGE,
      },
      timeoutMs: DEFAULT_TIMEOUT_MS,
      maxResponseBytes: MAX_AUTH_BODY_BYTES,
      expectedRegion: region,
      signal,
      sessionToken,
      networkErrCode: 'UPSTREAM_ERROR',
      networkErrMsg: '连接华为授权服务失败，请检查网络后重试。',
    });

    if (resp.status >= 300 && resp.status < 400) {
      throw new HuaweiApiError(502, 'UPSTREAM_REDIRECT_BLOCKED', '华为授权接口返回了非预期重定向，已中止请求。');
    }
    if (resp.status !== 200) {
      throw new HuaweiApiError(
        502,
        'TEMP_TOKEN_EXCHANGE_FAILED',
        `华为临时令牌换取失败 (HTTP ${resp.status})，请重新登录。`
      );
    }

    let raw = bytesToUtf8(resp.body).trim();
    if (raw.startsWith('{')) {
      let wrapped;
      try {
        wrapped = JSON.parse(raw);
      } catch {
        throw new HuaweiApiError(502, 'TEMP_TOKEN_EXCHANGE_FAILED', '华为临时令牌换取未返回有效 JWT。');
      }
      if (wrapped && typeof wrapped.jwtToken === 'string' && wrapped.jwtToken.trim()) {
        raw = wrapped.jwtToken.trim();
      } else {
        throw new HuaweiApiError(502, 'TEMP_TOKEN_EXCHANGE_FAILED', '华为临时令牌换取未返回有效 JWT。');
      }
    }

    try {
      decodeJwtClaims(raw);
    } catch {
      throw new HuaweiApiError(502, 'TEMP_TOKEN_EXCHANGE_FAILED', '华为返回了格式异常的 JWT 令牌。');
    }
    return raw;
  }

  async function checkJwToken(jwtToken, { site = '', siteId = '', region = '', refresh = false, signal, sessionToken = '' } = {}) {
    const cleanJwt = String(jwtToken ?? '').trim();
    if (!cleanJwt) {
      throw new HuaweiApiError(400, 'MISSING_JWT', '缺少 jwtToken');
    }
    if (!isSafeTokenHeader(cleanJwt)) {
      throw new HuaweiApiError(400, 'INVALID_REQUEST', '无效的 jwtToken');
    }

    let claims = null;
    try {
      claims = decodeJwtClaims(cleanJwt);
    } catch {
      claims = null;
    }

    const cleanRegion = String(region ?? '').trim();
    const cleanSite = String(site ?? '').trim();
    const cleanSiteId = String(siteId ?? '').trim();

    let pinnedRegion = '';
    if (cleanRegion !== '') {
      pinnedRegion = resolveRegion(cleanRegion, cleanSiteId);
      if (cleanSite !== '') {
        const siteRegion = normalizeSiteStrict(cleanSite) === 'global' ? 'GLOBAL' : 'CN';
        if (siteRegion !== pinnedRegion) {
          throw new HuaweiApiError(400, 'INVALID_REGION', '华为账号区域 (region) 与站点 (site) 不一致，已拒绝跨区请求。');
        }
      }
    } else if (cleanSite !== '') {
      const siteRegion = normalizeSiteStrict(cleanSite) === 'global' ? 'GLOBAL' : 'CN';
      pinnedRegion = cleanSiteId ? resolveRegion(siteRegion, cleanSiteId) : siteRegion;
    } else if (cleanSiteId !== '') {
      pinnedRegion = regionFromSiteId(cleanSiteId);
    } else if (claims?.siteId) {
      pinnedRegion = regionFromSiteId(claims.siteId);
    } else {
      pinnedRegion = 'CN';
    }

    const base = authBaseUrlForRegion(pinnedRegion);
    const resp = await relayRequest('auth', {
      method: 'GET',
      url: `${base}${PATH_JW_TOKEN_CHECK}`,
      headers: {
        jwtToken: cleanJwt,
        refresh: refresh ? 'true' : 'false',
        'User-Agent': DEVECO_USER_AGENT,
        'Accept-Language': DEVECO_ACCEPT_LANGUAGE,
      },
      timeoutMs: DEFAULT_TIMEOUT_MS,
      maxResponseBytes: MAX_AUTH_BODY_BYTES,
      expectedRegion: pinnedRegion,
      signal,
      sessionToken,
      networkErrCode: 'UPSTREAM_ERROR',
      networkErrMsg: '连接华为令牌服务失败，请检查网络。',
    });

    if (resp.status >= 300 && resp.status < 400) {
      throw new HuaweiApiError(502, 'UPSTREAM_REDIRECT_BLOCKED', '华为令牌接口返回了非预期重定向，已中止请求。');
    }
    if (resp.status === 401) {
      throw new HuaweiApiError(401, 'TOKEN_EXPIRED', '华为登录会话已失效，请重新登录。');
    }
    if (resp.status !== 200) {
      throw new HuaweiApiError(502, 'JWT_CHECK_FAILED', `华为令牌校验失败 (HTTP ${resp.status})`);
    }

    let parsed;
    try {
      parsed = parseJsonPreservingBigIntIds(bytesToUtf8(resp.body));
    } catch {
      throw new HuaweiApiError(502, 'JWT_CHECK_FAILED', '无法解析华为令牌响应。');
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new HuaweiApiError(502, 'JWT_CHECK_FAILED', '无法解析华为令牌响应。');
    }

    const codeInfo = parseFlexInt(parsed.code);
    if ((codeInfo.ok && codeInfo.value === ERR_CODE_TOKEN_INVALID) || parsed.status !== true) {
      throw new HuaweiApiError(401, 'TOKEN_EXPIRED', '华为登录会话已过期，请重新登录。');
    }

    const userInfo = parsed.userInfo && typeof parsed.userInfo === 'object' ? parsed.userInfo : {};
    const accessToken = typeof userInfo.accessToken === 'string' ? userInfo.accessToken.trim() : '';
    if (!accessToken) {
      throw new HuaweiApiError(502, 'JWT_CHECK_FAILED', '华为令牌响应未包含 accessToken。');
    }

    const userId = (claims?.userId || flexIdToString(userInfo.userId)).trim();
    if (!userId) {
      throw new HuaweiApiError(502, 'JWT_DECODE_FAILED', '无法从华为 JWT 中解析 userId。');
    }

    const resolvedSiteId = cleanSiteId || claims?.siteId || defaultSiteId(pinnedRegion);
    let resolvedRegion = pinnedRegion;
    try {
      resolvedRegion = regionFromSiteId(resolvedSiteId);
    } catch {
      resolvedRegion = pinnedRegion;
    }

    return {
      jwtToken: cleanJwt,
      accessToken,
      refreshToken: typeof userInfo.refreshToken === 'string' ? userInfo.refreshToken : '',
      userId,
      userName: claims?.userName || '',
      siteId: resolvedSiteId,
      region: resolvedRegion,
      nationalCode: typeof userInfo.nationalCode === 'string' ? userInfo.nationalCode.trim() : '',
      realName: typeof userInfo.realName === 'boolean' ? userInfo.realName : null,
    };
  }

  /**
   * Submits Huawei's 14-day unverified developer agreement on the strictly pinned authrouter host.
   * Sends ONLY accessToken (never oauth2Token/teamId/uid/jwtToken), blocks redirects,
   * and requires an explicit structured JSON success indicator.
   */
  async function acceptUnverifiedAgreement(accessToken, region, { signal, sessionToken = '' } = {}) {
    const tok = String(accessToken ?? '').trim();
    if (!tok || !isSafeTokenHeader(tok)) {
      throw new HuaweiApiError(400, 'INVALID_REQUEST', '缺少 accessToken');
    }
    const canonRegion = validateRegion(region);
    const base = authBaseUrlForRegion(canonRegion);

    const resp = await relayRequest('auth', {
      method: 'POST',
      url: `${base}${PATH_UNREALNAME_AGREEMENT}`,
      headers: {
        accessToken: tok,
        'Content-Type': 'application/x-www-form-urlencoded',
        'User-Agent': DEVECO_USER_AGENT,
        'Accept-Language': DEVECO_ACCEPT_LANGUAGE,
      },
      bodyBytes: null,
      timeoutMs: DEFAULT_TIMEOUT_MS,
      maxResponseBytes: 64 * 1024,
      expectedRegion: canonRegion,
      signal,
      sessionToken,
      networkErrCode: 'AGREEMENT_FAILED',
      networkErrMsg: '连接华为未实名开发协议服务失败，请检查网络后重试。',
    });

    if (resp.status >= 300 && resp.status < 400) {
      throw new HuaweiApiError(502, 'UPSTREAM_REDIRECT_BLOCKED', '华为未实名开发协议接口返回了非预期重定向，已中止请求。');
    }
    if (resp.status === 401) {
      throw new HuaweiApiError(401, 'TOKEN_EXPIRED', '华为 accessToken 已失效，请刷新令牌。');
    }
    if (resp.status < 200 || resp.status >= 300) {
      throw new HuaweiApiError(502, 'AGREEMENT_FAILED', `提交华为未实名开发协议失败 (HTTP ${resp.status})。`);
    }

    const trimmed = bytesToUtf8(resp.body).trim();
    if (!trimmed || !trimmed.startsWith('{')) {
      throw new HuaweiApiError(502, 'AGREEMENT_FAILED', '华为未实名开发协议响应为空或非有效 JSON。');
    }
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      throw new HuaweiApiError(502, 'AGREEMENT_FAILED', '无法解析华为未实名开发协议响应。');
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new HuaweiApiError(502, 'AGREEMENT_FAILED', '无法解析华为未实名开发协议响应。');
    }

    const hasRetCode = Boolean(parsed.ret && typeof parsed.ret === 'object' && parsed.ret.code !== undefined && parsed.ret.code !== null);
    const hasTopCode = parsed.code !== undefined && parsed.code !== null;
    const retCode = hasRetCode ? parseFlexInt(parsed.ret.code) : { ok: false, value: 0 };
    const topCode = hasTopCode ? parseFlexInt(parsed.code) : { ok: false, value: 0 };

    if ((hasRetCode && !retCode.ok) || (hasTopCode && !topCode.ok)) {
      throw new HuaweiApiError(502, 'AGREEMENT_FAILED', '无法解析华为未实名开发协议业务状态码。');
    }
    if ((retCode.ok && retCode.value === ERR_CODE_TOKEN_INVALID) || (topCode.ok && topCode.value === ERR_CODE_TOKEN_INVALID)) {
      throw new HuaweiApiError(401, 'TOKEN_EXPIRED', '华为 accessToken 已失效 (code=4000)，请刷新令牌。');
    }

    let explicitSuccess = false;
    if (hasRetCode) {
      if (retCode.value !== 0) {
        throw new HuaweiApiError(502, 'AGREEMENT_FAILED', `提交华为未实名开发协议失败 (业务错误码 ${retCode.value})。`);
      }
      explicitSuccess = true;
    }
    if (hasTopCode) {
      if (topCode.value !== 0) {
        throw new HuaweiApiError(502, 'AGREEMENT_FAILED', `提交华为未实名开发协议失败 (业务错误码 ${topCode.value})。`);
      }
      explicitSuccess = true;
    }
    if (parsed.status !== undefined && parsed.status !== null) {
      if (parsed.status !== true) {
        throw new HuaweiApiError(502, 'AGREEMENT_FAILED', '提交华为未实名开发协议未成功，请重试。');
      }
      explicitSuccess = true;
    }
    if (parsed.success !== undefined && parsed.success !== null) {
      if (parsed.success !== true) {
        throw new HuaweiApiError(502, 'AGREEMENT_FAILED', '提交华为未实名开发协议未成功，请重试。');
      }
      explicitSuccess = true;
    }
    if (!explicitSuccess) {
      throw new HuaweiApiError(502, 'AGREEMENT_FAILED', '华为未实名开发协议响应缺少明确的成功状态标识。');
    }
  }

  // --- Huawei AGC Cloud REST Helpers ---

  async function doAgcRequest(method, path, auth, { teamId = '', contentType = '', bodyBytes = null, timeoutMs = DEFAULT_TIMEOUT_MS, signal, sessionToken = '' } = {}) {
    const headers = {
      oauth2Token: auth.accessToken,
      uid: auth.userId,
      'User-Agent': DEVECO_USER_AGENT,
      'Accept-Language': DEVECO_ACCEPT_LANGUAGE,
    };
    if (teamId) headers.teamId = teamId;
    if (contentType) headers['Content-Type'] = contentType;

    const resp = await relayRequest('agc', {
      method,
      url: `${DEFAULT_CLOUD_BASE_URL}${path}`,
      headers,
      bodyBytes,
      timeoutMs,
      maxResponseBytes: MAX_AGC_BODY_BYTES,
      signal,
      sessionToken,
      networkErrCode: 'AGC_NETWORK_ERROR',
      networkErrMsg: '连接华为 AGC 接口失败，请检查网络连接。',
    });

    if (resp.status >= 300 && resp.status < 400) {
      throw new HuaweiApiError(502, 'AGC_REDIRECT_BLOCKED', '华为 AGC 接口返回了非预期重定向，已中止请求。');
    }
    if (resp.status === 401) {
      throw new HuaweiApiError(401, 'TOKEN_EXPIRED', '华为 accessToken 已失效，请刷新令牌。');
    }

    const env = parseAgcEnvelope(resp.body);
    if (env.ok && env.hasCode && env.code === ERR_CODE_TOKEN_INVALID) {
      throw new HuaweiApiError(401, 'TOKEN_EXPIRED', '华为 accessToken 已失效 (code=4000)，请刷新令牌。');
    }
    if (resp.status < 200 || resp.status >= 300) {
      throw new HuaweiApiError(502, 'AGC_HTTP_ERROR', `华为 AGC 接口返回异常状态 (HTTP ${resp.status})。`);
    }
    return resp.body;
  }

  async function getTeamList(auth, opts) {
    const raw = await doAgcRequest('GET', PATH_USER_TEAM_LIST, auth, opts);
    const env = parseAgcEnvelope(raw);
    if (!env.ok) {
      throw new HuaweiApiError(502, 'TEAM_LIST_FAILED', '无法解析开发者团队列表。');
    }
    if (env.hasCode && env.code !== 0) {
      throw new HuaweiApiError(502, 'TEAM_LIST_FAILED', `查询开发者团队失败 (业务错误码 ${env.code})。`);
    }
    if (!Array.isArray(env.obj.teams)) {
      throw new HuaweiApiError(502, 'TEAM_LIST_FAILED', '开发者团队列表缺少有效的 teams 数组。');
    }
    if (env.obj.teams.length === 0) {
      return { teamId: '', teamIds: [], explicitEmpty: true };
    }
    const teamIds = [];
    for (const entry of env.obj.teams) {
      const id = flexIdToString(entry?.id).trim();
      if (id) teamIds.push(id);
    }
    const firstId = flexIdToString(env.obj.teams[0]?.id).trim();
    if (teamIds.length === 0 || !firstId) {
      throw new HuaweiApiError(502, 'TEAM_LIST_FAILED', '开发者团队列表条目缺少有效的团队 ID。');
    }
    return { teamId: teamIds[0], teamIds, explicitEmpty: false };
  }

  async function verifyTeamOwnership(auth, teamId, deniedCode, deniedMsg, opts) {
    const teamRes = await getTeamList(auth, opts);
    if (teamRes.explicitEmpty) {
      if (teamId === auth.userId) return;
      throw new HuaweiApiError(403, deniedCode, deniedMsg);
    }
    if (!teamRes.teamIds.includes(teamId)) {
      throw new HuaweiApiError(403, deniedCode, deniedMsg);
    }
  }

  async function listCertSnapshot(auth, teamId, opts) {
    const raw = await doAgcRequest('GET', PATH_CERT_LIST, auth, { ...opts, teamId });
    const env = parseAgcEnvelope(raw);
    if (!env.ok) {
      throw new HuaweiApiError(502, 'CERT_LIST_FAILED', '无法解析调试证书列表。');
    }
    if (env.hasCode && env.code !== 0) {
      throw new HuaweiApiError(502, 'CERT_LIST_FAILED', `查询调试证书列表失败 (业务错误码 ${env.code})。`);
    }
    if (env.obj.certList === undefined || env.obj.certList === null) {
      return { certs: [], complete: false };
    }
    if (!Array.isArray(env.obj.certList)) {
      throw new HuaweiApiError(502, 'CERT_LIST_FAILED', '无法解析调试证书列表。');
    }
    let complete = env.obj.certList.every((item) => {
      const id = flexIdToString(item?.id).trim();
      return id !== '' && isValidAgcIdentifier(id);
    });
    if (complete) {
      for (const totalKey of ['total', 'totalCount', 'count', 'totalNum', 'totalSize']) {
        if (env.obj[totalKey] !== undefined && env.obj[totalKey] !== null) {
          const totalStr = flexIdToString(env.obj[totalKey]).trim();
          if (!/^\d+$/.test(totalStr) || Number(totalStr) > env.obj.certList.length) {
            complete = false;
            break;
          }
        }
      }
    }
    if (complete) {
      for (const pageKey of ['pageCount', 'totalPage', 'totalPages']) {
        if (env.obj[pageKey] !== undefined && env.obj[pageKey] !== null) {
          const pageStr = flexIdToString(env.obj[pageKey]).trim();
          if (!/^\d+$/.test(pageStr) || Number(pageStr) > 1) {
            complete = false;
            break;
          }
        }
      }
    }
    if (env.obj.hasMore === true || env.obj.more === true) {
      complete = false;
    }
    return { certs: env.obj.certList, complete };
  }

  async function listCerts(auth, teamId, opts) {
    const snap = await listCertSnapshot(auth, teamId, opts);
    return snap.certs;
  }

  async function addCertificate(auth, teamId, csrPem, certName, opts) {
    const form = new URLSearchParams();
    form.set('csr', csrPem);
    form.set('certName', certName);
    form.set('certType', '1');

    const raw = await doAgcRequest('POST', PATH_CERT_ADD, auth, {
      ...opts,
      teamId,
      contentType: 'application/x-www-form-urlencoded',
      bodyBytes: utf8ToBytes(form.toString()),
    });
    const env = parseAgcEnvelope(raw);
    if (!env.ok) {
      throw new HuaweiApiError(502, 'CERT_ADD_FAILED', '申请调试证书返回了无法解析的响应。');
    }
    if (!env.hasCode) {
      throw new HuaweiApiError(502, 'CERT_ADD_FAILED', '申请调试证书未返回明确的业务状态码。');
    }
    if (env.code !== 0) {
      if (env.code === ERR_CODE_CERT_EXCEED_LIMIT) {
        throw new HuaweiApiError(
          409,
          'CERT_QUOTA_EXCEEDED',
          'AGC 调试证书数量已达上限 (205389872)。请在华为开发者联盟后台删除一张闲置调试证书后重试。'
        );
      }
      if (env.code === ERR_CODE_NOT_HARMONY_USER) {
        throw new HuaweiApiError(
          403,
          'REAL_NAME_REQUIRED',
          '当前华为账号尚未完成个人开发者实名认证 (205389904)，请先前往华为开发者联盟免费完成个人开发者实名认证后重试。'
        );
      }
      throw new HuaweiApiError(502, 'CERT_ADD_FAILED', `申请调试证书失败 (业务错误码 ${env.code})。`);
    }
    return {
      certId: flexIdToString(env.obj.id).trim(),
      certObjectId: typeof env.obj.certObjectId === 'string' ? env.obj.certObjectId.trim() : '',
    };
  }

  async function deleteCertRaw(auth, teamId, certId, opts) {
    const raw = await doAgcRequest('DELETE', PATH_CERT_DELETE, auth, {
      ...opts,
      teamId,
      contentType: 'application/json',
      bodyBytes: utf8ToBytes(JSON.stringify({ certIds: [certId] })),
    });
    const env = parseAgcEnvelope(raw);
    if (!env.ok || !env.hasCode) {
      throw new HuaweiApiError(502, 'CERT_DELETE_FAILED', '删除远端调试证书未返回有效的成功状态码。');
    }
    if (env.code !== 0) {
      throw new HuaweiApiError(502, 'CERT_DELETE_FAILED', `删除远端调试证书失败 (业务错误码 ${env.code})。`);
    }
  }

  async function listDevices(auth, teamId, opts) {
    const raw = await doAgcRequest('GET', `${PATH_DEVICE_LIST}?encodeFlag=0&start=1&pageSize=100`, auth, {
      ...opts,
      teamId,
    });
    const env = parseAgcEnvelope(raw);
    if (!env.ok) {
      throw new HuaweiApiError(502, 'DEVICE_LIST_FAILED', '无法解析调试设备列表。');
    }
    if (env.hasCode && env.code !== 0) {
      throw new HuaweiApiError(502, 'DEVICE_LIST_FAILED', `查询调试设备列表失败 (业务错误码 ${env.code})。`);
    }
    if (env.obj.list === undefined || env.obj.list === null) {
      return [];
    }
    if (!Array.isArray(env.obj.list)) {
      throw new HuaweiApiError(502, 'DEVICE_LIST_FAILED', '无法解析调试设备列表。');
    }
    return env.obj.list;
  }

  async function findDeviceId(auth, teamId, udid, opts) {
    const devices = await listDevices(auth, teamId, opts);
    const target = udid.toLowerCase();
    for (const d of devices) {
      const devUdid = typeof d?.udid === 'string' ? d.udid.trim().toLowerCase() : '';
      const id = flexIdToString(d?.id).trim();
      if (devUdid === target && id) {
        return id;
      }
    }
    return '';
  }

  async function addDevice(auth, teamId, udid, deviceName, opts) {
    const form = new URLSearchParams();
    form.set('deviceName', deviceName);
    form.set('udid', udid);
    form.set('deviceType', DEVICE_TYPE_PHONE);

    const raw = await doAgcRequest('POST', PATH_DEVICE_ADD, auth, {
      ...opts,
      teamId,
      contentType: 'application/x-www-form-urlencoded',
      bodyBytes: utf8ToBytes(form.toString()),
    });
    const env = parseAgcEnvelope(raw);
    if (!env.ok || !env.hasCode) {
      throw new HuaweiApiError(502, 'DEVICE_ADD_FAILED', '登记调试设备未返回有效的业务状态码。');
    }
    if (env.code === 0 || env.code === ERR_CODE_DEVICE_DUPLICATE || env.code === ERR_CODE_DEVICE_UDID_DUP) {
      return;
    }
    if (env.code === ERR_CODE_DEVICE_EXCEED_LIMIT) {
      throw new HuaweiApiError(409, 'DEVICE_QUOTA_EXCEEDED', 'AGC 调试设备数量已达上限 (205389859)。');
    }
    throw new HuaweiApiError(502, 'DEVICE_ADD_FAILED', `登记调试设备失败 (业务错误码 ${env.code})。`);
  }

  async function listProfileSnapshot(auth, teamId, opts) {
    const raw = await doAgcRequest('GET', `${PATH_PROVISION_LIST}?encodeFlag=0&start=1&pageSize=100`, auth, {
      ...opts,
      teamId,
    });
    const env = parseAgcEnvelope(raw);
    if (!env.ok) {
      throw new Error('invalid provision list json');
    }
    if (env.hasCode && env.code !== 0) {
      throw new Error(`provision list code=${env.code}`);
    }
    if (!Array.isArray(env.obj.list)) {
      throw new Error('provision list missing list array');
    }
    const items = env.obj.list;
    const ids = new Set();
    const candidates = [];
    let allValidIds = true;
    for (const item of items) {
      const pid = extractProfileId(item?.id, item?.profileId);
      if (!pid) {
        allValidIds = false;
        continue;
      }
      ids.add(pid);
      candidates.push({
        id: pid,
        provisionName: typeof item?.provisionName === 'string' ? item.provisionName : '',
        packageName: typeof item?.packageName === 'string' ? item.packageName : '',
      });
    }
    let complete = allValidIds && items.length < 100;
    if (complete && env.obj.total !== undefined && env.obj.total !== null) {
      const t = parseFlexInt(env.obj.total);
      if (!t.ok || t.value !== items.length) complete = false;
    }
    if (complete && env.obj.totalCount !== undefined && env.obj.totalCount !== null) {
      const tc = parseFlexInt(env.obj.totalCount);
      if (!tc.ok || tc.value !== items.length) complete = false;
    }
    return { complete, ids, candidates };
  }

  async function addTestProvision(auth, teamId, certId, deviceId, bundleName, provName, acls, opts) {
    const payload = {
      certList: [certId],
      deviceList: [deviceId],
      packageName: bundleName,
      provisionName: provName,
      aclPermissionList: Array.isArray(acls) ? acls : [],
    };
    const raw = await doAgcRequest('POST', PATH_TEST_PROV_ADD, auth, {
      ...opts,
      teamId,
      contentType: 'application/json',
      bodyBytes: utf8ToBytes(JSON.stringify(payload)),
    });
    const env = parseAgcEnvelope(raw);
    if (!env.ok || !env.hasCode) {
      throw new HuaweiApiError(502, 'PROVISION_ADD_FAILED', '申请调试 Profile 未返回有效的业务状态码。');
    }
    if (env.code !== 0) {
      if (env.code === ERR_CODE_PROV_EXCEED_LIMIT || env.code === ERR_CODE_PROV_EXCEED_LIMIT2) {
        return { quotaExceeded: true, code: env.code, created: null };
      }
      throw new HuaweiApiError(502, 'PROVISION_ADD_FAILED', `申请调试 Profile 失败 (业务错误码 ${env.code})。`);
    }

    // Strictly extract profileId & provisionFileUrl from the SAME matched object;
    // NEVER mix outer id with nested provisionInfo.provisionFileUrl (or vice versa).
    const nested =
      env.obj.provisionInfo && typeof env.obj.provisionInfo === 'object' && !Array.isArray(env.obj.provisionInfo)
        ? env.obj.provisionInfo
        : null;
    const nestedUrl = typeof nested?.provisionFileUrl === 'string' ? nested.provisionFileUrl.trim() : '';
    const matched = nestedUrl ? nested : env.obj;
    const provisionFileUrl = typeof matched.provisionFileUrl === 'string' ? matched.provisionFileUrl.trim() : '';
    if (!provisionFileUrl) {
      throw new HuaweiApiError(502, 'PROVISION_ADD_FAILED', 'AGC 未返回调试 Profile 下载标识。');
    }
    return {
      quotaExceeded: false,
      code: 0,
      created: {
        profileId: extractProfileId(matched.id, matched.profileId),
        provisionFileUrl,
        provisionName: typeof matched.provisionName === 'string' ? matched.provisionName.trim() : '',
        packageName: typeof matched.packageName === 'string' ? matched.packageName.trim() : '',
      },
    };
  }

  async function downloadObject(auth, teamId, sourceUrl, opts) {
    const form = new URLSearchParams();
    form.set('sourceUrls', String(sourceUrl ?? ''));
    const raw = await doAgcRequest('POST', PATH_REAPPLY_URL, auth, {
      ...opts,
      teamId,
      contentType: 'application/x-www-form-urlencoded',
      bodyBytes: utf8ToBytes(form.toString()),
    });
    const env = parseAgcEnvelope(raw);
    if (!env.ok) {
      throw new HuaweiApiError(502, 'OBJECT_URL_FAILED', '无法解析 AGC 签名材料下载地址。');
    }
    if (env.hasCode && env.code !== 0) {
      throw new HuaweiApiError(502, 'OBJECT_URL_FAILED', `获取 AGC 签名材料下载地址失败 (业务错误码 ${env.code})。`);
    }
    const urlsInfo = env.obj.urlsInfo;
    const newUrl =
      Array.isArray(urlsInfo) && urlsInfo.length > 0 && typeof urlsInfo[0]?.newUrl === 'string'
        ? urlsInfo[0].newUrl.trim()
        : '';
    if (!newUrl) {
      throw new HuaweiApiError(502, 'OBJECT_URL_FAILED', '获取 AGC 签名材料下载地址失败。');
    }

    // Validate trusted HTTPS/443 Huawei/OBS origin BEFORE calling httpRelay.fetch (0 relay calls on invalid URL).
    const validatedUrl = validateDownloadUrl(newUrl);

    const resp = await relayRequest('object', {
      method: 'GET',
      url: validatedUrl,
      headers: {},
      bodyBytes: null,
      timeoutMs: DEFAULT_TIMEOUT_MS,
      maxResponseBytes: MAX_DOWNLOAD_BYTES,
      signal: opts?.signal,
      sessionToken: opts?.sessionToken,
      networkErrCode: 'OBJECT_DOWNLOAD_FAILED',
      networkErrMsg: '下载 AGC 签名材料失败或目标地址被安全策略拦截。',
    });

    if (resp.status >= 300 && resp.status < 400) {
      throw new HuaweiApiError(502, 'OBJECT_REDIRECT_BLOCKED', '签名材料下载接口返回了重定向，已中止下载。');
    }
    if (resp.status !== 200) {
      throw new HuaweiApiError(502, 'OBJECT_DOWNLOAD_FAILED', `下载 AGC 签名材料返回异常状态 (HTTP ${resp.status})。`);
    }
    return resp.body;
  }

  // --- Public state_machine.js-compatible Transport Methods ---

  async function authStart(sessionToken, site = 'cn', { signal } = {}) {
    throwIfAborted(signal);
    const normalizedSite = normalizeSiteStrict(site);
    const region = normalizedSite === 'global' ? 'GLOBAL' : 'CN';
    const stateId = randomHex(16);

    const reg = await callCallbackRegister(stateId, { signal, sessionToken });
    if (!reg || reg.ok === false) {
      throw new HuaweiApiError(502, 'CALLBACK_REGISTER_FAILED', '注册 OAuth 回调状态失败。');
    }

    const now = nowFn();
    const expiresAt = now + AUTH_PENDING_TTL_MS;
    prunePendingStates(now);
    pendingStates.set(stateId, {
      stateId,
      site: normalizedSite,
      region,
      createdAt: now,
      expiresAt,
    });

    const base = authBaseUrlForRegion(region);
    const params = new URLSearchParams();
    params.set('port', String(bridgePort));
    params.set('appid', APP_ID);
    params.set('code', stateId);
    const loginUrl = `${base}${PATH_LOGIN_APPLY}?${params.toString()}`;

    return { ok: true, stateId, loginUrl, expiresAt };
  }

  async function authPoll(sessionToken, stateId, { signal } = {}) {
    throwIfAborted(signal);
    const cleanStateId = String(stateId ?? '').trim();
    if (!cleanStateId) {
      throw new HuaweiApiError(400, 'MISSING_STATE_ID', '缺少 stateId 参数');
    }

    const now = nowFn();
    prunePendingStates(now);
    if (revokedStates.has(cleanStateId)) {
      return { status: 'expired' };
    }
    const entry = pendingStates.get(cleanStateId) || null;
    if (entry && now > entry.expiresAt) {
      pendingStates.delete(cleanStateId);
      return { status: 'expired' };
    }

    const pollRes = await callCallbackPoll(cleanStateId, { signal, sessionToken });
    if (!pollRes || pollRes.status === 'pending') {
      return { status: 'pending' };
    }
    if (pollRes.status === 'expired') {
      pendingStates.delete(cleanStateId);
      return { status: 'expired' };
    }
    if (pollRes.status !== 'completed') {
      return { status: 'pending' };
    }

    // Consume state once to prevent replay.
    pendingStates.delete(cleanStateId);
    rememberRevoked(cleanStateId);

    const params = pollRes.params && typeof pollRes.params === 'object' ? pollRes.params : {};
    if (params.code !== undefined && params.code !== '' && !constTimeEqual(params.code, cleanStateId)) {
      throw new HuaweiApiError(400, 'CODE_MISMATCH', '回调授权状态码不匹配。');
    }

    const tempToken = String(params.tempToken ?? '').trim();
    if (!tempToken) {
      const quit = String(params.quit ?? '').trim();
      if (quit === 'quit' || quit === 'access_denied') {
        return { status: 'error', error: '用户取消了华为账号授权' };
      }
      throw new HuaweiApiError(400, 'INVALID_TEMP_TOKEN', '回调缺少 tempToken');
    }

    const cbSiteId = String(params.siteId ?? '').trim();
    const region = resolveRegion(entry?.region || '', cbSiteId);
    const effectiveSite = region === 'GLOBAL' ? 'global' : 'cn';

    const jwtToken = await exchangeTempToken(tempToken, effectiveSite, cbSiteId, region, {
      signal,
      sessionToken,
    });
    const tokenInfo = await checkJwToken(jwtToken, {
      site: effectiveSite,
      siteId: cbSiteId,
      region,
      refresh: false,
      signal,
      sessionToken,
    });

    const session = {
      jwtToken: tokenInfo.jwtToken,
      accessToken: tokenInfo.accessToken,
      refreshToken: tokenInfo.refreshToken,
      userId: tokenInfo.userId,
      userName: tokenInfo.userName,
      siteId: tokenInfo.siteId,
      region: tokenInfo.region,
      nationalCode: tokenInfo.nationalCode,
      realName: tokenInfo.realName,
      obtainedAt: nowFn(),
    };

    return {
      status: 'authorized',
      ...session,
      session,
    };
  }

  async function authRefresh(sessionToken, req = {}, { signal } = {}) {
    throwIfAborted(signal);
    const tokenInfo = await checkJwToken(req?.jwtToken, {
      site: req?.site ?? '',
      siteId: req?.siteId ?? '',
      region: req?.region ?? '',
      refresh: true,
      signal,
      sessionToken,
    });
    return {
      ok: true,
      jwtToken: tokenInfo.jwtToken,
      accessToken: tokenInfo.accessToken,
      refreshToken: tokenInfo.refreshToken,
      userId: tokenInfo.userId,
      userName: tokenInfo.userName,
      siteId: tokenInfo.siteId,
      region: tokenInfo.region,
      nationalCode: tokenInfo.nationalCode,
      realName: tokenInfo.realName,
    };
  }

  async function authLogout(_sessionToken) {
    for (const id of pendingStates.keys()) {
      rememberRevoked(id);
    }
    pendingStates.clear();
    return { ok: true };
  }

  async function agcProvision(sessionToken, req, { signal } = {}) {
    throwIfAborted(signal);
    const accessToken = String(req?.accessToken ?? '').trim();
    const userId = String(req?.userId ?? '').trim();
    if (!accessToken || !userId || !isSafeTokenHeader(accessToken)) {
      throw new HuaweiApiError(400, 'INVALID_REQUEST', '缺少 accessToken 或 userId');
    }
    const udid = String(req?.udid ?? '').trim();
    if (!UDID_HEX_RE.test(udid)) {
      throw new HuaweiApiError(400, 'INVALID_UDID', 'udid 必须是 64 位十六进制字符串');
    }
    const bundleName = String(req?.bundleName ?? '').trim();
    if (!BUNDLE_NAME_RE.test(bundleName)) {
      throw new HuaweiApiError(400, 'INVALID_BUNDLE', '无效的应用包名 (bundleName)');
    }
    const reuseCertId = String(req?.reuseCertId ?? '').trim();
    const requireReuseCert = req?.requireReuseCert === true;
    if (requireReuseCert && !reuseCertId) {
      throw new HuaweiApiError(
        409,
        'CERT_NOT_REUSABLE',
        '原调试证书已失效或不存在，无法保密钥续签；请重新签发新证书。'
      );
    }

    const rawRegion = String(req?.region ?? '').trim();
    const rawSiteId = String(req?.siteId ?? '').trim();
    if (rawRegion !== '') {
      resolveRegion(rawRegion, rawSiteId);
    } else if (rawSiteId !== '') {
      regionFromSiteId(rawSiteId);
    }

    const auth = { accessToken, userId, siteId: rawSiteId };
    const callOpts = { signal, sessionToken };

    // AT-MOST-ONCE agreement gate, ONLY when explicitly consented via acceptUnverifiedAgreement === true.
    let agreementAttempted = false;
    const attemptAgreementOnce = async () => {
      if (req?.acceptUnverifiedAgreement !== true) {
        throw new HuaweiApiError(
          403,
          'AGREEMENT_REQUIRED',
          '当前未实名华为账号需先同意华为未实名开发协议才能使用 14 天调试签名，请确认同意后重试。'
        );
      }
      const validatedRegion = resolveRegion(rawRegion, rawSiteId);
      agreementAttempted = true;
      await acceptUnverifiedAgreement(auth.accessToken, validatedRegion, callOpts);
    };

    // 1. Developer team list (strictly distinguishes explicit [] vs malformed/missing)
    const teamRes = await getTeamList(auth, callOpts);
    let teamId = teamRes.teamId;
    if (teamRes.explicitEmpty) {
      await attemptAgreementOnce();
      const retryRes = await getTeamList(auth, callOpts);
      teamId = retryRes.explicitEmpty ? auth.userId : retryRes.teamId;
    }

    // 2. Cert list + reuse OR cert/add with strict ownership-proven rollback
    const preCertSnap = await listCertSnapshot(auth, teamId, callOpts);
    const certs = preCertSnap.certs;
    const preExistingIds = new Set();
    for (const item of certs) {
      const id = flexIdToString(item?.id).trim();
      if (id) preExistingIds.add(id);
    }

    let certId = '';
    let certObjectId = '';
    let createdCertId = '';

    if (reuseCertId) {
      for (const item of certs) {
        const itemId = flexIdToString(item?.id).trim();
        const itemObjId = typeof item?.certObjectId === 'string' ? item.certObjectId.trim() : '';
        if (itemId === reuseCertId && itemObjId) {
          certId = itemId;
          certObjectId = itemObjId;
          break;
        }
      }
    }

    const rollbackCreatedCert = async () => {
      if (
        !preCertSnap.complete ||
        !createdCertId ||
        !isValidAgcIdentifier(createdCertId) ||
        preExistingIds.has(createdCertId)
      ) {
        return;
      }
      try {
        await deleteCertRaw(auth, teamId, createdCertId, {
          timeoutMs: ROLLBACK_TIMEOUT_MS,
          sessionToken,
        });
      } catch {
        // Best-effort rollback only; preserve original failure.
      }
    };

    if (!certId) {
      if (requireReuseCert) {
        throw new HuaweiApiError(
          409,
          'CERT_NOT_REUSABLE',
          '原调试证书已失效或不存在，无法保密钥续签；请重新签发新证书。'
        );
      }
      const csrPem = String(req?.csrPem ?? '').trim();
      if (!csrPem) {
        throw new HuaweiApiError(400, 'MISSING_CSR', '未找到可复用的调试证书，请提供浏览器生成的 csrPem。');
      }

      const certName = `SBWeb_${randomHex(6)}.cer`;
      let added;
      try {
        added = await addCertificate(auth, teamId, csrPem, certName, callOpts);
      } catch (err) {
        if (err instanceof HuaweiApiError && err.code === 'REAL_NAME_REQUIRED' && !agreementAttempted) {
          await attemptAgreementOnce();
          try {
            added = await addCertificate(auth, teamId, csrPem, certName, callOpts);
          } catch (retryErr) {
            if (retryErr instanceof HuaweiApiError && retryErr.code === 'CERT_QUOTA_EXCEEDED') {
              const nowMs = nowFn();
              const candidates = certs.map((c) => toCertCandidate(c, nowMs)).filter((c) => c.id !== '');
              throw new HuaweiApiError(409, 'CERT_QUOTA_EXCEEDED', retryErr.message, {
                teamId,
                candidates,
              });
            }
            throw retryErr;
          }
        } else if (err instanceof HuaweiApiError && err.code === 'CERT_QUOTA_EXCEEDED') {
          const nowMs = nowFn();
          const candidates = certs.map((c) => toCertCandidate(c, nowMs)).filter((c) => c.id !== '');
          throw new HuaweiApiError(409, 'CERT_QUOTA_EXCEEDED', err.message, {
            teamId,
            candidates,
          });
        } else {
          throw err;
        }
      }

      const addId = added.certId;
      const addObjId = added.certObjectId;

      // Claim ownership for rollback ONLY when preCertSnap is complete AND addId is a valid AGC ID strictly NOT in preExistingIds.
      if (preCertSnap.complete && addId && isValidAgcIdentifier(addId) && !preExistingIds.has(addId)) {
        createdCertId = addId;
      }

      let updatedCerts = null;
      try {
        updatedCerts = await listCerts(auth, teamId, callOpts);
      } catch (listErr) {
        if (isAbortError(listErr, signal)) {
          await rollbackCreatedCert();
          throw listErr;
        }
        updatedCerts = null;
      }

      let nameLookupConflict = false;
      if (updatedCerts) {
        if (addId) {
          for (const item of updatedCerts) {
            const itemId = flexIdToString(item?.id).trim();
            const itemObjId = typeof item?.certObjectId === 'string' ? item.certObjectId.trim() : '';
            if (itemId === addId && itemObjId) {
              certId = itemId;
              certObjectId = itemObjId;
              break;
            }
          }
          if (!certId) {
            for (const item of updatedCerts) {
              const itemId = flexIdToString(item?.id).trim();
              if (item?.certName === certName && itemId && itemId !== addId) {
                nameLookupConflict = true;
                break;
              }
            }
          }
        } else {
          let matchedId = '';
          let matchedObjId = '';
          let matchCount = 0;
          for (const item of updatedCerts) {
            const itemId = flexIdToString(item?.id).trim();
            if (item?.certName === certName && itemId && !preExistingIds.has(itemId)) {
              matchCount++;
              matchedId = itemId;
              matchedObjId = typeof item?.certObjectId === 'string' ? item.certObjectId.trim() : '';
            }
          }
          if (matchCount === 1) {
            if (preCertSnap.complete && isValidAgcIdentifier(matchedId)) {
              createdCertId = matchedId;
            }
            if (matchedObjId) {
              certId = matchedId;
              certObjectId = matchedObjId;
            }
          }
        }
      }

      if (!nameLookupConflict && !certId && addId && addObjId) {
        certId = addId;
        certObjectId = addObjId;
      }
      if (nameLookupConflict || !certId || !certObjectId) {
        await rollbackCreatedCert();
        throw new HuaweiApiError(502, 'CERT_NOT_FOUND', '证书已提交但未能从 AGC 证书列表中查询到下载标识。');
      }
    }

    let certBytes;
    try {
      certBytes = await downloadObject(auth, teamId, certObjectId, callOpts);
    } catch (dlErr) {
      await rollbackCreatedCert();
      throw dlErr;
    }
    const certChainPem = normalizeCertPem(certBytes);

    // 3. Check or register device UDID
    let deviceId = await findDeviceId(auth, teamId, udid, callOpts);
    if (!deviceId) {
      const devName = sanitizeDeviceName(req?.deviceName, randomHex);
      await addDevice(auth, teamId, udid, devName, callOpts);
      deviceId = await findDeviceId(auth, teamId, udid, callOpts);
      if (!deviceId) {
        throw new HuaweiApiError(502, 'DEVICE_NOT_FOUND', '设备已提交登记，但未能从设备列表中查到设备 ID。');
      }
    }

    // 4. Pre-snapshot existing profiles BEFORE ide/test/provision/add
    let preProfiles = { complete: false, ids: new Set(), candidates: [] };
    let preSnapErr = null;
    try {
      preProfiles = await listProfileSnapshot(auth, teamId, callOpts);
    } catch (err) {
      if (isAbortError(err, signal)) throw err;
      preSnapErr = err;
    }

    const acls = sanitizeAcls(req?.requiredAcls);
    const provName = `SBWeb_${randomHex(6)}`;
    const provRes = await addTestProvision(auth, teamId, certId, deviceId, bundleName, provName, acls, callOpts);
    if (provRes.quotaExceeded) {
      let candidates = preProfiles.candidates;
      if (preSnapErr) {
        try {
          const freshSnap = await listProfileSnapshot(auth, teamId, callOpts);
          candidates = freshSnap.candidates;
        } catch (err) {
          if (isAbortError(err, signal)) throw err;
          candidates = [];
        }
      }
      throw new HuaweiApiError(
        409,
        'PROFILE_QUOTA_EXCEEDED',
        'AGC 调试 Profile 数量已达上限。请从候选列表中显式确认删除旧 Profile 后重试，桥接服务不会自动删除任何已有 Profile。',
        {
          teamId,
          certId,
          certObjectId,
          certChainPem,
          deviceId,
          candidates: Array.isArray(candidates) ? candidates : [],
        }
      );
    }

    // 5. Download & structurally validate DER CMS SignedData .p7b (NEVER auto-delete)
    const createdProv = provRes.created;
    const p7bBytes = await downloadObject(auth, teamId, createdProv.provisionFileUrl, callOpts);
    validateProfileP7B(p7bBytes);

    const createdProfileId = createdProv.profileId;
    const profileCreatedInCall =
      preSnapErr === null &&
      preProfiles.complete &&
      createdProfileId !== '' &&
      !preProfiles.ids.has(createdProfileId) &&
      (createdProv.provisionName === '' || createdProv.provisionName === provName) &&
      (createdProv.packageName === '' || createdProv.packageName === bundleName);

    return {
      teamId,
      certId,
      certObjectId,
      certChainPem,
      deviceId,
      profileId: createdProfileId,
      profileP7bBase64: bytesToBase64(p7bBytes),
      profileCreatedInCall,
      remoteProfileCleaned: false,
    };
  }

  async function agcCertDelete(sessionToken, req, { signal } = {}) {
    throwIfAborted(signal);
    validateDeleteCertRequest(req);

    const auth = {
      accessToken: String(req.accessToken).trim(),
      userId: String(req.userId),
      siteId: String(req.siteId ?? '').trim(),
    };
    const teamId = String(req.teamId);
    const certId = String(req.certId);
    const expectedObjId = String(req.expectedCertObjectId).trim();
    const expectedName = String(req.expectedCertName ?? '').trim();
    const callOpts = { signal, sessionToken };

    await verifyTeamOwnership(
      auth,
      teamId,
      'CERT_NOT_OWNED',
      '目标团队不属于当前华为账号，已拒绝删除证书。',
      callOpts
    );

    const certs = await listCerts(auth, teamId, callOpts);
    let matchedCert = null;
    for (const item of certs) {
      if (flexIdToString(item?.id).trim() === certId) {
        matchedCert = item;
        break;
      }
    }
    if (!matchedCert) {
      throw new HuaweiApiError(403, 'CERT_NOT_OWNED', '目标调试证书不在当前团队证书列表中，已拒绝删除。');
    }

    const liveObjId = typeof matchedCert.certObjectId === 'string' ? matchedCert.certObjectId.trim() : '';
    if (!liveObjId || liveObjId !== expectedObjId) {
      throw new HuaweiApiError(
        403,
        'CERT_OWNERSHIP_MISMATCH',
        '目标调试证书的 certObjectId 与本地所有权校验标识不匹配，已拒绝删除。'
      );
    }
    if (expectedName && String(matchedCert.certName ?? '').trim() !== expectedName) {
      throw new HuaweiApiError(
        403,
        'CERT_OWNERSHIP_MISMATCH',
        '目标调试证书的 certName 与本地所有权校验标识不匹配，已拒绝删除。'
      );
    }

    const nowMs = nowFn();
    const cand = toCertCandidate(matchedCert, nowMs);
    if (cand.metadataConflict) {
      const details = { certId, conflict: true };
      if (cand.notAfter !== null) details.notAfter = cand.notAfter;
      throw new HuaweiApiError(
        409,
        'CERT_NOT_EXPIRED',
        '目标调试证书的过期标识与实际有效期冲突，出于防误删保护已拒绝删除。',
        details
      );
    }
    const liveNotBefore = resolveCertNotBeforeMs(matchedCert);
    let effectiveNotBefore = liveNotBefore;
    if (effectiveNotBefore === null) {
      const hintNotBefore = parseFlexTimeMs(req.certNotBefore ?? req.notBefore);
      if (hintNotBefore !== null && hintNotBefore <= nowMs && cand.notAfter !== null && hintNotBefore < cand.notAfter) {
        effectiveNotBefore = hintNotBefore;
      }
    }
    const nearExpiryWindowMs = computeCertNearExpiryWindowMs({
      notBefore: effectiveNotBefore,
      notAfter: cand.notAfter,
    });
    const isExpired = !cand.metadataConflict && cand.notAfter !== null && cand.expired === true;
    const isNearExpiry =
      !cand.metadataConflict &&
      cand.notAfter !== null &&
      nearExpiryWindowMs > 0 &&
      cand.notAfter <= nowMs + nearExpiryWindowMs;
    if (!isExpired && !(req.allowNearExpiryReissue === true && isNearExpiry)) {
      const details = { certId };
      if (cand.notAfter !== null) details.notAfter = cand.notAfter;
      if (cand.expired !== null) details.expired = cand.expired;
      throw new HuaweiApiError(
        409,
        'CERT_NOT_EXPIRED',
        '目标调试证书尚未过期（或未提供有效过期时间），出于防误删保护已拒绝删除。',
        details
      );
    }

    await deleteCertRaw(auth, teamId, certId, callOpts);
    return { ok: true, certId };
  }

  async function agcProfileDelete(sessionToken, req, { signal } = {}) {
    throwIfAborted(signal);
    const accessToken = String(req?.accessToken ?? '').trim();
    const userId = String(req?.userId ?? '');
    const teamId = String(req?.teamId ?? '');
    const profileId = String(req?.profileId ?? '');

    if (!isSafeTokenHeader(accessToken) || !isValidAgcIdentifier(userId)) {
      throw new HuaweiApiError(400, 'INVALID_REQUEST', '无效的 accessToken 或 userId');
    }
    if (!isValidAgcIdentifier(teamId)) {
      throw new HuaweiApiError(400, 'INVALID_TEAM_ID', '无效的 teamId');
    }
    if (!isValidAgcIdentifier(profileId)) {
      throw new HuaweiApiError(400, 'INVALID_PROFILE_ID', '无效的 profileId');
    }

    const auth = { accessToken, userId, siteId: String(req?.siteId ?? '').trim() };
    const callOpts = { signal, sessionToken };

    await verifyTeamOwnership(
      auth,
      teamId,
      'PROFILE_NOT_OWNED',
      '目标团队不属于当前华为账号，已拒绝删除 Profile。',
      callOpts
    );

    const path = `${PATH_PROV_DELETE}?id=${encodeURIComponent(profileId)}`;
    const raw = await doAgcRequest('DELETE', path, auth, {
      ...callOpts,
      teamId,
      contentType: 'application/json',
      bodyBytes: utf8ToBytes('{}'),
    });
    const env = parseAgcEnvelope(raw);
    if (!env.ok || !env.hasCode) {
      throw new HuaweiApiError(502, 'PROFILE_DELETE_FAILED', '删除调试 Profile 未返回有效的成功状态码。');
    }
    if (env.code !== 0) {
      throw new HuaweiApiError(502, 'PROFILE_DELETE_FAILED', `删除调试 Profile 失败 (业务错误码 ${env.code})。`);
    }
    return { ok: true, profileId };
  }

  return {
    authStart,
    authPoll,
    authRefresh,
    authLogout,
    agcProvision,
    agcCertDelete,
    agcProfileDelete,
    acceptUnverifiedAgreement,
  };
}
