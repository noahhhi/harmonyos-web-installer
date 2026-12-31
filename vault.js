/**
 * Zero-Plaintext / Zero-Live-Key-In-IDB Privacy Vault for ShellBroker Web Installer.
 *
 * Threat-model & security invariants:
 * - http://127.0.0.1:41761 is a shared local port origin, NOT an app-private sandbox.
 *   Storing unwrapped CryptoKey handles in IndexedDB would let any local process that
 *   later binds :41761 silently invoke subtle.sign() or subtle.decrypt().
 * - Therefore, IndexedDB NEVER stores any live CryptoKey / CryptoKeyPair handle!
 * - Default mode (no vault passphrase): ALL keys (RSA-3072-PSS HDC, ECDSA P-256 HAP),
 *   Huawei tokens, certs, and .p7b profiles live strictly in JS RAM (session-only,
 *   private keys extractable: false). Nothing sensitive is written to IndexedDB.
 * - Persistent mode (user sets a local vault passphrase):
 *   1. Derives an ephemeral RAM-only AES-256-GCM master key via PBKDF2-SHA256
 *      (210,000 iterations, 16-byte CSPRNG salt). The master key is NEVER stored in IDB.
 *   2. Private keys are wrapped once at creation via WebCrypto wrapKey('pkcs8', ...)
 *      with fresh 96-bit IV + domain-separated AAD, stored ONLY as ciphertext blobs in
 *      IDB, and immediately unwrapped into RAM with extractable: false!
 *   3. Optional Huawei auth tokens, developer certs, and .p7b profiles (with UDIDs)
 *      are encrypted with AES-256-GCM + fresh 96-bit IV + AAD before storage in IDB.
 * - NEVER touches localStorage or sessionStorage.
 */

const DEFAULT_DB_NAME = 'shellbroker_web_installer_vault_v2';
const DB_VERSION = 1;
const STORE_META = 'meta';
const STORE_KEYS = 'keys';
const STORE_SECRETS = 'secrets';
const STORE_CERTS = 'certs';
const STORE_PROFILES = 'profiles';

const META_ID_VAULT = 'vault_header';
const KEY_ID_HDC = 'hdc_rsa_keypair';
const KEY_ID_SIGNING = 'hap_ecdsa_keypair';
const SECRET_ID_AUTH = 'huawei_auth_session';
const SECRET_ID_PREFS = 'ui_preferences';
const SECRET_ID_PENDING_CLEANUPS = 'pending_profile_cleanups';
const SECRET_ID_OWNED_CERTS = 'owned_cert_registry';
const CERT_ID_DEV = 'developer_cert';

const MAX_PENDING_PROFILE_CLEANUPS = 32;
const MAX_OWNED_CERT_RECORDS = 32;

const CN_SITE_IDS = new Set(['1', 'CN']);
const GLOBAL_SITE_IDS = new Set(['5', '7', '8', 'SG', 'DE', 'RU', 'GLOBAL']);

export function normalizeAuthRegion({ region = '', siteId = '', site = '' } = {}) {
  const cleanRegion = (region == null ? '' : String(region)).trim().toUpperCase();
  if (cleanRegion && cleanRegion !== 'CN' && cleanRegion !== 'GLOBAL') {
    const err = new Error('无效的华为账号区域 (region)，仅支持 CN 或 GLOBAL。');
    err.code = 'INVALID_REGION';
    err.status = 400;
    throw err;
  }

  const cleanSiteId = (siteId == null ? '' : String(siteId)).trim();
  let siteRegion = '';
  if (cleanSiteId) {
    const upperSiteId = cleanSiteId.toUpperCase();
    if (CN_SITE_IDS.has(upperSiteId)) {
      siteRegion = 'CN';
    } else if (GLOBAL_SITE_IDS.has(upperSiteId)) {
      siteRegion = 'GLOBAL';
    } else {
      const err = new Error('无效的华为账号站点标识 (siteId)。');
      err.code = 'INVALID_REGION';
      err.status = 400;
      throw err;
    }
  }

  if (cleanRegion && siteRegion && cleanRegion !== siteRegion) {
    const err = new Error('华为账号区域 (region) 与站点标识 (siteId) 不一致，已拒绝跨区请求。');
    err.code = 'INVALID_REGION';
    err.status = 400;
    throw err;
  }

  if (cleanRegion) {
    return cleanRegion;
  }
  if (siteRegion) {
    return siteRegion;
  }

  const cleanSite = (site == null ? '' : String(site)).trim().toLowerCase();
  if (cleanSite === 'global') {
    return 'GLOBAL';
  }
  if (cleanSite && cleanSite !== 'cn') {
    const err = new Error('无效的华为账号站点参数 (site)，仅支持 cn 或 global。');
    err.code = 'INVALID_REGION';
    err.status = 400;
    throw err;
  }
  return 'CN';
}

const DEFAULT_VAULT_PREFERENCES = Object.freeze({
  devModeConfirmed: false,
  expiryReminderEnabled: false,
  autoRenewEnabled: false,
});

const PBKDF2_ITERATIONS = 210_000;
const RECOMMENDED_PASSPHRASE_LENGTH = 8;
const MASTER_CHECK_TEXT = 'shellbroker-vault-v2-check';
const AAD_PREFIX = 'sb-vault:v2:';

export function assessPassphraseStrength(passphrase) {
  const trimmed = String(passphrase || '').trim();
  if (trimmed.length === 0) {
    return {
      ok: false,
      strong: false,
      level: 'empty',
      hint: '请输入本地口令',
    };
  }
  if (trimmed.length < RECOMMENDED_PASSPHRASE_LENGTH) {
    return {
      ok: true,
      strong: false,
      level: 'weak',
      hint: '提示：口令偏短（建议 8 位以上字母或数字，或交由密码管理器生成），不强制修改',
    };
  }
  return {
    ok: true,
    strong: true,
    level: 'good',
    hint: '口令强度良好 · 提交后可由密码管理器记住',
  };
}

export function isStrongVaultPassphrase(passphrase) {
  return assessPassphraseStrength(passphrase).strong;
}

const BASE64_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

export function bytesToBase64(input) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i];
    const has1 = i + 1 < bytes.length;
    const has2 = i + 2 < bytes.length;
    const b1 = has1 ? bytes[i + 1] : 0;
    const b2 = has2 ? bytes[i + 2] : 0;
    const triplet = (b0 << 16) | (b1 << 8) | b2;
    out += BASE64_CHARS[(triplet >>> 18) & 63];
    out += BASE64_CHARS[(triplet >>> 12) & 63];
    out += has1 ? BASE64_CHARS[(triplet >>> 6) & 63] : '=';
    out += has2 ? BASE64_CHARS[triplet & 63] : '=';
  }
  return out;
}

export function base64ToBytes(b64) {
  const clean = String(b64 || '').replace(/[^A-Za-z0-9+/=]/g, '');
  if (!clean) {
    return new Uint8Array(0);
  }
  const len = clean.length;
  let pad = 0;
  if (clean.endsWith('==')) pad = 2;
  else if (clean.endsWith('=')) pad = 1;
  const outLen = Math.floor((len * 3) / 4) - pad;
  const out = new Uint8Array(outLen);
  let o = 0;
  for (let i = 0; i < len; i += 4) {
    const c0 = BASE64_CHARS.indexOf(clean[i]);
    const c1 = BASE64_CHARS.indexOf(clean[i + 1]);
    const c2 = clean[i + 2] === '=' ? 0 : BASE64_CHARS.indexOf(clean[i + 2]);
    const c3 = clean[i + 3] === '=' ? 0 : BASE64_CHARS.indexOf(clean[i + 3]);
    if (c0 < 0 || c1 < 0 || c2 < 0 || c3 < 0) {
      throw new Error('Invalid base64 payload');
    }
    const triplet = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
    if (o < outLen) out[o++] = (triplet >>> 16) & 0xff;
    if (o < outLen) out[o++] = (triplet >>> 8) & 0xff;
    if (o < outLen) out[o++] = triplet & 0xff;
  }
  return out;
}

export function bytesToHex(input) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

export function formatPem(label, derBytes) {
  const b64 = bytesToBase64(derBytes);
  const lines = [];
  for (let i = 0; i < b64.length; i += 64) {
    lines.push(b64.slice(i, i + 64));
  }
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`;
}

export function makeProfileCacheKey(bundleName, udid) {
  const cleanBundle = String(bundleName || '').trim();
  const cleanUdid = String(udid || '').trim().toLowerCase();
  if (!cleanBundle || !cleanUdid) {
    throw new Error('bundleName and udid are required for profile cache key');
  }
  return `${cleanBundle}::${cleanUdid}`;
}

export function maskIdentifier(value, head = 4, tail = 4) {
  const str = String(value || '').trim();
  if (!str) return '';
  if (str.length <= head + tail + 2) {
    return `${str.slice(0, 2)}***`;
  }
  return `${str.slice(0, head)}…${str.slice(-tail)}`;
}

export function normalizeEpochMs(ts) {
  if (!Number.isFinite(ts) || ts <= 0) return null;
  return ts < 1e12 ? ts * 1000 : ts;
}

export const DEFAULT_JWT_TTL_DAYS = 30;
export const AUTH_NEAR_EXPIRY_DAYS = 3;
export const PROFILE_NEAR_EXPIRY_DAYS = 14;
export const UNVERIFIED_NEAR_EXPIRY_DAYS = 3;
export const SHORT_LIVED_VALIDITY_THRESHOLD_DAYS = 21;
const MS_PER_DAY = 24 * 60 * 60 * 1000;

/**
 * Exports the exact Base64 SubjectPublicKeyInfo (SPKI) for a WebCrypto ECDSA/RSA keypair,
 * matching HarmonyOS BMS `appId = "<bundleName>_<Base64(SPKI)>"`.
 */
export async function exportPublicKeySpkiBase64(keyInput, cryptoObj = globalThis.crypto) {
  const subtle = cryptoObj?.subtle;
  if (!subtle) {
    throw new Error('当前浏览器环境不支持 WebCrypto subtle.exportKey');
  }
  const pubKey =
    keyInput?.keyPair?.publicKey ||
    keyInput?.publicKey ||
    (keyInput && typeof keyInput === 'object' && keyInput.type === 'public' ? keyInput : null);
  if (!pubKey) {
    throw new Error('缺少有效的公钥对象，无法导出 SPKI');
  }
  const spkiBuf = await subtle.exportKey('spki', pubKey);
  return bytesToBase64(new Uint8Array(spkiBuf));
}

// Exact 26-byte ASN.1 DER SubjectPublicKeyInfo prefix for uncompressed ECDSA P-256 (secp256r1)
const P256_SPKI_PREFIX = new Uint8Array([
  0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86,
  0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
  0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03,
  0x42, 0x00,
]);

/**
 * Extracts HarmonyOS BMS's raw 65-byte uncompressed P-256 EC point (`0x04 || X || Y`) as Base64
 * from a 91-byte P-256 SPKI DER Base64 string. Verified empirically against HarmonyOS 7.0 `bm dump`
 * (`appId = "<bundleName>_<Base64(65B raw EC point)>"`). Returns '' for non-P256 inputs.
 */
export function extractP256RawPublicKeyBase64(spkiBase64) {
  const clean = String(spkiBase64 || '').trim();
  if (!clean) return '';
  try {
    const raw = base64ToBytes(clean);
    if (raw.length !== 91 || raw[26] !== 0x04) return '';
    for (let i = 0; i < P256_SPKI_PREFIX.length; i++) {
      if (raw[i] !== P256_SPKI_PREFIX[i]) return '';
    }
    return bytesToBase64(raw.subarray(26));
  } catch {
    return '';
  }
}

/**
 * Computes HarmonyOS BMS `appId` from bundleName and Base64-encoded P-256 SPKI public key.
 * On HarmonyOS NEXT 5/6/7, BMS uses `<bundleName>_<Base64(65B raw uncompressed P-256 EC point)>`.
 * Returns '' if spkiBase64 is not a valid 91-byte uncompressed P-256 SPKI DER payload.
 */
export function computeExpectedAppId(bundleName, spkiBase64) {
  const cleanBundle = String(bundleName || '').trim();
  const rawEcB64 = extractP256RawPublicKeyBase64(spkiBase64);
  if (!cleanBundle || !rawEcB64) return '';
  return `${cleanBundle}_${rawEcB64}`;
}

/**
 * Predicts HarmonyOS BMS overwrite-install compatibility (`BaseBundleInstaller::CheckAppIdentifier`):
 * succeeds iff `(!old.appIdentifier.empty() && old.appIdentifier == new.appIdentifier) || (old.appId == new.appId)`.
 */
export function checkBundleSignatureMatch({
  bundleInfo = null,
  bundleName = '',
  localSpkiBase64 = '',
  knownAppIdentifier = '',
} = {}) {
  const cleanBundle = String(bundleName || bundleInfo?.bundleName || '').trim();
  const cleanSpki = String(localSpkiBase64 || '').trim();
  const rawEcB64 = extractP256RawPublicKeyBase64(cleanSpki);
  const expectedAppId = cleanBundle && rawEcB64 ? `${cleanBundle}_${rawEcB64}` : '';
  const fullSpkiAppId = cleanBundle && rawEcB64 ? `${cleanBundle}_${cleanSpki}` : '';
  const installedAppId = String(bundleInfo?.appId || '').trim();
  const installedAppIdentifier = String(bundleInfo?.appIdentifier || '').trim();
  const cleanKnownAppId = String(knownAppIdentifier || '').trim();

  if (!bundleInfo || bundleInfo.installed === false) {
    return {
      status: 'not_installed',
      willMatch: true,
      matchedBy: '',
      code: '',
      bmsCode: null,
      expectedAppId,
      installedAppId: '',
      installedAppIdentifier: '',
    };
  }

  if (cleanSpki && !rawEcB64) {
    return {
      status: 'key_missing',
      willMatch: false,
      matchedBy: '',
      code: 'SIGNING_KEY_MISSING',
      bmsCode: 9568332,
      expectedAppId: '',
      installedAppId,
      installedAppIdentifier,
    };
  }

  const appIdentifierMatch = Boolean(
    cleanKnownAppId && installedAppIdentifier && cleanKnownAppId === installedAppIdentifier
  );
  const appIdMatch = Boolean(
    installedAppId &&
      ((expectedAppId && installedAppId === expectedAppId) ||
        (fullSpkiAppId && installedAppId === fullSpkiAppId))
  );

  if (appIdMatch || appIdentifierMatch) {
    return {
      status: 'match',
      willMatch: true,
      matchedBy: appIdMatch ? 'appId' : 'appIdentifier',
      code: '',
      bmsCode: null,
      expectedAppId,
      installedAppId,
      installedAppIdentifier,
    };
  }

  if (!cleanSpki) {
    return {
      status: 'key_missing',
      willMatch: false,
      matchedBy: '',
      code: 'SIGNING_KEY_MISSING',
      bmsCode: 9568332,
      expectedAppId: '',
      installedAppId,
      installedAppIdentifier,
    };
  }

  if (!installedAppId && !installedAppIdentifier) {
    return {
      status: 'unknown',
      willMatch: null,
      matchedBy: '',
      code: '',
      bmsCode: null,
      expectedAppId,
      installedAppId: '',
      installedAppIdentifier: '',
    };
  }

  return {
    status: 'mismatch',
    willMatch: false,
    matchedBy: '',
    code: 'SIGNATURE_INCONSISTENT',
    bmsCode: 9568332,
    expectedAppId,
    installedAppId,
    installedAppIdentifier,
  };
}

/**
 * Safely decodes the unverified middle payload segment of a JWT to read its `exp` claim.
 * Returns epoch milliseconds, or null if the token is opaque or lacks a numeric `exp`.
 */
export function decodeJwtExpiryMs(jwtToken) {
  if (typeof jwtToken !== 'string') return null;
  const raw = jwtToken.trim();
  const parts = raw.split('.');
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) return null;
  const b64UrlSegRe = /^[A-Za-z0-9_-]+={0,2}$/;
  if (!b64UrlSegRe.test(parts[0]) || !b64UrlSegRe.test(parts[1]) || !b64UrlSegRe.test(parts[2])) {
    return null;
  }
  try {
    let b64 = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    const pad = b64.length % 4;
    if (pad === 2) b64 += '==';
    else if (pad === 3) b64 += '=';
    else if (pad === 1) return null;
    const jsonText = new TextDecoder().decode(base64ToBytes(b64));
    const parsed = JSON.parse(jsonText);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return null;
    }
    if (typeof parsed.exp !== 'number' || !Number.isFinite(parsed.exp) || parsed.exp <= 0) {
      return null;
    }
    return normalizeEpochMs(parsed.exp);
  } catch {
    return null;
  }
}

/**
 * Computes remaining validity days & warning flags against an epoch timestamp (s or ms).
 */
export function computeExpiryStatus(
  expiresAtMs,
  { nowMs = Date.now(), warnDays = PROFILE_NEAR_EXPIRY_DAYS } = {}
) {
  const normalized = normalizeEpochMs(expiresAtMs);
  if (normalized === null) {
    return {
      hasExpiry: false,
      expiresAtMs: null,
      remainingMs: null,
      remainingDays: null,
      isExpired: false,
      isNearExpiry: false,
    };
  }
  const remainingMs = normalized - nowMs;
  const isExpired = remainingMs <= 0;
  const remainingDays = isExpired ? 0 : Math.floor(remainingMs / MS_PER_DAY);
  const isNearExpiry = !isExpired && remainingMs < warnDays * MS_PER_DAY;
  return {
    hasExpiry: true,
    expiresAtMs: normalized,
    remainingMs,
    remainingDays,
    isExpired,
    isNearExpiry,
  };
}

/**
 * Computes Huawei Auth session expiry status for Step 3 display and <3d renewal prompts.
 * Uses explicit `jwtExpiresAt`, decoded JWT `exp`, or fallback `obtainedAt + 30d`.
 */
export function computeAuthSessionExpiry(
  session,
  { nowMs = Date.now(), nearExpiryDays = AUTH_NEAR_EXPIRY_DAYS } = {}
) {
  if (!session || typeof session !== 'object') return null;
  const explicitExp =
    normalizeEpochMs(session.jwtExpiresAt) ?? decodeJwtExpiryMs(session.jwtToken);
  const obtainedMs = normalizeEpochMs(session.obtainedAt);
  const expiresAtMs =
    explicitExp ?? (obtainedMs !== null ? obtainedMs + DEFAULT_JWT_TTL_DAYS * MS_PER_DAY : null);
  const status = computeExpiryStatus(expiresAtMs, { nowMs, warnDays: nearExpiryDays });
  if (!status.hasExpiry) return null;

  let label = '';
  let tone = 'good';
  if (status.isExpired) {
    label = '登录已过期 · 请重新授权';
    tone = 'danger';
  } else if (status.isNearExpiry) {
    label =
      status.remainingDays < 1
        ? '不足 1 天 · 即将过期'
        : `约剩 ${status.remainingDays} 天 · 即将过期`;
    tone = 'warn';
  } else {
    label = `约剩 ${status.remainingDays} 天 · 自动静默续期`;
    tone = 'good';
  }

  return {
    ...status,
    estimated: explicitExp === null,
    needsReauth: status.isExpired || status.isNearExpiry,
    label,
    tone,
  };
}

/**
 * Computes cached .cer / .p7b Profile expiry status using effective expiry `min(cert.notAfter, profile.notAfter)`
 * and dynamic `warnDays` (3 days when total validity <= 21 days for 14-day unverified signing; 14 days for 180-day verified).
 */
export function computeSigningExpiryStatus({
  certRec = null,
  profileRec = null,
  nowMs = Date.now(),
  warnDays = null,
  isUnverified = false,
} = {}) {
  const certNotBeforeMs = normalizeEpochMs(certRec?.notBefore);
  const certNotAfterMs = normalizeEpochMs(certRec?.notAfter);
  const profileNotBeforeMs = normalizeEpochMs(profileRec?.notBefore);
  const profileNotAfterMs = normalizeEpochMs(profileRec?.notAfter);

  const hasCertExpiry = certNotAfterMs !== null;
  const hasProfileExpiry = profileNotAfterMs !== null;
  if (!hasCertExpiry && !hasProfileExpiry) return null;

  // Effective expiry is strictly min(cert.notAfter, profile.notAfter)
  const effectiveNotAfterMs =
    hasCertExpiry && hasProfileExpiry
      ? Math.min(certNotAfterMs, profileNotAfterMs)
      : hasProfileExpiry
        ? profileNotAfterMs
        : certNotAfterMs;

  // Determine total validity span to pick dynamic warnDays (avoid Day-0 false warning on 14-day unverified)
  const spansMs = [];
  if (certNotBeforeMs !== null && certNotAfterMs !== null && certNotAfterMs > certNotBeforeMs) {
    spansMs.push(certNotAfterMs - certNotBeforeMs);
  }
  if (
    profileNotBeforeMs !== null &&
    profileNotAfterMs !== null &&
    profileNotAfterMs > profileNotBeforeMs
  ) {
    spansMs.push(profileNotAfterMs - profileNotBeforeMs);
  }
  const minSpanMs = spansMs.length > 0 ? Math.min(...spansMs) : null;
  const totalValidityDays = minSpanMs !== null ? Math.round(minSpanMs / MS_PER_DAY) : null;
  const isShortLived =
    (minSpanMs !== null && minSpanMs <= SHORT_LIVED_VALIDITY_THRESHOLD_DAYS * MS_PER_DAY) ||
    Boolean(isUnverified);

  const effectiveWarnDays =
    Number.isFinite(warnDays) && warnDays > 0
      ? warnDays
      : isShortLived
        ? UNVERIFIED_NEAR_EXPIRY_DAYS
        : PROFILE_NEAR_EXPIRY_DAYS;

  const profileStatus = hasProfileExpiry
    ? computeExpiryStatus(profileNotAfterMs, { nowMs, warnDays: effectiveWarnDays })
    : null;
  const certStatus = hasCertExpiry
    ? computeExpiryStatus(certNotAfterMs, { nowMs, warnDays: effectiveWarnDays })
    : null;
  const effectiveStatus = computeExpiryStatus(effectiveNotAfterMs, {
    nowMs,
    warnDays: effectiveWarnDays,
  });

  const source =
    hasCertExpiry && hasProfileExpiry
      ? certNotAfterMs <= profileNotAfterMs
        ? 'cert'
        : 'profile'
      : hasProfileExpiry
        ? 'profile'
        : 'cert';
  const certExpired = Boolean(hasCertExpiry && certStatus.isExpired);
  const certNearExpiry = Boolean(hasCertExpiry && !certExpired && certStatus.isNearExpiry);
  const profileExpired = Boolean(hasProfileExpiry && profileStatus.isExpired);
  const profileNearExpiry = Boolean(hasProfileExpiry && !profileExpired && profileStatus.isNearExpiry);
  const isExpired = effectiveStatus.isExpired || certExpired || profileExpired;
  const isNearExpiry = !isExpired && effectiveStatus.isNearExpiry;
  const needsRenewal = isExpired || isNearExpiry;
  const remainingDays = effectiveStatus.remainingDays;

  // When the cert itself is expired OR near-expiry (e.g. 14-day unverified cert),
  // reusing it leaves min(cert.notAfter, profile.notAfter) unchanged -> require cert reissue!
  const canReuseCert = Boolean(certRec?.certId) && !certExpired && !certNearExpiry;
  const requiresCertReissue = !canReuseCert;
  const subject = source === 'profile' ? 'Profile' : '证书';
  let badgeText = '';
  let tone = 'good';
  if (certExpired) {
    badgeText = '证书已过期';
    tone = 'danger';
  } else if (profileExpired) {
    badgeText = 'Profile 已过期';
    tone = 'danger';
  } else if (isNearExpiry) {
    badgeText =
      remainingDays < 1
        ? `${subject} 不足 1 天`
        : `${subject} 剩余 ${remainingDays} 天`;
    tone = 'warn';
  } else {
    badgeText = `${subject} 剩余 ${remainingDays} 天`;
    tone = 'good';
  }

  return {
    source,
    hasCachedProfile: Boolean(profileRec?.profileP7bBase64),
    hasCachedCert: Boolean(certRec?.certId),
    certId: String(certRec?.certId || ''),
    effectiveNotAfterMs,
    profileNotAfterMs,
    certNotAfterMs,
    profileRemainingDays: profileStatus?.remainingDays ?? null,
    certRemainingDays: certStatus?.remainingDays ?? null,
    totalValidityDays,
    warnDays: effectiveWarnDays,
    isShortLived,
    remainingDays,
    isExpired,
    certExpired,
    certNearExpiry,
    profileExpired,
    profileNearExpiry,
    isNearExpiry,
    needsRenewal,
    canReuseCert,
    requiresCertReissue,
    renewalAction: canReuseCert ? 'renew-profile' : 'reissue-cert',
    badgeText,
    tone,
  };
}

export function isProfileUsable(
  record,
  {
    bundleName,
    udid,
    requiredAcls = [],
    certId = '',
    certFingerprint = '',
    nowMs = Date.now(),
    minMarginMs = 5 * 60 * 1000,
  } = {}
) {
  if (!record || typeof record !== 'object') {
    return { usable: false, reason: 'missing' };
  }
  if (!record.profileP7bBase64) {
    return { usable: false, reason: 'empty_profile' };
  }
  if (bundleName && record.bundleName !== bundleName) {
    return { usable: false, reason: 'bundle_mismatch' };
  }
  if (udid && String(record.udid || '').toLowerCase() !== String(udid).toLowerCase()) {
    return { usable: false, reason: 'udid_mismatch' };
  }
  if (certId && record.certId && record.certId !== certId) {
    return { usable: false, reason: 'cert_mismatch' };
  }
  if (certFingerprint && record.certFingerprint && record.certFingerprint !== certFingerprint) {
    return { usable: false, reason: 'cert_fingerprint_mismatch' };
  }
  const notBeforeMs = normalizeEpochMs(record.notBefore);
  const notAfterMs = normalizeEpochMs(record.notAfter);
  if (notBeforeMs !== null && nowMs < notBeforeMs) {
    return { usable: false, reason: 'not_yet_valid' };
  }
  if (notAfterMs !== null && nowMs + minMarginMs >= notAfterMs) {
    return { usable: false, reason: 'expired' };
  }
  const allowed = new Set(Array.isArray(record.allowedAcls) ? record.allowedAcls : []);
  const missingAcls = (Array.isArray(requiredAcls) ? requiredAcls : []).filter(
    (acl) => acl && !allowed.has(acl)
  );
  if (missingAcls.length > 0) {
    return { usable: false, reason: 'missing_acls', missingAcls };
  }
  return { usable: true, reason: 'ok' };
}

function idbReqToPromise(req) {
  return new Promise((resolve, reject) => {
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error || new Error('IndexedDB request failed'));
  });
}

function txDone(tx) {
  return new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error || new Error('IndexedDB transaction failed'));
    tx.onabort = () => reject(tx.error || new Error('IndexedDB transaction aborted'));
  });
}

function createMemoryStores() {
  return {
    [STORE_META]: new Map(),
    [STORE_KEYS]: new Map(),
    [STORE_SECRETS]: new Map(),
    [STORE_CERTS]: new Map(),
    [STORE_PROFILES]: new Map(),
  };
}

function toUint8Array(val) {
  if (val instanceof Uint8Array) return val;
  if (ArrayBuffer.isView(val)) return new Uint8Array(val.buffer, val.byteOffset, val.byteLength);
  if (val instanceof ArrayBuffer) return new Uint8Array(val);
  return null;
}

function bytesEqual(a, b) {
  const ua = toUint8Array(a);
  const ub = toUint8Array(b);
  if (!ua || !ub || ua.length !== ub.length) return false;
  for (let i = 0; i < ua.length; i++) {
    if (ua[i] !== ub[i]) return false;
  }
  return true;
}

function isSameStagedRecord(current, staged) {
  if (!current || !staged || typeof current !== 'object' || typeof staged !== 'object') {
    return false;
  }
  if (staged.id !== undefined && current.id !== staged.id) return false;
  if (staged.key !== undefined && current.key !== staged.key) return false;
  if (staged.v !== undefined && current.v !== staged.v) return false;
  if (staged.algorithm !== undefined && current.algorithm !== staged.algorithm) return false;
  if (staged.fingerprint !== undefined && current.fingerprint !== staged.fingerprint) return false;
  if (staged.createdAt !== undefined && current.createdAt !== staged.createdAt) return false;
  if (staged.updatedAt !== undefined && current.updatedAt !== staged.updatedAt) return false;
  if (staged.iv && !bytesEqual(current.iv, staged.iv)) return false;
  if (staged.salt && !bytesEqual(current.salt, staged.salt)) return false;
  if (staged.ciphertext && !bytesEqual(current.ciphertext, staged.ciphertext)) return false;
  if (staged.wrappedPrivateKey && !bytesEqual(current.wrappedPrivateKey, staged.wrappedPrivateKey)) {
    return false;
  }
  if (staged.publicKeySpki && !bytesEqual(current.publicKeySpki, staged.publicKeySpki)) {
    return false;
  }
  return Boolean(staged.iv || staged.salt || staged.ciphertext || staged.wrappedPrivateKey);
}

export class PrivacyVault {
  constructor(options = {}) {
    this.dbName = options.dbName || DEFAULT_DB_NAME;
    this.crypto = options.cryptoObj || globalThis.crypto;
    this.indexedDB =
      options.indexedDBObj !== undefined
        ? options.indexedDBObj
        : options.indexedDB !== undefined
          ? options.indexedDB
          : globalThis.indexedDB;
    this.originLabel =
      options.originLabel ||
      (typeof globalThis.location === 'object' && globalThis.location?.origin
        ? globalThis.location.origin
        : 'http://127.0.0.1:41761');

    this._hasIdb = Boolean(this.indexedDB && typeof this.indexedDB.open === 'function');
    this._allowMemoryStorageForTest = Boolean(options.allowMemoryStorageForTest);
    this._dbPromise = null;
    this._memIdbFallback = this._hasIdb ? null : createMemoryStores();
    this._encoder = new TextEncoder();
    this._decoder = new TextDecoder();

    // Ephemeral RAM state — never serialized to IndexedDB
    this._vaultEpoch = 0;
    this._authWriteSeq = 0;
    this._enableVaultInFlight = false;
    this._mode = 'session-only'; // 'session-only' | 'passphrase'
    this._locked = false; // true when passphrase vault is locked
    this._masterKey = null; // PBKDF2-derived AES-256-GCM key (extractable: false) when unlocked
    this._sessionRamWrapKey = null; // Ephemeral RAM-only AES-256-GCM key for lossless migration on enablePassphraseVault
    this._ramWrappedKeys = new Map(); // id -> { id, algorithm, iv, wrappedPrivateKey, spkiBytes, unwrapAlg, importPubAlg, fingerprint, createdAt }
    this._ramKeys = new Map(); // id -> { id, algorithm, keyPair (extractable: false), publicKeyPem, publicKeySpkiBase64, fingerprint, createdAt }
    this._ramAuth = null;
    this._ramPrefs = null;
    this._ramCert = null;
    this._ramProfiles = new Map();
    this._ramPendingCleanups = null;
    this._ramOwnedCerts = null;
  }

  _requireSubtle() {
    if (!this.crypto || !this.crypto.subtle) {
      throw new Error(
        '当前浏览器环境不支持 WebCrypto（需要安全上下文，如 http://127.0.0.1:41761 或 HTTPS）'
      );
    }
    return this.crypto.subtle;
  }

  async _openDb() {
    if (this._memIdbFallback) {
      return null;
    }
    if (!this._dbPromise) {
      this._dbPromise = new Promise((resolve, reject) => {
        const req = this.indexedDB.open(this.dbName, DB_VERSION);
        req.onupgradeneeded = () => {
          const db = req.result;
          for (const storeName of [STORE_META, STORE_KEYS, STORE_SECRETS, STORE_CERTS]) {
            if (!db.objectStoreNames.contains(storeName)) {
              db.createObjectStore(storeName, { keyPath: 'id' });
            }
          }
          if (!db.objectStoreNames.contains(STORE_PROFILES)) {
            db.createObjectStore(STORE_PROFILES, { keyPath: 'key' });
          }
        };
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error || new Error('无法打开本地 IndexedDB 隐私保险箱'));
      });
    }
    return this._dbPromise;
  }

  async _idbGet(storeName, key) {
    if (this._memIdbFallback) {
      return this._memIdbFallback[storeName].get(key) ?? null;
    }
    const db = await this._openDb();
    const tx = db.transaction(storeName, 'readonly');
    const val = await idbReqToPromise(tx.objectStore(storeName).get(key));
    return val ?? null;
  }

  async _idbPut(storeName, record, { expectedEpoch = null, expectedAuthWriteSeq = null } = {}) {
    if (this._memIdbFallback) {
      if (expectedEpoch !== null && this._vaultEpoch !== expectedEpoch) return false;
      if (expectedAuthWriteSeq !== null && this._authWriteSeq !== expectedAuthWriteSeq) {
        return false;
      }
      const k = storeName === STORE_PROFILES ? record.key : record.id;
      this._memIdbFallback[storeName].set(k, record);
      return true;
    }
    const db = await this._openDb();
    if (expectedEpoch !== null && this._vaultEpoch !== expectedEpoch) return false;
    if (expectedAuthWriteSeq !== null && this._authWriteSeq !== expectedAuthWriteSeq) {
      return false;
    }
    const tx = db.transaction(storeName, 'readwrite');
    tx.objectStore(storeName).put(record);
    await txDone(tx);
    return true;
  }

  async _idbDelete(storeName, key, { expectedEpoch = null, expectedAuthWriteSeq = null } = {}) {
    if (this._memIdbFallback) {
      if (expectedEpoch !== null && this._vaultEpoch !== expectedEpoch) return false;
      if (expectedAuthWriteSeq !== null && this._authWriteSeq !== expectedAuthWriteSeq) {
        return false;
      }
      this._memIdbFallback[storeName].delete(key);
      return true;
    }
    const db = await this._openDb();
    if (expectedEpoch !== null && this._vaultEpoch !== expectedEpoch) return false;
    if (expectedAuthWriteSeq !== null && this._authWriteSeq !== expectedAuthWriteSeq) {
      return false;
    }
    const tx = db.transaction(storeName, 'readwrite');
    tx.objectStore(storeName).delete(key);
    await txDone(tx);
    return true;
  }

  async _idbGetAll(storeName) {
    if (this._memIdbFallback) {
      return Array.from(this._memIdbFallback[storeName].values());
    }
    const db = await this._openDb();
    const tx = db.transaction(storeName, 'readonly');
    const list = await idbReqToPromise(tx.objectStore(storeName).getAll());
    return Array.isArray(list) ? list : [];
  }

  async _idbClearAll() {
    if (this._memIdbFallback) {
      this._memIdbFallback = createMemoryStores();
      return;
    }
    const db = await this._openDb();
    const stores = [STORE_META, STORE_KEYS, STORE_SECRETS, STORE_CERTS, STORE_PROFILES];
    const tx = db.transaction(stores, 'readwrite');
    for (const s of stores) {
      tx.objectStore(s).clear();
    }
    await txDone(tx);
  }

  /**
   * Deletes ONLY keys that were staged by the failed operation AND whose stored record
   * still matches this operation's exact staged fields (never clobbering records
   * committed by another transaction).
   * P0-3: Performs get -> exact compare -> delete inside a SINGLE IDB `readwrite`
   * transaction across all touched stores so concurrent commits can NEVER be deleted!
   */
  async _rollbackStagedOps(ops) {
    if (!Array.isArray(ops) || ops.length === 0) return;
    const validOps = [];
    for (let i = ops.length - 1; i >= 0; i--) {
      const op = ops[i];
      if (!op || !op.store || !op.record) continue;
      const key = op.store === STORE_PROFILES ? op.record.key : op.record.id;
      if (!key) continue;
      validOps.push({ store: op.store, key, record: op.record });
    }
    if (validOps.length === 0) return;

    if (this._memIdbFallback) {
      for (const op of validOps) {
        const current = this._memIdbFallback[op.store].get(op.key) ?? null;
        if (isSameStagedRecord(current, op.record)) {
          this._memIdbFallback[op.store].delete(op.key);
        }
      }
      return;
    }

    try {
      const db = await this._openDb();
      const stores = Array.from(new Set(validOps.map((op) => op.store)));
      await new Promise((resolve) => {
        try {
          const tx = db.transaction(stores, 'readwrite');
          tx.oncomplete = () => resolve();
          tx.onerror = () => resolve();
          tx.onabort = () => resolve();

          for (const op of validOps) {
            const store = tx.objectStore(op.store);
            const getReq = store.get(op.key);
            getReq.onsuccess = () => {
              const current = getReq.result ?? null;
              if (isSameStagedRecord(current, op.record)) {
                store.delete(op.key);
              }
            };
          }
        } catch {
          resolve();
        }
      });
    } catch {
      // Best-effort single-transaction scoped cleanup of staged keys only
    }
  }

  /**
   * Executes multiple store writes atomically inside a single multi-store IDB `readwrite` transaction.
   * When `failIfKeyExists` is supplied (e.g. `{ store: STORE_META, key: META_ID_VAULT }`), checks
   * that key FIRST inside the SAME `readwrite` transaction and aborts with `VAULT_ALREADY_INITIALIZED`
   * if it already exists — eliminating cross-instance concurrent overwrite races!
   * When _idbPut has been overridden (e.g. unit test fault injection), executes via _idbPut
   * sequentially and rolls back ONLY keys written by this call in a single `readwrite` tx when clearOnFail is true.
   */
  async _idbAtomicPutAll(
    ops,
    { expectedEpoch = null, clearOnFail = false, failIfKeyExists = null } = {}
  ) {
    if (!Array.isArray(ops) || ops.length === 0) return true;
    if (expectedEpoch !== null && this._vaultEpoch !== expectedEpoch) return false;

    const makeAlreadyExistsErr = () => {
      const err = new Error(
        failIfKeyExists?.errorMessage || '检测到保险箱已由其他会话初始化，已中止覆盖写入'
      );
      err.code = failIfKeyExists?.errorCode || 'VAULT_ALREADY_INITIALIZED';
      err.status = failIfKeyExists?.status || 409;
      return err;
    };

    // Respect subclass/test overrides of _idbPut while preserving strictly scoped single-tx rollback
    if (this._idbPut !== PrivacyVault.prototype._idbPut) {
      if (failIfKeyExists && failIfKeyExists.store && failIfKeyExists.key) {
        const existing = await this._idbGet(failIfKeyExists.store, failIfKeyExists.key);
        if (existing) {
          throw makeAlreadyExistsErr();
        }
      }
      const writtenOps = [];
      try {
        for (const op of ops) {
          if (expectedEpoch !== null && this._vaultEpoch !== expectedEpoch) {
            if (clearOnFail) await this._rollbackStagedOps(writtenOps);
            return false;
          }
          const ok = await this._idbPut(op.store, op.record, { expectedEpoch });
          if (ok === false) {
            if (clearOnFail) await this._rollbackStagedOps(writtenOps);
            return false;
          }
          writtenOps.push(op);
        }
        return true;
      } catch (err) {
        if (clearOnFail) {
          await this._rollbackStagedOps(writtenOps);
        }
        throw err;
      }
    }

    if (this._memIdbFallback) {
      if (expectedEpoch !== null && this._vaultEpoch !== expectedEpoch) return false;
      if (
        failIfKeyExists &&
        failIfKeyExists.store &&
        failIfKeyExists.key &&
        this._memIdbFallback[failIfKeyExists.store].has(failIfKeyExists.key)
      ) {
        throw makeAlreadyExistsErr();
      }
      for (const op of ops) {
        const k = op.store === STORE_PROFILES ? op.record.key : op.record.id;
        this._memIdbFallback[op.store].set(k, op.record);
      }
      return true;
    }

    const db = await this._openDb();
    if (expectedEpoch !== null && this._vaultEpoch !== expectedEpoch) return false;
    const storeSet = new Set(ops.map((op) => op.store));
    if (failIfKeyExists?.store) {
      storeSet.add(failIfKeyExists.store);
    }
    const stores = Array.from(storeSet);
    const tx = db.transaction(stores, 'readwrite');
    let guardError = null;
    const completion = new Promise((resolve, reject) => {
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(guardError || tx.error || new Error('IndexedDB transaction failed'));
      tx.onabort = () => reject(guardError || tx.error || new Error('IndexedDB transaction aborted'));
    });

    const enqueuePuts = () => {
      for (const op of ops) {
        tx.objectStore(op.store).put(op.record);
      }
    };

    try {
      if (failIfKeyExists && failIfKeyExists.store && failIfKeyExists.key) {
        const checkReq = tx.objectStore(failIfKeyExists.store).get(failIfKeyExists.key);
        checkReq.onsuccess = () => {
          if (checkReq.result) {
            guardError = makeAlreadyExistsErr();
            try {
              tx.abort?.();
            } catch {
              // ignore abort error
            }
            return;
          }
          if (expectedEpoch !== null && this._vaultEpoch !== expectedEpoch) {
            const abortErr = new Error('保险箱状态在写入前发生变更，已中止启用');
            abortErr.code = 'OPERATION_ABORTED';
            guardError = abortErr;
            try {
              tx.abort?.();
            } catch {
              // ignore abort error
            }
            return;
          }
          try {
            enqueuePuts();
          } catch (putErr) {
            guardError = putErr;
            try {
              tx.abort?.();
            } catch {
              // ignore abort error
            }
          }
        };
      } else {
        enqueuePuts();
      }
      await completion;
      return true;
    } catch (err) {
      try {
        tx.abort?.();
      } catch {
        // ignore abort errors if tx already finished/aborted
      }
      completion.catch(() => {});
      if (err?.code === (failIfKeyExists?.errorCode || 'VAULT_ALREADY_INITIALIZED')) {
        throw err;
      }
      if (clearOnFail) {
        await this._rollbackStagedOps(ops);
      }
      throw err;
    }
  }

  async _sha256Hex(bytes) {
    const subtle = this._requireSubtle();
    const digest = await subtle.digest('SHA-256', bytes);
    return bytesToHex(new Uint8Array(digest));
  }

  async _deriveMasterKey(passphrase, salt, iterations = PBKDF2_ITERATIONS) {
    const subtle = this._requireSubtle();
    const baseKey = await subtle.importKey(
      'raw',
      this._encoder.encode(String(passphrase)),
      'PBKDF2',
      false,
      ['deriveKey']
    );
    return subtle.deriveKey(
      { name: 'PBKDF2', hash: 'SHA-256', salt, iterations },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt', 'wrapKey', 'unwrapKey']
    );
  }

  async _encryptJson(aadSuffix, obj, keyOverride = null) {
    const key = keyOverride || this._masterKey;
    if (!key) {
      throw new Error('持久化保险箱未解锁');
    }
    const subtle = this._requireSubtle();
    const iv = new Uint8Array(12);
    this.crypto.getRandomValues(iv);
    const aad = this._encoder.encode(`${AAD_PREFIX}${aadSuffix}`);
    const plaintext = this._encoder.encode(JSON.stringify(obj));
    const ciphertext = await subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 },
      key,
      plaintext
    );
    return { iv, ciphertext: new Uint8Array(ciphertext) };
  }

  async _decryptJson(aadSuffix, record, keyOverride = null) {
    const key = keyOverride || this._masterKey;
    if (!key) {
      const err = new Error('持久化保险箱已锁定，请先输入本地口令解锁');
      err.code = 'VAULT_LOCKED';
      throw err;
    }
    const subtle = this._requireSubtle();
    const iv = record.iv instanceof Uint8Array ? record.iv : new Uint8Array(record.iv);
    const ct =
      record.ciphertext instanceof Uint8Array
        ? record.ciphertext
        : new Uint8Array(record.ciphertext);
    const aad = this._encoder.encode(`${AAD_PREFIX}${aadSuffix}`);
    const plain = await subtle.decrypt(
      { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 },
      key,
      ct
    );
    return JSON.parse(this._decoder.decode(plain));
  }

  /**
   * Returns current persistence/lock mode:
   * - 'session-only': no passphrase vault exists in IDB (all keys/tokens stay RAM-only)
   * - 'locked': encrypted passphrase vault exists in IDB and awaits unlockVault(passphrase)
   * - 'unlocked': passphrase vault unlocked in RAM (keys unwrapped as extractable: false)
   */
  async getPersistenceState() {
    if (!this.hasPersistentIndexedDB()) {
      this._mode = 'session-only';
      this._locked = false;
      return 'session-only';
    }
    if (this._masterKey && this._mode === 'passphrase' && !this._locked) {
      return 'unlocked';
    }
    const header = await this._idbGet(STORE_META, META_ID_VAULT);
    if (header) {
      this._mode = 'passphrase';
      this._locked = true;
      return 'locked';
    }
    this._mode = 'session-only';
    this._locked = false;
    return 'session-only';
  }

  getPersistenceMode() {
    return this._mode;
  }

  getVaultEpoch() {
    return this._vaultEpoch;
  }

  hasPersistentIndexedDB() {
    return this._hasIdb || this._allowMemoryStorageForTest;
  }

  isRecoverableVault() {
    return (
      this.hasPersistentIndexedDB() &&
      Boolean(this._masterKey) &&
      this._mode === 'passphrase' &&
      !this._locked
    );
  }

  isVaultUnlocked() {
    return this.isRecoverableVault();
  }

  isPersistentUnlocked() {
    return this.isRecoverableVault();
  }

  isLocked() {
    return !this._masterKey || this._locked;
  }

  /**
   * Alias for enablePassphraseVault(passphrase).
   */
  async enablePersistence(passphrase) {
    return this.enablePassphraseVault(passphrase);
  }

  /**
   * Enables a new passphrase-protected persistent vault (PBKDF2-SHA256 -> AES-256-GCM).
   * - Requires real IndexedDB (fails closed with IDB_UNAVAILABLE in memory-fallback mode).
   * - Serialized via `_enableVaultInFlight` (rejects concurrent enable calls with VAULT_ENABLE_IN_PROGRESS).
   * - Atomically stages & commits ALL IDB writes BEFORE mutating `_mode`, `_locked`, `_masterKey`,
   *   or clearing any in-memory session key; scoped rollback deletes ONLY keys staged by this operation.
   */
  async enablePassphraseVault(passphrase) {
    if (!this.hasPersistentIndexedDB()) {
      const err = new Error(
        '当前浏览器环境不支持持久化 IndexedDB，无法启用可恢复口令保险库（已拒绝降级到易失内存存储）。'
      );
      err.code = 'IDB_UNAVAILABLE';
      err.status = 503;
      throw err;
    }
    if (this._enableVaultInFlight) {
      const err = new Error('本地口令保险库正在初始化，请等待当前操作完成后重试。');
      err.code = 'VAULT_ENABLE_IN_PROGRESS';
      err.status = 409;
      throw err;
    }

    const clean = String(passphrase || '');
    this._enableVaultInFlight = true;
    let delegateToUnlock = false;
    try {
      const existing = await this._idbGet(STORE_META, META_ID_VAULT);
      if (existing) {
        delegateToUnlock = true;
      } else {
        const strength = assessPassphraseStrength(clean);
        if (!strength.ok) {
          const err = new Error('请输入本地口令（不能为空或纯空格）');
          err.code = 'EMPTY_PASSPHRASE';
          throw err;
        }

        const startEpoch = this._vaultEpoch;

        // Phase 1: Pure preparation (ZERO mutations to _mode, _locked, _masterKey, _ramKeys, or IDB!)
        const salt = new Uint8Array(16);
        this.crypto.getRandomValues(salt);
        const masterKey = await this._deriveMasterKey(clean, salt, PBKDF2_ITERATIONS);
        if (this._vaultEpoch !== startEpoch) {
          const err = new Error('保险箱状态在初始化过程中发生变更，已中止启用');
          err.code = 'OPERATION_ABORTED';
          throw err;
        }

        const checkEnc = await this._encryptJson('master-check', { check: MASTER_CHECK_TEXT }, masterKey);
        const headerRecord = {
          id: META_ID_VAULT,
          v: 2,
          kdf: 'pbkdf2-sha256',
          iterations: PBKDF2_ITERATIONS,
          salt,
          iv: checkEnc.iv,
          ciphertext: checkEnc.ciphertext,
          createdAt: Date.now(),
        };

        const hadSessionKeys = this._ramKeys.size > 0;
        const hadSessionSigningKey = this._ramKeys.has(KEY_ID_SIGNING);
        let migratedSigningKey = false;
        let migratedHdcKey = false;

        const priorWrapKey = this._sessionRamWrapKey;
        const priorWrappedEntries = Array.from(this._ramWrappedKeys.entries());
        const migratedIds = new Set();
        const stagedOps = [];
        const stagedRamKeys = new Map();

        if (priorWrapKey && priorWrappedEntries.length > 0) {
          const subtle = this._requireSubtle();
          for (const [keyId, entry] of priorWrappedEntries) {
            const sessionAad = this._encoder.encode(`${AAD_PREFIX}ram-wrap:${keyId}`);
            const tempPrivateKey = await subtle.unwrapKey(
              'pkcs8',
              entry.wrappedPrivateKey,
              priorWrapKey,
              { name: 'AES-GCM', iv: entry.iv, additionalData: sessionAad, tagLength: 128 },
              entry.unwrapAlg,
              true,
              ['sign']
            );
            const persistIv = new Uint8Array(12);
            this.crypto.getRandomValues(persistIv);
            const persistAad = this._encoder.encode(`${AAD_PREFIX}wrap:${keyId}`);
            const wrappedBuf = await subtle.wrapKey(
              'pkcs8',
              tempPrivateKey,
              masterKey,
              { name: 'AES-GCM', iv: persistIv, additionalData: persistAad, tagLength: 128 }
            );
            const wrappedPrivateKey = new Uint8Array(wrappedBuf);

            stagedOps.push({
              store: STORE_KEYS,
              record: {
                id: keyId,
                v: 2,
                algorithm: entry.algorithm,
                iv: persistIv,
                wrappedPrivateKey,
                publicKeySpki: entry.spkiBytes,
                fingerprint: entry.fingerprint,
                createdAt: entry.createdAt,
              },
            });

            // Pre-unwrap into RAM as non-extractable (stored in staged map, NOT committed yet!)
            const privateKey = await subtle.unwrapKey(
              'pkcs8',
              wrappedPrivateKey,
              masterKey,
              { name: 'AES-GCM', iv: persistIv, additionalData: persistAad, tagLength: 128 },
              entry.unwrapAlg,
              false,
              ['sign']
            );
            const publicKey = await subtle.importKey(
              'spki',
              entry.spkiBytes,
              entry.importPubAlg,
              true,
              ['verify']
            );
            stagedRamKeys.set(keyId, {
              id: keyId,
              algorithm: entry.algorithm,
              keyPair: { privateKey, publicKey },
              publicKeyPem: formatPem('PUBLIC KEY', entry.spkiBytes),
              publicKeySpkiBase64: bytesToBase64(entry.spkiBytes),
              fingerprint: entry.fingerprint,
              createdAt: entry.createdAt,
            });
            migratedIds.add(keyId);
            if (keyId === KEY_ID_SIGNING) migratedSigningKey = true;
            if (keyId === KEY_ID_HDC) migratedHdcKey = true;
          }
        }

        const orphanedSessionCert = Boolean(
          hadSessionSigningKey && !migratedSigningKey && this._ramCert
        );
        if (!(hadSessionSigningKey && !migratedSigningKey)) {
          if (this._ramCert) {
            const certEnc = await this._encryptJson(`cert:${CERT_ID_DEV}`, this._ramCert, masterKey);
            stagedOps.push({
              store: STORE_CERTS,
              record: {
                id: CERT_ID_DEV,
                v: 2,
                iv: certEnc.iv,
                ciphertext: certEnc.ciphertext,
                updatedAt: this._ramCert.updatedAt || Date.now(),
              },
            });
          }
          for (const prof of this._ramProfiles.values()) {
            const idbKey = await this._sha256Hex(this._encoder.encode(prof.key));
            const profEnc = await this._encryptJson(`profile:${idbKey}`, prof, masterKey);
            stagedOps.push({
              store: STORE_PROFILES,
              record: {
                key: idbKey,
                v: 2,
                iv: profEnc.iv,
                ciphertext: profEnc.ciphertext,
                updatedAt: prof.updatedAt || Date.now(),
              },
            });
          }
          if (Array.isArray(this._ramOwnedCerts) && this._ramOwnedCerts.length > 0) {
            const ownedEnc = await this._encryptJson(
              `secret:${SECRET_ID_OWNED_CERTS}`,
              this._ramOwnedCerts,
              masterKey
            );
            stagedOps.push({
              store: STORE_SECRETS,
              record: {
                id: SECRET_ID_OWNED_CERTS,
                v: 2,
                iv: ownedEnc.iv,
                ciphertext: ownedEnc.ciphertext,
                updatedAt: Date.now(),
              },
            });
          }
        }

        if (this._ramAuth) {
          const authEnc = await this._encryptJson(
            `secret:${SECRET_ID_AUTH}`,
            this._ramAuth,
            masterKey
          );
          stagedOps.push({
            store: STORE_SECRETS,
            record: {
              id: SECRET_ID_AUTH,
              v: 2,
              iv: authEnc.iv,
              ciphertext: authEnc.ciphertext,
              updatedAt: Date.now(),
            },
          });
        }
        if (this._ramPrefs) {
          const prefsEnc = await this._encryptJson(
            `secret:${SECRET_ID_PREFS}`,
            this._ramPrefs,
            masterKey
          );
          stagedOps.push({
            store: STORE_SECRETS,
            record: {
              id: SECRET_ID_PREFS,
              v: 2,
              iv: prefsEnc.iv,
              ciphertext: prefsEnc.ciphertext,
              updatedAt: Date.now(),
            },
          });
        }
        if (Array.isArray(this._ramPendingCleanups) && this._ramPendingCleanups.length > 0) {
          const cleanEnc = await this._encryptJson(
            `secret:${SECRET_ID_PENDING_CLEANUPS}`,
            this._ramPendingCleanups,
            masterKey
          );
          stagedOps.push({
            store: STORE_SECRETS,
            record: {
              id: SECRET_ID_PENDING_CLEANUPS,
              v: 2,
              iv: cleanEnc.iv,
              ciphertext: cleanEnc.ciphertext,
              updatedAt: Date.now(),
            },
          });
        }

        // Write vault header LAST in staged ops so metadata never exists without all wrapped records
        stagedOps.push({ store: STORE_META, record: headerRecord });

        if (this._vaultEpoch !== startEpoch) {
          const err = new Error('保险箱状态在写入前发生变更，已中止启用');
          err.code = 'OPERATION_ABORTED';
          throw err;
        }

        // Phase 2: Single atomic IDB `readwrite` transaction across `meta` + all touched stores:
        // checks `meta.vault_header` FIRST inside the SAME transaction and aborts with
        // `VAULT_ALREADY_INITIALIZED` if another concurrent instance initialized it first!
        const committed = await this._idbAtomicPutAll(stagedOps, {
          expectedEpoch: startEpoch,
          clearOnFail: true,
          failIfKeyExists: {
            store: STORE_META,
            key: META_ID_VAULT,
            errorCode: 'VAULT_ALREADY_INITIALIZED',
            status: 409,
            errorMessage: '检测到保险箱已由其他会话初始化，已中止覆盖写入',
          },
        });
        if (!committed || this._vaultEpoch !== startEpoch) {
          await this._rollbackStagedOps(stagedOps);
          const err = new Error('保险箱原子提交中断，原有内存密钥已完整保留，请重试。');
          err.code = 'VAULT_MIGRATION_ABORTED';
          throw err;
        }

        const verifiedHeader = await this._idbGet(STORE_META, META_ID_VAULT);
        if (!verifiedHeader || !isSameStagedRecord(verifiedHeader, headerRecord)) {
          await this._rollbackStagedOps(stagedOps);
          const err = new Error('保险箱元数据提交核验失败，原有内存密钥已完整保留，请重试。');
          err.code = 'VAULT_MIGRATION_VERIFY_FAILED';
          throw err;
        }
        if (migratedSigningKey) {
          const stagedSignOp = stagedOps.find(
            (op) => op.store === STORE_KEYS && op.record?.id === KEY_ID_SIGNING
          );
          const verifiedKey = await this._idbGet(STORE_KEYS, KEY_ID_SIGNING);
          if (
            !verifiedKey ||
            !verifiedKey.wrappedPrivateKey ||
            (stagedSignOp && !isSameStagedRecord(verifiedKey, stagedSignOp.record))
          ) {
            await this._rollbackStagedOps(stagedOps);
            const err = new Error('签名私钥持久化核验失败，原有内存密钥已完整保留，请重试。');
            err.code = 'VAULT_MIGRATION_VERIFY_FAILED';
            throw err;
          }
        }
        if (this._vaultEpoch !== startEpoch) {
          await this._rollbackStagedOps(stagedOps);
          const err = new Error('保险箱在核验阶段被重置或锁定，已中止启用。');
          err.code = 'OPERATION_ABORTED';
          throw err;
        }

        // Phase 3: Commit in-memory state synchronously ONLY AFTER atomic IDB commit succeeded!
        this._vaultEpoch += 1;
        this._masterKey = masterKey;
        this._mode = 'passphrase';
        this._locked = false;

        for (const [keyId, rec] of stagedRamKeys.entries()) {
          this._ramKeys.set(keyId, rec);
        }

        // Drop ephemeral RAM wrap key ONLY now that persistence is verified
        this._sessionRamWrapKey = null;
        this._ramWrappedKeys.clear();

        let rotatedSessionKeys = false;
        for (const keyId of Array.from(this._ramKeys.keys())) {
          if (!migratedIds.has(keyId)) {
            this._ramKeys.delete(keyId);
            rotatedSessionKeys = true;
          }
        }
        if (hadSessionSigningKey && !migratedSigningKey) {
          this._ramCert = null;
          this._ramProfiles.clear();
          this._ramOwnedCerts = null;
        }

        return {
          unlocked: true,
          created: true,
          passphraseWeakWarning: !strength.strong,
          migratedSigningKey,
          migratedHdcKey,
          rotatedSessionKeys: rotatedSessionKeys || (hadSessionKeys && migratedIds.size === 0),
          orphanedSessionCert,
        };
      }
    } finally {
      this._enableVaultInFlight = false;
    }

    if (delegateToUnlock) {
      return this.unlockVault(clean);
    }
    return null;
  }

  /**
   * Unlocks an existing passphrase-protected IndexedDB vault.
   * Unwraps stored private keys into RAM as extractable: false.
   */
  async unlockVault(passphrase) {
    if (!this.hasPersistentIndexedDB()) {
      const err = new Error(
        '当前浏览器环境不支持持久化 IndexedDB，无法解锁或启用可恢复口令保险库。'
      );
      err.code = 'IDB_UNAVAILABLE';
      err.status = 503;
      throw err;
    }
    if (this._enableVaultInFlight) {
      const err = new Error('本地口令保险库正在初始化，请等待当前操作完成后重试。');
      err.code = 'VAULT_ENABLE_IN_PROGRESS';
      err.status = 409;
      throw err;
    }
    const clean = String(passphrase || '');
    if (!clean.trim()) {
      const err = new Error('请输入本地口令（不能为空或纯空格）');
      err.code = 'EMPTY_PASSPHRASE';
      throw err;
    }
    const startEpoch = this._vaultEpoch;
    const header = await this._idbGet(STORE_META, META_ID_VAULT);
    if (this._vaultEpoch !== startEpoch) {
      const err = new Error('保险箱状态在解锁过程中发生变更，已中止解锁');
      err.code = 'OPERATION_ABORTED';
      throw err;
    }
    if (!header) {
      return this.enablePassphraseVault(clean);
    }

    const salt = header.salt instanceof Uint8Array ? header.salt : new Uint8Array(header.salt);
    const masterKey = await this._deriveMasterKey(
      clean,
      salt,
      header.iterations || PBKDF2_ITERATIONS
    );
    if (this._vaultEpoch !== startEpoch) {
      const err = new Error('保险箱状态在派生密钥过程中发生变更，已中止解锁');
      err.code = 'OPERATION_ABORTED';
      throw err;
    }

    try {
      const check = await this._decryptJson('master-check', header, masterKey);
      if (check?.check !== MASTER_CHECK_TEXT) {
        throw new Error('口令校验失败');
      }
    } catch {
      const err = new Error('本地保险箱解锁口令不正确');
      err.code = 'INVALID_PASSPHRASE';
      throw err;
    }
    if (this._vaultEpoch !== startEpoch) {
      const err = new Error('保险箱状态在解锁校验完成后发生变更，已中止解锁');
      err.code = 'OPERATION_ABORTED';
      throw err;
    }

    this._vaultEpoch += 1;
    const unlockedEpoch = this._vaultEpoch;
    this._masterKey = masterKey;
    this._mode = 'passphrase';
    this._locked = false;

    // Eagerly unwrap stored keys into RAM as extractable: false
    this._ramKeys.clear();
    await this._unwrapStoredKeyIfPresent(KEY_ID_HDC);
    if (this._vaultEpoch !== unlockedEpoch || this._locked || this._masterKey !== masterKey) {
      const err = new Error('保险箱在解封密钥期间已锁定，解锁已中止');
      err.code = 'OPERATION_ABORTED';
      throw err;
    }
    await this._unwrapStoredKeyIfPresent(KEY_ID_SIGNING);
    if (this._vaultEpoch !== unlockedEpoch || this._locked || this._masterKey !== masterKey) {
      const err = new Error('保险箱在解封密钥期间已锁定，解锁已中止');
      err.code = 'OPERATION_ABORTED';
      throw err;
    }
    return { unlocked: true, created: false };
  }

  /**
   * Locks the vault in RAM immediately (wipes derived master key & unwrapped handles)
   * without deleting the encrypted IndexedDB blobs.
   */
  lockVault() {
    this._vaultEpoch += 1;
    this._authWriteSeq += 1;
    this._masterKey = null;
    if (this._mode === 'passphrase') {
      this._locked = true;
    }
    this._sessionRamWrapKey = null;
    this._ramWrappedKeys.clear();
    this._ramKeys.clear();
    this._ramAuth = null;
    this._ramPrefs = null;
    this._ramCert = null;
    this._ramProfiles.clear();
    this._ramPendingCleanups = null;
    this._ramOwnedCerts = null;
  }

  async _ensureSessionRamWrapKey() {
    if (this._sessionRamWrapKey) {
      return this._sessionRamWrapKey;
    }
    const opEpoch = this._vaultEpoch;
    const subtle = this._requireSubtle();
    const wrapKey = await subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      false,
      ['wrapKey', 'unwrapKey']
    );
    if (this._vaultEpoch !== opEpoch) {
      const err = new Error('保险箱状态已变更，会话封装密钥生成已中止');
      err.code = 'OPERATION_ABORTED';
      throw err;
    }
    this._sessionRamWrapKey = wrapKey;
    return this._sessionRamWrapKey;
  }

  async _generateSessionMigratableKey(id, algorithmLabel, genParams, unwrapAlg, importPubAlg) {
    const opEpoch = this._vaultEpoch;
    if (this._locked) {
      const err = new Error('保险箱已锁定，禁止在锁定状态下生成密钥');
      err.code = 'VAULT_LOCKED';
      throw err;
    }
    const subtle = this._requireSubtle();
    const ramWrapKey = await this._ensureSessionRamWrapKey();
    const tempPair = await subtle.generateKey(genParams, true, ['sign', 'verify']);
    const spkiBytes = new Uint8Array(await subtle.exportKey('spki', tempPair.publicKey));
    const iv = new Uint8Array(12);
    this.crypto.getRandomValues(iv);
    const aad = this._encoder.encode(`${AAD_PREFIX}ram-wrap:${id}`);
    const wrappedBuf = await subtle.wrapKey(
      'pkcs8',
      tempPair.privateKey,
      ramWrapKey,
      { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 }
    );
    const wrappedPrivateKey = new Uint8Array(wrappedBuf);
    const fingerprint = (await this._sha256Hex(spkiBytes)).slice(0, 16);
    const createdAt = Date.now();

    // Unwrap immediately into RAM as non-extractable so runtime handles stay extractable: false
    const privateKey = await subtle.unwrapKey(
      'pkcs8',
      wrappedPrivateKey,
      ramWrapKey,
      { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 },
      unwrapAlg,
      false,
      ['sign']
    );
    const publicKey = await subtle.importKey('spki', spkiBytes, importPubAlg, true, ['verify']);

    if (this._vaultEpoch !== opEpoch || this._locked) {
      const err = new Error('保险箱状态已变更，已放弃写入内存密钥句柄');
      err.code = 'OPERATION_ABORTED';
      throw err;
    }

    this._ramWrappedKeys.set(id, {
      id,
      algorithm: algorithmLabel,
      iv,
      wrappedPrivateKey,
      spkiBytes,
      unwrapAlg,
      importPubAlg,
      fingerprint,
      createdAt,
    });
    const rec = {
      id,
      algorithm: algorithmLabel,
      keyPair: { privateKey, publicKey },
      publicKeyPem: formatPem('PUBLIC KEY', spkiBytes),
      publicKeySpkiBase64: bytesToBase64(spkiBytes),
      fingerprint,
      createdAt,
    };
    this._ramKeys.set(id, rec);
    return rec;
  }

  async _wrapAndPersistKey(id, algorithmLabel, genParams, unwrapAlg, importPubAlg) {
    const opEpoch = this._vaultEpoch;
    const masterKey = this._masterKey;
    if (!masterKey || this._locked) {
      const err = new Error('持久化保险箱已锁定，无法生成或封装私钥');
      err.code = 'VAULT_LOCKED';
      throw err;
    }
    const subtle = this._requireSubtle();
    // Generate extractable ONLY inside this local closure to wrap with PBKDF2 AES-GCM,
    // then immediately unwrap back as extractable: false and never retain the temp key.
    const tempPair = await subtle.generateKey(genParams, true, ['sign', 'verify']);
    const spkiBytes = new Uint8Array(await subtle.exportKey('spki', tempPair.publicKey));
    const iv = new Uint8Array(12);
    this.crypto.getRandomValues(iv);
    const aad = this._encoder.encode(`${AAD_PREFIX}wrap:${id}`);
    const wrappedBuf = await subtle.wrapKey(
      'pkcs8',
      tempPair.privateKey,
      masterKey,
      { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 }
    );
    const wrappedPrivateKey = new Uint8Array(wrappedBuf);
    const fingerprint = (await this._sha256Hex(spkiBytes)).slice(0, 16);
    const createdAt = Date.now();

    if (this._vaultEpoch !== opEpoch || this._locked || this._masterKey !== masterKey) {
      const err = new Error('保险箱在封装私钥期间已锁定，操作已中止');
      err.code = 'OPERATION_ABORTED';
      throw err;
    }

    // Store ONLY encrypted ciphertext + public SPKI in IndexedDB (ZERO live CryptoKey objects!)
    const wrote = await this._idbPut(
      STORE_KEYS,
      {
        id,
        v: 2,
        algorithm: algorithmLabel,
        iv,
        wrappedPrivateKey,
        publicKeySpki: spkiBytes,
        fingerprint,
        createdAt,
      },
      { expectedEpoch: opEpoch }
    );
    if (!wrote || this._vaultEpoch !== opEpoch || this._locked || this._masterKey !== masterKey) {
      const err = new Error('保险箱在写入私钥密文期间已锁定，已中止解封');
      err.code = 'OPERATION_ABORTED';
      throw err;
    }

    // Unwrap immediately into RAM as non-extractable
    const privateKey = await subtle.unwrapKey(
      'pkcs8',
      wrappedPrivateKey,
      masterKey,
      { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 },
      unwrapAlg,
      false,
      ['sign']
    );
    const publicKey = await subtle.importKey('spki', spkiBytes, importPubAlg, true, ['verify']);
    if (this._vaultEpoch !== opEpoch || this._locked || this._masterKey !== masterKey) {
      const err = new Error('保险箱在解封私钥期间已锁定，已拒绝写入内存句柄');
      err.code = 'OPERATION_ABORTED';
      throw err;
    }
    const rec = {
      id,
      algorithm: algorithmLabel,
      keyPair: { privateKey, publicKey },
      publicKeyPem: formatPem('PUBLIC KEY', spkiBytes),
      publicKeySpkiBase64: bytesToBase64(spkiBytes),
      fingerprint,
      createdAt,
    };
    this._ramKeys.set(id, rec);
    return rec;
  }

  async _unwrapStoredKeyIfPresent(id) {
    const opEpoch = this._vaultEpoch;
    const masterKey = this._masterKey;
    if (!masterKey || this._locked) return null;
    const stored = await this._idbGet(STORE_KEYS, id);
    if (this._vaultEpoch !== opEpoch || this._locked || this.isLocked() || this._masterKey !== masterKey) {
      return null;
    }
    if (!stored || !stored.wrappedPrivateKey || !stored.publicKeySpki) {
      return null;
    }
    const subtle = this._requireSubtle();
    const isRsa = id === KEY_ID_HDC;
    const unwrapAlg = isRsa
      ? { name: 'RSA-PSS', hash: 'SHA-512' }
      : { name: 'ECDSA', namedCurve: 'P-256' };
    const importPubAlg = unwrapAlg;

    const iv = stored.iv instanceof Uint8Array ? stored.iv : new Uint8Array(stored.iv);
    const wrapped =
      stored.wrappedPrivateKey instanceof Uint8Array
        ? stored.wrappedPrivateKey
        : new Uint8Array(stored.wrappedPrivateKey);
    const spkiBytes =
      stored.publicKeySpki instanceof Uint8Array
        ? stored.publicKeySpki
        : new Uint8Array(stored.publicKeySpki);
    const aad = this._encoder.encode(`${AAD_PREFIX}wrap:${id}`);

    const privateKey = await subtle.unwrapKey(
      'pkcs8',
      wrapped,
      masterKey,
      { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 },
      unwrapAlg,
      false,
      ['sign']
    );
    const publicKey = await subtle.importKey('spki', spkiBytes, importPubAlg, true, ['verify']);
    const fingerprint = stored.fingerprint || (await this._sha256Hex(spkiBytes)).slice(0, 16);
    if (this._vaultEpoch !== opEpoch || this._locked || this.isLocked() || this._masterKey !== masterKey) {
      return null;
    }
    const rec = {
      id,
      algorithm: stored.algorithm,
      keyPair: { privateKey, publicKey },
      publicKeyPem: formatPem('PUBLIC KEY', spkiBytes),
      publicKeySpkiBase64: bytesToBase64(spkiBytes),
      fingerprint,
      createdAt: stored.createdAt || Date.now(),
    };
    this._ramKeys.set(id, rec);
    return rec;
  }

  /**
   * Non-extractable RSA-3072-PSS (SHA-512) keypair for Wireless HDC auth.
   * - Unlocked passphrase vault: wrapped PKCS#8 ciphertext in IDB, unwrapped non-extractable in RAM.
   * - Session-only (default): non-extractable in RAM only (losslessly migratable if persistence is enabled later).
   */
  async getOrCreateHdcKeyPair() {
    const opEpoch = this._vaultEpoch;
    const cached = this._ramKeys.get(KEY_ID_HDC);
    if (cached && cached.keyPair && cached.publicKeyPem) {
      return cached;
    }
    if (this._masterKey) {
      const unwrapped = await this._unwrapStoredKeyIfPresent(KEY_ID_HDC);
      if (this._vaultEpoch !== opEpoch || this._locked) {
        const err = new Error('保险箱状态已变更或已锁定，已放弃缓存 HDC 私钥');
        err.code = 'OPERATION_ABORTED';
        throw err;
      }
      if (unwrapped) return unwrapped;
      return this._wrapAndPersistKey(
        KEY_ID_HDC,
        'RSA-3072-PSS-SHA512',
        {
          name: 'RSA-PSS',
          modulusLength: 3072,
          publicExponent: new Uint8Array([1, 0, 1]),
          hash: 'SHA-512',
        },
        { name: 'RSA-PSS', hash: 'SHA-512' },
        { name: 'RSA-PSS', hash: 'SHA-512' }
      );
    }

    return this._generateSessionMigratableKey(
      KEY_ID_HDC,
      'RSA-3072-PSS-SHA512',
      {
        name: 'RSA-PSS',
        modulusLength: 3072,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: 'SHA-512',
      },
      { name: 'RSA-PSS', hash: 'SHA-512' },
      { name: 'RSA-PSS', hash: 'SHA-512' }
    );
  }

  /**
   * Signs the 20-byte HDC tokenRSA challenge using RSA-PSS (saltLength: 64).
   */
  async signHdcChallenge(challengeBase64) {
    const subtle = this._requireSubtle();
    const record = await this.getOrCreateHdcKeyPair();
    const challengeBytes = base64ToBytes(challengeBase64);
    const sigBuf = await subtle.sign(
      { name: 'RSA-PSS', saltLength: 64 },
      record.keyPair.privateKey,
      challengeBytes
    );
    return bytesToBase64(new Uint8Array(sigBuf));
  }

  /**
   * Strict read-only lookup for an existing ECDSA P-256 signing keypair.
   * NEVER auto-generates a new keypair! All renewal & expiry rescue paths MUST call this.
   */
  async getExistingSigningKeyPair() {
    const opEpoch = this._vaultEpoch;
    const cached = this._ramKeys.get(KEY_ID_SIGNING);
    if (cached && cached.keyPair) {
      return cached;
    }
    if (this._masterKey) {
      const unwrapped = await this._unwrapStoredKeyIfPresent(KEY_ID_SIGNING);
      if (this._vaultEpoch !== opEpoch || this._locked) {
        return null;
      }
      if (unwrapped) return unwrapped;
    }
    return null;
  }

  /**
   * Non-extractable ECDSA P-256 (SHA-256) keypair for HAP v3 / CodeSign signing.
   * - Unlocked passphrase vault: wrapped PKCS#8 ciphertext in IDB, unwrapped non-extractable in RAM.
   * - Session-only (default): non-extractable in RAM only (losslessly migratable if persistence is enabled later).
   * P0-5: Captures `opEpoch = this._vaultEpoch` BEFORE any async lookup/unwrap and strictly requires
   * `opEpoch === this._vaultEpoch && !this._locked` before caching any private key into `_ramKeys`.
   */
  async getOrCreateSigningKeyPair(generatorFn = null) {
    const opEpoch = this._vaultEpoch;
    const startedUnlocked = Boolean(this._masterKey && !this._locked);
    if (this._locked) {
      const err = new Error('持久化保险箱已锁定，无法获取或生成签名私钥');
      err.code = 'VAULT_LOCKED';
      throw err;
    }
    const existing = await this.getExistingSigningKeyPair();
    if (this._vaultEpoch !== opEpoch || this._locked) {
      const err = new Error('保险箱状态已变更或已锁定，已放弃缓存签名私钥');
      err.code = 'OPERATION_ABORTED';
      throw err;
    }
    if (existing) {
      return existing;
    }
    if (startedUnlocked || this._masterKey) {
      return this._wrapAndPersistKey(
        KEY_ID_SIGNING,
        'ECDSA-P256-SHA256',
        { name: 'ECDSA', namedCurve: 'P-256' },
        { name: 'ECDSA', namedCurve: 'P-256' },
        { name: 'ECDSA', namedCurve: 'P-256' }
      );
    }

    if (typeof generatorFn !== 'function') {
      return this._generateSessionMigratableKey(
        KEY_ID_SIGNING,
        'ECDSA-P256-SHA256',
        { name: 'ECDSA', namedCurve: 'P-256' },
        { name: 'ECDSA', namedCurve: 'P-256' },
        { name: 'ECDSA', namedCurve: 'P-256' }
      );
    }

    const subtle = this._requireSubtle();
    const generated = await generatorFn();
    if (this._vaultEpoch !== opEpoch || this._locked) {
      const err = new Error('保险箱状态已变更，已放弃写入内存签名密钥');
      err.code = 'OPERATION_ABORTED';
      throw err;
    }
    const keyPair =
      generated && generated.keyPair && generated.keyPair.privateKey
        ? generated.keyPair
        : generated;
    if (!keyPair || !keyPair.privateKey || !keyPair.publicKey) {
      throw new Error('生成 ECDSA P-256 签名密钥对失败');
    }
    if (keyPair.privateKey.extractable !== false) {
      throw new Error('安全策略拒绝可导出的签名私钥');
    }
    const spki = new Uint8Array(await subtle.exportKey('spki', keyPair.publicKey));
    const fingerprint = (await this._sha256Hex(spki)).slice(0, 16);
    if (this._vaultEpoch !== opEpoch || this._locked) {
      const err = new Error('保险箱状态已变更，已放弃写入内存签名密钥');
      err.code = 'OPERATION_ABORTED';
      throw err;
    }
    const rec = {
      id: KEY_ID_SIGNING,
      algorithm: 'ECDSA-P256-SHA256',
      keyPair,
      publicKeyPem: formatPem('PUBLIC KEY', spki),
      publicKeySpkiBase64: bytesToBase64(spki),
      fingerprint,
      createdAt: Date.now(),
    };
    this._ramKeys.set(KEY_ID_SIGNING, rec);
    return rec;
  }

  /**
   * Saves Huawei auth session:
   * - Requires unlocked passphrase vault to persist into IndexedDB (PBKDF2 + AES-256-GCM).
   * - Otherwise keeps session in RAM only (never written to IDB without passphrase protection).
   */
  async saveAuthSession(session) {
    if (!session || !session.jwtToken) {
      throw new Error('无效的华为登录会话（缺少 jwtToken）');
    }
    const rawSiteId = String(session.siteId || '').trim();
    const rawSite = String(session.site || '').trim().toLowerCase();
    const region = normalizeAuthRegion({
      region: session.region,
      siteId: rawSiteId,
      site: rawSite,
    });
    const site =
      rawSite === 'global' || rawSite === 'cn'
        ? rawSite
        : region === 'GLOBAL'
          ? 'global'
          : 'cn';
    const siteId = rawSiteId || (region === 'GLOBAL' ? '7' : '1');
    const payload = {
      jwtToken: String(session.jwtToken),
      accessToken: String(session.accessToken || ''),
      userId: String(session.userId || ''),
      siteId,
      site,
      region,
      obtainedAt: Number.isFinite(session.obtainedAt) ? session.obtainedAt : Date.now(),
    };
    if (typeof session.realName === 'boolean') {
      payload.realName = session.realName;
    }
    if (typeof session.nationalCode === 'string' && session.nationalCode.trim()) {
      payload.nationalCode = session.nationalCode.trim();
    }
    if (Number.isFinite(session.jwtExpiresAt) && session.jwtExpiresAt > 0) {
      payload.jwtExpiresAt = session.jwtExpiresAt;
    }
    const opEpoch = this._vaultEpoch;
    const writeSeq = ++this._authWriteSeq;
    const masterKey = this._masterKey;
    let persisted = false;
    if (masterKey) {
      const enc = await this._encryptJson(`secret:${SECRET_ID_AUTH}`, payload, masterKey);
      if (
        this._vaultEpoch !== opEpoch ||
        this._authWriteSeq !== writeSeq ||
        this._masterKey !== masterKey ||
        this.isLocked()
      ) {
        return {
          userIdMasked: maskIdentifier(payload.userId),
          site: payload.site,
          siteId: payload.siteId,
          obtainedAt: payload.obtainedAt,
          persisted: false,
          stale: true,
        };
      }
      const wrote = await this._idbPut(
        STORE_SECRETS,
        {
          id: SECRET_ID_AUTH,
          v: 2,
          iv: enc.iv,
          ciphertext: enc.ciphertext,
          updatedAt: Date.now(),
        },
        { expectedEpoch: opEpoch, expectedAuthWriteSeq: writeSeq }
      );
      if (
        !wrote ||
        this._vaultEpoch !== opEpoch ||
        this._authWriteSeq !== writeSeq ||
        this._masterKey !== masterKey ||
        this.isLocked()
      ) {
        return {
          userIdMasked: maskIdentifier(payload.userId),
          site: payload.site,
          siteId: payload.siteId,
          obtainedAt: payload.obtainedAt,
          persisted: false,
          stale: true,
        };
      }
      this._ramAuth = payload;
      persisted = true;
    } else {
      this._ramAuth = payload;
    }
    return {
      userIdMasked: maskIdentifier(payload.userId),
      site: payload.site,
      siteId: payload.siteId,
      obtainedAt: payload.obtainedAt,
      persisted,
    };
  }

  async clearAuthSession() {
    const opEpoch = ++this._vaultEpoch;
    const writeSeq = ++this._authWriteSeq;
    this._ramAuth = null;
    await this._idbDelete(STORE_SECRETS, SECRET_ID_AUTH, {
      expectedEpoch: opEpoch,
      expectedAuthWriteSeq: writeSeq,
    });
    return this._vaultEpoch === opEpoch && this._authWriteSeq === writeSeq;
  }

  async hasAuthSession() {
    if (this._ramAuth) return true;
    const rec = await this._idbGet(STORE_SECRETS, SECRET_ID_AUTH);
    return Boolean(rec && rec.ciphertext && rec.iv);
  }

  async loadAuthSession() {
    const opEpoch = this._vaultEpoch;
    if (this._ramAuth) {
      return { ...this._ramAuth };
    }
    const encrypted = await this._idbGet(STORE_SECRETS, SECRET_ID_AUTH);
    if (this._vaultEpoch !== opEpoch) {
      return null;
    }
    if (!encrypted || !encrypted.ciphertext || !encrypted.iv) {
      return null;
    }
    const payload = await this._decryptJson(`secret:${SECRET_ID_AUTH}`, encrypted);
    if (this._vaultEpoch !== opEpoch || this.isLocked()) {
      return null;
    }
    this._ramAuth = payload;
    return { ...payload };
  }

  async getAuthSession() {
    return this.loadAuthSession();
  }

  _buildCertRecord(certRecord) {
    const signKey = this._ramKeys.get(KEY_ID_SIGNING);
    return {
      id: CERT_ID_DEV,
      certId: String(certRecord.certId || '').trim(),
      teamId: String(certRecord.teamId || '').trim(),
      userId: String(certRecord.userId || this._ramAuth?.userId || '').trim(),
      certObjectId: String(certRecord.certObjectId || '').trim(),
      certChainPem: String(certRecord.certChainPem),
      fingerprintSha256: String(certRecord.fingerprintSha256 || '').trim(),
      spkiBase64: String(certRecord.spkiBase64 || signKey?.publicKeySpkiBase64 || '').trim(),
      keyFingerprint: String(certRecord.keyFingerprint || signKey?.fingerprint || '').trim(),
      notBefore: Number.isFinite(certRecord.notBefore) ? certRecord.notBefore : null,
      notAfter: Number.isFinite(certRecord.notAfter) ? certRecord.notAfter : null,
      site: certRecord.site === 'global' ? 'global' : 'cn',
      updatedAt: Date.now(),
    };
  }

  _mergeOwnedCertList(existingList, certRec) {
    const list = Array.isArray(existingList) ? [...existingList] : [];
    const certId = String(certRec?.certId || '').trim();
    if (!certId) return list;
    const prev = list.find((item) => item && item.certId === certId) || null;
    const entry = {
      certId,
      teamId: String(certRec.teamId || prev?.teamId || '').trim(),
      userId: String(certRec.userId || prev?.userId || '').trim(),
      certObjectId: String(certRec.certObjectId || prev?.certObjectId || '').trim(),
      fingerprintSha256: String(certRec.fingerprintSha256 || prev?.fingerprintSha256 || '').trim(),
      spkiBase64: String(certRec.spkiBase64 || prev?.spkiBase64 || '').trim(),
      keyFingerprint: String(certRec.keyFingerprint || prev?.keyFingerprint || '').trim(),
      notBefore: Number.isFinite(certRec.notBefore)
        ? certRec.notBefore
        : Number.isFinite(prev?.notBefore)
          ? prev.notBefore
          : null,
      notAfter: Number.isFinite(certRec.notAfter)
        ? certRec.notAfter
        : Number.isFinite(prev?.notAfter)
          ? prev.notAfter
          : null,
      updatedAt: certRec.updatedAt || Date.now(),
    };
    const filtered = list.filter((item) => item && item.certId !== certId);
    filtered.push(entry);
    return filtered.slice(-MAX_OWNED_CERT_RECORDS);
  }

  async loadOwnedCerts() {
    const opEpoch = this._vaultEpoch;
    if (Array.isArray(this._ramOwnedCerts)) {
      return this._ramOwnedCerts.map((item) => ({ ...item }));
    }
    if (!this._masterKey) {
      return [];
    }
    const encrypted = await this._idbGet(STORE_SECRETS, SECRET_ID_OWNED_CERTS);
    if (this._vaultEpoch !== opEpoch || this.isLocked()) {
      return [];
    }
    if (!encrypted || !encrypted.ciphertext || !encrypted.iv) {
      this._ramOwnedCerts = [];
      return [];
    }
    try {
      const dec = await this._decryptJson(`secret:${SECRET_ID_OWNED_CERTS}`, encrypted);
      if (this._vaultEpoch !== opEpoch || this.isLocked()) {
        return [];
      }
      const normalized = Array.isArray(dec) ? dec.filter((x) => x && x.certId) : [];
      this._ramOwnedCerts = normalized;
      return normalized.map((item) => ({ ...item }));
    } catch {
      return [];
    }
  }

  async listOwnedCerts() {
    return this.loadOwnedCerts();
  }

  async saveDeveloperCert(certRecord) {
    if (!certRecord || !certRecord.certChainPem) {
      throw new Error('缺少开发调试证书 PEM');
    }
    const opEpoch = this._vaultEpoch;
    const masterKey = this._masterKey;
    const rec = this._buildCertRecord(certRecord);
    const existingOwned = await this.loadOwnedCerts().catch(() => []);
    if (!rec.certObjectId && rec.certId) {
      const prevOwned = existingOwned.find((item) => item && item.certId === rec.certId);
      if (prevOwned?.certObjectId) {
        rec.certObjectId = String(prevOwned.certObjectId).trim();
      }
    }
    const nextOwned = this._mergeOwnedCertList(existingOwned, rec);
    if (masterKey) {
      const enc = await this._encryptJson(`cert:${CERT_ID_DEV}`, rec, masterKey);
      const ownedEnc = await this._encryptJson(
        `secret:${SECRET_ID_OWNED_CERTS}`,
        nextOwned,
        masterKey
      );
      if (this._vaultEpoch !== opEpoch || this._masterKey !== masterKey || this.isLocked()) {
        return rec;
      }
      const wrote = await this._idbAtomicPutAll(
        [
          {
            store: STORE_CERTS,
            record: {
              id: CERT_ID_DEV,
              v: 2,
              iv: enc.iv,
              ciphertext: enc.ciphertext,
              updatedAt: rec.updatedAt,
            },
          },
          {
            store: STORE_SECRETS,
            record: {
              id: SECRET_ID_OWNED_CERTS,
              v: 2,
              iv: ownedEnc.iv,
              ciphertext: ownedEnc.ciphertext,
              updatedAt: rec.updatedAt,
            },
          },
        ],
        { expectedEpoch: opEpoch }
      );
      if (!wrote || this._vaultEpoch !== opEpoch || this._masterKey !== masterKey || this.isLocked()) {
        return rec;
      }
      this._ramCert = rec;
      this._ramOwnedCerts = nextOwned;
    } else {
      this._ramCert = rec;
      this._ramOwnedCerts = nextOwned;
    }
    return rec;
  }

  /**
   * Atomically persists developer cert + owned-cert registry + verified .p7b profile
   * (+ optional pending remote profile cleanup entry) in ONE IndexedDB transaction so
   * remote profile cleanup NEVER runs before vault persistence AND pending cleanup is
   * safely persisted across lock/reload even if cleanup fails or aborts before delete.
   */
  async saveCertAndProfile(
    certRecord,
    bundleName,
    udid,
    profileRecord,
    { pendingProfileCleanup = null } = {}
  ) {
    if (!certRecord || !certRecord.certChainPem) {
      throw new Error('缺少开发调试证书 PEM');
    }
    const opEpoch = this._vaultEpoch;
    const masterKey = this._masterKey;
    const key = makeProfileCacheKey(bundleName, udid);
    const certRec = this._buildCertRecord(certRecord);
    const profileRec = {
      key,
      bundleName: String(bundleName).trim(),
      udid: String(udid).trim().toLowerCase(),
      profileId: String(profileRecord.profileId || ''),
      certId: String(profileRecord.certId || ''),
      certFingerprint: String(profileRecord.certFingerprint || ''),
      teamId: String(profileRecord.teamId || ''),
      appIdentifier: String(profileRecord.appIdentifier || ''),
      profileP7bBase64: String(profileRecord.profileP7bBase64 || ''),
      notBefore: Number.isFinite(profileRecord.notBefore) ? profileRecord.notBefore : null,
      notAfter: Number.isFinite(profileRecord.notAfter) ? profileRecord.notAfter : null,
      allowedAcls: Array.isArray(profileRecord.allowedAcls)
        ? [...profileRecord.allowedAcls]
        : [],
      updatedAt: Date.now(),
    };
    const existingOwned = await this.loadOwnedCerts().catch(() => []);
    if (!certRec.certObjectId && certRec.certId) {
      const prevOwned = existingOwned.find((item) => item && item.certId === certRec.certId);
      if (prevOwned?.certObjectId) {
        certRec.certObjectId = String(prevOwned.certObjectId).trim();
      }
    }
    const nextOwned = this._mergeOwnedCertList(existingOwned, certRec);

    const cleanupTeam = String(pendingProfileCleanup?.teamId || '').trim();
    const cleanupProfile = String(pendingProfileCleanup?.profileId || '').trim();
    const hasPendingCleanup = Boolean(cleanupTeam && cleanupProfile);
    let nextPendingCleanups = null;
    if (hasPendingCleanup) {
      const existingCleanups = await this.loadPendingProfileCleanups().catch(() => []);
      const deduped = existingCleanups.filter(
        (item) => !(item.teamId === cleanupTeam && item.profileId === cleanupProfile)
      );
      deduped.push({
        teamId: cleanupTeam,
        profileId: cleanupProfile,
        userId: String(pendingProfileCleanup?.userId || '').trim(),
        siteId: String(pendingProfileCleanup?.siteId || '').trim(),
        createdAt: Date.now(),
      });
      nextPendingCleanups = deduped.slice(-MAX_PENDING_PROFILE_CLEANUPS);
    }

    if (masterKey) {
      const idbKey = await this._sha256Hex(this._encoder.encode(key));
      if (this._vaultEpoch !== opEpoch || this._masterKey !== masterKey || this.isLocked()) {
        const err = new Error('保险箱已锁定或状态已变更，证书与 Profile 保存已中止');
        err.code = 'OPERATION_ABORTED';
        throw err;
      }
      const encPromises = [
        this._encryptJson(`cert:${CERT_ID_DEV}`, certRec, masterKey),
        this._encryptJson(`profile:${idbKey}`, profileRec, masterKey),
        this._encryptJson(`secret:${SECRET_ID_OWNED_CERTS}`, nextOwned, masterKey),
      ];
      if (nextPendingCleanups !== null) {
        encPromises.push(
          this._encryptJson(`secret:${SECRET_ID_PENDING_CLEANUPS}`, nextPendingCleanups, masterKey)
        );
      }
      const [certEnc, profEnc, ownedEnc, cleanupEnc] = await Promise.all(encPromises);
      if (this._vaultEpoch !== opEpoch || this._masterKey !== masterKey || this.isLocked()) {
        const err = new Error('保险箱已锁定或状态已变更，证书与 Profile 保存已中止');
        err.code = 'OPERATION_ABORTED';
        throw err;
      }
      const atomicOps = [
        {
          store: STORE_CERTS,
          record: {
            id: CERT_ID_DEV,
            v: 2,
            iv: certEnc.iv,
            ciphertext: certEnc.ciphertext,
            updatedAt: certRec.updatedAt,
          },
        },
        {
          store: STORE_PROFILES,
          record: {
            key: idbKey,
            v: 2,
            iv: profEnc.iv,
            ciphertext: profEnc.ciphertext,
            updatedAt: profileRec.updatedAt,
          },
        },
        {
          store: STORE_SECRETS,
          record: {
            id: SECRET_ID_OWNED_CERTS,
            v: 2,
            iv: ownedEnc.iv,
            ciphertext: ownedEnc.ciphertext,
            updatedAt: certRec.updatedAt,
          },
        },
      ];
      if (cleanupEnc) {
        atomicOps.push({
          store: STORE_SECRETS,
          record: {
            id: SECRET_ID_PENDING_CLEANUPS,
            v: 2,
            iv: cleanupEnc.iv,
            ciphertext: cleanupEnc.ciphertext,
            updatedAt: certRec.updatedAt,
          },
        });
      }
      const wrote = await this._idbAtomicPutAll(atomicOps, { expectedEpoch: opEpoch });
      if (!wrote || this._vaultEpoch !== opEpoch || this._masterKey !== masterKey || this.isLocked()) {
        const err = new Error('保险箱已锁定或状态已变更，证书与 Profile 持久化未提交');
        err.code = 'OPERATION_ABORTED';
        throw err;
      }
      this._ramCert = certRec;
      this._ramProfiles.set(key, profileRec);
      this._ramOwnedCerts = nextOwned;
      if (nextPendingCleanups !== null) {
        this._ramPendingCleanups = nextPendingCleanups;
      }
    } else {
      this._ramCert = certRec;
      this._ramProfiles.set(key, profileRec);
      this._ramOwnedCerts = nextOwned;
      if (nextPendingCleanups !== null) {
        this._ramPendingCleanups = nextPendingCleanups;
      }
    }
    return { certRec, profileRec };
  }

  async loadDeveloperCert() {
    const opEpoch = this._vaultEpoch;
    if (this._ramCert) {
      return this._ramCert;
    }
    if (!this._masterKey) {
      return null;
    }
    const encrypted = await this._idbGet(STORE_CERTS, CERT_ID_DEV);
    if (this._vaultEpoch !== opEpoch || this.isLocked()) {
      return null;
    }
    if (!encrypted || !encrypted.ciphertext) {
      return null;
    }
    const rec = await this._decryptJson(`cert:${CERT_ID_DEV}`, encrypted);
    if (this._vaultEpoch !== opEpoch || this.isLocked()) {
      return null;
    }
    this._ramCert = rec;
    return rec;
  }

  async clearDeveloperCert() {
    const opEpoch = this._vaultEpoch;
    this._ramCert = null;
    if (this._masterKey) {
      await this._idbDelete(STORE_CERTS, CERT_ID_DEV, { expectedEpoch: opEpoch });
    }
    return true;
  }

  async saveProfile(bundleName, udid, profileRecord) {
    const opEpoch = this._vaultEpoch;
    const masterKey = this._masterKey;
    const key = makeProfileCacheKey(bundleName, udid);
    const rec = {
      key,
      bundleName: String(bundleName).trim(),
      udid: String(udid).trim().toLowerCase(),
      profileId: String(profileRecord.profileId || ''),
      certId: String(profileRecord.certId || ''),
      certFingerprint: String(profileRecord.certFingerprint || ''),
      teamId: String(profileRecord.teamId || ''),
      appIdentifier: String(profileRecord.appIdentifier || ''),
      profileP7bBase64: String(profileRecord.profileP7bBase64 || ''),
      notBefore: Number.isFinite(profileRecord.notBefore) ? profileRecord.notBefore : null,
      notAfter: Number.isFinite(profileRecord.notAfter) ? profileRecord.notAfter : null,
      allowedAcls: Array.isArray(profileRecord.allowedAcls)
        ? [...profileRecord.allowedAcls]
        : [],
      updatedAt: Date.now(),
    };
    if (masterKey) {
      // Hash key so even bundleName::udid is not stored in plaintext in IndexedDB
      const idbKey = await this._sha256Hex(this._encoder.encode(key));
      if (this._vaultEpoch !== opEpoch || this._masterKey !== masterKey || this.isLocked()) {
        return rec;
      }
      const enc = await this._encryptJson(`profile:${idbKey}`, rec, masterKey);
      if (this._vaultEpoch !== opEpoch || this._masterKey !== masterKey || this.isLocked()) {
        return rec;
      }
      const wrote = await this._idbPut(
        STORE_PROFILES,
        {
          key: idbKey,
          v: 2,
          iv: enc.iv,
          ciphertext: enc.ciphertext,
          updatedAt: rec.updatedAt,
        },
        { expectedEpoch: opEpoch }
      );
      if (!wrote || this._vaultEpoch !== opEpoch || this._masterKey !== masterKey || this.isLocked()) {
        return rec;
      }
      this._ramProfiles.set(key, rec);
    } else {
      this._ramProfiles.set(key, rec);
    }
    return rec;
  }

  async loadProfile(bundleName, udid) {
    const opEpoch = this._vaultEpoch;
    const key = makeProfileCacheKey(bundleName, udid);
    if (this._ramProfiles.has(key)) {
      return this._ramProfiles.get(key);
    }
    if (!this._masterKey) {
      return null;
    }
    const idbKey = await this._sha256Hex(this._encoder.encode(key));
    if (this._vaultEpoch !== opEpoch || this.isLocked()) {
      return null;
    }
    const encrypted = await this._idbGet(STORE_PROFILES, idbKey);
    if (this._vaultEpoch !== opEpoch || this.isLocked()) {
      return null;
    }
    if (!encrypted || !encrypted.ciphertext) {
      return null;
    }
    const rec = await this._decryptJson(`profile:${idbKey}`, encrypted);
    if (this._vaultEpoch !== opEpoch || this.isLocked()) {
      return null;
    }
    this._ramProfiles.set(key, rec);
    return rec;
  }

  async deleteProfile(bundleName, udid) {
    const key = makeProfileCacheKey(bundleName, udid);
    this._ramProfiles.delete(key);
    if (this._masterKey) {
      const idbKey = await this._sha256Hex(this._encoder.encode(key));
      await this._idbDelete(STORE_PROFILES, idbKey);
    }
    return true;
  }

  async deleteProfilesByProfileId(profileId) {
    const cleanId = String(profileId || '').trim();
    if (!cleanId) return 0;
    let removed = 0;
    for (const [key, rec] of Array.from(this._ramProfiles.entries())) {
      if (rec && rec.profileId === cleanId) {
        this._ramProfiles.delete(key);
        if (this._masterKey) {
          const idbKey = await this._sha256Hex(this._encoder.encode(key));
          await this._idbDelete(STORE_PROFILES, idbKey);
        }
        removed += 1;
      }
    }
    if (this._masterKey) {
      const rows = await this._idbGetAll(STORE_PROFILES);
      for (const row of rows) {
        if (row && row.ciphertext && row.key) {
          try {
            const rec = await this._decryptJson(`profile:${row.key}`, row);
            if (rec && rec.profileId === cleanId) {
              this._ramProfiles.delete(rec.key);
              await this._idbDelete(STORE_PROFILES, row.key);
              removed += 1;
            }
          } catch {
            // Ignore unreadable rows
          }
        }
      }
    }
    return removed;
  }

  async listProfiles() {
    const opEpoch = this._vaultEpoch;
    if (!this._masterKey) {
      return Array.from(this._ramProfiles.values());
    }
    const rows = await this._idbGetAll(STORE_PROFILES);
    if (this._vaultEpoch !== opEpoch || this.isLocked()) {
      return [];
    }
    const out = [];
    for (const row of rows) {
      if (row && row.ciphertext && row.key) {
        const rec = await this._decryptJson(`profile:${row.key}`, row);
        if (this._vaultEpoch !== opEpoch || this.isLocked()) {
          return [];
        }
        this._ramProfiles.set(rec.key, rec);
        out.push(rec);
      }
    }
    return out;
  }

  /**
   * 1-click 「退出登录（清除内存与本机令牌）」:
   * Removes Huawei tokens from RAM & IndexedDB while preserving wrapped keys, .cer & .p7b cache.
   */
  async logoutClearTokens({ notifyBridge = null } = {}) {
    await this.clearAuthSession();
    let bridgeNotified = false;
    let bridgeError = null;
    if (typeof notifyBridge === 'function') {
      try {
        await notifyBridge();
        bridgeNotified = true;
      } catch (err) {
        bridgeError = err instanceof Error ? err.message : String(err);
      }
    }
    return {
      clearedLocal: true,
      bridgeNotified,
      bridgeError,
    };
  }

  async wipeVault(opts = {}) {
    return this.wipeAllIdentity(opts);
  }

  /**
   * 1-click 「彻底抹除密钥与远端证书」:
   * Optionally invokes remote cert deletion first (requiring explicit `true`),
   * then clears ALL RAM handles and ALL IndexedDB stores (including vault header).
   */
  async wipeAllIdentity({ deleteRemoteCert = false, onRemoteCertDelete = null } = {}) {
    this._vaultEpoch += 1;
    this._authWriteSeq += 1;
    let remoteAttempted = false;
    let remoteDeleted = false;
    let remoteError = null;

    if (deleteRemoteCert && typeof onRemoteCertDelete === 'function') {
      const cert = await this.loadDeveloperCert().catch(() => null);
      const ownedCerts = await this.loadOwnedCerts().catch(() => []);
      const localSigningKey = await this.getExistingSigningKeyPair().catch(() => null);
      const authSession = await this.loadAuthSession().catch(() => null);
      if (cert && cert.certId) {
        remoteAttempted = true;
        try {
          const res = await onRemoteCertDelete({
            certId: cert.certId,
            teamId: cert.teamId || '',
            cert,
            ownedCerts,
            localSigningKey,
            authSession,
          });
          remoteDeleted = res === true;
          if (!remoteDeleted) {
            remoteError = '远端证书删除回调未返回明确成功确认';
          }
        } catch (err) {
          remoteError = err instanceof Error ? err.message : String(err);
        }
      }
    }

    this.lockVault();
    this._mode = 'session-only';
    this._locked = false;
    await this._idbClearAll();
    return {
      clearedLocal: true,
      remoteAttempted,
      remoteDeleted,
      remoteError,
    };
  }

  async loadPendingProfileCleanups() {
    const opEpoch = this._vaultEpoch;
    if (Array.isArray(this._ramPendingCleanups)) {
      return this._ramPendingCleanups.map((item) => ({ ...item }));
    }
    if (!this._masterKey) {
      return [];
    }
    const encrypted = await this._idbGet(STORE_SECRETS, SECRET_ID_PENDING_CLEANUPS);
    if (this._vaultEpoch !== opEpoch || this.isLocked()) {
      return [];
    }
    if (!encrypted || !encrypted.ciphertext || !encrypted.iv) {
      this._ramPendingCleanups = [];
      return [];
    }
    try {
      const dec = await this._decryptJson(`secret:${SECRET_ID_PENDING_CLEANUPS}`, encrypted);
      if (this._vaultEpoch !== opEpoch || this.isLocked()) {
        return [];
      }
      const normalized = Array.isArray(dec)
        ? dec
            .filter((item) => item && item.teamId && item.profileId)
            .map((item) => ({
              teamId: String(item.teamId).trim(),
              profileId: String(item.profileId).trim(),
              userId: String(item.userId || '').trim(),
              siteId: String(item.siteId || '').trim(),
              createdAt: Number.isFinite(item.createdAt) ? item.createdAt : Date.now(),
            }))
        : [];
      this._ramPendingCleanups = normalized;
      return normalized.map((item) => ({ ...item }));
    } catch {
      return [];
    }
  }

  async _savePendingProfileCleanups(list) {
    const opEpoch = this._vaultEpoch;
    const masterKey = this._masterKey;
    const trimmed = (Array.isArray(list) ? list : []).slice(-MAX_PENDING_PROFILE_CLEANUPS);
    if (masterKey) {
      const enc = await this._encryptJson(
        `secret:${SECRET_ID_PENDING_CLEANUPS}`,
        trimmed,
        masterKey
      );
      if (this._vaultEpoch !== opEpoch || this._masterKey !== masterKey || this.isLocked()) {
        return trimmed;
      }
      const wrote = await this._idbPut(
        STORE_SECRETS,
        {
          id: SECRET_ID_PENDING_CLEANUPS,
          v: 2,
          iv: enc.iv,
          ciphertext: enc.ciphertext,
          updatedAt: Date.now(),
        },
        { expectedEpoch: opEpoch }
      );
      if (wrote && this._vaultEpoch === opEpoch && this._masterKey === masterKey && !this.isLocked()) {
        this._ramPendingCleanups = trimmed;
      }
      return trimmed;
    }
    this._ramPendingCleanups = trimmed;
    return trimmed;
  }

  async addPendingProfileCleanup({ teamId = '', profileId = '', userId = '', siteId = '' } = {}) {
    const cleanTeam = String(teamId || '').trim();
    const cleanProfile = String(profileId || '').trim();
    if (!cleanTeam || !cleanProfile) {
      return this.loadPendingProfileCleanups();
    }
    const existing = await this.loadPendingProfileCleanups();
    const deduped = existing.filter(
      (item) => !(item.teamId === cleanTeam && item.profileId === cleanProfile)
    );
    deduped.push({
      teamId: cleanTeam,
      profileId: cleanProfile,
      userId: String(userId || '').trim(),
      siteId: String(siteId || '').trim(),
      createdAt: Date.now(),
    });
    return this._savePendingProfileCleanups(deduped);
  }

  async removePendingProfileCleanup({ teamId = '', profileId = '' } = {}) {
    const cleanTeam = String(teamId || '').trim();
    const cleanProfile = String(profileId || '').trim();
    const existing = await this.loadPendingProfileCleanups();
    const next = existing.filter(
      (item) => !(item.teamId === cleanTeam && item.profileId === cleanProfile)
    );
    return this._savePendingProfileCleanups(next);
  }

  async clearPendingProfileCleanups() {
    return this._savePendingProfileCleanups([]);
  }

  async loadPreferences() {
    const opEpoch = this._vaultEpoch;
    if (this._ramPrefs) {
      return { ...DEFAULT_VAULT_PREFERENCES, ...this._ramPrefs };
    }
    if (!this._masterKey) {
      return { ...DEFAULT_VAULT_PREFERENCES };
    }
    const encrypted = await this._idbGet(STORE_SECRETS, SECRET_ID_PREFS);
    if (this._vaultEpoch !== opEpoch || this.isLocked()) {
      return { ...DEFAULT_VAULT_PREFERENCES };
    }
    if (!encrypted || !encrypted.ciphertext || !encrypted.iv) {
      return { ...DEFAULT_VAULT_PREFERENCES };
    }
    try {
      const dec = await this._decryptJson(`secret:${SECRET_ID_PREFS}`, encrypted);
      if (this._vaultEpoch !== opEpoch || this.isLocked()) {
        return { ...DEFAULT_VAULT_PREFERENCES };
      }
      const normalized = {
        devModeConfirmed: Boolean(dec?.devModeConfirmed),
        expiryReminderEnabled: Boolean(dec?.expiryReminderEnabled),
        autoRenewEnabled: Boolean(dec?.autoRenewEnabled),
      };
      this._ramPrefs = normalized;
      return { ...normalized };
    } catch {
      return { ...DEFAULT_VAULT_PREFERENCES };
    }
  }

  async savePreferences(patch = {}) {
    const opEpoch = this._vaultEpoch;
    const masterKey = this._masterKey;
    const current = await this.loadPreferences();
    const next = {
      devModeConfirmed:
        patch.devModeConfirmed !== undefined
          ? Boolean(patch.devModeConfirmed)
          : current.devModeConfirmed,
      expiryReminderEnabled:
        patch.expiryReminderEnabled !== undefined
          ? Boolean(patch.expiryReminderEnabled)
          : current.expiryReminderEnabled,
      autoRenewEnabled:
        patch.autoRenewEnabled !== undefined
          ? Boolean(patch.autoRenewEnabled)
          : current.autoRenewEnabled,
    };
    this._ramPrefs = next;
    if (masterKey) {
      const enc = await this._encryptJson(`secret:${SECRET_ID_PREFS}`, next, masterKey);
      if (this._vaultEpoch !== opEpoch || this._masterKey !== masterKey || this.isLocked()) {
        return { ...next, persisted: false };
      }
      const wrote = await this._idbPut(
        STORE_SECRETS,
        {
          id: SECRET_ID_PREFS,
          v: 2,
          iv: enc.iv,
          ciphertext: enc.ciphertext,
          updatedAt: Date.now(),
        },
        { expectedEpoch: opEpoch }
      );
      return { ...next, persisted: Boolean(wrote) };
    }
    return { ...next, persisted: false };
  }

  async getVaultSummary() {
    const persistenceState = await this.getPersistenceState();
    const idbAuthExists = Boolean(await this._idbGet(STORE_SECRETS, SECRET_ID_AUTH));
    const idbKeyRows = await this._idbGetAll(STORE_KEYS);
    const idbProfileRows = await this._idbGetAll(STORE_PROFILES);

    const hdcKey = this._ramKeys.get(KEY_ID_HDC);
    const signKey = this._ramKeys.get(KEY_ID_SIGNING);
    const cert = persistenceState === 'locked' ? null : await this.loadDeveloperCert().catch(() => null);
    const profiles = persistenceState === 'locked' ? [] : await this.listProfiles().catch(() => []);
    const preferences =
      persistenceState === 'locked'
        ? { ...DEFAULT_VAULT_PREFERENCES }
        : await this.loadPreferences().catch(() => ({ ...DEFAULT_VAULT_PREFERENCES }));
    const pendingProfileCleanups =
      persistenceState === 'locked'
        ? []
        : await this.loadPendingProfileCleanups().catch(() => []);

    return {
      origin: this.originLabel,
      storageMode: this._memIdbFallback ? 'memory-fallback' : 'indexeddb',
      isRecoverable: this.isRecoverableVault(),
      persistenceMode: persistenceState === 'session-only' ? 'session-only' : 'passphrase',
      persistenceState, // 'session-only' | 'locked' | 'unlocked'
      hasHdcKey: Boolean(hdcKey?.keyPair) || idbKeyRows.some((k) => k.id === KEY_ID_HDC),
      hdcFingerprint:
        hdcKey?.fingerprint || idbKeyRows.find((k) => k.id === KEY_ID_HDC)?.fingerprint || '',
      hasSigningKey: Boolean(signKey?.keyPair) || idbKeyRows.some((k) => k.id === KEY_ID_SIGNING),
      signingFingerprint:
        signKey?.fingerprint || idbKeyRows.find((k) => k.id === KEY_ID_SIGNING)?.fingerprint || '',
      signingSpkiBase64: signKey?.publicKeySpkiBase64 || '',
      hasAuthSession: Boolean(this._ramAuth) || idbAuthExists,
      hasPersistedAuthSession: idbAuthExists,
      preferences,
      pendingProfileCleanupCount: pendingProfileCleanups.length,
      pendingProfileCleanups: pendingProfileCleanups.map((p) => ({
        teamId: p.teamId,
        profileId: p.profileId,
      })),
      cert: cert
        ? {
            certIdMasked: maskIdentifier(cert.certId, 4, 4),
            certId: cert.certId,
            teamIdMasked: maskIdentifier(cert.teamId, 3, 3),
            userIdMasked: maskIdentifier(cert.userId, 4, 4),
            notBefore: cert.notBefore,
            notAfter: cert.notAfter,
            fingerprintShort: (cert.fingerprintSha256 || '').slice(0, 16),
          }
        : null,
      profileCount: persistenceState === 'locked' ? idbProfileRows.length : profiles.length,
      profiles: profiles.map((p) => ({
        bundleName: p.bundleName,
        udidMasked: maskIdentifier(p.udid, 6, 4),
        notBefore: p.notBefore,
        notAfter: p.notAfter,
        aclCount: Array.isArray(p.allowedAcls) ? p.allowedAcls.length : 0,
      })),
    };
  }
}

export function createVault(options = {}) {
  return new PrivacyVault(options);
}
