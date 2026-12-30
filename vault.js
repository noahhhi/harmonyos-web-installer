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
const CERT_ID_DEV = 'developer_cert';

const PBKDF2_ITERATIONS = 210_000;
const MIN_PASSPHRASE_LENGTH = 10;
const MIN_PASSPHRASE_WORDS = 4;
const MASTER_CHECK_TEXT = 'shellbroker-vault-v2-check';
const AAD_PREFIX = 'sb-vault:v2:';

export function isStrongVaultPassphrase(passphrase) {
  const clean = String(passphrase || '').trim();
  if (clean.length >= MIN_PASSPHRASE_LENGTH) return true;
  const words = clean.split(/\s+/).filter(Boolean);
  return words.length >= MIN_PASSPHRASE_WORDS && clean.length >= 7;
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

export class PrivacyVault {
  constructor(options = {}) {
    this.dbName = options.dbName || DEFAULT_DB_NAME;
    this.crypto = options.cryptoObj || globalThis.crypto;
    this.indexedDB =
      options.indexedDBObj !== undefined ? options.indexedDBObj : globalThis.indexedDB;
    this.originLabel =
      options.originLabel ||
      (typeof globalThis.location === 'object' && globalThis.location?.origin
        ? globalThis.location.origin
        : 'http://127.0.0.1:41761');

    this._dbPromise = null;
    this._memIdbFallback = this.indexedDB ? null : createMemoryStores();
    this._encoder = new TextEncoder();
    this._decoder = new TextDecoder();

    // Ephemeral RAM state — never serialized to IndexedDB
    this._masterKey = null; // PBKDF2-derived AES-256-GCM key (extractable: false) when unlocked
    this._ramKeys = new Map(); // id -> { id, algorithm, keyPair (extractable: false), publicKeyPem, fingerprint, createdAt }
    this._ramAuth = null;
    this._ramCert = null;
    this._ramProfiles = new Map();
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

  async _idbPut(storeName, record) {
    if (this._memIdbFallback) {
      const k = storeName === STORE_PROFILES ? record.key : record.id;
      this._memIdbFallback[storeName].set(k, record);
      return;
    }
    const db = await this._openDb();
    const tx = db.transaction(storeName, 'readwrite');
    tx.objectStore(storeName).put(record);
    await txDone(tx);
  }

  async _idbDelete(storeName, key) {
    if (this._memIdbFallback) {
      this._memIdbFallback[storeName].delete(key);
      return;
    }
    const db = await this._openDb();
    const tx = db.transaction(storeName, 'readwrite');
    tx.objectStore(storeName).delete(key);
    await txDone(tx);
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

  async _encryptJson(aadSuffix, obj) {
    if (!this._masterKey) {
      throw new Error('持久化保险箱未解锁');
    }
    const subtle = this._requireSubtle();
    const iv = new Uint8Array(12);
    this.crypto.getRandomValues(iv);
    const aad = this._encoder.encode(`${AAD_PREFIX}${aadSuffix}`);
    const plaintext = this._encoder.encode(JSON.stringify(obj));
    const ciphertext = await subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 },
      this._masterKey,
      plaintext
    );
    return { iv, ciphertext: new Uint8Array(ciphertext) };
  }

  async _decryptJson(aadSuffix, record) {
    if (!this._masterKey) {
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
      this._masterKey,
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
    if (this._masterKey) {
      return 'unlocked';
    }
    const header = await this._idbGet(STORE_META, META_ID_VAULT);
    return header ? 'locked' : 'session-only';
  }

  isPersistentUnlocked() {
    return Boolean(this._masterKey);
  }

  /**
   * Enables a new passphrase-protected persistent vault (PBKDF2-SHA256 -> AES-256-GCM).
   * If a vault header already exists in IDB, attempts to unlock it with the passphrase instead.
   */
  async enablePassphraseVault(passphrase) {
    const clean = String(passphrase || '');
    const existing = await this._idbGet(STORE_META, META_ID_VAULT);
    if (existing) {
      return this.unlockVault(clean);
    }
    if (!isStrongVaultPassphrase(clean)) {
      throw new Error(
        '口令强度不足：此口令直接保护你的调试签名私钥，请设置至少 10 位字符（或 4 个以上词组）以防离线猜解'
      );
    }

    const salt = new Uint8Array(16);
    this.crypto.getRandomValues(salt);
    const masterKey = await this._deriveMasterKey(clean, salt, PBKDF2_ITERATIONS);
    this._masterKey = masterKey;

    const checkEnc = await this._encryptJson('master-check', { check: MASTER_CHECK_TEXT });
    await this._idbPut(STORE_META, {
      id: META_ID_VAULT,
      v: 2,
      kdf: 'pbkdf2-sha256',
      iterations: PBKDF2_ITERATIONS,
      salt,
      iv: checkEnc.iv,
      ciphertext: checkEnc.ciphertext,
      createdAt: Date.now(),
    });

    // Clear prior ephemeral non-extractable RAM keys that cannot be wrapped.
    // Do NOT copy session certs/profiles bound to an old ephemeral ECDSA key onto a new persistent key.
    const hadSessionKeys = this._ramKeys.size > 0;
    const hadSessionSigningKey = this._ramKeys.has(KEY_ID_SIGNING);
    const orphanedSessionCert = Boolean(hadSessionSigningKey && this._ramCert);
    this._ramKeys.clear();
    if (hadSessionSigningKey) {
      this._ramCert = null;
      this._ramProfiles.clear();
    } else {
      if (this._ramCert) {
        await this.saveDeveloperCert(this._ramCert);
      }
      for (const prof of this._ramProfiles.values()) {
        await this.saveProfile(prof.bundleName, prof.udid, prof);
      }
    }
    if (this._ramAuth) {
      await this.saveAuthSession(this._ramAuth);
    }

    return {
      unlocked: true,
      created: true,
      rotatedSessionKeys: hadSessionKeys,
      orphanedSessionCert,
    };
  }

  /**
   * Unlocks an existing passphrase-protected IndexedDB vault.
   * Unwraps stored private keys into RAM as extractable: false.
   */
  async unlockVault(passphrase) {
    const clean = String(passphrase || '');
    if (!clean) {
      throw new Error('请输入本地保险箱解锁口令');
    }
    const header = await this._idbGet(STORE_META, META_ID_VAULT);
    if (!header) {
      return this.enablePassphraseVault(clean);
    }

    const salt = header.salt instanceof Uint8Array ? header.salt : new Uint8Array(header.salt);
    const masterKey = await this._deriveMasterKey(
      clean,
      salt,
      header.iterations || PBKDF2_ITERATIONS
    );

    const prevMaster = this._masterKey;
    this._masterKey = masterKey;
    try {
      const check = await this._decryptJson('master-check', header);
      if (check?.check !== MASTER_CHECK_TEXT) {
        throw new Error('口令校验失败');
      }
    } catch {
      this._masterKey = prevMaster;
      const err = new Error('本地保险箱解锁口令不正确');
      err.code = 'INVALID_PASSPHRASE';
      throw err;
    }

    // Eagerly unwrap stored keys into RAM as extractable: false
    this._ramKeys.clear();
    await this._unwrapStoredKeyIfPresent(KEY_ID_HDC);
    await this._unwrapStoredKeyIfPresent(KEY_ID_SIGNING);
    return { unlocked: true, created: false };
  }

  /**
   * Locks the vault in RAM immediately (wipes derived master key & unwrapped handles)
   * without deleting the encrypted IndexedDB blobs.
   */
  lockVault() {
    this._masterKey = null;
    this._ramKeys.clear();
    this._ramAuth = null;
    this._ramCert = null;
    this._ramProfiles.clear();
  }

  async _wrapAndPersistKey(id, algorithmLabel, genParams, unwrapAlg, importPubAlg) {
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
      this._masterKey,
      { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 }
    );
    const wrappedPrivateKey = new Uint8Array(wrappedBuf);
    const fingerprint = (await this._sha256Hex(spkiBytes)).slice(0, 16);
    const createdAt = Date.now();

    // Store ONLY encrypted ciphertext + public SPKI in IndexedDB (ZERO live CryptoKey objects!)
    await this._idbPut(STORE_KEYS, {
      id,
      v: 2,
      algorithm: algorithmLabel,
      iv,
      wrappedPrivateKey,
      publicKeySpki: spkiBytes,
      fingerprint,
      createdAt,
    });

    // Unwrap immediately into RAM as non-extractable
    const privateKey = await subtle.unwrapKey(
      'pkcs8',
      wrappedPrivateKey,
      this._masterKey,
      { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 },
      unwrapAlg,
      false,
      ['sign']
    );
    const publicKey = await subtle.importKey('spki', spkiBytes, importPubAlg, true, ['verify']);
    const rec = {
      id,
      algorithm: algorithmLabel,
      keyPair: { privateKey, publicKey },
      publicKeyPem: formatPem('PUBLIC KEY', spkiBytes),
      fingerprint,
      createdAt,
    };
    this._ramKeys.set(id, rec);
    return rec;
  }

  async _unwrapStoredKeyIfPresent(id) {
    if (!this._masterKey) return null;
    const stored = await this._idbGet(STORE_KEYS, id);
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
      this._masterKey,
      { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 },
      unwrapAlg,
      false,
      ['sign']
    );
    const publicKey = await subtle.importKey('spki', spkiBytes, importPubAlg, true, ['verify']);
    const rec = {
      id,
      algorithm: stored.algorithm,
      keyPair: { privateKey, publicKey },
      publicKeyPem: formatPem('PUBLIC KEY', spkiBytes),
      fingerprint: stored.fingerprint || (await this._sha256Hex(spkiBytes)).slice(0, 16),
      createdAt: stored.createdAt || Date.now(),
    };
    this._ramKeys.set(id, rec);
    return rec;
  }

  /**
   * Non-extractable RSA-3072-PSS (SHA-512) keypair for Wireless HDC auth.
   * - Unlocked passphrase vault: wrapped PKCS#8 ciphertext in IDB, unwrapped non-extractable in RAM.
   * - Session-only (default): non-extractable in RAM only (nothing persisted to IDB).
   */
  async getOrCreateHdcKeyPair() {
    const cached = this._ramKeys.get(KEY_ID_HDC);
    if (cached && cached.keyPair && cached.publicKeyPem) {
      return cached;
    }
    if (this._masterKey) {
      const unwrapped = await this._unwrapStoredKeyIfPresent(KEY_ID_HDC);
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

    const subtle = this._requireSubtle();
    const keyPair = await subtle.generateKey(
      {
        name: 'RSA-PSS',
        modulusLength: 3072,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: 'SHA-512',
      },
      false,
      ['sign', 'verify']
    );
    const spki = new Uint8Array(await subtle.exportKey('spki', keyPair.publicKey));
    const rec = {
      id: KEY_ID_HDC,
      algorithm: 'RSA-3072-PSS-SHA512',
      keyPair,
      publicKeyPem: formatPem('PUBLIC KEY', spki),
      fingerprint: (await this._sha256Hex(spki)).slice(0, 16),
      createdAt: Date.now(),
    };
    this._ramKeys.set(KEY_ID_HDC, rec);
    return rec;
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
   * Non-extractable ECDSA P-256 (SHA-256) keypair for HAP v3 / CodeSign signing.
   * - Unlocked passphrase vault: wrapped PKCS#8 ciphertext in IDB, unwrapped non-extractable in RAM.
   * - Session-only (default): non-extractable in RAM only (uses generatorFn if provided).
   */
  async getOrCreateSigningKeyPair(generatorFn = null) {
    const cached = this._ramKeys.get(KEY_ID_SIGNING);
    if (cached && cached.keyPair) {
      return cached;
    }
    if (this._masterKey) {
      const unwrapped = await this._unwrapStoredKeyIfPresent(KEY_ID_SIGNING);
      if (unwrapped) return unwrapped;
      return this._wrapAndPersistKey(
        KEY_ID_SIGNING,
        'ECDSA-P256-SHA256',
        { name: 'ECDSA', namedCurve: 'P-256' },
        { name: 'ECDSA', namedCurve: 'P-256' },
        { name: 'ECDSA', namedCurve: 'P-256' }
      );
    }

    const subtle = this._requireSubtle();
    const generated =
      typeof generatorFn === 'function'
        ? await generatorFn()
        : await subtle.generateKey(
            { name: 'ECDSA', namedCurve: 'P-256' },
            false,
            ['sign', 'verify']
          );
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
    const rec = {
      id: KEY_ID_SIGNING,
      algorithm: 'ECDSA-P256-SHA256',
      keyPair,
      publicKeyPem: formatPem('PUBLIC KEY', spki),
      fingerprint: (await this._sha256Hex(spki)).slice(0, 16),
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
    const payload = {
      jwtToken: String(session.jwtToken),
      accessToken: String(session.accessToken || ''),
      userId: String(session.userId || ''),
      siteId: String(session.siteId || '1'),
      site: session.site === 'global' ? 'global' : 'cn',
      obtainedAt: Number.isFinite(session.obtainedAt) ? session.obtainedAt : Date.now(),
    };
    this._ramAuth = payload;
    let persisted = false;
    if (this._masterKey) {
      const enc = await this._encryptJson(`secret:${SECRET_ID_AUTH}`, payload);
      await this._idbPut(STORE_SECRETS, {
        id: SECRET_ID_AUTH,
        v: 2,
        iv: enc.iv,
        ciphertext: enc.ciphertext,
        updatedAt: Date.now(),
      });
      persisted = true;
    }
    return {
      userIdMasked: maskIdentifier(payload.userId),
      site: payload.site,
      siteId: payload.siteId,
      obtainedAt: payload.obtainedAt,
      persisted,
    };
  }

  async hasAuthSession() {
    if (this._ramAuth) return true;
    const rec = await this._idbGet(STORE_SECRETS, SECRET_ID_AUTH);
    return Boolean(rec && rec.ciphertext && rec.iv);
  }

  async loadAuthSession() {
    if (this._ramAuth) {
      return { ...this._ramAuth };
    }
    const encrypted = await this._idbGet(STORE_SECRETS, SECRET_ID_AUTH);
    if (!encrypted || !encrypted.ciphertext || !encrypted.iv) {
      return null;
    }
    const payload = await this._decryptJson(`secret:${SECRET_ID_AUTH}`, encrypted);
    this._ramAuth = payload;
    return { ...payload };
  }

  async saveDeveloperCert(certRecord) {
    if (!certRecord || !certRecord.certChainPem) {
      throw new Error('缺少开发调试证书 PEM');
    }
    const rec = {
      id: CERT_ID_DEV,
      certId: String(certRecord.certId || ''),
      teamId: String(certRecord.teamId || ''),
      certChainPem: String(certRecord.certChainPem),
      fingerprintSha256: String(certRecord.fingerprintSha256 || ''),
      notBefore: Number.isFinite(certRecord.notBefore) ? certRecord.notBefore : null,
      notAfter: Number.isFinite(certRecord.notAfter) ? certRecord.notAfter : null,
      site: certRecord.site === 'global' ? 'global' : 'cn',
      updatedAt: Date.now(),
    };
    this._ramCert = rec;
    if (this._masterKey) {
      const enc = await this._encryptJson(`cert:${CERT_ID_DEV}`, rec);
      await this._idbPut(STORE_CERTS, {
        id: CERT_ID_DEV,
        v: 2,
        iv: enc.iv,
        ciphertext: enc.ciphertext,
        updatedAt: rec.updatedAt,
      });
    }
    return rec;
  }

  async loadDeveloperCert() {
    if (this._ramCert) {
      return this._ramCert;
    }
    if (!this._masterKey) {
      return null;
    }
    const encrypted = await this._idbGet(STORE_CERTS, CERT_ID_DEV);
    if (!encrypted || !encrypted.ciphertext) {
      return null;
    }
    const rec = await this._decryptJson(`cert:${CERT_ID_DEV}`, encrypted);
    this._ramCert = rec;
    return rec;
  }

  async saveProfile(bundleName, udid, profileRecord) {
    const key = makeProfileCacheKey(bundleName, udid);
    const rec = {
      key,
      bundleName: String(bundleName).trim(),
      udid: String(udid).trim().toLowerCase(),
      profileId: String(profileRecord.profileId || ''),
      certId: String(profileRecord.certId || ''),
      certFingerprint: String(profileRecord.certFingerprint || ''),
      teamId: String(profileRecord.teamId || ''),
      profileP7bBase64: String(profileRecord.profileP7bBase64 || ''),
      notBefore: Number.isFinite(profileRecord.notBefore) ? profileRecord.notBefore : null,
      notAfter: Number.isFinite(profileRecord.notAfter) ? profileRecord.notAfter : null,
      allowedAcls: Array.isArray(profileRecord.allowedAcls)
        ? [...profileRecord.allowedAcls]
        : [],
      updatedAt: Date.now(),
    };
    this._ramProfiles.set(key, rec);
    if (this._masterKey) {
      // Hash key so even bundleName::udid is not stored in plaintext in IndexedDB
      const idbKey = await this._sha256Hex(this._encoder.encode(key));
      const enc = await this._encryptJson(`profile:${idbKey}`, rec);
      await this._idbPut(STORE_PROFILES, {
        key: idbKey,
        v: 2,
        iv: enc.iv,
        ciphertext: enc.ciphertext,
        updatedAt: rec.updatedAt,
      });
    }
    return rec;
  }

  async loadProfile(bundleName, udid) {
    const key = makeProfileCacheKey(bundleName, udid);
    if (this._ramProfiles.has(key)) {
      return this._ramProfiles.get(key);
    }
    if (!this._masterKey) {
      return null;
    }
    const idbKey = await this._sha256Hex(this._encoder.encode(key));
    const encrypted = await this._idbGet(STORE_PROFILES, idbKey);
    if (!encrypted || !encrypted.ciphertext) {
      return null;
    }
    const rec = await this._decryptJson(`profile:${idbKey}`, encrypted);
    this._ramProfiles.set(key, rec);
    return rec;
  }

  async listProfiles() {
    if (!this._masterKey) {
      return Array.from(this._ramProfiles.values());
    }
    const rows = await this._idbGetAll(STORE_PROFILES);
    const out = [];
    for (const row of rows) {
      if (row && row.ciphertext && row.key) {
        const rec = await this._decryptJson(`profile:${row.key}`, row);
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
    this._ramAuth = null;
    await this._idbDelete(STORE_SECRETS, SECRET_ID_AUTH);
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

  /**
   * 1-click 「彻底抹除密钥与远端证书」:
   * Optionally invokes remote cert deletion first (requiring explicit `true`),
   * then clears ALL RAM handles and ALL IndexedDB stores (including vault header).
   */
  async wipeAllIdentity({ deleteRemoteCert = false, onRemoteCertDelete = null } = {}) {
    let remoteAttempted = false;
    let remoteDeleted = false;
    let remoteError = null;

    if (deleteRemoteCert && typeof onRemoteCertDelete === 'function') {
      const cert = await this.loadDeveloperCert().catch(() => null);
      const authSession = await this.loadAuthSession().catch(() => null);
      if (cert && cert.certId) {
        remoteAttempted = true;
        try {
          const res = await onRemoteCertDelete({
            certId: cert.certId,
            teamId: cert.teamId || '',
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
    await this._idbClearAll();
    return {
      clearedLocal: true,
      remoteAttempted,
      remoteDeleted,
      remoteError,
    };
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

    return {
      origin: this.originLabel,
      storageMode: this._memIdbFallback ? 'memory-fallback' : 'indexeddb',
      persistenceState, // 'session-only' | 'locked' | 'unlocked'
      hasHdcKey: Boolean(hdcKey?.keyPair) || idbKeyRows.some((k) => k.id === KEY_ID_HDC),
      hdcFingerprint:
        hdcKey?.fingerprint || idbKeyRows.find((k) => k.id === KEY_ID_HDC)?.fingerprint || '',
      hasSigningKey: Boolean(signKey?.keyPair) || idbKeyRows.some((k) => k.id === KEY_ID_SIGNING),
      signingFingerprint:
        signKey?.fingerprint || idbKeyRows.find((k) => k.id === KEY_ID_SIGNING)?.fingerprint || '',
      hasAuthSession: Boolean(this._ramAuth) || idbAuthExists,
      hasPersistedAuthSession: idbAuthExists,
      cert: cert
        ? {
            certIdMasked: maskIdentifier(cert.certId, 4, 4),
            certId: cert.certId,
            teamIdMasked: maskIdentifier(cert.teamId, 3, 3),
            notAfter: cert.notAfter,
            fingerprintShort: (cert.fingerprintSha256 || '').slice(0, 16),
          }
        : null,
      profileCount: persistenceState === 'locked' ? idbProfileRows.length : profiles.length,
      profiles: profiles.map((p) => ({
        bundleName: p.bundleName,
        udidMasked: maskIdentifier(p.udid, 6, 4),
        notAfter: p.notAfter,
        aclCount: Array.isArray(p.allowedAcls) ? p.allowedAcls.length : 0,
      })),
    };
  }
}

export function createVault(options = {}) {
  return new PrivacyVault(options);
}
