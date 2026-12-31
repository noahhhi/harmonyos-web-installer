/**
 * Pure-JS WebCrypto HAP Signer Loader & Adapter.
 *
 * Contract matched against web-installer/signer/hap_signer.mjs:
 * - generateSigningKeyPair()
 * - buildCsrPem(keyPair, cn)
 * - inspectUnsignedHap(file)
 * - parseAndVerifyCertChain(cerPem)
 * - parseAndVerifyProfile(p7bBytes, opts)
 * - signHap({ hapInput, keyPair, certChainPem, profileP7bBytes, onProgress })
 */

import { base64ToBytes, bytesToBase64, bytesToHex, formatPem } from './vault.js';

const REQUIRED_EXPORTS = [
  'generateSigningKeyPair',
  'buildCsrPem',
  'inspectUnsignedHap',
  'parseAndVerifyCertChain',
  'parseAndVerifyProfile',
  'signHap',
];

function hasAllExports(mod) {
  return Boolean(mod && REQUIRED_EXPORTS.every((name) => typeof mod[name] === 'function'));
}

export async function sha256OfBlobOrBytes(input, cryptoObj = globalThis.crypto) {
  if (!cryptoObj?.subtle) {
    throw new Error('缺少 WebCrypto subtle.digest');
  }
  let bytes;
  if (input instanceof Uint8Array) {
    bytes = input;
  } else if (input instanceof ArrayBuffer) {
    bytes = new Uint8Array(input);
  } else if (input && typeof input.arrayBuffer === 'function') {
    bytes = new Uint8Array(await input.arrayBuffer());
  } else {
    bytes = new TextEncoder().encode(String(input || ''));
  }
  const digest = await cryptoObj.subtle.digest('SHA-256', bytes);
  return bytesToHex(new Uint8Array(digest));
}

export function normalizeHapInspection(raw, fallbackFile = null) {
  const size = Number.isFinite(raw?.size)
    ? raw.size
    : Number.isFinite(fallbackFile?.size)
      ? fallbackFile.size
      : 0;
  const abiListRaw = raw?.abiList ?? raw?.abis ?? raw?.nativeLibs ?? ['arm64-v8a'];
  const abiList = Array.isArray(abiListRaw)
    ? abiListRaw.filter(Boolean)
    : String(abiListRaw || '')
        .split(/[,\s]+/)
        .filter(Boolean);
  const aclsRaw =
    raw?.requiredAcls ?? raw?.acls ?? raw?.restrictedPermissions ?? raw?.requestPermissions ?? [];
  const requiredAcls = Array.isArray(aclsRaw) ? aclsRaw.filter(Boolean) : [];
  const wasPreviouslySigned = Boolean(raw?.wasPreviouslySigned ?? raw?.isSigned);
  return {
    filename: raw?.filename || fallbackFile?.name || 'app-unsigned.hap',
    bundleName: String(raw?.bundleName || raw?.bundle || ''),
    appName: String(raw?.appName || raw?.label || raw?.bundleName || fallbackFile?.name || '未命名应用'),
    versionName: String(raw?.versionName || '1.0.0'),
    versionCode: Number.isFinite(raw?.versionCode) ? raw.versionCode : 1000000,
    moduleName: String(raw?.moduleName || 'entry'),
    abilityName: String(raw?.abilityName || raw?.mainAbility || 'EntryAbility'),
    abiList: abiList.length > 0 ? abiList : ['arm64-v8a'],
    requiredAcls,
    size,
    sha256: String(raw?.sha256Hex || raw?.sha256 || raw?.digestSha256 || ''),
    isSigned: Boolean(raw?.isSigned ?? wasPreviouslySigned),
    wasPreviouslySigned,
  };
}

export function normalizeSignResult(raw, fallbackFilename = 'signed.hap') {
  let blob = raw?.signedBlob || raw?.blob || null;
  if (!blob) {
    const bytes = raw?.signedBytes || raw?.bytes || raw?.hapBytes;
    if (bytes) {
      blob = new Blob([bytes], { type: 'application/octet-stream' });
    }
  }
  if (!blob) {
    throw new Error('签名器未返回已签名的 HAP 数据');
  }
  return {
    blob,
    sha256: String(raw?.sha256Hex || raw?.sha256 || raw?.signedSha256 || ''),
    size: Number.isFinite(raw?.size) ? raw.size : blob.size,
    durationMs: Number.isFinite(raw?.durationMs) ? Math.round(raw.durationMs) : 0,
    filename: raw?.filename || fallbackFilename,
  };
}

/**
 * Interactive offline Demo signer (used only in ?demo=1 mode).
 * Runs real WebCrypto ECDSA P-256 + SHA-256 when available.
 */
export function createDemoSigner(cryptoObj = globalThis.crypto) {
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();

  return {
    isDemoSigner: true,

    async generateSigningKeyPair() {
      if (!cryptoObj?.subtle) {
        throw new Error('Demo 模式需要 WebCrypto 支持');
      }
      return cryptoObj.subtle.generateKey(
        { name: 'ECDSA', namedCurve: 'P-256' },
        false,
        ['sign', 'verify']
      );
    },

    async buildCsrPem(keyPair, cn = 'ShellBrokerDebugKey') {
      const spki = new Uint8Array(await cryptoObj.subtle.exportKey('spki', keyPair.publicKey));
      const cnBytes = encoder.encode(`CN=${cn}`);
      const merged = new Uint8Array(spki.length + cnBytes.length);
      merged.set(spki, 0);
      merged.set(cnBytes, spki.length);
      return formatPem('CERTIFICATE REQUEST', merged);
    },

    async inspectUnsignedHap(file) {
      if (file && file.__demoMeta) {
        const meta = file.__demoMeta;
        const sha256 = meta.sha256 || (await sha256OfBlobOrBytes(file, cryptoObj));
        const wasPreviouslySigned = Boolean(meta.wasPreviouslySigned ?? meta.isSigned);
        return {
          ...meta,
          size: meta.size || file.size,
          sha256,
          isSigned: Boolean(meta.isSigned ?? wasPreviouslySigned),
          wasPreviouslySigned,
        };
      }
      const sha256 = await sha256OfBlobOrBytes(file, cryptoObj);
      const name = file?.name || 'demo-app-unsigned.hap';
      const isTrial = /trial/i.test(name);
      const isShellBroker = /shellbroker/i.test(name);
      return {
        filename: name,
        bundleName: isShellBroker
          ? isTrial
            ? 'dev.t3code.shellbroker.trial'
            : 'dev.t3code.shellbroker'
          : `com.example.${name.replace(/[^a-z0-9]/gi, '').toLowerCase().slice(0, 16) || 'demoapp'}`,
        appName: isShellBroker
          ? isTrial
            ? '权限中枢体验版'
            : '权限中枢'
          : name.replace(/\.hap$/i, ''),
        versionName: isShellBroker ? '0.4.0' : '1.2.0',
        versionCode: isShellBroker ? 40000 : 10200,
        moduleName: 'entry',
        abilityName: 'EntryAbility',
        abiList: /x86/i.test(name) ? ['x86_64'] : ['arm64-v8a'],
        requiredAcls: isShellBroker
          ? ['ohos.permission.KEEP_BACKGROUND_RUNNING']
          : [],
        size: file?.size || 20_971_520,
        sha256,
        isSigned: false,
        wasPreviouslySigned: false,
      };
    },

    async parseAndVerifyCertChain(cerPem) {
      const text = String(cerPem || '');
      const valid = text.includes('-----BEGIN CERTIFICATE-----');
      const nowSec = Math.floor(Date.now() / 1000);
      const fp = await sha256OfBlobOrBytes(encoder.encode(text), cryptoObj);
      return {
        valid,
        leafDer: encoder.encode(text),
        leafFingerprintSha256: fp,
        fingerprintSha256: fp,
        notBefore: nowSec - 60,
        notAfter: nowSec + 365 * 24 * 3600,
        subjectCn: 'ShellBrokerDebugKey',
        errors: valid ? [] : ['Invalid demo cert PEM'],
      };
    },

    async parseAndVerifyProfile(p7bBytes, opts = {}) {
      const bytes = p7bBytes instanceof Uint8Array ? p7bBytes : new Uint8Array(p7bBytes || []);
      let parsed = null;
      try {
        parsed = JSON.parse(decoder.decode(bytes));
      } catch {
        parsed = null;
      }
      if (!parsed || typeof parsed !== 'object') {
        return { valid: false, reason: 'invalid_demo_profile', errors: ['Invalid demo profile JSON'] };
      }
      const nowSec = Math.floor(Date.now() / 1000);
      const notBefore = parsed.notBefore ?? nowSec - 60;
      const notAfter = parsed.notAfter ?? nowSec + 180 * 24 * 3600;
      const notBeforeMs = notBefore < 1e12 ? notBefore * 1000 : notBefore;
      const notAfterMs = notAfter < 1e12 ? notAfter * 1000 : notAfter;
      const nowMs = Date.now();
      const deviceIds = Array.isArray(parsed.deviceIds) ? parsed.deviceIds : [];
      const allowedAcls = Array.isArray(parsed.allowedAcls) ? parsed.allowedAcls : [];
      const expectedBundle = opts.expectedBundleName ?? opts.bundleName;
      const expectedUdid = opts.expectedUdid ?? opts.udid;
      if (expectedBundle && parsed.bundleName !== expectedBundle) {
        return { valid: false, reason: 'bundle_mismatch', errors: ['Bundle name mismatch'] };
      }
      if (
        expectedUdid &&
        !deviceIds.some((d) => String(d).toLowerCase() === String(expectedUdid).toLowerCase())
      ) {
        return { valid: false, reason: 'udid_not_authorized', errors: ['Device UDID not in profile'] };
      }
      if (nowMs < notBeforeMs || nowMs >= notAfterMs) {
        return { valid: false, reason: 'expired', errors: ['Profile expired or not yet valid'] };
      }
      const requiredAcls = Array.isArray(opts.requiredAcls) ? opts.requiredAcls : [];
      const allowedSet = new Set(allowedAcls);
      const missingAcls = requiredAcls.filter((a) => !allowedSet.has(a));
      if (missingAcls.length > 0) {
        return { valid: false, reason: 'missing_acls', missingAcls, errors: ['Missing required ACL'] };
      }
      const appIdentifier = String(
        parsed.appIdentifier || parsed['bundle-info']?.['app-identifier'] || ''
      ).trim();
      return {
        valid: true,
        bundleName: parsed.bundleName,
        appIdentifier,
        deviceIds,
        allowedAcls,
        notBefore,
        notAfter,
        errors: [],
      };
    },

    async signHap({ hapInput, keyPair, certChainPem, profileP7bBytes, onProgress }) {
      const start = performance.now();
      const steps = [
        { pct: 15, phase: '解析 ZIP 与 4096 字节边界零重压缩对齐…' },
        { pct: 48, phase: '计算 Linux fs-verity 4 KiB Merkle 树…' },
        { pct: 78, phase: 'WebCrypto ECDSA P-256 生成 CodeSign 代码签名块…' },
        { pct: 95, phase: '封装 HAP v3 签名块并回填 EOCD…' },
      ];
      for (const s of steps) {
        if (typeof onProgress === 'function') {
          onProgress({ percent: s.pct, phase: s.phase });
        }
      }
      const rawBytes =
        hapInput instanceof Uint8Array
          ? hapInput
          : hapInput && typeof hapInput.arrayBuffer === 'function'
            ? new Uint8Array(await hapInput.arrayBuffer())
            : encoder.encode('DEMO_HAP_PAYLOAD');
      const sig = await cryptoObj.subtle.sign(
        { name: 'ECDSA', hash: 'SHA-256' },
        keyPair.privateKey,
        rawBytes.slice(0, Math.min(rawBytes.length, 4096))
      );
      const sigBytes = new Uint8Array(sig);
      const p7bLen = profileP7bBytes ? profileP7bBytes.length : 0;
      const trailer = encoder.encode(
        `\nSB_DEMO_HAP_V3_SIG:${bytesToBase64(sigBytes)}:${certChainPem.length}:${p7bLen}\n`
      );
      const signedBlob = new Blob([rawBytes, trailer], { type: 'application/octet-stream' });
      const sha256 = await sha256OfBlobOrBytes(signedBlob, cryptoObj);
      const durationMs = Math.max(1, Math.round(performance.now() - start));
      if (typeof onProgress === 'function') {
        onProgress({ percent: 100, phase: '本机 WebCrypto 签名完成' });
      }
      return {
        signedBlob,
        sha256,
        size: signedBlob.size,
        durationMs,
      };
    },
  };
}

export async function loadSigner({ demo = false, overrideModule = null, cryptoObj = globalThis.crypto } = {}) {
  if (overrideModule) {
    if (!hasAllExports(overrideModule)) {
      throw new Error('注入的签名模块缺少必需导出接口');
    }
    return overrideModule;
  }
  if (demo) {
    return createDemoSigner(cryptoObj);
  }
  const candidates = ['./vendor/hap_signer.mjs', '../signer/hap_signer.mjs'];
  let lastError = null;
  for (const specifier of candidates) {
    try {
      const mod = await import(specifier);
      if (hasAllExports(mod)) {
        return mod;
      }
      lastError = new Error(`模块 ${specifier} 缺少必需导出函数`);
    } catch (err) {
      lastError = err;
    }
  }
  throw new Error(
    `未能加载纯浏览器 HAP 签名器（hap_signer.mjs）：${lastError?.message || '文件未就绪'}`
  );
}

export { base64ToBytes, bytesToBase64 };
