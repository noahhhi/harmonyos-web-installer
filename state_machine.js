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
  computeAuthSessionExpiry,
  computeExpiryStatus,
  computeSigningExpiryStatus,
  maskIdentifier,
  isProfileUsable,
} from './vault.js';
import { normalizeHapInspection, normalizeSignResult } from './signer_loader.js';

export const STEP_KEYS = ['pair', 'hdc', 'auth', 'install'];

export const HUAWEI_VERIFIED_ENROLLMENT_URL =
  'https://developer.huawei.com/consumer/cn/verified/enrollment';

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
export function createLiveTransport({ fetchFn = globalThis.fetch.bind(globalThis), baseUrl = '' } = {}) {
  async function requestJson(path, { method = 'GET', sessionToken = '', body = null } = {}) {
    const headers = { Accept: 'application/json' };
    if (sessionToken) {
      headers['X-SB-Session'] = sessionToken;
    }
    const init = { method, headers, cache: 'no-store' };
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
    health: () => requestJson('/api/health'),
    pairRequest: () => requestJson('/api/pair/request', { method: 'POST', body: {} }),
    pairPoll: (requestId) =>
      requestJson(`/api/pair/poll?requestId=${encodeURIComponent(requestId)}`),
    hdcConnect: (sessionToken, payload) =>
      requestJson('/api/hdc/connect', { method: 'POST', sessionToken, body: payload }),
    hdcPoll: (sessionToken, connectId) =>
      requestJson(`/api/hdc/poll?connectId=${encodeURIComponent(connectId)}`, { sessionToken }),
    hdcSign: (sessionToken, payload) =>
      requestJson('/api/hdc/sign', { method: 'POST', sessionToken, body: payload }),
    hdcCheckBundle: (sessionToken, bundleName) =>
      requestJson('/api/hdc/check-bundle', {
        method: 'POST',
        sessionToken,
        body: { bundleName },
      }),
    async hdcInstall(sessionToken, { signedBlob, bundleName, sha256, filename }) {
      const res = await fetchFn(`${baseUrl}/api/hdc/install`, {
        method: 'POST',
        cache: 'no-store',
        headers: {
          'X-SB-Session': sessionToken,
          'X-SB-Bundle': bundleName,
          'X-SB-Sha256': sha256,
          'X-SB-Filename': filename,
          'Content-Type': 'application/octet-stream',
          Accept: 'application/json',
        },
        body: signedBlob,
      });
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
    hdcLaunch: (sessionToken, payload) =>
      requestJson('/api/hdc/launch', { method: 'POST', sessionToken, body: payload }),
    authStart: (sessionToken, site) =>
      requestJson('/api/auth/start', { method: 'POST', sessionToken, body: { site } }),
    authPoll: (sessionToken, stateId) =>
      requestJson(`/api/auth/poll?stateId=${encodeURIComponent(stateId)}`, { sessionToken }),
    authRefresh: (sessionToken, payload) =>
      requestJson('/api/auth/refresh', { method: 'POST', sessionToken, body: payload }),
    authLogout: (sessionToken) =>
      requestJson('/api/auth/logout', { method: 'POST', sessionToken, body: {} }),
    agcProvision: (sessionToken, payload) =>
      requestJson('/api/agc/provision', { method: 'POST', sessionToken, body: payload }),
    agcCertDelete: (sessionToken, payload) =>
      requestJson('/api/agc/cert-delete', { method: 'POST', sessionToken, body: payload }),
    agcProfileDelete: (sessionToken, payload) =>
      requestJson('/api/agc/profile-delete', { method: 'POST', sessionToken, body: payload }),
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

    async hdcInstall(sessionToken, { signedBlob, bundleName, sha256, filename }) {
      requireSession(sessionToken);
      state.stats.installCalls += 1;
      if (!signedBlob || signedBlob.size === 0) {
        throw new Error('签名包为空');
      }
      const prev = state.installedBundles.get(bundleName);
      const nextCode = prev ? prev.versionCode + 1 : 40000;
      const receipt = {
        ok: true,
        bundleName,
        versionName: bundleName.endsWith('.trial') ? '0.4.0-trial' : '0.4.0',
        versionCode: nextCode,
        abilityName: 'EntryAbility',
        filename,
        sha256,
        sha256Verified: true,
      };
      state.installedBundles.set(bundleName, {
        installed: true,
        versionName: receipt.versionName,
        versionCode: receipt.versionCode,
        abilityName: receipt.abilityName,
        appProvisionType: 'debug',
      });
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

    async authRefresh(sessionToken, { jwtToken, siteId }) {
      requireSession(sessionToken);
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
      const now = Date.now();
      if (!payload.reuseCertId) {
        state.stats.certsCreated += 1;
      }
      const certId = payload.reuseCertId || `cert_demo_${randomCode(8)}`;
      const teamId = 'team_demo_001';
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
        notAfter: now + 180 * 24 * 3600 * 1000,
      });
      return {
        teamId,
        certId,
        certChainPem,
        deviceId: `dev_demo_${randomCode(6)}`,
        profileId: `prof_demo_${randomCode(8)}`,
        profileP7bBase64: bytesToBase64(encoder.encode(profileJson)),
      };
    },

    async agcCertDelete(sessionToken, payload) {
      requireSession(sessionToken);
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
  constructor({ mode = 'live', transport, vault, signer, onChange = null, nowFn = null } = {}) {
    if (!transport) throw new Error('transport is required');
    if (!vault) throw new Error('vault is required');
    if (!signer) throw new Error('signer is required');

    this.mode = mode;
    this.transport = transport;
    this.vault = vault;
    this.signer = signer;
    this.onChange = typeof onChange === 'function' ? onChange : () => {};
    this._now = typeof nowFn === 'function' ? nowFn : () => Date.now();

    // Memory-only sensitive runtime state (NEVER persisted in localStorage/sessionStorage)
    this._sessionToken = '';
    this._activeJwtToken = '';
    this._activeAccessToken = '';
    this._activeUserId = '';
    this._activeSiteId = '1';
    this._activeSite = 'cn';
    this._persistAuthTokens = false;
    this._selectedFile = null;
    this._signedBlob = null;

    // Monotonic epoch invalidating in-flight async auth ops on lock/logout/wipe/reset
    // plus single-flight map coalescing concurrent BroadcastChannel + timer auth polls.
    this._authOpEpoch = 0;
    this._lastAuthEpochReason = '';
    this._inFlightAuthPolls = new Map();

    this.state = this._createInitialState();
  }

  _bumpAuthOpEpoch(reason = '') {
    this._authOpEpoch += 1;
    this._lastAuthEpochReason = reason;
    this._inFlightAuthPolls.clear();
    return this._authOpEpoch;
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
    this._persistAuthTokens = false;
    this._selectedFile = null;
    this._signedBlob = null;
    this.state = this._createInitialState();
    this._emit();
  }

  _createInitialState() {
    return {
      mode: this.mode,
      activeStep: 'pair',
      busy: false,
      notice: null,
      health: null,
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
      install: {
        status: 'idle', // idle | inspecting | ready_to_sign | provisioning | signing | signed | installing | installed | launching | launched | error
        hap: null,
        existingBundle: null,
        abiCheck: null,
        profileExpiry: null,
        usedCachedProfile: false,
        signProgress: { percent: 0, phase: '' },
        signed: null,
        receipt: null,
        launch: null,
        error: '',
        errorCode: '',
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
      auth: {
        ...this.state.auth,
        sessionExpiry: this.state.auth.sessionExpiry
          ? { ...this.state.auth.sessionExpiry }
          : null,
      },
      install: {
        ...this.state.install,
        profileExpiry: this.state.install.profileExpiry
          ? { ...this.state.install.profileExpiry }
          : null,
      },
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
    this._emit();
    return this.state.health;
  }

  // ==================== Step 1: Pairing ====================

  async requestPair() {
    this.state.pair = { status: 'pending', requestId: '', code: '', error: '' };
    this.clearNotice();
    this._emit();
    try {
      const res = await this.transport.pairRequest();
      this.state.pair = {
        status: 'pending',
        requestId: res.requestId,
        code: res.code,
        error: '',
      };
      this._emit();
      return res;
    } catch (err) {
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
      this._sessionToken = res.sessionToken;
      this.state.pair.status = 'approved';
      this.state.pair.error = '';
      this.state.activeStep = 'hdc';
      this._emit();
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
      // Proactively check vault for existing single-login token
      await this.restoreAuthFromVault({ silent: true });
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
    await this.refreshVaultSummary();
    if (this._sessionToken) {
      await this.restoreAuthFromVault({ silent: true });
    }
    await this.refreshSelectedProfileExpiry();
    if (res.orphanedSessionCert) {
      this.setNotice(
        'warn',
        '已启用持久化保险箱，但本次会话此前已用临时密钥签发过证书：新持久密钥将需要重新签发证书（消耗配额，且对已装应用更新会报 9568332）。已自动清理不匹配的旧会话证书缓存。'
      );
    } else {
      this.setNotice(
        'good',
        res.created
          ? '已启用口令保护的持久化保险箱（PBKDF2-SHA256 + AES-256-GCM 封装私钥与缓存，IndexedDB 无裸密钥句柄）。'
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
      sessionExpiry: null,
      needsReauth: false,
      reusedSingleLogin: false,
      error: '',
    };
    this.state.install.profileExpiry = null;
    this.state.quotaRecovery = null;
    const pState = await this.vault.getPersistenceState();
    if (this._authOpEpoch !== lockEpoch) {
      return;
    }
    this.state.auth.status = pState === 'locked' ? 'locked' : 'idle';
    await this.refreshVaultSummary();
    this.setNotice('accent', '已锁定保险箱并清除内存中解封的密钥与令牌句柄。');
  }

  // ==================== Step 3: Huawei Developer Account (One-Time Login) ====================

  setAuthPersistenceOptions({ persist = false } = {}) {
    this._persistAuthTokens = Boolean(persist);
  }

  async refreshAuth({ silent = false, passphrase = '' } = {}) {
    return this.restoreAuthFromVault({ silent, passphrase, explicitRefresh: !silent });
  }

  async restoreAuthFromVault({ silent = false, passphrase = '', explicitRefresh = false } = {}) {
    if (!this._sessionToken) return { restored: false, reason: 'not_paired' };
    const opEpoch = this._authOpEpoch;
    let wasVaultUnlocked = this.vault.isPersistentUnlocked();

    if (passphrase && !this.vault.isPersistentUnlocked()) {
      try {
        await this.vault.unlockVault(passphrase);
        if (this._authOpEpoch !== opEpoch || !this._sessionToken) {
          return { restored: false, reason: 'cancelled' };
        }
        wasVaultUnlocked = this.vault.isPersistentUnlocked();
        await this.refreshVaultSummary();
        if (this._authOpEpoch !== opEpoch || !this._sessionToken) {
          return { restored: false, reason: 'cancelled' };
        }
      } catch (err) {
        if (this._authOpEpoch !== opEpoch) {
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
        const refreshed = await this.transport.authRefresh(this._sessionToken, {
          jwtToken,
          siteId,
        });
        if (this._isAuthOpStale(opEpoch, { wasVaultUnlocked })) {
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
        const updated = {
          jwtToken: refreshed.jwtToken || jwtToken,
          accessToken: refreshed.accessToken,
          userId: refreshed.userId || activeUserId,
          siteId: refreshed.siteId || siteId,
          site: activeSite,
          obtainedAt: this.state.auth.obtainedAt || this._now(),
          ...(realName !== null ? { realName } : {}),
          ...(nationalCode !== null ? { nationalCode } : {}),
        };
        if (persistedFlag && this.vault.isPersistentUnlocked()) {
          if (this._authOpEpoch !== opEpoch || this._isAuthOpStale(opEpoch, { wasVaultUnlocked })) {
            return { restored: false, reason: 'cancelled' };
          }
          const saved = await this.vault.saveAuthSession(updated);
          if (
            this._authOpEpoch !== opEpoch ||
            this._isAuthOpStale(opEpoch, { wasVaultUnlocked }) ||
            saved?.stale
          ) {
            return { restored: false, reason: 'cancelled' };
          }
        }
        if (this._authOpEpoch !== opEpoch || this._isAuthOpStale(opEpoch, { wasVaultUnlocked })) {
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
        if (this._isAuthOpStale(opEpoch, { wasVaultUnlocked })) {
          return { restored: false, reason: 'cancelled' };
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
    if (this._isAuthOpStale(opEpoch, { wasVaultUnlocked })) {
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
      if (this._isAuthOpStale(opEpoch, { wasVaultUnlocked })) {
        return { restored: false, reason: 'cancelled' };
      }
      this.state.auth.status = 'error';
      this.state.auth.error = err instanceof Error ? err.message : String(err);
      this._emit();
      return { restored: false, reason: 'decrypt_failed' };
    }
    if (this._isAuthOpStale(opEpoch, { wasVaultUnlocked })) {
      return { restored: false, reason: 'cancelled' };
    }
    if (!stored || !stored.jwtToken) {
      this.state.auth.status = 'idle';
      this._emit();
      return { restored: false, reason: 'empty' };
    }

    try {
      const refreshed = await this.transport.authRefresh(this._sessionToken, {
        jwtToken: stored.jwtToken,
        siteId: stored.siteId || '1',
      });
      if (this._isAuthOpStale(opEpoch, { wasVaultUnlocked })) {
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
      const updatedSession = {
        jwtToken: refreshed.jwtToken || stored.jwtToken,
        accessToken: refreshed.accessToken,
        userId: refreshed.userId || stored.userId || '',
        siteId: refreshed.siteId || stored.siteId || '1',
        site: stored.site || (stored.siteId === '7' ? 'global' : 'cn'),
        obtainedAt: stored.obtainedAt || this._now(),
        ...(realName !== null ? { realName } : {}),
        ...(nationalCode !== null ? { nationalCode } : {}),
      };
      if (this._authOpEpoch !== opEpoch || this._isAuthOpStale(opEpoch, { wasVaultUnlocked })) {
        return { restored: false, reason: 'cancelled' };
      }
      const saved = await this.vault.saveAuthSession(updatedSession);
      if (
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
      return { restored: true, realName: this.state.auth.realName };
    } catch (err) {
      if (this._isAuthOpStale(opEpoch, { wasVaultUnlocked })) {
        return { restored: false, reason: 'cancelled' };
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
    this._activeJwtToken = session.jwtToken || '';
    this._activeAccessToken = session.accessToken;
    this._activeUserId = session.userId || '';
    this._activeSiteId = session.siteId || (session.site === 'global' ? '7' : '1');
    this._activeSite = session.site || (this._activeSiteId === '7' ? 'global' : 'cn');

    const realName = normalizeRealName(session.realName);
    const nationalCode = normalizeNationalCode(session.nationalCode);
    const obtainedAt = Number.isFinite(session.obtainedAt) ? session.obtainedAt : this._now();
    const sessionExpiry = computeAuthSessionExpiry(
      { ...session, obtainedAt },
      { nowMs: this._now() }
    );
    const needsReauth = Boolean(sessionExpiry && sessionExpiry.needsReauth);

    let needsDeveloperVerification = false;
    let verificationReason = '';
    if (realName === false) {
      needsDeveloperVerification = true;
      verificationReason = 'UNVERIFIED_REALNAME';
    } else if (realName === true || clearVerificationOnRefresh) {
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

    this.state.auth = {
      status: 'authorized',
      site: this._activeSite,
      stateId: '',
      loginUrl: '',
      expiresAt: 0,
      reauthStateId: '',
      reauthLoginUrl: '',
      reauthExpiresAt: 0,
      userIdMasked: maskIdentifier(session.userId, 4, 4),
      siteId: this._activeSiteId,
      obtainedAt,
      realName,
      nationalCode,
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
          const session = {
            ...res.session,
            site:
              res.session.site ||
              this.state.auth.site ||
              (res.session.siteId === '7' ? 'global' : 'cn'),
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
          const session = {
            ...res.session,
            site:
              res.session.site ||
              this.state.auth.site ||
              (res.session.siteId === '7' ? 'global' : 'cn'),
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
    this.state.auth = {
      status: 'idle',
      site: this.state.auth.site || 'cn',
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
      onRemoteCertDelete: async ({ certId, teamId, authSession }) => {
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
        try {
          await this.transport.agcCertDelete(this._sessionToken, {
            accessToken,
            userId,
            siteId,
            teamId,
            certId,
          });
        } catch (err) {
          if (err && err.status === 401 && jwtToken) {
            const refreshed = await this.transport.authRefresh(this._sessionToken, {
              jwtToken,
              siteId,
            });
            await this.transport.agcCertDelete(this._sessionToken, {
              accessToken: refreshed.accessToken,
              userId: refreshed.userId || userId,
              siteId,
              teamId,
              certId,
            });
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
    this._signedBlob = null;
    this.state.auth = {
      status: 'idle',
      site: 'cn',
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
    this.state.install.profileExpiry = null;
    this.state.install.usedCachedProfile = false;
    this.state.install.errorCode = '';
    this.state.quotaRecovery = null;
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
    });
    this.state.install.profileExpiry = expiry;
    return expiry;
  }

  async selectHap(file) {
    if (!file) throw new Error('请选择一个未签名的 .hap 文件');
    this._selectedFile = file;
    this._signedBlob = null;
    this.state.quotaRecovery = null;
    this.state.install = {
      status: 'inspecting',
      hap: null,
      existingBundle: null,
      abiCheck: null,
      profileExpiry: null,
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
      this.state.install.hap = hap;

      if (this.state.hdc.device) {
        this.state.install.abiCheck = checkAbiCompatibility(
          hap.abiList,
          this.state.hdc.device.abiList
        );
      }

      if (this._sessionToken && this.state.hdc.status === 'connected') {
        try {
          this.state.install.existingBundle = await this.transport.hdcCheckBundle(
            this._sessionToken,
            hap.bundleName
          );
        } catch {
          this.state.install.existingBundle = null;
        }
      }

      await this.refreshSelectedProfileExpiry();

      this.state.install.status = 'ready_to_sign';
      this.state.install.signProgress = { percent: 0, phase: '' };
      this._emit();
      return hap;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.state.install.status = 'error';
      this.state.install.signProgress = { percent: 0, phase: '' };
      this.state.install.error = msg;
      this.state.install.errorCode = String(err?.code || err?.data?.code || '');
      this._emit();
      throw err;
    }
  }

  async _ensureFreshAccessToken() {
    if (this._activeAccessToken) {
      return {
        accessToken: this._activeAccessToken,
        userId: this._activeUserId,
        siteId: this._activeSiteId,
      };
    }
    const restored = await this.restoreAuthFromVault({ silent: true });
    if (restored.restored && this._activeAccessToken) {
      return {
        accessToken: this._activeAccessToken,
        userId: this._activeUserId,
        siteId: this._activeSiteId,
      };
    }
    const err = new Error('当前需要申请新的调试证书或 Profile，请先在第 3 步完成华为开发者一次登录。');
    if (restored.reason === 'expired') {
      err.code = 'TOKEN_EXPIRED';
      err.status = 401;
    }
    throw err;
  }

  async renewProfileAndSign() {
    return this.prepareAndSignHap({ forceRefreshProfile: true });
  }

  async prepareAndSignHap({ forceRefreshProfile = false } = {}) {
    if (!this._selectedFile || !this.state.install.hap) {
      throw new Error('请先选择待签名的 .hap 文件');
    }
    if (this.state.hdc.status !== 'connected' || !this.state.hdc.device?.udid) {
      throw new Error('请先完成第 2 步无线调试连接');
    }

    const hap = this.state.install.hap;
    const device = this.state.hdc.device;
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

    this.state.install.status = 'provisioning';
    this.state.install.error = '';
    this.state.install.errorCode = '';
    this.state.install.usedCachedProfile = false;
    this.state.quotaRecovery = null;
    this.state.install.signProgress = {
      percent: 5,
      phase: forceRefreshProfile
        ? '正在准备续签 Profile（保留原签名密钥与证书）…'
        : '正在检查本地加密保险箱密钥与缓存 Profile…',
    };
    this._emit();

    let staleCertIdForCleanup = '';
    try {
      let certRec = await this.vault.loadDeveloperCert();
      let profileRec = await this.vault.loadProfile(hap.bundleName, device.udid);
      const signingExpiry = computeSigningExpiryStatus({
        certRec,
        profileRec,
        nowMs: this._now(),
      });
      const certStatus = certRec
        ? computeExpiryStatus(certRec.notAfter, { nowMs: this._now() })
        : null;
      const certExpired = Boolean(certStatus?.hasExpiry && certStatus.isExpired);
      const canReuseCert = signingExpiry
        ? Boolean(signingExpiry.canReuseCert)
        : Boolean(certRec?.certId) && !certExpired;

      // Fail closed immediately whenever forceRefreshProfile is requested without a reusable local
      // certificate (expired cert, missing cert/profile, or missing certId) before CSR / provision.
      if (forceRefreshProfile && !canReuseCert) {
        const nonReusableErr = new Error(
          certExpired
            ? '当前调试证书已过期，需重新签发新证书（后续更新同包名应用可能需要先卸载旧版）。请点击「重新签发证书并签名」。'
            : '当前无可用原证书，无法保密钥续签；请重新签发新证书。'
        );
        nonReusableErr.status = 409;
        nonReusableErr.code = 'CERT_NOT_REUSABLE';
        throw nonReusableErr;
      }

      const signingKeyRec = await this.vault.getOrCreateSigningKeyPair(() =>
        this.signer.generateSigningKeyPair()
      );

      let certChainPem = '';
      let profileP7bBytes = null;
      let usedCachedProfile = false;

      // 1. Validate cached cert + cached profile for 100% offline 0-API-call updates
      //    (skipped when forceRefreshProfile === true or when local cert is expired)
      if (!forceRefreshProfile && canReuseCert && certRec?.certChainPem && profileRec?.profileP7bBase64) {
        const certCheck = await this.signer.parseAndVerifyCertChain(certRec.certChainPem);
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
          if (profCheck?.valid) {
            certChainPem = certRec.certChainPem;
            profileP7bBytes = candidateBytes;
            usedCachedProfile = true;
          }
        }
      }

      // 2. If cache miss/expired/missing-ACL/forceRefreshProfile, call POST /api/agc/provision
      //    Pass reuseCertId when canReuseCert is true; when forceRefreshProfile && canReuseCert,
      //    enforce strict same-key renewal via requireReuseCert: true (never silent new-cert creation).
      if (!usedCachedProfile) {
        const reuseCertId = canReuseCert ? certRec.certId : undefined;
        const requireReuseCert = Boolean(forceRefreshProfile && canReuseCert);
        staleCertIdForCleanup = reuseCertId || '';

        this.state.install.signProgress = {
          percent: 12,
          phase: requireReuseCert
            ? '正在向华为 AGC 续签调试 Profile（严格复用原证书与密钥）…'
            : certExpired
              ? '原调试证书已过期，正在向华为 AGC 重新签发调试证书与 Profile…'
              : '本地缓存未命中，正在向华为 AGC 签发专用调试证书与 Profile…',
        };
        this._emit();

        const authCtx = await this._ensureFreshAccessToken();
        const csrPem = await this.signer.buildCsrPem(signingKeyRec.keyPair, 'ShellBrokerDebugKey');
        const buildProvisionPayload = (ctx) => ({
          accessToken: ctx.accessToken,
          userId: ctx.userId,
          siteId: ctx.siteId,
          csrPem,
          udid: device.udid,
          deviceName: device.model,
          bundleName: hap.bundleName,
          requiredAcls: hap.requiredAcls,
          reuseCertId,
          ...(requireReuseCert ? { requireReuseCert: true } : {}),
        });

        let provisionRes;
        try {
          provisionRes = await this.transport.agcProvision(
            this._sessionToken,
            buildProvisionPayload(authCtx)
          );
        } catch (err) {
          // Automatic silent refresh once if accessToken expired mid-session
          if (err && (err.status === 401 || err.code === 'TOKEN_EXPIRED')) {
            const refreshed = await this.restoreAuthFromVault({ silent: true });
            if (!refreshed.restored) {
              const expiredErr = new Error('华为登录会话已过期，请点击「重新授权续约」后重试。');
              expiredErr.status = 401;
              expiredErr.code = 'TOKEN_EXPIRED';
              throw expiredErr;
            }
            provisionRes = await this.transport.agcProvision(
              this._sessionToken,
              buildProvisionPayload({
                accessToken: this._activeAccessToken,
                userId: this._activeUserId,
                siteId: this._activeSiteId,
              })
            );
          } else {
            throw err;
          }
        }

        certChainPem = provisionRes.certChainPem;
        profileP7bBytes = base64ToBytes(provisionRes.profileP7bBase64);

        const certVerify = await this.signer.parseAndVerifyCertChain(certChainPem);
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
        if (!profVerify?.valid) {
          const detail =
            (Array.isArray(profVerify?.errors) && profVerify.errors.length > 0
              ? profVerify.errors.join('; ')
              : profVerify?.reason) || 'unknown';
          throw new Error(`AGC 返回的调试 Profile 校验未通过（${detail}）`);
        }

        const certFp = certVerify.leafFingerprintSha256 || certVerify.fingerprintSha256 || '';
        certRec = await this.vault.saveDeveloperCert({
          certId: provisionRes.certId,
          teamId: provisionRes.teamId,
          certChainPem,
          fingerprintSha256: certFp,
          notBefore: certVerify.notBefore,
          notAfter: certVerify.notAfter,
          site: this._activeSite,
        });
        profileRec = await this.vault.saveProfile(hap.bundleName, device.udid, {
          profileId: provisionRes.profileId,
          certId: provisionRes.certId,
          certFingerprint: certFp,
          teamId: provisionRes.teamId,
          profileP7bBase64: provisionRes.profileP7bBase64,
          notBefore: profVerify.notBefore,
          notAfter: profVerify.notAfter,
          allowedAcls: profVerify.allowedAcls || hap.requiredAcls,
        });
        this.state.auth.needsDeveloperVerification = false;
        this.state.auth.verificationReason = '';
        await this.refreshSelectedProfileExpiry();
        await this.refreshVaultSummary();
      } else {
        await this.refreshSelectedProfileExpiry();
      }

      // 3. Sign HAP natively in browser WebCrypto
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
        hapInput: this._selectedFile,
        keyPair: signingKeyRec.keyPair,
        certChainPem,
        profileP7bBytes,
        onProgress: (prog) => {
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

      const signedFilename = hap.filename.replace(/(-unsigned)?\.hap$/i, '') + '-signed.hap';
      const normalized = normalizeSignResult(rawSignResult, signedFilename);
      this._signedBlob = normalized.blob;
      this.state.install.signed = {
        filename: normalized.filename,
        sha256: normalized.sha256,
        size: normalized.size,
        durationMs: normalized.durationMs,
        usedCachedProfile,
      };
      this.state.install.status = 'signed';
      this.state.install.signProgress = { percent: 100, phase: '本机极速签名完成，请核对摘要后确认安装' };
      this._emit();
      return this.state.install.signed;
    } catch (err) {
      let msg = err instanceof Error ? err.message : String(err);
      const errCode = String(err?.code || err?.data?.code || '');
      const errDetails =
        (err?.details && typeof err.details === 'object' ? err.details : null) ||
        (err?.data?.details && typeof err.data.details === 'object' ? err.data.details : null);

      if (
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
        if (!msg.includes('重新签发证书并签名') && !msg.includes('先卸载旧版')) {
          msg = msg
            ? `${msg}（已清理失效的本地证书缓存；请点击「重新签发证书并签名」签发新证书，后续更新同包名应用可能需要先卸载旧版。）`
            : '原调试证书已失效或不存在，无法保留原密钥续签（已清理失效的本地证书缓存）；请点击「重新签发证书并签名」签发新证书（后续更新同包名应用可能需要先卸载旧版）。';
        }
      } else if (errCode === 'TOKEN_EXPIRED' || err?.status === 401) {
        this._markAuthExpired(msg || '华为登录会话已过期，请重新授权续约。');
        this.state.quotaRecovery = null;
      } else if (errCode === 'CERT_QUOTA_EXCEEDED' || errCode === 'PROFILE_QUOTA_EXCEEDED') {
        const teamId = String(errDetails?.teamId || '').trim();
        const rawCandidates = Array.isArray(errDetails?.candidates) ? errDetails.candidates : [];

        if (errCode === 'CERT_QUOTA_EXCEEDED') {
          const candidates = rawCandidates
            .filter((item) => item && typeof item === 'object')
            .map((item) => ({
              id: String(item.id || '').trim(),
              certName: String(item.certName || '').trim(),
            }))
            .filter((item) => item.id && item.certName.startsWith('SBWeb_'));
          this.state.quotaRecovery = {
            kind: 'cert',
            teamId,
            candidates,
            deletingId: '',
            forceRefreshProfile: Boolean(forceRefreshProfile),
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
                await this.vault.saveDeveloperCert({
                  certId: allocatedCertId,
                  teamId,
                  certChainPem: allocatedCertPem,
                  fingerprintSha256: certFp,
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
            teamId,
            candidates,
            deletingId: '',
            forceRefreshProfile: Boolean(forceRefreshProfile),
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
    if (recovery.kind === 'cert' && !String(matched.certName || '').startsWith('SBWeb_')) {
      throw new Error('安全策略仅允许删除 SBWeb_ 调试证书');
    }
    if (!recovery.teamId) {
      throw new Error('缺少开发者团队 ID（teamId），请重新尝试签名');
    }
    if (recovery.deletingId) {
      return null;
    }

    const { kind, teamId } = recovery;
    const preserveForceRefresh = Boolean(recovery.forceRefreshProfile);
    this.state.quotaRecovery = {
      ...recovery,
      deletingId: cleanId,
    };
    this.state.install.error = '';
    this._emit();

    const invokeDelete = async (authCtx) => {
      if (kind === 'cert') {
        await this.transport.agcCertDelete(this._sessionToken, {
          accessToken: authCtx.accessToken,
          userId: authCtx.userId,
          siteId: authCtx.siteId,
          teamId,
          certId: cleanId,
        });
      } else if (kind === 'profile') {
        await this.transport.agcProfileDelete(this._sessionToken, {
          accessToken: authCtx.accessToken,
          userId: authCtx.userId,
          siteId: authCtx.siteId,
          teamId,
          profileId: cleanId,
        });
      } else {
        throw new Error(`未知配额恢复类型：${kind}`);
      }
    };

    try {
      const authCtx = await this._ensureFreshAccessToken();
      try {
        await invokeDelete(authCtx);
      } catch (err) {
        if (err && err.status === 401) {
          const refreshed = await this.restoreAuthFromVault({ silent: true });
          if (!refreshed.restored) throw err;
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
    return await this.prepareAndSignHap({ forceRefreshProfile: preserveForceRefresh });
  }

  async installSignedHap() {
    if (!this._sessionToken) throw new Error('尚未完成配对');
    if (!this._signedBlob || !this.state.install.signed || !this.state.install.hap) {
      throw new Error('请先完成 HAP 签名');
    }

    this.state.install.status = 'installing';
    this.state.install.error = '';
    this._emit();

    try {
      const receipt = await this.transport.hdcInstall(this._sessionToken, {
        signedBlob: this._signedBlob,
        bundleName: this.state.install.hap.bundleName,
        sha256: this.state.install.signed.sha256,
        filename: this.state.install.signed.filename,
      });
      this.state.install.receipt = {
        ok: Boolean(receipt.ok),
        bundleName: receipt.bundleName || this.state.install.hap.bundleName,
        versionName: receipt.versionName || this.state.install.hap.versionName,
        versionCode: receipt.versionCode ?? this.state.install.hap.versionCode,
        abilityName: receipt.abilityName || this.state.install.hap.abilityName,
        sha256Verified: Boolean(receipt.sha256Verified),
      };
      this.state.install.status = 'installed';
      this._emit();
      return this.state.install.receipt;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.state.install.status = 'error';
      this.state.install.error = msg;
      this._emit();
      throw err;
    }
  }

  async launchInstalledApp() {
    if (!this._sessionToken) throw new Error('尚未完成配对');
    const receipt = this.state.install.receipt;
    if (!receipt || !receipt.bundleName) {
      throw new Error('尚未完成安装');
    }
    this.state.install.status = 'launching';
    this._emit();
    try {
      const res = await this.transport.hdcLaunch(this._sessionToken, {
        bundleName: receipt.bundleName,
        abilityName: receipt.abilityName || undefined,
      });
      this.state.install.launch = res;
      this.state.install.status = 'launched';
      this._emit();
      return res;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.state.install.status = 'installed';
      this.state.install.error = msg;
      this._emit();
      throw err;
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
      profileExpiry: null,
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
