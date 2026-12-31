// Clean-room pure-JS HarmonyOS wireless HDC TCP client (zero deps, WebCrypto).

export const CMD_HANDSHAKE = 1;
export const CMD_CLOSE_CHANNEL = 2;
export const CMD_ECHO = 9;
export const CMD_RAW_OUTPUT = 10;
export const CMD_WAKE_TASK = 12;
export const CMD_EXECUTE = 1001;
export const CMD_FILE_CHECK = 3001;
export const CMD_FILE_BEGIN = 3002;
export const CMD_FILE_DATA = 3003;
export const CMD_FILE_FINISH = 3004;
export const CMD_HEARTBEAT = 5000;

export const HDC_BANNER = 'OHOS HDC';
export const MAX_RESPONSE = 4 << 20;
export const FRAME_SIZE = 48 << 10;

const SELF_PORT = 41761;
const MAX_HAP = 256 << 20;
const EMPTY = new Uint8Array(0);
const ZERO1 = new Uint8Array([0]);
const ENC = new TextEncoder();
const DEC = new TextDecoder();
const BANNER = ENC.encode(HDC_BANNER);
const AUTH_TLV = ENC.encode('authtype        1               1');
const VER = ENC.encode('Ver: 3.2.0b');

const UDID_RE = /\b[0-9a-fA-F]{64}\b/g;
const SHA_RE = /^[0-9a-fA-F]{64}$/;
const BUNDLE_RE = /^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z0-9_]+)+$/;
const ABILITY_RE = /^[a-zA-Z_][a-zA-Z0-9_.]*$/;
const STAGE_RE = /^\/data\/local\/tmp\/sb_[0-9a-f]{32}\.hap$/;
const BMS_RE = /\bcode\s*:\s*(\d+)\b/gi;
const DIGITS_RE = /^[0-9]+$/;
const ALNUM_RE = /^[A-Za-z0-9]{1,128}$/;
const B64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const PEM_RE = /^\s*-----BEGIN (RSA )?PUBLIC KEY-----\r?\n([A-Za-z0-9+/=\r\n]+)-----END \1PUBLIC KEY-----\s*$/;

const M = {
  proto: 'HDC 协议响应异常，请核对地址和端口。',
  conn: '无法连接无线调试端口，请核对端口与网络。',
  trust: '请在手机弹窗核对名称并点击「信任」后重试。',
  denied: '设备拒绝了无线调试授权，请重试并允许信任。',
  offline: '无线调试连接已断开，请重新连接。',
  upload: 'HAP 传输中断，请核对网络与空间后重试。',
  unknown: '未收到完整系统回执，请重连核对版本。',
  timeout: '无线调试操作超时，请检查手机状态后重试。',
  cancel: '无线调试连接已取消。',
  noConn: '尚未连接无线调试设备，请先连接。',
  psk: '设备要求加密调试通道 (AUTH_SSL_TLS_PSK)，暂不支持。',
};

export class HdcError extends Error {
  constructor(message, status = 502, code = 'HDC_ERROR', bmsCode = '') {
    super(message);
    this.name = 'HdcError';
    this.status = status;
    this.code = code;
    this.public = true;
    if (bmsCode) {
      this.bmsCode = bmsCode;
      this.details = { bmsCode };
    }
  }
}

const mkErr = (msg, status = 502, code = 'HDC_ERROR', bms = '') => new HdcError(msg, status, code, bms);
const assert = (cond, msg, code, status = 400) => { if (!cond) throw mkErr(msg, status, code); };
const protoErr = () => mkErr(M.proto, 502, 'PROTOCOL_ERROR');
const offErr = () => mkErr(M.offline, 502, 'HDC_OFFLINE');
const trustErr = () => mkErr(M.trust, 403, 'TRUST_REQUIRED');
const abortErr = () => Object.assign(new Error('操作已取消。'), { name: 'AbortError', code: 'OPERATION_ABORTED' });
const isAbort = (e) => Boolean(e && (e.name === 'AbortError' || e.code === 'OPERATION_ABORTED'));
const safeMsg = (e, fb) => (e instanceof HdcError && e.message ? e.message : isAbort(e) ? M.cancel : e?.code === 'TIMEOUT' ? M.timeout : fb);

const toB64 = (b) => {
  let s = '';
  for (let i = 0; i < b.length; i += 8192) s += String.fromCharCode(...b.subarray(i, i + 8192));
  return btoa(s);
};
const fromB64 = (raw) => {
  const s = String(raw || '');
  if (!s || !B64_RE.test(s)) return null;
  const bin = atob(s);
  const out = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  return toB64(out) === s ? out : null;
};
const toHex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const randHex = (c, n) => toHex(c.getRandomValues(new Uint8Array(n)));
const concat = (...a) => {
  const out = new Uint8Array(a.reduce((n, x) => n + x.length, 0));
  let o = 0;
  for (const x of a) { out.set(x, o); o += x.length; }
  return out;
};

function linkSig(a, b) {
  if (!a || !b) return [a || b, () => {}];
  const c = new AbortController();
  if (a.aborted || b.aborted) { c.abort(); return [c.signal, () => {}]; }
  const fn = () => c.abort();
  a.addEventListener('abort', fn, { once: true });
  b.addEventListener('abort', fn, { once: true });
  return [c.signal, () => { a.removeEventListener('abort', fn); b.removeEventListener('abort', fn); }];
}

const sleepSig = (ms, sig) => new Promise((res, rej) => {
  if (sig?.aborted) return rej(abortErr());
  const on = () => { clearTimeout(t); rej(abortErr()); };
  const t = setTimeout(() => { sig?.removeEventListener('abort', on); res(); }, ms);
  sig?.addEventListener('abort', on, { once: true });
});

// ---- Validators ----

export function validateLoopbackPort(port, selfPort = SELF_PORT) {
  const n = typeof port === 'number' ? port : Number(port);
  assert(Number.isInteger(n) && n >= 1024 && n <= 65535, '端口必须在 1024-65535 之间', 'INVALID_TARGET');
  assert(!(selfPort > 0 && n === selfPort), `不能连接微桥接端口 ${selfPort}`, 'INVALID_TARGET');
  return n;
}

export function validateLoopbackTarget(host, port, selfPort = SELF_PORT) {
  const p = validateLoopbackPort(port, selfPort);
  const h = String(host ?? '').trim().toLowerCase();
  assert(!h || h === '127.0.0.1' || h === 'localhost', '仅允许本机回环地址 (127.0.0.1 / localhost)', 'INVALID_TARGET');
  return { host: '127.0.0.1', port: p };
}

export function validateBundleName(name) {
  const s = String(name ?? '');
  assert(s.length > 0 && s.length <= 128 && BUNDLE_RE.test(s), '无效的应用包名 (bundleName)', 'INVALID_BUNDLE');
  return s;
}

export function validateAbilityName(name) {
  const s = String(name ?? '');
  assert(s.length > 0 && s.length <= 128 && ABILITY_RE.test(s), '无效的 Ability 名称', 'INVALID_ABILITY');
  return s;
}

export function validateSha256(raw) {
  const s = String(raw ?? '').trim();
  assert(SHA_RE.test(s), 'SHA-256 必须为 64 位十六进制', 'INVALID_SHA256');
  return s.toLowerCase();
}

export const isValidStagingPath = (p) => typeof p === 'string' && STAGE_RE.test(p);
export const sanitizeHostname = (raw) => String(raw ?? '').trim().replace(/[^a-zA-Z0-9_.-]/g, '').slice(0, 48) || 'ShellBroker_Web';

function parseExpectations({ expectedVersionCode: vc, expectedAppId: aid, expectedAppIdentifier: anum, preUpdateTimeMs: pre } = {}) {
  let hasVc = false, expVc = 0, expAid = '', expAnum = '', expPre = 0;
  if (vc != null && vc !== '') {
    const s = String(vc);
    const v = typeof vc === 'number' ? vc : (DIGITS_RE.test(s) && s[0] !== '0' && s.length <= 10 ? Number(s) : -1);
    assert(Number.isInteger(v) && v > 0 && v <= 0xffffffff, 'expectedVersionCode 无效', 'INVALID_INSTALL_EXPECTATION');
    hasVc = true; expVc = v;
  }
  if (aid != null && aid !== '') {
    const s = String(aid);
    assert(s.length <= 512 && /^[\x21-\x7e]+$/.test(s), 'expectedAppId 无效', 'INVALID_INSTALL_EXPECTATION');
    expAid = s;
  }
  if (anum != null && anum !== '') {
    const s = String(anum);
    assert(ALNUM_RE.test(s), 'expectedAppIdentifier 无效', 'INVALID_INSTALL_EXPECTATION');
    expAnum = s;
  }
  if (pre != null && pre !== '') {
    let v = -1;
    if (typeof pre === 'number') {
      if (Number.isInteger(pre) && pre >= 0 && pre <= Number.MAX_SAFE_INTEGER) v = pre;
    } else {
      const s = String(pre);
      if (s.length <= 19 && !(s.length > 1 && s[0] === '0') && DIGITS_RE.test(s) && BigInt(s) <= 9223372036854775807n) v = Number(s);
    }
    assert(v >= 0, 'preUpdateTimeMs 无效', 'INVALID_INSTALL_EXPECTATION');
    expPre = v;
  }
  return { hasVersionCode: hasVc, expectedVersionCode: expVc, expectedAppId: expAid, expectedAppIdentifier: expAnum, preUpdateTimeMs: expPre };
}

// ---- Public Key PEM & AuthNotice ----

function derLen(n) {
  if (n < 0x80) return [n];
  const o = [];
  for (; n > 0; n >>>= 8) o.unshift(n & 0xff);
  return [0x80 | o.length, ...o];
}

function wrapPkcs1(pkcs1) {
  const alg = [0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00];
  const bs = [0x03, ...derLen(pkcs1.length + 1), 0];
  return concat(Uint8Array.from([0x30, ...derLen(alg.length + bs.length + pkcs1.length), ...alg, ...bs]), pkcs1);
}

export async function parsePublicKeyPem(raw, cryptoObj = globalThis.crypto) {
  const s = String(raw ?? '').trim();
  assert(s.length > 0 && s.length <= 4096, '缺少 RSA-3072 公钥 PEM', 'INVALID_PUBLIC_KEY');
  const m = PEM_RE.exec(s);
  const der = m && fromB64(m[2].replace(/[\r\n]/g, ''));
  assert(der?.length > 0, '公钥 PEM 格式无效', 'INVALID_PUBLIC_KEY');
  let pubKey;
  try {
    pubKey = await cryptoObj.subtle.importKey('spki', m[1] ? wrapPkcs1(der) : der, { name: 'RSA-PSS', hash: 'SHA-512' }, true, ['verify']);
  } catch {
    throw mkErr('无法解析 RSA 公钥', 400, 'INVALID_PUBLIC_KEY');
  }
  const e = pubKey.algorithm?.publicExponent;
  assert(pubKey.algorithm?.modulusLength === 3072 && e?.length === 3 && e[0] === 1 && e[1] === 0 && e[2] === 1, '要求 RSA-3072 (e=65537) 公钥', 'INVALID_PUBLIC_KEY');
  const b64 = toB64(new Uint8Array(await cryptoObj.subtle.exportKey('spki', pubKey)));
  const canonicalPem = `-----BEGIN PUBLIC KEY-----\n${b64.replace(/.{1,64}/g, '$&\n')}-----END PUBLIC KEY-----\n`;
  return { pubKey, canonicalPem, canonicalPemBytes: ENC.encode(canonicalPem) };
}

export function parseAuthNotice(data) {
  const b = data instanceof Uint8Array ? data : EMPTY;
  if (!b.length) return { waiting: false };
  let pos = 0, status = '', reason = '';
  const seen = new Set();
  while (pos < b.length) {
    if (b.length - pos < 32 || seen.size >= 32) throw protoErr();
    const tag = DEC.decode(b.subarray(pos, pos + 16)).replace(/ +$/, '');
    const szStr = DEC.decode(b.subarray(pos + 16, pos + 32)).replace(/ +$/, '');
    pos += 32;
    const sz = DIGITS_RE.test(szStr) ? Number(szStr) : -1;
    if (!tag || seen.has(tag) || sz < 0 || sz > 0xffffffff || sz > b.length - pos) throw protoErr();
    seen.add(tag);
    const val = DEC.decode(b.subarray(pos, pos + sz));
    pos += sz;
    if (tag === 'daemonauthstatus') status = val;
    else if (tag === 'emgmsg') reason = val;
  }
  if (status === 'DAEMON_UNAUTH' && reason.includes('E000002')) return { waiting: true };
  if (status === 'SUCCESS' && !reason) return { waiting: false };
  throw mkErr(M.denied, 403, 'AUTH_DENIED');
}

// ---- SerialStruct & Wire Framing ----

function pushVarint(out, val) {
  let v = BigInt(val);
  if (v < 0n) throw protoErr();
  while (v >= 0x80n) { out.push(Number((v & 0x7fn) | 0x80n)); v >>= 7n; }
  out.push(Number(v));
}

function readVarint(buf, pos) {
  let x = 0n, s = 0n;
  for (let i = 0; pos + i < buf.length; i++) {
    const b = buf[pos + i];
    if (i === 9 && b > 1) return null;
    if (b < 0x80) return { v: x | (BigInt(b) << s), next: pos + i + 1 };
    x |= BigInt(b & 0x7f) << s;
    s += 7n;
    if (i >= 9) return null;
  }
  return null;
}

export function encodeFields(entries) {
  const out = [];
  for (const [f, val] of entries) {
    if (typeof val === 'number' || typeof val === 'bigint') {
      pushVarint(out, BigInt(f) << 3n);
      pushVarint(out, val);
    } else {
      const b = val == null ? EMPTY : typeof val === 'string' ? ENC.encode(val) : val;
      pushVarint(out, (BigInt(f) << 3n) | 2n);
      pushVarint(out, b.length);
      for (let i = 0; i < b.length; i++) out.push(b[i]);
    }
  }
  return Uint8Array.from(out);
}

export function parseFields(bytes) {
  const numbers = [0, 0, 0, 0, 0, 0, 0];
  const data = [null, null, null, null, null, null, null];
  let seen = 0, pos = 0;
  while (pos < bytes.length) {
    const t = readVarint(bytes, pos);
    if (!t) throw protoErr();
    const f = Number(t.v >> 3n), wt = Number(t.v & 7n);
    const v = readVarint(bytes, t.next);
    if (!v || f < 1 || f > 6 || (seen & (1 << f))) throw protoErr();
    seen |= 1 << f;
    pos = v.next;
    if (wt === 0) numbers[f] = Number(v.v);
    else if (wt === 2 && v.v <= BigInt(bytes.length - pos)) {
      const n = Number(v.v);
      data[f] = bytes.subarray(pos, pos + n);
      pos += n;
    } else throw protoErr();
  }
  return { numbers, data };
}

export const encodeTransferHeader = (path, name, size) =>
  encodeFields([[1, size], [2, 0], [3, 0], [4, EMPTY], [5, path], [6, name], [7, 0], [8, 0], [9, 0], [10, EMPTY], [11, EMPTY], [12, EMPTY], [13, EMPTY]]);

export function encodeChunkHeader(offset, size) {
  const hdr = new Uint8Array(64);
  hdr.set(encodeFields([[1, offset], [2, 0], [3, size], [4, size]]));
  return hdr;
}

// ---- HTTP Loopback TCP Client ----

export function createHttpTcpClient({
  fetchFn = (...a) => globalThis.fetch(...a),
  baseUrl = '',
  getSessionToken = null,
  selfPort = SELF_PORT,
} = {}) {
  const root = String(baseUrl || '').replace(/\/+$/, '');
  const q = (id) => {
    const s = String(id ?? '');
    if (!s) throw new Error('missing connId');
    return encodeURIComponent(s);
  };
  async function call(path, method, headers, body, signal, allowStatus = 0) {
    const tok = typeof getSessionToken === 'function' ? getSessionToken() : getSessionToken;
    const res = await fetchFn(`${root}${path}`, {
      method, cache: 'no-store',
      headers: tok ? { ...headers, 'X-SB-Session': tok } : headers,
      ...(body !== undefined ? { body } : {}),
      ...(signal ? { signal } : {}),
    });
    if (allowStatus && res.status === allowStatus) return res;
    if (res.status === 410) throw Object.assign(new Error('TCP EOF'), { status: 410, code: 'TCP_EOF', eof: true });
    if (!res.ok) {
      let d = {};
      try { const t = await res.text(); if (t) d = JSON.parse(t); } catch {}
      throw Object.assign(new Error(d.error || d.message || `TCP HTTP ${res.status}`), { status: res.status, ...(d.code ? { code: d.code } : {}) });
    }
    return res;
  }
  return {
    async open(port, { connectTimeoutMs = 6000, signal } = {}) {
      const p = validateLoopbackPort(port, selfPort);
      const res = await call('/api/net/tcp/open', 'POST', { 'Content-Type': 'application/json', Accept: 'application/json' }, JSON.stringify({ port: p, connectTimeoutMs }), signal);
      const d = await res.json();
      if (!d?.connId) throw new Error('TCP open missing connId');
      return { connId: String(d.connId) };
    },
    async write(connId, data, { signal } = {}) {
      const b = data instanceof Uint8Array ? data : new Uint8Array(data);
      const res = await call(`/api/net/tcp/write?connId=${q(connId)}`, 'POST', { 'Content-Type': 'application/octet-stream', Accept: 'application/json' }, b, signal);
      let written = b.byteLength;
      try { const t = await res.text(); const d = t && JSON.parse(t); if (Number.isInteger(d?.written)) written = d.written; } catch {}
      return { written };
    },
    async read(connId, { maxBytes = 65536, timeoutMs = 5000, signal } = {}) {
      const res = await call(`/api/net/tcp/read?connId=${q(connId)}&maxBytes=${Math.max(1, Math.floor(maxBytes))}&timeoutMs=${Math.max(1, Math.floor(timeoutMs))}`, 'GET', {}, undefined, signal, 204);
      if (res.status === 204) return null;
      const b = new Uint8Array(await res.arrayBuffer());
      return b.byteLength ? b : null;
    },
    async close(connId) {
      if (connId) { try { await call(`/api/net/tcp/close?connId=${q(connId)}`, 'POST', {}); } catch {} }
    },
  };
}

// ---- HdcWire ----

export class HdcWire {
  constructor(tcpClient, connId, { readPollMs = 2000 } = {}) {
    this.tcpClient = tcpClient;
    this.connId = connId;
    let ch = 0, off = 0, len = 0, closed = false;
    const q = [];
    Object.defineProperty(this, 'closed', { get: () => closed });
    this.nextChannel = () => (ch = ((ch + 1) >>> 0) || 1);
    this.close = async () => { if (!closed) { closed = true; try { await tcpClient.close(connId); } catch {} } };
    this.send = async (chan, cmd, payload = EMPTY, { signal } = {}) => {
      if (closed) throw offErr();
      if (signal?.aborted) throw abortErr();
      const body = payload instanceof Uint8Array ? payload : payload ? new Uint8Array(payload) : EMPTY;
      const head = encodeFields([[1, chan >>> 0], [2, cmd >>> 0], [3, 0], [4, 9]]);
      const pkt = new Uint8Array(11 + head.length + body.length);
      pkt[0] = 0x48; pkt[1] = 0x57; pkt[4] = 1;
      const dv = new DataView(pkt.buffer, pkt.byteOffset, 11);
      dv.setUint16(5, head.length, false);
      dv.setUint32(7, body.length, false);
      pkt.set(head, 11);
      if (body.length) pkt.set(body, 11 + head.length);
      for (let pos = 0; pos < pkt.length;) {
        if (closed) throw offErr();
        if (signal?.aborted) throw abortErr();
        const slice = pos ? pkt.subarray(pos) : pkt;
        const r = await tcpClient.write(connId, slice, signal ? { signal } : {});
        const n = Number.isInteger(r?.written) ? r.written : slice.length;
        if (n <= 0) throw offErr();
        pos += n;
      }
    };
    this.readExact = async (n, deadlineMs, signal) => {
      if (!n) return EMPTY;
      while (len < n) {
        if (signal?.aborted) throw abortErr();
        if (closed) throw offErr();
        const rem = deadlineMs - Date.now();
        if (rem <= 0) throw Object.assign(new Error('timeout'), { code: 'TIMEOUT' });
        const chunk = await tcpClient.read(connId, {
          maxBytes: Math.min(65536, Math.max(n - len, 16384)),
          timeoutMs: Math.max(1, Math.min(rem, readPollMs)),
          ...(signal ? { signal } : {}),
        });
        if (chunk?.byteLength) { q.push(chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk)); len += chunk.byteLength; }
      }
      const out = new Uint8Array(n);
      for (let c = 0; c < n;) {
        const h = q[0], k = Math.min(h.length - off, n - c);
        out.set(h.subarray(off, off + k), c);
        c += k; len -= k; off += k;
        if (off >= h.length) { q.shift(); off = 0; }
      }
      return out;
    };
    this.receive = async (chan, { deadlineMs, timeoutMs = 10_000, signal } = {}) => {
      const dl = deadlineMs ?? (Date.now() + timeoutMs);
      for (let skip = 0; skip < 256; skip++) {
        const hdr = await this.readExact(11, dl, signal);
        const dv = new DataView(hdr.buffer, hdr.byteOffset, 11);
        const hLen = dv.getUint16(5, false), dLen = dv.getUint32(7, false);
        if (hdr[0] !== 0x48 || hdr[1] !== 0x57 || !hLen || hLen > 128 || dLen > MAX_RESPONSE) throw protoErr();
        const { numbers: nums } = parseFields(await this.readExact(hLen, dl, signal));
        if (nums[4] !== 9 || nums[2] > 0xffff || nums[1] > 0xffffffff) throw protoErr();
        const body = await this.readExact(dLen, dl, signal);
        const cmd = nums[2] >>> 0;
        if (cmd === CMD_HEARTBEAT || (nums[1] >>> 0) !== (chan >>> 0)) continue;
        return { cmd, data: body };
      }
      throw protoErr();
    };
    this.expect = async (chan, want, opts = {}) => {
      for (let i = 0; i < 32; i++) {
        const { cmd, data } = await this.receive(chan, opts);
        if (cmd === CMD_ECHO && data.length && (data[0] === 1 || data[0] === 2)) continue;
        if (cmd !== want) throw protoErr();
        return data;
      }
      throw protoErr();
    };
  }
}

// ---- Bundle Dump, BMS Codes & Verification ----

function flexInt(v) {
  if (v == null || v === '') return 0;
  if (typeof v === 'number' && Number.isInteger(v)) return v;
  if (typeof v === 'string') { const t = v.trim(); if (!t) return 0; if (/^-?\d+$/.test(t)) return Number(t); }
  throw new Error('int');
}

function parseJsonObj(s) {
  try { return JSON.parse(s); } catch {}
  let d = 0, str = false, esc = false;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (str) { if (esc) esc = false; else if (c === '\\') esc = true; else if (c === '"') str = false; }
    else if (c === '"') str = true;
    else if (c === '{') d++;
    else if (c === '}' && --d === 0) return JSON.parse(s.slice(0, i + 1));
  }
  throw new Error('json');
}

export function parseBundleDump(bundleName, raw) {
  const s = String(raw ?? ''), i = s.indexOf('{');
  if (i < 0) throw new Error('json');
  const d = parseJsonObj(s.slice(i));
  if (!d || typeof d !== 'object' || (d.name && d.name !== bundleName)) throw new Error('name');
  if (!Number.isInteger(d.versionCode) || d.versionCode < 0 || d.versionCode > 0xffffffff ||
      typeof d.versionName !== 'string' || !d.versionName || d.versionName.length > 80) throw new Error('ver');
  const mods = Array.isArray(d.hapModuleInfos) ? d.hapModuleInfos : [];
  const ability = mods.find((m) => m?.moduleName === 'entry' && m?.mainElementName)?.mainElementName ||
    mods.map((m) => m?.mainElementName || m?.abilityInfos?.[0]?.name).find(Boolean) ||
    d.abilityInfos?.[0]?.name || '';
  const ai = d.applicationInfo || {}, si = d.signatureInfo || {};
  const pick = (...xs) => xs.map((x) => String(x ?? '').trim()).find(Boolean) || '';
  return {
    ok: true,
    installed: true,
    bundleName,
    appId: pick(d.appId, si.appId, ai.appId),
    appIdentifier: pick(d.appIdentifier, si.appIdentifier, ai.appIdentifier),
    fingerprint: pick(ai.fingerprint, si.fingerprint, d.fingerprint),
    versionCode: d.versionCode,
    versionName: d.versionName,
    ...(ability ? { abilityName: String(ability) } : {}),
    appProvisionType: pick(ai.appProvisionType, d.appProvisionType),
    firstInstallTimeMs: flexInt(d.firstInstallTime) || flexInt(d.installTime),
    updateTimeMs: flexInt(d.updateTime),
  };
}

const BMS_SIG_INV = [400, 'SIGNATURE_INVALID', '应用签名校验未通过'];
const BMS_PROV_MIS = [409, 'PROVISION_TYPE_MISMATCH', '已装版本与安装包签名类型不一致'];
const BMS = {
  9568332: [409, 'SIGNATURE_INCONSISTENT', '签名证书与已装版本不一致'],
  9568423: [403, 'UDID_UNAUTHORIZED', '调试 Profile 未包含当前设备 UDID'],
  9568401: [403, 'DEV_MODE_REQUIRED', '设备未开启开发者模式'],
  9568327: BMS_SIG_INV,
  9568329: BMS_SIG_INV,
  9568448: BMS_SIG_INV,
  9568289: [403, 'ACL_DENIED', '调试 Profile 缺少受限权限 (ACL) 授权'],
  9568286: BMS_PROV_MIS,
  9568336: BMS_PROV_MIS,
  9568322: [403, 'UNTRUSTED_APP_SOURCE', '应用签名来源不受信任'],
  9568347: [400, 'ABI_MISMATCH', '安装包 ABI 架构与设备不匹配'],
};

const mapBms = (c) => {
  const e = BMS[c];
  return e ? mkErr(`${e[2]} (${c})`, e[0], e[1], c) : mkErr(`系统拒绝安装 (${c})`, 502, 'INSTALL_FAILED', c);
};

export function parseInstallOutput(reply) {
  const s = String(reply ?? '');
  if (s.includes('SB_BAD_DIGEST')) return mkErr('设备端 HAP SHA-256 校验失败', 400, 'SHA256_MISMATCH');
  if (s.includes('SB_TIMEOUT')) return mkErr('系统安装超时，请核对已安装版本', 504, 'INSTALL_TIMEOUT');
  BMS_RE.lastIndex = 0;
  for (let m; (m = BMS_RE.exec(s));) if (m[1] && m[1] !== '0') return mapBms(m[1]);
  const lo = s.toLowerCase();
  if (lo.includes('install sign info inconsistent') || lo.includes('install update not compatible')) return mapBms('9568332');
  if (lo.includes('failed to install') || lo.includes('install bundle failed')) {
    const c7 = s.split(/[^0-9]+/).find((w) => w.length === 7);
    return c7 ? mapBms(c7) : mkErr('系统拒绝安装，请核对签名与空间', 502, 'INSTALL_FAILED');
  }
  if (lo.includes('install bundle successfully')) return null;
  if (lo.includes('signature') || lo.includes('sign info')) return mkErr('系统签名校验未通过', 400, 'SIGNATURE_INVALID');
  return mkErr(M.unknown, 502, 'INSTALL_FAILED');
}

export function verifyInstalledBundle(v, { hasVersionCode: hv, expectedVersionCode: vc, expectedAppId: aid, expectedAppIdentifier: anum, preUpdateTimeMs: pre } = {}) {
  if (!v?.installed) throw mkErr('安装后核验未发现目标应用', 502, 'POST_INSTALL_NOT_FOUND');
  const mis = (k) => { throw mkErr(`安装后核验 ${k} 不一致`, 502, 'POST_INSTALL_VERIFY_MISMATCH'); };
  if ((hv || vc > 0) && v.versionCode !== vc) mis('versionCode');
  if ((aid || anum) && !((aid && v.appId === aid) || (anum && v.appIdentifier === anum))) mis('appId/appIdentifier');
  if (pre > 0 && v.updateTimeMs <= pre) mis('updateTimeMs');
}

// ---- Session, Handshake & Client Manager ----

function createSession(wire, cryptoObj, launchPollMs) {
  let closed = false, broken = false, queue = Promise.resolve();
  const ac = new AbortController();
  const ok = () => !closed && !broken;
  const close = async () => { if (!closed) { closed = true; ac.abort(); await wire.close(); } };
  const drop = () => { broken = true; close().catch(() => {}); };
  const run = (fn) => { const p = queue.then(fn, fn); queue = p.then(() => {}, () => {}); return p; };

  async function exec(cmd, ms, reqSig) {
    if (reqSig?.aborted) throw abortErr();
    if (!ok()) throw offErr();
    const [signal, clean] = linkSig(ac.signal, reqSig);
    try {
      const ch = wire.nextChannel(), dl = Date.now() + ms;
      await wire.send(ch, CMD_EXECUTE, concat(ENC.encode(cmd), ZERO1), { signal });
      const parts = [];
      let total = 0;
      for (;;) {
        const f = await wire.receive(ch, { deadlineMs: dl, signal });
        if (f.cmd === CMD_RAW_OUTPUT) {
          if ((total += f.data.length) > MAX_RESPONSE) throw protoErr();
          parts.push(f.data);
        } else if (f.cmd === CMD_CLOSE_CHANNEL) {
          await wire.send(ch, CMD_CLOSE_CHANNEL, ZERO1, { signal });
          return DEC.decode(concat(...parts)).replace(/\x00+$/, '').trim();
        } else if (f.cmd !== CMD_ECHO || !f.data.length || f.data[0] > 2) throw protoErr();
      }
    } catch (e) {
      drop();
      if (reqSig?.aborted || isAbort(e)) throw abortErr();
      if (e?.code === 'TIMEOUT') throw mkErr(M.timeout, 504, 'TIMEOUT');
      throw e instanceof HdcError ? e : offErr();
    } finally { clean(); }
  }

  async function checkBundle(bundleName, sig) {
    const raw = await exec(`bm dump -n ${bundleName}`, 10_000, sig);
    if (raw.includes('{')) {
      try { return parseBundleDump(bundleName, raw); }
      catch { throw mkErr('解析已安装应用信息失败', 502, 'BUNDLE_INFO_FAILED'); }
    }
    const lo = raw.toLowerCase();
    assert(['failed to get information', 'not found', 'can not find', 'cannot find', 'not exist'].some((p) => lo.includes(p)), '应用管理服务不可用', 'BUNDLE_INFO_FAILED', 502);
    const all = await exec('bm dump -a', 10_000, sig);
    let cnt = 0;
    for (const ln of all.split('\n')) {
      const s = ln.trim();
      assert(s !== bundleName, '应用状态查询不一致', 'BUNDLE_INFO_FAILED', 502);
      if (s.includes('.') && !/[ :/\t]/.test(s)) cnt++;
    }
    assert(cnt > 0, '应用列表不可用', 'BUNDLE_INFO_FAILED', 502);
    return { ok: true, installed: false, bundleName };
  }

  async function upload(bytes, path, name, reqSig) {
    if (reqSig?.aborted) throw abortErr();
    const [signal, clean] = linkSig(ac.signal, reqSig);
    const ch = wire.nextChannel();
    let started = false;
    try {
      await wire.send(ch, CMD_WAKE_TASK, EMPTY, { signal });
      started = true;
      await wire.send(ch, CMD_FILE_CHECK, encodeTransferHeader(path, name, bytes.byteLength), { signal });
      const caps = await wire.expect(ch, CMD_FILE_BEGIN, { timeoutMs: 15_000, signal });
      if (caps.length && caps.length !== 8) throw mkErr(M.upload, 502, 'UPLOAD_FAILED');
      const frame = new Uint8Array(64 + FRAME_SIZE);
      for (let off = 0; off < bytes.byteLength; off += FRAME_SIZE) {
        if (reqSig?.aborted) throw abortErr();
        const end = Math.min(off + FRAME_SIZE, bytes.byteLength), len = end - off;
        frame.set(encodeChunkHeader(off, len));
        frame.set(bytes.subarray(off, end), 64);
        await wire.send(ch, CMD_FILE_DATA, frame.subarray(0, 64 + len), { signal });
      }
      const fin = await wire.expect(ch, CMD_FILE_FINISH, { timeoutMs: 15_000, signal });
      if (fin.length !== 1 || fin[0] !== 1) throw mkErr(M.upload, 502, 'UPLOAD_FAILED');
      started = false;
      await wire.send(ch, CMD_FILE_FINISH, ZERO1, { signal });
      const end = await wire.expect(ch, CMD_CLOSE_CHANNEL, { timeoutMs: 15_000, signal });
      if (end.length !== 1 || end[0] > 1) throw mkErr(M.upload, 502, 'UPLOAD_FAILED');
      if (end[0]) await wire.send(ch, CMD_CLOSE_CHANNEL, ZERO1, { signal });
    } catch (e) {
      if (started) { try { await wire.send(ch, CMD_CLOSE_CHANNEL, ZERO1); } catch {} }
      drop();
      if (reqSig?.aborted || isAbort(e)) throw abortErr();
      throw e instanceof HdcError ? e : mkErr(M.upload, 502, 'UPLOAD_FAILED');
    } finally { clean(); }
  }

  return {
    ok,
    isBroken: () => broken,
    close,
    cleanupStaging: async (paths) => {
      const valid = paths.filter(isValidStagingPath).slice(0, 8);
      if (!valid.length || !ok()) return [];
      try { return (await run(() => exec(`rm -f ${valid.join(' ')} && echo SB_CLEAN`, 6000))).includes('SB_CLEAN') ? valid : []; }
      catch { return []; }
    },
    queryDeviceInfo: (sig) => run(async () => {
      const ids = (await exec('bm get --udid', 8000, sig)).match(UDID_RE) || [];
      assert(ids.length === 1, '无法解析设备 64 位 UDID', 'UDID_FAILED', 502);
      const opt = async (cmd) => {
        try { return await exec(cmd, 6000, sig); }
        catch (e) { if (broken || !ok() || sig?.aborted || isAbort(e)) throw e; return ''; }
      };
      const model = (await opt('param get const.product.model')).trim();
      const osVersion = (await opt('param get const.product.software.version')).trim();
      let abiList = (await opt('param get const.product.cpu.abilist')).split(',').map((x) => x.trim()).filter((x) => x && !/[ \t\r\n:]/.test(x));
      if (!abiList.length) {
        const a = (await opt('uname -m')).trim();
        if (a === 'aarch64' || a === 'arm64') abiList = ['arm64-v8a'];
        else if (a === 'x86_64') abiList = ['x86_64'];
      }
      if (!ok()) throw offErr();
      const udid = ids[0];
      return { udid, udidMasked: udid.length <= 12 ? '****' : `${udid.slice(0, 6)}…${udid.slice(-6)}`, model, osVersion, abiList };
    }),
    checkBundle: (b, sig) => run(() => checkBundle(b, sig)),
    installBytes: (bytes, bundleName, wantHash, exp, tracker, sig) => run(async () => {
      if (sig?.aborted) throw abortErr();
      if (!ok()) throw offErr();
      const digest = toHex(new Uint8Array(await cryptoObj.subtle.digest('SHA-256', bytes)));
      if (sig?.aborted) throw abortErr();
      assert(digest === wantHash, '上传流 SHA-256 校验不一致', 'SHA256_MISMATCH');
      const name = `sb_${randHex(cryptoObj, 16)}.hap`, path = `/data/local/tmp/${name}`;
      tracker.record(path);
      let uploaded = false, cleaned = false;
      try {
        await upload(bytes, path, name, sig);
        uploaded = true;
        const cmd = `trap 'rm -f ${path}' EXIT\nset -- $(sha256sum ${path})\nif [ "$1" != '${wantHash}' ]; then echo SB_BAD_DIGEST; else\n if [ -x /bin/timeout ]; then /bin/timeout 90 /system/bin/bm install -p ${path} -r 2>&1; else bm install -p ${path} -r 2>&1; fi\n if [ $? -eq 124 ]; then echo SB_TIMEOUT; fi\nfi`;
        const out = await exec(cmd, 110_000, sig);
        cleaned = true;
        tracker.clear(path);
        const err = parseInstallOutput(out);
        if (err) throw err;
        let verified;
        try { verified = await checkBundle(bundleName, sig); }
        catch (e) { if (isAbort(e)) throw e; throw mkErr('安装后核验应用信息失败', 502, 'POST_INSTALL_VERIFY_FAILED'); }
        verifyInstalledBundle(verified, exp);
        return {
          ok: true, bundleName, versionName: verified.versionName, versionCode: verified.versionCode,
          ...(verified.abilityName ? { abilityName: verified.abilityName } : {}),
          sha256Verified: true, installedBundleInfo: verified,
        };
      } finally {
        if (uploaded && !cleaned && ok()) {
          try { if ((await exec(`rm -f ${path} && echo SB_CLEAN`, 5000)).includes('SB_CLEAN')) tracker.clear(path); } catch {}
        }
      }
    }),
    launch: (bundleName, abilityName, sig) => run(async () => {
      if (!ok()) throw offErr();
      let ab = abilityName;
      if (!ab) {
        try { const i = await checkBundle(bundleName, sig); ab = i.installed && i.abilityName ? i.abilityName : 'EntryAbility'; }
        catch (e) { if (broken || isAbort(e)) throw e; ab = 'EntryAbility'; }
      }
      validateAbilityName(ab);
      if (!(await exec(`aa start -b ${bundleName} -a ${ab}`, 10_000, sig)).includes('start ability successfully')) {
        throw mkErr('拉起应用失败，请确认应用已安装', 502, 'LAUNCH_FAILED');
      }
      let pid = 0;
      for (let i = 0; i < 6; i++) {
        if (sig?.aborted) throw abortErr();
        if (i > 0) {
          await sleepSig(launchPollMs, sig);
        }
        try {
          const tok = (await exec(`pidof ${bundleName}`, 4000, sig)).trim().split(/\s+/).find((x) => DIGITS_RE.test(x) && Number(x) > 0);
          if (tok) pid = Number(tok);
        } catch (e) {
          if (isAbort(e) || sig?.aborted) throw isAbort(e) ? e : abortErr();
          if (broken || (e instanceof HdcError && (e.code === 'HDC_OFFLINE' || e.code === 'NOT_CONNECTED' || e.status === 410))) {
            throw e;
          }
        }
        if (pid > 0) {
          try {
            const st = await exec('aa dump -l', 6000, sig);
            if (st.includes(`${bundleName}:`) || st.includes(ab)) return { ok: true, running: true, pid };
          } catch (e) {
            if (isAbort(e) || sig?.aborted) throw isAbort(e) ? e : abortErr();
            if (broken || (e instanceof HdcError && (e.code === 'HDC_OFFLINE' || e.code === 'NOT_CONNECTED' || e.status === 410))) {
              throw e;
            }
          }
          if (i >= 1) return { ok: true, running: true, pid };
        }
      }
      return { ok: true, running: pid > 0, pid };
    }),
  };
}

function startConnect(tcpClient, cryptoObj, connMs, trustMs, signMs, pollMs, launchMs, id, host, port, hostname, pubKey, pubPemBytes, onConnected) {
  let status = 'awaiting_trust', challenge = null, device = null, error = '', wire = null, sigSent = false, sigRes = null;
  const ac = new AbortController(), waiters = new Set(), hostLabel = sanitizeHostname(hostname);
  const snap = () => ({
    connectId: id, status,
    ...(status === 'need_signature' && challenge ? { challengeBase64: toB64(challenge) } : {}),
    ...(device ? { device: { ...device, abiList: [...device.abiList] } } : {}),
    ...(error ? { error } : {}),
  });
  const notify = () => { for (const f of waiters) f(); };
  const fail = (e) => {
    if (status !== 'connected') { status = 'error'; error = safeMsg(e, M.conn); challenge = null; notify(); }
    const w = wire; wire = null; w?.close().catch(() => {});
  };

  async function handshake(w, sig) {
    let sess = (new DataView(cryptoObj.getRandomValues(new Uint8Array(4)).buffer).getUint32(0, false) | 1) >>> 0;
    const addr = ENC.encode(`${host}:${port}`);
    const sendHs = (k, d) => w.send(0, CMD_HANDSHAKE, encodeFields([[1, BANNER], [2, k], [3, sess], [4, addr], [5, d], [6, VER]]), { signal: sig });

    let dl = Date.now() + 6000;
    try { await sendHs(0, AUTH_TLV); }
    catch (e) { throw sig.aborted || isAbort(e) ? abortErr() : mkErr(M.conn, 502, 'CONNECT_FAILED'); }

    let sentKey = false, signed = false, waiting = false;
    for (let step = 0; step < 16; step++) {
      let f;
      try { f = await w.receive(0, { deadlineMs: dl, signal: sig }); }
      catch (e) {
        if (sig.aborted || isAbort(e)) throw abortErr();
        if (e?.code === 'TIMEOUT') throw mkErr(M.timeout, 504, 'TIMEOUT');
        throw sentKey ? trustErr() : protoErr();
      }
      if (waiting && !signed) {
        if (f.cmd === CMD_CLOSE_CHANNEL) continue;
        if (f.cmd === CMD_ECHO || f.cmd === CMD_RAW_OUTPUT) {
          if (DEC.decode(f.data).includes('E000002')) continue;
          throw mkErr(M.denied, 403, 'AUTH_DENIED');
        }
      }
      if (f.cmd !== CMD_HANDSHAKE) throw sentKey || f.cmd === CMD_RAW_OUTPUT ? trustErr() : protoErr();
      const { numbers: n, data: d } = parseFields(f.data), b1 = d[1];
      if (!b1 || b1.length < BANNER.length || BANNER.some((v, i) => b1[i] !== v) || n[3] > 0xffffffff) throw protoErr();
      if (n[3] > 0) sess = n[3] >>> 0;
      const k = n[2];
      if (k === 4) {
        const { waiting: pend } = parseAuthNotice(d[5] || EMPTY);
        if (pend && sentKey && !signed) { waiting = true; status = 'awaiting_trust'; continue; }
        if (pend || (sentKey && !signed)) throw trustErr();
        return;
      }
      if (k === 1 || k === 3) {
        if (sentKey || signed) throw trustErr();
        sentKey = true;
        dl = Date.now() + trustMs;
        try { await sendHs(3, concat(ENC.encode(hostLabel), new Uint8Array([0x0c]), pubPemBytes)); }
        catch (e) { throw sig.aborted || isAbort(e) ? abortErr() : trustErr(); }
      } else if (k === 2) {
        const ch = d[5];
        if (signed || !sentKey || !ch?.length || ch.length > 4096) throw trustErr();
        challenge = ch.slice();
        status = 'need_signature';
        notify();
        const sigBytes = await new Promise((res, rej) => {
          if (sig.aborted) return rej(abortErr());
          const on = () => { clearTimeout(t); sigRes = null; rej(abortErr()); };
          const t = setTimeout(() => { sig.removeEventListener('abort', on); sigRes = null; rej(mkErr('等待浏览器签名超时', 504, 'SIGN_TIMEOUT')); }, signMs);
          sig.addEventListener('abort', on, { once: true });
          sigRes = (b) => { clearTimeout(t); sig.removeEventListener('abort', on); sigRes = null; res(b); };
        });
        signed = true;
        dl = Date.now() + 30_000;
        try { await sendHs(2, ENC.encode(toB64(sigBytes))); }
        catch (e) { throw sig.aborted || isAbort(e) ? abortErr() : trustErr(); }
      } else if (k === 5) throw mkErr(M.denied, 403, 'AUTH_DENIED');
      else if (k === 6) throw mkErr(M.psk, 400, 'AUTH_SSL_TLS_PSK');
      else throw protoErr();
    }
    throw trustErr();
  }

  const done = (async () => {
    const sig = ac.signal;
    try {
      const { connId } = await tcpClient.open(port, { connectTimeoutMs: connMs, signal: sig });
      wire = new HdcWire(tcpClient, connId, { readPollMs: pollMs });
      if (sig.aborted) { await wire.close(); return fail(abortErr()); }
      await handshake(wire, sig);
      const sess = createSession(wire, cryptoObj, launchMs);
      const dev = await sess.queryDeviceInfo(sig);
      if (sig.aborted || !(await onConnected(id, sess))) {
        const brk = sess.isBroken();
        await sess.close();
        return fail(brk ? offErr() : abortErr());
      }
      status = 'connected'; challenge = null; device = dev; wire = null; notify();
    } catch (e) { fail(e); }
  })();

  return {
    snap,
    waitInitial: (ms) => status !== 'awaiting_trust' ? Promise.resolve(snap()) : new Promise((res) => {
      const fin = () => { clearTimeout(t); waiters.delete(chk); res(snap()); };
      const chk = () => { if (status !== 'awaiting_trust') fin(); };
      const t = setTimeout(fin, ms);
      waiters.add(chk);
    }),
    cancel: () => { if (status !== 'connected') { ac.abort(); wire?.close().catch(() => {}); } },
    submitSignature: async (sigBytes, ms = 35_000) => {
      assert(status === 'need_signature' && challenge && !sigSent, status === 'error' && error ? error : '当前连接不在等待签名状态', 'SIGN_FAILED');
      let valid = false;
      if (sigBytes.length === 384) {
        try { valid = await cryptoObj.subtle.verify({ name: 'RSA-PSS', saltLength: 64 }, pubKey, sigBytes, challenge); } catch {}
      }
      assert(valid, 'RSA-3072-PSS-SHA512 签名与挑战不匹配', 'SIGN_FAILED');
      assert(status === 'need_signature' && !sigSent, '连接状态已变更', 'SIGN_FAILED');
      sigSent = true;
      sigRes?.(sigBytes.slice());
      let t, to = false;
      try { await Promise.race([done, new Promise((r) => { t = setTimeout(() => { to = true; r(); }, ms); })]); }
      finally { clearTimeout(t); }
      if (to) throw mkErr('等待认证回执超时', 504, 'SIGN_TIMEOUT');
      const s = snap();
      if (s.status === 'connected' && s.device) return s.device;
      throw mkErr(s.error || M.trust, 400, 'SIGN_FAILED');
    },
  };
}

export class HdcClientManager {
  constructor({
    tcpClient,
    cryptoObj = globalThis.crypto,
    selfPort = SELF_PORT,
    initialWaitMs = 250,
    connectTimeoutMs = 6000,
    trustTimeoutMs = 120_000,
    signTimeoutMs = 45_000,
    readPollMs = 2000,
    launchPollIntervalMs = 250,
  } = {}) {
    if (!tcpClient) throw new Error('tcpClient is required');
    const pending = new Map();
    let active = null, staging = [], busy = false, closed = false;
    const tracker = {
      record(p) { if (isValidStagingPath(p) && !staging.includes(p)) { if (staging.length >= 8) staging.shift(); staging.push(p); } },
      clear(p) { staging = staging.filter((x) => x !== p); },
    };
    const withSession = async (fn, errCode) => {
      if (active && !active.ok()) active = null;
      const sess = active;
      if (!sess) throw mkErr(M.noConn, 409, 'NOT_CONNECTED');
      try { return await fn(sess); }
      catch (e) {
        if (!sess.ok() && active === sess) active = null;
        if (isAbort(e) || e instanceof HdcError) throw e;
        throw mkErr(safeMsg(e, '无线调试操作失败，请重连后重试。'), 502, errCode);
      }
    };

    this.getTrackedStagingPaths = () => [...staging];

    this.hdcConnect = async (_tok, { host = '', port, publicKeyPem, hostname = '' } = {}) => {
      closed = false;
      const target = validateLoopbackTarget(host, port, selfPort);
      const { pubKey, canonicalPemBytes } = await parsePublicKeyPem(publicKeyPem, cryptoObj);
      const id = randHex(cryptoObj, 16);
      const stale = [...pending.values()];
      pending.clear();
      for (const old of stale) old.cancel();
      const pc = startConnect(
        tcpClient, cryptoObj, connectTimeoutMs, trustTimeoutMs, signTimeoutMs, readPollMs, launchPollIntervalMs,
        id, target.host, target.port, hostname, pubKey, canonicalPemBytes,
        async (cid, sess) => {
          if (closed || !pending.has(cid)) return false;
          const prev = active;
          active = sess;
          if (prev && prev !== sess) prev.close().catch(() => {});
          if (staging.length) {
            for (const p of await sess.cleanupStaging([...staging])) tracker.clear(p);
            if (closed || sess.isBroken() || !sess.ok()) { if (active === sess) active = null; return false; }
          }
          return true;
        }
      );
      pending.set(id, pc);
      return pc.waitInitial(initialWaitMs);
    };

    this.hdcPoll = async (_tok, connectId) => {
      const id = String(connectId ?? '').trim();
      assert(id, 'missing connectId', 'MISSING_CONNECT_ID');
      const pc = pending.get(id);
      assert(pc, 'unknown or expired connectId', 'UNKNOWN_CONNECT_ID', 404);
      const s = pc.snap();
      if ((s.status === 'connected' || s.status === 'error') && pending.get(id) === pc) pending.delete(id);
      return s;
    };

    this.hdcSign = async (_tok, { connectId, signatureBase64 } = {}) => {
      const id = String(connectId ?? '').trim();
      assert(id, 'missing connectId', 'MISSING_CONNECT_ID');
      const sigBytes = fromB64(String(signatureBase64 ?? '').trim());
      assert(sigBytes?.length > 0, 'invalid signatureBase64', 'INVALID_SIGNATURE');
      const pc = pending.get(id);
      assert(pc, 'unknown or expired connectId', 'UNKNOWN_CONNECT_ID', 404);
      const device = await pc.submitSignature(sigBytes);
      if (pending.get(id) === pc) pending.delete(id);
      return { ok: true, status: 'connected', device };
    };

    this.hdcCheckBundle = (_tok, b, { signal } = {}) => {
      const clean = validateBundleName(String(b ?? '').trim());
      return withSession((s) => s.checkBundle(clean, signal), 'CHECK_BUNDLE_FAILED');
    };
    this.hdcBundleInfo = (_tok, b, { signal } = {}) => {
      const clean = validateBundleName(String(b ?? '').trim());
      return withSession((s) => s.checkBundle(clean, signal), 'BUNDLE_INFO_FAILED');
    };

    this.hdcInstall = async (_tok, req = {}) => {
      const { signedBlob, bundleName, sha256, signal } = req;
      if (signal?.aborted) throw abortErr();
      const clean = validateBundleName(String(bundleName ?? '').trim());
      const wantHash = validateSha256(sha256);
      const exp = parseExpectations(req);
      if (active && !active.ok()) active = null;
      assert(active, M.noConn, 'NOT_CONNECTED', 409);
      assert(!busy, '已有安装任务正在执行', 'INSTALL_BUSY', 409);
      let bytes = signedBlob instanceof Uint8Array ? signedBlob
        : signedBlob instanceof ArrayBuffer ? new Uint8Array(signedBlob)
        : ArrayBuffer.isView(signedBlob) ? new Uint8Array(signedBlob.buffer, signedBlob.byteOffset, signedBlob.byteLength)
        : null;
      if (!bytes && typeof signedBlob?.arrayBuffer === 'function') {
        assert(signedBlob.size <= MAX_HAP, 'HAP 超过 256 MiB 上限', 'HAP_TOO_LARGE', 413);
        bytes = new Uint8Array(await signedBlob.arrayBuffer());
        if (signal?.aborted) throw abortErr();
      }
      assert(bytes?.byteLength > 0, 'HAP 文件内容为空', 'EMPTY_HAP');
      assert(bytes.byteLength <= MAX_HAP, 'HAP 超过 256 MiB 上限', 'HAP_TOO_LARGE', 413);
      busy = true;
      try { return await withSession((s) => s.installBytes(bytes, clean, wantHash, exp, tracker, signal), 'INSTALL_FAILED'); }
      finally { busy = false; }
    };

    this.hdcLaunch = (_tok, { bundleName, abilityName = '' } = {}, { signal } = {}) => {
      const clean = validateBundleName(String(bundleName ?? '').trim());
      const ab = String(abilityName ?? '').trim();
      if (ab) validateAbilityName(ab);
      return withSession((s) => s.launch(clean, ab, signal), 'LAUNCH_FAILED');
    };

    this.closeAll = async () => {
      closed = true;
      const list = [...pending.values()];
      pending.clear();
      for (const pc of list) pc.cancel();
      const act = active;
      active = null;
      if (act) await act.close();
    };
  }
}

export const createHdcClientManager = (opts) => new HdcClientManager(opts);
