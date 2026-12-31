// HarmonyOS debug HAP v3 signing, using only the browser platform.
// Validation checks signatures up to the supplied self-signed root. This is
// not a system trust store. Authenticate the source of enrollment material.
const U8 = Uint8Array
const empty = new U8()
const utf8 = new TextEncoder()
const decoder = new TextDecoder('utf-8', { fatal: true })
const enc = s => utf8.encode(s)
const dec = b => decoder.decode(b)
const hex = b => Array.from(b, x => x.toString(16).padStart(2, '0')).join('')
const bytes = b => b instanceof U8 ? new U8(b.buffer, b.byteOffset, b.byteLength) : new U8(b)
const dv = b => new DataView(b.buffer, b.byteOffset, b.byteLength)
const u16 = (b, i) => dv(b).getUint16(i, true)
const u32 = (b, i) => dv(b).getUint32(i, true)
const put16 = (b, i, v) => dv(b).setUint16(i, v, true)
const put32 = (b, i, v) => dv(b).setUint32(i, v, true)
const put64 = (b, i, v) => dv(b).setBigUint64(i, BigInt(v), true)
const aligned = (n, unit) => Math.ceil(n / unit) * unit
const currentSec = () => Math.floor(Date.now() / 1000)
const PAGE = 4096
const MIB = 1 << 20

function check(condition, message) {
  if (!condition) throw new Error(message)
}
function u64(b, i) {
  const n = Number(dv(b).getBigUint64(i, true))
  check(Number.isSafeInteger(n), 'Integer exceeds safe range')
  return n
}
function words(...values) {
  const b = new U8(4 * values.length)
  values.forEach((v, i) => put32(b, i * 4, v))
  return b
}
function join(...parts) {
  const b = new U8(parts.reduce((n, p) => n + p.length, 0))
  let i = 0
  for (const p of parts) { b.set(p, i); i += p.length }
  return b
}
function equal(a, b) {
  return a.length === b.length && a.every((v, i) => v === b[i])
}
function compare(a, b) {
  for (let i = 0; i < Math.min(a.length, b.length); i++) {
    if (a[i] !== b[i]) return a[i] - b[i]
  }
  return a.length - b.length
}
function subtle() {
  check(globalThis.crypto?.subtle, 'WebCrypto requires a secure context')
  return globalThis.crypto.subtle
}
async function digest(b, hash = 'SHA-256') {
  return new U8(await subtle().digest(hash, b))
}

// ASN.1 DER, restricted to the definite-length, low-tag-number types used here.
function der(tag, ...parts) {
  const body = join(...parts)
  let n = body.length
  const size = []
  if (n < 128) size.push(n)
  else {
    while (n) { size.unshift(n & 255); n >>>= 8 }
    size.unshift(128 | size.length)
  }
  return join(U8.of(tag, ...size), body)
}
const seq = (...parts) => der(0x30, ...parts)
const set = (...parts) => der(0x31, ...parts.sort(compare))
const octets = b => der(4, b)
const text = s => der(12, enc(s))
const integer = n => der(2, U8.of(n))
const oid = value => der(6, U8.from(value.match(/../g), x => parseInt(x, 16)))
const CN = '550403'
const EC = '2a8648ce3d0201'
const CURVES = new Map([['2a8648ce3d030107', 'P-256'], ['2b81040022', 'P-384']])
const SHA256 = '608648016503040201'
const SHA384 = '608648016503040202'
const ECDSA256 = '2a8648ce3d040302'
const ECDSA384 = '2a8648ce3d040303'
const DATA = '2a864886f70d010701'
const SIGNED_DATA = '2a864886f70d010702'
const CONTENT_TYPE = '2a864886f70d010903'
const SIGNING_TIME = '2a864886f70d010905'
const MESSAGE_DIGEST = '2a864886f70d010904'
const OWNER_ID = '2b060104018f5b028278010401'
const DEBUG_OWNER = 'DEBUG_LIB_ID'

function readNode(b, start = 0) {
  let i = start
  const tag = b[i++]
  let n = b[i++]
  check(n !== undefined && tag && (tag & 31) !== 31, 'Invalid DER header')
  if (n >= 128) {
    const count = n - 128
    check(count && count <= 4 && i + count <= b.length && b[i] !== 0, 'Invalid DER length')
    n = 0
    for (let k = 0; k < count; k++) n = n * 256 + b[i++]
    check(n >= 128, 'Non-minimal DER length')
  }
  check(i + n <= b.length, 'Truncated DER')
  return { tag, raw: b.subarray(start, i + n), body: b.subarray(i, i + n) }
}
function expect(node, tag) {
  check(node?.tag === tag, 'Unexpected ASN.1 type')
  return node.body
}
function one(b, tag = 48) {
  const node = readNode(b)
  expect(node, tag)
  check(node.raw.length === b.length, 'Unexpected trailing DER')
  return node
}
function fields(node, tag = 48, limit = 128) {
  const b = expect(node, tag)
  const result = []
  for (let i = 0; i < b.length;) {
    check(result.length < limit, 'Too many DER fields')
    const item = readNode(b, i)
    result.push(item)
    i += item.raw.length
  }
  return result
}
const objectId = n => hex(expect(n, 6))
const algorithm = n => objectId(fields(n)[0])
function pem(label, b) {
  const lines = []
  for (let i = 0; i < b.length; i += 48) lines.push(btoa(String.fromCharCode(...b.subarray(i, i + 48))))
  return '-----BEGIN ' + label + '-----\n' + lines.join('\n') + '\n-----END ' + label + '-----\n'
}
function certificates(value) {
  check(typeof value === 'string' && value.length <= MIB, 'Invalid certificate input')
  const result = []
  const re = /\s*-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+)-----END CERTIFICATE-----\s*/gy
  while (re.lastIndex < value.length) {
    const m = re.exec(value)
    check(m && result.length < 12, 'Invalid certificate PEM')
    result.push(U8.from(atob(m[1].replace(/\s/g, '')), c => c.charCodeAt(0)))
  }
  check(result.length, 'Empty certificate chain')
  return result
}
function signatureDer(raw) {
  check(raw.length === 64, 'Expected P-256 signature')
  function positive(b) {
    let i = 0
    while (i < b.length - 1 && !b[i]) i++
    return der(2, b[i] & 128 ? U8.of(0) : empty, b.subarray(i))
  }
  return seq(positive(raw.subarray(0, 32)), positive(raw.subarray(32)))
}
function signatureRaw(b, width) {
  const pair = fields(one(b))
  check(pair.length === 2, 'Invalid ECDSA signature')
  const out = new U8(2 * width)
  pair.forEach((v, i) => {
    let x = expect(v, 2)
    check(x.length && x[0] < 128 && (x[0] || x[1] >= 128), 'Invalid ECDSA integer')
    if (!x[0]) x = x.subarray(1)
    check(x.length <= width, 'Oversized ECDSA integer')
    out.set(x, (i + 1) * width - x.length)
  })
  return out
}
function checkKeyPair(pair) {
  const key = pair?.privateKey
  check(key?.type === 'private' && !key.extractable && key.algorithm.name === 'ECDSA' &&
    key.algorithm.namedCurve === 'P-256' && key.usages.includes('sign'), 'Expected a non-extractable P-256 signing key')
}
async function sign(pair, content) {
  checkKeyPair(pair)
  const params = { name: 'ECDSA', hash: 'SHA-256' }
  const raw = await subtle().sign(params, pair.privateKey, content)
  check(await subtle().verify(params, pair.publicKey, raw, content), 'Key pair mismatch')
  return signatureDer(new U8(raw))
}
async function spki(pair) {
  return new U8(await subtle().exportKey('spki', pair.publicKey))
}
export async function generateSigningKeyPair() {
  const keyPair = await subtle().generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify'])
  return { keyPair, spkiDer: await spki(keyPair) }
}
export async function buildCsrPem(keyPair, subjectCn = 'DebugKey') {
  check(typeof subjectCn === 'string' && subjectCn.trim() && !/[\x00-\x1f]/.test(subjectCn) &&
    [...subjectCn].length <= 64, 'Invalid common name')
  const info = seq(integer(0), seq(set(seq(oid(CN), text(subjectCn)))), await spki(keyPair), der(160))
  const signature = await sign(keyPair, info)
  return pem('CERTIFICATE REQUEST', seq(info, seq(oid(ECDSA256)), der(3, U8.of(0), signature)))
}

function timeSec(node) {
  check(node.tag === 23 || node.tag === 24, 'Invalid X.509 time')
  let s = dec(node.body)
  if (node.tag === 23) s = (Number(s.slice(0, 2)) >= 50 ? '19' : '20') + s
  check(/^\d{14}Z$/.test(s), 'Invalid certificate date')
  const iso = s.replace(/^(....)(..)(..)(..)(..)(..)/, '$1-$2-$3T$4:$5:$6')
  const t = Date.parse(iso)
  check(Number.isFinite(t) && new Date(t).toISOString() === iso.slice(0, -1) + '.000Z', 'Invalid certificate date')
  return t / 1000
}
function commonName(name) {
  for (const group of fields(name)) {
    for (const item of fields(group, 49)) {
      const [id, value] = fields(item)
      if (objectId(id) === CN) return value.tag === 30 ? new TextDecoder('utf-16be').decode(value.body) : dec(value.body)
    }
  }
  return ''
}
function parseCert(raw) {
  const cert = fields(one(raw))
  check(cert.length === 3, 'Malformed X.509 certificate')
  const [tbs, alg, sig] = cert
  const f = fields(tbs)
  if (f[0].tag === 160) f.shift()
  const [serial, innerAlg, issuer, validity, subject, key] = f
  expect(serial, 2)
  expect(issuer, 48)
  const [from, to] = fields(validity)
  check(equal(innerAlg.raw, alg.raw) && expect(sig, 3)[0] === 0, 'Invalid X.509 signature parameters')
  const [type, curve] = fields(fields(key)[0])
  const namedCurve = CURVES.get(objectId(curve))
  check(objectId(type) === EC && namedCurve, 'Unsupported certificate public key')
  const extensions = new Map()
  const container = f.slice(6).find(x => x.tag === 163)
  if (container) {
    for (const ext of fields(one(container.body))) {
      const parts = fields(ext)
      const id = objectId(parts[0])
      check(!extensions.has(id), 'Duplicate X.509 extension')
      extensions.set(id, expect(parts.at(-1), 4))
    }
  }
  const constraints = extensions.get('551d13')
  const bc = constraints ? fields(one(constraints)) : []
  const isCa = bc[0]?.tag === 1 && bc[0].body[0] === 255
  let pathLen = Infinity
  if (bc.at(-1)?.tag === 2) {
    const value = bc.at(-1).body
    check(isCa && value.length && value.length <= 4 && value[0] < 128, 'Invalid CA path length')
    pathLen = value.reduce((n, v) => n * 256 + v, 0)
  }
  const usage = extensions.get('551d0f')
  return { der: raw, tbs: tbs.raw, issuer: issuer.raw, subject: subject.raw, serial: serial.raw,
    subjectCn: commonName(subject), spkiDer: key.raw, namedCurve, isCa, pathLen,
    usage: usage ? one(usage, 3).body[1] : 255, notBefore: timeSec(from), notAfter: timeSec(to),
    signature: sig.body.subarray(1), signatureAlg: algorithm(alg) }
}
async function verifySignature(cert, alg, signature, content) {
  const hash = alg === ECDSA256 ? 'SHA-256' : alg === ECDSA384 ? 'SHA-384' : null
  check(hash, 'Unsupported ECDSA hash')
  const key = await subtle().importKey('spki', cert.spkiDer,
    { name: 'ECDSA', namedCurve: cert.namedCurve }, false, ['verify'])
  const raw = signatureRaw(signature, cert.namedCurve === 'P-256' ? 32 : 48)
  check(await subtle().verify({ name: 'ECDSA', hash }, key, raw, content), 'Invalid ECDSA signature')
}
async function chainOf(raws, nowSec) {
  check(raws.length && raws.length <= 12 && Number.isFinite(nowSec), 'Invalid chain or verification time')
  const pool = raws.map(parseCert)
  const leaves = pool.filter(x => !pool.some(y => y !== x && equal(x.subject, y.issuer)))
  check(leaves.length === 1, 'Ambiguous or disconnected certificate chain')
  const chain = []
  let cert = leaves[0]
  for (;;) {
    check(cert.notBefore <= nowSec && nowSec <= cert.notAfter, 'Certificate expired or not yet valid')
    if (chain.length) check(cert.isCa && (cert.usage & 4) && cert.pathLen >= chain.length - 1, 'Invalid issuing CA')
    else check(cert.usage & 128, 'Certificate cannot sign')
    chain.push(cert)
    pool.splice(pool.indexOf(cert), 1)
    const root = equal(cert.issuer, cert.subject)
    const parents = root ? [cert] : pool.filter(x => equal(x.subject, cert.issuer))
    check(parents.length === 1, 'Missing or ambiguous certificate issuer')
    await verifySignature(parents[0], cert.signatureAlg, cert.signature, cert.tbs)
    if (root) break
    cert = parents[0]
  }
  check(!pool.length, 'Unused certificate in chain')
  return chain
}
export async function parseAndVerifyCertChain(cerPem, { nowSec = currentSec() } = {}) {
  try {
    const certs = await chainOf(certificates(cerPem), nowSec)
    const leaf = certs[0]
    return { valid: true, certs, leafDer: leaf.der, leafSpkiDer: leaf.spkiDer,
      leafFingerprintSha256: hex(await digest(leaf.der)), notBefore: leaf.notBefore,
      notAfter: leaf.notAfter, subjectCn: leaf.subjectCn, errors: [] }
  } catch (error) {
    return { valid: false, certs: [], leafDer: null, leafSpkiDer: null, leafFingerprintSha256: null,
      notBefore: null, notAfter: null, subjectCn: '', errors: [error.message] }
  }
}

// CMS SignedData. The signature covers a DER SET, not the context-specific
// tag that replaces it on the wire (RFC 5652, section 5.4).
async function cms(content, { keyPair, certs }, detached = false) {
  const [leaf] = certs
  const now = new Date().toISOString().slice(2, 19).replace(/[-:T]/g, '') + 'Z'
  const attr = (id, value) => seq(oid(id), set(value))
  const attrs = [
    attr(CONTENT_TYPE, oid(DATA)), attr(SIGNING_TIME, der(23, enc(now))),
    attr(MESSAGE_DIGEST, octets(await digest(content)))
  ]
  if (detached) attrs.push(attr(OWNER_ID, text(DEBUG_OWNER)))
  const signed = set(...attrs)
  const signature = await sign(keyPair, signed)
  signed[0] = 160
  const hash = seq(oid(SHA256))
  const info = seq(integer(1), seq(leaf.issuer, leaf.serial), hash, signed, seq(oid(ECDSA256)), octets(signature))
  const embedded = detached ? empty : der(160, octets(content))
  const chain = der(160, ...certs.map(c => c.der).sort(compare))
  return seq(oid(SIGNED_DATA), der(160, seq(integer(1), set(hash), seq(oid(DATA), embedded), chain, set(info))))
}
async function verifyCms(raw, nowSec, detachedContent) {
  const wrapper = fields(one(raw))
  check(wrapper.length === 2 && objectId(wrapper[0]) === SIGNED_DATA, 'Expected CMS SignedData')
  const data = fields(one(expect(wrapper[1], 160)))
  check(data.length === 5, 'Unexpected CMS SignedData fields')
  const [, algorithms, content, bag, signers] = data
  const encap = fields(content)
  check(objectId(encap[0]) === DATA && encap.length === (detachedContent ? 1 : 2), 'Unexpected CMS content')
  const body = detachedContent || one(expect(encap[1], 160), 4).body
  const certs = await chainOf(fields(bag, 160, 12).map(c => c.raw), nowSec)
  const [leaf] = certs
  const [signer] = fields(signers, 49, 1)
  const si = fields(signer)
  check(si.length === 6 && equal(si[0].raw, integer(1)), 'Unsupported CMS SignerInfo')
  const [, sid, digestAlg, attrs, sigAlg, sig] = si
  const [issuer, serial] = fields(sid, 48, 2)
  check(equal(issuer.raw, leaf.issuer) && equal(serial.raw, leaf.serial), 'CMS signer certificate mismatch')
  const alg = algorithm(digestAlg)
  check(algorithm(fields(algorithms, 49, 1)[0]) === alg && (alg === SHA256 || alg === SHA384) &&
    algorithm(sigAlg) === (alg === SHA256 ? ECDSA256 : ECDSA384), 'Unsupported CMS algorithms')
  const attributes = fields(attrs, 160)
  const values = new Map()
  for (const item of attributes) {
    const [type, members] = fields(item, 48, 2)
    const id = objectId(type)
    check(!values.has(id), 'Duplicate CMS attribute')
    values.set(id, fields(members, 49, 1)[0])
  }
  const signed = set(...attributes.map(a => a.raw))
  check(equal(one(signed, 49).body, attrs.body), 'Noncanonical CMS signed attributes')
  check(objectId(values.get(CONTENT_TYPE)) === DATA, 'Invalid CMS content type')
  const actual = await digest(body, alg === SHA256 ? 'SHA-256' : 'SHA-384')
  check(equal(expect(values.get(MESSAGE_DIGEST), 4), actual), 'CMS message digest mismatch')
  if (detachedContent) check(dec(expect(values.get(OWNER_ID), 12)) === DEBUG_OWNER, 'Invalid code owner')
  await verifySignature(leaf, algorithm(sigAlg), expect(sig, 4), signed)
  return { body, certs }
}

function stringList(v) {
  return Array.isArray(v) && v.every(x => typeof x === 'string' && x.length)
}
export async function parseAndVerifyProfile(p7bBytes, {
  expectedBundleName, expectedUdid, expectedLeafCertDer, requiredAcls = [], nowSec = currentSec()
} = {}) {
  const errors = []
  const result = { valid: false, payload: null, bundleName: '', appIdentifier: '', deviceIds: [], allowedAcls: [],
    notBefore: null, notAfter: null, errors }
  try {
    const raw = bytes(p7bBytes)
    check(raw.length <= 4 * MIB, 'Profile exceeds size limit')
    const { body } = await verifyCms(raw, nowSec)
    let payload
    try { payload = JSON.parse(dec(body)) } catch { throw new Error('Invalid profile JSON') }
    const bundle = payload?.['bundle-info']
    const bundleName = bundle?.['bundle-name']
    const appIdentifier = typeof bundle?.['app-identifier'] === 'string' ? bundle['app-identifier'].trim() : ''
    const deviceIds = payload?.['debug-info']?.['device-ids']
    const allowedAcls = payload?.acls?.['allowed-acls'] ?? []
    const notBefore = payload?.validity?.['not-before']
    const notAfter = payload?.validity?.['not-after']
    check(typeof bundleName === 'string' && bundleName && stringList(deviceIds) && stringList(allowedAcls) &&
      Number.isSafeInteger(notBefore) && Number.isSafeInteger(notAfter), 'Malformed profile fields')
    Object.assign(result, { payload, bundleName, appIdentifier, deviceIds, allowedAcls, notBefore, notAfter })
    if (payload.type !== 'debug') errors.push('Expected debug profile')
    if (expectedBundleName !== undefined && expectedBundleName !== bundleName) errors.push('Bundle name mismatch')
    if (!(notBefore <= nowSec && nowSec < notAfter)) errors.push('Profile expired or not yet valid')
    if (expectedUdid !== undefined && !deviceIds.some(id => id.toLowerCase() === expectedUdid.toLowerCase())) {
      errors.push('Device UDID not in profile')
    }
    check(stringList(requiredAcls), 'Invalid ACL requirements')
    if (requiredAcls.some(x => !allowedAcls.includes(x))) errors.push('Missing required ACL')
    if (expectedLeafCertDer !== undefined) {
      const list = certificates(bundle['development-certificate'])
      if (list.length !== 1 || !equal(list[0], bytes(expectedLeafCertDer))) errors.push('Development certificate mismatch')
    }
    result.valid = errors.length === 0
  } catch (error) { errors.push(error.message) }
  return result
}

// WebCrypto has no incremental digest interface. For the two whole-file
// checksums, keep one chunk and a 64-word SHA-256 schedule on the JS side.
// All signatures, CMS digests, tree and chunk hashes use SubtleCrypto.
const K = new Uint32Array([
  0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
  0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
  0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
  0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
  0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
  0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
  0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
])
const rotate = (x, n) => (x >>> n) | (x << (32 - n))
function shaBlocks(state, w, b) {
  const view = dv(b)
  for (let offset = 0; offset < b.length; offset += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(offset + i * 4)
    for (let i = 16; i < 64; i++) {
      const x = w[i - 15], y = w[i - 2]
      w[i] = w[i - 16] + (rotate(x, 7) ^ rotate(x, 18) ^ (x >>> 3)) + w[i - 7] +
        (rotate(y, 17) ^ rotate(y, 19) ^ (y >>> 10))
    }
    let a = state[0], b0 = state[1], c = state[2], d = state[3]
    let e = state[4], f = state[5], g = state[6], h = state[7]
    for (let i = 0; i < 64; i++) {
      const t1 = h + (rotate(e, 6) ^ rotate(e, 11) ^ rotate(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i]
      const t2 = (rotate(a, 2) ^ rotate(a, 13) ^ rotate(a, 22)) + ((a & b0) ^ (a & c) ^ (b0 & c))
      h = g; g = f; f = e; e = (d + t1) | 0
      d = c; c = b0; b0 = a; a = (t1 + t2) | 0
    }
    state[0] += a; state[1] += b0; state[2] += c; state[3] += d
    state[4] += e; state[5] += f; state[6] += g; state[7] += h
  }
}
async function fileHash(file) {
  const state = new Uint32Array([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
    0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19])
  const w = new Uint32Array(64)
  const whole = file.size - file.size % 64
  for await (const chunk of chunks(file, 0, whole, MIB)) shaBlocks(state, w, chunk)
  const tail = new U8(file.size - whole < 56 ? 64 : 128)
  tail.set(await read(file, whole, file.size - whole))
  tail[file.size - whole] = 128
  dv(tail).setBigUint64(tail.length - 8, BigInt(file.size) * 8n)
  shaBlocks(state, w, tail)
  return Array.from(state, v => v.toString(16).padStart(8, '0')).join('')
}

function source(input) {
  if (input instanceof Blob) return input
  check(input instanceof U8 || input instanceof ArrayBuffer, 'Expected a Blob, File, Uint8Array or ArrayBuffer')
  const data = bytes(input)
  return { size: data.length, slice: (start, end) => data.subarray(start, end) }
}
async function read(file, offset, length) {
  check(Number.isSafeInteger(offset) && Number.isSafeInteger(length) && offset >= 0 &&
    length >= 0 && offset <= file.size - length, 'Range outside file')
  const slice = file.slice(offset, offset + length)
  return slice instanceof U8 ? slice : new U8(await slice.arrayBuffer())
}
// A BYOB read transfers the backing buffer to the returned view. Re-use it
// across reads, including partial reads on engines without the min option.
// Consumers finish using each chunk before advancing this iterator.
async function* chunks(file, start, length, capacity) {
  if (!length) return
  let reader
  if (file instanceof Blob && length > capacity) {
    const stream = file.slice(start, start + length).stream()
    try { reader = stream.getReader({ mode: 'byob' }) } catch { /* Non-byte stream */ }
  }
  if (!reader) {
    // Older ArkWeb/Chromium Blob streams are not byte streams. Release each
    // temporary ArrayBuffer immediately by transferring it to a closed port.
    // Never detach a caller-owned view or a subarray of the original input.
    const discard = file instanceof Blob && length > capacity && typeof MessageChannel === 'function'
      ? new MessageChannel() : null
    discard?.port2.close()
    try {
      for (let i = 0; i < length; i += capacity) {
        const chunk = await read(file, start + i, Math.min(length - i, capacity))
        try { yield chunk } finally { discard?.port1.postMessage(null, [chunk.buffer]) }
      }
    } finally { discard?.port1.close() }
    return
  }
  let buffer = new U8(capacity)
  try {
    for (let i = 0; i < length; i += capacity) {
      const size = Math.min(length - i, capacity)
      let filled = 0
      while (filled < size) {
        const { done, value } = await reader.read(buffer.subarray(filled, size), { min: size - filled })
        check(!done && value.byteLength, 'Unexpected end of Blob')
        buffer = new U8(value.buffer)
        filled += value.byteLength
      }
      yield buffer.subarray(0, size)
    }
  } finally {
    await reader.cancel().catch(() => {})
    reader.releaseLock()
  }
}
const crcTable = Uint32Array.from({ length: 256 }, (_, n) => {
  for (let i = 0; i < 8; i++) n = (n >>> 1) ^ (n & 1 ? 0xedb88320 : 0)
  return n
})
function crc32(data) {
  let crc = -1
  for (let i = 0; i < data.length; i++) crc = crcTable[(crc ^ data[i]) & 255] ^ (crc >>> 8)
  return (~crc) >>> 0
}

// RFC 1951 fallback for Web Streams implementations without deflate-raw.
function inflateRaw(data, size) {
  let bit = 0, position = 0
  const out = new U8(size)
  function take(n) {
    check(bit + n <= data.length * 8, 'Truncated DEFLATE stream')
    const i = bit >>> 3
    const value = ((data[i] | data[i + 1] << 8 | data[i + 2] << 16) >>> (bit & 7)) & ((1 << n) - 1)
    bit += n
    return value
  }
  function tree(lengths) {
    const counts = new Uint16Array(16), next = new Uint16Array(16)
    const symbols = new Map()
    for (const len of lengths) if (len) counts[len]++
    for (let len = 1; len <= 15; len++) {
      next[len] = (next[len - 1] + counts[len - 1]) * 2
      check(next[len] + counts[len] <= (1 << len), 'Oversubscribed Huffman tree')
    }
    lengths.forEach((len, i) => { if (len) symbols.set((1 << len) + next[len]++, i) })
    return () => {
      let code = 1
      for (let len = 1; len <= 15; len++) {
        code = code * 2 + take(1)
        if (symbols.has(code)) return symbols.get(code)
      }
      throw new Error('Invalid Huffman code')
    }
  }
  let last
  do {
    last = take(1)
    const type = take(2)
    check(type !== 3, 'Reserved DEFLATE block type')
    if (type === 0) {
      bit = aligned(bit, 8)
      const count = take(16)
      check((count ^ take(16)) === 65535 && position + count <= size, 'Invalid stored DEFLATE block')
      for (let i = 0; i < count; i++) out[position++] = take(8)
      continue
    }
    let literal, distance
    if (type === 1) {
      literal = tree(Array.from({ length: 288 }, (_, i) => i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8))
      distance = tree(Array(32).fill(5))
    } else {
      const nl = 257 + take(5), nd = 1 + take(5), nc = 4 + take(4)
      const order = [16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15]
      const codes = Array(19).fill(0)
      for (let i = 0; i < nc; i++) codes[order[i]] = take(3)
      const symbol = tree(codes), lengths = []
      while (lengths.length < nl + nd) {
        const v = symbol()
        if (v < 16) lengths.push(v)
        else {
          check(v !== 16 || lengths.length, 'Invalid DEFLATE repeat')
          const count = v === 16 ? 3 + take(2) : v === 17 ? 3 + take(3) : 11 + take(7)
          lengths.push(...Array(count).fill(v === 16 ? lengths.at(-1) : 0))
        }
      }
      check(nl <= 286 && lengths.length === nl + nd && lengths[256], 'Invalid DEFLATE alphabet')
      literal = tree(lengths.slice(0, nl))
      distance = tree(lengths.slice(nl))
    }
    for (;;) {
      const v = literal()
      if (v === 256) break
      check(position < size && v <= 285, 'Invalid DEFLATE length')
      if (v < 256) { out[position++] = v; continue }
      const k = v - 257, extra = (k >> 2) - 1
      const len = k < 8 ? k + 3 : k === 28 ? 258 : 3 + ((4 + (k & 3)) << extra) + take(extra)
      const d = distance(), shift = (d >> 1) - 1
      const back = d < 4 ? d + 1 : 1 + ((2 + (d & 1)) << shift) + take(shift)
      check(d < 30 && back <= position && position + len <= size, 'Invalid DEFLATE distance')
      for (let i = 0; i < len; i++) { out[position] = out[position - back]; position++ }
    }
  } while (!last)
  check(position === size && Math.ceil(bit / 8) === data.length, 'DEFLATE size mismatch')
  return out
}
async function inflate(file, entry) {
  let stream
  try { stream = new DecompressionStream('deflate-raw') } catch { /* Older runtimes */ }
  const { dataOffset, compressed, size } = entry
  if (!stream) return inflateRaw(await read(file, dataOffset, compressed), size)
  const block = file.slice(dataOffset, dataOffset + compressed)
  const reader = (block instanceof Blob ? block : new Blob([block])).stream().pipeThrough(stream).getReader()
  const out = new U8(size)
  let offset = 0
  try {
    for (;;) {
      const { done, value } = await reader.read()
      if (done) break
      check(offset + value.length <= size, 'Inflated data exceeds declared size')
      out.set(value, offset)
      offset += value.length
    }
  } finally { await reader.cancel().catch(() => {}) }
  check(offset === size, 'Inflated size mismatch')
  return out
}

const HAP_MAGIC_V3 = enc('<hap sign block>')
const HAP_MAGIC_V2 = enc('HAP Sig Block 42')
const PROP = 0x20000003, PROFILE = 0x20000002, SIGNATURE = 0x20000000, CODE = 0x30000001
const ZIP_MAX = 0xffffffff
function zip64Fields(extra, values) {
  let p = 0
  while (p + 4 <= extra.length) {
    const id = u16(extra, p), length = u16(extra, p + 2)
    const end = p + 4 + length
    check(end <= extra.length, 'Truncated ZIP extra field')
    if (id === 1) {
      let q = p + 4
      for (const name of Object.keys(values)) {
        if (values[name] !== ZIP_MAX) continue
        check(q + 8 <= end, 'Missing ZIP64 value')
        values[name] = u64(extra, q)
        q += 8
      }
      return join(extra.subarray(0, p), extra.subarray(end))
    }
    p = end
  }
  throw new Error('Missing ZIP64 extra field')
}
async function directory(file) {
  const length = Math.min(65557, file.size)
  const tail = await read(file, file.size - length, length)
  let i = length - 22
  for (; i >= 0; i--) {
    if (tail[i] === 80 && u32(tail, i) === 0x06054b50 && i + 22 + u16(tail, i + 20) === length) break
  }
  check(i >= 0, 'Invalid or incomplete ZIP. Download the complete .hap file again.')
  const end = tail.slice(i)
  const eocdOffset = file.size - end.length
  check(!u32(end, 4) && u16(end, 8) === u16(end, 10), 'Multi-disk ZIP unsupported')
  let count = u16(end, 10), size = u32(end, 12), offset = u32(end, 16), boundary = eocdOffset
  const locator = eocdOffset >= 20 ? await read(file, eocdOffset - 20, 20) : empty
  const zip64 = locator.length && u32(locator, 0) === 0x07064b50
  if (zip64) {
    check(u32(locator, 4) === 0 && u32(locator, 16) === 1, 'Multi-disk ZIP64 unsupported')
    boundary = u64(locator, 8)
    check(boundary <= eocdOffset - 20 - 56, 'Invalid ZIP64 directory offset')
    const record = await read(file, boundary, 56)
    check(u32(record, 0) === 0x06064b50 && u64(record, 4) >= 44 &&
      boundary + 12 + u64(record, 4) === eocdOffset - 20 && !u64(record, 16) &&
      u64(record, 24) === u64(record, 32), 'Invalid ZIP64 EOCD')
    count = u64(record, 32)
    size = u64(record, 40)
    offset = u64(record, 48)
  }
  check(offset + size === boundary && count > 0 && count <= 65535 && count * 46 <= size &&
    size <= 32 * MIB, 'Invalid or oversized ZIP directory')
  return { end, offset, cd: await read(file, offset, size), count, zip64 }
}
// Only the gap after the last complete local record can contain a signature.
// Check its envelope without loading potentially large old certificates or
// trees. Structural presence says nothing about the old signer's identity.
async function readSigningBlock(file, start, offset) {
  const size = offset - start
  if (!size) return null
  const invalid = 'Invalid HAP signing block. Download the complete .hap file again.'
  check(size >= 32 && size <= 0x7ffffff7, invalid)
  const footer = await read(file, offset - 32, 32)
  const count = u32(footer, 0), magic = footer.subarray(12, 28), version = u32(footer, 28)
  check((version === 3 && equal(magic, HAP_MAGIC_V3)) || (version === 2 && equal(magic, HAP_MAGIC_V2)), invalid)
  check(dv(footer).getBigUint64(4, true) === BigInt(size) && count > 0 && count <= 1024 &&
    count * 12 <= size - 32, invalid)
  const table = await read(file, start, count * 12)
  const parts = new Map()
  let cursor = table.length
  for (let p = 0; p < table.length; p += 12) {
    const type = u32(table, p), length = u32(table, p + 4)
    check(!parts.has(type) && length && u32(table, p + 8) === cursor && cursor + length <= size - 32, invalid)
    parts.set(type, { offset: cursor, length })
    cursor += length
  }
  check(cursor === size - 32 && parts.has(SIGNATURE), invalid)
  return { start, size, version, parts }
}
async function parseZip(file) {
  const dir = await directory(file)
  const { cd, offset, count } = dir
  const entries = [], names = new Set()
  let p = 0
  for (let n = 0; n < count; n++) {
    check(p + 46 <= cd.length && u32(cd, p) === 0x02014b50, 'Invalid central directory entry')
    const header = cd.subarray(p, p + 46)
    const nl = u16(header, 28), xl = u16(header, 30), cl = u16(header, 32)
    const flags = u16(header, 8), method = u16(header, 10)
    check(!(flags & 0x2041), 'Encrypted ZIP. Select an unencrypted .hap file.')
    check(!(flags & ~0x80e) && u16(header, 34) === 0, 'Unsupported ZIP flags or multi-disk archive')
    check(method === 0 || method === 8, 'Unsupported ZIP compression. Use STORE or DEFLATE.')
    p += 46
    check(nl && p + nl + xl + cl <= cd.length, 'Truncated ZIP entry')
    const nameBytes = cd.subarray(p, p + nl)
    let name
    try { name = dec(nameBytes) } catch { throw new Error('Invalid ZIP entry name. Use UTF-8 file names.') }
    check(!names.has(name) && !/[\\\x00]/.test(name) && !name.startsWith('/') &&
      !name.split('/').some(x => x === '..' || x === '.'), 'Duplicate or unsafe ZIP path')
    names.add(name)
    p += nl
    let extra = cd.subarray(p, p + xl)
    p += xl
    const comment = cd.subarray(p, p + cl)
    p += cl
    const sizes = { size: u32(header, 24), compressed: u32(header, 20), offset: u32(header, 42) }
    const wide = sizes.size === ZIP_MAX || sizes.compressed === ZIP_MAX
    if (wide || sizes.offset === ZIP_MAX) extra = zip64Fields(extra, sizes)
    check(method || sizes.compressed === sizes.size, 'Stored entry size mismatch')
    entries.push({ ...sizes, wide, name, nameBytes, flags, method, crc: u32(header, 16), header, extra, comment })
  }
  check(p === cd.length, 'Trailing ZIP directory data')
  const ordered = entries.slice().sort((a, b) => a.offset - b.offset)
  for (let i = 0; i < ordered.length; i++) {
    const e = ordered[i], next = ordered[i + 1]?.offset ?? offset
    check(e.offset + 30 <= next && next <= offset, 'Invalid ZIP entry offset or overlapping headers')
    const local = await read(file, e.offset, 30)
    check(!(u16(local, 6) & 0x2041), 'Encrypted ZIP. Select an unencrypted .hap file.')
    check(u32(local, 0) === 0x04034b50 && u16(local, 6) === e.flags && u16(local, 8) === e.method &&
      u16(local, 26) === e.nameBytes.length, 'Local ZIP header mismatch')
    check(e.offset + 30 + e.nameBytes.length + u16(local, 28) + e.compressed <= next,
      'Truncated or overlapping ZIP entry')
    const data = await read(file, e.offset + 30, e.nameBytes.length + u16(local, 28))
    check(equal(data.subarray(0, e.nameBytes.length), e.nameBytes), 'Local ZIP name mismatch')
    e.dataOffset = e.offset + 30 + data.length
    e.local = local
    e.localExtra = data.subarray(e.nameBytes.length)
    const sizes = { size: u32(local, 22), compressed: u32(local, 18) }
    const wide = sizes.size === ZIP_MAX || sizes.compressed === ZIP_MAX
    if (wide) e.localExtra = zip64Fields(e.localExtra, sizes)
    let end = e.dataOffset + e.compressed
    if (e.flags & 8) {
      const is64 = wide || e.wide
      const descriptor = await read(file, end, is64 ? 24 : 16)
      const start = u32(descriptor, 0) === 0x08074b50 ? 4 : 0
      const number = is64 ? u64 : u32
      check(u32(descriptor, start) === e.crc && number(descriptor, start + 4) === e.compressed &&
        number(descriptor, start + (is64 ? 12 : 8)) === e.size, 'ZIP descriptor mismatch')
      end += start + (is64 ? 20 : 12)
    } else {
      check(u32(local, 14) === e.crc && sizes.size === e.size && sizes.compressed === e.compressed,
        'Local ZIP size or CRC mismatch')
    }
    check(end <= next, 'Overlapping ZIP entries')
    e.end = end
  }
  return { ...dir, entries, signing: await readSigningBlock(file, ordered.at(-1).end, offset) }
}
async function entryData(file, e, limit) {
  check(e.size <= limit && e.compressed <= limit, 'ZIP entry exceeds size limit')
  const data = e.method ? await inflate(file, e) : await read(file, e.dataOffset, e.size)
  check(crc32(data) === e.crc, 'ZIP entry CRC mismatch')
  return data
}

// Permissions accepted by the debug profile ACL enrollment endpoint (DevEco 6.1 and 5.x).
const ACLS = new Set([
  'READ_WRITE_DESKTOP_DIRECTORY', 'kernel.ALLOW_WRITABLE_CODE_MEMORY', 'READ_WRITE_DOCUMENTS_DIRECTORY',
  'CUSTOM_SANDBOX', 'READ_PASTEBOARD', 'READ_WRITE_USER_FILE', 'ALLOW_EXTERNAL_NATIVE_CODE',
  'READ_WRITE_DOWNLOAD_DIRECTORY', 'READ_CONTACTS', 'WRITE_CONTACTS', 'READ_AUDIO', 'WRITE_AUDIO',
  'READ_IMAGEVIDEO', 'WRITE_IMAGEVIDEO', 'ACCESS_DDK_USB', 'ACCESS_DDK_HID', 'SYSTEM_FLOAT_WINDOW',
  'FILE_ACCESS_PERSIST', 'INPUT_MONITORING', 'INTERCEPT_INPUT_EVENT', 'SHORT_TERM_WRITE_IMAGEVIDEO'
].map(x => 'ohos.permission.' + x))
async function metadata(file, entries) {
  async function json(name) {
    const e = entries.find(entry => entry.name === name)
    if (!e) return {}
    let value
    try {
      value = JSON.parse(dec(await entryData(file, e, 4 * MIB)))
    } catch (error) {
      throw new Error('Invalid ' + name + '. Check the ZIP data and JSON format (4 MiB limit).', { cause: error })
    }
    check(value && typeof value === 'object' && !Array.isArray(value), 'Invalid ' + name + ' object')
    return value
  }
  const stage = entries.some(e => e.name === 'module.json')
  const fa = !stage && entries.some(e => e.name === 'config.json')
  check(!entries.some(e => /\.hap$/i.test(e.name) && (!e.name.includes('/') || !(stage || fa))),
    'This .app bundle contains HAPs. Extract and select a single .hap file.')
  const hnpError = 'HNP packages require native signing. Use the HarmonyOS SDK to sign this HAP.'
  check(!entries.some(e => /^(?:hnp\/.*|[^/]+)\.hnp$/i.test(e.name) ||
    (!(stage || fa) && e.name === 'hnp.json')), hnpError)
  check(stage || fa, 'Missing module.json or config.json. Select a HarmonyOS .hap file.')
  const manifest = stage ? 'module.json' : 'config.json'
  const { app, module } = await json(manifest)
  const { summary } = await json('pack.info')
  const bundleName = app?.bundleName ?? summary?.app?.bundleName
  const moduleName = (fa ? module?.distro?.moduleName : undefined) ?? module?.name ??
    summary?.modules?.[0]?.distro?.moduleName
  check(module && typeof module === 'object' && !Array.isArray(module) &&
    typeof bundleName === 'string' && bundleName.trim() && typeof moduleName === 'string' && moduleName.trim(),
    'Missing bundle or module name in ' + manifest)
  check(!summary?.app?.bundleName || summary.app.bundleName === bundleName,
    'Bundle names in ' + manifest + ' and pack.info do not match')
  check(module.hnpPackages === undefined || (Array.isArray(module.hnpPackages) && !module.hnpPackages.length), hnpError)
  check(app?.bundleType !== 'appPlugin', 'App plugins require plugin signing with the HarmonyOS SDK.')
  const permissions = (fa ? module.reqPermissions : undefined) ?? module.requestPermissions ?? []
  check(Array.isArray(permissions), 'Invalid permissions array in ' + manifest)
  const requestPermissions = [...new Set(permissions.map(x => typeof x === 'string' ? x : x?.name))]
  check(stringList(requestPermissions) && requestPermissions.every(x => x.trim() === x),
    'Invalid permission name in ' + manifest)
  const abiList = [...new Set(entries.map(e => /^libs\/([^/]+)\/.+\.so$/.exec(e.name)?.[1]).filter(Boolean))].sort()
  return { bundleName, moduleName, versionName: app?.versionName ?? app?.version?.name ?? summary?.app?.version?.name,
    versionCode: app?.versionCode ?? app?.version?.code ?? summary?.app?.version?.code, abiList, requestPermissions,
    requiredAcls: requestPermissions.filter(x => ACLS.has(x)) }
}
export async function inspectUnsignedHap(hapInput) {
  const file = source(hapInput)
  const { entries, signing } = await parseZip(file)
  return { ...await metadata(file, entries), sha256Hex: await fileHash(file), size: file.size,
    wasPreviouslySigned: signing !== null }
}

const native = e => !e.name.endsWith('/') && (e.name.startsWith('libs/') || e.name.endsWith('.an'))
const runnable = e => !e.method && (e.name.endsWith('.abc') || e.name.endsWith('.an') || e.name.startsWith('libs/'))
const rank = e => e.method ? 2 : runnable(e) ? 0 : 1

async function markPages(file, e, map) {
  function mark(start, size, mask) {
    check(start <= e.size && size <= e.size - start, 'ELF segment outside entry')
    const first = Math.floor((e.outputData + start) / PAGE)
    const end = Math.ceil((e.outputData + start + size) / PAGE)
    for (let i = first; i < end; i++) map[i >> 1] |= mask << ((i & 1) * 4)
  }
  if (e.name.endsWith('.abc')) { mark(0, e.size, 2); return true }
  const h = await read(file, e.dataOffset, Math.min(64, e.size))
  if (h.length < 4 || u32(h, 0) !== 0x464c457f) return false
  const wide = h[4] === 2
  check((wide || h[4] === 1) && h[5] === 1 && h.length >= (wide ? 64 : 52), 'Unsupported ELF header')
  const integerAt = wide ? u64 : u32
  const offset = integerAt(h, wide ? 32 : 28)
  const stride = u16(h, wide ? 54 : 42), count = u16(h, wide ? 56 : 44)
  check(!count || (stride >= (wide ? 56 : 32) && stride * count <= MIB &&
    offset + stride * count <= e.size), 'Invalid ELF program header table')
  if (!count) return false
  const table = await read(file, e.dataOffset + offset, stride * count)
  let found = false
  for (let p = 0; p < table.length; p += stride) {
    if (!(u32(table, p + (wide ? 4 : 24)) & 1)) continue
    mark(integerAt(table, p + (wide ? 8 : 4)), integerAt(table, p + (wide ? 32 : 16)), 1)
    found = true
  }
  return found
}
function bitmapEntry(map) {
  const name = '.pages.info', nameBytes = enc(name)
  const local = new U8(30), header = new U8(46)
  put32(local, 0, 0x04034b50)
  put16(local, 4, 10)
  put16(local, 6, 0x800)
  const t = new Date()
  put16(local, 10, t.getHours() << 11 | t.getMinutes() << 5 | t.getSeconds() >> 1)
  put16(local, 12, (t.getFullYear() - 1980) << 9 | (t.getMonth() + 1) << 5 | t.getDate())
  put16(local, 26, nameBytes.length)
  put32(header, 0, 0x02014b50)
  put16(header, 4, 10)
  header.set(local.subarray(4), 6)
  return { name, nameBytes, local, header, crc: crc32(map), method: 0, flags: 0x800, size: map.length,
    compressed: map.length, localExtra: empty, extra: empty, comment: empty, map }
}
function position(e, offset, unit) {
  const minExtra = Math.max(e.localExtra.length, e.extra.length)
  const start = offset + 30 + e.nameBytes.length
  e.outputOffset = offset
  e.outputData = aligned(start + minExtra, unit)
  e.padding = e.outputData - start
  check(e.padding <= 65535 && e.outputData + e.compressed < ZIP_MAX && e.size < ZIP_MAX,
    'HAP v3 ZIP32 output limit exceeded')
  return e.outputData + e.compressed
}
function headers(e) {
  const local = e.local.slice(), central = e.header.slice()
  // Inline descriptor values so the rewritten file has no ambiguous trailing record.
  put16(local, 6, e.flags & ~8)
  put32(local, 14, e.crc)
  put32(local, 18, e.compressed)
  put32(local, 22, e.size)
  put16(local, 28, e.padding)
  central.set(local.subarray(4), 6)
  put32(central, 42, e.outputOffset)
  return [
    join(local, e.nameBytes, e.localExtra, new U8(e.padding - e.localExtra.length)),
    join(central, e.nameBytes, e.extra, new U8(e.padding - e.extra.length), e.comment)
  ]
}
async function layout(file, zip) {
  // A prior bitmap describes absolute positions in the old file. Discard it
  // and any all-zero SDK alignment padding before calculating new positions.
  const entries = zip.entries.filter(e => e.name !== '.pages.info')
  if (zip.signing) {
    for (const e of entries) {
      if (!e.extra.some(Boolean)) e.extra = empty
      if (!e.localExtra.some(Boolean)) e.localExtra = empty
    }
  }
  entries.sort((a, b) => rank(a) - rank(b) || compareStrings(a.name, b.name))
  const first = entries.findIndex(e => !runnable(e))
  check(first >= 0, 'HAP must contain a manifest')
  let offset = 0
  for (let i = 0; i < first; i++) offset = position(entries[i], offset, PAGE)
  let pageInfo = null
  if (first) {
    // The SDK creates a Java BitSet using the first resource offset before
    // inserting the map. Its serialized capacity is rounded up to 64 bits.
    position(entries[first], offset, PAGE)
    const map = new U8(aligned(entries[first].outputData / PAGE * 4, 64) / 8)
    let hasMap = false
    for (let i = 0; i < first; i++) if (await markPages(file, entries[i], map)) hasMap = true
    if (hasMap) {
      const entry = bitmapEntry(map)
      offset = position(entry, offset, PAGE)
      entries.splice(first, 0, entry)
      pageInfo = { offset: entry.outputData, bits: entry.outputData / PAGE * 4 }
      check(pageInfo.bits <= map.length * 8, 'Bitmap capacity exceeded')
    }
  }
  const resource = pageInfo ? first + 1 : first
  for (let i = resource; i < entries.length; i++) {
    offset = position(entries[i], offset, i === resource ? PAGE : entries[i].method ? 1 : 4)
  }
  // DEFLATE entries (including .abc) are resources. With no stored runnable
  // prefix the SDK signs zero code bytes, excluding even the first ZIP header.
  const dataSize = first ? entries[resource].outputData : 0
  const parts = [], directoryParts = []
  let cdSize = 0
  for (const e of entries) {
    const [local, central] = headers(e)
    parts.push(local, e.map ?? file.slice(e.dataOffset, e.dataOffset + e.compressed))
    cdSize += central.length
    check(cdSize <= 32 * MIB, 'Rewritten ZIP directory too large')
    directoryParts.push(central)
  }
  check(entries.length < 65535, 'Too many HAP entries')
  const content = new Blob(parts)
  check(offset === content.size, 'ZIP layout mismatch')
  const cd = join(...directoryParts)
  const end = zip.end.slice()
  put16(end, 8, entries.length)
  put16(end, 10, entries.length)
  put32(end, 12, cd.length)
  put32(end, 16, offset)
  return { content, cd, end, dataSize, pageInfo, libs: entries.filter(native) }
}
function compareStrings(a, b) { return a < b ? -1 : a > b ? 1 : 0 }

// fs-verity uses SHA-256 on zero-padded 4 KiB blocks. Tree levels are
// serialized root first, excluding the root digest itself.
async function pageHashes(file, offset, size) {
  const leaves = new U8(Math.ceil(size / PAGE) * 32)
  const batchSize = 128 * PAGE
  let next = 0
  for await (const data of chunks(file, offset, size, batchSize)) {
    const pending = []
    for (let p = 0; p < data.length; p += PAGE) {
      let page = data.subarray(p, p + PAGE)
      if (page.length < PAGE) page = join(page, new U8(PAGE - page.length))
      pending.push(digest(page))
    }
    const hashes = await Promise.all(pending)
    for (const hash of hashes) { leaves.set(hash, next); next += 32 }
  }
  return leaves
}
async function merkle(leaves) {
  if (!leaves.length) return { root: new U8(32), tree: empty }
  const levels = []
  let hashes = leaves
  while (hashes.length > 32) {
    const level = new U8(aligned(hashes.length, PAGE))
    level.set(hashes)
    levels.unshift(level)
    hashes = await pageHashes(source(level), 0, level.length)
  }
  return { root: hashes, tree: join(...levels) }
}
async function fsDigest(root, size, treeOffset, pageInfo) {
  const descriptor = new U8(256)
  descriptor.set([1, 1, 12])
  put64(descriptor, 8, size)
  descriptor.set(root, 16)
  put32(descriptor, 112, (treeOffset ? 1 : 0) | (pageInfo ? 4 << 1 : 0))
  put64(descriptor, 120, treeOffset)
  if (pageInfo) {
    put32(descriptor, 116, pageInfo.bits)
    put64(descriptor, 128, pageInfo.offset)
    descriptor[255] = 2
  }
  return join(enc('FSVerity'), U8.of(1, 0, 32, 0), await digest(descriptor))
}
async function signInfo(keys, size, { root, tree }, treeOffset = 0, pageInfo = null) {
  const signature = await cms(await fsDigest(root, size, treeOffset), keys, true)
  const extensions = []
  if (treeOffset) {
    const ext = new U8(88)
    ext.set(words(1, 80))
    put64(ext, 8, tree.length)
    put64(ext, 16, treeOffset)
    ext.set(root, 24)
    extensions.push(ext)
  }
  if (pageInfo) {
    const v2 = await cms(await fsDigest(root, size, treeOffset, pageInfo), keys, true)
    const ext = new U8(32 + aligned(v2.length, 4))
    ext.set(words(2, ext.length - 8))
    put64(ext, 8, pageInfo.offset)
    put64(ext, 16, pageInfo.bits)
    ext[24] = 4
    put32(ext, 28, v2.length)
    ext.set(v2, 32)
    extensions.push(ext)
  }
  const header = new U8(60 + aligned(signature.length, 4))
  header.set(words(0, signature.length, treeOffset ? 1 : 0))
  put64(header, 12, size)
  put32(header, 52, extensions.length)
  put32(header, 56, header.length)
  header.set(signature, 60)
  return join(header, ...extensions)
}
async function nativeSegment(zip, leaves, keys, stats) {
  const { libs, content } = zip
  // NativeLibInfoSegment is mandatory even when the native flag is clear.
  if (!libs.length) return words(0x0ed2e720, 12, 0)
  const names = libs.map(e => e.nameBytes)
  let namePos = 12 + 16 * libs.length
  let infoPos = aligned(namePos + names.reduce((s, n) => s + n.length, 0), 4)
  const header = new U8(infoPos), infos = []
  header.set(words(0x0ed2e720, 0, libs.length))
  for (const [i, e] of libs.entries()) {
    let hashes
    if (e.method) {
      const raw = await entryData(content, { ...e, dataOffset: e.outputData }, 128 * MIB)
      hashes = await pageHashes(source(raw), 0, raw.length)
    } else {
      // A partial last page is followed by a ZIP header in the HAP and
      // zeroes in the standalone library, so only whole pages can be reused.
      const first = e.outputData / PAGE * 32
      const full = Math.floor(e.size / PAGE)
      stats.reusedLeafHashes += full
      const tail = await pageHashes(content, e.outputData + full * PAGE, e.size % PAGE)
      hashes = join(leaves.subarray(first, first + full * 32), tail)
    }
    const info = await signInfo(keys, e.size, await merkle(hashes))
    header.set(words(namePos, names[i].length, infoPos, info.length), 12 + i * 16)
    header.set(names[i], namePos)
    namePos += names[i].length
    infoPos += info.length
    infos.push(info)
  }
  put32(header, 4, infoPos)
  return join(header, ...infos)
}
const CODE_MAGIC = words(0x5389fccd, 0xe046c8c6)
async function codeProperty(zip, keys, stats) {
  const codeOffset = zip.content.size + 3 * 12 + 12
  const treeOffset = aligned(codeOffset + 68, PAGE)
  const leaves = await pageHashes(zip.content, 0, zip.dataSize)
  const result = await merkle(leaves)
  stats.treeBytes = result.tree.length
  const fs = new U8(64)
  fs.set(words(0x1e3831ab, 0x0c0101))
  const hap = join(words(0xc1b5cc66), await signInfo(keys, zip.dataSize, result, treeOffset, zip.pageInfo))
  const libs = await nativeSegment(zip, leaves, keys, stats)
  const header = new U8(treeOffset - codeOffset)
  const fsPos = header.length + result.tree.length, hapPos = fsPos + fs.length, libsPos = hapPos + hap.length
  const size = libsPos + libs.length
  header.set(CODE_MAGIC)
  header.set(words(1, size, 3, zip.libs.length ? 3 : 1, 0, 0,
    1, fsPos, fs.length, 2, hapPos, hap.length, 3, libsPos, libs.length), 8)
  return join(words(CODE, size, codeOffset), header, result.tree, fs, hap, libs)
}

async function masterDigest(content, cd, end, property, profile) {
  const hashes = []
  const scratch = new U8(MIB + 5)
  scratch[0] = 0xa5
  for (const part of [content, source(cd), source(end)]) {
    for await (const chunk of chunks(part, 0, part.size, MIB)) {
      const n = chunk.length
      put32(scratch, 1, n)
      scratch.set(chunk, 5)
      hashes.push(await digest(scratch.subarray(0, n + 5)))
    }
  }
  return digest(join(U8.of(0x5a), words(hashes.length), ...hashes, property, profile))
}
function signedContent(hash) {
  // Content version, pair count, pair length, ECDSA_WITH_SHA256, digest length.
  return join(words(2, 1, 40, 0x201, 32), hash)
}
function signatureBlock(property, profile, signature) {
  const table = new U8(36)
  let offset = table.length
  for (const [i, [type, data]] of [[PROP, property], [PROFILE, profile], [SIGNATURE, signature]].entries()) {
    table.set(words(type, data.length, offset), i * 12)
    offset += data.length
  }
  return join(table, property, profile, signature, words(3, offset + 32, 0), HAP_MAGIC_V3, words(3))
}
async function checkProfile(profile, manifest, leaf, nowSec) {
  const result = await parseAndVerifyProfile(profile, { expectedBundleName: manifest.bundleName,
    expectedLeafCertDer: leaf.der, requiredAcls: manifest.requiredAcls, nowSec })
  check(result.valid, result.errors.join(', '))
  check(result.deviceIds.length, 'Debug profile has no devices')
}

export async function signHap({ hapInput, keyPair, certChainPem, profileP7bBytes, onProgress }) {
  const start = performance.now()
  const nowSec = currentSec()
  checkKeyPair(keyPair)
  // Snapshot mutable byte inputs before any await. Files and Blobs are immutable.
  const input = source(hapInput)
  const file = input instanceof Blob ? input : new Blob([input.slice(0, input.size)])
  const profile = bytes(profileP7bBytes).slice()
  const progress = (stage, fraction) => onProgress?.({ stage, fraction, percent: Math.round(fraction * 100) })
  progress('validate', 0)
  const parsed = await parseZip(file)
  const manifest = await metadata(file, parsed.entries)
  const certs = await chainOf(certificates(certChainPem), nowSec)
  check(equal(certs[0].spkiDer, await spki(keyPair)), 'Signing certificate does not match public key')
  await checkProfile(profile, manifest, certs[0], nowSec)
  const keys = { certs, keyPair }
  progress('align', 0.1)
  const zip = await layout(file, parsed)
  const stats = { nativeLibraries: zip.libs.length, codeBytes: zip.dataSize, reusedLeafHashes: 0,
    treeBytes: 0, bitmapBits: zip.pageInfo?.bits ?? 0 }
  progress('codesign', 0.2)
  const property = await codeProperty(zip, keys, stats)
  progress('digest', 0.6)
  const hash = await masterDigest(zip.content, zip.cd, zip.end, property, profile)
  const block = signatureBlock(property, profile, await cms(signedContent(hash), keys))
  check(zip.content.size + block.length < ZIP_MAX, 'Signed HAP exceeds ZIP32 limit')
  put32(zip.end, 16, zip.content.size + block.length)
  const signedBlob = new Blob([zip.content, block, zip.cd, zip.end], { type: 'application/octet-stream' })
  progress('checksum', 0.75)
  const sha256Hex = await fileHash(signedBlob)
  const durationMs = performance.now() - start
  progress('done', 1)
  return { signedBlob, sha256Hex, size: signedBlob.size, durationMs, stats }
}

function checkCodeBlock(property, start) {
  const block = property.subarray(12)
  check(u32(property, 0) === CODE && u32(property, 4) === block.length &&
    u32(property, 8) === start + 48 && equal(block.subarray(0, 8), CODE_MAGIC) &&
    u32(block, 8) === 1 && u32(block, 12) === block.length && u32(block, 16) === 3,
    'Invalid CodeSignBlock header')
  const magic = [0x1e3831ab, 0xc1b5cc66, 0x0ed2e720]
  let offset = u32(block, 36)
  check(offset >= 68 && (start + 48 + offset) % PAGE === 0, 'Invalid Merkle tree alignment')
  for (let i = 0; i < 3; i++) {
    const p = 32 + 12 * i
    check(u32(block, p) === i + 1 && u32(block, p + 4) === offset && u32(block, offset) === magic[i],
      'Invalid code signing segment')
    offset += u32(block, p + 8)
  }
  check(offset === block.length, 'Invalid code signing segment length')
}

// Integrity and enrollment consistency check. The platform remains responsible
// for its root trust policy and the kernel's detached fs-verity verification.
export async function verifySignedHapLocal(signedInput) {
  try {
    const nowSec = currentSec()
    const file = source(signedInput)
    const zip = await parseZip(file)
    check(!zip.zip64, 'Expected v3 ZIP32 directory')
    check(zip.signing?.version === 3 && zip.signing.parts.size === 3, 'Invalid HAP v3 footer')
    const { size, start, parts } = zip.signing
    check(size <= 64 * MIB, 'Oversized HAP signing block')
    const block = await read(file, start, size - 32)
    const [property, profile, signature] = [PROP, PROFILE, SIGNATURE].map((type, i) => {
      check(u32(block, i * 12) === type, 'Invalid HAP sub-block')
      const { offset, length } = parts.get(type)
      return block.subarray(offset, offset + length)
    })
    checkCodeBlock(property, start)
    const { body, certs } = await verifyCms(signature, nowSec)
    put32(zip.end, 16, start)
    const content = source(file.slice(0, start))
    const hash = await masterDigest(content, zip.cd, zip.end, property, profile)
    check(equal(body, signedContent(hash)), 'HAP master digest mismatch')
    await checkProfile(profile, await metadata(file, zip.entries), certs[0], nowSec)
    return { valid: true, errors: [], version: 3, masterDigestHex: hex(hash) }
  } catch (error) { return { valid: false, errors: [error.message] } }
}
