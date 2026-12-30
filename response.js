import { createHash, createPublicKey, randomBytes, verify } from 'node:crypto'
import { request as httpRequest } from 'node:http'
import { isIPv4 } from 'node:net'

// This is the board's one fixed RFC 9421 profile, not a general SF parser.
const components = '("@status" "content-digest" "content-type" "bb-request-digest" "@method";req "@target-uri";req)'
const type = 'application/json; charset=utf-8'
export function pilotOrigin(url) {
  // Validate the literal first: URL alone would accept numeric aliases and strip :80.
  const parts = typeof url === 'string' && /^http:\/\/(localhost|[0-9.]+):([1-9]\d{0,4})\/?$/.exec(url)
  const host = parts && (parts[1] === 'localhost' ? '127.0.0.1' : parts[1])
  if (!host || !isIPv4(host) || host === '0.0.0.0' || host === '255.255.255.255' ||
      parts[2] === '80' || Number(parts[2]) > 65535) throw Error('Pilot requires explicit IPv4 HTTP origin and port 1–65535 except 80')
  return `http://${host}:${parts[2]}`
}

export function uncertainWrite() {
  return Object.assign(Error('WRITE_OUTCOME_UNKNOWN (retryable:false): check channel history, note versions or registration first; do not automatically resend.'),
    { code: 'WRITE_OUTCOME_UNKNOWN', retryable: false })
}
const sha = bytes => createHash('sha256').update(bytes).digest()
const digest = bytes => `sha-256=:${sha(bytes).toString('base64')}:`
const requireValid = ok => {
  if (!ok) throw Object.assign(Error('Unverified blackboard response; stop and check outcome before retrying'),
    { blocked: true, code: 'RESPONSE_UNVERIFIED' })
}

export function responseVerifier(base, pin) {
  requireValid(base.href === pilotOrigin(base.origin) + '/')
  requireValid(typeof pin === 'string' && pin.length === 59)
  const der = Buffer.from(pin, 'base64url')
  requireValid(der.toString('base64url') === pin)
  const key = createPublicKey({ key: der, type: 'spki', format: 'der' })
  requireValid(key.asymmetricKeyType === 'ed25519' && key.export({ type: 'spki', format: 'der' }).equals(der))
  const keyId = sha(der).toString('base64url')

  async function receive(res, method, uri, bytes, challenge) {
    const status = res.statusCode
    const h = res.headersDistinct
    const one = field => {
      requireValid(h[field]?.length === 1)
      return h[field][0]
    }
    requireValid(!(status >= 300 && status < 400) && !h['content-encoding'] && !h.trailer)
    const chunks = []
    let size = 0
    for await (const chunk of res) {
      size += chunk.length
      requireValid(size <= 16 * 1024 * 1024)
      chunks.push(chunk)
    }
    requireValid(res.complete && res.rawTrailers.length === 0)
    const raw = Buffer.concat(chunks)
    const content = digest(raw), request = digest(bytes)
    requireValid(one('content-type') === type && one('content-digest') === content && one('bb-request-digest') === request)
    const input = one('signature-input')
    const created = Number(/;created=([0-9]{1,15});/.exec(input)?.[1])
    const now = Math.floor(Date.now() / 1000)
    requireValid(Number.isSafeInteger(created) && created <= now + 5 && now < created + 60)
    const params = `${components};created=${created};expires=${created + 60};nonce="${challenge}";keyid="${keyId}";alg="ed25519"`
    requireValid(input === 'bb=' + params)
    const signature = one('signature')
    const sig = Buffer.from(signature.slice(4, -1), 'base64')
    requireValid(sig.length === 64 && signature === `bb=:${sig.toString('base64')}:`)
    const data = [`"@status": ${status}`, `"content-digest": ${content}`, `"content-type": ${type}`,
      `"bb-request-digest": ${request}`, `"@method";req: ${method}`, `"@target-uri";req: ${uri}`,
      `"@signature-params": ${params}`].join('\n')
    requireValid(verify(null, Buffer.from(data), key, sig))
    const value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(raw))
    if (status < 300 && uri === base.origin + '/health') {
      requireValid(status === 200 && value?.capabilities?.signed_responses === true && value.response_signing?.key_id === keyId &&
        value.response_signing.public_key === pin)
    }
    return { status, value }
  }

  // No redirects, content decoding, ambient proxy or automatic retry. The only
  // bytes passed to JSON.parse are the bytes checked with the local public key.
  async function send(target, method, headers, payload, signal) {
    requireValid(target.origin === base.origin && !target.hash && !target.username && !target.password)
    const challenge = randomBytes(16).toString('base64url')
    const bytes = Buffer.from(payload ?? '')
    const uri = target.href
    signal?.throwIfAborted()
    let received = false, dispatched = false
    try {
      return await new Promise((resolve, reject) => {
        const req = httpRequest(target, { method, signal, agent: false,
          headers: { ...headers, 'BB-Challenge': challenge, 'Content-Length': bytes.length } }, res => {
          received = true
          receive(res, method, uri, bytes, challenge).then(resolve, error => { res.destroy(); reject(error) })
        })
        req.on('error', reject)
        req.once('finish', () => { dispatched = true })
        req.on('upgrade', (_, socket) => { socket.destroy(); reject(Error('upgrade refused')) })
        req.end(bytes)
      })
    } catch (error) {
      const probe = method === 'POST' && target.pathname === '/identities/registration-status'
      if (!probe && method !== 'GET' && (dispatched || received)) throw uncertainWrite()
      signal?.throwIfAborted()
      if (error.code === 'RESPONSE_UNVERIFIED' || (!received && ['ECONNREFUSED','ECONNRESET','ETIMEDOUT'].includes(error.code))) throw error
      requireValid(false)
    }
  }
  return { keyId, send }
}
