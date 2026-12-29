import { createHash, createPrivateKey, createPublicKey, randomBytes, sign, verify } from 'node:crypto'
import { credentialKey } from '@deepseek-ai/dsh-credentials'
import { main } from './listener.js'

const hash = data => createHash('sha256').update(data).digest('base64url')
const name = s => typeof s === 'string' && /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(s)
const encoded = (s, n) => typeof s === 'string' && s.length === n && Buffer.from(s, 'base64url').toString('base64url') === s
const positive = n => Number.isSafeInteger(n) && n > 0
const need = (ok, reason) => { if (!ok) throw Error(`Signed pilot: ${reason}`) }

// Host provisioning only. The credential address never depends on tool arguments.
export function bindingKey(profile, origin, sessionId) {
  need([profile, origin, sessionId].every(s => typeof s === 'string' && s.length), 'missing binding scope')
  const id = createHash('sha256').update(JSON.stringify([profile, origin, sessionId])).digest('hex')
  return credentialKey('dsh-plugin-blackboard', `pilot-${id}`)
}

export function pilotOrigin(url) {
  need(typeof url === 'string' && /^http:\/\/(localhost|127\.0\.0\.1)(?::[1-9]\d{0,4})?\/?$/.test(url), 'explicit loopback origin required')
  return new URL(url.replace('://localhost:', '://127.0.0.1:')).origin
}

function names(to) {
  if (to == null) return []
  const list = Array.isArray(to) ? to : typeof to === 'string' ? to.split(',') : []
  if (!list.length || list.length > 64 || !list.every(name) || new Set(list).size !== list.length) return null
  return list
}

export function createPilot(ctx, origin) {
  need(pilotOrigin(origin) === origin, 'noncanonical origin')
  const profile = ctx.profileContext.dir
  const live = agent => need(main(agent) && agent.id === agent.session.id && ctx.agents.get(agent.id) === agent &&
    ctx.profileContext.dir === profile && !ctx.workspaceRegistry.archivedSessionIds.includes(agent.id), 'live main session required')

  async function grant(agent) {
    live(agent)
    const key = bindingKey(profile, origin, agent.id)
    let record
    try { record = await ctx.get('credentials').readRecord(key) } catch { throw Error('Signed pilot: credential store unavailable') }
    live(agent)
    const g = record?.payload
    need(record?.kind === 'grant' && g?.approved === true && g.profile === profile && g.origin === origin &&
      g.sessionId === agent.id && name(g.identity) && encoded(g.keyId, 43), 'no approved session binding')
    return g
  }

  async function binding(agent, requested) {
    const { identity, keyId } = await grant(agent)
    need(requested === undefined || requested === identity, 'identity override refused')
    return { identity, keyId }
  }

  async function activeKey(request, identity, id, signal) {
    const entry = await request(`/identities/${id}`, { signal, timeout: 15000 })
    if (entry?.identity !== identity || entry.key_id !== id || entry.revoked_at != null || !encoded(entry.public_key, 59)) return null
    const der = Buffer.from(entry.public_key, 'base64url')
    if (hash(der) !== id) return null
    const key = createPublicKey({ key: der, type: 'spki', format: 'der' })
    return key.asymmetricKeyType === 'ed25519' && key.export({ type: 'spki', format: 'der' }).equals(der) ? key : null
  }

  async function headers(request, agent, target, method, payload, signal) {
    need(target.origin === origin, 'wrong origin')
    const post = method === 'POST' && target.pathname === '/messages'
    need(post || (['PUT','DELETE'].includes(method) && target.pathname.startsWith('/notes/')), 'unsupported mutation')
    const body = payload === undefined ? undefined : JSON.parse(payload)
    const author = post ? body.from : method === 'PUT' ? body.by : target.searchParams.get('by')
    const { identity, keyId } = await binding(agent, author)
    const cap = (await request('/health', { signal, timeout: 15000 }))?.capabilities
    need(cap?.signed_requests === true && cap[post ? 'signed_messages' : 'signed_notes'] === true, 'required signing capability unavailable')
    need(await activeKey(request, identity, keyId, signal), 'inactive identity')
    const g = await grant(agent)
    need(g.identity === identity && g.keyId === keyId, 'binding changed')
    let privateKey
    try { privateKey = createPrivateKey(g.privatePem) } catch { throw Error('Signed pilot: unavailable signing key') }
    need(privateKey.asymmetricKeyType === 'ed25519' && hash(createPublicKey(privateKey).export({ type: 'spki', format: 'der' })) === keyId, 'key mismatch')
    const time = String(Date.now()), nonce = randomBytes(16).toString('base64url')
    const signature = (domain, ...fields) => sign(null, Buffer.from(JSON.stringify([domain, origin, identity, keyId, time, nonce, ...fields])), privateKey).toString('base64url')
    const out = { 'x-bb-origin': origin, 'x-bb-identity': identity, 'x-bb-key-id': keyId, 'x-bb-time': time, 'x-bb-nonce': nonce,
      'x-bb-signature': signature('bb-v1', method, target.pathname + target.search, hash(payload ?? '')) }
    if (post) {
      const recipients = names(body.to)
      need(recipients && name(body.channel), 'invalid message routing')
      out['x-bb-message-signature'] = signature('bb-message-v1', body.channel, recipients, body.reply_to ?? null, body.body)
    } else {
      const version = method === 'PUT' ? body.if_version : Number(target.searchParams.get('if_version'))
      out['x-bb-note-signature'] = signature('bb-note-v1', method, decodeURIComponent(target.pathname.slice(7)), version, body?.value ?? null)
    }
    return out
  }

  // A pin is an independent host decision, not a value learned from this page.
  async function verifyItem(request, agent, row, m, signal) {
    const g = await grant(agent)
    need(row.sessionId === agent.id && row.identity === g.identity && row.keyId === g.keyId, 'subscription binding changed')
    const p = m.proof
    const id = name(m.from) && g.peers && Object.hasOwn(g.peers, m.from) && g.peers[m.from]
    if (!encoded(id,43) || p?.key_id !== id || p.origin !== origin || !encoded(p.nonce,22) || !encoded(p.signature,86) ||
        typeof p.time !== 'string' || !/^\d{13}$/.test(p.time) || m.body == null || !name(m.channel) || !positive(m.seq) ||
        !(m.reply_to === null || positive(m.reply_to))) return null
    const recipients = names(m.recipients ?? m.to)
    if (!recipients || (m.recipients !== undefined && !Array.isArray(m.recipients)) ||
        (m.to !== (recipients.join(',') || null) && !(m.to === row.identity && recipients.includes(row.identity)))) return null
    const data = JSON.stringify(['bb-message-v1', origin, m.from, id, p.time, p.nonce, m.channel, recipients, m.reply_to, m.body])
    const key = await activeKey(request, m.from, id, signal)
    if (!key || !verify(null, Buffer.from(data), key, Buffer.from(p.signature, 'base64url'))) return null
    const latest = await grant(agent)
    need(latest.identity === row.identity && latest.keyId === row.keyId && latest.peers &&
      Object.hasOwn(latest.peers, m.from) && latest.peers[m.from] === id, 'peer or session binding changed')
    return { seq: m.seq, keyId: id, digest: hash(data) }
  }
  return { live, binding, headers, verifyItem }
}
