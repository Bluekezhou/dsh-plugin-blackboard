import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign, verify } from 'node:crypto'
import { credentialKey } from '@deepseek-ai/dsh-credentials'
import { main } from './listener.js'
import { pilotOrigin, uncertainWrite } from './response.js'
import { isPinnedTransport, serverFingerprint } from './board.js'
export { pilotOrigin }

const hash = data => createHash('sha256').update(data).digest('base64url')
const name = s => typeof s === 'string' && /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(s)
const encoded = (s, n) => typeof s === 'string' && s.length === n && Buffer.from(s, 'base64url').toString('base64url') === s
const positive = n => Number.isSafeInteger(n) && n > 0
class PilotError extends Error {}
const need = (ok, reason) => { if (!ok) throw new PilotError(`Signed pilot: ${reason}`) }
const pinned = (g, who) => name(who) && (who === g.identity ? g.keyId : g.peers && Object.hasOwn(g.peers, who) && g.peers[who])
const proofMatches = (p, id, origin) => encoded(id, 43) && p?.key_id === id && p.origin === origin &&
  encoded(p.nonce, 22) && encoded(p.signature, 86) && typeof p.time === 'string' && /^\d{13}$/.test(p.time)

// Host provisioning only. The credential address never depends on tool arguments.
export function bindingKey(profile, origin, sessionId) {
  need([profile, origin, sessionId].every(s => typeof s === 'string' && s.length), 'missing binding scope')
  const id = createHash('sha256').update(JSON.stringify([profile, origin, sessionId])).digest('hex')
  return credentialKey('dsh-plugin-blackboard', `pilot-${id}`)
}

function names(to) {
  if (to == null) return []
  const list = Array.isArray(to) ? to : typeof to === 'string' ? to.split(',') : []
  if (!list.length || list.length > 64 || !list.every(name) || new Set(list).size !== list.length) return null
  return list
}

export function createPilot(ctx, origin) {
  need(pilotOrigin(origin) === origin, 'noncanonical origin')
  const remote = !new URL(origin).hostname.startsWith('127.')
  function transport(request) {
    need(!remote || isPinnedTransport(request,origin), 'use the pinned transport for this origin')
  }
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
    need(record?.kind === 'grant' && g?.approved === true && !g.disabled && g.profile === profile && g.origin === origin &&
      g.sessionId === agent.id && name(g.identity) && encoded(g.keyId, 43), 'no approved session binding')
    return g
  }

  async function binding(agent, requested) {
    const { identity, keyId } = await grant(agent)
    need(requested === undefined || requested === identity, 'identity override refused')
    return { identity, keyId }
  }

  async function activeKey(request, identity, id, signal, rejected = () => null, requireApproval = false) {
    transport(request)
    let entry
    try { entry = await request(`/identities/${id}`, { signal, timeout: 15000 }) }
    catch (e) {
      if (e.status === 404) return rejected('unknown_key')
      throw e
    }
    if (entry?.identity !== identity || entry.key_id !== id || !encoded(entry.public_key, 59)) return rejected('invalid_key')
    if (requireApproval && (typeof entry.approved_at !== 'string' || !Number.isFinite(Date.parse(entry.approved_at)))) return rejected('invalid_key')
    if (entry.revoked_at != null) return rejected('revoked')
    const der = Buffer.from(entry.public_key, 'base64url')
    if (hash(der) !== id) return rejected('invalid_key')
    let key
    try { key = createPublicKey({ key: der, type: 'spki', format: 'der' }) } catch { return rejected('invalid_key') }
    return key.asymmetricKeyType === 'ed25519' && key.export({ type: 'spki', format: 'der' }).equals(der) ? key : rejected('invalid_key')
  }

  async function receiver(request, agent, row, signal) {
    const check = async () => {
      const bound = await grant(agent)
      checkPin(bound,request)
      need(row.sessionId === agent.id && bound.identity === row.identity && bound.keyId === row.keyId, 'subscription binding changed')
    }
    await check()
    await activeKey(request, row.identity, row.keyId, signal, reason => {
      throw Object.assign(Error(`Signed pilot: receiver ${reason}; delivery stopped`), { blocked: true })
    })
    await check()
    signal?.throwIfAborted()
  }

  async function verifyRestore(request, agent, note, key, version, signal) {
    const g = await grant(agent)
    const p = note.proof, who = note.updated_by, id = pinned(g, who)
    need(note.key === key && note.version === version && positive(version) && !Object.hasOwn(note, 'deleted') &&
      Object.hasOwn(note, 'value') && proofMatches(p, id, origin) && p.method === 'PUT' &&
      (p.if_version === null || p.if_version === 0 || (positive(p.if_version) && p.if_version + 1 === version)),
    'untrusted restore source or version')
    const pub = await activeKey(request, who, id, signal)
    const fields = ['bb-note-v1', origin, who, id, p.time, p.nonce, 'PUT', key, p.if_version, note.value]
    need(pub && verify(null, Buffer.from(JSON.stringify(fields)), pub, Buffer.from(p.signature, 'base64url')), 'inactive or invalid restore source')
    const latest = await grant(agent)
    need(latest.keyId === g.keyId && latest.identity === g.identity && pinned(latest, who) === id, 'restore binding changed')
  }

  async function headers(request, agent, target, method, payload, signal, restore) {
    transport(request)
    need(target.origin === origin, 'wrong origin')
    const post = method === 'POST' && target.pathname === '/messages'
    need(post || (['PUT','DELETE'].includes(method) && target.pathname.startsWith('/notes/')), 'unsupported mutation')
    const body = payload === undefined ? undefined : JSON.parse(payload)
    const author = post ? body.from : method === 'PUT' ? body.by : target.searchParams.get('by')
    const { identity, keyId } = await binding(agent, author)
    const cap = (await request('/health', { signal, timeout: 15000 }))?.capabilities
    need(cap?.signed_requests === true && cap[post ? 'signed_messages' : 'signed_notes'] === true, 'required signing capability unavailable')
    need(await activeKey(request, identity, keyId, signal), 'inactive identity')
    if (restore) {
      need(method === 'PUT' && JSON.stringify(body.value) === JSON.stringify(restore.note.value), 'restore content changed')
      await verifyRestore(request, agent, restore.note, decodeURIComponent(target.pathname.slice(7)), restore.version, signal)
    }
    const g = await grant(agent)
    checkPin(g,request)
    need(g.identity === identity && g.keyId === keyId, 'binding changed')
    return signHeaders(g, target, method, payload, body)
  }

  function signHeaders(g, target, method, payload, body) {
    const { identity, keyId } = g
    let privateKey
    try { privateKey = createPrivateKey(g.privatePem) } catch { throw Error('Signed pilot: unavailable signing key') }
    need(privateKey.asymmetricKeyType === 'ed25519' && hash(createPublicKey(privateKey).export({ type: 'spki', format: 'der' })) === keyId, 'key mismatch')
    const time = String(Date.now()), nonce = randomBytes(16).toString('base64url')
    const signature = (domain, ...fields) => sign(null, Buffer.from(JSON.stringify([domain, origin, identity, keyId, time, nonce, ...fields])), privateKey).toString('base64url')
    const out = { 'x-bb-origin': origin, 'x-bb-identity': identity, 'x-bb-key-id': keyId, 'x-bb-time': time, 'x-bb-nonce': nonce,
      'x-bb-signature': signature('bb-v1', method, target.pathname + target.search, hash(payload ?? '')) }
    if (['/identities/register','/identities/registration-status'].includes(target.pathname)) return out
    if (method === 'POST') {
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
  async function verifyItem(request, agent, row, m, signal, rejected = () => null) {
    const g = await grant(agent)
    need(row.sessionId === agent.id && row.identity === g.identity && row.keyId === g.keyId, 'subscription binding changed')
    const p = m.proof
    const id = pinned(g, m.from)
    if (!p) return rejected('unsigned')
    if (!encoded(id,43)) return rejected('unpinned')
    if (!proofMatches(p, id, origin) || m.body == null || !name(m.channel) || !positive(m.seq) ||
        !(m.reply_to === null || positive(m.reply_to))) return rejected('invalid_proof')
    const recipients = names(m.recipients ?? m.to)
    if (!recipients || (m.recipients !== undefined && !Array.isArray(m.recipients)) ||
        (m.to !== (recipients.join(',') || null) && !(m.to === row.identity && recipients.includes(row.identity)))) return rejected('invalid_routing')
    const data = JSON.stringify(['bb-message-v1', origin, m.from, id, p.time, p.nonce, m.channel, recipients, m.reply_to, m.body])
    const key = await activeKey(request, m.from, id, signal, rejected)
    if (!key) return null
    if (!verify(null, Buffer.from(data), key, Buffer.from(p.signature, 'base64url'))) return rejected('invalid_signature')
    const latest = await grant(agent)
    need(latest.identity === row.identity && latest.keyId === row.keyId && latest.peers &&
      Object.hasOwn(latest.peers, m.from) && latest.peers[m.from] === id, 'peer or session binding changed')
    return { seq: m.seq, keyId: id, digest: hash(data) }
  }
  function checkPin(g,request) {
    need(g.serverKeyId === undefined || g.serverKeyId === serverFingerprint(request,origin), 'server pin changed; ask the owner to reconcile')
  }
  function fresh(scope, identity, serverKeyId) {
    const {privateKey,publicKey} = generateKeyPairSync('ed25519')
    const der = publicKey.export({type:'spki',format:'der'})
    return {...scope, identity, keyId:hash(der), approved:false, peers:{},
      ...(serverKeyId ? {serverKeyId} : {}), privatePem:privateKey.export({type:'pkcs8',format:'pem'}).toString()}
  }
  async function identityRequest(request,g,probe,signal) {
    const path = probe ? '/identities/registration-status' : '/identities/register'
    const public_key = createPublicKey(g.privatePem).export({type:'spki',format:'der'}).toString('base64url')
    const body = {identity:g.identity,public_key}
    const registration = signHeaders(g,new URL(path,origin),'POST',JSON.stringify(body))
    const receipt = await request(path,{method:'POST',body,registration,signal,timeout:15000})
    const matches = receipt?.identity === g.identity && receipt.key_id === g.keyId
    if (!probe && (!matches || receipt.status !== 'pending')) throw uncertainWrite()
    need(matches && ['absent','active','pending','conflict','revoked'].includes(receipt.status), 'invalid registration status')
    return receipt.status
  }

  // Polls are separate short owner RPCs. No timer or bearer grant survives the
  // browser, a plugin reload, or loss of the current live Agent object.
  const waits = new Map()
  const busy = new Set()
  async function administer(request, agent, input, signal, authorize, listener) {
    transport(request)
    live(agent)
    const [op, arg, fp, ...extra] = input.trim().split(/\s+/)
    const key = bindingKey(profile, origin, agent.id)
    const store = ctx.get('credentials')
    const scope = { profile, origin, sessionId: agent.id }
    const checked = record => {
      const g = record?.payload
      need(record?.kind === 'grant' && g?.profile === profile && g.origin === origin && g.sessionId === agent.id &&
        name(g.identity) && encoded(g.keyId,43), 'missing or invalid local binding')
      return g
    }
    const originalSession = agent.session
    const guard = () => {
      live(agent); signal.throwIfAborted()
      need(originalSession===agent.session && authorize(), 'owner confirmation required')
    }
    const update = async mutate => checked(await store.modifyRecord(key, async record => {
      guard()
      const payload = mutate(record === undefined ? undefined : checked(record))
      return payload ? {kind:'grant', payload} : undefined
    }))
    const info = g => {
      const serverKeyId = serverFingerprint(request,origin)
      const state = !g ? 'unconfigured' : g.disabled ? 'disabled' : g.approved ? 'local-active' : 'local-pending'
      const text = g ? `${g.identity} ${g.keyId} · ${g.disabled ? 'disabled' : g.approved ? 'locally enabled' : 'pending'} · ${origin}` : `unbound · ${origin}`
      return {localText:text, state, origin, ...(g ? {identity:g.identity,keyId:g.keyId} : {}),
        ...(serverKeyId ? {serverKeyId} : {}),localApproved:!!g?.approved && !g.disabled}
    }
    need(!extra.length, 'unexpected arguments')
    if (op === 'status' && !arg) {
      const stored = await store.readRecord(key)
      guard()
      return info(stored ? checked(stored) : null)
    }
    if (op === 'cancel') {
      if (waits.get(key)?.id === arg) waits.delete(key)
      return 'Waiting cancelled; the server application is unchanged.'
    }
    if (['onboard','resume','continue','doctor'].includes(op)) {
      const doctor = op === 'doctor'
      const serverKeyId = serverFingerprint(request,origin)
      need(serverKeyId, 'independently pinned server key required')
      const prior = waits.get(key)
      if (op === 'continue') {
        need(prior && prior.id === arg && prior.agent === agent && prior.session === originalSession && prior.request === request &&
          performance.now() < prior.until, 'wait expired or changed; owner must resume')
        need(performance.now() >= prior.next, 'wait at least three seconds before polling')
      }
      const current = () => {
        guard()
        if (op === 'continue') need(waits.get(key) === prior && performance.now() < prior.until, 'wait cancelled or timed out; owner must resume')
      }
      const caps = (await request('/health',{signal,timeout:15000})).capabilities
      current()
      const features = ['registration_status','signed_requests','signed_responses','signed_messages','signed_notes']
      const capabilities = Object.fromEntries(features.map(k=>[k,caps?.[k]===true]))
      const supported = features.every(k=>capabilities[k])
      const stored = await store.readRecord(key)
      current()
      let g = stored && checked(stored)
      const report = state => {
        const result = {state,origin,serverKeyId,serverResponseVerified:true,capabilities,authorProbeVerified:false,
          identityReady:state==='active' && g?.approved===true && !g.disabled,
          ...(g ? {identity:g.identity,keyId:g.keyId} : {}),localApproved:g?.approved===true && !g.disabled,
          ...(state==='pending'?{approvalUrl:origin+'/#/admin'}:{})}
        if (doctor) {
          result.subscriptions = (listener?.list(agent.id) ?? []).map(r=>({
            id:r.id,mode:r.delivery,paused:r.paused,blocked:!!r.blockedReason,error:!!r.error,
            next:r.next,pending:r.pending,manualAck:r.manualAck,awaitingAck:r.awaitingAck ?? [],
            acknowledgedThrough:r.acknowledgedThrough ?? null,lastDelivery:r.lastDelivery ?? null,
            lastAt:r.lastAt ?? null,matchingBinding:r.keyId===g?.keyId && r.identity===g?.identity,
          }))
          result.businessWriteTested=false
          result.wakeExecutionVerified=false
        }
        return result
      }
      if (!supported) return report('unsupported')
      if (g?.disabled) return report('disabled')
      let created=false
      if (!g) {
        if (op !== 'onboard') return report('unconfigured')
        need(name(arg), 'expected an identity name')
        g = await update(old=>{
          need(!old,'binding changed')
          created=true
          return fresh(scope,arg,serverKeyId)
        })
        current()
      }
      checkPin(g,request)
      if (op==='onboard') need(g.identity===arg,'existing identity differs')
      if (op==='resume') need(g.keyId===arg,'resume fingerprint mismatch')
      if (op==='continue') need(g.keyId===prior.keyId && g.identity===prior.identity && g.serverKeyId===prior.pin &&
        g.approved===prior.approved && g.attempted===prior.attempted,'wait binding changed')
      const same = now => {
        current()
        need(now && !now.disabled && now.keyId===g.keyId && now.identity===g.identity && now.privatePem===g.privatePem &&
          now.serverKeyId===g.serverKeyId && now.approved===g.approved && now.attempted===g.attempted, 'binding changed; owner must recheck')
      }
      const recheck = async () => same(checked(await store.readRecord(key)))
      let state = await identityRequest(request,g,true,signal)
      await recheck()
      if (state==='absent' && created) {
        g = await update(now=>{ same(now); return {...now,attempted:true} })
        current()
        await identityRequest(request,g,false,signal)
        await recheck()
        state = await identityRequest(request,g,true,signal)
        await recheck()
      }
      if (state==='active') {
        need(await activeKey(request,g.identity,g.keyId,signal,undefined,true), 'inactive registration')
        await recheck()
        if (!doctor && !g.approved) {
          // Old records have no proof of the originally authorized server pin.
          if (!g.serverKeyId) return report('manual-confirmation-required')
          // The first request never enables a pending credential. Require a fresh
          // owner invocation after the UI has received the exact public binding.
          if (op==='continue') g = await update(now=>{ same(now); return {...now,approved:true} })
          else state='confirmation-pending'
        }
      }
      const result=report(state)
      result.authorProbeVerified=true
      if (!doctor && ['pending','confirmation-pending'].includes(state)) {
        const wait = op==='continue' ? prior : {id:randomBytes(32).toString('base64url'),agent,session:originalSession,request,
          pin:g.serverKeyId,approved:g.approved,attempted:g.attempted,
          keyId:g.keyId,identity:g.identity,until:performance.now()+120000}
        wait.next=performance.now()+3000
        if (!waits.has(key)) {
          const expiry=setTimeout(()=>{ if (waits.get(key)===wait) waits.delete(key) },120000)
          expiry.unref()
        }
        waits.set(key,wait)
        return {...result,waitId:wait.id,waitMs:Math.max(0,Math.ceil(wait.until-performance.now()))}
      }
      return result
    }
    if (op === 'register' && name(arg) && !fp) {
      const caps = (await request('/health',{signal,timeout:15000})).capabilities
      need(caps?.signed_requests === true && caps.signed_messages === true && caps.signed_notes === true, 'signing not enabled')
      // Commit the pending credential before POST; an explicit retry reuses it.
      const g = await update(old => {
        if (old && !old.disabled) {
          checkPin(old,request)
          need(!old.approved && old.identity === arg && !old.attempted, 'existing or uncertain application; use doctor or resume')
          return undefined
        }
        return fresh(scope,arg,serverFingerprint(request,origin))
      })
      guard()
      await identityRequest(request,g,false,signal)
      return info(g)
    }
    if (op === 'disable' && encoded(arg,43) && !fp) {
      return info(await update(g => {
        need(g?.keyId === arg, 'local fingerprint mismatch')
        return {...scope,identity:g.identity,keyId:g.keyId,disabled:true,approved:false,peers:{}}
      }))
    }
    const current = checked(await store.readRecord(key))
    checkPin(current,request)
    need(!current.disabled, 'disabled binding')
    const confirm = op === 'confirm' && arg === current.keyId && !fp
    const peer = ['pin','unpin'].includes(op) && current.approved && name(arg) && encoded(fp,43) && arg !== current.identity
    need(confirm || peer, 'use confirm KEY_ID or pin/unpin NAME KEY_ID; verify full fingerprint independently')
    if (op !== 'unpin') need(await activeKey(request,confirm ? current.identity : arg,confirm ? arg : fp,signal), 'registration missing, inactive or mismatched')
    const result = await update(g => {
      need(g?.keyId === current.keyId && g.identity === current.identity && !g.disabled, 'binding changed')
      if (confirm) return {...g,approved:true}
      need(g.approved === true, 'local approval required')
      const peers = {...g.peers}
      if (op === 'unpin') { need(peers[arg] === fp, 'peer fingerprint mismatch'); delete peers[arg] }
      else { need(!Object.hasOwn(peers,arg) || peers[arg] === fp, 'unpin the old fingerprint first'); peers[arg] = fp }
      return {...g,peers}
    })
    return confirm ? info(result) : `${op} ${arg} ${fp}`
  }
  function identityOperations(request, listener, lifetime) {
    return async (agent, operation, signal, authorize) => {
      const op = operation.trim().split(/\s+/)[0]
      const automatic = ['onboard','resume','continue','cancel','doctor'].includes(op)
      if (automatic && typeof authorize !== 'function') return {kind:'error',text:'Owner confirmation required.'}
      const key = bindingKey(profile,origin,agent.id)
      const exclusive = !['cancel','doctor','status'].includes(op)
      if (exclusive && busy.has(key)) return {kind:'error',text:'Identity operation already running.'}
      if (exclusive) busy.add(key)
      try {
        if (lifetime) signal=AbortSignal.any([signal,lifetime])
        signal.throwIfAborted()
        const guard = authorize ?? (()=>!automatic)
        need(guard(),'owner confirmation required')
        if (exclusive && op!=='continue') waits.delete(key)
        const result=await administer(request,agent,operation,signal,guard,listener)
        if (op==='continue' && !result.waitId) waits.delete(key)
        if (typeof result==='string') return {kind:'success',text:result}
        if (result.localText) {
          const {localText, ...report}=result
          return {kind:'success',text:localText,report}
        }
        return {kind:'success',text:JSON.stringify(result),report:result}
      } catch (error) {
        if (op==='continue' && waits.get(key)?.id===operation.split(' ')[1]) waits.delete(key)
        if (error.code === 'RESPONSE_UNVERIFIED') return {kind:'error',text:'RESPONSE_UNVERIFIED: stop and verify the server pin with the owner.'}
        if (error.code === 'WRITE_OUTCOME_UNKNOWN' && error.retryable === false) return {kind:'error',text:uncertainWrite().message}
        return {kind:'error',text:error instanceof PilotError ? error.message : 'Identity operation incomplete. Check local status and server registration.'}
      } finally { if (exclusive) busy.delete(key) }
    }
  }
  return { origin, live, binding, headers, verifyItem, receiver, identityOperations }
}
