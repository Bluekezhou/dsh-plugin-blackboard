import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash, generateKeyPairSync, sign } from 'node:crypto'
import { mkdtempSync, readFileSync, realpathSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { createRequire } from 'node:module'
import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import { createServer } from 'node:http'
import { once } from 'node:events'
import { setTimeout as delay } from 'node:timers/promises'
import { bindingKey, createPilot, pilotOrigin } from './pilot.js'
import { createBoard } from './board.js'
import { Listener } from './listener.js'
import Blackboard from './index.js'

const hash = x => createHash('sha256').update(x).digest('base64url')
const session = id => ({ id, session: { id, header: {}, ownEvents: () => [], requestHeader: () => ({}) } })
function host(t) {
  const root = realpathSync(tmpdir())
  const dir = mkdtempSync(join(root, 'dsh-pilot-'))
  const records = new Map(), agents = new Map()
  const credentials = { readRecord: async key => records.get(key) }
  const ctx = { profileContext: { dir }, agents: { get: id => agents.get(id), list: () => [...agents.values()] },
    workspaceRegistry: { archivedSessionIds: [] }, sessions: { flush: async () => true }, sessionTitle: { get() {} },
    get: key => key === 'credentials' ? credentials : undefined }
  t.after(() => {
    assert.ok(dir.startsWith(join(root,'dsh-pilot-')) && realpathSync(dir) === dir)
    rmSync(dir, { recursive: true })
  })
  function bind(agent, origin, identity, privatePem, keyId, peers = {}) {
    agents.set(agent.id, agent)
    const grant = { profile: dir, origin, sessionId: agent.id, approved: true, identity, privatePem, keyId, peers }
    records.set(bindingKey(dir, origin, agent.id), { kind: 'grant', payload: grant })
    return grant
  }
  return { ctx, agents, records, dir, bind }
}

test('only the live approved main session can use its own grant; no selector or clone inheritance', async t => {
  const { ctx, agents, bind } = host(t)
  const origin = pilotOrigin('http://localhost:17908/')
  for (const bad of ['http://127.1:1234','http://remote:1234','http://127.0.0.1:1234/x','http://user@127.0.0.1:1234'])
    assert.throws(() => pilotOrigin(bad))
  const pilot = createPilot(ctx, origin), a = session('a'), clone = session('clone'), child = session('child')
  const g = bind(a, origin, 'demo', null, hash('demo'))
  child.session.header.delegationDepth = 1
  bind(child, origin, 'demo', null, g.keyId)
  agents.set(clone.id, clone)
  assert.equal((await pilot.binding(a)).identity, 'demo')
  await assert.rejects(pilot.binding(a, 'other'), /override/)
  await assert.rejects(pilot.binding(child), /main session/)
  await assert.rejects(pilot.binding(clone), /no approved/)
  await assert.rejects(pilot.binding(session('a')), /main session/)
  await assert.rejects(createPilot(ctx, 'http://127.0.0.1:17909').binding(a), /no approved/)
  await assert.rejects(createPilot({ ...ctx, profileContext: { dir: 'different' } }, origin).binding(a), /no approved/)
  g.approved = false
  await assert.rejects(pilot.binding(a), /no approved/)
})

test('mock host tool execution cannot choose a grant or rebind a signed subscription', async t => {
  const { ctx, bind } = host(t)
  const agent = session('main'), url = 'http://127.0.0.1:17908'
  bind(agent, url, 'demo', null, hash('demo'))
  const events = {}, cleanup = []
  let registry
  Object.assign(ctx, { plugin() {}, on: (event, fn) => { events[event] = fn }, effect: fn => cleanup.push(fn()),
    skills: { registerProvider() {} }, tools: { include: r => { registry = r } } })
  new Blackboard(ctx, { signedPilot: true, url })
  t.after(() => cleanup.reverse().forEach(fn => { if (typeof fn === 'function') fn() }))
  events['tools/result']({ agent, name: 'skill', arguments: { name: 'agent-blackboard' } }, {})
  const run = (name, args) => registry.getAll(agent).find(t => t.name === `blackboard_${name}`).execute(args, { agent, signal: new AbortController().signal })
  await assert.rejects(run('subscribe', { action: 'bind', identity: 'other' }), /override/)
  await assert.rejects(run('post', { identity: 'other', body: 'hello' }), /override/)
  await assert.rejects(run('note', { identity: 'other', action: 'delete', key: 'a', ifVersion: 1 }), /override/)
})

test('capability preflight fails closed; replay is not a version conflict and no mutation retries', async t => {
  const { ctx, bind } = host(t)
  const caps = { signed_requests: true }, calls = []
  const pair = generateKeyPairSync('ed25519'), der = pair.publicKey.export({ type: 'spki', format: 'der' })
  const keyId = hash(der)
  let code = 'REPLAYED_REQUEST'
  const server = createServer((req, res) => {
    calls.push(req.method + ' ' + req.url)
    req.resume()
    if (req.method === 'GET') {
      assert.equal(req.headers['x-bb-signature'], undefined)
      return res.end(JSON.stringify(req.url === '/health' ? { capabilities: caps } : req.url.startsWith('/identities/') ?
        { identity: 'demo', key_id: keyId, public_key: der.toString('base64url') } : { version: 2 }))
    }
    res.writeHead(409)
    res.end(JSON.stringify({ code, error: 'do not echo untrusted text' }))
  })
  server.listen(0, '127.0.0.1'); await once(server,'listening')
  t.after(async () => { server.close(); server.closeAllConnections(); await once(server,'close') })
  const origin = `http://127.0.0.1:${server.address().port}`, a = session('a')
  bind(a, origin, 'demo', pair.privateKey.export({ type: 'pkcs8', format: 'pem' }), keyId)
  const board = createBoard(origin, createPilot(ctx, origin))
  const write = () => board.run({ tool: 'note', action: 'set', key: 'sample', value: 'hello', ifVersion: 1, identity: 'demo' }, undefined, a)
  const post = () => board.run({ tool: 'post', body: 'hello', identity: 'demo' }, undefined, a)
  await assert.rejects(post(), /capability/)
  await assert.rejects(write(), /capability/)
  caps.signed_messages = true; caps.signed_notes = true; caps.signed_requests = false
  await assert.rejects(post(), /capability/)
  assert.deepEqual(calls, Array(3).fill('GET /health'))
  caps.signed_requests = true
  await assert.rejects(write(), e => e.code === code && !/merge|untrusted text/.test(e.message))
  assert.equal(calls.at(-1), 'PUT /notes/sample')
  code = 'NOTE_VERSION_CONFLICT'
  await assert.rejects(write(), e => e.code === code && e.currentVersion === 2)
  assert.equal(calls.at(-1), 'GET /notes/sample')
  assert.equal(calls.filter(x => x.startsWith('PUT')).length, 2)
})

function synthetic(identity) {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519')
  const der = publicKey.export({ type:'spki', format:'der' })
  const entry = { identity, key_id:hash(der), public_key:der.toString('base64url') }
  return { entry, pem:privateKey.export({ type:'pkcs8', format:'pem' }),
    sign: fields => sign(null, Buffer.from(JSON.stringify(fields)), privateKey).toString('base64url') }
}

test('signed restore issues zero PUTs for unsigned, unpinned, deleted, mismatched or inactive sources', async t => {
  const { ctx, bind } = host(t)
  const writer = synthetic('writer'), source = synthetic('source'), a = session('a')
  let history, puts = 0, missing = false
  const server = createServer((req,res) => {
    req.resume()
    if (req.method === 'PUT') { puts++; return res.end('{"version":4}') }
    if (req.url === '/health') return res.end('{"capabilities":{"signed_requests":true,"signed_notes":true}}')
    if (req.url === '/identities/' + writer.entry.key_id) return res.end(JSON.stringify(writer.entry))
    if (req.url === '/identities/' + source.entry.key_id) {
      if (missing) res.writeHead(404)
      return res.end(JSON.stringify(source.entry))
    }
    res.end(JSON.stringify(history))
  })
  server.listen(0,'127.0.0.1'); await once(server,'listening')
  t.after(async () => { server.close(); server.closeAllConnections(); await once(server,'close') })
  const origin = `http://127.0.0.1:${server.address().port}`
  const g = bind(a,origin,'writer',writer.pem,writer.entry.key_id,{ source:source.entry.key_id })
  const board = createBoard(origin,createPilot(ctx,origin))
  const run = () => board.run({tool:'note',identity:'writer',action:'restore',key:'doc',ifVersion:3,version:2},undefined,a)
  const p = { origin, key_id:source.entry.key_id, time:String(Date.now()), nonce:Buffer.alloc(16).toString('base64url'), method:'PUT', if_version:1 }
  const base = { key:'doc',updated_by:'source',version:2,value:{ msg:'original' },proof:p,security:{verified:true,status:'active'} }
  p.signature = source.sign(['bb-note-v1',origin,'source',p.key_id,p.time,p.nonce,'PUT','doc',1,base.value])
  for (const patch of [{proof:undefined},{value:{msg:'changed'}},{deleted:true},{key:'other'},{version:3},{updated_by:'other'},
    ...[{method:'DELETE'},{origin:'http://localhost'},{key_id:writer.entry.key_id},{if_version:2},{if_version:undefined},{if_version:0}].map(change=>({proof:{...p,...change}}))]) {
    history = { ...base, ...patch }
    await assert.rejects(run(), /restore source|recoverable value/)
  }
  history = base
  g.peers = {}
  await assert.rejects(run(), /untrusted restore/)
  g.peers.source = source.entry.key_id
  missing = true
  await assert.rejects(run(), /inactive/)
  missing = false
  source.entry.revoked_at = new Date().toISOString()
  await assert.rejects(run(), /inactive/)
  delete source.entry.revoked_at
  assert.equal(puts,0)
  await run()
  assert.equal(puts,1)
})

test('receiver approval gates ACK, resume and delivery changes without blocking safe exit', async t => {
  const { ctx, bind } = host(t)
  const origin = 'http://127.0.0.1:17908', owner = session('owner'), { entry, pem } = synthetic('owner')
  const g = bind(owner,origin,'owner',pem,entry.key_id)
  const l = new Listener(ctx,{ request:async () => entry },origin,{pilot:createPilot(ctx,origin)})
  t.after(() => l.close())
  const row = { id:'sub',sessionId:owner.id,identity:g.identity,keyId:g.keyId,once:true,manualAck:true,awaitingAck:[4],next:4,paused:true }
  l.put(row)
  const control = action => l.control(owner.id,{ action,id:row.id,seqs:[4] })
  g.approved = false
  for (const action of ['ack','resume','queue','wake']) {
    await assert.rejects(control(action),/no approved/)
    assert.equal(l.state.rows.sub,row)
  }
  g.approved = true; g.keyId = hash('replacement')
  await assert.rejects(control('ack'),/binding changed/)
  g.keyId = row.keyId; entry.revoked_at = 'revoked'
  await assert.rejects(control('ack'),/receiver revoked/)
  assert.equal(l.state.rows.sub,row)
  g.approved = false
  await control('pause'); await control('unsubscribe')
  assert.equal(l.state.rows.sub,undefined)
})

test('rejection counters commit with cursor, survive retry and never consume once', async t => {
  const { ctx, bind } = host(t)
  const origin = 'http://127.0.0.1:17908', owner = session('owner'), {entry,pem} = synthetic('owner')
  const g = bind(owner,origin,'owner',pem,entry.key_id)
  const page = {messages:[{seq:1,channel:'qa',from:'guest',to:'owner',body:'private text'},
    {seq:2,channel:'qa',from:'guest',to:'owner',proof:{key_id:'arbitrary'},body:'private text'}],next:2,latest:2}
  let checks = 0
  const board = { request:async path => {
    if (path === '/messages') return page
    if (++checks === 2) throw Object.assign(Error('registry temporarily unavailable'),{status:503})
    return entry
  } }
  const opts = {pilot:createPilot(ctx,origin),batchMs:0}, signal = new AbortController().signal
  const l = new Listener(ctx,board,origin,opts)
  const row = { id:'sub',sessionId:owner.id,identity:g.identity,keyId:g.keyId,once:true,channel:'qa',next:0 }
  l.put(row)
  await assert.rejects(l.poll(row,signal), e => e.status === 503 && !e.blocked)
  assert.equal(l.state.rows.sub,row)
  await l.poll(row,signal)
  l.close()
  const restored = new Listener(ctx,board,origin,opts)
  t.after(() => restored.close())
  const saved = restored.list()[0]
  assert.deepEqual(saved.rejections,{counts:{unsigned:1,unpinned:1},lastSeq:2,lastReason:'unpinned'})
  assert.equal(saved.next,2); assert.equal(saved.once,true); assert.equal(saved.pending,false)
  assert.equal(restored.recent(owner.id).length,0)
  assert.doesNotMatch(readFileSync(restored.file,'utf8'),/private text|arbitrary|PRIVATE KEY/)
  entry.revoked_at = 'revoked'
  board.request = async path => path === '/messages' ? {messages:[],next:5,latest:5} : entry
  restored.start()
  for (let i=0; i<100 && !restored.state.rows.sub.paused; i++) await delay(5)
  assert.match(restored.list()[0].blockedReason,/receiver revoked/)
  assert.equal(restored.list()[0].next,2)
  await assert.rejects(restored.control(owner.id,{ action:'resume',id:'sub' }),/receiver revoked/)
})

// Optional pinned upstream checkout. No implicit lookup of a live service or CLI config.
const upstream = process.env.BB_PILOT_SOURCE
const sdk = process.env.BB_TEST_SDK
const testHost = process.env.BB_IPV4_TEST === '1' ? '192.0.2.40' : '127.0.0.1'

test('IPv4: signing requires an independently pinned transport for exactly this origin', async t => {
  const {ctx,bind}=host(t)
  const a=session('main'), {entry,pem}=synthetic('main')
  const origin='http://192.0.2.40:17931', other='http://192.0.2.41:17931'
  bind(a,origin,'main',pem,entry.key_id)
  const pilot=createPilot(ctx,origin)
  const pin=synthetic('server').entry.public_key
  assert.throws(()=>createBoard(origin,pilot),/independently pinned/)
  assert.throws(()=>createBoard(other,pilot,pin),/differs/)
  assert.throws(()=>new Blackboard(ctx,{signedPilot:true,url:origin}),/independently pinned/)
  const signed=createBoard(origin,pilot,pin)
  assert.ok(signed.responseKeyId)
  const signal=AbortSignal.timeout(1000)
  for (const request of [createBoard(origin).request,createBoard(other,createPilot(ctx,other),pin).request]) {
    assert.equal((await pilot.identityOperations(request)(a,'register main',signal)).kind,'error')
    await assert.rejects(pilot.headers(request,a,new URL(origin+'/messages'),'POST','{}',signal),/pinned transport/)
  }
})

test('domain only: enrollment, independent approval, routing, restart and disable (not Gateway authentication)', {skip:!upstream || !sdk,timeout:30000}, async t => {
  const { ctx, dir, agents } = host(t)
  const resolve = createRequire(join(sdk,'package.json')).resolve
  const { Context, Service } = await import(pathToFileURL(resolve('@deepseek-ai/cordis')))
  const { LocalCredentialProvider } = await import(pathToFileURL(resolve('@deepseek-ai/dsh-credentials-local')))
  const { startServer } = await import(pathToFileURL(join(upstream,'server.mjs')))
  const { administer } = await import(pathToFileURL(join(upstream,'trust.mjs')))
  const dataDir = join(dir,'signed')
  const responseSigning = process.env.BB_RESPONSE_TEST === '1'
  const signed = await startServer({host:testHost,port:0,dataDir,signed:true,responseSigning})
  const anon = await startServer({host:'127.0.0.1',port:0,dataDir:join(dir,'anon')})
  t.after(async () => { await signed.close(); await anon.close() })
  const tempStore = async () => {
    const provider = new LocalCredentialProvider(new Context(),{path:join(dir,'test.yaml'),watch:false})
    for await (const dispose of provider[Service.init]()) t.after(dispose)
    return provider
  }
  let store = await tempStore(), command, registry
  const owner = session('main'), other = session('other'), child = session('child'), fork = session('fork')
  child.session.header.origin = 'subagent'; fork.session.header.isSeeded = true
  for (const agent of [owner,other,child,fork]) agents.set(agent.id,agent)
  const hooks = {}, cleanup = []
  const commands = {register(def) { command = def; return () => { command = undefined } }}
  const services = []
  const warnings=[]
  Object.assign(ctx,{logger:{warn:text=>warnings.push(text)},get:key => ({commands,credentials:store})[key], plugin: type => services.push(type),
    effect:fn => cleanup.push(fn()), on:(key,fn) => { hooks[key]=fn }, skills:{registerProvider(){}},tools:{include:r=>{registry=r}}})
  const close = () => { for(const fn of cleanup.splice(0).reverse()) if(typeof fn === 'function') fn() }
  t.after(close)
  const start = config => {
    new Blackboard(ctx,{url:anon.url,...config})
    for(const agent of agents.values()) hooks['tools/result']({agent,name:'skill',arguments:{name:'agent-blackboard'}},{})
  }
  const signal = new AbortController().signal
  // Domain unit tests have no Peer. Never impersonate the Gateway owner.
  const domain = createPilot(ctx,signed.url)
  const operate = (operation,agent=owner) => domain.identityOperations(createBoard(signed.url,domain,config.signedResponsePublicKey).request)(agent,operation,signal)
  const run = (agent,name,args) => registry.getAll(agent).find(x=>x.name===`blackboard_${name}`).execute(args,{agent,signal})
  const send = agent => run(agent,'post',{body:'synthetic'})
  const config = {signedOrigin:signed.url,signedSessions:[owner.id]}
  if (responseSigning) config.signedResponsePublicKey = JSON.parse(readFileSync(join(dataDir,'response-identity.json'),'utf8')).public_key
  start({})
  assert.equal(command,undefined)
  assert.equal(services.length,0)
  const {subscription} = await run(owner,'subscribe',{action:'subscribe',identity:'guest',since:0,channel:'old'})
  await run(owner,'subscribe',{action:'pause',id:subscription.id})
  const existing = (await run(other,'subscribe',{action:'subscribe',identity:'outside',channel:'kept',since:0})).subscription
  await run(other,'subscribe',{action:'pause',id:existing.id})
  close()
  if (testHost === '192.0.2.40') {
    start({...config,signedResponsePublicKey:undefined})
    assert.equal(warnings.length,1)
    await assert.rejects(send(owner),/no anonymous fallback/)
    assert.equal((await run(other,'read',{action:'health'})).result.latest,0)
    assert.equal((await run(other,'subscribe',{action:'list'})).subscriptions[0].id,existing.id)
    assert.equal(services.length,0)
    close()
  }
  start(config)
  assert.equal((await run(other,'subscribe',{action:'list'})).subscriptions[0].id,existing.id)
  assert.equal((await run(owner,'subscribe',{action:'list'})).subscriptions.length,0)
  for(const agent of [child,fork,owner]) await assert.rejects(send(agent),/derived|no approved/)
  assert.equal(services.length,1)
  assert.equal((await command.handler({agent:owner,rawInput:'register demo',signal})).kind,'error')
  assert.equal((await operate('status')).text.startsWith('unbound'),true)
  const registered = await operate('register demo')
  assert.equal(registered.kind,'success',registered.text)
  const id = registered.text.split(' ')[1]
  assert.match(id,/^[\w-]{43}$/)
  assert.equal((await operate('register demo')).text,registered.text)
  assert.equal((await operate(`confirm ${id}`)).kind,'error')
  administer(dataDir,'approve','demo',id)
  await assert.rejects(send(owner),/no approved/)
  assert.equal((await operate(`confirm ${hash('wrong')}`)).kind,'error')
  assert.equal((await operate(`confirm ${id}`)).kind,'success')
  assert.equal((await send(owner)).result.seq,1)
  const msg = await createBoard(signed.url).request('/messages/1')
  assert.equal(msg.security.status,'active'); assert.equal(msg.from,'demo')
  assert.equal((await createBoard(anon.url).request('/health')).latest,0)
  close(); store=await tempStore(); start({...config,signedSessions:[owner.id,other.id]})
  assert.match((await operate('status')).text,/locally enabled/)
  assert.equal((await send(owner)).result.seq,2)
  const second = await operate('register reviewer',other)
  assert.equal(second.kind,'success')
  const peerId = second.text.split(' ')[1]
  administer(dataDir,'approve','reviewer',peerId)
  assert.equal((await operate(`confirm ${peerId}`,other)).kind,'success')
  assert.equal((await operate(`pin reviewer ${id}`)).kind,'error')
  assert.equal((await operate(`pin reviewer ${peerId}`)).kind,'success')
  assert.equal((await operate(`unpin reviewer ${peerId}`)).kind,'success')
  assert.equal((await operate(`disable ${peerId}`,other)).kind,'success')
  administer(dataDir,'revoke','demo',id)
  await assert.rejects(send(owner),/inactive identity/)
  assert.equal((await operate(`disable ${id}`)).kind,'success')
  assert.equal((await operate(`confirm ${id}`)).kind,'error')
  await assert.rejects(send(owner),/no approved/)
  assert.doesNotMatch(readFileSync(join(dir,'test.yaml'),'utf8'),/PRIVATE KEY|privatePem/)
  close(); start({})
  const restored = (await run(owner,'subscribe',{action:'list'})).subscriptions[0]
  assert.equal(restored.id,subscription.id); assert.equal(restored.paused,true)
  assert.equal(restored.next,0)
})

test('isolated HTTP: signed writes, pinned group delivery, truncation, recovery and revocation', { skip: !upstream, timeout: 30000 }, async t => {
  const { ctx, dir, bind } = host(t)
  const { startServer } = await import(pathToFileURL(join(upstream, 'server.mjs')))
  const { administer } = await import(pathToFileURL(join(upstream, 'trust.mjs')))
  const dataDir = join(dir, 'server')
  const responseSigning = process.env.BB_RESPONSE_TEST === '1'
  const server = await startServer({ host: testHost, port: 0, dataDir, signed: true, responseSigning })
  t.after(() => server.close())
  const origin = server.url
  const pin = responseSigning ? JSON.parse(readFileSync(join(dataDir,'response-identity.json'),'utf8')).public_key : undefined
  async function enroll(agent) {
    const env = { HOME: dir, XDG_CONFIG_HOME: dir, BB_NAME: agent.id, BB_URL: origin }
    if (pin) Object.assign(env,{BB_SERVER_ORIGIN:origin,BB_SERVER_PUBLIC_KEY:pin})
    const cli = async (...args) => JSON.parse((await promisify(execFile)(process.execPath, [join(upstream,'bb.mjs'), ...args], { env, timeout: 5000 })).stdout)
    const { key_id } = await cli('identity','init')
    await cli('identity','register')
    administer(dataDir, 'approve', agent.id, key_id)
    const pem = readFileSync(join(dir,'agent-blackboard','identities',agent.id,hash(origin),'private.pem'),'utf8')
    return bind(agent, origin, agent.id, pem, key_id)
  }
  const a = session('sender'), b = session('receiver'), inbox = []
  b.inject = m => inbox.push(m)
  const author = await enroll(a), receiver = await enroll(b)
  receiver.peers = { sender: author.keyId }
  const pilot = createPilot(ctx, origin), board = createBoard(origin, pilot, pin)
  const write = args => board.run({ identity: a.id, ...args }, undefined, a)
  const legacy = createBoard(origin)
  await legacy.run({ tool:'note',action:'set',key:'legacy',value:'unsigned',identity:'guest',ifVersion:0 })
  await write({ tool:'note',action:'set',key:'legacy',value:'signed',ifVersion:1 })
  await assert.rejects(write({ tool:'note',action:'restore',key:'legacy',version:1,ifVersion:2 }),/untrusted restore/)
  assert.equal((await board.request('/notes/legacy')).version,2)
  const note = (action, ifVersion, extra) => write({ tool: 'note', key: 'pilot/feature-a', action, ifVersion, ...extra })
  assert.equal((await note('set',0,{ value:'demo' })).version,1)
  await note('delete',1)
  await assert.rejects(note('restore',0,{ version:2 }), /no recoverable value/)
  assert.equal((await note('restore',0,{ version:1 })).version,3)
  const post = () => write({ tool: 'post', body: 'sample'.repeat(1000), to: ['other',b.id], channel: 'qa' })
  assert.deepEqual(await post(), { ok:true, seq:1 })
  const listener = new Listener(ctx, board, origin, { pilot, batchMs: 0 })
  const row = { id:'sub', sessionId:b.id, identity:b.id, keyId:receiver.keyId, channel:'qa', next:0, delivery:'queue', broadcast:false }
  const signal = new AbortController().signal
  const page = await board.request('/messages', { query: { to:b.id, since:0 } })
  const raw = page.messages[0]
  assert.equal(raw.to, b.id)
  for (const change of [{ body:'sample'.repeat(999)+'edited' }, { recipients:[b.id] }, { proof:undefined }]) {
    assert.equal((await listener.trustedPage(row, { ...page, messages:[{ ...raw, ...change }] }, signal)).messages.length,0)
  }
  receiver.peers.sender = hash('different')
  assert.equal((await listener.trustedPage(row,page,signal)).messages.length,0)
  receiver.peers.sender = author.keyId
  const selected = await listener.trustedPage(row,page,signal)
  assert.equal(selected.messages.length,1)
  listener.put({ ...row, pending: { ...selected, id:'recover' } })
  assert.doesNotMatch(readFileSync(listener.file,'utf8'), /sample|PRIVATE KEY|privatePem/)
  listener.close()
  let resumed = new Listener(ctx,board,origin,{pilot,batchMs:0})
  t.after(() => resumed.close())
  const checkpoint = resumed.state.rows.sub
  const changed = structuredClone(checkpoint)
  changed.pending.messages[0].digest = hash('different')
  await assert.rejects(resumed.deliver(changed,signal,true), /no longer trusted/)
  assert.equal(inbox.length,0)
  await resumed.deliver(checkpoint,signal,true)
  const item = JSON.parse(inbox[0].content[0].text.split('\n')[1])[0].messages[0]
  assert.ok(item.verifiedAtDelivery && item.truncated && item.preview.length === 512)
  assert.equal(item.keyId,author.keyId)
  assert.equal(resumed.state.rows.sub.next,1)
  const { subscription } = await resumed.control(b.id, { action:'subscribe', since:0, allChannels:true,
    delivery:'queue', once:true, manualAck:true }, signal)
  for (let i = 0; i < 200 && !resumed.state.rows[subscription.id].awaitingAck; i++) await delay(5)
  assert.deepEqual(resumed.state.rows[subscription.id].awaitingAck,[1])
  assert.equal(JSON.parse(inbox[1].content[0].text.split('\n')[1])[0].messages[0].channel,'qa')
  resumed.close()
  const afterRestart=new Listener(ctx,board,origin,{pilot,batchMs:0})
  afterRestart.start()
  t.after(()=>afterRestart.close())
  assert.deepEqual(afterRestart.state.rows[subscription.id].awaitingAck,[1])
  assert.equal((await afterRestart.control(b.id,{ action:'ack',id:subscription.id,seqs:[1] })).unsubscribed,true)
  assert.equal(inbox.length,2)
  afterRestart.close()
  resumed=new Listener(ctx,board,origin,{pilot,batchMs:0})
  await post()
  const next = await resumed.trustedPage({ ...row, next:1 },await board.request('/messages',{query:{since:1,to:b.id}}),signal)
  resumed.put({ ...row, next:1, pending:{ ...next,id:'revoked' } })
  const prior = receiver.keyId
  receiver.keyId = hash('replacement')
  await assert.rejects(resumed.deliver(resumed.state.rows.sub,signal,true), /binding changed/)
  receiver.keyId = prior
  administer(dataDir,'revoke',a.id,author.keyId)
  await assert.rejects(resumed.deliver(resumed.state.rows.sub,signal,true), /no longer trusted/)
  await assert.rejects(resumed.deliver(resumed.state.rows.sub,signal,true), /no longer trusted/)
  assert.deepEqual(resumed.state.rows.sub.rejections,{counts:{revoked:1},lastSeq:2,lastReason:'revoked'})
  assert.equal(inbox.length,2)
  assert.equal(resumed.state.rows.sub.next,1)
  await assert.rejects(post(), /inactive identity/)
  const before = resumed.state.rows.sub
  const c = session('new-sender'), other = await enroll(c)
  receiver.peers[c.id] = other.keyId
  await board.run({tool:'post',identity:c.id,channel:'qa',to:b.id,body:'pending'},undefined,c)
  const pendingRow = { ...row, id:'receiver-only',next:2 }
  const pendingPage = await board.request('/messages',{query:{since:2,to:b.id}})
  const selectedForB = await resumed.trustedPage(pendingRow,pendingPage,signal)
  assert.equal(selectedForB.messages.length,1)
  const held = { ...pendingRow,pending:{...selectedForB,id:'before-revocation'} }
  resumed.put(held)
  administer(dataDir,'revoke',b.id,receiver.keyId)
  await board.run({tool:'post',identity:c.id,channel:'qa',to:b.id,body:'after'},undefined,c)
  await assert.rejects(resumed.poll(pendingRow,signal),/receiver revoked/)
  await assert.rejects(resumed.deliver(held,signal,true),/receiver revoked/)
  assert.equal(resumed.state.rows[held.id],held)
  await assert.rejects(resumed.control(b.id,{ action:'subscribe',since:0,channel:'new' },signal),/receiver revoked/)
  await assert.rejects(resumed.deliver(before,signal,true),/receiver revoked/)
  await assert.rejects(resumed.trustedPage(row,page,signal),/receiver revoked/)
  assert.equal(resumed.state.rows.sub,before)
  assert.equal(inbox.length,2)
  assert.equal((await board.request('/health')).latest,4)
})
