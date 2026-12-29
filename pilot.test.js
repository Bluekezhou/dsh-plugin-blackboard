import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash, generateKeyPairSync } from 'node:crypto'
import { mkdtempSync, readFileSync, realpathSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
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
  Object.assign(ctx, { on: (event, fn) => { events[event] = fn }, effect: fn => cleanup.push(fn()),
    skills: { register() {} }, tools: { include: r => { registry = r } } })
  new Blackboard(ctx, { signedPilot: true, url })
  t.after(() => cleanup.reverse().forEach(fn => { if (typeof fn === 'function') fn() }))
  events['tools/result']({ agent, name: 'skill', arguments: { name: 'blackboard' } }, {})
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

// Optional pinned upstream checkout. No implicit lookup of a live service or CLI config.
const upstream = process.env.BB_PILOT_SOURCE
test('loopback: signed writes, pinned group delivery, truncation, recovery and revocation', { skip: !upstream, timeout: 30000 }, async t => {
  const { ctx, dir, bind } = host(t)
  const { startServer } = await import(pathToFileURL(join(upstream, 'server.mjs')))
  const { administer } = await import(pathToFileURL(join(upstream, 'trust.mjs')))
  const dataDir = join(dir, 'server')
  const server = await startServer({ host: '127.0.0.1', port: 0, dataDir, signed: true })
  t.after(() => server.close())
  const origin = server.url
  async function enroll(agent) {
    const env = { HOME: dir, XDG_CONFIG_HOME: dir, BB_NAME: agent.id, BB_URL: origin }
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
  const pilot = createPilot(ctx, origin), board = createBoard(origin, pilot)
  const write = args => board.run({ identity: a.id, ...args }, undefined, a)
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
  const resumed = new Listener(ctx,board,origin,{pilot,batchMs:0})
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
  assert.equal((await resumed.control(b.id,{ action:'ack',id:subscription.id,seqs:[1] })).unsubscribed,true)
  await post()
  const next = await resumed.trustedPage({ ...row, next:1 },await board.request('/messages',{query:{since:1,to:b.id}}),signal)
  resumed.put({ ...row, next:1, pending:{ ...next,id:'revoked' } })
  const prior = receiver.keyId
  receiver.keyId = hash('replacement')
  await assert.rejects(resumed.deliver(resumed.state.rows.sub,signal,true), /binding changed/)
  receiver.keyId = prior
  administer(dataDir,'revoke',a.id,author.keyId)
  await assert.rejects(resumed.deliver(resumed.state.rows.sub,signal,true), /no longer trusted/)
  assert.equal(inbox.length,2)
  assert.equal(resumed.state.rows.sub.next,1)
  await assert.rejects(post(), /inactive identity/)
  assert.equal((await board.request('/health')).latest,2)
})
