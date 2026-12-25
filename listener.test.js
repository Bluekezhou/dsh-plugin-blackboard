import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { Listener, selectPage, wakeLimit } from './listener.js'

const msg = (seq, fields) => ({ seq, channel: 'general', from: 'peer', to: 'me', body: 'hello', ...fields })
const args = { action: 'subscribe', identity: 'me' }
const wait = async fn => {
  for (let n = 0; n < 200; n++) {
    if (fn()) return
    await delay(5)
  }
  assert.fail('Timed out waiting for listener')
}
function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), 'blackboard-test-'))
  const events = [], inbox = [], calls = [], messages = []
  const insert = mode => m => {
    events.push({ type: 'agent/inbox/spliced', data: { inserted: [m] } })
    inbox.push({ mode, ...m })
  }
  const agent = { id: 's', status: 'idle', whenIdle: async () => {}, session: { header: {}, ownEvents: () => events }, steer: insert('wake'), inject: insert('queue'),
    inbox: { nextStep: inbox, replace(id, message) {
      const i = inbox.findIndex(m => m.id === id)
      if (i < 0) return false
      events.push({ type: 'agent/inbox/spliced', data: { inserted: [message] } })
      inbox[i] = { ...message, mode: inbox[i].mode }
      return true
    } } }
  const ctx = { agents: { get: () => agent }, profileContext: { dir }, sessionTitle: { get() {} },
    workspaceRegistry: { archivedSessionIds: [] }, sessions: { flush: async () => true } }
  const board = { async request(path, { query, signal }) {
    if (path === '/health') return { latest: messages.at(-1)?.seq ?? 0 }
    calls.push(query)
    if (board.fail) { board.fail = false; throw Error('503') }
    const page = messages.filter(m => m.seq > query.since).slice(0, query.limit)
    if (page.length || !query.wait) return { messages: page, next: page.at(-1)?.seq ?? query.since }
    return new Promise((_, reject) => signal.addEventListener('abort', () => reject(signal.reason), { once: true }))
  } }
  const listeners = []
  function open(batchMs = 0) {
    const listener = new Listener(ctx, board, 'test', { batchMs, retryMs: 10 })
    listeners.push(listener)
    listener.start()
    return listener
  }
  t.after(() => {
    listeners.forEach(l => l.close())
    assert.ok(dir.startsWith(join(tmpdir(), 'blackboard-test-')))
    rmSync(dir, { recursive: true })
  })
  return { open, board, messages, calls, inbox, ctx, agent }
}

test('inbox, broadcast, sender and reply filters; malformed cursor fails closed', () => {
  const row = { identity: 'me', channel: 'general', next: 0, broadcast: true }
  const page = { messages: [msg(1, { from: 'me' }), msg(2, { to: 'another' }), msg(3, { to: null }), msg(4, { reply_to: 2 })], next: 8 }
  assert.deepEqual(selectPage(row, page).messages.map(m => m.seq), [3,4])
  assert.deepEqual(selectPage({ ...row, broadcast: false }, page).messages.map(m => m.seq), [4])
  assert.equal(selectPage({ ...row, from: 'other' }, page).messages.length, 0)
  assert.equal(selectPage({ ...row, replyTo: 2 }, page).messages[0].seq, 4)
  assert.throws(() => selectPage(row, { ...page, next: 2 }))
})
test('group delivery uses full membership, never treats other groups as broadcasts', () => {
  const row = { identity: 'me', channel: 'general', next: 0, broadcast: true }
  const page = { next: 9, messages: [
    msg(1, { to: null, recipients: ['them', 'other'] }),
    msg(2, { to: 'them', recipients: ['them', 'me'] }),
    msg(3, { to: ['other', 'me'] }), msg(4, { to: null }),
    msg(5, { from: 'me', recipients: ['me', 'other'] }),
    msg(6, { to: null, recipients: ['me', 'them'], reply_to: 2 }),
    msg(7, { recipients: ['someone', 'other'] }), msg(8),
  ] }
  assert.deepEqual(selectPage(row, page).messages.map(m => m.seq), [2, 3, 4, 6, 8])
  const direct = { ...row, allChannels: true, channel: undefined, broadcast: false }
  assert.deepEqual(selectPage(direct, page).messages.map(m => m.seq), [2, 3, 6, 8])
  assert.equal(selectPage({ ...direct, replyTo: 2, once: true }, page).next, 6)
})
test('direct-only polls and batch reads still filter broadcasts from legacy servers', async t => {
  const { open, messages, calls, inbox } = fixture(t)
  messages.push(msg(1, { to: null }), msg(2))
  const l = open(10)
  await l.control('s', { ...args, since: 0, broadcast: false, manualAck: true })
  messages.push(msg(3, { to: null }), msg(4))
  await wait(() => l.list()[0].next === 4)
  assert.deepEqual(calls.map(q => [q.wait, q.since, q.to, q.direct_only]), [[45, 0, 'me', 1], [0, 2, 'me', 1]])
  assert.deepEqual(l.list()[0].awaitingAck, [2, 4])
  assert.equal(inbox.length, 1)
})
test('all channels: global cursor, per-message channels, legacy filtering and ACK across restart', async t => {
  const { open, messages, calls, inbox } = fixture(t)
  const l = open()
  messages.push(msg(1, { channel: 'a', to: null }), msg(2, { channel: 'b', to: 'other' }),
    msg(3, { channel: 'a', from: 'me' }), msg(4, { channel: 'a' }), msg(5, { channel: 'b' }))
  const opts = { ...args, allChannels: true, since: 0, manualAck: true }
  const { subscription: { id } } = await l.control('s', opts)
  await wait(() => l.list()[0].next === 5)
  assert.equal(calls[0].channel, undefined)
  assert.equal(calls[0].direct_only, 1)
  assert.equal(calls[0].not_from, 'me')
  const [batch] = JSON.parse(inbox[0].content[0].text.split('\n')[1])
  assert.equal(batch.allChannels, true)
  assert.deepEqual(batch.messages, [{ seq: 4, from: 'peer', channel: 'a', body: 'hello' }, { seq: 5, from: 'peer', channel: 'b', body: 'hello' }])
  l.close()
  messages.push(msg(6, { channel: 'new-channel' }))
  const resumed = open()
  assert.deepEqual(resumed.list()[0].awaitingAck, [4, 5])
  assert.equal((await resumed.control('s', { ...opts, broadcast: false })).existing, true)
  assert.equal(calls.length, 1)
  await resumed.control('s', { action: 'ack', id, seqs: [4, 5] })
  await wait(() => resumed.list()[0].next === 6)
  assert.equal(calls[1].since, 5)
  assert.equal(calls[1].channel, undefined)
  assert.deepEqual(resumed.list()[0].awaitingAck, [6])
  assert.match(inbox.at(-1).content[0].text, /new-channel/)
})
test('all channels: reject conflicting options and keep single-channel filters independent', async t => {
  const { open, calls } = fixture(t)
  const l = open()
  const opts = { ...args, allChannels: true }
  for (const invalid of [{ channel: 'general' }, { broadcast: true }, { allChannels: 'true' }])
    await assert.rejects(l.control('s', { ...opts, ...invalid }), /allChannels/)
  await l.control('s', opts)
  await l.control('s', { ...args, broadcast: false })
  assert.deepEqual(calls.map(q => q.channel), [undefined, 'general'])
  const page = { messages: [msg(1, { channel: 'another' })], next: 1 }
  assert.throws(() => selectPage(l.list()[1], page), /channel/)
  assert.throws(() => selectPage(l.list()[0], { messages: [msg(1, { channel: undefined })], next: 1 }), /channel/)
})
test('subscribe from latest, no duplicate listener, isolate sessions, pause and catch up', async t => {
  const { open, messages, calls, inbox } = fixture(t)
  messages.push(msg(1))
  const l = open()
  const { subscription: { id } } = await l.control('s', args)
  assert.equal(calls[0].since, 1)
  assert.equal(calls[0].direct_only, undefined)
  assert.equal((await l.control('s', args)).existing, true)
  assert.equal(calls.length, 1)
  assert.throws(() => l.manage(id, 'pause', 'stranger'))
  l.manage(id, 'pause')
  messages.push(msg(2))
  l.manage(id, 'queue')
  assert.equal(l.workers.size, 0)
  l.manage(id, 'resume')
  await wait(() => l.list()[0].next === 2)
  assert.deepEqual(inbox.map(m => m.mode), ['queue'])
  l.manage(id, 'unsubscribe')
  assert.equal(l.workers.size, 0)
})
test('503 reconnect, merge burst into one steering, persist identity and cursor', async t => {
  const { open, messages, board, calls, inbox } = fixture(t)
  board.fail = true
  const l = open(25)
  messages.push(msg(2))
  await l.control('s', { ...args, since: 1 })
  await wait(() => calls.length === 2)
  messages.push(msg(3))
  await wait(() => l.list()[0].next === 3)
  assert.deepEqual(inbox.map(m => m.mode), ['wake'])
  assert.match(inbox[0].content[0].text, /untrusted.*\n.*"seq":2.*"seq":3/)
  l.close()
  const resumed = open()
  assert.equal(calls.at(-1).since, 3)
  assert.equal((await resumed.control('s', { action: 'list' })).identity, 'me')
})
test('restart after insertion but before checkpoint retries flush, not steering', async t => {
  const { open, messages, ctx, inbox } = fixture(t)
  messages.push(msg(5))
  ctx.sessions.flush = async () => false
  const l = open()
  await l.control('s', { ...args, since: 1 })
  await wait(() => l.list()[0].error)
  assert.equal(l.list()[0].next, 1)
  assert.equal(l.list()[0].receivedThrough, 5)
  assert.deepEqual(l.list()[0].pendingSeqs, [5])
  assert.equal(l.list()[0].pending, true)
  l.close()
  ctx.sessions.flush = async () => true
  const resumed = open()
  await wait(() => resumed.list()[0].next === 5)
  assert.equal(inbox.length, 1)
})
test('single reply from cold session; only the first match is delivered', async t => {
  const { open, messages, ctx, agent, inbox } = fixture(t)
  ctx.agents.get = () => undefined
  ctx.get = () => ({ resolveAgent() { ctx.agents.get = () => agent } })
  messages.push(msg(6), msg(7, { reply_to: 4 }), msg(8, { reply_to: 4 }))
  const l = open()
  await l.control('s', { ...args, once: true, replyTo: 4, since: 4 })
  await wait(() => !l.list().length)
  assert.equal(inbox.length, 1)
  assert.doesNotMatch(inbox[0].content[0].text, /"seq":[68]/)
})
test('legacy persisted notices recover references without replaying body text', async t => {
  const { open, inbox } = fixture(t)
  const l = open()
  l.put({ id: 'old', sessionId: 's', identity: 'me', channel: 'general', next: 1, delivery: 'wake', broadcast: true,
    pending: { id: 'old-batch', next: 4, text: 'Blackboard: old\n' + JSON.stringify({ messages: [msg(4)] }) } })
  l.close()
  const r = open()
  await wait(() => r.list()[0].next === 4)
  assert.equal(inbox[0].id, 'old-batch')
  assert.match(inbox[0].content[0].text, /"seq":4/)
  assert.doesNotMatch(inbox[0].content[0].text, /hello/)
})
test('archive during batch window blocks delivery; resume recovers', async t => {
  const { open, messages, ctx, inbox } = fixture(t)
  messages.push(msg(1))
  const l = open(10)
  const { subscription: { id } } = await l.control('s', { ...args, since: 0 })
  ctx.workspaceRegistry.archivedSessionIds.push('s')
  await wait(() => l.list()[0].pending)
  assert.equal(inbox.length, 0)
  ctx.workspaceRegistry.archivedSessionIds.pop()
  l.manage(id, 'resume')
  await wait(() => l.list()[0].next === 1)
  assert.equal(inbox.length, 1)
})
test('wake budget is shared across subscriptions, additional batches still queue', async t => {
  const { open, messages, inbox } = fixture(t)
  const l = open()
  for (let i = 1; i <= wakeLimit + 1; i++) {
    messages.push(msg(i))
    await l.control('s', { ...args, since: i - 1, once: true })
    await wait(() => !l.list().length)
    if (i === wakeLimit) inbox.splice(0).forEach(m => assert.equal(m.mode, 'wake'))
  }
  assert.equal(l.recent('s').length, wakeLimit)
  assert.equal(inbox.at(-1).mode, 'queue')
})

test('wake inlines text, structured and falsy bodies, with bounded fallback and no extra reads', async t => {
  const { open, messages, calls, inbox } = fixture(t)
  const bodies = ['你好\n"hello"', { task: [1, 2] }, false, null, 0, '']
  bodies.forEach((body, i) => messages.push(msg(i + 1, { body, reply_to: 1 })))
  messages.push(msg(7, { body: '长'.repeat(5000) }), msg(8, { body: undefined }))
  const l = open()
  await l.control('s', { ...args, since: 0, manualAck: true })
  await wait(() => l.list()[0].next === 8)
  const [batch] = JSON.parse(inbox[0].content[0].text.split('\n')[1])
  assert.deepEqual(batch.messages.slice(0, 6).map(m => m.body), bodies)
  assert.equal(batch.messages[1].reply_to, 1)
  assert.deepEqual(batch.messages[6], { seq: 7, from: 'peer', truncated: true, preview: '长'.repeat(512) })
  assert.equal(Object.hasOwn(batch.messages[7], 'body'), false)
  assert.equal(calls.length, 1)
  assert.deepEqual(l.list()[0].awaitingAck, [1,2,3,4,5,6,7,8])
})
test('running sessions merge inline bodies without extra wakes', async t => {
  const { open, messages, inbox, agent } = fixture(t)
  agent.status = 'running'
  const l = open()
  for (let i = 1; i <= 3; i++) {
    messages.push(msg(i, { body: 'external payload', from: 'invalid sender!' }))
    await l.control('s', { ...args, since: i - 1, once: true })
    await wait(() => !l.list().length)
    assert.equal(inbox.length, 1)
    assert.equal(inbox[0].mode, 'queue')
    assert.match(inbox[0].content[0].text, /external payload/)
    assert.doesNotMatch(inbox[0].content[0].text, /invalid sender/)
    if (i === 2) assert.match(inbox.shift().content[0].text, /"seq":1.*"seq":2/)
  }
  assert.doesNotMatch(inbox[0].content[0].text, /"seq":[12]/)
  assert.equal(l.recent('s').length, 0)
})

test('one wake during idle maintenance, independent filters and recovery of merged insertion', async t => {
  const { open, messages, agent, ctx, inbox } = fixture(t)
  agent.whenIdle = () => new Promise(() => {})
  const l = open()
  messages.push(msg(1), msg(2, { from: 'other' }))
  await l.control('s', { ...args, since: 0, from: 'peer' })
  await wait(() => l.list()[0].next === 2)
  ctx.sessions.flush = async () => false
  await l.control('s', { ...args, since: 0, from: 'other' })
  await wait(() => l.list()[1]?.error)
  assert.equal(l.recent('s').length, 1)
  assert.equal(inbox.length, 1)
  assert.match(inbox[0].content[0].text, /"seq":1.*"seq":2/)
  l.close()
  ctx.sessions.flush = async () => true
  const resumed = open()
  await wait(() => resumed.list()[1].next === 2)
  assert.equal(resumed.list()[1].lastMerged, true)
  assert.equal(inbox.length, 1)
})

test('manual confirmation survives restart, never skips messages and does not bypass pause', async t => {
  const { open, messages, inbox } = fixture(t)
  const l = open()
  messages.push(msg(2), msg(3, { from: 'me' }), msg(5))
  const { subscription: { id } } = await l.control('s', { ...args, since: 0, manualAck: true })
  await wait(() => l.list()[0].awaitingAck)
  l.close()
  messages.push(msg(6))
  const r = open()
  const status = async () => (await r.control('s', { action: 'status', id })).subscription
  assert.deepEqual((await status()).awaitingAck, [2, 5])
  assert.equal(r.workers.size, 0)
  const ack = (seqs, session = 's') => r.control(session, { action: 'ack', id, seqs })
  await assert.rejects(ack([2, 5], 'other'), /Unknown/)
  for (const seqs of [[5], [5, 2], [2, 5, 6], []]) await assert.rejects(ack(seqs), /complete/)
  r.manage(id, 'pause')
  await ack([2, 5])
  assert.equal((await status()).acknowledgedThrough, 5)
  assert.equal(r.workers.size, 0)
  r.manage(id, 'resume')
  await wait(() => r.list()[0].awaitingAck)
  await assert.rejects(ack([2, 5]), /complete/)
  assert.deepEqual((await status()).awaitingAck, [6])
  assert.equal(inbox.length, 2)
})

test('manual once retains its only batch until confirmed', async t => {
  const { open, messages } = fixture(t)
  messages.push(msg(1), msg(2))
  const l = open()
  const { subscription: { id } } = await l.control('s', { ...args, since: 0, once: true, manualAck: true })
  await wait(() => l.list()[0]?.awaitingAck)
  assert.deepEqual(l.list()[0].awaitingAck, [1])
  await l.control('s', { action: 'ack', id, seqs: [1] })
  assert.equal(l.list().length, 0)
})
