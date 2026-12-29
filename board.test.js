import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { once } from 'node:events'
import { boardTools, createBoard } from './board.js'

async function fixture(t) {
  const calls = [], responses = []
  const server = createServer(async (req, res) => {
    const url = new URL(req.url, 'http://localhost')
    const raw = (await Array.fromAsync(req)).join('')
    calls.push({ method: req.method, path: decodeURIComponent(url.pathname),
      query: Object.fromEntries(url.searchParams), body: raw ? JSON.parse(raw) : undefined })
    const [body, status = 200] = responses.shift() ?? [{}, 500]
    if (status === 0) return
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(body))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(async () => {
    const closed = once(server, 'close')
    server.close()
    server.closeAllConnections()
    await closed
  })
  const board = createBoard(`http://127.0.0.1:${server.address().port}/`)
  return { ...board, calls, reply: (...args) => responses.push(args),
    note: (action, args) => board.run({ tool: 'note', action, identity: 'worker', key: 'task/计划', ...args }) }
}

test('search requires explicit support on every page and never probes unsupported servers', async t => {
  const { run, calls, reply } = await fixture(t)
  for (const search of [undefined, false, 'true', 1]) {
    reply(search === undefined ? {} : { capabilities: { search } })
    await assert.rejects(run({ tool: 'search', q: 'hello' }), /search support/)
  }
  assert.deepEqual(calls.map(c => c.path), Array(4).fill('/health'))
})

test('search preserves empty continuation pages, group metadata and opaque cursors', async t => {
  const { run, calls, reply } = await fixture(t)
  const args = { q: '验收 & QA', type: 'message', channel: 'dev', from: 'a', to: 'b',
    after: '2026-12-01', before: '2026-12-02T08:00:00+08:00', order: 'asc', limit: 1 }
  const hit = { type: 'message', seq: 12, recipients: ['b','c'], snippet: '验收' }
  const pages = [{ results: [], has_more: true, cursor: 'x+/=?&' }, { results: [hit], has_more: false, cursor: null }]
  let cursor
  for (const page of pages) {
    reply({ capabilities: { search: true } }); reply(page)
    const data = await run({ tool: 'search', identity: 'worker', ...args, cursor })
    assert.deepEqual(data, page)
    assert.deepEqual(calls.at(-1).query, { ...args, limit: '1', ...(cursor ? { cursor } : {}) })
    cursor = data.cursor
  }
  assert.deepEqual(calls.map(c => c.path), ['/health','/search','/health','/search'])
})

test('search returns note references without injecting general and rejects mixed filters', async t => {
  const { run, calls, reply } = await fixture(t)
  const args = { tool: 'search', q: '任务' }
  for (const invalid of [{ q: ' ' }, { limit: 101 }, { type: 'note', to: 'a' }, { type: 'message', prefix: 'x' },
    { channel: 'dev', prefix: 'x' }, { before: '2026-12-01T12:00:00' }, { cursor: 123 }])
    await assert.rejects(run({ ...args, ...invalid }))
  assert.equal(calls.length, 0)
  const hit = { type: 'note', key: 'task/1', version: 3, snippet: '任务' }
  reply({ capabilities: { search: true } }); reply({ results: [hit], has_more: false, cursor: null })
  assert.deepEqual((await run({ ...args, prefix: 'task/' })).results, [hit])
  assert.deepEqual(calls[1].query, { q: '任务', prefix: 'task/', type: 'all', order: 'desc', limit: '20' })
  reply({ capabilities: { search: true } }); reply({ results: [], has_more: true })
  await assert.rejects(run(args), /Invalid search response/)
})

test('board tools and read filters preserve server cursor even when locally filtered', async t => {
  assert.deepEqual(boardTools.map(x => x.name), ['blackboard_read', 'blackboard_post', 'blackboard_note', 'blackboard_search'])
  const { run, reply, calls } = await fixture(t)
  const item = { seq: 12, from: 'a', reply_to: 4, body: 'hello' }
  reply({ messages: [item, { ...item, seq: 13, from: 'b' }], next: 17, latest: 19 })
  assert.deepEqual(await run({ tool: 'read', identity: 'worker', mine: true, others: true,
    channel: 'dev', from: 'a', replyTo: 4, since: 0 }), { messages: [item], next: 17, latest: 19 })
  assert.deepEqual(calls[0].query, { to: 'worker', not_from: 'worker', channel: 'dev', since: '0', limit: '20' })
  reply({ messages: [item], next: 17 })
  await run({ tool: 'read' })
  assert.equal(calls[1].query.tail, '20')
  reply({ channels: [{ channel: 'dev' }, { channel: 'general' }] })
  assert.deepEqual(await run({ tool: 'read', action: 'channels', limit: 1 }), { channels: [{ channel: 'dev' }], nextOffset: 1 })
  reply({ ok: true })
  assert.equal((await run({ tool: 'read', action: 'health' })).ok, true)
})

test('text, JSON and replies are serialized explicitly; invalid inputs never post', async t => {
  const { run, calls, reply } = await fixture(t)
  const msg = { tool: 'post', identity: 'worker', body: '{"count":0}' }
  reply({ seq: 10 })
  assert.equal((await run(msg)).seq, 10)
  assert.deepEqual(calls[0].body, { from: 'worker', channel: 'general', body: msg.body })
  reply({ seq: 11 })
  await run({ ...msg, json: true, to: 'other', replyTo: 8 })
  assert.deepEqual(calls[1].body, { from: 'worker', channel: 'general', body: { count: 0 }, to: 'other', reply_to: 8 })
  assert.equal(calls[1].method, 'POST')
  assert.equal(calls[1].path, '/messages')
  await assert.rejects(run({ ...msg, json: true, body: '{' }), /Invalid JSON/)
  await assert.rejects(run({ ...msg, to: '' }), /identity/)
  await assert.rejects(run({ ...msg, replyTo: -1 }), /replyTo/)
  assert.equal(calls.length, 2)
})

test('post requests compact receipts and strips legacy echoes even for large JSON', async t => {
  const { run, calls, reply } = await fixture(t)
  const body = { text: 'x'.repeat(96000) }
  const args = { tool: 'post', identity: 'worker', body: JSON.stringify(body), json: true }
  reply({ ok: true, seq: 12 }, 201)
  reply({ seq: 13, channel: 'general', from: 'worker', body, ts: '2026-12-29T00:00:00Z' }, 201)
  for (const seq of [12, 13]) {
    assert.deepEqual(await run(args), { ok: true, seq })
    assert.deepEqual(calls.at(-1), { method: 'POST', path: '/messages', query: { compact: '1' },
      body: { channel: 'general', from: 'worker', body } })
  }
  assert.equal(calls.length, 2)
})

test('post never retries HTTP errors or uncertain receipts', async t => {
  const { run, calls, reply } = await fixture(t)
  const post = () => run({ tool: 'post', identity: 'worker', body: 'hello' })
  reply({}, 503)
  await assert.rejects(post(), { status: 503 })
  for (const invalid of [{ ok: true }, { seq: 0 }, { seq: 1, ok: false }, null]) {
    reply(invalid, 201)
    await assert.rejects(post(), /check channel history/)
  }
  assert.equal(calls.length, 5)
})

test('group post uses one request and one seq; invalid recipients never broadcast', async t => {
  const { run, calls, reply } = await fixture(t)
  const post = to => run({ tool: 'post', identity: 'lead', to, body: 'review', replyTo: 7 })
  const full = Array.from({ length: 64 }, (_, i) => `r-${i}`)
  for (const to of [[], null, 'a,', ['a', ' '], ['a', 1], ['a,b'], [...full, 'extra']])
    await assert.rejects(post(to), /identity|recipients/)
  assert.equal(calls.length, 0)
  for (const [to, expected] of [['a, b,a', ['a', 'b']], [['a', 'a'], 'a'], [full, full]]) {
    const seq = calls.length + 10
    reply({ seq, to: expected })
    assert.deepEqual(await post(to), { ok: true, seq })
    assert.deepEqual(calls.at(-1).body, { channel: 'general', from: 'lead', body: 'review', to: expected, reply_to: 7 })
  }
  assert.equal(calls.length, 3)
})

test('version preconditions, conflict and deletion are protected', async t => {
  const { note, reply, calls } = await fixture(t)
  for (const action of ['delete', 'set', 'restore']) await assert.rejects(note(action), /ifVersion/)
  reply({ version: 1, value: { ok: true } })
  assert.deepEqual(await note('set', { ifVersion: 0, value: '{"ok":true}', json: true }), { version: 1 })
  assert.deepEqual(calls[0], { path: '/notes/task/计划', method: 'PUT', query: {}, body: { by: 'worker', if_version: 0, value: { ok: true } } })
  reply({ error: 'conflict' }, 409)
  reply({ version: 3, updated_at: '2026-12-22T02:00:00Z', value: 'untrusted' })
  await assert.rejects(note('set', { ifVersion: 1, value: 'new' }), { status: 409, currentVersion: 3,
    updatedAt: '2026-12-22T02:00:00.000Z', message: /currentVersion=3; updatedAt=2026-12-22T02:00:00.000Z$/ })
  assert.equal(calls[2].method, 'GET')
  reply({ deleted: true, version: 4 })
  await note('delete', { ifVersion: 3 })
  assert.equal(calls[3].method, 'DELETE')
  assert.deepEqual(calls[3].query, { by: 'worker', if_version: '3' })
  reply({}, 428); reply({}, 404)
  await assert.rejects(note('delete', { ifVersion: 1 }), { status: 428 })
  assert.deepEqual(calls.slice(4).map(c => c.method), ['DELETE', 'GET'])
})

test('history, recycle bin, restore with original JSON value and deletion lock', async t => {
  const { note, reply, calls } = await fixture(t)
  reply({ versions: [{ version: 4, deleted: true }, { version: 3 }] })
  assert.equal((await note('history')).versions.length, 2)
  assert.equal(calls[0].query.history, '1')
  reply({ notes: [{ version: 4, last_version: 3 }] })
  const [deleted] = (await note('trash', { prefix: 'task/' })).notes
  assert.deepEqual(calls[1].query, { prefix: 'task/', deleted: '1' })
  reply({ version: 3, value: false })
  reply({ version: 5 })
  assert.equal((await note('restore', { version: deleted.last_version, ifVersion: deleted.version })).version, 5)
  assert.deepEqual(calls[2].query, { version: '3' })
  assert.deepEqual(calls[3].body, { by: 'worker', if_version: 4, value: false })
  reply({ version: 4, deleted: true })
  await assert.rejects(note('restore', { version: 4, ifVersion: 5 }), /recoverable/)
  assert.equal(calls.length, 5)
})

test('incremental lists and multi-key get distinguish missing from failure', async t => {
  const { note, reply, calls } = await fixture(t)
  reply({ notes: [] })
  const updatedAfter = '2026-12-22T00:00:00Z'
  await note('list', { prefix: 'task/', values: true, updatedAfter })
  assert.deepEqual(calls[0].query, { prefix: 'task/', updated_after: updatedAfter, values: '1' })
  const args = { key: undefined, keys: ['task/ok', 'task/missing'] }
  reply({ key: 'task/ok', value: 'OK' })
  reply({}, 404)
  assert.deepEqual(await note('get', args), { notes: [{ key: 'task/ok', value: 'OK' }], missing: ['task/missing'] })
  reply({}, 503)
  await assert.rejects(note('get', args), { status: 503 })
})

test('get ignores list limit while list actions enforce the item count', async t => {
  const { run, reply, calls } = await fixture(t)
  const read = boardTools.find(tool => tool.name === 'blackboard_read')
  assert.equal(read.parameters.properties.limit.maximum, undefined)
  const get = { tool: 'read', action: 'get', seq: 9629, limit: 16000 }
  const message = { seq: 9629, body: 'x'.repeat(17000) }
  reply(message)
  assert.deepEqual(await run(get), message)
  assert.equal(calls[0].path, '/messages/9629')
  assert.deepEqual(calls[0].query, {})
  await assert.rejects(run({ ...get, offset: -1 }), /Invalid offset/)
  for (const action of [undefined, 'messages', 'channels']) {
    for (const limit of [0, 1.5, 201, 16000])
      await assert.rejects(run({ tool: 'read', action, limit }), /1–200.*not characters.*action=get/)
  }
  assert.equal(calls.length, 1)
})

test('bounded list and chunked retrieval do not lose the omitted message cursor', async t => {
  const { run, reply } = await fixture(t)
  const message = { seq: 23, body: 'x'.repeat(60_000) }
  reply({ messages: [message, { seq: 25 }], next: 27 })
  const data = await run({ tool: 'read', since: 22 })
  assert.equal(data.next, 23)
  assert.equal(data.messages[0].truncated, true)
  assert.ok(JSON.stringify(data).length < 1000)
  reply(message)
  reply(message)
  const get = { tool: 'read', action: 'get', seq: 23, limit: 16000 }
  const first = await run(get)
  const second = await run({ ...get, offset: first.nextOffset })
  assert.deepEqual(JSON.parse(first.chunk + second.chunk), message)
  assert.equal(second.nextOffset, undefined)
})

test('raw long-poll request carries wait, accepts cancellation and enforces deadline', async t => {
  const { request, calls, reply } = await fixture(t)
  reply({ messages: [], next: 10 })
  await request('/messages', { query: { since: 0, wait: 50 } })
  assert.deepEqual(calls[0].query, { since: '0', wait: '50' })
  await assert.rejects(request('/health', { signal: AbortSignal.abort() }), { name: 'AbortError' })
  reply({}, 0)
  await assert.rejects(request('/messages', { timeout: 30 }), { name: 'TimeoutError' })
})
