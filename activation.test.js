import test from 'node:test'
import assert from 'node:assert/strict'
import { AgentToolRegistry } from '@deepseek-ai/dsh-tools/pipeline'
import Blackboard, { activateOnDemand, boardUrl } from './index.js'
import manifest from './package.json' with { type: 'json' }

test('single package exports the composer entry without requiring a gateway for anonymous tools', () => {
  assert.equal(manifest.dsh.client.platform, 'web')
  assert.equal(manifest.exports['./client'], './client.js')
  assert.ok(manifest.files.includes('client.js'))
  assert.ok(!manifest.files.includes('acceptance'))
  assert.equal(Blackboard.inject.includes('typertGateway'), false)
})

test('explicit endpoint overrides local bb config, missing file uses loopback', () => {
  const read = () => 'url=http://board.example:7908\r\n'
  assert.equal(boardUrl({ url: 'https://custom.example' }, read), 'https://custom.example')
  assert.equal(boardUrl({}, read), 'http://board.example:7908')
  assert.equal(boardUrl({}, () => { throw Object.assign(Error(), { code: 'ENOENT' }) }), 'http://127.0.0.1:7908')
  assert.throws(() => boardUrl({}, () => 'url='), /Missing url/)
})

test('tools appear only for successful skill loads, direct invocations and restored sessions', () => {
  const registry = new AgentToolRegistry()
  const names = ['blackboard_subscribe','blackboard_read','blackboard_note','blackboard_post','blackboard_search']
  for (const name of names) registry.register({ name, parameters: { type: 'object' }, description: name,
    output: { schema: { type: 'object' }, render: () => [] }, execute: async () => ({}) })
  const events = {}
  const create = (id, tools) => ({ id, session: { id, header: {}, requestHeader: () => ({ tools }) } })
  const a = create('a'), b = create('b'), c = create('c'), child = create('child')
  child.session.header.delegationDepth = 1
  const agents = [a,b,c,child]
  const ctx = { on(key, f) { events[key] = f }, agents: { list: () => agents, get: id => agents.find(a => a.id === id) },
    skills: { registerProvider: create => assert.equal(create().name, 'dsh-blackboard-fallback') }, tools: { include: r => assert.equal(r, registry) } }
  activateOnDemand(ctx, registry, { state: { rows: { sub: { sessionId: 'c' } } } })
  const visible = a => registry.getAll(a).map(t => t.name)
  const load = (agent, name, isError = false) => events['tools/result']({ agent, name: 'skill', arguments: { name } }, { isError })
  assert.deepEqual(visible(a), [])
  assert.deepEqual(visible(c), names)
  load(a, 'agent-blackboard', true); load(a, 'blackboard', true); load(a, 'office')
  assert.deepEqual(visible(a), [])
  load(a, 'agent-blackboard')
  assert.deepEqual(visible(a), names)
  assert.deepEqual(visible(b), [])
  events['session/event'](b.session, { type: 'user/message', data: { source: { kind: 'skill-invocation', name: 'agent-blackboard', form:'instructions' } } })
  assert.deepEqual(visible(b), names)
  load(child, 'agent-blackboard')
  assert.deepEqual(visible(child), names.slice(1))
  const old = create('old'), direct = create('direct')
  agents.push(old,direct)
  load(old, 'blackboard')
  events['session/event'](direct.session, {type:'user/message',data:{source:{kind:'skill-invocation',name:'blackboard',form:'instructions'}}})
  assert.deepEqual(visible(old), names)
  assert.deepEqual(visible(direct), names)
  const d = create('d', [{name:'blackboard_post'}])
  events['agent/created']({agent:d})
  assert.deepEqual(visible(d), names)
})
