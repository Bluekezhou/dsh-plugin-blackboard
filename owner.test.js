import test from 'node:test'
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { eligibleAgent, ownerService, unavailableCommand } from './owner.js'

test('the ordinary slash command cannot perform any identity operation', async () => {
  for (const rawInput of ['status','doctor','onboard demo','resume','continue','cancel','register demo','confirm','pin','unpin','disable']) {
    assert.equal((await unavailableCommand.handler({rawInput})).kind,'error')
  }
})

test('only explicit operations on active non-derived selected main sessions are eligible', () => {
  const header = {id:'current',isSeeded:false}
  const current = {id:'current',session:{id:'current',header}}
  const host = {agents:new Map([['current',current]]),workspaceRegistry:{archivedSessionIds:[]}}
  const lookup = (op,id='current') => eligibleAgent(host, i=>i==='current', id, op)
  const fp = 'A'.repeat(43)
  for (const op of ['status','doctor','onboard demo',`resume ${fp}`,`continue ${fp}`,`cancel ${fp}`,'register demo',`confirm ${fp}`,`disable ${fp}`,`pin bob ${fp}`,`unpin bob ${fp}`]) assert.equal(lookup(op),current)
  for (const op of ['approve demo','register demo extra','status\nregister demo','pin bob short','status ',null,{}]) assert.equal(lookup(op),undefined)
  assert.equal(eligibleAgent(host,()=>false,'current','status'),undefined)
  assert.equal(lookup('status','other'),undefined)
  for (const change of [{origin:'subagent'},{isSeeded:true},{id:'other'},{delegationDepth:1},{parentSession:'other'}]) {
    current.session.header={...header,...change}
    assert.equal(lookup('status'),undefined)
  }
  current.session.header=header
  host.workspaceRegistry.archivedSessionIds.push('current')
  assert.equal(lookup('status'),undefined)
})

const sdk=process.env.BB_TEST_SDK
test('real SDK discovers only the fixed RPC and refuses calls outside a Remote invocation', {skip:!sdk}, async () => {
  const require=createRequire(join(sdk,'package.json'))
  const load=name=>import(pathToFileURL(require.resolve('@deepseek-ai/'+name)))
  const {Context}=await load('cordis')
  const {default:Typert}=await load('dsh-typert-registry')
  const {default:Gateway}=await load('dsh-api-gateway')
  const {remoteMethods}=await load('dsh-typert-protocol')
  const ctx=new Context()
  try {
    await ctx.plugin(Typert)
    const gw=new Gateway(ctx,{})
    const resolve=()=>gw.resolveDescriptor('blackboardIdentity','manage','blackboardIdentity/manage')
    assert.throws(resolve)
    const scope=ctx.plugin(ownerService(ctx,()=>assert.fail('checked session before owner'),()=>assert.fail('unexpected write')))
    await scope
    const desc=resolve()
    assert.equal(desc.service,'blackboardIdentity')
    assert.deepEqual(desc.parameters.map(p=>[p.wire,p.source]),[['sessionId','json'],['operation','json']])
    assert.equal(desc.cancellation.parameter,'signal')
    const service=ctx.get('blackboardIdentity')
    assert.deepEqual(remoteMethods(service).map(m=>m.method),['manage'])
    const result=await service.manage('current','status',AbortSignal.timeout(1000))
    assert.equal(result.kind,'error'); assert.match(result.text,/owner RPC/)
    assert.equal((await service.manage('current','onboard demo',AbortSignal.timeout(1000))).kind,'error')
    await scope.dispose()
    assert.throws(resolve)
  } finally { await ctx.fiber.dispose() }
})
