// Queue/adapter domain tests only. No Gateway principal or browser is simulated.
import {test} from 'node:test'
import assert from 'node:assert/strict'
import {randomUUID,generateKeyPairSync} from 'node:crypto'
import {createRequire} from 'node:module'
import {join} from 'node:path'
import {pathToFileURL} from 'node:url'
import {bindScope,isScopeGrant} from './scope.mjs'
import {sha} from './wire.mjs'
import {ownerStream} from './owner-stream.mjs'
function fixture(){
  const public_key=generateKeyPairSync('ed25519').publicKey.export({format:'der',type:'spki'})
  const m={origin:'http://127.0.0.1:17908',public_key:public_key.toString('base64url'),server_key_id:sha(public_key),board_id:randomUUID(),migration_id:randomUUID(),migration_epoch:1,log_generation:randomUUID()}
  const id='A',session={header:{id,isSeeded:false,createdAt:2},inheritedEventCount:0,seq:3,id},agent={id,session}
  const life=new AbortController(),caller=new AbortController(),stream=new AbortController()
  const exec={agent,callId:'root',rootCallId:'root',signal:caller.signal}
  const host={agents:new Map([[id,agent]]),profileContext:{dir:'/isolated/profile'},workspaceRegistry:{archivedSessionIds:[]}}
  const d={operation:'create',name:'example',key_id:sha('new-key'),request_id:randomUUID(),request_digest:sha('first'),requested_scopes:[]}
  const captured=[]
  const bridge={confirm:async (a,c,intent,signal,guard)=>{assert.equal(a,agent);assert.equal(c,exec.callId);assert.ok(guard()&&!signal.aborted);captured.push(intent);return {intent_id:intent.intent_id,signal:stream.signal,guard:()=>!stream.signal.aborted,finish:()=>{}}}}
  const bind=()=>bindScope(host,exec,life.signal,()=>m,bridge)
  return {m,d,bind,host,exec,life,caller,stream,agent,session,bridge,captured}
}
const denied={code:'owner_proof_unavailable'}
test('agent uploads: operator opt-in tolerates job notices, only for signed file writes',async()=>{
  const {uploadPolicy}=await import('./native.mjs')
  const x=fixture(),events=[{type:'user/message',data:{source:{kind:'user'}}}]
  x.host.agents.turnBoundaryOf=()=>({openTurnStartSeq:1})
  x.session.snapshotEvents=()=>events
  const policy=(enabled,name='blackboard_file',action='upload')=>uploadPolicy(x.host,x.agent,enabled,name,action)
  const file={...x.d,operation:'file',identity_id:randomUUID(),identity_version:1,credential_version:1,file_name:'demo.bin',size:5,sha256:sha('bytes','hex'),audience:{kind:'channel',channel_id:'general'}}
  assert.ok(policy(false)(file))
  events.push({type:'user/message',data:{source:{kind:'tool-jobs',form:'notice',summary:'finished'}}})
  for(const enabled of [false,undefined,'true',1])assert.equal(policy(enabled)(file),false)
  for(const [name,action] of [['blackboard_file','save'],['blackboard_login','login'],['blackboard_channel','join'],['blackboard_note','put']])assert.equal(policy(true,name,action),null)
  const b=bindScope(x.host,x.exec,x.life.signal,()=>x.m,null,policy(true))
  await assert.rejects(b.authorize(x.d),/direct_request_required/)
  const grant=await b.authorize(file)
  assert.equal(x.captured.length,0);assert.equal(grant.sha256,file.sha256)
  assert.ok(grant.consume());assert.ok(!grant.consume());x.life.abort();assert.ok(!grant.guard())
  events.length=0;assert.ok(policy(true)(file));assert.ok(!policy(false)(file))
})
test('scope: owner-stream result bound to one short-lived intent; frozen details, single use',async()=>{
 const x=fixture(),s=x.bind(),details=x.d
 const grant=await s.authorize(details)
 assert.ok(isScopeGrant(grant));assert.equal(grant.scope,s.scope);assert.equal(grant.request_digest,x.d.request_digest)
 assert.equal(x.captured.length,1);assert.ok(Object.isFrozen(x.captured[0].requested_scopes))
 assert.ok(!isScopeGrant({...grant}));assert.ok(!isScopeGrant(true))
 details.requested_scopes.push('other');assert.deepEqual(grant.requested_scopes,[])
 await assert.rejects(s.authorize({...details,requested_scopes:[]}),denied)
 assert.equal(grant.consume(),true);assert.equal(grant.consume(),false);assert.equal(grant.guard(),true)
 grant.finish();assert.equal(isScopeGrant(grant),false);assert.equal(grant.guard(),false);assert.ok(grant.signal.aborted)
})
test('scope: no bridge, boolean or replayed answers, model fields, malformed requests fail closed',async()=>{
 const x=fixture();const unbound=bindScope(x.host,x.exec,x.life.signal,()=>x.m)
 await assert.rejects(unbound.authorize(x.d),denied)
 for(const response of [true,{allowed:true},null,{intent_id:randomUUID()}]){
   x.bridge.confirm=async()=>response;await assert.rejects(x.bind().authorize(x.d),denied)
 }
 const y=fixture(),s=y.bind();let old
 const orig=y.bridge.confirm;y.bridge.confirm=async(...args)=>old??=await orig(...args)
 const prior=await s.authorize(y.d);prior.finish();await assert.rejects(s.authorize(y.d),denied)
 for(const extra of [{sessionId:'X'},{body:'do not send'},{privateKey:'secret'},{scope:'other'},{operation:'unknown'},{key_id:'bad'},{request_digest:'wrong'},{requested_scopes:[{channel_id:'x',role:'owner'}]},{channel:'x\ncopy'},{name:'abc '},{identity_id:randomUUID()}]){
   await assert.rejects(s.authorize({...y.d,...extra}),{code:'invalid_intent'})
 }
})
test('scope: seeded roots are independent and cannot migrate legacy credentials',async()=>{
 const x=fixture(),ordinary=x.bind();x.session.header.isSeeded=true;x.session.inheritedEventCount=1
 const first=x.bind();assert.ok(first.seeded);assert.notEqual(first.scope,ordinary.scope);assert.equal(ordinary.guard(),false)
 assert.equal(x.bind().scope,first.scope)
 await assert.rejects(first.authorize({...x.d,operation:'migration',source_snapshot_id:sha('old','hex')}),{code:'fresh_enrollment_required'})
 assert.equal(x.captured.length,0)
 const child=await first.authorize(x.d);assert.equal(child.seeded,true);child.finish()
})
test('scope: mismatched ids, delegates, archives, ambiguous lineage and nested calls rejected before bridge',()=>{
 for(const mutate of [x=>x.exec.rootCallId='other',x=>x.agent.id='B',x=>x.session.id='B',x=>x.session.header.id='B',x=>x.session.header.parentSession='parent',x=>x.session.header.parentSession=null,x=>x.session.header.origin='side',x=>x.session.header.origin='rewind',x=>x.session.header.origin='subagent',x=>x.session.header.delegationDepth=1,x=>x.session.header.delegationDepth=null,x=>x.session.header.createdAt=undefined,x=>delete x.session.header.isSeeded,x=>x.session.inheritedEventCount=1,x=>x.session.header.isSeeded=true,x=>{x.session.header.isSeeded=true;x.session.inheritedEventCount=4},x=>x.host.workspaceRegistry.archivedSessionIds.push('A'),x=>x.host.agents.clear()]){
   const x=fixture();mutate(x);assert.throws(x.bind,{code:'ineligible'});assert.equal(x.captured.length,0)
 }
})
test('scope: profile, registry, object, manifest, hot reload and carrier loss invalidate in-flight decisions and held grants',async()=>{
 for(const mutate of [x=>x.host.profileContext.dir='elsewhere',x=>x.host.agents.set('A',{...x.agent}),x=>x.agent.session={...x.session},x=>x.session.header.createdAt++,x=>x.host.workspaceRegistry.archivedSessionIds.push('A'),x=>x.life.abort(),x=>x.caller.abort(),x=>x.stream.abort(),x=>x.m.migration_epoch++,x=>x.m.board_id=randomUUID(),x=>x.m.server_key_id=sha('wrong')]){
  const x=fixture(),s=x.bind(),p=s.authorize(x.d);mutate(x);await assert.rejects(p,denied)
  const y=fixture(),g=await y.bind().authorize(y.d);mutate(y);assert.equal(g.guard(),false);assert.equal(g.consume(),false);assert.equal(g.signal.aborted,true)
 }
})
test('scope: expiry enforced before delayed timer tick',async t=>{
 let now=0;t.mock.method(performance,'now',()=>now)
 const x=fixture(),s=x.bind(),g=await s.authorize(x.d);now=120000;assert.equal(g.consume(),false);assert.ok(g.signal.aborted)
})
test('scope: whitelisted operations disclose routing only, never message, note or file content',async()=>{
 const x=fixture(),s=x.bind(),base={...x.d,identity_id:randomUUID(),credential_version:1,identity_version:1}
 for(const op of [{operation:'activate'},{operation:'message',channel:'general',recipients:[randomUUID()]},{operation:'note',key:'demo/状态',action:'put',if_version:0},{operation:'channel',action:'join',channel_id:'dev',change:{}},{operation:'file',file_name:'one.txt',size:5,sha256:sha('bytes','hex'),audience:{kind:'direct',recipients:[{identity_id:randomUUID(),credential_version:1}]}}]){
   const g=await s.authorize({...base,...op});assert.equal(g.operation,op.operation);assert.equal(g.consume(),true);g.finish()
   await assert.rejects(s.authorize({...base,...op,body:'secret'}),{code:'invalid_intent'})
 }
})
const sdk=process.env.BB_TEST_SDK
test('SDK: dedicated v2 owner stream is selector-free, fails closed without invocation and disposes',{skip:!sdk},async()=>{
  const load=async n=>import(pathToFileURL(createRequire(join(sdk,'package.json')).resolve('@deepseek-ai/'+n)))
  const {Context}=await load('cordis'),{default:Registry}=await load('dsh-typert-registry'),{default:Gateway}=await load('dsh-api-gateway')
  const ctx=new Context(),x=fixture()
  try{
    await ctx.plugin(Registry)
    const gateway=new Gateway(ctx,{}),bridge=ownerStream(await load('dsh-typert-protocol'),x.life.signal)
    const scope=ctx.plugin(bridge.service);await scope
    const descriptor=()=>gateway.resolveDescriptor('blackboardV2Owner','listen','blackboardV2Owner/listen')
    assert.equal(descriptor().mode,'stream');assert.deepEqual(descriptor().parameters,[])
    assert.deepEqual(await Array.fromAsync(ctx.get('blackboardV2Owner').listen(x.caller.signal)),[{state:'denied'}])
    await assert.rejects(bindScope(x.host,x.exec,x.life.signal,()=>x.m,bridge).authorize(x.d),denied)
    await scope.dispose();assert.throws(descriptor)
  }finally{x.life.abort();await ctx.fiber.dispose()}
})
test('scope: actual SDK forks use distinct stable local namespaces and reject parent-linked variants',{skip:!sdk},async t=>{
 const load=async n=>import(pathToFileURL(createRequire(join(sdk,'package.json')).resolve('@deepseek-ai/'+n)))
 const {Context}=await load('cordis'),{default:Data}=await load('dsh-session-data-persisted'),{default:Store}=await load('dsh-session-store')
 const ctx=new Context(),x=fixture(),clean=[]
 t.after(async()=>{try{for(const f of clean.reverse())await f()}finally{await ctx.fiber.dispose()}})
 await ctx.plugin(Data);await ctx.plugin(Store);assert.equal(ctx.get('sessionPersistence'),undefined)
 async function make(id,parent,meta){
  const d=parent?await parent.session.readonlyView().fork(id,{at:parent.at,meta}):await ctx.sessionData.create(id)
  clean.push(()=>d.close());const session=ctx.sessions.prepare(d,{mode:'create'});await d.flush();clean.push(ctx.sessions.enter(session));ctx.sessions.announce(session)
  const at=session.append('user/message',{id:randomUUID(),role:'user',content:[{type:'text',text:'synthetic'}],source:{kind:'user'}},{surfaceOp:'append'}).seq
  await ctx.sessions.flush(session);const agent={id,session,at};x.host.agents.set(id,agent);return agent
 }
 const A=await make('root'),B=await make('fork',A),C=await make('fork2',B),old=await make('legacy',A,{parentSession:A.id})
 const bind=agent=>bindScope(x.host,{...x.exec,agent},x.life.signal,()=>x.m)
 assert.equal(bind(A).seeded,false);assert.equal(bind(B).seeded,true);assert.equal(bind(C).seeded,true)
 assert.equal(new Set([A,B,C].map(a=>bind(a).scope)).size,3);assert.throws(()=>bind(old),{code:'ineligible'})
})
