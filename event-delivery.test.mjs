import test from 'node:test'
import assert from 'node:assert/strict'
import {randomUUID} from 'node:crypto'
import {sha} from './wire.mjs'
import {eventDelivery} from './event-delivery.mjs'

function fixture(status='idle'){
  const id=randomUUID(),events=[],calls=[],inbox={nextStep:[],nextTurn:[]}
  const session={id,ownEvents:()=>events}
  function insert(method,row){
    calls.push(method);inbox.nextStep.push(row)
    events.push({type:'agent/inbox/spliced',data:{inserted:[row]}})
  }
  const agent={id,session,status,inbox,steer:r=>insert('steer',r),inject:r=>insert('inject',r)}
  const ctx={agents:new Map([[id,agent]]),workspaceRegistry:{archivedSessionIds:[]},sessions:{flush:async s=>s===session}}
  const abort=new AbortController(),life=new AbortController()
  const binding={scope:sha(id),guard:()=>true,signal:life.signal}
  const batch={id:randomUUID(),refs:[{seq:2,digest:sha('first')},{seq:5,digest:sha('second')}],signal:abort.signal}
  const open=()=>eventDelivery(ctx,agent,binding)
  const admit=()=>events.push({type:'user/message',data:inbox.nextStep.shift()})
  return {open,admit,ctx,agent,binding,batch,events,calls,inbox,abort,life,...open()}
}

test('reference-only notice, one wake across concurrent dispatch and reopen, admission required',async()=>{
  const f=fixture(),{batch,inbox}=f
  const secret={body:'private body',channel:'secret channel',filename:'private.pdf',fingerprint:'private key id',token:'opaque capability'}
  Object.assign(batch.refs[0],secret)
  assert.equal(f.progress(batch),'absent')
  assert.deepEqual(await Promise.all([f.deliver(batch),f.open().deliver(batch)]),[true,true])
  const row=inbox.nextStep[0],text=row.content[0].text
  for(const value of [...Object.values(secret),f.binding.scope,...batch.refs.map(r=>r.digest)])assert.ok(!JSON.stringify(row).includes(value))
  assert.match(text,/original session.*blackboard_inbox action=resolve.*batch_id.*Never automatically approve, download or reply.*action=ack.*exact seqs.*processed:true/)
  const ref=JSON.parse(text.split('\n').at(-1))
  assert.equal(ref.batch_id,batch.id);assert.deepEqual(ref.seqs,[2,5])
  assert.equal(f.progress(batch),'queued');assert.equal(f.mayAck(batch),false)
  f.admit();assert.equal(f.open().progress(batch),'admitted');assert.equal(f.open().mayAck(batch),true)
  assert.equal(await f.open().deliver(batch),true);assert.deepEqual(f.calls,['steer'])
  inbox.nextTurn.push(row);assert.equal(f.mayAck(batch),false)
})

test('busy injection, failed flush retried without wake, cancelled queue never auto-replayed',async()=>{
  const f=fixture('running'),{batch}=f
  f.ctx.sessions.flush=async()=>false
  assert.equal(await f.deliver(batch),false)
  f.agent.status='idle';f.ctx.sessions.flush=async()=>true
  assert.equal(await f.deliver(batch),true)
  f.inbox.nextStep.pop()
  assert.equal(f.progress(batch),'delivery_uncertain');assert.equal(f.mayAck(batch),false)
  assert.equal(await f.open().deliver(batch),false);assert.deepEqual(f.calls,['inject'])
})

test('recheck after flush; neither queue nor admission without own insertion is proof',async()=>{
  const f=fixture(),{batch}=f
  f.ctx.sessions.flush=async()=>{f.admit();return true}
  assert.equal(await f.deliver(batch),true);assert.ok(f.mayAck(batch))
  f.events.shift();assert.equal(f.progress(batch),'delivery_uncertain');assert.equal(f.mayAck(batch),false)
  const g=fixture();g.ctx.sessions.flush=async()=>{g.events.length=0;return true}
  assert.equal(await g.deliver(g.batch),false);assert.equal(g.progress(g.batch),'delivery_uncertain')
})

test('same id with changed digest, sequence, source or scope cannot reuse evidence',async()=>{
  const f=fixture(),{batch}=f
  await f.deliver(batch);f.admit()
  for(const patch of [{seq:3},{digest:sha('changed')}]){
    const other={...batch,refs:[{...batch.refs[0],...patch},batch.refs[1]]}
    await assert.rejects(f.deliver(other),/batch_collision/);assert.equal(f.mayAck(other),false)
  }
  const other=eventDelivery(f.ctx,f.agent,{...f.binding,scope:sha('other')})
  assert.throws(()=>other.progress(batch),/batch_collision/)
  f.events.at(-1).data.source.kind='other';assert.equal(f.mayAck(batch),false)
  await assert.rejects(f.deliver(batch),/batch_collision/);assert.deepEqual(f.calls,['steer'])
})

test('session and grant invalidation during flush stop delivery and later acknowledgement',async()=>{
  for(const change of [f=>f.abort.abort(),f=>f.life.abort(),f=>f.binding.guard=()=>false,f=>f.binding.scope='other',
    f=>f.agent.session={...f.agent.session},f=>f.ctx.agents.clear(),f=>f.ctx.workspaceRegistry.archivedSessionIds.push(f.agent.id)]){
    const f=fixture();f.ctx.sessions.flush=async()=>{f.admit();change(f);return true}
    await assert.rejects(f.deliver(f.batch));assert.equal(f.mayAck(f.batch),false)
    await assert.rejects(f.deliver(f.batch));assert.deepEqual(f.calls,['steer'])
  }
})

test('malformed references never dispatched',async()=>{
  const f=fixture(),{batch}=f,[a,b]=batch.refs
  for(const refs of [[],[a,a],[b,a],[{...a,seq:0}],[{...a,digest:'bad'}],Array.from({length:9},(_,i)=>({...a,seq:i+1}))])
    await assert.rejects(f.deliver({...batch,refs}))
  await assert.rejects(f.deliver({...batch,id:'invalid'}));assert.deepEqual(f.calls,[])
})

test('idle wake: async claim before admission cannot cause false pause or duplicate wake',async()=>{
 const f=fixture();let row,flushes=0
 f.agent.steer=r=>{f.calls.push('steer');f.events.push({type:'agent/inbox/spliced',data:{inserted:[r]}});f.agent.status='running';row=r}
 f.ctx.sessions.flush=async()=>{flushes++;return true}
 const work=f.deliver(f.batch);assert.equal(f.mayAck(f.batch),false)
 setTimeout(()=>f.events.push({type:'user/message',data:row}),35)
 assert.equal(await work,true);assert.equal(flushes,2);assert.equal(f.progress(f.batch),'admitted');assert.ok(f.mayAck(f.batch))
 assert.equal(await f.deliver(f.batch),true);assert.deepEqual(f.calls,['steer'])
})
test('idle wake: cancelled claim remains uncertain and never authorizes ACK',async()=>{
 const f=fixture('running');f.ctx.sessions.flush=async()=>{f.inbox.nextStep.shift();setTimeout(()=>{f.agent.status='idle'},20);return true}
 assert.equal(await f.deliver(f.batch),false);assert.equal(f.mayAck(f.batch),false);assert.equal(await f.deliver(f.batch),false);assert.equal(f.calls.length,1)
})

test('turn boundary: wake only the original queued notice after normal completion',async()=>{
 for(const reason of ['completed','aborted','error','blocked','changed']){
   const f=fixture('running');let wakes=0
   f.events.push({type:'turn/end',data:{turn:7,reason:{kind:reason==='changed'?'completed':reason}}})
   f.agent.wake=()=>{wakes++;f.admit()}
   f.ctx.sessions.flush=async()=>{f.agent.status='idle';if(reason==='changed')f.events.push({type:'turn/start',data:{turn:8}});return true}
   assert.equal(await f.deliver(f.batch),true);assert.equal(await f.deliver(f.batch),true)
   assert.equal(wakes,reason==='completed'?1:0);assert.equal(f.mayAck(f.batch),reason==='completed');assert.deepEqual(f.calls,['inject'])
 }
})
