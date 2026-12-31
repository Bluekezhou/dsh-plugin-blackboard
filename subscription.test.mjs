import test from 'node:test'
import assert from 'node:assert/strict'
import {mkdirSync,mkdtempSync,readFileSync,readdirSync,realpathSync,rmSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {generateKeyPairSync,randomUUID} from 'node:crypto'
import {bindScope} from './scope.mjs'
import {activate} from './activation.mjs'
import {sha} from './wire.mjs'
import {subscription} from './subscription.mjs'

// Offline compositional fixture. No credentials, live principal or real message body.
const pub=()=>generateKeyPairSync('ed25519').publicKey.export({type:'spki',format:'der'})
const ref=()=>({identity_id:randomUUID(),credential_version:1,identity_version:1,auth_seq:1,name:'synthetic',scopes:[],credential_status:'active',state:'local_confirmation_required',write_state:'ready'})
async function lab(t){
  const prefix=join(realpathSync(tmpdir()),'subscription-lab-'),root=mkdtempSync(prefix),dir=join(root,'store');mkdirSync(dir,{mode:0o700})
  t.after(()=>{assert.ok(realpathSync(root)===root&&root.startsWith(prefix));rmSync(root,{recursive:true})})
  const server=pub(),key=pub(),sender=randomUUID()
  const m={board_id:randomUUID(),origin:'http://127.0.0.1:18641',public_key:server.toString('base64url'),server_key_id:sha(server),migration_id:randomUUID(),migration_epoch:1,log_generation:randomUUID()}
  const user={...ref(),key_id:sha(key)},agent={id:'one',session:{id:'one',header:{id:'one',createdAt:23,isSeeded:false},seq:2,inheritedEventCount:0}}
  const h={agents:new Map([[agent.id,agent]]),profileContext:{dir},workspaceRegistry:{archivedSessionIds:[]}}
  const calls=[],delivered=[],deliveryIds=new Set(),x={m,user,agent,h,dir,calls,delivered,mark:{latest:2,auth_seq:20}}
  const api={precheck:async()=>{if(x.deny)throw Error(x.deny);x.onCheck?.();return {...x.mark}},read:async(kind,q)=>{
    calls.push({kind,q});if(kind==='get')return x.messages.find(i=>i.record.seq===q.seq)
    if(x.onRead)await x.onRead()
    return {latest:x.mark.latest,next:x.mark.latest,has_more:false,messages:x.messages,...x.page}
  }}
  x.messages=[1,2].map(seq=>({verified:true,untrusted:true,record:{seq,channel:'general',identity_id:sender,recipients:[user.identity_id],body:'secret-body-'+seq}}))
  x.connect=async(extra={})=>{
    const ctrl=x.ctrl=new AbortController(),signal=ctrl.signal
    const bridge={confirm:async(a,id,intent)=>({intent_id:intent.intent_id,signal,guard:()=>true,finish(){}})}
    const binding=bindScope(h,{agent,signal,rootCallId:'root',callId:'root'},signal,()=>m,bridge)
    const local=await activate({binding,trusted:m,client:{current:async()=>({...user})},public_key:key.toString('base64url')})
    return subscription({trusted:m,binding,local,api,dir,channel:'general',broadcast:false,deliver:async d=>{
      assert.equal(d.untrusted,true);assert.ok(!d.signal.aborted)
      if(!deliveryIds.has(d.id)){deliveryIds.add(d.id);delivered.push(d)}
      return x.onDeliver?x.onDeliver(d):true
    },...extra})
  }
  x.saved=()=>readFileSync(join(dir,readdirSync(dir)[0]),'utf8')
  x.sub=await x.connect();return x
}

test('subscription: queue insertion alone never settles a host ACK, even after restart',async t=>{
  const x=await lab(t),s=x.sub;await s.start(0);const held=await s.poll(),before=x.saved()
  let admitted=false
  const deliver=Object.assign(async()=>assert.fail('must not inject twice'),{mayAck:({id,records})=>admitted&&id===held.batch_id&&records.length===2})
  const restored=await x.connect({deliver})
  await assert.rejects(restored.ack([1,2]),/delivery_uncertain/)
  assert.equal(x.saved(),before);assert.deepEqual(restored.status().awaitingAck,[1,2]);assert.equal(restored.status().blocked_reason,'delivery_uncertain')
  admitted=true;assert.equal((await restored.ack([1,2])).state,'active')
})

test('subscription: explicit start, empty filtered next, restart and exact whole ACK only',async t=>{
  const x=await lab(t),s=x.sub
  assert.equal(s.status().state,'unconfigured');await assert.rejects(s.poll(),/not_started/);await assert.rejects(s.start(),/invalid_since/)
  assert.equal((await s.start(0)).state,'active');await assert.rejects(s.start(1),/already_started/)
  x.page={messages:[]};assert.equal((await s.poll(45)).next,2)
  assert.deepEqual(x.calls[0].q,{since:0,limit:8,mine:true,others:true,channel:'general',only_direct:true,wait:45})
  assert.equal(x.delivered.length,0);x.page=null;x.mark.latest=6;x.mark.auth_seq++
  x.messages.forEach(r=>r.record.seq+=2)
  const back=await x.connect();assert.equal(back.status().next,2)
  const ready=await back.poll();assert.equal(ready.state,'awaiting_ack');assert.deepEqual(ready.awaitingAck,[3,4]);assert.equal(ready.next,6)
  assert.doesNotMatch(x.saved(),/secret-body|private|challenge/)
  const again=await x.connect();await again.poll(0);assert.equal(x.delivered.length,1)
  for(const invalid of [[3],[4,3],[3,4,5],[3,3],[]])await assert.rejects(again.ack(invalid),/invalid_ack/)
  assert.equal((await again.ack([3,4])).state,'active');assert.deepEqual((await x.connect()).status().awaitingAck,[])
  await assert.rejects(s.poll(),/changed_snapshot/)
})

test('subscription: freeze, revoked receiver, rollback, session replacement or disconnect during read never deliver',async t=>{
  for(const stop of [x=>x.deny='revoked',x=>x.deny='frozen',x=>x.mark.auth_seq--,x=>x.mark.latest--,x=>x.agent.session={...x.agent.session},x=>x.ctrl.abort()]){
    const x=await lab(t),s=x.sub;await s.start(0);const before=x.saved();x.onRead=()=>stop(x)
    await assert.rejects(s.poll());assert.equal(x.delivered.length,0);assert.equal(x.saved(),before);assert.equal(s.status().state,'paused')
  }
})

test('subscription: delivery interrupted after inbox insertion reuses same id and rechecks author',async t=>{
  const x=await lab(t);await x.sub.start(0);x.onDeliver=()=>{x.ctrl.abort();return true}
  await assert.rejects(x.sub.poll(),/session_changed/);assert.equal(x.delivered.length,1)
  const s=await x.connect();assert.equal(s.status().state,'pending');assert.equal(s.status().next,0)
  const saved=x.saved(),old=x.messages[0].record.body;x.messages[0].record.body='different'
  await assert.rejects(s.poll(),/checkpoint_mismatch/);assert.equal(x.saved(),saved)
  x.messages[0].record.body=old;x.onDeliver=d=>{assert.equal(d.id,x.delivered[0].id);return true}
  assert.equal((await s.poll()).state,'awaiting_ack');assert.equal(x.delivered.length,1)
})

test('subscription: awaiting ACK survives bad pin, credential change, withdrawal and new log generation',async t=>{
  const x=await lab(t);await x.sub.start(0);await x.sub.poll();const before=x.saved()
  for(const why of ['frozen','revoked','unpinned_author']){
    x.deny=why;await assert.rejects(x.sub.ack([1,2]));assert.equal(x.saved(),before)
  }
  x.deny=null;x.messages[1].verified=false;await assert.rejects(x.sub.ack([1,2]),/invalid_delivery/);assert.equal(x.saved(),before)
  x.messages[1].verified=true
  for(const change of [()=>x.user.credential_version++,()=>x.m.log_generation=randomUUID(),()=>{x.m.migration_epoch++;x.m.migration_id=randomUUID()}]){
    change();const s=await x.connect();assert.equal(s.status().blocked_reason,'manual_review');assert.deepEqual(s.status().awaitingAck,[1,2]);await assert.rejects(s.ack([1,2]),/manual_review/);await assert.rejects(s.poll(),/manual_review/);await assert.rejects(s.start(0),/manual_review/);assert.equal(x.saved(),before)
  }
})

test('subscription: do not acknowledge after lost authority, ignore malformed delivery and concurrent work',async t=>{
  const x=await lab(t);await x.sub.start(0);const before=x.saved(),original=structuredClone(x.messages)
  for(const patch of [{channel:'other'},{recipients:[]},{recipients:[randomUUID()]},{identity_id:x.user.identity_id},{seq:2}]){
    x.messages=structuredClone(original);Object.assign(x.messages[0].record,patch);await assert.rejects(x.sub.poll());assert.equal(x.saved(),before)
  }
  x.messages=original;x.onDeliver=()=>false;await assert.rejects(x.sub.poll(),/delivery_unconfirmed/);assert.equal(x.sub.status().pending,true)
  const gate=Promise.withResolvers(),entered=Promise.withResolvers();x.onDeliver=async()=>{entered.resolve();return gate.promise}
  const running=x.sub.poll();await entered.promise;await assert.rejects(x.sub.poll(),/subscription_busy/);gate.resolve(true);await running
  const saved=x.saved();x.ctrl.abort();await assert.rejects(x.sub.ack([1,2]),/session_changed/);assert.equal(x.saved(),saved)
})

test('subscription: external intent guard is rechecked after asynchronous preflight and before the whole ACK',async t=>{
  const x=await lab(t),s=x.sub
  let allowed=true
  const guard=()=>allowed
  x.onCheck=()=>{allowed=false}
  await assert.rejects(s.start(0,guard),/owner_proof_unavailable/);assert.deepEqual(readdirSync(x.dir),[])
  x.onCheck=null;allowed=true;await s.start(0,guard);const waiting=await s.poll(0)
  assert.equal(waiting.batch_id,x.delivered[0].id)
  const old=x.saved();let checks=0
  x.onCheck=()=>{if(++checks===2)allowed=false}
  await assert.rejects(s.ack([1,2],guard),/owner_proof_unavailable/)
  assert.equal(s.status().batch_id,waiting.batch_id);assert.equal(x.saved(),old)
  assert.equal((await x.connect()).status().batch_id,waiting.batch_id)
  allowed=true;assert.equal((await s.ack([1,2],guard)).batch_id,null)
})

test('interrupted batch checks preserve progress and require an explicit retry',async t=>{
 const x=await lab(t),s=x.sub;await s.start(0);const held=await s.poll(),before=x.saved()
 for(const run of [()=>s.resolve(held.batch_id),()=>s.ack(held.awaitingAck)]){
   x.onCheck=()=>{throw Object.assign(Error('offline'),{code:'ECONNRESET'})}
   await assert.rejects(run(),/batch_check_interrupted/)
   assert.equal(s.status().state,'awaiting_ack');assert.equal(x.saved(),before)
   x.onCheck=null
   assert.equal((await s.resolve(held.batch_id)).items.length,2)
 }
 assert.equal((await s.ack(held.awaitingAck)).state,'active')
})
