import {test} from 'node:test'
import assert from 'node:assert/strict'
import {randomUUID} from 'node:crypto'
import {receiptQueue,ownerReceipts} from './owner-receipts.mjs'
// Plain queue tests: opaque handles, no authenticated browser or fabricated principal.
function fixture(operation='migration',ttl=60000){
  const life=new AbortController(),turn=new AbortController(),a={id:'A'},p={},b={},lease=new AbortController()
  const q=receiptQueue(life.signal),i={operation,sessionId:'A',callId:'C',intent_id:randomUUID(),expiresAt:Date.now()+ttl}
  let enabled=true
  const result=q.confirm(a,'C',i,turn.signal,()=>enabled)
  const frame=q.peek('A',p),reply={intent_id:i.intent_id,challenge:frame?.challenge,allow:true}
  return {life,turn,a,p,b,q,i,lease,result,reply,revoke:()=>{enabled=false}}
}
test('receipt: invalid browser, foreign session, altered answer and replay cannot consume',async()=>{
 const {q,p,b,a,i,turn,result,reply}=fixture()
 assert.equal(q.peek('B',p),null);assert.notEqual(q.peek('A',b).challenge,reply.challenge)
 assert.equal(q.confirm(a,'C',i,turn.signal,()=>true),null)
 assert.equal(q.decide('B',p,reply),false);assert.equal(q.decide('A',b,reply),false)
 for(const patch of [{intent_id:randomUUID()},{challenge:'wrong'},{allow:'true'},{extra:0}])assert.equal(q.decide('A',p,{...reply,...patch}),false)
 assert.equal(q.decide('A',p,reply),true);assert.equal(q.decide('A',p,reply),false)
 const grant=await result;assert.ok(grant.guard());assert.equal(q.peek('A',p),null)
 assert.deepEqual(q.status(a),{transport:'receipt',pending:false});grant.finish();assert.equal(grant.guard(),false)
})
test('receipt: rejection, cancellation, unload, deadline and changed guard fail closed',async()=>{
 for(const reason of ['deny','turn','life','guard','expiry']){
   const {q,p,reply,life,turn,result,revoke}=fixture('migration',reason==='expiry'?25:60000)
   if(reason==='deny')assert.ok(q.decide('A',p,{...reply,allow:false}))
   if(reason==='turn')turn.abort();if(reason==='life')life.abort();if(reason==='guard')revoke()
   if(reason==='expiry')await new Promise(resolve=>setTimeout(resolve,40))
   assert.equal(q.decide('A',p,reply),false);assert.equal(await result,null)
 }
})
test('receipt: ordinary approval remains scoped to live turn; listen requires live lease',async()=>{
 const x=fixture('message');assert.equal(x.q.decide('A',x.p,x.reply,x.lease.signal),false)
 assert.equal(x.q.decide('A',x.p,x.reply),true);const grant=await x.result
 x.lease.abort();assert.ok(grant.guard());x.turn.abort();assert.ok(grant.signal.aborted)
 const y=fixture('listen');assert.equal(y.q.decide('A',y.p,y.reply),false)
 const handle=y.q.decide('A',y.p,y.reply,y.lease.signal);const listening=await y.result
 assert.ok(listening.guard());y.lease.abort();await handle.done;assert.ok(listening.signal.aborted)
})
test('receipt: browser login revocation invalidates an accepted receipt',async()=>{
 const x=fixture(),login=new AbortController();x.p.signal=login.signal
 assert.equal(x.q.decide('A',x.p,x.reply),true)
 const grant=await x.result;assert.ok(grant.guard());login.abort();assert.equal(grant.guard(),false)
})
test('gateway adapter: absent invocation cannot see or accept anything',async()=>{
 const owner=ownerReceipts({TypertRemoteService:class{}},new AbortController().signal)
 const proto=owner.service.prototype,receiver={ctx:{}}
 assert.deepEqual(await proto.peek.call(receiver,'A'),{state:'unavailable'})
 assert.equal(await proto.decide.call(receiver,'A',{}),false)
 assert.ok((await proto.hold.call(receiver,'A',{},new AbortController().signal).next()).done)
})
