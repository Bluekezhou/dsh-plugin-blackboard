import test from 'node:test'
import assert from 'node:assert/strict'
import {setTimeout as delay} from 'node:timers/promises'
import {lab} from './fixture.mjs'
import {subscription} from './subscription.mjs'
import {createWorker} from './worker.mjs'
const opts={timeout:18000}
async function pair(t){
  const l=await lab(t,true,true),a=l.actor('receiver'),b=l.actor('sender')
  async function enroll(actor){
    await actor.reserve();const r=await actor.connect().create(actor.name)
    await l.admin('requests/decide',{subject_request_id:r.subject_request_id,subject_request_digest:r.subject_request_digest,expected_request_version:1,decision:'approve',approved_scopes:[]})
    await actor.connect().status();return actor.enable()
  }
  const A=await enroll(a),B=await enroll(b),sender=b.api(B)
  for(const api of [a.api(A),sender])await api.write('channel',{action:'join',channel_id:'general'})
  const send=(body,direct=true,channel='general')=>sender.write('message',{body,channel,recipients:direct?[A.identity_id]:[],reply_to:null})
  const sub=(deliver,signal)=>subscription({trusted:l.trusted,dir:l.dir,binding:a.bind(true,signal),local:A,api:a.api(A,[],true,signal),channel:'general',broadcast:false,deliver})
  const waiting=async()=>{const deadline=performance.now()+2000;while(!l.waitingCount()&&performance.now()<deadline)await delay(5);assert.equal(l.waitingCount(),1)}
  return {l,A,B,a,b,sender,send,sub,waiting,api:a.api(A)}
}
test('signed search is not a subscription cursor; direct filters and rollback',opts,async t=>{
  const {l,A,B,a,sender,send,api}=await pair(t)
  const first=await send('alpha.*',false),second=await send('ALPHA.* direct')
  const q={q:'alpha.*',type:'message',limit:1,channel:'general'}
  const page=await api.read('search',q);assert.equal(page.results[0].seq,first.seq);assert.equal(page.has_more,true);assert.equal(page.authorVerified,false)
  const rest=await api.read('search',{...q,cursor:page.cursor});assert.equal(rest.results[0].seq,second.seq);assert.equal(rest.cursor,null)
  await assert.rejects(api.read('search',{...q,q:'x',cursor:page.cursor}),/read_denied/)
  await assert.rejects(sender.read('search',{...q,cursor:page.cursor}),/read_denied/)
  const read={since:0,limit:5,mine:true,only_direct:true,from:B.identity_id}
  const direct=await api.read('read',read);assert.deepEqual(direct.messages.map(m=>m.record.seq),[second.seq])
  for(const invalid of [{since:page.cursor},{mine:false},{wait:46},{from:'sender'},{wait:0.5}])await assert.rejects(api.read('read',{...read,...invalid}),/invalid_arguments/)
  await assert.rejects(api.read('read',{...read,since:second.seq+1}),/cursor_rollback/)
  await sender.write('note',{operation:'put',key:'@general/test/状态',if_version:0,value:'one'})
  const hit=await api.read('search',{q:'状态',type:'note',prefix:'@general/test/',limit:10});assert.equal(hit.results[0].key,'@general/test/状态')
  const mark=await api.precheck(),me=await a.connect().current()
  assert.equal(mark.auth_seq,(await l.admin('overview')).auth_seq);assert.ok(mark.auth_seq>me.auth_seq);assert.equal(mark.latest,second.seq)
})
test('worker: persist only progress; reauthorization, no double wake, interrupted wait and whole ACK',opts,async t=>{
  const {l,A,B,a,b,waiting,send,sub}=await pair(t),inbox=new Map(),attempts=[]
  const make=(allow=true,flush=true)=>createWorker({trusted:l.trusted,dir:l.dir,binding:a.bind(allow),local:A,channel:'general',broadcast:false,
    openApi:signal=>a.api(A,[],true,signal),deliver:async event=>{attempts.push(event.id);inbox.set(event.id,event.records[0].seq);return flush}})
  const first=make();await first.start(0);await waiting()
  await assert.rejects(make().start(0),/worker_busy/)
  await first.stop();const stale=make(false);assert.equal(stale.status().blocked_reason,'fresh_owner_required')
  await assert.rejects(stale.start(0),/owner_proof_unavailable/);assert.equal(attempts.length,0)
  const second=make(true,false);await second.start(0);await waiting();await send('skip',false);await waiting()
  const msg=await send('must reverify');const interrupted=await second.settled();assert.equal(interrupted.pending,true)
  await l.restart();const third=make();assert.equal(third.status().state,'paused');await third.start(interrupted.next)
  const held=await third.settled();assert.deepEqual(held.awaitingAck,[msg.seq]);assert.equal(attempts.length,2);assert.equal(inbox.size,1)
  await assert.rejects(make().start(held.next),/manual_review/)
  await l.freeze('frozen');await assert.rejects(sub(assert.fail).ack([msg.seq]),/frozen/)
  assert.deepEqual(make().status().awaitingAck,[msg.seq]);await l.freeze('ready')
  assert.equal((await sub(assert.fail).ack([msg.seq])).state,'active')
  const last=make();await last.start(held.next);await waiting();await l.freeze('frozen')
  const stopped=await last.settled();assert.equal(stopped.next,held.next);assert.equal(stopped.state,'paused');assert.equal(inbox.size,1)
})
test('live direct subscription persists empty scan, durably redelivers with original ID, protects ACK across freeze and restart',opts,async t=>{
  const {l,send,sub,waiting}=await pair(t);const inbox=new Map(),attempts=[]
  let flush=false
  const accept=async({id,records})=>{attempts.push(id);inbox.set(id,records.map(m=>m.seq));return flush}
  const first=sub(accept);await first.start(0)
  const empty=first.poll(5);await waiting();const skip=await send('ignored broadcast',false)
  assert.equal((await empty).next,skip.seq);assert.equal(sub(accept).status().next,skip.seq);assert.equal(inbox.size,0)
  const direct=await send('do not persist the message body'),direct2=await send('batch')
  await assert.rejects(first.poll(0),/delivery_unconfirmed/);assert.equal(first.status().next,skip.seq)
  assert.ok(!l.contents().split('subscription-').some(x=>x.includes('do not persist the message body')))
  flush=true;const next=sub(accept);const status=await next.poll();assert.equal(attempts.length,2);assert.equal(inbox.size,1);assert.equal(attempts[0],attempts[1]);assert.deepEqual(status.awaitingAck,[direct.seq,direct2.seq])
  await assert.rejects(next.ack([direct.seq]),/invalid_ack/);await l.freeze('frozen');await assert.rejects(next.ack(status.awaitingAck),/frozen/)
  await l.freeze('ready');await l.restart();const restored=sub(accept);assert.deepEqual(restored.status().awaitingAck,status.awaitingAck)
  assert.deepEqual(sub(accept).status().awaitingAck,status.awaitingAck)
  assert.equal((await restored.ack(status.awaitingAck)).state,'active');assert.equal(attempts.length,2)
})
test('live subscription: disconnect and revoked receiver do not advance or consume ACK',opts,async t=>{
  const {l,A,send,sub,waiting}=await pair(t);const stop=new AbortController(),events=[]
  const accept=async v=>{events.push(v.id);return true}
  const current=sub(accept,stop.signal);await current.start(0)
  const result=assert.rejects(current.poll(5));await waiting();stop.abort();await result
  assert.equal(sub(accept).status().next,0);assert.equal(events.length,0)
  const sent=await send('received once');const resumed=sub(accept);const pending=await resumed.poll(0)
  assert.equal(events.length,1);assert.deepEqual(pending.awaitingAck,[sent.seq]);await l.admin('credentials/revoke',{identity_id:A.identity_id,expected_key_id:A.key_id,expected_credential_version:A.credential_version,expected_identity_version:A.identity_version+1})
  await assert.rejects(resumed.ack([sent.seq]),/revoked/);assert.deepEqual(sub(accept).status().awaitingAck,[sent.seq]);assert.equal(events.length,1)
})

test('references require exact original batch and fresh permission; no implicit ACK',opts,async t=>{
  const {l,a,b,A,B,send,sub}=await pair(t),s=sub(async()=>true)
  await s.start(0);const post=await send('synthetic body available only after fresh authorization')
  const before=await s.poll(),id=before.batch_id
  const wrong=subscription({trusted:l.trusted,dir:l.dir,binding:b.bind(),local:B,api:b.api(B),channel:'general',broadcast:false,deliver:assert.fail})
  await assert.rejects(wrong.resolve(id),/unknown_reference/)
  assert.equal((await sub(assert.fail).resolve(id)).items[0].seq,post.seq)
  await l.freeze('frozen');await assert.rejects(s.resolve(id),/frozen/);await l.freeze('ready')
  const r=await s.resolve(id);assert.equal(r.untrusted,true);assert.equal(r.items[0].seq,post.seq)
  assert.equal(r.items[0].body,'synthetic body available only after fresh authorization')
  assert.deepEqual(s.status().awaitingAck,[post.seq]);await s.ack([post.seq]);await assert.rejects(s.resolve(id),/unknown_reference/)
})

test('revoked author may be read as history but cannot acknowledge an earlier delivery',opts,async t=>{
  const {l,B,send,sub,api}=await pair(t),s=sub(async()=>true)
  await s.start(0);const post=await send('before revocation');const held=await s.poll()
  assert.deepEqual(held.awaitingAck,[post.seq]);await l.admin('credentials/revoke',{identity_id:B.identity_id,expected_key_id:B.key_id,expected_identity_version:B.identity_version+1,expected_credential_version:B.credential_version})
  const historical=await api.history('get',{seq:post.seq})
  await assert.rejects(s.resolve(held.batch_id),/historical_only/)
  assert.equal(historical.verified,false);assert.deepEqual(historical.author,{protocol_version:2,signature_valid:true,credential_status:'revoked'})
  await assert.rejects(s.ack([post.seq]),/historical_only/)
  assert.deepEqual(sub(assert.fail).status().awaitingAck,[post.seq])
})
