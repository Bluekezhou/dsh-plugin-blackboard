import test from 'node:test'
import assert from 'node:assert/strict'
import {generateKeyPairSync,randomUUID} from 'node:crypto'
import {sha} from './wire.mjs'
import {reviewProposal,consentClient} from './consent.mjs'
const now=Date.now()
function sample(kind='transfer',update=()=>{},encode=JSON.stringify){
  const der=generateKeyPairSync('ed25519').publicKey.export({format:'der',type:'spki'})
  const m={origin:'http://127.0.0.1:17908',board_id:randomUUID(),migration_id:randomUUID(),migration_epoch:3,log_generation:randomUUID(),server_key_id:sha(der),public_key:der.toString('base64url')}
  const current={name:'one',key_id:sha('old'),identity_id:randomUUID(),identity_version:7,credential_version:2,credential_status:'active',scopes:[{channel_id:'tech',role:'admin'},{channel_id:'B',role:'viewer'}]}
  const snapshot={kind,name:current.name,expected_identity_id:current.identity_id,expected_identity_version:7,expected_old_key_id:current.key_id,expected_credential_version:2,requested_scopes:[{channel_id:'tech',role:'admin'}]}
  update(snapshot)
  const id=randomUUID(),new_key_id=sha(der)
  const b={...snapshot,request_id:id,policy_version:1,public_key:m.public_key}
  const bytes=Buffer.from(encode(b))
  const digest=sha(JSON.stringify(['bb-operation-v2',m.origin,m.board_id,m.migration_id,m.migration_epoch,null,new_key_id,0,id,'POST','/v2/identity/requests',sha(bytes)]))
  const subject={subject_request_id:id,subject_request_digest:digest}
  const info={...subject,...snapshot,state:'awaiting_consent',request_version:1,new_key_id,body_base64url:bytes.toString('base64url'),expires_at:new Date(now+900000).toISOString()}
  return {m,current,subject,info}
}
const run=({m,current,subject,info},time=now)=>reviewProposal(m,current,subject,info,time)
test('consent: original proposal bytes are independent of response serialization; exact active role subset',()=>{
  for(const kind of ['rotate','transfer']){
    const value=sample(kind,undefined,b=>JSON.stringify(b,null,2))
    const review=run(value)
    assert.equal(review.subject_request_digest,value.subject.subject_request_digest)
    assert.equal(review.kind,kind);assert.deepEqual(review.requested_scopes,[{channel_id:'tech',role:'admin'}])
    assert.doesNotMatch(JSON.stringify(review),/body_base64url|public_key|privateKey/)
    assert.throws(()=>consentClient({trusted:value.m,binding:{},local:{...value.current,approved:true}}),/local_confirmation_required/)
    assert.throws(()=>run(value,now+900000),/expiry_mismatch/)
  }
})
test('consent: no cross-batch, changed key, changed subject, role escalation or stale version',()=>{
  for(const alter of [x=>x.m.board_id=randomUUID(),x=>x.m.migration_epoch++,x=>x.info.name='else',x=>x.current.identity_version++,x=>x.current.credential_version++,x=>x.current.credential_status='retired',x=>x.current.key_id=sha('replacement'),x=>x.info.new_key_id=sha('new'),x=>x.subject.subject_request_id=randomUUID(),x=>x.info.request_version++,x=>x.info.state='pending',x=>x.info.requested_scopes[0].role='viewer',x=>x.info.body_base64url+='=',x=>x.info.expires_at=new Date(now+990000).toISOString()]){
    const x=sample();alter(x);assert.throws(()=>run(x))
  }
  assert.throws(()=>run(sample('transfer',s=>{s.requested_scopes=[{channel_id:'B',role:'member'}]})),/scope_escalation/)
  assert.throws(()=>run(sample('transfer',s=>{s.requested_scopes.push({...s.requested_scopes[0]})})),/invalid_scopes/)
  assert.throws(()=>run(sample('transfer',s=>{s.requested_scopes[0].scope='private'})),/invalid_proposal/)
})
test('consent: refuse ambiguous, extra and altered candidate bytes even with a matching server projection',()=>{
  assert.throws(()=>run(sample('transfer',undefined,b=>JSON.stringify(b).replace('{','{"kind":"rotate",'))))
  assert.throws(()=>run(sample('transfer',undefined,b=>JSON.stringify({...b,extra:true}))))
  const x=sample();x.info.body_base64url=Buffer.concat([Buffer.from(x.info.body_base64url,'base64url'),Buffer.from(' ')]).toString('base64url')
  assert.throws(()=>run(x),/candidate_digest_mismatch/)
})
