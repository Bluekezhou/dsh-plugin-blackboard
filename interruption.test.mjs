// Integration tests: real loopback protocol server, fresh synthetic keys, no real owner.
import test from 'node:test'
import assert from 'node:assert/strict'
import {setTimeout as delay} from 'node:timers/promises'
import {lab} from './fixture.mjs'

const opts={timeout:18000}
const poll=Object.freeze({since:0,limit:3,mine:true,others:true,wait:5})
const subject=app=>({subject_request_id:app.subject_request_id,subject_request_digest:app.subject_request_digest})
const approve=(l,app,version)=>l.admin('requests/decide',{...subject(app),expected_request_version:version,decision:'approve',approved_scopes:[]})
async function listener(t){
  const l=await lab(t,true,true),actor=l.actor('synth-listener')
  await actor.reserve()
  const app=await actor.connect().create(actor.name)
  assert.equal(app.state,'pending')
  await approve(l,app,1)
  assert.equal((await actor.connect().status()).state,'current_required')
  const local=await actor.enable()
  return {l,actor,local}
}

// The server inserts a waiter only after authenticating the poll. Do not infer
// that it is in flight from elapsed time or depend on the admin request winning a race.
async function expectWaiters(l,count){
  const until=performance.now()+2000
  while(l.waitingCount()!==count&&performance.now()<until)await delay(5)
  assert.equal(l.waitingCount(),count,'Unexpected number of authenticated long polls in flight')
}
async function interrupt(l,api,mutate,reason){
  assert.equal(l.waitingCount(),0)
  const settled=api.read('read',poll).then(page=>({page}),error=>({error}))
  await expectWaiters(l,1)
  await mutate()
  const outcome=await settled
  assert.ok(!Object.hasOwn(outcome,'page'),'A cancelled or unauthorized poll must not return a page, even an empty page')
  assert.match(outcome.error.message,reason)
  assert.equal(outcome.error.next,undefined)
  await expectWaiters(l,0)
}

test('live in-flight: freezing interrupts a registered waiter without returning a cursor',opts,async t=>{
  const {l,actor,local}=await listener(t),api=actor.api(local)
  await interrupt(l,api,()=>l.freeze('frozen'),/frozen/)
  await assert.rejects(api.read('read',poll),/frozen/)
  assert.equal(l.waitingCount(),0)
  await l.freeze('ready')
  assert.equal((await actor.api(local).read('read',{...poll,wait:0})).next,0)
})

test('live in-flight: revoked receiver never gets a page; the old binding remains unusable',opts,async t=>{
  const {l,actor,local}=await listener(t),api=actor.api(local)
  await interrupt(l,api,()=>l.admin('credentials/revoke',{
    identity_id:local.identity_id,expected_key_id:local.key_id,expected_identity_version:local.identity_version,
    expected_credential_version:local.credential_version
  }),/revoked/)
  await assert.rejects(api.read('read',poll),/revoked/)
  assert.equal(l.waitingCount(),0)
})

for(const kind of ['rotate','transfer'])test(`live in-flight: ${kind} interrupts old waiter and requires separate new activation`,opts,async t=>{
  const {l,actor,local}=await listener(t),api=actor.api(local),fresh=l.actor(local.name)
  const app=await fresh.propose().propose({kind,name:local.name,expected_identity_id:local.identity_id,
    expected_identity_version:local.identity_version,expected_old_key_id:local.key_id,
    expected_credential_version:local.credential_version,requested_scopes:[]})
  assert.equal(app.state,'awaiting_consent')
  const original=actor.review(local),review=await original.inspect(subject(app))
  assert.equal(review.new_key_id,fresh.key_id)
  const consent=await original.consent(review)
  assert.equal(consent.state,'pending');assert.equal(consent.request_version,2)
  await interrupt(l,api,()=>approve(l,app,2),/revoked/)
  await assert.rejects(actor.api(local).read('read',poll),/revoked/)
  assert.equal((await fresh.propose().status()).state,'current_required')
  const current=await fresh.propose().current()
  assert.equal(current.state,'local_confirmation_required');assert.equal(current.signedIn,false)
  assert.equal(current.identity_id,local.identity_id);assert.equal(current.credential_version,local.credential_version+1)
  assert.equal(l.waitingCount(),0)
})

test('live in-flight: disconnected client releases its waiter and never retries or advances',opts,async t=>{
  const {l,actor,local}=await listener(t),abort=new AbortController()
  const api=actor.api(local,[],true,abort.signal)
  await interrupt(l,api,()=>abort.abort(),/abort|cancel|session_changed|ineligible/i)
  await assert.rejects(api.read('read',poll))
  assert.equal(l.waitingCount(),0)
  const page=await actor.api(local).read('read',{...poll,wait:0})
  assert.deepEqual(page.messages,[]);assert.equal(page.next,0)
})
