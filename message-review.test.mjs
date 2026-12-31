import test from 'node:test'
import assert from 'node:assert/strict'
import {generateKeyPairSync,randomUUID} from 'node:crypto'
import {bindScope,isScopeGrant} from './scope.mjs'
import {sha} from './wire.mjs'

function fixture(){
  const id=randomUUID(),callId=randomUUID(),caller=new AbortController()
  const session={id,header:{id,createdAt:1,isSeeded:false},seq:1,inheritedEventCount:0}
  const agent={id,session},ctx={agents:new Map([[id,agent]]),profileContext:{dir:'/test'},workspaceRegistry:{archivedSessionIds:[]}}
  const der=generateKeyPairSync('ed25519').publicKey.export({type:'spki',format:'der'})
  const manifest={origin:'http://127.0.0.1:9001',board_id:randomUUID(),migration_id:randomUUID(),migration_epoch:1,
    log_generation:randomUUID(),public_key:der.toString('base64url'),server_key_id:sha(der)}
  const reviews=[]
  const binding=bindScope(ctx,{agent,callId,rootCallId:callId,signal:caller.signal},new AbortController().signal,
    ()=>manifest,{confirm(_agent,_call,intent){reviews.push(intent.operation);return null}})
  const core={name:'sender',key_id:sha('key'),identity_id:randomUUID(),credential_version:1,identity_version:1,
    request_id:randomUUID(),request_digest:sha('request'),requested_scopes:[]}
  return {binding,caller,reviews,core,message:{...core,operation:'message',channel:'test',recipients:[randomUUID()],reply_to:null}}
}

for(const mode of ['direct','reply','broadcast','multiple'])test(`${mode}: no review, one use`,async()=>{
  const {binding,reviews,message}=fixture()
  if(mode==='reply')message.reply_to=42
  if(mode==='broadcast')message.recipients=[]
  if(mode==='multiple')message.recipients.push(randomUUID())
  const grant=await binding.authorize(message)
  assert.deepEqual(reviews,[])
  assert.equal(grant.request_digest,message.request_digest)
  assert.equal(isScopeGrant(grant),true)
  assert.equal(grant.consume(),true)
  assert.equal(grant.consume(),false)
  grant.finish()
  assert.equal(isScopeGrant(grant),false)
})

test('malformed recipients and cancelled calls cannot send',async()=>{
  const {binding,message,caller}=fixture()
  await assert.rejects(binding.authorize({...message,recipients:['bad']}),/invalid_intent/)
  const grant=await binding.authorize(message)
  caller.abort()
  assert.equal(isScopeGrant(grant),false)
  assert.equal(grant.consume(),false)
})

test('other operations still require owner review',async()=>{
  const {binding,core,reviews}=fixture()
  for(const intent of [{operation:'note',action:'put',key:'@test/x',if_version:0},{operation:'activate'},
    {operation:'file',audience:{kind:'personal'},file_name:'sample',size:1,sha256:'a'.repeat(64)}]){
    await assert.rejects(binding.authorize({...core,...intent}),/owner_proof_unavailable/)
  }
  assert.deepEqual(reviews,['note','activate','file'])
})
