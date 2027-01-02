import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {randomUUID,generateKeyPairSync} from 'node:crypto'
import {bindScope} from './scope.mjs'
import {sha} from './wire.mjs'

test('host-only bundle has no conversation slot or approval polling service',()=>{
  const read=file=>readFileSync(new URL(file,import.meta.url),'utf8')
  const pkg=JSON.parse(read('package.json'))
  assert.equal(pkg.dsh.client,undefined)
  assert.equal(pkg.exports['./client'],undefined)
  assert.ok(!pkg.files.some(f=>/owner-|native-browser/.test(f)))
  for(const f of pkg.files.filter(f=>/\.m?js$/.test(f)))
    assert.doesNotMatch(read(f),/conversation\.input\.left|blackboardV2Owner|owner_bridge|黑板授权暂不可用/)
})

test('removing the browser does not approve an independent key rotation',async()=>{
  const id=randomUUID(),callId=randomUUID(),signal=new AbortController().signal
  const session={id,header:{id,createdAt:1,isSeeded:false},seq:1,inheritedEventCount:0}
  const agent={id,session},ctx={agents:new Map([[id,agent]]),profileContext:{dir:'/test'},workspaceRegistry:{archivedSessionIds:[]}}
  const der=generateKeyPairSync('ed25519').publicKey.export({type:'spki',format:'der'})
  const m={origin:'http://127.0.0.1:9001',board_id:randomUUID(),migration_id:randomUUID(),migration_epoch:1,
    log_generation:randomUUID(),public_key:der.toString('base64url'),server_key_id:sha(der)}
  const binding=bindScope(ctx,{agent,callId,rootCallId:callId,signal},signal,()=>m,undefined,()=>true,()=>true)
  await assert.rejects(binding.authorize({operation:'activate',name:'sample',key_id:sha('test'),identity_id:randomUUID(),
    credential_version:2,identity_version:2,request_id:randomUUID(),request_digest:sha('request'),requested_scopes:[]}),/owner_proof_unavailable/)
})
