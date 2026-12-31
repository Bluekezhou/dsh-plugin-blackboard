import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {verify} from 'node:crypto'
import {sha,decode,manifest,publicKey,rebuild,verifyResponse} from './wire.mjs'
import {inspectHealth} from './client.mjs'
const bytes=readFileSync(new URL('v2-vectors.json',import.meta.url))
assert.equal(sha(bytes,'hex'),'8f816fb3dbec47d6a3003ba25a74e478544e9c334bd8c8f58bd45c3e52cafeb1')
const f=JSON.parse(bytes),health=JSON.parse(f.vectors[0].response.body),pub=publicKey(f.author.public_key,f.author.key_id)
const m=manifest({...health,origin:f.origin,public_key:f.server.public_key,server_key_id:f.server.key_id})
assert.deepEqual(f.vectors.map(v=>v.name),['health','create','status','current','message','note','file','frozen'])
const nonces=new Set()
for(const v of f.vectors)test('offline: '+v.name,()=>{
  const q={method:v.method,target:v.target,headers:v.headers,body:Buffer.from(v.body)}
  const r={...v.response,body:Buffer.from(v.response.body)}
  for(const n of [q.headers['bb-challenge'],q.headers['x-bb-nonce']].filter(Boolean)){assert.ok(!nonces.has(n));nonces.add(n)}
  if(v.name!=='health'){
    const body=JSON.parse(v.body), built=rebuild(q)
    assert.equal(v.headers['x-bb-origin'],m.origin);assert.equal(built.echo.key_id,f.author.key_id)
    assert.equal(built.echo.request_id,body.request_id);assert.equal(v.headers['x-bb-time'],String(f.created*1000))
    for(const field of ['board_id','migration_id','migration_epoch'])assert.equal(built.echo[field],m[field])
    for(const [base,expected,header] of [[built.base,v.base,'x-bb-signature'],[built.proof,v.proof,'x-bb-author-signature']]){
      assert.equal(base,expected)
      if(!base){assert.equal(v.headers[header],undefined);continue}
      const sig=decode(v.headers[header],64);assert.ok(verify(null,Buffer.from(base),pub,sig));assert.ok(!verify(null,Buffer.from(base+'\n'),pub,sig))
    }
    if(v.name==='file'){
      assert.deepEqual(decode(v.headers['x-bb-file'],q.body.length),q.body)
      assert.equal(v.headers['content-length'],String(body.size));assert.equal(sha(decode(v.blob_base64url,body.size),'hex'),body.sha256)
    }
    assert.throws(()=>verifyResponse(m,{...q,headers:{...q.headers,'x-bb-migration-epoch':'99'}},r,f.created),/receipt_mismatch/)
  }
  const got=verifyResponse(m,q,r,f.created);assert.equal(got.base,v.response.base)
  assert.throws(()=>verifyResponse(m,q,r,f.created+60));assert.throws(()=>verifyResponse(m,q,r,f.created-6))
  assert.throws(()=>verifyResponse(m,{...q,headers:{...q.headers,'bb-challenge':'Z'.repeat(22)}},r,f.created))
  assert.throws(()=>verifyResponse(m,q,{...r,body:Buffer.from(v.response.body+'\n')},f.created))
  assert.throws(()=>verifyResponse(m,q,{...r,status:302},f.created))
  assert.throws(()=>verifyResponse(m,q,{...r,headers:{...r.headers,'content-encoding':'gzip'}},f.created))
  if(v.name==='frozen'){assert.equal(got.status,503);assert.equal(got.value.code,'BOARD_FROZEN')}
})
test('offline: pinned policy, migration and rollback gates',()=>{
  assert.throws(()=>inspectHealth(m,health,42),/audit_rollback/) // historical fixture lacks the newer global watermark
  assert.throws(()=>inspectHealth(m,{...health,auth_seq:0},42),/missing_history/)
  const fresh={...m,migration_epoch:1},first={...health,migration_epoch:1}
  assert.equal(inspectHealth(fresh,{...first,auth_seq:0},42),'ready')
  assert.equal(inspectHealth(fresh,{...first,auth_seq:15},42),'ready')
  for(const patch of [{auth_seq:14},{migration_epoch:6},{migration_epoch:8},{migration_id:m.board_id},{log_generation:m.board_id},{board_id:m.log_generation},{name_policy:{mode:'admin_reserved',version:'1'}},{capabilities:{}},{latest:41},{write_state:'other'},{minimum_client_protocol:3},{protocol_version:'2'},{legacy_history:true}])assert.throws(()=>inspectHealth(fresh,{...first,auth_seq:15,...patch},42))
  assert.throws(()=>manifest({...m,origin:'http://127.0.0.1:7908'}));assert.throws(()=>manifest({...m,public_key:f.author.public_key}))
})
