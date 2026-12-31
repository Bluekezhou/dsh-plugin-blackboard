import test from 'node:test'
import assert from 'node:assert/strict'
import {generateKeyPairSync,randomUUID,sign} from 'node:crypto'
import {readFileSync} from 'node:fs'
import {fileFrame,verifyFileFrame,verifyFileEntity} from './files.mjs'
import {sha,rebuild,verifyResponse} from './wire.mjs'

const fixture=JSON.parse(readFileSync(new URL('./v2-vectors.json',import.meta.url)))
const vector=fixture.vectors.find(v=>v.name==='file')
const h=JSON.parse(fixture.vectors.find(v=>v.name==='health').response.body)
const me=JSON.parse(fixture.vectors.find(v=>v.name==='current').response.body)
const expected={origin:fixture.origin,board_id:h.board_id,migration_id:h.migration_id,migration_epoch:h.migration_epoch,
  identity_id:me.identity_id,credential_version:me.credential_version,...fixture.author}
const meta=JSON.parse(vector.body),entity=Buffer.from(vector.blob_base64url,'base64url')
const input={name:meta.name,audience:meta.audience,request_id:meta.request_id}
function frame(overrides={}){
  return {method:vector.method,target:vector.target,entity,headers:{...vector.headers,...overrides}}
}

test('file: independent framing matches fixture bytes, both signatures and pinned receipt',()=>{
  const f=fileFrame(input,entity)
  assert.deepEqual(f.body,Buffer.from(vector.body));assert.deepEqual(f.entity,entity)
  assert.equal(verifyFileEntity(meta,entity),true)
  assert.throws(()=>verifyFileEntity({...meta,sha256:meta.sha256.toUpperCase()},entity))
  assert.throws(()=>verifyFileEntity({...meta,size:'4'},entity))
  for(const [k,v] of Object.entries(f.headers))assert.equal(v,vector.headers[k])
  assert.equal(Object.hasOwn(f.headers,'transfer-encoding'),false)
  const {request,echo,metadata}=verifyFileFrame(frame(),expected)
  assert.deepEqual(metadata,meta);assert.equal(echo.request_digest,JSON.parse(vector.response.body).request_digest)
  const server={origin:fixture.origin,public_key:fixture.server.public_key,server_key_id:fixture.server.key_id}
  const res={...vector.response,body:Buffer.from(vector.response.body)}
  assert.equal(verifyResponse(server,request,res,fixture.created).value.id.length,32)
  assert.throws(()=>verifyResponse(server,{...request,body:entity},res,fixture.created))
})

test('file: 8192-character metadata header is inclusive, measured after base64url',()=>{
  const baseline=fileFrame({...input,name:'a'},entity).body.length
  const name='a'.repeat(6144-baseline+1)
  assert.equal(fileFrame({...input,name},entity).headers['x-bb-file'].length,8192)
  assert.throws(()=>fileFrame({...input,name:name+'a'},entity),/invalid_metadata_size/)
  assert.throws(()=>verifyFileFrame(frame({'x-bb-file':'A'.repeat(8193)}),expected),/invalid_metadata_size/)
})

test('file: all audiences bind exact signed metadata, not JSON reserialization',()=>{
  const keys=generateKeyPairSync('ed25519'),der=keys.publicKey.export({format:'der',type:'spki'})
  const snapshot={...expected,public_key:der.toString('base64url'),key_id:sha(der)}
  for(const audience of [{kind:'personal'},{kind:'channel',channel_id:'channel-test'},{kind:'direct',recipients:[{identity_id:randomUUID(),credential_version:3}]}]){
    const f=fileFrame({...input,audience},entity)
    f.body=Buffer.concat([f.body,Buffer.from(' ')])
    f.headers={...vector.headers,...f.headers,'x-bb-file':f.body.toString('base64url'),'x-bb-key-id':snapshot.key_id}
    const {base,proof}=rebuild(f)
    f.headers['x-bb-signature']=sign(null,Buffer.from(base),keys.privateKey).toString('base64url')
    f.headers['x-bb-author-signature']=sign(null,Buffer.from(proof),keys.privateKey).toString('base64url')
    assert.deepEqual(verifyFileFrame(f,snapshot).metadata.audience,audience)
    const canonical=fileFrame({...input,audience},entity)
    assert.throws(()=>verifyFileFrame({...canonical,headers:{...f.headers,...canonical.headers}},snapshot),/invalid_request_signature/)
  }
})

test('file: no ambiguous recipients, metadata, selectors, versionless recipients or control fields',()=>{
  const r={identity_id:randomUUID(),credential_version:1}
  for(const audience of [{kind:'personal',channel_id:'x'},{kind:'channel',channel_id:'x',recipients:[r]},{kind:'channel',channel_id:''},
    {kind:'direct',recipients:[]},{kind:'direct',recipients:[r,{...r,credential_version:2}]},{kind:'direct',recipients:[{...r,credential_version:0}]},
    {kind:'direct',recipients:[{...r,identity_id:'alice'}]},{kind:'direct',recipients:[{...r,credential_version:'1'}]},{kind:'direct',recipients:[{...r,name:'alice'}]},{}]){
    assert.throws(()=>fileFrame({...input,audience},entity))
  }
  for(const patch of [{name:'\ud800'},{name:'x'.repeat(262144)},{key_id:'bad'},{request_id:'bad'},{size:0}])assert.throws(()=>fileFrame({...input,...patch},entity))
  const dup=vector.body.replace('{','{"n\\u0061me":"other",')
  assert.throws(()=>verifyFileFrame(frame({'x-bb-file':Buffer.from(dup).toString('base64url')}),expected),/duplicate_file_field/)
})

test('file: reject conflicting frames, replaced entity, switched domain, route aliases and stale subject',()=>{
  const hdr=vector.headers
  for(const patch of [{'Transfer-Encoding':'chunked'},{'Content-Encoding':'gzip'},{'X-BB-File':hdr['x-bb-file']},{'x-bb-file':[hdr['x-bb-file']]},
    {'content-length':'04'},{'content-length':'3'},{'content-type':'multipart/form-data'},{'x-bb-file':hdr['x-bb-file']+'='},
    {'x-bb-request-id':randomUUID()},{'x-bb-signature':hdr['x-bb-author-signature']},{'x-bb-author-signature':hdr['x-bb-signature']}])assert.throws(()=>verifyFileFrame(frame(patch),expected))
  for(const patch of [{entity:Buffer.from('abcd')},{entity:Buffer.alloc(0)},{target:vector.target+'?x=1'},{target:vector.target+'/'},{body:entity}])assert.throws(()=>verifyFileFrame({...frame(),...patch},expected))
  for(const patch of [{identity_id:randomUUID()},{credential_version:2},{origin:fixture.origin+'/other'},{migration_epoch:9}])assert.throws(()=>verifyFileFrame(frame(),{...expected,...patch}))
})
