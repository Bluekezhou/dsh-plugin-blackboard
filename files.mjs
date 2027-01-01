// Offline framing only. No network, private key, ACL decisions or file-system paths.
import {verify} from 'node:crypto'
import {isUpload} from './upload.mjs'
import {check,decode,positive,publicKey,rebuild,sha,uuid} from './wire.mjs'

const target='/v2/files/upload'
const headerLimit=8192,limit=Math.floor(headerLimit*3/4)
const text=x=>typeof x==='string' && x.length>0 && x.isWellFormed()
function exact(obj,fields){
  check(obj&&typeof obj==='object'&&!Array.isArray(obj)&&Object.keys(obj).length===fields.length&&
    fields.every(k=>Object.hasOwn(obj,k)),'invalid_file_fields')
}
function scope(a){
  if(a?.kind==='personal') {
    exact(a,['kind']);return {kind:'personal'}
  }
  if(a?.kind==='channel') {
    exact(a,['kind','channel_id']);check(text(a.channel_id),'invalid_file_channel')
    // Channel identifier grammar and lookup are not specified in WIRE-V2.
    return {kind:'channel',channel_id:a.channel_id}
  }
  check(a?.kind==='direct','invalid_file_audience')
  exact(a,['kind','recipients'])
  check(Array.isArray(a.recipients)&&a.recipients.length>0,'invalid_file_recipients')
  const ids=new Set(),recipients=[]
  for(const item of a.recipients){
    exact(item,['identity_id','credential_version'])
    const {identity_id,credential_version}=item
    check(uuid(identity_id)&&positive(credential_version)&&!ids.has(identity_id),'invalid_file_recipient')
    ids.add(identity_id);recipients.push({identity_id,credential_version})
  }
  return {kind:'direct',recipients}
}
function parseMetadata(bytes){
  check(Buffer.isBuffer(bytes)&&bytes.length<=limit,'invalid_metadata_size')
  const source=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes)
  const meta=JSON.parse(source)
  // Reject duplicated control names, including escaped spellings, without
  // reserializing the metadata for signatures or receipt verification.
  const levels=[]
  for(const [part] of source.matchAll(/"(?:[^"\\]|\\.)*"\s*:?|[{}]/g)){
    if(part==='{')levels.push(new Set())
    else if(part==='}')levels.pop()
    else if(part.endsWith(':')){
      const field=JSON.parse(part.slice(0,-1)),seen=levels.at(-1)
      check(!seen.has(field),'duplicate_file_field');seen.add(field)
    }
  }
  exact(meta,['name','size','sha256','audience','request_id'])
  check(text(meta.name)&&uuid(meta.request_id)&&Number.isSafeInteger(meta.size)&&meta.size>=0&&
    typeof meta.sha256==='string'&&/^[0-9a-f]{64}$/.test(meta.sha256),'invalid_file_metadata')
  scope(meta.audience)
  return meta
}

// For downloads the caller must first authenticate and bind the info receipt.
export function verifyFileEntity({size,sha256},bytes){
  check(Buffer.isBuffer(bytes)&&bytes.length===size&&sha(bytes,'hex')===sha256,'entity_mismatch')
  return true
}

// The caller persists `body` once for the operation. `entity` alone is the HTTP payload.
export function fileFrame(input,bytes){
  exact(input,['name','audience','request_id'])
  const stream=isUpload(bytes)
  check((stream||Buffer.isBuffer(bytes))&&text(input.name)&&uuid(input.request_id),'invalid_file_input')
  const entity=stream?bytes:Buffer.from(bytes)
  const body=Buffer.from(JSON.stringify({name:input.name,size:entity.length,sha256:stream?entity.sha256:sha(entity,'hex'),audience:scope(input.audience),request_id:input.request_id}))
  parseMetadata(body)
  return {method:'POST',target,body,entity,headers:{'content-type':'application/octet-stream','content-length':String(entity.length),'x-bb-file':body.toString('base64url')}}
}

// `expected` is a trusted offline snapshot, never derived from the frame.
// Validation proves byte consistency only; it grants no permission to upload.
export function verifyFileFrame(frame,expected){
  check(frame.method==='POST'&&frame.target===target&&Buffer.isBuffer(frame.entity),'invalid_file_route')
  const h=Object.create(null)
  for(const [raw,value] of Object.entries(frame.headers)){
    const key=raw.toLowerCase()
    check(typeof value==='string'&&!Object.hasOwn(h,key),'duplicate_or_invalid_header')
    h[key]=value
  }
  check(!Object.hasOwn(h,'transfer-encoding')&&!Object.hasOwn(h,'content-encoding')&&!Object.hasOwn(h,'trailer')&&
    h['content-type']==='application/octet-stream'&&h['content-length']===String(frame.entity.length),'invalid_file_framing')
  check(h['x-bb-file']?.length<=headerLimit,'invalid_metadata_size')
  const body=Buffer.from(h['x-bb-file'],'base64url')
  check(body.toString('base64url')===h['x-bb-file']&&(!Object.hasOwn(frame,'body')||Buffer.isBuffer(frame.body)&&frame.body.equals(body)),'metadata_bytes_mismatch')
  const metadata=parseMetadata(body)
  check(metadata.request_id===h['x-bb-request-id'],'request_id_mismatch')
  verifyFileEntity(metadata,frame.entity)
  const request={method:'POST',target,body,headers:h}
  const {base,proof,echo}=rebuild(request)
  check(h['x-bb-origin']===expected.origin,'origin_mismatch')
  for(const key of ['board_id','migration_id','migration_epoch','identity_id','credential_version','key_id'])check(echo[key]===expected[key],'subject_mismatch')
  const key=publicKey(expected.public_key,expected.key_id)
  check(verify(null,Buffer.from(base),key,decode(h['x-bb-signature'],64)),'invalid_request_signature')
  check(verify(null,Buffer.from(proof),key,decode(h['x-bb-author-signature'],64)),'invalid_author_proof')
  return {metadata,request,echo}
}
