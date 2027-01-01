// No private endpoint is admitted from a plain manifest. The original, frozen
// admission capability must survive all the way down to the HTTP request.
import {boundState,pendingProbe} from './admission.mjs'
import {createHash,createPublicKey,verify,randomBytes,randomUUID} from 'node:crypto'
import {isIPv4} from 'node:net'
import {request} from 'node:http'
import {pipeline} from 'node:stream/promises'
import {isUpload,checkUpload} from './upload.mjs'
export const check=(ok,reason='invalid_wire')=>{if(!ok)throw Error(reason)}
export const sha=(bytes,encoding='base64url')=>createHash('sha256').update(bytes).digest(encoding)
const digest=b=>'sha-256=:'+sha(b,'base64')+':'
export const uuid=x=>typeof x==='string'&&/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(x)
export const positive=n=>Number.isSafeInteger(n)&&n>0
export function decode(s,n,encoding='base64url'){
  check(typeof s==='string');const b=Buffer.from(s,encoding);check(b.length===n&&b.toString(encoding)===s);return b
}
export function publicKey(text,id){
  const der=decode(text,44);check(sha(der)===id,'key_mismatch')
  const key=createPublicKey({key:der,format:'der',type:'spki'})
  check(key.asymmetricKeyType==='ed25519'&&key.export({format:'der',type:'spki'}).equals(der));return key
}
export const routes=Object.freeze({create:'/v2/identity/requests',status:'/v2/identity/requests/status',current:'/v2/identity/current',migration:'/v2/identity/migration',message:'/v2/messages',note:'/v2/notes',operation:'/v2/operations/status',
  inspect:'/v2/identity/consent-info',consent:'/v2/identity/consent',search:'/v2/search',
  inboxRead:'/v2/inbox/read',inboxGet:'/v2/inbox/get',read:'/v2/messages/read',get:'/v2/messages/get',noteGet:'/v2/notes/get',history:'/v2/notes/history',list:'/v2/notes/list',
  fileList:'/v2/files/list',info:'/v2/files/info',download:'/v2/files/download',file:'/v2/files/upload',channels:'/v2/channels/list',channel:'/v2/channels'})
export const token=()=>randomBytes(16).toString('base64url')
export function manifest(x){
  if(boundState(x))return x
  const copy=Object.freeze({...x}),u=new URL(copy.origin)
  check(u.protocol==='http:'&&u.origin===copy.origin&&isIPv4(u.hostname)&&u.hostname.startsWith('127.')&&u.port&&u.port!=='0'&&u.port!=='7908','isolated_loopback_only')
  check(uuid(copy.board_id)&&uuid(copy.migration_id)&&positive(copy.migration_epoch)&&uuid(copy.log_generation),'invalid_manifest')
  publicKey(copy.public_key,copy.server_key_id)
  return copy
}
const candidate=new Set([routes.create,routes.status,'/v2/identity/migration'])
const author=new Map([['/v2/messages','bb-message-v2'],['/v2/notes','bb-note-v2'],['/v2/files/upload','bb-file-v2']])
export function rebuild({method,target,headers:h,body}){
  const get=k=>h['x-bb-'+k], number=k=>{const text=get(k);check(typeof text==='string'&&/^(0|[1-9]\d*)$/.test(text)&&Number.isSafeInteger(+text));return +text}
  const pre=candidate.has(target),id=get('identity-id'),version=number('credential-version')
  check(method==='POST'&&Object.values(routes).includes(target)&&get('protocol')==='2')
  check(pre?id==='-'&&version===0:uuid(id)&&version>0)
  check(uuid(get('board-id'))&&uuid(get('migration-id'))&&uuid(get('request-id'))&&positive(number('migration-epoch')))
  check(typeof get('time')==='string'&&/^\d{13}$/.test(get('time')))
  decode(get('key-id'),32);decode(get('nonce'),16);decode(h['bb-challenge'],16);check(h['bb-challenge']!==get('nonce'))
  const echo={board_id:get('board-id'),migration_id:get('migration-id'),migration_epoch:number('migration-epoch'),identity_id:pre?null:id,key_id:get('key-id'),credential_version:version,request_id:get('request-id')}
  const A=[get('origin'),...Object.values(echo)],B=[method,target,sha(body)]
  const base=domain=>JSON.stringify([domain,...A,get('time'),get('nonce'),...B])
  return {base:base(pre?'bb-candidate-v2':'bb-request-v2'),proof:author.has(target)?base(author.get(target)):undefined,
    echo:{...echo,request_digest:sha(JSON.stringify(['bb-operation-v2',...A,...B]))}}
}
export function prepare(m,keyId,kind,fields,subject,request_id=randomUUID()){
  check(Object.hasOwn(routes,kind)&&uuid(request_id));const target=routes[kind]
  const headers={'content-type':'application/json','bb-challenge':token(),'x-bb-protocol':'2','x-bb-origin':m.origin,
    'x-bb-board-id':m.board_id,'x-bb-migration-id':m.migration_id,'x-bb-migration-epoch':String(m.migration_epoch),
    'x-bb-identity-id':subject?.identity_id??'-','x-bb-key-id':keyId,'x-bb-credential-version':String(subject?.credential_version??0),
    'x-bb-request-id':request_id,'x-bb-time':String(Date.now()),'x-bb-nonce':token()}
  const q={method:'POST',target,headers,body:Buffer.from(JSON.stringify({...fields,request_id}))}
  check(q.body.length<=262144);return {...q,...rebuild(q)}
}
export function verifyResponse(m,q,res,now=Math.floor(Date.now()/1000)){
  const {status,body,headers:h}=res
  check(Number.isInteger(status)&&status>=100&&status<=599&&!(status>=300&&status<400)&&body.length<=16777216)
  check(!Object.hasOwn(h,'content-encoding')&&!Object.hasOwn(h,'trailer'))
  const created=Number(/^bb=\([^)]*\);created=(\d+);/.exec(h['signature-input'])?.[1])
  check(Number.isSafeInteger(created)&&created<=now+5&&now<created+60,'stale_response')
  const challenge=q.headers['bb-challenge'];decode(challenge,16)
  const items=[['"@status"',status],['"content-digest"',digest(body)],['"content-type"','application/json; charset=utf-8'],['"bb-request-digest"',digest(q.body)],['"@method";req',q.method],['"@target-uri";req',m.origin+q.target]]
  for(const [k,v] of items.slice(1,4))check(h[JSON.parse(k)]===v,'digest_or_type_mismatch')
  const params=`(${items.map(x=>x[0]).join(' ')});created=${created};expires=${created+60};nonce="${challenge}";keyid="${m.server_key_id}";alg="ed25519"`
  check(h['signature-input']==='bb='+params,'response_parameters')
  items.push(['"@signature-params"',params]);const base=items.map(p=>p.join(': ')).join('\n')
  const sig=decode(/^bb=:(.+):$/.exec(h.signature)?.[1],64,'base64')
  check(verify(null,Buffer.from(base),publicKey(m.public_key,m.server_key_id),sig),'invalid_response_signature')
  const value=parseBytes(body)
  if(q.method==='POST')for(const [k,v] of Object.entries(rebuild(q).echo))check(value[k]===v,'receipt_mismatch')
  return {base,value,status}
}
export function parseBytes(body){
  const text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(body)
  const seen=[]
  // JSON.parse validates grammar. Reject duplicate decoded member names at each nesting level.
  const value=JSON.parse(text,(_,v)=>{check(typeof v!=='number'||Number.isFinite(v));check(typeof v!=='string'||v.isWellFormed());return v})
  for(const match of text.matchAll(/"(?:[^"\\]|\\.)*"\s*:?|[{}]/g)){
    const part=match[0]
    if(part==='{')seen.push(new Set())
    else if(part==='}')seen.pop()
    else if(part.endsWith(':')){const k=JSON.parse(part.slice(0,-1));check(k.isWellFormed()&&!seen.at(-1).has(k));seen.at(-1).add(k)}
  }
  check(value&&typeof value==='object'&&!Array.isArray(value))
  return value
}
export async function exchange(m,q,signal,{blob,download}={}){
  m=manifest(m)
  check(q.method==='GET'?q.target==='/health'||/^\/v2\/keys\/[\w-]{43}$/.test(q.target):q.method==='POST'&&Object.values(routes).includes(q.target))
  // Health is the probe itself. Never block it on its own completion.
  if(q.target!=='/health'){
    let wait
    while((wait=pendingProbe(m,signal)))await wait
    signal.throwIfAborted()
  }
  const mode=boundState(m)
  if(mode && q.target!=='/health'){
    check(mode!=='unverified','preflight_required')
    if(mode!=='ready')check(q.method==='GET'||[routes.migration,routes.status,routes.current].includes(q.target),'read_only')
    if(q.method==='POST'){
      const {echo}=rebuild(q)
      check(q.headers['x-bb-origin']===m.origin&&echo.board_id===m.board_id&&echo.migration_id===m.migration_id&&echo.migration_epoch===m.migration_epoch,'migration_required')
    }
  }
  check((q.target===routes.file)===(blob!==undefined)&&(q.target===routes.download)===(download!==undefined))
  const streaming=isUpload(blob)
  if(streaming)checkUpload(blob)
  if(blob!==undefined){const meta=parseBytes(q.body);check((streaming||Buffer.isBuffer(blob))&&meta.size===blob.length&&meta.sha256===(streaming?blob.sha256:sha(blob,'hex'))&&q.headers['x-bb-file']===q.body.toString('base64url')&&q.headers['x-bb-file'].length<=8192&&q.headers['content-type']==='application/octet-stream')}
  const payload=blob??q.body
  const wait=[routes.read,routes.inboxRead].includes(q.target)?parseBytes(q.body).wait??0:0
  check(Number.isInteger(wait)&&wait>=0&&wait<=45,'invalid_wait')
  const deadline=AbortSignal.any([signal,AbortSignal.timeout(streaming||download?300000:10000+wait*1000)])
  const res=await new Promise((resolve,reject)=>{
    const req=request(m.origin+q.target,{agent:false,method:q.method,signal:deadline,headers:{...q.headers,'content-length':payload.length}},async r=>{
      try {
        const headers=Object.create(null)
        for(const [k,values] of Object.entries(r.headersDistinct)){check(values.length===1);headers[k]=values[0]}
        const parts=[];let size=0
        const binary=download&&r.statusCode===200
        if(binary){
          const {size:expected,sha256,onChunk}=download
          check(!headers['content-encoding']&&!headers['transfer-encoding']&&headers['content-length']===String(expected)&&
            Number.isSafeInteger(expected)&&expected>=0&&expected<=(onChunk?2**30:16777216),'invalid_download')
          const hash=createHash('sha256')
          for await(const chunk of r){
            deadline.throwIfAborted();size+=chunk.length;check(size<=expected,'invalid_download');hash.update(chunk)
            if(onChunk)await onChunk(chunk)
            else parts.push(chunk)
          }
          check(r.complete&&!r.rawTrailers.length&&size===expected&&hash.digest('hex')===sha256,'download_mismatch')
          return resolve(onChunk?{status:200,size,sha256}:{status:200,bytes:Buffer.concat(parts)})
        }
        for await(const chunk of r){size+=chunk.length;check(size<=16777216);parts.push(chunk)}
        check(r.complete&&!r.rawTrailers.length);resolve({status:r.statusCode,headers,body:Buffer.concat(parts)})
      }catch(e){r.destroy();reject(e)}
    })
    req.on('error',reject);req.on('upgrade',(_,s)=>{s.destroy();reject(Error('upgrade_refused'))})
    if(streaming) pipeline(blob,req,{signal:deadline}).catch(reject)
    else req.end(payload)
  })
  deadline.throwIfAborted()
  if(download&&res.status===200)return res
  const checked=verifyResponse(m,q,res)
  // Private, minimal signed terminal receipt; never pass headers or payloads to tools.
  if(q.target===routes.create&&checked.status===409&&checked.value.code==='NAME_UNAVAILABLE'){
    const fields=['signature-input','signature','content-type','content-digest','bb-request-digest']
    checked.refusal={observed:Math.floor(Date.now()/1000),challenge:q.headers['bb-challenge'],
      body:res.body.toString('base64url'),headers:Object.fromEntries(fields.map(k=>[k,res.headers[k]]))}
  }
  return checked
}
