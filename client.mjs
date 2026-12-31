// Isolated protocol adapter only. No DSH registration, no authorizer, no key sourcing.
import {sign,verify} from 'node:crypto'
import {check,manifest,sha,decode,token,publicKey,exchange,prepare,uuid,positive,routes,verifyResponse} from './wire.mjs'
import {readFileSync,writeFileSync,renameSync,realpathSync,lstatSync} from 'node:fs'
import {join} from 'node:path'
import {isScopeGrant} from './scope.mjs'
import {assertHistoryManifest} from './cutover.mjs'
const validName=x=>typeof x==='string'&&/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(x)
const safe=x=>Number.isSafeInteger(x)&&x>=0
const errors=new Set(['429:RATE_LIMITED','403:RESERVATION_REQUIRED','410:RESERVATION_EXPIRED','409:NAME_UNAVAILABLE','409:POLICY_MISMATCH','409:IDEMPOTENCY_CONFLICT','409:REPLAYED_REQUEST','409:STALE_VERSION','409:MIGRATION_MISMATCH','409:PROTOCOL_UPGRADE_REQUIRED','503:BOARD_FROZEN','403:CREDENTIAL_INACTIVE','401:CREDENTIAL_INACTIVE','403:SCOPE_DENIED','401:SIGNATURE_REQUIRED','404:REQUEST_NOT_FOUND','410:REQUEST_EXPIRED'])
const observations=new Map()
export function inspectHealth(m,h,floor){
  check(h.protocol_version===2&&h.minimum_client_protocol===2&&['identity_v2','signed_requests','signed_responses'].every(k=>h.capabilities?.[k]===true)&&h.name_policy?.mode==='admin_reserved'&&h.name_policy.version===1,'unsupported')
  check(h.board_id===m.board_id,'trust_changed')
  check(h.migration_epoch===m.migration_epoch&&h.migration_id===m.migration_id&&h.log_generation===m.log_generation,'migration_required')
  const scope=JSON.stringify([m.origin,m.server_key_id,m.board_id,m.migration_id,m.migration_epoch,m.log_generation])
  const prior=observations.get(scope)
  check(safe(h.latest)&&h.latest>=Math.max(floor,m.latest??0,prior?.latest??0),'log_rollback')
  check(safe(h.auth_seq)&&h.auth_seq>=Math.max(m.auth_seq??0,prior?.auth_seq??0),'audit_rollback')
  assertHistoryManifest(m,h)
  check(['ready','frozen','read_only'].includes(h.write_state),'unsupported')
  observations.set(scope,{latest:h.latest,auth_seq:h.auth_seq})
  return h.write_state
}
export function identityClient({trusted,scope,dir,public_key,privateKey,binding}){
  const live=()=>check(binding?.scope===scope&&binding.guard()===true,'ineligible')
  live()
  const m=manifest(trusted),key_id=sha(Buffer.from(public_key,'base64url')),pub=publicKey(public_key,key_id)
  check(privateKey?.type==='private'&&privateKey.asymmetricKeyType==='ed25519'&&typeof scope==='string'&&scope.length>0)
  check(realpathSync(dir)===dir&&lstatSync(dir).isDirectory()&&(lstatSync(dir).mode&0o077)===0,'unsafe_test_directory')
  const file=join(dir,sha(JSON.stringify(['v2',scope]))+'.json')
  const bind=sha(JSON.stringify([scope,m.origin,m.server_key_id,m.board_id,m.migration_id,m.migration_epoch,m.log_generation,key_id]))
  const read=()=>{try{return readFileSync(file,'utf8')}catch(e){if(e.code!=='ENOENT')throw e}}
  let snapshot=read(),record=snapshot===undefined?{bind,latest:0}:JSON.parse(snapshot),busy=false
  check(record.bind===bind&&safe(record.latest),'migration_required')
  if(record.request_id){
    check(uuid(record.request_id)&&validName(record.name)&&typeof record.body==='string','binding_changed')
    const kind=record.kind??'create'
    check(kind==='create'||(kind==='succession'&&Array.isArray(record.requested_scopes)&&!record.requested_scopes.length),'binding_changed')
    const original=JSON.stringify({kind,name:record.name,public_key,requested_scopes:record.requested_scopes??[],policy_version:1,request_id:record.request_id})
    const expected=sha(JSON.stringify(['bb-operation-v2',m.origin,m.board_id,m.migration_id,m.migration_epoch,null,key_id,0,record.request_id,'POST',routes.create,sha(original)]))
    check(record.body===original&&expected===record.request_digest,'binding_changed')
  }
  // A local status string or a missing remote request is not a signed refusal.
  // The candidate key attests the scope and time at which wire verified the response.
  const attest=(q,receipt)=>Buffer.from(JSON.stringify(['bb-declined-create-v1',bind,q.echo.request_digest,receipt]))
  function declinedCreate(name){
    if(record.phase!=='blocked'||record.kind!=='create'||record.name!==name||record.code!=='NAME_UNAVAILABLE'||
       !record.refusal||record.assigned||record.inheritance||record.auth_seq!==undefined||record.request_version!==undefined||
       !Array.isArray(record.requested_scopes)||record.requested_scopes.length)return false
    try{
      const q=prepare(m,key_id,'create',{kind:'create',name,public_key,requested_scopes:[],policy_version:1},undefined,record.request_id)
      const {receipt,signature}=record.refusal
      if(q.body.toString()!==record.body||!verify(null,attest(q,receipt),pub,decode(signature,64))||!positive(receipt.observed))return false
      q.headers['bb-challenge']=receipt.challenge
      // Historical evidence only: not current authority, never replay the request.
      const v=verifyResponse(m,q,{status:409,headers:receipt.headers,body:Buffer.from(receipt.body,'base64url')},receipt.observed)
      return v.value.code==='NAME_UNAVAILABLE'
    }catch{return false}
  }
  function save(delta){
    live()
    const next={...record,...delta},bytes=JSON.stringify(next)
    check(read()===snapshot,'changed_snapshot')
    writeFileSync(file+'.new',bytes,{flag:'wx',mode:0o600,flush:true});renameSync(file+'.new',file)
    record=next;snapshot=bytes
  }
  const guard=(fn)=>async (...args)=>{
    check(!busy,'busy');busy=true
    try{live();check(read()===snapshot,'changed_snapshot');const result=await fn(...args);live();return result}finally{busy=false}
  }
  let floor=Math.max(record.latest,m.latest??0),highestAuth=record.auth_seq??0
  let direct=false,successions=false
  const query=async (signal)=>{
    const {value:h,status}=await exchange(m,{method:'GET',target:'/health',headers:{'bb-challenge':token()},body:Buffer.alloc(0)},signal)
    live();check(status===200,'health_unavailable');const mode=inspectHealth(m,h,floor)
    direct=h.capabilities.direct_application===true
    successions=h.capabilities.identity_succession===true
    floor=h.latest
    if(mode==='ready'&&floor>record.latest)save({latest:floor})
    return mode
  }
  const summary=(state,mode,extra={})=>({state,write_state:mode,writable:false,blocked_reason:mode!=='ready'?mode:state,...extra})
  const target=()=>({...(record.kind==='succession'?{succession:true}:{}),name:record.name,key_id,subject_request_id:record.request_id,subject_request_digest:record.request_digest})
  async function post(q,signal){
    live();signal.throwIfAborted()
    const sig=sign(null,Buffer.from(q.base),privateKey)
    check(verify(null,Buffer.from(q.base),pub,sig),'key_mismatch')
    q.headers['x-bb-signature']=sig.toString('base64url')
    const result=await exchange(m,q,AbortSignal.any([signal,binding.signal]));live();return result
  }
  const error=(status,v)=>{check(typeof v.code==='string'&&errors.has(`${status}:${v.code}`),'unverified_outcome');return v.code}
  return Object.freeze({
    discover:guard(async (signal=new AbortController().signal)=>{
      const mode=await query(signal)
      return summary(mode==='ready'?'discovered':mode,mode,{blocked_reason:mode==='ready'?'identity_only':mode,board_id:m.board_id,migration_id:m.migration_id,migration_epoch:m.migration_epoch,log_generation:m.log_generation,latest:floor,key_id})
    }),
    create:guard(async (name,requested_scopes=[],kind='create',recheck)=>{
      check(kind==='create'||(kind==='succession'&&Array.isArray(requested_scopes)&&!requested_scopes.length),'invalid_arguments')
      check(validName(name),'invalid_name')
      const canRetry=(record.kind??'create')===kind&&record.name===name&&((record.phase==='not_reserved'&&record.code==='RESERVATION_REQUIRED')||
        (record.phase==='rate_limited'&&record.code==='RATE_LIMITED'))
      const afterRefusal=!!record.request_id&&kind==='succession'&&declinedCreate(name)
      check(!record.request_id||canRetry||afterRefusal,'query_original_only')
      check(binding?.scope===scope&&binding.guard()&&Array.isArray(requested_scopes),'owner_proof_unavailable')
      requested_scopes=structuredClone(requested_scopes)
      const mode=await query(binding.signal);check(binding.guard(),'owner_proof_unavailable')
      if(mode!=='ready')return summary(mode,mode)
      const directAtReview=direct
      if(kind==='succession')check(successions,'unsupported')
      const q=prepare(m,key_id,'create',{kind,name,public_key,requested_scopes,policy_version:1})
      const grant=await binding.authorize({operation:kind,name,key_id,requested_scopes,request_id:q.echo.request_id,request_digest:q.echo.request_digest})
      const live=()=>isScopeGrant(grant)&&binding.guard()&&grant.operation===kind&&grant.name===name&&grant.scope===scope&&grant.key_id===key_id&&grant.board_id===m.board_id&&grant.origin===m.origin&&grant.server_key_id===m.server_key_id&&grant.migration_id===m.migration_id&&grant.migration_epoch===m.migration_epoch&&grant.log_generation===m.log_generation&&grant.request_id===q.echo.request_id&&grant.request_digest===q.echo.request_digest
      try{
      check(live(),'owner_proof_unavailable')
      const again=await query(grant.signal)
      if(again!=='ready')return summary(again,again)
      check(kind==='succession'?successions:directAtReview===direct,'changed_snapshot')
      if(recheck)await recheck()
      check(live()&&grant.consume?.()===true&&live(),'owner_proof_unavailable')
      save({kind,name,requested_scopes,request_id:q.echo.request_id,request_digest:q.echo.request_digest,body:q.body.toString(),phase:'submitting',code:undefined,refusal:undefined,...(canRetry||afterRefusal?{previous_declined:record.request_id}:{})})
      try {
        check(live(),'owner_proof_unavailable');const {status,value:v,refusal:receipt}=await post(q,grant.signal);check(live(),'owner_proof_unavailable')
        if(status!==202){
          const code=error(status,v)
          if(status===429&&code==='RATE_LIMITED'){
            save({phase:'rate_limited',code});return summary('rate_limited',mode,{code,...target()})
          }
          if(status===403&&code==='RESERVATION_REQUIRED'){
            save({phase:'not_reserved',code});return summary('prepared',mode,{code,...target()})
          }
          const refusal=kind==='create'&&code==='NAME_UNAVAILABLE'&&receipt?
            {receipt,signature:sign(null,attest(q,receipt),privateKey).toString('base64url')}:undefined
          save({phase:'blocked',code,refusal});return summary(code==='BOARD_FROZEN'?'frozen':'blocked',code==='BOARD_FROZEN'?'frozen':mode,{code,...target()})
        }
        check(v.state==='pending'&&(kind!=='succession'||v.request_version===1)&&positive(v.request_version)&&typeof v.expires_at==='string'&&new Date(v.expires_at).toISOString()===v.expires_at)
        save({phase:'pending',request_version:v.request_version})
        return summary('pending',mode,{...target(),request_version:v.request_version,expires_at:v.expires_at})
      }catch{return summary('outcome_unknown',mode,target())}
      }finally{grant?.finish()}
    }),
    status:guard(async (signal=new AbortController().signal)=>{
      const mode=await query(signal)
      if(!record.request_id)return summary('unconfigured',mode,{key_id})
      if(record.phase==='rate_limited')return summary('rate_limited',mode,{code:record.code,...target()})
      if(record.phase==='not_reserved'||record.phase==='blocked')return summary(record.phase==='not_reserved'?'prepared':'blocked',mode,{code:record.code,...target()})
      const q=prepare(m,key_id,'status',{subject_request_id:record.request_id,public_key})
      const {status,value:v}=await post(q,signal)
      if(status!==200){const code=error(status,v);return summary(record.phase==='submitting'?'outcome_unknown':'blocked',mode,{code,...target()})}
      check(v.subject_request_id===record.request_id&&positive(v.request_version)&&v.request_version>=(record.request_version??1)&&['pending','approved','rejected','expired','cancelled','superseded'].includes(v.state),'status_mismatch')
      check(record.phase!=='blocked'&&(!record.assigned||v.state==='approved')&&(!['expired','cancelled','superseded','rejected'].includes(record.phase)||v.state===record.phase),'status_conflict')
      const observation={...target(),request_version:v.request_version,remote_state:v.state}
      if(v.state==='approved'){
        check(uuid(v.assigned_identity_id)&&positive(v.assigned_credential_version)&&positive(v.auth_seq)&&v.auth_seq>=highestAuth,'assignment_invalid')
        const succession=record.kind==='succession'
        if(succession){
          check(successions&&v.request_version===2&&typeof v.inherit_files==='boolean'&&
            positive(v.predecessor_credential_version)&&v.assigned_credential_version===v.predecessor_credential_version+1&&
            v.predecessor_key_id!==key_id&&v.predecessor_key_id!==m.server_key_id,'assignment_invalid')
          decode(v.predecessor_key_id,32)
        }else check(v.assigned_credential_version===1&&v.predecessor_key_id===undefined&&v.inherit_files===undefined,'assignment_invalid')
        const inheritance=succession?{succession:true,inherit_files:v.inherit_files,predecessor_key_id:v.predecessor_key_id,predecessor_credential_version:v.predecessor_credential_version}:{}
        if(record.assigned)check(Object.entries(inheritance).every(([k,val])=>record.inheritance?.[k]===val),'assignment_changed')
        const assigned={identity_id:v.assigned_identity_id,credential_version:v.assigned_credential_version}
        check(!record.assigned||(record.assigned.identity_id===assigned.identity_id&&record.assigned.credential_version===assigned.credential_version&&v.auth_seq>=record.auth_seq),'assignment_changed')
        highestAuth=v.auth_seq
        if(mode==='ready')save({phase:'approved',assigned,inheritance,auth_seq:v.auth_seq,request_version:v.request_version})
        return summary('current_required',mode,{...observation,...assigned,...inheritance,auth_seq:v.auth_seq})
      }
      if(mode==='ready')save({phase:v.state,request_version:v.request_version})
      return summary(v.state,mode,observation)
    }),
    current:guard(async (signal=new AbortController().signal)=>{
      check(record.assigned,'verified_assignment_required')
      const mode=await query(signal),q=prepare(m,key_id,'current',{},record.assigned)
      if(record.kind==='succession')check(successions&&record.inheritance?.succession===true,'unsupported')
      const {status,value:v}=await post(q,signal)
      if(status!==200){const code=error(status,v);return summary(code==='CREDENTIAL_INACTIVE'?'revoked':'blocked',mode,{code})}
      check(v.name===record.name&&v.public_key===public_key&&positive(v.identity_version)&&v.credential_status==='active'&&positive(v.auth_seq)&&v.auth_seq>=highestAuth&&Array.isArray(v.scopes)&&v.scopes.every(s=>validName(s.channel_id)&&['admin','member','viewer'].includes(s.role))&&new Set(v.scopes.map(s=>s.channel_id)).size===v.scopes.length,'current_mismatch')
      highestAuth=v.auth_seq
      return summary('local_confirmation_required',mode,{...record.assigned,...(record.kind==='succession'?record.inheritance:{}),key_id,name:v.name,identity_version:v.identity_version,auth_seq:v.auth_seq,scopes:v.scopes,credential_status:v.credential_status})
    })
  })
}
