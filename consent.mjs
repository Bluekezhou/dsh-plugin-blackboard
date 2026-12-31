// Original endpoint only. Nothing here enrolls the recipient or activates a replacement key.
import {sign,verify} from 'node:crypto'
import {readFileSync,writeFileSync,realpathSync,lstatSync} from 'node:fs'
import {join} from 'node:path'
import {isDeepStrictEqual as same} from 'node:util'
import {manifest,publicKey,exchange,token,uuid,positive,sha,check,decode,prepare,parseBytes,routes} from './wire.mjs'
import {inspectHealth} from './client.mjs'
import {activeBinding} from './activation.mjs'
import {isScopeGrant} from './scope.mjs'

const batch=['origin','server_key_id','board_id','migration_id','migration_epoch','log_generation']
const label=v=>typeof v==='string'&&/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(v)
const exact=(v,keys)=>check(v&&Object.getPrototypeOf(v)===Object.prototype&&Object.keys(v).length===keys.length&&keys.every(k=>Object.hasOwn(v,k)),'invalid_proposal')
const requireSubject=x=>{
  exact(x,['subject_request_id','subject_request_digest'])
  check(uuid(x.subject_request_id),'invalid_subject');decode(x.subject_request_digest,32)
  return {...x}
}
const subjectOf=x=>({subject_request_id:x.subject_request_id,subject_request_digest:x.subject_request_digest})
const roles=scopes=>{
  check(Array.isArray(scopes)&&new Set(scopes.map(s=>s.channel_id)).size===scopes.length,'invalid_scopes')
  for(const r of scopes){exact(r,['channel_id','role']);check(label(r.channel_id)&&['admin','member','viewer'].includes(r.role),'invalid_role')}
}
// The server signature authenticates the response. Separately bind the exact original
// candidate body bytes to the digest the owner received out of band.
export function reviewProposal(m,current,subject,info,now=Date.now()){
  requireSubject(subject)
  check(same(subjectOf(info),subject)&&info.state==='awaiting_consent'&&info.request_version===1,'subject_mismatch')
  const expiry=Date.parse(info.expires_at)
  check(Number.isFinite(expiry)&&new Date(expiry).toISOString()===info.expires_at&&now<expiry&&expiry<=now+905000,'expiry_mismatch')
  check(typeof info.body_base64url==='string'&&info.body_base64url.length<=349526,'proposal_too_large')
  const bytes=Buffer.from(info.body_base64url,'base64url')
  check(bytes.toString('base64url')===info.body_base64url&&bytes.length<=262144,'invalid_proposal_encoding')
  const b=parseBytes(bytes)
  const fields=['kind','name','requested_scopes','expected_identity_id','expected_identity_version','expected_old_key_id','expected_credential_version']
  exact(b,[...fields,'request_id','policy_version','public_key'])
  check(b.request_id===subject.subject_request_id&&b.policy_version===1&&['rotate','transfer'].includes(b.kind)&&label(b.name),'proposal_mismatch')
  for(const k of fields)check(same(b[k],info[k]),'projection_mismatch')
  check(current.credential_status==='active'&&current.name===b.name&&uuid(b.expected_identity_id)&&b.expected_identity_id===current.identity_id&&
    b.expected_old_key_id===current.key_id&&positive(b.expected_credential_version)&&b.expected_credential_version===current.credential_version&&
    positive(b.expected_identity_version)&&b.expected_identity_version===current.identity_version,'stale_identity')
  decode(current.key_id,32);publicKey(b.public_key,info.new_key_id)
  check(info.new_key_id!==current.key_id,'same_key')
  roles(current.scopes);roles(b.requested_scopes)
  check(b.requested_scopes.length<=10&&b.requested_scopes.every(s=>current.scopes.some(r=>same(s,r))),'scope_escalation')
  const digest=sha(JSON.stringify(['bb-operation-v2',m.origin,m.board_id,m.migration_id,m.migration_epoch,null,info.new_key_id,0,b.request_id,'POST',routes.create,sha(bytes)]))
  check(digest===subject.subject_request_digest,'candidate_digest_mismatch')
  return {...Object.fromEntries(batch.map(k=>[k,m[k]])),...subject,...Object.fromEntries(fields.map(k=>[k,b[k]])),new_key_id:info.new_key_id,
    expires_at:info.expires_at,request_version:1,state:'awaiting_consent'}
}
function receipt(r,info,op){
  check(r.state==='pending'&&r.request_version===2&&r.subject_request_id===info.subject_request_id&&r.kind===info.kind&&r.new_key_id===info.new_key_id,'bad_consent_receipt')
  return {...op,state:'pending',request_version:2,kind:r.kind,new_key_id:r.new_key_id,subject_request_id:r.subject_request_id}
}
export function consentClient({trusted,binding,local,privateKey,dir}){
  const m=manifest(trusted),s=local
  check(activeBinding(s)&&s.approved===true&&s.scope===binding.scope&&batch.every(k=>s[k]===m[k]),'local_confirmation_required')
  check(realpathSync(dir)===dir&&lstatSync(dir).isDirectory()&&(lstatSync(dir).mode&0o077)===0,'unsafe_directory')
  const pub=publicKey(s.public_key,s.key_id)
  const journal=id=>join(dir,sha(JSON.stringify(['v2-consent',binding.scope,m.board_id,m.migration_id,s.identity_id,s.key_id,s.credential_version,id]))+'.json')
  let floor=m.latest??0,inactive=false
  const live=grant=>check(!inactive&&binding.guard()&&!binding.signal.aborted&&(!grant||isScopeGrant(grant)),'binding_changed')
  async function send(q,grant){
    live(grant)
    const signature=sign(null,Buffer.from(q.base),privateKey)
    check(verify(null,Buffer.from(q.base),pub,signature),'key_mismatch')
    q.headers['x-bb-signature']=signature.toString('base64url')
    const response=await exchange(m,q,grant?.signal??binding.signal);live(grant)
    if(response.status===403&&response.value.code==='CREDENTIAL_INACTIVE'){inactive=true;throw Error('credential_inactive')}
    return response
  }
  async function health(grant){
    live(grant)
    const {status,value:h}=await exchange(m,{method:'GET',target:'/health',headers:{'bb-challenge':token()},body:Buffer.alloc(0)},grant?.signal??binding.signal)
    live(grant);check(status===200&&inspectHealth(m,h,floor)==='ready','frozen')
    check(h.capabilities.transfer===true&&h.capabilities.rotation===true&&h.capabilities.operation_status===true,'unsupported')
    floor=Math.max(floor,h.latest)
  }
  async function examine(input,grant){
    const subject=requireSubject(input)
    await health(grant)
    const {status,value:c}=await send(prepare(m,s.key_id,'current',{},s),grant)
    check(status===200&&s.name===c.name&&s.public_key===c.public_key&&s.identity_version<=c.identity_version&&positive(c.auth_seq)&&c.auth_seq>=s.auth_seq,'current_mismatch')
    const res=await send(prepare(m,s.key_id,'inspect',subject,s),grant)
    check(res.status===200,'proposal_unavailable')
    return reviewProposal(m,c,subject,res.value)
  }
  async function inspect(input){return examine(input)}
  const fields=r=>({...subjectOf(r),kind:r.kind,new_key_id:r.new_key_id,expected_request_version:1})
  async function consent(reviewed){
    const provided=structuredClone(reviewed),subject=subjectOf(provided)
    const r=await examine(subject)
    check(same(r,provided),'review_changed')
    const q=prepare(m,s.key_id,'consent',fields(r),s)
    const op={request_id:q.echo.request_id,request_digest:q.echo.request_digest}
    const intent={operation:'consent',name:s.name,key_id:s.key_id,identity_id:s.identity_id,credential_version:s.credential_version,
      identity_version:r.expected_identity_version,requested_scopes:r.requested_scopes,expires_at:r.expires_at,...fields(r),...op}
    const grant=await binding.authorize(intent)
    try{
      check(isScopeGrant(grant)&&grant.scope===s.scope&&batch.every(k=>grant[k]===m[k])&&Object.keys(intent).every(k=>same(grant[k],intent[k])),'owner_proof_unavailable')
      check(same(await examine(subject,grant),r)&&Date.now()<Date.parse(r.expires_at),'review_changed')
      const outgoing=prepare(m,s.key_id,'consent',fields(r),s,op.request_id)
      check(outgoing.body.equals(q.body)&&outgoing.echo.request_digest===op.request_digest,'review_changed')
      live(grant);check(grant.consume()&&grant.guard(),'owner_proof_unavailable')
      // Unique per original candidate, not per retry. A missing receipt never unlocks another send.
      try{writeFileSync(journal(r.subject_request_id),JSON.stringify({...op,body:q.body.toString('base64url')}),{flag:'wx',flush:true,mode:0o600})}
      catch(e){if(e.code==='EEXIST')throw Error('query_consent_only');throw Error('journal_unavailable')}
      try{
        check(Date.now()<Date.parse(r.expires_at),'expired')
        const {status,value}=await send(outgoing,grant)
        if(status===200)return receipt(value,r,op)
        if(['503:BOARD_FROZEN','409:STALE_VERSION','410:REQUEST_EXPIRED','404:REQUEST_NOT_FOUND','409:IDEMPOTENCY_CONFLICT'].includes(`${status}:${value.code}`))
          return {...op,state:'rejected',code:value.code}
      }catch{ /* Query-only even if the authorization stream was lost after dispatch. */ }
      return {...op,state:'outcome_unknown'}
    }finally{grant?.finish()}
  }
  async function lookup(subject_request_id){
    live();check(uuid(subject_request_id),'invalid_subject')
    const record=parseBytes(readFileSync(journal(subject_request_id)))
    const bytes=Buffer.from(record.body,'base64url'),b=parseBytes(bytes)
    requireSubject(subjectOf(b));decode(b.new_key_id,32)
    check(b.subject_request_id===subject_request_id&&b.expected_request_version===1&&['transfer','rotate'].includes(b.kind)&&uuid(record.request_id)&&b.request_id===record.request_id,'journal_mismatch')
    const original=prepare(m,s.key_id,'consent',fields(b),s,record.request_id)
    check(original.body.equals(bytes)&&original.echo.request_digest===record.request_digest,'journal_mismatch')
    await health()
    const op={request_id:record.request_id,request_digest:record.request_digest}
    const {status,value:v}=await send(prepare(m,s.key_id,'operation',{subject_request_id:op.request_id,subject_request_digest:op.request_digest},s))
    if(status===404&&v.code==='REQUEST_NOT_FOUND')return {...op,state:'outcome_unknown'}
    check(status===200&&v.state==='committed'&&v.subject_request_id===op.request_id&&v.subject_request_digest===op.request_digest&&v.status===200,'lookup_mismatch')
    return {...receipt(v.result,b,op),historical:true}
  }
  return Object.freeze({inspect,consent,lookup})
}
