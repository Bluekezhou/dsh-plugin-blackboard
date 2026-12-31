// Isolated v2 candidate: never opens the old session or agrees on its behalf.
import {createPublicKey,sign} from 'node:crypto'
import {readFileSync,writeFileSync,lstatSync,realpathSync,renameSync} from 'node:fs'
import {join} from 'node:path'
import {isDeepStrictEqual as equal} from 'node:util'
import {manifest,prepare,token,sha,check,publicKey,exchange,uuid,positive,decode,parseBytes} from './wire.mjs'
import {inspectHealth} from './client.mjs'
import {isScopeGrant} from './scope.mjs'

const label=x=>typeof x==='string'&&/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(x)
const exact=(x,keys)=>x&&Object.getPrototypeOf(x)===Object.prototype&&Object.keys(x).length===keys.length&&keys.every(k=>Object.hasOwn(x,k))
const fields=['kind','name','requested_scopes','expected_identity_id','expected_identity_version','expected_old_key_id','expected_credential_version']
const terminal=['approved','expired','rejected','superseded']
const validScopes=list=>Array.isArray(list)&&list.length<=10&&Array.from(list).every(s=>exact(s,['channel_id','role'])&&label(s.channel_id)&&['member','viewer','admin'].includes(s.role))&&new Set(list.map(s=>s.channel_id)).size===list.length
function proposal(input,key_id){
  check(exact(input,fields)&&['rotate','transfer'].includes(input.kind)&&label(input.name)&&validScopes(input.requested_scopes)&&uuid(input.expected_identity_id),'invalid_proposal')
  for(const n of [input.expected_identity_version,input.expected_credential_version])check(positive(n)&&positive(n+1),'invalid_version')
  decode(input.expected_old_key_id,32);check(input.expected_old_key_id!==key_id,'new_key_required')
  return structuredClone(input)
}
const known=new Set(['409:NAME_UNAVAILABLE','409:STALE_VERSION','409:POLICY_MISMATCH','409:IDEMPOTENCY_CONFLICT','403:SCOPE_DENIED','403:CREDENTIAL_INACTIVE','429:RATE_LIMITED','503:BOARD_FROZEN'])

export function proposalClient({trusted,binding,privateKey,public_key,dir}){
  const m=manifest(trusted),scope=binding.scope
  const live=()=>check(binding.scope===scope&&binding.guard()===true&&!binding.signal.aborted,'ineligible')
  live();decode(scope,32)
  const key_id=sha(decode(public_key,44));publicKey(public_key,key_id)
  check(privateKey?.type==='private'&&privateKey.asymmetricKeyType==='ed25519'&&createPublicKey(privateKey).export({format:'der',type:'spki'}).toString('base64url')===public_key,'key_mismatch')
  check(realpathSync(dir)===dir&&lstatSync(dir).isDirectory()&&(lstatSync(dir).mode&0o077)===0,'unsafe_test_directory')
  // Share the empty-domain exclusion marker with ordinary create. Never use its old key or grant.
  const file=join(dir,sha(JSON.stringify(['v2',scope]))+'.json')
  const bind=sha(JSON.stringify([scope,m.origin,m.server_key_id,m.board_id,m.migration_id,m.migration_epoch,m.log_generation,key_id]))
  function read(){try{check(lstatSync(file).isFile(),'unsafe_record');return readFileSync(file,'utf8')}catch(e){if(e.code!=='ENOENT')throw e}}
  let snapshot=read(),r=snapshot===undefined?{bind,latest:0}:parseBytes(Buffer.from(snapshot)),busy=false
  check(r.bind===bind&&Number.isSafeInteger(r.latest)&&r.latest>=0,'binding_changed')
  const build=(p,id)=>prepare(m,key_id,'create',{...p,public_key,policy_version:1},null,id)
  if(r.request_id){
    const q=build(proposal(r.proposal,key_id),r.request_id)
    check(q.body.toString()===r.body&&q.echo.request_digest===r.request_digest,'journal_mismatch')
  }else check(exact(r,['bind','latest']),'empty_domain_required')
  let latest=Math.max(r.latest,m.latest??0)
  const guard=fn=>async(...args)=>{
    check(!busy,'busy');busy=true
    try{live();check(read()===snapshot,'changed_snapshot');const out=await fn(...args);live();return out}finally{busy=false}
  }
  function save(delta){
    live();check(read()===snapshot,'changed_snapshot')
    const next={...r,latest,...delta},bytes=JSON.stringify(next)
    writeFileSync(file+'.new',bytes,{flag:'wx',mode:0o600,flush:true});renameSync(file+'.new',file)
    r=next;snapshot=bytes
  }
  const result=(state,mode,extra={})=>({state,write_state:mode,signedIn:false,writable:false,blocked_reason:mode==='ready'?state:mode,key_id,
    ...(r.request_id?{name:r.proposal.name,kind:r.proposal.kind,subject_request_id:r.request_id,subject_request_digest:r.request_digest}:{}),...extra})
  async function health(kind,signal){
    live();const res=await exchange(m,{method:'GET',target:'/health',body:Buffer.alloc(0),headers:{'bb-challenge':token()}},signal);live()
    check(res.status===200,'health_unavailable');const mode=inspectHealth(m,res.value,latest)
    check(res.value.capabilities[kind==='rotate'?'rotation':'transfer']===true,'unsupported')
    latest=res.value.latest;return mode
  }
  async function post(q,signal){
    live();signal.throwIfAborted();q.headers['x-bb-signature']=sign(null,Buffer.from(q.base),privateKey).toString('base64url')
    const res=await exchange(m,q,signal);live();return res
  }
  return Object.freeze({
    propose:guard(async input=>{
      check(!r.request_id,'query_original_only')
      const p=proposal(input,key_id),mode=await health(p.kind,binding.signal)
      if(mode!=='ready')return result(mode,mode)
      const q=build(p),{request_id,request_digest}=q.echo
      const grant=await binding.authorize({operation:'propose',...p,key_id,request_id,request_digest})
      try{
        const valid=()=>isScopeGrant(grant)&&grant.scope===scope&&grant.operation==='propose'&&grant.key_id===key_id&&grant.request_id===request_id&&grant.request_digest===request_digest&&fields.every(k=>equal(grant[k],p[k]))&&['origin','server_key_id','board_id','migration_id','migration_epoch','log_generation'].every(k=>grant[k]===m[k])
        check(valid(),'owner_proof_unavailable')
        const again=await health(p.kind,grant.signal);if(again!=='ready')return result(again,again)
        check(valid()&&grant.consume()&&grant.guard(),'owner_proof_unavailable')
        save({proposal:p,request_id,request_digest,body:q.body.toString(),phase:'submitting'})
        try{
          check(grant.guard());const {status,value:v}=await post(q,grant.signal);check(grant.guard())
          if(status!==202){
            check(known.has(`${status}:${v.code}`));save({phase:'blocked',code:v.code})
            return v.code==='BOARD_FROZEN'?result('frozen','frozen',{code:v.code}):result('blocked',mode,{code:v.code})
          }
          check(v.state==='awaiting_consent'&&v.request_version===1&&typeof v.expires_at==='string'&&new Date(v.expires_at).toISOString()===v.expires_at)
          save({phase:v.state,request_version:1,expires_at:v.expires_at})
          return result(v.state,mode,{request_version:1,expires_at:v.expires_at})
        }catch{return result('outcome_unknown',mode)}
      }finally{grant?.finish()}
    }),
    status:guard(async(signal=binding.signal)=>{
      if(!r.request_id)return result('unconfigured','unknown')
      const p=r.proposal,s=AbortSignal.any([signal,binding.signal]),mode=await health(p.kind,s)
      if(r.phase==='blocked')return result('blocked',mode,{code:r.code})
      const q=prepare(m,key_id,'status',{subject_request_id:r.request_id,public_key})
      const {status,value:v}=await post(q,s)
      if(status===404&&v.code==='REQUEST_NOT_FOUND')return result('outcome_unknown',mode,{code:v.code})
      check(status===200&&v.subject_request_id===r.request_id&&positive(v.request_version)&&v.request_version>=(r.request_version??1)&&v.request_version<=3&&
        (v.state==='awaiting_consent'?v.request_version===1:v.state==='pending'?v.request_version===2:terminal.includes(v.state)),'status_mismatch')
      check(!terminal.includes(r.phase)||r.phase===v.state,'status_conflict')
      const info={remote_state:v.state,request_version:v.request_version}
      if(v.state==='approved'){
        check(v.request_version===3&&v.assigned_identity_id===p.expected_identity_id&&v.assigned_credential_version===p.expected_credential_version+1&&positive(v.auth_seq)&&(!r.auth_seq||r.auth_seq===v.auth_seq),'assignment_mismatch')
        const assigned={identity_id:v.assigned_identity_id,credential_version:v.assigned_credential_version}
        if(mode==='ready')save({phase:v.state,request_version:3,assigned,auth_seq:v.auth_seq})
        return result('current_required',mode,{...info,...assigned,auth_seq:v.auth_seq})
      }
      if(mode==='ready')save({phase:v.state,request_version:v.request_version})
      return result(v.state,mode,info)
    }),
    current:guard(async(signal=binding.signal)=>{
      const p=r.proposal
      check(r.phase==='approved'&&r.assigned?.identity_id===p.expected_identity_id&&r.assigned.credential_version===p.expected_credential_version+1&&positive(r.auth_seq),'verified_assignment_required')
      const s=AbortSignal.any([signal,binding.signal]),mode=await health(p.kind,s)
      const q=prepare(m,key_id,'current',{},r.assigned),{status,value:v}=await post(q,s)
      if(status===403&&v.code==='CREDENTIAL_INACTIVE')return result('revoked',mode,{code:v.code})
      check(status===200&&v.name===p.name&&v.public_key===public_key&&v.identity_version===p.expected_identity_version+1&&v.credential_status==='active'&&v.auth_seq===r.auth_seq,'current_mismatch')
      check(validScopes(v.scopes)&&v.scopes.every(role=>p.requested_scopes.some(wanted=>equal(wanted,role))),'scope_mismatch')
      return result('local_confirmation_required',mode,{...r.assigned,identity_version:v.identity_version,auth_seq:v.auth_seq,scopes:v.scopes,credential_status:v.credential_status})
    })
  })
}
