import {randomUUID,sign,verify} from 'node:crypto'
import {isDeepStrictEqual as same} from 'node:util'
import {check,manifest,sha,positive,uuid,publicKey,decode} from './wire.mjs'
import {isScopeGrant} from './scope.mjs'
const issued=new WeakSet()
export const activeBinding=b=>issued.has(b)
// This receipt records intent only. It contains neither credentials nor ACLs.
// Separate signatures allow an offline stop to drop listening without a key read.
const receiptBytes=(row,purpose)=>Buffer.from(JSON.stringify(['bb-session-choice-v1',purpose,row]))
export function loginChoice(local,stamp,privateKey,listen){
  check(activeBinding(local)&&(!listen||local.channel_inbox===true),'binding_changed')
  const {scope,key_id,name,identity_id,credential_version,identity_version,auth_seq}=local
  const row={stamp,scope,key_id,name,identity_id,credential_version,identity_version,auth_seq,nonce:randomUUID()}
  const proof=purpose=>sign(null,receiptBytes(row,purpose),privateKey).toString('base64url')
  return {row,login:proof('login'),...(listen?{listen:proof('listen')}:{})}
}
export function checkChoice(choice,stamp,binding,record){
  const row=choice?.row
  check(row&&row.stamp===stamp&&row.scope===binding.scope&&row.name===record.name&&row.key_id===record.key_id&&
    uuid(row.identity_id)&&uuid(row.nonce)&&positive(row.credential_version)&&positive(row.identity_version)&&positive(row.auth_seq),'binding_changed')
  const pub=publicKey(record.public_key,row.key_id)
  for(const purpose of ['login','listen']){
    if(purpose==='listen'&&!Object.hasOwn(choice,purpose))continue
    check(verify(null,receiptBytes(row,purpose),pub,decode(choice[purpose],64)),'binding_changed')
  }
}
// No enrollment, migration approval or key replacement on the recovery path.
// The original provider and v2 server must both still recognize the same key.
export async function restoreActivation({binding,trusted,record,choice,stamp,inbox,checkCurrent}){
  checkChoice(choice,stamp,binding,record)
  check(!inbox||choice.listen,'binding_changed')
  const r=await record.client.current(binding.signal),saved=choice.row
  check(binding.guard()&&r.state==='local_confirmation_required'&&r.write_state==='ready'&&r.credential_status==='active'&&
    r.identity_id===saved.identity_id&&r.credential_version===saved.credential_version&&r.key_id===saved.key_id&&
    r.name===saved.name&&r.identity_version>=saved.identity_version&&r.auth_seq>=saved.auth_seq,'binding_changed')
  const m=manifest(trusted)
  if(record.legacy)check(!binding.seeded&&r.auditVerified===true&&r.authorizationRestored===false&&
    r.source_snapshot_id===m.source_snapshot_id&&r.cutover_sha256===m.cutover_sha256,'migration_required')
  await checkCurrent();check(binding.guard(),'session_changed')
  const {identity_id,credential_version,identity_version,name,key_id,auth_seq}=r
  const inheritance=r.succession?{succession:true,inherit_files:r.inherit_files,predecessor_key_id:r.predecessor_key_id,predecessor_credential_version:r.predecessor_credential_version}:{}
  const local=Object.freeze({...m,scope:binding.scope,...inheritance,...inbox,public_key:record.public_key,identity_id,credential_version,identity_version,name,key_id,auth_seq,approved:true})
  issued.add(local);return local
}

export async function activate({binding,trusted,client,public_key,migration,inbox}){
  const m=manifest(trusted)
  const snapshot=async()=>{
    check(binding.guard(),'ineligible')
    const r=await client.current(binding.signal)
    check(binding.guard()&&r.state==='local_confirmation_required'&&r.credential_status==='active'&&r.write_state==='ready'&&uuid(r.identity_id)&&positive(r.credential_version)&&r.key_id===sha(Buffer.from(public_key,'base64url')),'not_active')
    return r
  }
  const r=await snapshot(),request_id=randomUUID()
  const {identity_id,credential_version,identity_version,name,key_id,auth_seq,scopes}=r
  const operation=migration?'migration':'activate'
  if(migration)check(binding.seeded===false&&r.auditVerified===true&&r.authorizationRestored===false&&r.source_snapshot_id===m.source_snapshot_id&&r.scope_digest===migration.scope_digest&&r.cutover_sha256===m.cutover_sha256,'migration_required')
  const succession=r.succession===true
  if(succession)check(!migration&&credential_version>1&&r.predecessor_credential_version===credential_version-1&&typeof r.inherit_files==='boolean','assignment_invalid')
  const inheritance=succession?{succession:true,inherit_files:r.inherit_files,predecessor_key_id:r.predecessor_key_id,predecessor_credential_version:r.predecessor_credential_version}:{}
  const fields={...(migration?{source_snapshot_id:r.source_snapshot_id,scope_digest:r.scope_digest}:inheritance),...inbox}
  const request_digest=sha(JSON.stringify(['bb-local-activate-v2',binding.scope,m.origin,m.board_id,m.migration_id,m.migration_epoch,m.log_generation,m.server_key_id,request_id,identity_id,key_id,credential_version,identity_version,name,auth_seq,scopes,operation,fields]))
  const grant=await binding.authorize({operation,identity_id,credential_version,identity_version,name,key_id,request_id,request_digest,requested_scopes:scopes,...fields})
  try{
    check(isScopeGrant(grant)&&grant.scope===binding.scope&&grant.request_digest===request_digest&&grant.request_id===request_id&&grant.operation===operation,'owner_proof_unavailable')
    for(const k of ['origin','server_key_id','board_id','migration_id','migration_epoch','log_generation'])check(grant[k]===m[k],'migration_required')
    const after=await snapshot()
    if(migration){
      check(grant.guard(),'owner_proof_unavailable')
      checkMigrationSnapshot(r,after)
    }else check(same(after,r),'binding_changed')
    check(grant.consume()&&grant.guard(),migration?'owner_proof_unavailable':'binding_changed')
    const local=Object.freeze({...m,scope:binding.scope,...inheritance,...inbox,public_key,identity_id,credential_version,identity_version,name,key_id,auth_seq,approved:true})
    issued.add(local);return local
  }finally{grant?.finish()}
}

// Both snapshots already passed signed migration/current checks. Only global
// counters may advance. The identity's own auth_seq remains part of the exact match.
export function checkMigrationSnapshot(before,after){
  const a=before.watermark,b=after.watermark
  for(const w of [a,b])check(w&&Number.isSafeInteger(w.latest)&&w.latest>=0&&Number.isSafeInteger(w.auth_seq)&&w.auth_seq>=0,'changed_snapshot')
  check(b.latest>=a.latest,'log_watermark_rollback')
  check(b.auth_seq>=a.auth_seq,'audit_watermark_rollback')
  check(same(before,{...after,watermark:{...b,latest:a.latest,auth_seq:a.auth_seq}}),'changed_snapshot')
}
