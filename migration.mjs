// Isolated format-201 reconciliation. No credential lookup or activation, no writes or retry.
import {createPublicKey,sign} from 'node:crypto'
import {isDeepStrictEqual} from 'node:util'
import {check,decode,exchange,manifest,positive,prepare,publicKey,sha,token,uuid} from './wire.mjs'
import {assertLegacyTransition,assertWatermark,assertHistoryManifest} from './cutover.mjs'

const hex=x=>typeof x==='string' && /^[0-9a-f]{64}$/.test(x)
const nat=x=>Number.isSafeInteger(x)&&x>=0
const text=x=>typeof x==='string'&&x.length>0
const name=x=>typeof x==='string'&&/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(x)
const batch=['board_id','migration_id','migration_epoch','log_generation']
const scope=['profile','sessionId','createdAt','inheritedEventCount']
const matching=(a,b,fields)=>fields.every(k=>a[k]===b[k])

// The importer's manifest commits to rows in source registry order. Only this offline
// step handles the full PUBLIC audit list. The network client receives one mapping.
export function selectMapping(report,rows,keyId){
  check(report.format===201 && report.write_state==='read_only' && hex(report.mapping_digest) && hex(report.source_snapshot_id) && nat(report.latest),'invalid_manifest')
  check(Array.isArray(rows) && rows.length===report.identities?.registered && sha(JSON.stringify(rows),'hex')===report.mapping_digest,'mapping_mismatch')
  const ids=new Set(),keys=new Set(),activeNames=new Set()
  let selected
  for(const row of rows){
    check(Array.isArray(row)&&row.length===4,'invalid_mapping')
    const [key_id,identity_id,raw,scope_digest]=row
    check(uuid(identity_id)&&!keys.has(key_id)&&!ids.has(identity_id)&&text(raw),'ambiguous_mapping')
    keys.add(key_id);ids.add(identity_id);decode(scope_digest,32)
    const entry=JSON.parse(raw)
    check(entry.key_id===key_id && name(entry.identity) && Number.isFinite(Date.parse(entry.approved_at)),'invalid_mapping')
    publicKey(entry.public_key,key_id)
    if(!Object.hasOwn(entry,'revoked_at')){
      check(!activeNames.has(entry.identity),'ambiguous_mapping');activeNames.add(entry.identity)
    }
    if(key_id===keyId)selected={identity_id,scope_digest,entry}
  }
  check(selected,'mapping_not_found')
  check(!Object.hasOwn(selected.entry,'revoked_at'),'credential_inactive')
  return selected
}

// expected is trusted local policy, NOT a tool argument. guard() must verify that
// the exact active host Agent, Session and grant still match this read operation.
export function checkedRoles(current,proof,original,watermark,cutOver){
  // This is called only after both signed responses, original mapping and cutover have been verified.
  check(proof.assigned_credential_version===1&&positive(proof.identity_version)&&
    (proof.identity_version===1||cutOver===true),'assignment_mismatch')
  const roles=current.scopes
  check(current.identity_version===proof.identity_version&&positive(current.auth_seq)&&current.auth_seq<=watermark.auth_seq&&
    Array.isArray(roles)&&Array.from(roles).every((row,i)=>row&&Object.keys(row).length===2&&Object.hasOwn(row,'channel_id')&&
      Object.hasOwn(row,'role')&&name(row.channel_id)&&['admin','member','viewer'].includes(row.role)&&
      (i===0||roles[i-1].channel_id<row.channel_id)),'scope_or_version_mismatch')
  if(proof.identity_version===1)check(isDeepStrictEqual(roles,original),'scope_or_version_mismatch')
  return roles.map(row=>({...row}))
}
export async function verifyMigration({trusted,legacy,expected,signal,cutover,priorWatermark}){
  const m=manifest(trusted), l={...legacy}, e={...expected}, audit={...e.manifest}
  check(signal instanceof AbortSignal && typeof e.guard==='function','missing_live_guard')
  const checkLive=()=>{
    signal.throwIfAborted()
    check(e.guard()===true && matching(legacy,l,[...scope,'privateKey','name','origin','server_key_id','key_id','public_key','approved','disabled']) && matching(expected,e,scope),'binding_changed')
  }
  checkLive()
  check(l.approved===true&&l.disabled===false&&text(l.profile)&&text(l.sessionId)&&nat(l.createdAt)&&l.inheritedEventCount===0&&matching(e,l,scope),'invalid_local_binding')
  check(l.origin===m.origin&&l.server_key_id===m.server_key_id,'trust_changed')
  if(cutover!==undefined)assertLegacyTransition(cutover,audit,m)
  else check(matching(audit,m,[...batch,'origin','server_key_id']),'trust_changed')
  check(name(l.name)&&l.privateKey?.type==='private'&&l.privateKey.asymmetricKeyType==='ed25519','invalid_local_binding')
  publicKey(l.public_key,l.key_id)
  check(createPublicKey(l.privateKey).export({type:'spki',format:'der'}).toString('base64url')===l.public_key,'key_mismatch')
  const {identity_id,scope_digest,entry}=selectMapping(audit,e.rows,l.key_id)
  check(entry.identity===l.name && entry.public_key===l.public_key,'identity_mismatch')
  const roles=structuredClone(e.scopes)
  check(Array.isArray(roles)&&roles.every(r=>text(r.channel_id)&&['admin','member','viewer'].includes(r.role))&&new Set(roles.map(r=>r.channel_id)).size===roles.length,'invalid_scopes')
  checkLive()
  const {status,value:h}=await exchange(m,{method:'GET',target:'/health',body:Buffer.alloc(0),headers:{'bb-challenge':token()}},signal)
  checkLive()
  check(status===200&&h.protocol_version===2&&h.minimum_client_protocol===2&&h.name_policy?.mode==='admin_reserved'&&h.name_policy.version===1&&['identity_v2','signed_requests','signed_responses','migration_lookup'].every(k=>h.capabilities?.[k]===true),'unsupported')
  if(cutover===undefined)check(!Object.hasOwn(h,'cutover_sha256')&&h.write_state==='read_only'&&matching(h,m,batch)&&h.latest===audit.latest,'migration_mismatch')
  if(cutover===undefined)assertHistoryManifest(m,h)
  const watermark=cutover!==undefined?assertLegacyTransition(cutover,audit,m,h,priorWatermark):assertWatermark(e.manifest,h,priorWatermark)
  async function query(kind,fields,subject){
    checkLive()
    const q=prepare(m,l.key_id,kind,fields,subject)
    q.headers['x-bb-signature']=sign(null,Buffer.from(q.base),l.privateKey).toString('base64url')
    const response=await exchange(m,q,signal)
    checkLive()
    const v=response.value
    if(response.status===403&&v.code==='CREDENTIAL_INACTIVE')throw Error('credential_inactive')
    if(response.status===409&&v.code==='STALE_VERSION')throw Error('scope_or_version_mismatch')
    if(response.status===404&&v.code==='MAPPING_NOT_FOUND')throw Error('mapping_not_found')
    check(response.status===200&&v.name===l.name&&v.public_key===l.public_key&&v.credential_status==='active','identity_mismatch')
    return v
  }
  const proof=await query('migration',{name:l.name,public_key:l.public_key,source_snapshot_id:audit.source_snapshot_id})
  checkLive()
  check(matching(proof,audit,['source_snapshot_id','origin','server_key_id'])&&proof.log_generation===m.log_generation&&proof.cutover_seq===audit.latest&&proof.scope_digest===scope_digest,'proof_mismatch')
  check(proof.assigned_identity_id===identity_id&&proof.assigned_credential_version===1&&positive(proof.identity_version),'assignment_mismatch')
  const subject={identity_id,credential_version:proof.assigned_credential_version}
  const current=await query('current',{},subject)
  checkLive()
  const scopes=checkedRoles(current,proof,roles,watermark,cutover!==undefined)
  return Object.freeze({state:'local_confirmation_required',signedIn:false,writable:false,blocked_reason:h.write_state==='ready'?'local_confirmation_required':h.write_state,write_state:h.write_state,
    auditVerified:true,watermark,scopes,
    ...(cutover?{continuity:'manual_review',cutover_sha256:cutover.cutover_sha256,authorizationRestored:false}:{}),
    ...subject,identity_version:current.identity_version,auth_seq:current.auth_seq,scope_digest,key_id:l.key_id,name:l.name,
    source_snapshot_id:audit.source_snapshot_id,cutover_seq:proof.cutover_seq,log_generation:m.log_generation,
    board_id:m.board_id,migration_id:m.migration_id,migration_epoch:m.migration_epoch,origin:m.origin,server_key_id:m.server_key_id})
}
