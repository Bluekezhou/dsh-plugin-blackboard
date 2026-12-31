// Offline, independently anchored 201 -> 205 client verification. No activation.
import {verify} from 'node:crypto'
import {isDeepStrictEqual as equal} from 'node:util'
import {check,decode,manifest,parseBytes,positive,publicKey,sha,uuid} from './wire.mjs'
const handles=new WeakSet()
const observed=new WeakMap()
const nat=x=>Number.isSafeInteger(x)&&x>=0
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x)
const same=(a,b,keys)=>keys.every(k=>Object.hasOwn(a,k)&&a[k]===b[k])
const exact=(o,ks)=>check(Object.keys(o).length===ks.length&&ks.every(k=>Object.hasOwn(o,k)),'invalid_cutover_fields')
const batch=['origin','server_key_id','board_id','migration_id','migration_epoch','log_generation']
const prior=['previous_migration_id','previous_migration_epoch','previous_log_generation']
const lineage=['legacy_history','legacy_bounds','proof_history','cutover_sha256']
const present=(o,k)=>Object.hasOwn(o,k)&&o[k]!==undefined

// This checks consistency of an already pinned manifest; never learn history
// from health or use a historical epoch as an active authorization domain.
export function assertHistoryManifest(m,h){
  check(positive(m.migration_epoch)&&uuid(m.migration_id),'invalid_history_batch')
  if(m.migration_epoch===1){
    for(const item of [m,h])if(item)check(![...lineage,'continuity'].some(k=>present(item,k)),'unexpected_history')
    return m
  }
  check(hex(m.cutover_sha256)&&nat(m.auth_seq)&&typeof m.legacy_history==='boolean'&&Array.isArray(m.proof_history),'missing_history')
  const start=m.legacy_history?2:1
  check(m.proof_history.length===m.migration_epoch-start&&present(m,'legacy_bounds')===m.legacy_history,'invalid_history_length')
  let latest=0,files=0
  if(m.legacy_history){
    const bounds=m.legacy_bounds
    check(bounds&&nat(bounds.latest)&&nat(bounds.latest_file),'invalid_legacy_bounds')
    exact(bounds,['latest','latest_file']);latest=bounds.latest;files=bounds.latest_file
  }
  const ids=new Set([m.migration_id])
  for(const [index,row] of m.proof_history.entries()){
    check(row&&row.migration_epoch===index+start&&uuid(row.migration_id)&&!ids.has(row.migration_id)&&
      nat(row.latest)&&row.latest>=latest&&nat(row.latest_file)&&row.latest_file>=files,'invalid_history_lineage')
    exact(row,['migration_id','migration_epoch','latest','latest_file'])
    ids.add(row.migration_id);latest=row.latest;files=row.latest_file
  }
  if(present(m,'latest'))check(nat(m.latest)&&m.latest>=latest,'history_ahead_of_manifest')
  if(present(m,'previous_migration_id')&&m.proof_history.length)check(m.previous_migration_id===m.proof_history.at(-1).migration_id,'wrong_previous_batch')
  if(h!==undefined){
    check(same(h,m,batch.slice(2))&&h.continuity==='manual_review'&&lineage.every(k=>equal(h[k],m[k]))&&nat(h.latest)&&h.latest>=latest,'history_health_mismatch')
    check(nat(h.auth_seq),'audit_watermark_unverified')
    check(h.auth_seq>=m.auth_seq,'audit_watermark_rollback')
  }
  return m
}

// Only the operator-provided offline checkpoint and pin authenticate the transition.
// Neither the new server's /health nor files beside the envelope are trust sources.
export function verifyLegacyCutover({raw,approvedSha256,pin,anchor,highWater,offlineOrigin}){
  check(Buffer.isBuffer(raw)&&raw.length>0&&raw.length<=16384&&hex(approvedSha256)&&sha(raw,'hex')===approvedSha256,'cutover_digest_mismatch')
  const envelope=parseBytes(raw);exact(envelope,['payload','signature'])
  const {payload,signature}=envelope
  check(typeof payload==='string'&&payload.length>0&&typeof pin?.public_key==='string'&&pin.key_id===anchor.server_key_id,'pin_mismatch')
  const key=publicKey(pin.public_key,pin.key_id)
  check(verify(null,Buffer.from('bb-cutover-v2\n'+payload),key,decode(signature,64)),'invalid_cutover_signature')
  const data=Buffer.from(payload,'base64url');check(data.toString('base64url')===payload,'invalid_cutover_encoding')
  const c=parseBytes(data)
  exact(c,[...batch,...prior,'kind','public_key','source_snapshot_id','latest','auth_seq','continuity','write_state','legacy_history','legacy_bounds','proof_history'])
  check(c.kind==='legacy'&&c.continuity==='manual_review'&&c.write_state==='read_only','manual_review_required')
  check(anchor.format===201&&anchor.write_state==='read_only'&&hex(anchor.mapping_digest)&&hex(anchor.source_snapshot_id)&&nat(anchor.latest),'invalid_anchor')
  check(highWater?.write_state==='frozen'&&highWater.reconciled===true&&same(highWater,anchor,[...batch,'latest','source_snapshot_id','mapping_digest']),'invalid_high_water')
  check(c.public_key===pin.public_key&&same(c,anchor,['origin','server_key_id','board_id','latest','source_snapshot_id']),'source_mismatch')
  check(uuid(anchor.migration_id)&&uuid(anchor.log_generation)&&positive(anchor.migration_epoch)&&prior.every(k=>c[k]===anchor[k.slice(9)]),'wrong_previous_batch')
  check(c.migration_epoch===anchor.migration_epoch+1&&c.migration_id!==anchor.migration_id&&c.log_generation!==anchor.log_generation&&positive(c.auth_seq),'wrong_next_batch')
  const fields={...c,cutover_sha256:approvedSha256,mapping_digest:anchor.mapping_digest}
  const offline=offlineOrigin!==undefined && offlineOrigin===c.origin && new URL(c.origin).port==='7908'
  if(offline)check(uuid(c.board_id)&&uuid(c.log_generation)&&uuid(c.migration_id),'invalid_manifest')
  const result=offline?Object.freeze(fields):manifest(fields)
  assertHistoryManifest(result)
  check(result.legacy_history&&result.proof_history.length===0&&result.legacy_bounds.latest===anchor.latest&&result.legacy_bounds.latest_file===anchor.files?.files,'legacy_bounds_mismatch')
  Object.freeze(result.legacy_bounds);Object.freeze(result.proof_history)
  // Proof handle only: this does not confer permission to open any connection.
  handles.add(result)
  return result
}

// Accept only a signed health observation supplied by the pinned transport.
// The host can restore its own independent floor on a new client lifecycle via priorWatermark.
// Do not reuse a previous batch's watermarks, even if its latest happens to match.
export function assertWatermark(anchor,health,priorWatermark){
  check(same(health,anchor,batch.slice(2)),'watermark_batch_mismatch')
  const floors=[anchor,observed.get(anchor),priorWatermark]
  check(nat(health.auth_seq),'audit_watermark_unverified')
  check(nat(health.latest),'log_watermark_unverified')
  for(const floor of floors){
    if(floor===undefined)continue
    check(floor&&same(floor,anchor,batch),'watermark_batch_mismatch')
    // Legacy 201 import manifests did not include an audit sequence. The
    // observed value itself, a signed 205 manifest and a supplied floor must.
    if(floor!==anchor || Object.hasOwn(floor,'auth_seq'))check(nat(floor.auth_seq)&&health.auth_seq>=floor.auth_seq,'audit_watermark_rollback')
    check(nat(floor.latest)&&health.latest>=floor.latest,'log_watermark_rollback')
  }
  const value=Object.freeze({...Object.fromEntries(batch.map(k=>[k,anchor[k]])),latest:health.latest,auth_seq:health.auth_seq})
  observed.set(anchor,value)
  return value
}

export function assertLegacyTransition(handle,audit,trusted,health,priorWatermark){
  check(handles.has(handle)&&same(trusted,handle,[...batch,'public_key'])&&same(audit,handle,['source_snapshot_id','mapping_digest','latest','origin','board_id','server_key_id'])&&prior.every(k=>handle[k]===audit[k.slice(9)]),'cutover_binding_mismatch')
  assertHistoryManifest(trusted,health)
  check(lineage.every(k=>equal(handle[k],trusted[k]))&&handle.auth_seq===trusted.auth_seq,'cutover_binding_mismatch')
  if(health!==undefined)check(same(health,handle,[...batch.slice(2),'continuity','cutover_sha256'])&&health.response_signing?.key_id===handle.server_key_id&&health.response_signing.public_key===handle.public_key&&nat(health.latest)&&health.latest>=handle.latest&&['read_only','frozen','ready'].includes(health.write_state),'cutover_health_mismatch')
  if(health!==undefined)return assertWatermark(handle,health,priorWatermark)
}

// Archive the entire old checkpoint unchanged, never synthesize an ACK or a new cursor.
// The host must durably commit this pause marker before it dispatches any new workers.
export function pauseAtCutover(handle,checkpoint){
  check(handles.has(handle)&&checkpoint?.board_id===handle.board_id&&prior.every(k=>handle[k]===checkpoint[k.slice(9)]),'checkpoint_batch_mismatch')
  return {state:'manual_review',paused:true,blocked_reason:'log_generation_changed',writable:false,
    mayAck:false,mayDeliver:false,previous:structuredClone(checkpoint),cutover_sha256:handle.cutover_sha256}
}
