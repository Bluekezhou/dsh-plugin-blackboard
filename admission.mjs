// Deployment inputs only. Never derive pins, the approved digest or this directory from the network.
import {isDeepStrictEqual as same} from 'node:util'
import {isIPv4} from 'node:net'
import {lstatSync,realpathSync,readFileSync,writeFileSync,renameSync,openSync,closeSync,fsyncSync} from 'node:fs'
import {join} from 'node:path'
import {check,publicKey,parseBytes,sha,exchange,token} from './wire.mjs'
import {assertHistoryManifest,verifyLegacyCutover,assertLegacyTransition} from './cutover.mjs'
import {inspectHealth} from './client.mjs'
const names=['origin','board_id','migration_id','migration_epoch','log_generation','server_key_id','public_key','auth_seq','cutover_sha256','legacy_history','legacy_bounds','proof_history']
const approved=new WeakSet()
const admitted=new WeakMap(),ledgers=new WeakMap(),checking=new WeakSet()
export function boundState(m){return admitted.get(m)}
// One bound manifest is shared by all sessions. Wait only for a live probe,
// never for an unverified handle with no probe or for an entire long poll.
const probes=new WeakMap()
export function pendingProbe(m,signal){
  const probe=probes.get(m)
  if(!probe)return null
  signal.throwIfAborted()
  return new Promise((resolve,reject)=>{
    const abort=()=>reject(signal.reason)
    signal.addEventListener('abort',abort,{once:true})
    probe.promise.then(ok=>{
      signal.removeEventListener('abort',abort)
      if(ok)resolve()
      else reject(Error('preflight_required'))
    })
  })
}
const freeze=x=>{
  if(x&&typeof x==='object'){
    for(const item of Object.values(x))freeze(item)
    Object.freeze(x)
  }
  return x
}
// Single writer, outside the board's rollback domain. The local ledger is not
// a substitute for an operator-supplied minimum if the profile itself is restored.
function ledger(dir,m,digest){
  const safeDir=()=>{
    const st=lstatSync(dir)
    check(st.isDirectory()&&st.uid===process.getuid()&&(st.mode&0o7777)===0o700&&realpathSync(dir)===dir,'unsafe_watermark_directory')
    return st
  }
  const owner=safeDir(),file=join(dir,'admission-'+sha(m.origin,'hex')+'.json')
  let recent
  function load(){
    const current=safeDir()
    check(current.dev===owner.dev&&current.ino===owner.ino,'watermark_directory_changed')
    const st=lstatSync(file,{throwIfNoEntry:false})
    if(!st){check(!recent,'watermark_missing');return}
    check(st.isFile()&&st.nlink===1&&st.uid===process.getuid()&&(st.mode&0o7777)===0o600&&st.size>0&&st.size<=4096,'unsafe_watermark')
    const raw=readFileSync(file),v=parseBytes(raw)
    check(v.client_sha256===digest&&v.cutover_sha256===m.cutover_sha256,'watermark_batch_mismatch')
    for(const k of ['origin','board_id','server_key_id','migration_epoch','migration_id','log_generation'])check(v[k]===m[k],'watermark_batch_mismatch')
    for(const k of ['auth_seq','latest'])check(Number.isSafeInteger(v[k])&&v[k]>=Math.max(m[k],recent?.[k]??0),'watermark_rollback')
    recent=v;return v
  }
  function store(watermark){
    const prev=load()
    if(prev){
      check(watermark.auth_seq>=prev.auth_seq&&watermark.latest>=prev.latest,'watermark_rollback')
      if(prev.auth_seq===watermark.auth_seq&&prev.latest===watermark.latest)return
    }
    const next={...watermark,client_sha256:digest,cutover_sha256:m.cutover_sha256}
    // Stale .new means an uncertain prior commit. Refuse further advancement.
    writeFileSync(file+'.new',JSON.stringify(next),{mode:0o600,flag:'wx',flush:true})
    const actual=load()
    check(same(actual,prev),'watermark_changed')
    renameSync(file+'.new',file)
    const fd=openSync(dir,'r');try{fsyncSync(fd)}finally{closeSync(fd)}
    recent=next
  }
  check(!lstatSync(file+'.new',{throwIfNoEntry:false}),'watermark_unresolved')
  load();return {load,store}
}
function privateIPv4(address){
  if(!isIPv4(address))return false
  const [a,b]=address.split('.').map(Number)
  return a===10||(a===172&&b>=16&&b<=31)||(a===192&&b===168)
}
function offlineOrigin(origin,expectedOrigin,test){
  const u=new URL(origin)
  check(origin===expectedOrigin&&u.origin===origin&&u.protocol==='http:'&&isIPv4(u.hostname)&&(test?u.hostname.startsWith('127.')&&u.port&&u.port!=='7908'&&u.port!=='0':privateIPv4(u.hostname)&&u.port==='7908'),'origin_mismatch')
}
export function offlineAdmission({clientBytes,approvedDigest,origin,pin,cutoverBytes,anchor,highWater,test=false,allowBound=false,watermarkDir}){
  check(typeof test==='boolean'&&typeof allowBound==='boolean'&&!(test&&allowBound),'invalid_admission_mode')
  if(allowBound)check(typeof watermarkDir==='string'&&watermarkDir.length>0,'watermark_directory_required')
  check(Buffer.isBuffer(clientBytes)&&clientBytes.length>0&&clientBytes.length<=65536&&sha(clientBytes,'hex')===approvedDigest,'client_manifest_digest_mismatch')
  check(clientBytes[0]===123&&clientBytes.at(-1)===125,'invalid_manifest_encoding')
  const parsed=parseBytes(clientBytes)
  check(same(Object.keys(parsed).sort(),[...names].sort()),'manifest_fields')
  offlineOrigin(parsed.origin,origin,test)
  check(parsed.server_key_id===pin.key_id&&parsed.public_key===pin.public_key,'pin_mismatch')
  publicKey(pin.public_key,pin.key_id)
  const cutover=verifyLegacyCutover({raw:cutoverBytes,approvedSha256:parsed.cutover_sha256,anchor,highWater,pin,offlineOrigin:origin})
  for(const k of names)check(same(parsed[k],cutover[k]),'cutover_mismatch')
  assertHistoryManifest(cutover)
  const handle=Object.freeze({trusted:cutover,approvedDigest,anchor:freeze(structuredClone(anchor)),networkMode:test?'loopback':allowBound?'bound':'offline_only'})
  if(watermarkDir!==undefined)ledgers.set(handle,ledger(watermarkDir,cutover,approvedDigest))
  if(allowBound)admitted.set(cutover,'unverified')
  approved.add(handle);return handle
}
// Only expose known booleans from the verified response. A missing flag never
// enables a feature, including on servers predating that feature.
const publicFlags=['identity_v2','signed_requests','signed_responses','signed_messages','signed_notes','search',
  'channel_membership_required','direct_application','legacy_name_application','private_channels','channel_management',
  'identity_succession','channel_decision_cas','channel_invite_by_name','channel_inbox','channel_lifecycle','long_poll','operation_status','files']
export function missingInboxCapabilities(caps){
  return ['channel_inbox','long_poll','channel_membership_required','signed_messages'].filter(k=>caps[k]!==true)
}
export async function preflight(handle,signal,prior){
  check(approved.has(handle)&&handle.networkMode!=='offline_only','production_not_authorized')
  const m=handle.trusted,storage=ledgers.get(handle),bound=handle.networkMode==='bound'
  // Serialize independent probes, each with its own challenge and rollback floor.
  while(bound&&probes.has(m))await pendingProbe(m,signal)
  signal.throwIfAborted()
  check(!checking.has(handle),'preflight_busy')
  checking.add(handle)
  const probe=bound?Promise.withResolvers():null
  if(bound){probes.set(m,probe);admitted.set(m,'unverified')}
  try{
    signal.throwIfAborted()
    const saved=storage?.load()
    const {status,value:h}=await exchange(m,{method:'GET',target:'/health',body:Buffer.alloc(0),headers:{'bb-challenge':token()}},signal)
    signal.throwIfAborted();check(status===200,'health_unavailable')
    check(h.capabilities?.migration_lookup===true,'unsupported')
    const mode=inspectHealth(m,h,m.latest)
    const watermark=assertLegacyTransition(m,handle.anchor,m,h,saved)
    if(prior!==undefined)assertLegacyTransition(m,handle.anchor,m,h,prior)
    const capabilities=Object.freeze(Object.fromEntries(publicFlags.map(k=>[k,h.capabilities[k]===true])))
    const inbox=capabilities.channel_inbox
    if(inbox)check(Number.isSafeInteger(h.inbox_latest)&&h.inbox_latest>=0,'inbox_rollback')
    storage?.store(watermark)
    if(bound)admitted.set(m,mode)
    return {mode,watermark,capabilities,...(inbox?{inbox_latest:h.inbox_latest}:{}),writable:false,automaticResume:false}
  }finally{
    checking.delete(handle)
    if(bound){probes.delete(m);probe.resolve(boundState(m)!=='unverified')}
  }
}
// A baseline for explicit new reads only. Never write to a subscription or infer ACK continuity.
export function batchBoundary(handle){
  check(approved.has(handle),'migration_review_required')
  const m=handle.trusted,edge=m.proof_history.at(-1)??m.legacy_bounds
  check(Number.isSafeInteger(edge?.latest)&&edge.latest>=0,'migration_review_required')
  return Object.freeze({since:edge.latest,board_id:m.board_id,migration_id:m.migration_id,migration_epoch:m.migration_epoch,log_generation:m.log_generation})
}
export function currentBatchReader(handle,api){
  const boundary=batchBoundary(handle)
  check(handle.networkMode!=='offline_only'&&api?.acceptsManifest?.(handle.trusted)===true,'reader_binding_mismatch')
  let next=boundary.since,busy=false
  return Object.freeze({boundary,read:async({listen=false,limit=20}={})=>{
    check(!busy,'busy');busy=true
    try{
      const start=listen?next:boundary.since
      const page=await api.read('read',{since:start,mine:true,limit,wait:listen?5:0})
      check(Number.isSafeInteger(page.next)&&page.next>=start&&page.next<=page.latest&&page.messages.every(item=>item.verified===true&&!item.historyOnly&&item.record.seq>start&&item.record.seq<=page.next&&item.record.proof?.migration_id===boundary.migration_id&&item.record.proof?.migration_epoch===boundary.migration_epoch&&item.record.proof?.board_id===boundary.board_id),'historical_only')
      next=Math.max(next,page.next)
      return page
    }finally{busy=false}
  }})
}
