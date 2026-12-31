// Single-host, explicit pull only. A stored checkpoint is not authorization.
// Delivery must durably deduplicate by batch ID: a disconnect may follow an inbox commit.
import {randomUUID,sign,verify} from 'node:crypto'
import {join} from 'node:path'
import {readdirSync,lstatSync,realpathSync,readFileSync,writeFileSync,renameSync,openSync,fsyncSync,closeSync} from 'node:fs'
import {isDeepStrictEqual as same} from 'node:util'
import {activeBinding} from './activation.mjs'
import {transient} from './background.mjs'
import {manifest,sha,check,uuid,positive,decode,parseBytes,publicKey} from './wire.mjs'

const nat=x=>Number.isSafeInteger(x)&&x>=0
const limit=8
const digest=x=>sha(JSON.stringify(x))
const locks=new Set()
const batch=['origin','server_key_id','board_id','migration_id','migration_epoch','log_generation']
const slotFor=(scope,channel,broadcast)=>digest(['subscription-v2',scope,channel,broadcast])
const generationFor=(slot,m,id,key,version)=>digest([slot,...batch.map(k=>m[k]),id,key,version])
const transferBytes=(row,filter)=>Buffer.from(JSON.stringify(['bb-local-filter-v1',row,filter]))
// Read only dedicated local checkpoints, never session histories or another session's credentials.
export function recoveryOptions({dir,trusted:m,local,previous,minimum,mark,stopped}){
  check(activeBinding(local)&&local.succession===true&&previous.identity_id===local.identity_id&&previous.name===local.name&&
    previous.credential_status==='retired'&&previous.key_id===local.predecessor_key_id&&previous.credential_version===local.predecessor_credential_version&&
    previous.credential_version+1===local.credential_version&&batch.every(k=>m[k]===local[k]),'manual_review')
  const pub=publicKey(previous.public_key,previous.key_id),options=[]
  check(realpathSync(dir)===dir&&lstatSync(dir).uid===process.getuid()&&(lstatSync(dir).mode&0o077)===0,'unsafe_directory')
  for(const name of readdirSync(dir)){
    if(!/^subscription-[\w-]{43}\.json$/.test(name))continue
    const path=join(dir,name),st=lstatSync(path)
    if(!st.isFile()||st.nlink!==1||st.uid!==process.getuid()||(st.mode&0o077)||st.size>65536)continue
    let data
    try{data=parseBytes(readFileSync(path))}catch{continue}
    const {row,filter,signature,checksum}=data
    if(!filter||filter.key_id!==previous.key_id)continue
    const {scope,channel,broadcast}=filter
    decode(scope,32)
    check(typeof channel==='string'&&/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(channel)&&typeof broadcast==='boolean'&&
      verify(null,transferBytes(row,filter),pub,decode(signature,64))&&checksum===digest(row),'invalid_checkpoint')
    const slot=slotFor(scope,channel,broadcast)
    check(scope!==local.scope&&row.slot===slot&&name===`subscription-${slot}.json`&&
      row.generation===generationFor(slot,m,local.identity_id,previous.key_id,previous.credential_version),'checkpoint_mismatch')
    check(!locks.has(path)&&stopped(scope)&&!lstatSync(path+'.new',{throwIfNoEntry:false}),'subscription_busy')
    const since=row.batch===null?row.next:row.batch?.since
    check(nat(since)&&since>=minimum&&nat(row.next)&&since<=row.next&&nat(row.latest)&&row.next<=row.latest&&row.latest<=mark.latest&&
      nat(row.auth_seq)&&row.auth_seq<=mark.auth_seq,'watermark_rollback')
    check(!options.some(o=>o.channel===channel&&o.broadcast===broadcast),'manual_review')
    options.push({channel,broadcast,since,unconfirmed:row.batch!==null,checkpoint:checksum})
  }
  return options
}
export function subscription({trusted,binding,local,dir,api,channel,broadcast,deliver,checkpointKey,legacyOnly=false}) {
  const m=manifest(trusted),scope=binding.scope,signal=binding.signal
  check(activeBinding(local)&&local.approved===true&&local.scope===scope&&uuid(local.identity_id)&&positive(local.credential_version),'local_confirmation_required')
  const fields=['origin','server_key_id','board_id','migration_id','migration_epoch','log_generation']
  check(fields.every(k=>m[k]===local[k]),'migration_required')
  check(typeof channel==='string'&&/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(channel)&&typeof broadcast==='boolean'&&typeof deliver==='function','invalid_subscription')
  const folder=lstatSync(dir)
  check(folder.isDirectory()&&realpathSync(dir)===dir&&(folder.mode&0o077)===0,'unsafe_directory')
  // The stable slot locates the old row across epochs, but never silently rebinds it.
  const slot=slotFor(scope,channel,broadcast),file=join(dir,`subscription-${slot}.json`)
  const generation=generationFor(slot,m,local.identity_id,local.key_id,local.credential_version)
  let ownerGuard
  const live=()=>{
    check(!signal.aborted&&binding.scope===scope&&binding.guard()===true&&!signal.aborted,'session_changed')
    if(ownerGuard!==undefined)check(typeof ownerGuard==='function'&&ownerGuard()===true&&!signal.aborted,'owner_proof_unavailable')
  }
  function read(){
    try {check(lstatSync(file).isFile(),'invalid_checkpoint');return readFileSync(file,'utf8')}
    catch(e){if(e.code!=='ENOENT')throw e}
  }
  function load(raw){
    if(raw===undefined)return null
    const {row,checksum,filter,signature}=parseBytes(Buffer.from(raw))
    if(checkpointKey&&row?.generation===generation&&(filter!==undefined||signature!==undefined)){
      check(same(filter,{scope,channel,broadcast,key_id:local.key_id})&&verify(null,transferBytes(row,filter),publicKey(local.public_key,local.key_id),decode(signature,64)),'invalid_checkpoint')
    }
    check(row?.slot===slot&&checksum===digest(row)&&nat(row.next)&&nat(row.latest)&&row.next<=row.latest&&nat(row.auth_seq),'invalid_checkpoint')
    decode(row.generation,32)
    if(row.batch!==null){
      const b=row.batch
      check(uuid(b?.id)&&['pending','awaiting_ack'].includes(b.state)&&nat(b.since)&&positive(b.next)&&b.next<=row.latest&&row.next===(b.state==='pending'?b.since:b.next)&&Array.isArray(b.refs)&&b.refs.length>0&&b.refs.length<=limit,'invalid_checkpoint')
      let prev=b.since
      for(const ref of b.refs){check(positive(ref?.seq)&&ref.seq>prev&&ref.seq<=b.next,'invalid_checkpoint');decode(ref.digest,32);prev=ref.seq}
    }
    return row
  }
  let snapshot=read(),row=load(snapshot),reason=null
  // Do not turn a pre-upgrade, unsigned checkpoint into transferable proof just by polling.
  const transferable=checkpointKey&&(snapshot===undefined||!!parseBytes(Buffer.from(snapshot)).signature)
  const eligible=()=>row?.batch?.state==='awaiting_ack'||(legacyOnly&&row?.batch?.state==='pending'&&typeof deliver.mayAck==='function')
  const batchSeqs=()=>eligible()?row.batch.refs.map(r=>r.seq):[]
  const isolated=()=>row!==null&&row.generation!==generation
  function status(){
    const blocked_reason=isolated()?'manual_review':signal.aborted||!binding.guard()?'session_changed':read()!==snapshot?'changed_snapshot':reason
    return {state:blocked_reason?'paused':!row?'unconfigured':row.batch?.state??'active',blocked_reason,batch_id:row?.batch?.id??null,
      safe_since:row?.batch?.since??row?.next??null,next:row?.next??null,latest:row?.latest??null,auth_seq:row?.auth_seq??null,pending:row?.batch?.state==='pending',awaitingAck:batchSeqs()}
  }
  const unchanged=()=>{live();check(read()===snapshot,'changed_snapshot');check(!isolated(),'manual_review')}
  function save(next){
    unchanged()
    const filter={scope,channel,broadcast,key_id:local.key_id}
    const proof=transferable?{filter,signature:sign(null,transferBytes(next,filter),checkpointKey).toString('base64url')}:{}
    const bytes=JSON.stringify({row:next,checksum:digest(next),...proof})
    load(bytes)
    // One private Profile writer. A leftover .new is ambiguous: do not overwrite or guess.
    writeFileSync(file+'.new',bytes,{flag:'wx',mode:0o600,flush:true})
    unchanged();renameSync(file+'.new',file)
    const fd=openSync(dir,'r');try{fsyncSync(fd)}finally{closeSync(fd)}
    snapshot=bytes;row=next
  }
  const exclusive=fn=>async(value,guard,validateSource)=>{
    check(!locks.has(file),'subscription_busy');locks.add(file)
    ownerGuard=guard
    try {unchanged();await fn(value,guard,validateSource);reason=null;return status()}
    catch(e){
      // Resolve/ACK only perform network I/O before committing. Do not retry an ACK
      // or drop the waiting batch. A fresh explicit resolve/ACK is required.
      if(row?.batch?.state==='awaiting_ack'&&transient(e))throw Error('batch_check_interrupted')
      if(!['invalid_ack','invalid_wait','already_started','not_started','awaiting_ack'].includes(e.message))
        reason=['revoked','frozen','session_changed','manual_review','changed_snapshot','delivery_unconfirmed','delivery_uncertain','batch_collision','historical_only','watermark_rollback','checkpoint_mismatch','cursor_mismatch','invalid_delivery','migration_required','membership_required','channel_access_denied','channel_not_found','inactive_author','owner_proof_unavailable'].includes(e.message)?e.message:'verification_failed'
      throw e
    }finally{ownerGuard=undefined;locks.delete(file)}
  }
  let latest=Math.max(row?.latest??0,m.latest??0),audit=Math.max(row?.auth_seq??0,m.auth_seq??0)
  async function precheck(){
    unchanged();const mark=await api.precheck();unchanged()
    check(nat(mark?.latest)&&nat(mark.auth_seq)&&mark.latest>=latest&&mark.auth_seq>=audit,'watermark_rollback')
    latest=mark.latest;audit=mark.auth_seq
    return {latest,auth_seq:audit}
  }
  const start=exclusive(async (since,guard,validateSource)=>{
    check(!row,'already_started');check(nat(since),'invalid_since')
    const mark=await precheck();check(since<=mark.latest,'cursor_mismatch')
    if(validateSource)validateSource(mark)
    save({slot,generation,...mark,next:since,batch:null})
  })
  function record(item){
    const r=item?.record
    check(item?.verified===true&&item.untrusted===true&&positive(r?.seq)&&r.channel===channel&&uuid(r.identity_id)&&r.identity_id!==local.identity_id&&
      Array.isArray(r.recipients)&&r.recipients.every(uuid)&&new Set(r.recipients).size===r.recipients.length&&
      (r.recipients.length?r.recipients.includes(local.identity_id):broadcast)&&typeof r.body==='string'&&r.body.length,'invalid_delivery')
    return r
  }
  async function recheckBatch(){
    const records=[]
    for(const ref of row.batch.refs){
      unchanged();const item=await api.read('get',{seq:ref.seq});unchanged()
      const r=record(item);check(r.seq===ref.seq&&digest(r)===ref.digest,'checkpoint_mismatch');records.push(structuredClone(r))
    }
    await precheck();return records
  }
  const poll=exclusive(async(wait=0)=>{
    check(row,'not_started');check(nat(wait)&&wait<=45,'invalid_wait')
    await precheck()
    if(row.batch?.state==='awaiting_ack')return
    if(!row.batch){
      const since=row.next
      const p=await api.read('read',{since,limit,mine:true,others:true,channel,only_direct:!broadcast,wait});unchanged()
      check(nat(p?.latest)&&p.latest>=latest&&nat(p.next)&&p.next>=since&&p.next<=p.latest&&p.has_more===(p.next<p.latest)&&(!p.has_more||p.next>since)&&Array.isArray(p.messages)&&p.messages.length<=limit,'cursor_mismatch')
      let prev=since
      const refs=p.messages.map(item=>{const r=record(item);check(r.seq>prev&&r.seq<=p.next,'cursor_mismatch');prev=r.seq;return {seq:r.seq,digest:digest(r)}})
      latest=p.latest
      const mark=await precheck()
      if(!refs.length){save({...row,...mark,next:p.next});return}
      save({...row,...mark,batch:{state:'pending',since,next:p.next,id:randomUUID(),refs}})
    }
    const records=await recheckBatch();unchanged()
    const accepted=await deliver({id:row.batch.id,records,signal,untrusted:true});unchanged()
    check(accepted===true,'delivery_unconfirmed')
    const mark=await precheck()
    save({...row,...mark,next:row.batch.next,batch:{...row.batch,state:'awaiting_ack'}})
  })
  const ack=exclusive(async seqs=>{
    check(eligible()&&Array.isArray(seqs)&&same(seqs,batchSeqs()),'invalid_ack')
    await precheck();const records=await recheckBatch();unchanged()
    if(deliver.mayAck)check(deliver.mayAck({id:row.batch.id,records,signal,untrusted:true})===true,'delivery_uncertain')
    save({...row,next:row.batch.next,latest,auth_seq:audit,batch:null})
  })
  async function resolve(batchId){
    let result
    await exclusive(async()=>{
      check(eligible()&&uuid(batchId)&&row.batch.id===batchId,'unknown_reference')
      await precheck();const records=await recheckBatch();unchanged()
      if(deliver.mayAck)check(deliver.mayAck({id:row.batch.id,records,signal,untrusted:true})===true,'delivery_uncertain')
      result={untrusted:true,batch_id:batchId,channel,items:records.map(({seq,identity_id,body})=>({seq,identity_id,body}))}
    })()
    unchanged();return result
  }
  return Object.freeze(legacyOnly?{ack,status,resolve}:{start,poll,ack,status,resolve})
}
