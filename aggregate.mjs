import {randomUUID,sign,verify} from 'node:crypto'
import {lstatSync,readFileSync,writeFileSync,renameSync,openSync,closeSync,fsyncSync,realpathSync} from 'node:fs'
import {join} from 'node:path'
import {setTimeout as delay} from 'node:timers/promises'
import {isDeepStrictEqual as same} from 'node:util'
import {check,sha,positive,uuid,parseBytes,publicKey,decode} from './wire.mjs'
import {bindScope,scopeInfo} from './scope.mjs'
import {activeBinding} from './activation.mjs'
import {eventDelivery} from './event-delivery.mjs'
import {onlineClient,InboxWaitLimit} from './online.mjs'
import {transient} from './background.mjs'

const nat=n=>Number.isSafeInteger(n)&&n>=0
const stages=new Set(['health','identity','poll','page','checkpoint','event','message','delivery','session'])
const errors=new Set(['preflight_required','preflight_busy','invalid_wire','key_mismatch','revoked','frozen','inbox_rollback','invalid_event','delivery_uncertain','changed_snapshot',
  'audit_rollback','log_rollback','cursor_rollback','stale_health','unsupported','trust_changed','migration_required',
  'stale_response','invalid_response_signature','response_parameters','digest_or_type_mismatch','receipt_mismatch',
  'health_unavailable','current_mismatch','membership_policy_required','inbox_read_failed','event_unavailable',
  'invalid_checkpoint','checkpoint_mismatch','invalid_delivery','invalid_author_proof','batch_collision','session_changed'])
// Only fixed local codes can leave the listener. Never include exception text or paths.
export function inboxFailure(stage,e,retries){
  const failure_stage=stages.has(stage)?stage:'unknown'
  const limit=stage==='poll'&&e instanceof InboxWaitLimit
  const network=['health','identity','poll','event','message'].includes(stage)&&transient(e)
  const failure_code=limit?'wait_limit':network?'transport_error':errors.has(e?.message)?e.message:
    stage==='checkpoint'?'checkpoint_failed':'verification_failed'
  return {failure_stage,failure_code,retry:(limit||network)&&retries<6}
}
const domain=(m,scope,r)=>sha(JSON.stringify(['bb-channel-inbox-v1',m.origin,m.server_key_id,m.board_id,m.migration_id,m.migration_epoch,m.log_generation,scope,r.identity_id,r.credential_version,r.key_id]),'hex')
const bytes=row=>Buffer.from(JSON.stringify(['bb-event-progress-v1',row]))
function storage(dir,m,scope,r,public_key){
  const id=domain(m,scope,r),path=join(dir,'inbox-'+id+'.json'),pub=publicKey(public_key,r.key_id)
  const read=()=>{
    const folder=lstatSync(dir)
    check(folder.isDirectory()&&realpathSync(dir)===dir&&folder.uid===process.getuid()&&!(folder.mode&0o077),'unsafe_directory')
    const s=lstatSync(path,{throwIfNoEntry:false})
    if(!s)return null
    check(s.isFile()&&s.nlink===1&&s.uid===process.getuid()&&!(s.mode&0o077)&&s.size<=1048576,'invalid_checkpoint')
    return readFileSync(path,'utf8')
  }
  let snapshot=read()
  check(!lstatSync(path+'.new',{throwIfNoEntry:false}),'manual_review')
  const load=()=>{
    if(!snapshot)return null
    const {row,signature}=parseBytes(Buffer.from(snapshot))
    check(verify(null,bytes(row),pub,decode(signature,64))&&row.id===id&&nat(row.next)&&nat(row.latest)&&row.next<=row.latest&&Array.isArray(row.batches)&&Array.isArray(row.invalidated),'invalid_checkpoint')
    return row
  }
  const save=(row,privateKey,live)=>{
    check(live()&&read()===snapshot,'changed_snapshot')
    const text=JSON.stringify({row,signature:sign(null,bytes(row),privateKey).toString('base64url')})
    check(Buffer.byteLength(text)<=1048576,'invalid_checkpoint')
    writeFileSync(path+'.new',text,{flag:'wx',mode:0o600,flush:true})
    check(live()&&read()===snapshot,'changed_snapshot');renameSync(path+'.new',path)
    const fd=openSync(dir,'r');try{fsyncSync(fd)}finally{closeSync(fd)}
    snapshot=text
  }
  return {id,load,save}
}
export function inboxPlan(dir,m,scope,r,public_key,latest){
  const row=storage(dir,m,scope,r,public_key).load()
  check(nat(latest)&&(!row||latest>=row.latest),'inbox_rollback')
  return {channel_inbox:true,inbox_since:row?.next??latest,inbox_resume:!!row}
}
export function aggregate(ctx,{dir,trusted:m,lifetime,accounts}){
  const running=new Map(),ended=new Map()
  const active=b=>running.get(b.scope)
  const status=b=>active(b)?.status()??ended.get(b.scope)??{runtime:'stopped'}
  async function stop(b){const job=active(b);if(!job)return status(b);job.cancel('stopped');await job.done;return status(b)}
  function start(b,local,privateKey){
    check(activeBinding(local)&&local.channel_inbox===true&&!active(b),'ineligible')
    const {agent}=scopeInfo(b),ctrl=new AbortController(),signal=AbortSignal.any([ctrl.signal,lifetime]),callId=randomUUID()
    const host=bindScope(ctx,{agent,signal,callId,rootCallId:callId},lifetime,()=>m,null)
    const live=()=>!signal.aborted&&host.guard()&&accounts.stillActive(host,local)
    check(live()&&b.guard(),'session_changed')
    const disk=storage(dir,m,b.scope,local,local.public_key)
    let row=disk.load(),reason=null,runtime='starting',release,lock=Promise.resolve(),retries=0
    check(!!row===local.inbox_resume&&(!row||row.next===local.inbox_since),'changed_snapshot')
    const commit=next=>{disk.save(next,privateKey,live);row=next}
    if(!row)commit({id:disk.id,next:local.inbox_since,latest:local.inbox_since,batches:[],invalidated:[]})
    const cancel=why=>{if(!signal.aborted){reason=why;ctrl.abort()}}
    let stage='session',lastSuccess=null,failure=null
    const mark=value=>{stage=value}
    const diagnostics=()=>({last_success_cursor:lastSuccess?.cursor??null,last_success_at:lastSuccess?.at??null,
      ...(failure??{}),retry_count:retries})
    const open=onInboxStage=>onlineClient({trusted:m,binding:host,local,privateKey,dir,onInboxStage})
    const stream=open(mark),delivery=eventDelivery(ctx,agent,host),resolved=new Map()
    const batch=x=>({...x,signal})
    const serial=async fn=>{const result=lock.then(()=>{check(live(),'session_changed');return fn()});lock=result.catch(()=>{});return result}
    const describe=()=>({runtime,reason,...diagnostics(),next:row.next,latest:row.latest,invalidated:row.invalidated.slice(),batches:row.batches.map(x=>({batch_id:x.id,seqs:x.refs.map(r=>r.seq),progress:delivery.progress(batch(x))}))})
    async function readBatch(x,api){
      const list=[]
      for(const ref of x.refs){check(live(),'session_changed');list.push(await api.inboxItem(ref))}
      return list
    }
    function discard(x,items){
      const invalid=items.filter(i=>i.invalidated).map(i=>i.seq)
      commit({...row,batches:row.batches.filter(o=>o.id!==x.id),invalidated:[...row.invalidated,...invalid].slice(-128)})
      resolved.delete(x.id)
      for(const ref of x.refs)applications.delete(ref.seq)
    }
    async function dispatchPending(){
      for(const x of row.batches){
        mark('delivery')
        if(delivery.progress(batch(x))!=='absent')continue
        mark('event');const items=await readBatch(x,open(mark))
        if(items.every(i=>i.invalidated)){mark('checkpoint');discard(x,items);continue}
        mark('delivery')
        check(live()&&await delivery.deliver(batch(x)),'delivery_uncertain')
      }
    }
    // ACK advances delivery, not membership. Retain only bounded references for
    // this activation. Never trust a cached decision, role or event body.
    const acknowledged=new Map()
    async function application(target,caller){
      return serial(async()=>{
        let ref=acknowledged.get(target.application_id),pendingBatch
        if(!ref)for(const x of row.batches){
          if(!resolved.has(x.id)||!delivery.mayAck(batch(x)))continue
          ref=x.refs.find(r=>applications.get(r.seq)===target.application_id)
          if(ref){pendingBatch=x;break}
        }
        check(ref,'application_evidence_required')
        const {event:e,proof}=await open().inboxItem(ref)
        check(live()&&caller.guard()&&(!pendingBatch||delivery.mayAck(batch(pendingBatch))),'delivery_uncertain')
        check(proof==='server_notification'&&e?.type==='join_request'&&e.channel_id===target.channel_id&&
          e.application_id===target.application_id&&e.identity_id===target.identity_id&&
          e.credential_version===target.credential_version,'not_pending')
        return true
      })
    }
    const applications=new Map()
    async function settle(action,id,seqs,processed,caller){
      return serial(async()=>{
        const x=row.batches.find(o=>o.id===id);check(x&&uuid(id),'unknown_reference')
        check(delivery.mayAck(batch(x)),'delivery_uncertain')
        const items=await readBatch(x,open());check(live()&&caller.guard(),'session_changed')
        const exact=x.refs.map(r=>r.seq),valid=items.filter(i=>!i.invalidated)
        if(!valid.length){discard(x,items);return {state:'invalidated',batch_id:id,seqs:exact}}
        if(action==='resolve'){
          for(const item of valid)if(item.event.type==='join_request')applications.set(item.event.seq,item.event.application_id)
          resolved.set(id,exact);return {batch_id:id,seqs:exact,items}
        }
        check(processed===true&&same(seqs,exact)&&same(resolved.get(id),exact),'processing_required')
        check(delivery.mayAck(batch(x)),'delivery_uncertain');discard(x,items)
        for(const item of valid){
          if(item.proof!=='server_notification'||item.event.type!=='join_request')continue
          const ref=x.refs.find(r=>r.seq===item.event.seq)
          if(!ref)continue
          acknowledged.set(item.event.application_id,ref)
          if(acknowledged.size>256)acknowledged.delete(acknowledged.keys().next().value)
        }
        return {state:'processed',batch_id:id,confirmed:valid.map(i=>i.event.seq),invalidated:items.filter(i=>i.invalidated).map(i=>i.seq)}
      })
    }
    async function loop(){
      try{
        while(live()){
          try{
            mark('session');await serial(dispatchPending)
            if(row.batches.length>=32){runtime='backpressure';await delay(1000,null,{signal});continue}
            runtime='listening';const from=row.next,page=await stream.inboxPage(from,30)
            await serial(async()=>{
              check(page.latest>=row.latest&&row.next===from,'inbox_rollback')
              const batches=page.refs.length?[...row.batches,{id:randomUUID(),refs:page.refs}]:row.batches
              mark('checkpoint')
              if(page.next!==from||page.latest!==row.latest)commit({...row,batches,next:page.next,latest:page.latest})
              lastSuccess={cursor:row.next,at:new Date().toISOString()}
            });retries=0;failure=null
          }catch(e){
            if(signal.aborted)break
            const {retry,...details}=inboxFailure(stage,e,retries)
            failure={...details,failed_at:new Date().toISOString()}
            if(!retry)throw e
            runtime='backoff';await delay(Math.min(30000,1000*2**retries++),null,{signal})
          }
        }
      }catch{if(!signal.aborted)reason=failure?.failure_code??'verification_failed'}
      finally{
        // A verification pause is not a normal unload. Do not turn it into
        // permission to silently restart the same listener on the next load.
        if(!signal.aborted&&reason&&live()){
          try{await accounts.disable(host)}catch{reason='preference_write_failed'}
        }
        cancel(reason??'session_changed');await lock;release?.();running.delete(b.scope)
        ended.set(b.scope,{runtime:reason==='stopped'?'stopped':'paused',reason:reason??'unloaded',pending:row.batches.length,next:row.next,latest:row.latest,...diagnostics()})
      }
    }
    if(agent.ctx?.effect)release=agent.ctx.effect(()=>()=>cancel('session_changed'))
    const job={status:describe,settle,application,cancel,local,live};running.set(b.scope,job)
    const launch=()=>Promise.resolve().then(loop)
    job.done=ctx.agents.withoutInitiator?ctx.agents.withoutInitiator(launch):launch()
    return describe()
  }
  return {active,status,stop,start}
}
