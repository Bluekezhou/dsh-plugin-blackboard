// A checkpoint persists; authority does not. No timer may revive a previous consent.
import {randomUUID} from 'node:crypto'
import {setTimeout as delay} from 'node:timers/promises'
import {subscription} from './subscription.mjs'
import {isScopeGrant} from './scope.mjs'
import {check,manifest,sha} from './wire.mjs'
const running=new Set()
export function createWorker({trusted,local,binding,dir,openApi,channel,broadcast,deliver,checkpointKey}){
  const m=manifest(trusted),stop=new AbortController(),signal=AbortSignal.any([stop.signal,binding.signal])
  const slot=sha(JSON.stringify([binding.scope,channel,broadcast]))
  let grant,version,reason,started=false,done
  const api=openApi(signal)
  function live(){return !signal.aborted&&binding.guard()===true&&(!grant||isScopeGrant(grant))}
  async function precheck(){
    check(live(),'session_changed');const mark=await api.precheck(channel);check(live(),'session_changed')
    if(version!==undefined)check(mark.identity_version===version,'authorization_changed')
    return mark
  }
  const sub=subscription({trusted:m,local,binding,dir,channel,broadcast,checkpointKey,api:{...api,precheck},deliver:async batch=>{
    check(grant&&live(),'owner_proof_unavailable');const accepted=await deliver({...batch,signal});check(live(),'session_changed');return accepted
  }})
  function status(){
    const s=sub.status()
    if(s.state==='paused'||s.state==='unconfigured')return s
    if(!grant||!live()||reason)return {...s,state:'paused',blocked_reason:reason??'fresh_owner_required'}
    return s
  }
  async function loop(){
    try{
      while(live()){
        const state=await sub.poll(30,live)
        if(state.awaitingAck.length){reason='awaiting_ack';return}
        if(state.state!=='active'){reason=state.blocked_reason??'manual_review';return}
        await delay(100,null,{signal})
      }
    }catch(e){reason=signal.aborted?'interrupted':sub.status().blocked_reason??'verification_failed'}
    finally{grant?.finish();grant=undefined;running.delete(slot);stop.abort()}
  }
  async function start(since){
    check(!started&&!running.has(slot),'worker_busy')
    const prev=sub.status()
    check(['unconfigured','active','pending'].includes(prev.state)&&!prev.awaitingAck.length,'manual_review')
    check(Number.isSafeInteger(since)&&since>=0&&(prev.next===null||since===prev.next),'cursor_mismatch')
    running.add(slot);started=true
    try{
      const mark=await precheck();version=mark.identity_version
      check(mark.latest>=since&&mark.latest>=(prev.latest??0)&&mark.auth_seq>=(prev.auth_seq??0),'watermark_rollback')
      const request_id=randomUUID()
      const details={operation:'listen',name:local.name,key_id:local.key_id,identity_id:local.identity_id,credential_version:local.credential_version,identity_version:version,channel,broadcast,since,batch_id:prev.batch_id,seqs:[],requested_scopes:[],request_id}
      const request_digest=sha(JSON.stringify(['bb-worker-v2',binding.scope,m.board_id,m.migration_id,m.migration_epoch,m.log_generation,details]))
      grant=await binding.authorize({...details,request_digest})
      check(isScopeGrant(grant)&&grant.operation==='listen'&&grant.request_digest===request_digest&&grant.scope===binding.scope&&grant.identity_id===local.identity_id&&grant.key_id===local.key_id&&grant.consume()&&live(),'owner_proof_unavailable')
      grant.signal.addEventListener('abort',()=>stop.abort(),{once:true})
      if(prev.next===null)await sub.start(since,live)
      else check(sub.status().state===prev.state&&sub.status().batch_id===prev.batch_id,'changed_snapshot')
      check(live(),'session_changed');done=loop();return status()
    }catch(e){grant?.finish();grant=undefined;running.delete(slot);stop.abort();throw e}
  }
  return Object.freeze({status,start,stop:async()=>{stop.abort();await done;return status()},settled:async()=>{await done;return status()}})
}
