// Session-instance authority, never persisted. Only signed progress is durable.
import {randomUUID} from 'node:crypto'
import {isDeepStrictEqual as same} from 'node:util'
import {bindScope,scopeInfo,isScopeGrant,delegateMessages} from './scope.mjs'
import {onlineClient} from './online.mjs'
import {subscription} from './subscription.mjs'
import {inboxDelivery} from './inbox.mjs'
import {background} from './background.mjs'
import {check,sha,uuid} from './wire.mjs'
import {targetLabel} from './channel-contract.mjs'

const key=(scope,channel,broadcast)=>JSON.stringify([scope,channel,broadcast])
const clock=()=>performance.now()
// Only known host metadata is neutral. A snapshot label or reminder text alone
// is not enough: peer messages, schedules and unknown sources still block writes.
function auxiliary(source){
  switch(source.kind){
    case 'runtime-context':return source.form===undefined||source.form==='snapshot'
    case 'auto-memory':return source.form==='recall'
    case 'skill-catalog':return source.form==='catalog'&&Array.isArray(source.entries)
    case 'time-context':case 'latest-reminder':
      return source.form==='snapshot'&&Array.isArray(source.sections)&&source.sections.length===1&&
        source.sections[0]?.name===source.kind&&typeof source.sections[0].text==='string'
    default:return false
  }
}
export function ownerTurn(ctx,agent){
  const session=agent.session,start=ctx.agents.turnBoundaryOf?.(session)?.openTurnStartSeq
  if(!Number.isSafeInteger(start)||start<0||!session.snapshotEvents)return null
  const users=[]
  for(const e of session.snapshotEvents(start)){
    if(e.type!=='user/message')continue
    const source=e.data?.source
    if(!source||typeof source!=='object'||'principal' in source)return null
    if(source.kind==='user')users.push(e.data)
    else if(!auxiliary(source))return null
  }
  return users.length?{start,users}:null
}
export const directTurn=(ctx,agent)=>ownerTurn(ctx,agent)!==null
export function leases(ctx,{trusted,dir,lifetime,accounts}){
  const feeds=new Map(),permits=new Map(),ended=new Map()
  const entries=()=>[...feeds.values(),...permits.values()]
  lifetime.addEventListener('abort',()=>{for(const e of entries())e.cancel('unloaded')},{once:true})
  function make(b,local,policy){
    const {agent,session}=scopeInfo(b),ctrl=new AbortController(),signal=AbortSignal.any([ctrl.signal,lifetime])
    const callId=randomUUID(),host=bindScope(ctx,{agent,callId,rootCallId:callId,signal},lifetime,()=>trusted,null)
    const duration=policy.duration_seconds*1000,expires=duration?Date.now()+duration:null,until=duration?clock()+duration:Infinity
    let reason,timer,release
    const cancel=why=>{if(!ctrl.signal.aborted){reason=why;ctrl.abort()}}
    const live=()=>{
      if(signal.aborted)return false
      if(clock()>=until||(expires&&Date.now()>=expires))cancel('expired')
      else if(!host.guard()||agent.session!==session||!accounts.stillActive(host,local))cancel('session_changed')
      return !signal.aborted
    }
    const cleanup=()=>{clearTimeout(timer);release?.()}
    signal.addEventListener('abort',cleanup,{once:true})
    if(duration){timer=setTimeout(()=>cancel('expired'),duration);timer.unref?.()}
    if(agent.ctx?.effect)release=agent.ctx.effect(()=>()=>cancel('session_changed'))
    return {host,live,cancel,agent,signal,local,expires,policy,scope:b.scope,reason:()=>reason}
  }
  async function review(b,local,policy,version,snapshot,checkAgain,install){
    policy=structuredClone(policy)
    const {agent}=scopeInfo(b)
    check(directTurn(ctx,agent),'direct_request_required')
    const data={...policy,request_id:randomUUID(),requested_scopes:[],name:local.name,key_id:local.key_id,identity_id:local.identity_id,credential_version:local.credential_version,identity_version:version}
    const request_digest=sha(JSON.stringify(['bb-host-lease-v1',b.scope,trusted.board_id,trusted.migration_id,trusted.log_generation,data,snapshot]))
    const grant=await b.authorize({...data,request_digest})
    let e
    try{
      check(isScopeGrant(grant)&&grant.request_digest===request_digest&&grant.scope===b.scope&&Object.keys(data).every(k=>same(data[k],grant[k])),'owner_proof_unavailable')
      check(same(await checkAgain(),snapshot)&&accounts.stillActive(b,local)&&grant.guard(),'changed_snapshot')
      e=make(b,local,policy)
      check(e.live(),'session_changed')
      return await install(e,grant)
    }catch(err){e?.cancel('not_started');throw err}finally{grant.finish()}
  }
  const matching=(b,e)=>e&&e.scope===b.scope&&scopeInfo(b).agent===e.agent&&e.live()
  const showPermit=e=>({permit_id:e.id,...e.policy,recipients:[...e.policy.recipients],remaining:e.token.remaining(),expires_at:e.expires})
  const permitList=b=>[...permits.values()].filter(e=>matching(b,e)).map(showPermit)
  function revoke(b,id){
    const e=permits.get(id);check(e&&e.scope===b.scope,'permit_not_found');e.cancel('revoked');return {state:'revoked'}
  }
  async function permit(b,local,api,policy){
    check(Array.isArray(policy.recipients)&&policy.recipients.length>=1&&policy.recipients.length<=10&&policy.recipients.every(targetLabel),'invalid_arguments')
    check(!permitList(b).some(p=>p.channel===policy.channel),'already_started')
    const inspect=()=>api.permitSnapshot(policy.channel,policy.recipients),snapshot=await inspect()
    const bound={...policy,recipients:snapshot.targets.map(([id])=>id)}
    return review(b,local,bound,snapshot.identity_version,snapshot,inspect,(e,grant)=>{
      e.id=grant.request_id;e.snapshot=snapshot
      e.token=delegateMessages(grant,e.host,e.live)
      permits.set(e.id,e);e.signal.addEventListener('abort',()=>permits.delete(e.id),{once:true})
      return {state:'authorized',...showPermit(e)}
    })
  }
  function use(b,local,id){
    const e=permits.get(id)
    check(matching(b,e)&&e.local===local,'permit_not_found')
    return (details,target,authSeq)=>{
      check(matching(b,e)&&details.channel===e.policy.channel&&details.recipients.length===1&&e.policy.recipients.includes(details.recipients[0]),'permit_mismatch')
      if(e.snapshot.auth_seq!==authSeq||e.snapshot.identity_version!==details.identity_version||!e.snapshot.targets.some(t=>same(t,target))){e.cancel('authorization_changed');throw Error('authorization_changed')}
      return e.token.derive(b,details)
    }
  }
  const get=(b,channel,broadcast)=>feeds.get(key(b.scope,channel,broadcast))
  const last=(b,channel,broadcast)=>ended.get(key(b.scope,channel,broadcast))
  const has=scope=>[...feeds.values()].some(e=>e.scope===scope)
  function describe(e){
    const s=e.sub.status()
    return {...s,...e.loop.status(),...e.policy,delivery:'host_background',expires_at:e.expires,remaining_wakes:e.left,
      manualAck:true,progress:s.batch_id?e.delivery.progress(s.batch_id):null}
  }
  const list=b=>[...feeds.values()].filter(e=>matching(b,e)).map(describe)
  async function stop(b,channel,broadcast){
    const e=get(b,channel,broadcast);check(e,'not_started');e.cancel('user_stopped');await e.loop.settled()
    return {state:'stopped',pendingPreserved:true}
  }
  async function start(b,local,privateKey,api,sub,policy){
    const {channel,broadcast,since}=policy,id=key(b.scope,channel,broadcast)
    const existing=list(b)
    check(!feeds.has(id)&&existing.length<8&&!existing.some(row=>row.channel===channel),'already_started')
    const inspect=async()=>{
      const {identity_version}=await api.precheck(channel),s=sub.status()
      check(['unconfigured','active','pending','awaiting_ack'].includes(s.state)&&(s.next===null||s.next===since),'cursor_mismatch')
      return {identity_version,state:s.state,next:s.next,batch_id:s.batch_id}
    }
    const snapshot=await inspect()
    return review(b,local,policy,snapshot.identity_version,snapshot,inspect,async(e,grant)=>{
      const {host,live,agent,signal}=e
      const open=()=>onlineClient({trusted,binding:host,local,privateKey,dir})
      const transport=open(),watch=open()
      const checkAccess=async client=>{
        check(live(),'session_changed')
        let mark
        try{mark=await client.precheck(channel)}catch(error){
          if(['revoked','frozen','membership_required','authorization_changed','session_changed','migration_required','current_mismatch','log_rollback','audit_rollback'].includes(error.message))e.cancel(error.message)
          throw error
        }
        if(mark.identity_version!==snapshot.identity_version){e.cancel('authorization_changed');throw Error('authorization_changed')}
        check(live(),'session_changed');return mark
      }
      e.left=policy.max_wakes
      let chargedBatch=null
      const delivery=e.delivery=inboxDelivery(ctx,agent,host,channel,{wake:policy.wake,broadcast})
      const deliver=async batch=>{
        check(live(),'session_changed')
        // A persisted pending batch can be revisited after a failed post-delivery check.
        if(chargedBatch!==batch.id){
          if(e.left<=0){e.cancel('quota_exhausted');throw Error('quota_exhausted')}
          chargedBatch=batch.id;e.left--
        }
        return delivery(batch)
      }
      deliver.mayAck=delivery.mayAck
      const held=e.sub=subscription({trusted,binding:host,local,dir,checkpointKey:privateKey,channel,broadcast,deliver,
        api:{...transport,precheck:()=>checkAccess(transport)}})
      check(held.status().batch_id===snapshot.batch_id&&held.status().next===snapshot.next&&held.status().state===snapshot.state,'changed_snapshot')
      check(grant.consume()&&grant.guard(),'owner_proof_unavailable')
      if(snapshot.next===null)await held.start(since,()=>live()&&grant.guard())
      check(grant.guard()&&live(),'owner_proof_unavailable')
      e.loop=background({sub:held,signal,guard:live,probe:()=>checkAccess(watch),onEnd:status=>{
        const reason=e.reason()??status.reason??'stopped'
        if(feeds.get(id)===e){
          feeds.delete(id);ended.set(id,{...status,runtime:reason==='expired'?'expired':reason==='user_stopped'?'stopped':'paused',reason})
          if(ended.size>256)ended.delete(ended.keys().next().value)
        }
        e.cancel(reason)
      }})
      e.advance=()=>{e.resolved=null;if(!e.left)e.cancel('quota_exhausted');else e.loop.notify()}
      feeds.set(id,e);ended.delete(id)
      if(ctx.agents.withoutInitiator)ctx.agents.withoutInitiator(()=>e.loop.start());else e.loop.start()
      return describe(e)
    })
  }
  return {get,last,has,list,describe,start,stop,permit,permitList,revoke,use}
}
