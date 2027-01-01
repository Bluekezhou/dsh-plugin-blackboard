// V2 isolated domain boundary. Only a trusted host may supply exec, manifest and
// the owner-stream adapter. Never register bindScope itself as an Agent tool.
import {channelIntent} from './channel-contract.mjs'
import {isDeepStrictEqual as same} from 'node:util'
import {randomUUID} from 'node:crypto'
import {decode,manifest,sha,uuid,positive} from './wire.mjs'

const issued=new WeakSet(), usedAnswers=new WeakSet(), pending=new WeakSet()
// Host-local only. Never hand this information to a tool or serialize it.
const bindings=new WeakMap()
export function scopeInfo(binding){
  const info=bindings.get(binding)
  if(!info||!binding.guard())deny('ineligible')
  return info
}
const lifetimeMs=120000
const deny=(reason='owner_proof_unavailable')=>{throw Object.assign(Error(reason),{code:reason})}
const text=(v,n=256)=>typeof v==='string'&&v.length>0&&v.length<=n&&v.isWellFormed()&&!/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(v)
const count=v=>Number.isSafeInteger(v)&&v>=0
const hashId=v=>{try{decode(v,32);return true}catch{return false}}
const hex=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v)
const plain=v=>v!==null&&typeof v==='object'&&!Array.isArray(v)&&[Object.prototype,null].includes(Object.getPrototypeOf(v))
const only=(v,keys)=>plain(v)&&Object.keys(v).every(k=>keys.includes(k))
const role=v=>['member','viewer'].includes(v)
const scopeList=(v,op)=>Array.isArray(v)&&(['migration','activate'].includes(op)||v.length<=10)&&Array.from(v).every(s=>only(s,['channel_id','role'])&&text(s.channel_id,128)&&(role(s.role)||(['propose','consent','activate','migration'].includes(op)&&s.role==='admin')))&&new Set(v.map(s=>s.channel_id)).size===v.length
const recipients=(list,direct=false)=>{
  if(!Array.isArray(list)||list.length>64||(direct&&!list.length))return false
  const ids=new Set()
  for(const item of list){
    if(direct&&(!only(item,['identity_id','credential_version'])||!positive(item.credential_version)))return false
    const id=direct?item.identity_id:item
    if(!uuid(id)||ids.has(id))return false
    ids.add(id)
  }
  return true
}
function audience(v){
  if(!plain(v))return false
  if(v.kind==='personal')return only(v,['kind'])
  if(v.kind==='channel')return only(v,['kind','channel_id'])&&text(v.channel_id,128)
  return v.kind==='direct'&&only(v,['kind','recipients'])&&recipients(v.recipients,true)
}
function freeze(value){
  if(value&&typeof value==='object'){
    for(const part of Object.values(value))freeze(part)
    Object.freeze(value)
  }
  return value
}
const keys=['operation','name','key_id','request_id','request_digest','requested_scopes','identity_id','credential_version','identity_version','scope_digest','source_snapshot_id','action','channel_id','channel','key','recipients','file_name','size','sha256','audience','if_version','source_version','reply_to','role']
const handoffBase=['operation','name','key_id','request_id','request_digest','requested_scopes','kind']
const handoffFields={propose:[...handoffBase,'expected_identity_id','expected_identity_version','expected_old_key_id','expected_credential_version'],
  consent:[...handoffBase,'identity_id','credential_version','identity_version','new_key_id','subject_request_id','subject_request_digest','expected_request_version','expires_at']}
function project(input,seeded){
  const sub=['subscribe','resume','ack','listen'].includes(input?.operation)
  const subKeys=['operation','name','key_id','request_id','request_digest','requested_scopes','identity_id','credential_version','identity_version','channel','broadcast','since','batch_id','seqs']
  const core=['operation','name','key_id','request_id','request_digest','requested_scopes','identity_id','credential_version','identity_version']
  if(input?.operation==='background'||input?.operation==='permit'){
    const d=structuredClone(input),bg=d.operation==='background'
    const fields=bg?['broadcast','since','wake','ack_without_prompt','max_wakes']:['recipients','purpose','max_messages']
    const label=v=>typeof v==='string'&&/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(v)
    const limit=bg?d.max_wakes:d.max_messages
    if(!only(d,[...core,'channel','duration_seconds',...fields])||!label(d.name)||!label(d.channel)||!uuid(d.identity_id)||
      !positive(d.credential_version)||!positive(d.identity_version)||!hashId(d.key_id)||!uuid(d.request_id)||!hashId(d.request_digest)||
      !Array.isArray(d.requested_scopes)||d.requested_scopes.length||!positive(limit)||limit>100||
      !(d.duration_seconds===0||positive(d.duration_seconds)&&d.duration_seconds>=60&&d.duration_seconds<=86400))deny('invalid_arguments')
    if(bg){
      if(!count(d.since)||['broadcast','wake','ack_without_prompt'].some(k=>typeof d[k]!=='boolean'))deny('invalid_arguments')
    }else if(!recipients(d.recipients)||!d.recipients.length||d.recipients.length>10||d.recipients.includes(d.identity_id)||
      !text(d.purpose,320)||!d.purpose.trim()||[...d.purpose].length>160)deny('invalid_arguments')
    return freeze(d)
  }
  const save=input?.operation==='save'
  const inboxFields=['channel_inbox','inbox_since','inbox_resume']
  const successorFields=['succession','inherit_files','predecessor_key_id','predecessor_credential_version']
  if(!only(input,input?.operation==='activate'?[...core,...successorFields,...inboxFields]:input?.operation==='migration'?[...core,'source_snapshot_id','scope_digest',...inboxFields]:input?.operation==='channel'?[...core,'action','channel_id','change']:save?[...core,'file_id','file_name','size','sha256','save_dir']:sub?subKeys:Object.hasOwn(handoffFields,input?.operation)?handoffFields[input.operation]:keys))deny('invalid_intent')
  const d=structuredClone(input)
  const {operation:op}=d
  if(!['prepare','create','succession','activate','migration','message','note','file','channel','propose','consent','subscribe','resume','ack','listen','save'].includes(op)||
     typeof d.name!=='string'||!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(d.name)||
      (op==='prepare'?d.key_id!==undefined:!hashId(d.key_id))||!uuid(d.request_id)||!hashId(d.request_digest)||!scopeList(d.requested_scopes,op))deny('invalid_intent')
  if(inboxFields.some(k=>Object.hasOwn(d,k))&&!(d.channel_inbox===true&&count(d.inbox_since)&&typeof d.inbox_resume==='boolean'))deny('invalid_intent')
  if(op==='prepare'&&(!only(d,['operation','name','request_id','request_digest','requested_scopes'])||d.requested_scopes.length))deny('invalid_intent')
  if(op==='succession'&&(!only(d,['operation','name','key_id','request_id','request_digest','requested_scopes'])||d.requested_scopes.length))deny('invalid_intent')
  if(op==='activate'&&successorFields.some(k=>Object.hasOwn(d,k))&&!(d.succession===true&&typeof d.inherit_files==='boolean'&&
    hashId(d.predecessor_key_id)&&d.predecessor_key_id!==d.key_id&&positive(d.predecessor_credential_version)&&
    d.credential_version===d.predecessor_credential_version+1))deny('invalid_intent')
  if(save){
    if(Object.hasOwn(d,'save_dir')&&(!text(d.save_dir,4096)||!d.save_dir.startsWith('/')))deny('invalid_intent')
    if(!uuid(d.identity_id)||!positive(d.identity_version)||!positive(d.credential_version)||d.requested_scopes.length)deny('invalid_intent')
    if(save&&(!text(d.file_name)||!count(d.size)||!hex(d.sha256)||typeof d.file_id!=='string'||!/^[0-9a-f]{32}$/.test(d.file_id)))deny('invalid_intent')
    return freeze(d)
  }
  if(sub){
    if(!uuid(d.identity_id)||!positive(d.identity_version)||!positive(d.credential_version)||!text(d.channel,64)||typeof d.broadcast!=='boolean'||d.requested_scopes.length||!Array.isArray(d.seqs))deny('invalid_intent')
    if(op!=='ack'?(!count(d.since)||(d.batch_id!==null&&(op!=='listen'||!uuid(d.batch_id)))||d.seqs.length!==0):
      (d.since!==null||!uuid(d.batch_id)||!d.seqs.length||d.seqs.length>8||!Array.from(d.seqs).every((n,i)=>positive(n)&&(!i||n>d.seqs[i-1]))))deny('invalid_intent')
  }
  if(Object.hasOwn(handoffFields,op)&&!['rotate','transfer'].includes(d.kind))deny('invalid_intent')
  if(op==='propose'&&(!uuid(d.expected_identity_id)||!positive(d.expected_identity_version)||!positive(d.expected_credential_version)||!hashId(d.expected_old_key_id)||d.expected_old_key_id===d.key_id))deny('invalid_intent')
  if(op==='consent'&&(!uuid(d.identity_id)||!positive(d.identity_version)||!positive(d.credential_version)||!hashId(d.new_key_id)||d.new_key_id===d.key_id||!uuid(d.subject_request_id)||d.request_id===d.subject_request_id||!hashId(d.subject_request_digest)||d.expected_request_version!==1||typeof d.expires_at!=='string'||!(Date.parse(d.expires_at)>Date.now())))deny('invalid_intent')
  if(seeded&&(op==='migration'||d.source_snapshot_id!==undefined))deny('fresh_enrollment_required')
  if(op==='migration'&&!hex(d.source_snapshot_id))deny('invalid_intent')
  if(['message','note','file','channel','activate'].includes(op)&&(!uuid(d.identity_id)||!positive(d.credential_version)))deny('invalid_intent')
  if(op==='create'&&((d.identity_id??null)!==null||(d.credential_version??0)!==0))deny('invalid_intent')
  if(d.identity_version!==undefined&&!positive(d.identity_version))deny('invalid_intent')
  if(d.scope_digest!==undefined&&!hashId(d.scope_digest))deny('invalid_intent')
  if(d.source_snapshot_id!==undefined&&!hex(d.source_snapshot_id))deny('invalid_intent')
  for(const k of ['action','channel_id','channel','key','file_name'])if(d[k]!==undefined&&!text(d[k]))deny('invalid_intent')
  if(d.role!==undefined&&!role(d.role))deny('invalid_intent')
  if(d.reply_to!=null&&!positive(d.reply_to))deny('invalid_intent')
  if(d.if_version!==undefined&&!count(d.if_version))deny('invalid_intent')
  if(d.source_version!==undefined&&!positive(d.source_version))deny('invalid_intent')
  if(op==='channel'){
    if(!positive(d.identity_version)||d.requested_scopes.length||!plain(d.change))deny('invalid_intent')
    const detail={action:d.action,channel_id:d.channel_id,change:d.change}
    try{if(!same(detail,channelIntent({action:d.action,channel_id:d.channel_id,...d.change})))deny('invalid_intent')}
    catch{deny('invalid_intent')}
  }
  if(op==='message'&&(!d.channel||!recipients(d.recipients)))deny('invalid_intent')
  if(op==='note'&&(!d.key||!['put','delete','restore'].includes(d.action)))deny('invalid_intent')
  if(op==='file'){
    if(!d.file_name||!count(d.size)||!hex(d.sha256))deny('invalid_intent')
    if(typeof d.audience==='string')d.audience={kind:d.audience,...(d.recipients!==undefined?{recipients:d.recipients}:{}),...(d.channel_id!==undefined?{channel_id:d.channel_id}:{})}
    else if(d.recipients!==undefined||d.channel_id!==undefined)deny('invalid_intent')
    if(!audience(d.audience))deny('invalid_intent')
  }else if(d.audience!==undefined||d.file_name!==undefined||d.sha256!==undefined||d.size!==undefined||(op!=='message'&&d.recipients!==undefined))deny('invalid_intent')
  return freeze(d)
}
function trustFields(m){
  const {origin,server_key_id,board_id,migration_id,migration_epoch,log_generation}=manifest(m)
  return {origin,server_key_id,board_id,migration_id,migration_epoch,log_generation}
}
export const isScopeGrant=grant=>issued.has(grant)&&grant.guard()

export function bindScope(ctx,exec,lifetime,readTrusted,bridge,business,localOperation){
  const {agent,callId,rootCallId,signal:caller}=exec
  const profile=ctx.profileContext?.dir,session=agent?.session,h=session?.header,id=agent?.id,cut=session?.inheritedEventCount
  if(!text(profile,4096)||!text(id)||!h||!text(callId)||callId!==rootCallId||
      !(lifetime instanceof AbortSignal)||!(caller instanceof AbortSignal))deny('ineligible')
  const seeded=h.isSeeded,created=h.createdAt
  const trusted=trustFields(readTrusted()), trustString=JSON.stringify(trusted)
  const scope=sha(JSON.stringify(['dsh-blackboard-v2',profile,id,created,seeded,cut,trusted.origin,trusted.server_key_id,trusted.board_id]))
  const invalid=new AbortController(),signal=AbortSignal.any([caller,lifetime,invalid.signal])
  function guard(){
    try {
      if(!signal.aborted&&ctx.profileContext.dir===profile&&ctx.agents.get(id)===agent&&agent.id===id&&agent.session===session&&
        session.id===id&&session.header===h&&h.id===id&&h.createdAt===created&&count(created)&&
        h.parentSession===undefined&&h.origin===undefined&&(h.delegationDepth===undefined||h.delegationDepth===0)&&
        session.inheritedEventCount===cut&&h.isSeeded===seeded&&count(session.seq)&&cut<=session.seq&&
        ((seeded===false&&cut===0)||(seeded===true&&positive(cut)))&&
        !ctx.workspaceRegistry.archivedSessionIds.includes(id)&&JSON.stringify(trustFields(readTrusted()))===trustString)return true
    }catch{ /* Any missing host evidence fails closed. */ }
    invalid.abort();return false
  }
  if(!guard())deny('ineligible')
  async function authorize(input){
    if(!guard()||pending.has(agent))deny()
    const display=project(input,seeded)
    // project() rejects unknown operations. Native business actions use the live
    // turn policy; low-level callers without it still need a browser receipt.
    const sensitive=['save','migration','succession','propose','consent'].includes(display.operation)||
      (display.operation==='activate'&&(display.succession||display.credential_version!==1))
    const checkBusiness=display.operation!=='message'&&!sensitive&&typeof business==='function'
    if(checkBusiness&&!business(display))deny('direct_request_required')
    // Ordinary handoff consent/proposal and non-succession rotations still need review.
    const localRequest=typeof localOperation==='function'&&(['save','migration','succession'].includes(display.operation)||
      (display.operation==='activate'&&display.succession===true))
    if(localRequest&&!localOperation(display))deny('invalid_intent')
    const review=display.operation!=='message'&&!checkBusiness&&!localRequest
    if(review&&typeof bridge?.confirm!=='function')deny()
    const ttl=display.operation==='consent'?Math.min(lifetimeMs,Date.parse(display.expires_at)-Date.now()):lifetimeMs
    if(ttl<=0)deny('expired')
    const deadline=performance.now()+ttl
    const intent=freeze({...trusted,...display,scope,seeded,sessionId:id,createdAt:created,inheritedEventCount:cut,callId,intent_id:randomUUID(),expiresAt:Date.now()+ttl})
    const close=new AbortController(),timer=AbortSignal.timeout(ttl)
    const request=AbortSignal.any([signal,close.signal,timer])
    let answer,consumed=false,closed=false,owned=false
    function finish(){
      if(closed)return
      closed=true;pending.delete(agent);close.abort()
      if(owned)try{answer.finish()}catch{}
    }
    function current(){
      if(!request.aborted&&performance.now()<deadline&&Date.now()<intent.expiresAt&&guard())return true
      finish();return false
    }
    // All writes remain single-use and tied to this call, even without a Web prompt.
    function issue(active,live){
      if(!live())deny()
      const grant=freezeGrant(intent,active,live,()=>{
        if(consumed||!live())return false
        consumed=true;return true
      },finish)
      issued.add(grant);return grant
    }
    pending.add(agent)
    request.addEventListener('abort',finish,{once:true})
    try{
      if(!review)return issue(request,()=>current()&&(!checkBusiness||business(display))&&(!localRequest||localOperation(display)))
      const interrupted=Promise.withResolvers()
      request.addEventListener('abort',()=>interrupted.resolve(null),{once:true})
      const decision=Promise.resolve(bridge.confirm(agent,callId,intent,request,current))
      answer=await Promise.race([decision,interrupted.promise])
      if(!answer||usedAnswers.has(answer)||answer.intent_id!==intent.intent_id||!(answer.signal instanceof AbortSignal)||
        typeof answer.guard!=='function'||typeof answer.finish!=='function')deny()
      owned=true;usedAnswers.add(answer)
      const active=AbortSignal.any([request,answer.signal])
      active.addEventListener('abort',finish,{once:true})
      const live=()=>{
        try{if(!active.aborted&&current()&&answer.guard()===true&&!active.aborted)return true}catch{}
        finish();return false
      }
      return issue(active,live)
    }catch{finish();deny()}
  }
  const binding=Object.freeze({scope,seeded,guard,signal,authorize})
  bindings.set(binding,Object.freeze({profile,sessionId:id,createdAt:created,inheritedEventCount:cut,agent,session,seeded,scope,...trusted}))
  return binding
}
// Keep signal mutable for the Host's cancellation machinery. The intent is deeply frozen.
function freezeGrant(intent,signal,guard,consume,finish){return Object.freeze({...intent,signal,guard,consume,finish})}

// A host-only, bounded delegation. The original scoped grant is consumed once.
// Only a single direct message can be derived; all other writes still use authorize().
export function delegateMessages(grant,host,limit){
  if(!isScopeGrant(grant)||grant.operation!=='permit'||!host.guard()||!grant.consume()||!grant.guard())deny()
  const {scope,identity_id,key_id,credential_version,identity_version,channel,recipients,max_messages}=grant
  const bound=scopeInfo(host)
  if(scope!==host.scope||!bound)deny()
  const trust=Object.fromEntries(['origin','server_key_id','board_id','migration_id','migration_epoch','log_generation'].map(k=>[k,bound[k]]))
  const allowed=new Set(recipients),sent=[],replies=new Set()
  let used=0
  return Object.freeze({remaining:()=>max_messages-used,derive(caller,details){
    const now=scopeInfo(caller),d=project(details,now?.seeded)
    if(!now||now.agent!==bound.agent||now.session!==bound.session||caller.scope!==scope||d.operation!=='message'||
       d.channel!==channel||d.identity_id!==identity_id||d.key_id!==key_id||d.credential_version!==credential_version||
       d.identity_version!==identity_version||d.recipients.length!==1||!allowed.has(d.recipients[0]))deny('permit_mismatch')
    const stop=new AbortController(),signal=AbortSignal.any([stop.signal,caller.signal,host.signal])
    const live=()=>!signal.aborted&&host.guard()&&caller.guard()&&limit()
    let usedOnce=false
    function consume(){
      if(usedOnce||!live())return false
      const time=performance.now()
      while(sent.length&&time-sent[0]>=60000)sent.shift()
      if(used>=max_messages)deny('quota_exhausted')
      if(sent.length>=3)deny('send_rate_limited')
      if(d.reply_to!=null&&replies.has(d.reply_to))deny('duplicate_reply')
      if(d.reply_to!=null)replies.add(d.reply_to)
      sent.push(time);used++;usedOnce=true;return true
    }
    const child=freezeGrant({...trust,...d,scope},signal,live,consume,()=>stop.abort())
    issued.add(child);return child
  }})
}
