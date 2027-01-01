import {checkedPage,recheckEvent} from './events.mjs'
import {isUpload,maxFile} from './upload.mjs'
// Isolated host-side adapter. No caller-chosen URL, session, key selector or retry.
import {lifecycleAction,assertPendingApplication,validateChannel,channelIntent,managed,channelResult,channelReceipt,managementDenials,resolveTargets,targetLabel} from './channel-contract.mjs'
import {verify,sign,randomUUID} from 'node:crypto'
import {isDeepStrictEqual as same} from 'node:util'
import {join} from 'node:path'
import {lstatSync,realpathSync,writeFileSync,readFileSync} from 'node:fs'
import {manifest,publicKey,exchange,token,uuid,positive,sha,check,decode,prepare,rebuild,parseBytes,routes} from './wire.mjs'
import {inspectHealth} from './client.mjs'
import {fileFrame,verifyFileEntity} from './files.mjs'
import {isScopeGrant} from './scope.mjs'
import {activeBinding} from './activation.mjs'
import {historyKeyId,historyProof} from './history.mjs'
import {assertHistoryManifest} from './cutover.mjs'
const label=v=>typeof v==='string'&&/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(v)
const key=v=>typeof v==='string'&&v.length>0&&v.isWellFormed()&&!v.includes('\0')
const nat=v=>Number.isSafeInteger(v)&&v>=0
const fileId=v=>typeof v==='string'&&/^[0-9a-f]{32}$/.test(v)
const shape=(x,required,optional=[])=>check(x&&Object.getPrototypeOf(x)===Object.prototype&&required.every(k=>Object.hasOwn(x,k))&&Object.keys(x).every(k=>required.includes(k)||optional.includes(k)),'invalid_arguments')
const validRole=r=>['admin','member','viewer'].includes(r)
const validMembership=c=>label(c.channel_id)&&['active','pending','none','removed','left'].includes(c.state)&&(c.state==='active'?validRole(c.role):c.role===null)
const cap={message:'signed_messages',get:'signed_messages',read:'signed_messages',note:'signed_notes',history:'signed_notes',noteGet:'signed_notes',list:'signed_notes',channel:'channel_management',channels:'channel_management',file:'files',info:'files',fileList:'files',download:'files',operation:'operation_status'}
cap.search='search'
cap.inboxRead=cap.inboxGet='channel_inbox'
export function checkNoteNamespace(key,enabled){
  check(key.startsWith('@'),'channel_required')
  check(enabled===true,'unsupported')
  check(/^@[A-Za-z0-9][A-Za-z0-9._-]{0,63}\/.+$/su.test(key),'invalid_arguments')
}
const channelErrors=new Map([['409:CHANNEL_ARCHIVED','channel_archived'],['403:CHANNEL_REQUIRED','channel_required'],['403:CHANNEL_WRITE_DENIED','channel_write_denied'],['404:CHANNEL_NOT_FOUND','channel_not_found'],['403:CHANNEL_ACCESS_DENIED','channel_access_denied']])
const mutations=new Set(['message','note','channel','file'])
const ceilings=Object.freeze({file_bytes:maxFile,identity_bytes:2**30,total_bytes:5*2**30})
const legacyLimits=Object.freeze({...ceilings,file_bytes:100*2**20})
export function checkedLimits(m,h){
  const limits=h.file_limits===undefined?legacyLimits:h.file_limits
  check(limits&&typeof limits==='object'&&!Array.isArray(limits)&&Object.keys(limits).length===3&&
    Object.keys(ceilings).every(k=>Object.hasOwn(limits,k)&&positive(limits[k])&&limits[k]<=ceilings[k])&&
    limits.file_bytes<=limits.identity_bytes&&limits.identity_bytes<=limits.total_bytes&&
    (m.file_limits===undefined||same(m.file_limits,limits)),'file_limits_mismatch')
  return Object.freeze({...limits})
}
// Input must have passed verifyResponse, including all eight operation echo fields.
export function fileRejection(status,code){
  return status===413&&['FILE_TOO_LARGE','FILE_QUOTA_EXCEEDED'].includes(code)
}
export function checkReadProjection(m,s,x,msg){
  check(msg&&typeof msg==='object'&&uuid(msg.identity_id)&&msg.proof?.migration_id===m.migration_id&&
    msg.proof.migration_epoch===m.migration_epoch,'historical_only')
  check(Array.isArray(msg.recipients)&&(!x.from||x.from===msg.identity_id)&&(!x.only_direct||msg.recipients.includes(s.identity_id))&&
    (!x.mine||!msg.recipients.length||msg.recipients.includes(s.identity_id)),'filter_mismatch')
}
function argumentsFor(kind,x,allowNames=false){
  const page=()=>check(positive(x.limit)&&x.limit<=100)
  switch(kind){
    case 'message':shape(x,['channel','body','recipients','reply_to']);check(label(x.channel)&&key(x.body)&&Array.isArray(x.recipients)&&x.recipients.length<=64&&x.recipients.every(allowNames?targetLabel:uuid)&&new Set(x.recipients).size===x.recipients.length&&(x.reply_to===null||positive(x.reply_to)),'invalid_arguments');break
    case 'read':shape(x,['since','limit'],['mine','others','channel','reply_to','from','only_direct','wait']);page();check(nat(x.since)&&(!('channel'in x)||label(x.channel))&&(!('reply_to'in x)||positive(x.reply_to))&&['mine','others','only_direct'].every(k=>!(k in x)||typeof x[k]==='boolean')&&(!x.only_direct||x.mine===true)&&(!('from'in x)||uuid(x.from))&&(!('wait'in x)||nat(x.wait)&&x.wait<=45),'invalid_arguments');break
    case 'search':shape(x,['q','type','limit'],x.type==='message'?['cursor','channel']:['cursor','channel','prefix']);page();check(['message','note'].includes(x.type)&&key(x.q)&&x.q.trim().length>0&&x.q.length<=256&&(!('channel'in x)||label(x.channel))&&(!('prefix'in x)||typeof x.prefix==='string'&&Buffer.byteLength(x.prefix)<=1024)&&(!('cursor'in x)||key(x.cursor)&&x.cursor.length<=16384),'invalid_arguments');break
    case 'get':shape(x,['seq']);check(positive(x.seq));break
    case 'note':shape(x,['operation','key','if_version',...(x.operation==='delete'?[]:['value']),...(x.operation==='restore'?['source_version']:[])]);check(key(x.key)&&nat(x.if_version)&&['put','delete','restore'].includes(x.operation)&&(x.operation!=='restore'||positive(x.source_version)));break
    case 'noteGet':shape(x,['key'],['version']);check(key(x.key)&&(!('version'in x)||positive(x.version)));break
    case 'history':shape(x,['key']);check(key(x.key));break
    case 'list':shape(x,['limit'],['prefix','after','channel']);page();check((!('channel'in x)||label(x.channel))&&['prefix','after'].every(k=>!(k in x)||typeof x[k]==='string'));break
    case 'channel':validateChannel(x);break
    case 'channels':validateChannel(x,true);break
    case 'info': case 'download':shape(x,['id']);check(fileId(x.id));break
    case 'fileList':shape(x,['since','limit'],['channel_id']);page();check(nat(x.since)&&(!('channel_id'in x)||label(x.channel_id)));break
    case 'file':shape(x,['name','audience']);check(key(x.name)&&x.name.trim()&&Buffer.byteLength(x.name)<=255&&!['.','..'].includes(x.name)&&!/[\/\\\p{Cc}\p{Cf}]/u.test(x.name));break
    default:throw Error('unsupported')
  }
  check(same(x,parseBytes(Buffer.from(JSON.stringify(x)))),'lossy_json')
}
export function checkProof(m,kind,item,entry){
  const p=item.proof,subject={identity_id:item.identity_id,key_id:item.key_id,credential_version:item.credential_version}
  check(['message','note','file'].includes(kind)&&p&&typeof p.body_base64url==='string'&&p.body_base64url.length<=349526,'missing_proof')
  for(const k of ['origin','board_id','migration_id','migration_epoch'])check(p[k]===m[k],'proof_batch_changed')
  for(const k of Object.keys(subject))check(entry[k]===subject[k],'author_changed')
  check(entry.credential_status==='active'&&positive(entry.effective_auth_seq)&&entry.end_auth_seq===null,'inactive_author')
  decode(p.nonce,16);check(typeof p.time==='string'&&/^\d{13}$/.test(p.time))
  const raw=Buffer.from(p.body_base64url,'base64url');check(raw.length<=262144&&raw.toString('base64url')===p.body_base64url)
  const b=parseBytes(raw),{request_id,...fields}=b;check(uuid(request_id))
  const {proof,identity_id,key_id,credential_version,...rest}=item
  if(kind==='file'){
    shape(rest,['id','seq','owner','uploaded_at','meta']);check(fileId(rest.id)&&positive(rest.seq)&&same(b,rest.meta)&&nat(b.size)&&/^[a-f0-9]{64}$/.test(b.sha256))
    shape(b,['request_id','name','size','sha256','audience'])
  } else {
    argumentsFor(kind,fields)
    const {seq,ts,version,deleted,...projected}=rest
    check(same(b,projected)&&typeof ts==='string'&&(kind==='message'?positive(seq)&&version===undefined&&deleted===undefined:positive(version)&&seq===undefined&&deleted===(b.operation==='delete')),'projection_mismatch')
  }
  const base=JSON.stringify([`bb-${kind}-v2`,m.origin,m.board_id,m.migration_id,m.migration_epoch,identity_id,key_id,credential_version,request_id,p.time,p.nonce,'POST',routes[kind],sha(raw)])
  check(verify(null,Buffer.from(base),publicKey(entry.public_key,key_id),decode(p.signature,64)),'invalid_author_proof')
  return {record:item,verified:true,untrusted:true}
}
// Only instantiated for a verified inbox poll response, never from arbitrary error text.
export class InboxWaitLimit extends Error {constructor(){super('wait_limit')}}
export function onlineClient({trusted,binding,local,privateKey,dir,onInboxStage}){
  const m=assertHistoryManifest(manifest(trusted)),s=Object.freeze({...local}),scope=binding.scope
  check(activeBinding(local)&&s.scope===scope&&s.approved===true&&uuid(s.identity_id)&&positive(s.credential_version)&&positive(s.identity_version)&&positive(s.auth_seq)&&label(s.name),'local_confirmation_required')
  for(const k of ['origin','server_key_id','migration_id','migration_epoch','board_id','log_generation'])check(s[k]===m[k],'migration_required')
  const pub=publicKey(s.public_key,s.key_id)
  check(realpathSync(dir)===dir&&lstatSync(dir).isDirectory()&&(lstatSync(dir).mode&0o077)===0)
  const live=()=>check(binding.guard()&&!binding.signal.aborted,'session_changed')
  let floor=m.latest??0,audit=m.auth_seq??0,blocked=false,version=s.identity_version,issued=0,accepted=0
  let inboxFloor=0
  async function preflight(kind,long=false){
    onInboxStage?.('health')
    live();check(!blocked,'revoked')
    const order=++issued
    const {status,value}=await exchange(m,{method:'GET',headers:{'bb-challenge':token()},target:'/health',body:Buffer.alloc(0)},binding.signal);live()
    check(order>accepted,'stale_health');accepted=order
    check(status===200,'health_unavailable');const mode=inspectHealth(m,value,floor)
    check(nat(value.auth_seq)&&value.auth_seq>=audit,'audit_rollback');floor=value.latest;audit=value.auth_seq
    check(mode==='ready','frozen');if(long)check(value.capabilities.long_poll===true,'unsupported')
    check(value.capabilities[cap[kind]]===true,'unsupported')
    if(['channel_management','files'].includes(cap[kind]))check(value.capabilities.operation_status===true,'unsupported')
    if(!['channels','channel','operation'].includes(kind))check(value.capabilities.channel_membership_required===true,'membership_policy_required')
    if(kind==='inboxRead'||kind==='inboxGet'){
      check(value.capabilities.signed_messages===true,'unsupported')
      check(nat(value.inbox_latest)&&value.inbox_latest>=inboxFloor,'inbox_rollback')
      inboxFloor=value.inbox_latest
    }
    const limits=kind==='file'?checkedLimits(m,value):undefined
    onInboxStage?.('identity')
    const me=await send(prepare(m,s.key_id,'current',{},s));live();check(order===accepted,'stale_health')
    check(me.status===200&&me.value.name===s.name&&me.value.public_key===s.public_key&&me.value.credential_status==='active'&&positive(me.value.identity_version)&&me.value.identity_version>=version&&positive(me.value.auth_seq)&&me.value.auth_seq>=s.auth_seq,'current_mismatch')
    version=me.value.identity_version
    return {...me.value,file_limits:limits,privateChannels:value.capabilities.private_channels===true,management:value.capabilities.channel_management===true,inbox:value.capabilities.channel_inbox===true,lifecycle:value.capabilities.channel_lifecycle===true,decisionCas:value.capabilities.channel_decision_cas===true,inviteByName:value.capabilities.channel_invite_by_name===true}
  }
  async function send(q,extra,grant){
    live();if(grant)check(grant.guard(),'owner_proof_unavailable')
    const signature=base=>{const sig=sign(null,Buffer.from(base),privateKey);check(verify(null,Buffer.from(base),pub,sig),'key_mismatch');return sig.toString('base64url')}
    q.headers['x-bb-signature']=signature(q.base)
    if(q.proof)q.headers['x-bb-author-signature']=signature(q.proof)
    const res=await exchange(m,q,grant?.signal??binding.signal,extra);live()
    if(res.status===403&&res.value?.code==='CREDENTIAL_INACTIVE'){blocked=true;throw Error('revoked')}
    if([routes.read,routes.inboxRead,routes.inboxGet].includes(q.target)){
      if(res.status===503&&res.value?.code==='BOARD_FROZEN')throw Error('frozen')
      if(res.status===409&&res.value?.code==='CURSOR_ROLLBACK')throw Error('cursor_rollback')
      if(res.status===429&&res.value?.code==='TOO_MANY_WAITERS'){
        if(q.target===routes.inboxRead)throw new InboxWaitLimit()
        throw Error('wait_limit')
      }
    }
    return res
  }
  // Membership is a verified snapshot. The server rechecks it in the write transaction.
  async function messageTargets(x,me){
    const own=me.scopes.find(c=>c.channel_id===x.channel)
    check(own,'membership_required');check(['member','admin'].includes(own.role),'channel_write_denied')
    const info=await fetchRecords('channels',{action:'info',channel_id:x.channel})
    check(info.lifecycle!=='archived','channel_archived')
    check(info.state==='active'&&info.role===own.role,'membership_required')
    check(info.posting!=='admins'||own.role==='admin','channel_write_denied')
    if(!x.recipients.length)return []
    const roster=await fetchRecords('channels',{action:'members',channel_id:x.channel})
    return resolveTargets(roster,x.recipients).map(entry=>
      [entry.identity_id,entry.key_id,entry.credential_version,info.lifecycle_version])
  }
  async function verifyRecord(kind,item,archive){
    let priorOwner=false
    if(kind==='file'&&Object.hasOwn(item,'inherited_access')){
      const {inherited_access:access,...original}=item
      shape(access,['identity_id','credential_version'])
      check(s.succession===true&&s.inherit_files===true&&access.identity_id===s.identity_id&&
        access.credential_version===s.credential_version&&s.credential_version>1,'invalid_file')
      const audience=original.meta?.audience
      priorOwner=original.identity_id===s.identity_id&&positive(original.credential_version)&&original.credential_version<s.credential_version
      check(audience?.kind==='personal'&&priorOwner,'invalid_file')
      item=original
    }
    if(kind==='file')check((item.audience_projection??item.meta?.audience)?.kind!=='direct','read_denied')
    const id=historyKeyId(kind,item)
    let entry=null
    if(id!==null){
      const {status,value}=await exchange(m,{method:'GET',headers:{'bb-challenge':token()},target:'/v2/keys/'+id,body:Buffer.alloc(0)},binding.signal)
      live();check(status===200,'unknown_author');entry=value
    }
    const author=historyProof(m,kind,item,entry)
    if(archive)return {record:item,author,verified:false,historyOnly:true,untrusted:true}
    check(author.protocol_version===2&&author.signature_valid&&item.proof.migration_id===m.migration_id,'historical_only')
    if(priorOwner){
      check(author.credential_status==='retired'&&entry.name===s.name&&entry.key_id!==s.key_id&&positive(entry.end_auth_seq)&&
        (item.credential_version!==s.predecessor_credential_version||entry.key_id===s.predecessor_key_id),'invalid_file')
      return {record:item,author,verified:true,untrusted:true,inherited:true}
    }
    check(author.credential_status==='active','historical_only')
    return checkProof(m,kind,item,entry)
  }
  async function fetchRecords(kind,input={},archive=false,onChunk){
    if(archive)check(['get','noteGet','list','history','info','fileList','download'].includes(kind),'history_not_deliverable')
    const x=structuredClone(input);check(!mutations.has(kind));argumentsFor(kind,x);const me=await preflight(kind,kind==='read'&&x.wait>0)
    if(managed(kind,x))check(me.management,'unsupported')
    if(kind==='channels'&&x.action==='pending'&&me.inbox)x.include_application_id=true
    const member=id=>check(label(id)&&me.scopes.some(c=>c.channel_id===id),'membership_required')
    const prefixMatches=k=>!x.prefix||k.startsWith(x.prefix)||!!x.channel&&[x.channel+'/','@'+x.channel+'/'].some(p=>k.startsWith(p+x.prefix))
    const proof=async(type,item,channel)=>{
      if(type==='message')member(item.channel)
      if(type==='note'){member(channel);check(!x.channel||x.channel===channel,'read_denied')}
      if(type==='file'){
        const a=item.audience_projection??item.meta?.audience
        if(a?.kind==='channel')member(a.channel_id)
        else check(a?.kind==='personal'&&item.identity_id===s.identity_id,'read_denied')
      }
      const checked=await verifyRecord(type,item,archive)
      return type==='note'?{...checked,channel_id:channel}:checked
    }
    let meta
    if(kind==='download'){
      meta=(await fetchRecords('info',x,archive)).record.meta;check(meta.size<=(onChunk?ceilings.file_bytes:16777216),'file_too_large')
    }
    const {status,value:v,bytes,size,sha256}=await send(prepare(m,s.key_id,kind,x,s),{download:meta&&{...meta,onChunk}})
    if(status!==200)throw Error(channelErrors.get(`${status}:${v?.code}`)??'read_denied')
    switch(kind){
      case 'search':{
        check(Array.isArray(v.results)&&v.results.length<=x.limit&&typeof v.has_more==='boolean'&&(v.has_more?key(v.cursor)&&v.cursor.length<=16384&&v.cursor!==x.cursor:v.cursor===null),'search_cursor_mismatch')
        for(const hit of v.results){
          shape(hit,hit.type==='message'?['type','seq','snippet']:['type','key','version','snippet'])
          check(hit.type===x.type&&typeof hit.snippet==='string'&&hit.snippet.length<=320&&(hit.type==='message'?positive(hit.seq):key(hit.key)&&prefixMatches(hit.key)&&positive(hit.version)),'invalid_search_projection')
        }
        return {results:v.results,has_more:v.has_more,cursor:v.cursor,untrusted:true,authorVerified:false}
      }
      case 'get':check(v.message.seq===x.seq);return proof('message',v.message)
      case 'read':{
        check(nat(v.latest)&&v.latest>=floor&&nat(v.next)&&v.next>=x.since&&v.next<=v.latest&&v.has_more===(v.next<v.latest)&&(!v.has_more||v.next>x.since)&&Array.isArray(v.messages)&&v.messages.length<=x.limit,'cursor_mismatch')
        let last=x.since;const messages=[]
        for(const msg of v.messages){
          checkReadProjection(m,s,x,msg)
          check(msg.seq>last&&msg.seq<=v.next&&(!x.channel||msg.channel===x.channel)&&(!x.reply_to||msg.reply_to===x.reply_to)&&(!x.others||msg.identity_id!==s.identity_id))
          messages.push(await proof('message',msg));last=msg.seq
        }
        floor=Math.max(floor,v.latest);return {messages,next:v.next,has_more:v.has_more,latest:v.latest}
      }
      case 'noteGet':check(v.note.key===x.key&&(!x.version||v.note.version===x.version));return proof('note',v.note,v.channel_id)
      case 'history':case 'list':case 'fileList':{
        const records=kind==='history'?v.versions:kind==='list'?v.notes:v.files
        check(Array.isArray(records)&&records.length<=(x.limit??100));const items=[]
        if(kind==='list')check(Array.isArray(v.channel_ids)&&v.channel_ids.length===records.length,'read_denied')
        if(kind==='history')member(v.channel_id)
        for(const r of records){
          if(kind==='history')check(r.key===x.key)
          if(kind==='list')check(!r.deleted&&prefixMatches(r.key))
          if(kind==='fileList')check(r.seq>x.since&&r.seq<=v.next&&(!x.channel_id||(r.audience_projection??r.meta.audience)?.channel_id===x.channel_id))
          items.push(await proof(kind==='fileList'?'file':'note',r,kind==='list'?v.channel_ids[items.length]:v.channel_id))
        }
        if(kind==='history')return {items,channel_id:v.channel_id,current_version:v.current_version}
        check(typeof v.has_more==='boolean'&&v.next===(kind==='fileList'?records.at(-1)?.seq??x.since:records.at(-1)?.key??x.after??''))
        return {items,next:v.next,has_more:v.has_more}
      }
      case 'info':check(v.entry.id===x.id);return proof('file',v.entry)
      case 'download':
        if(onChunk)return {size,sha256,untrusted:true}
        verifyFileEntity(meta,bytes);return {bytes,untrusted:true}
      case 'channels':return channelResult(x,v,validMembership)
    }
  }
  const read=(kind,input,onChunk)=>fetchRecords(kind,input,false,onChunk)
  const history=(kind,input)=>fetchRecords(kind,input,true)
  const file=id=>join(dir,sha(JSON.stringify(['v2-op',scope,m.migration_id,s.identity_id,s.key_id,id]))+'.json')
  const receipt=(kind,status,r,x)=>{
    if(kind==='message'&&status===201&&positive(r.seq))return {seq:r.seq}
    if(kind==='note'&&status===200&&positive(r.version))return {version:r.version}
    if(kind==='file'&&status===201&&fileId(r.id))return {id:r.id}
    if(kind==='channel')return channelReceipt(x,r,status,validMembership)
    throw Error('bad_receipt')
  }
  async function write(kind,input,bytes,permit,recheckDecision){
    check(mutations.has(kind));const x=structuredClone(input);argumentsFor(kind,x,kind==='message')
    // Bind displayed defaults to the signed bytes rather than relying on future server defaults.
    const changing=kind==='channel'&&lifecycleAction(x.action)
    const inspectLifecycle=async()=>{
      const c=await fetchRecords('channels',{action:'info',channel_id:x.channel_id})
      check(c.state==='active'&&c.role==='admin','channel_access_denied')
      check(c.lifecycle===(x.action==='archive'?'active':'archived'),'stale_version')
      return c.lifecycle_version
    }
    if(kind==='channel'&&!changing){
      if(x.action==='update'&&x.mode!==undefined){
        const info=await fetchRecords('channels',{action:'info',channel_id:x.channel_id})
        check(x.mode===(info.visibility==='public'?'open':'approval'),'invalid_arguments')
      }
      Object.assign(x,channelIntent(x).change)
    }
    const blob=kind==='file'?(isUpload(bytes)?bytes:Buffer.from(bytes)):undefined
    if(blob)check(blob.length<=maxFile,'file_too_large')
    if(kind==='note'&&x.operation==='restore'){
      const source=await read('noteGet',{key:x.key,version:x.source_version});check(!source.record.deleted&&same(source.record.value,x.value),'restore_mismatch')
    }
    const me=await preflight(kind),id=randomUUID()
    const namedInvite=kind==='channel'&&x.action==='invite'&&Object.hasOwn(x,'identity_name')
    if(namedInvite)check(me.inviteByName,'unsupported')
    if(managed(kind,x))check(me.management,'unsupported')
    if(changing){
      check(me.lifecycle,'unsupported')
      check(!Object.hasOwn(x,'expected_lifecycle_version'),'invalid_arguments')
      x.expected_lifecycle_version=await inspectLifecycle()
    }
    let noteChannel
    if(kind==='note'){
      if(x.if_version===0&&x.operation==='put'){
        checkNoteNamespace(x.key,me.privateChannels)
        noteChannel=x.key.slice(1,x.key.indexOf('/'))
      }else{
        const prior=await history('history',{key:x.key})
        noteChannel=prior.channel_id
        if(x.key.startsWith('@'))check(x.key.startsWith('@'+noteChannel+'/'),'channel_access_denied')
      }
    }
    if(blob)check(blob.length<=me.file_limits.file_bytes,'file_too_large')
    if(kind==='file'&&x.audience?.kind==='channel')check(me.scopes.some(c=>c.channel_id===x.audience.channel_id&&['member','admin'].includes(c.role)),'channel_write_denied')
    if(kind==='file')check(['personal','channel'].includes(x.audience?.kind),'channel_required')
    if(kind==='note')check(me.scopes.some(c=>c.channel_id===noteChannel&&['member','admin'].includes(c.role)),'channel_write_denied')
    const decision=kind==='channel'&&['approve','reject'].includes(x.action)
    const checkPending=async()=>assertPendingApplication(x,await read('channels',{action:'pending',channel_id:x.channel_id}))
    let decisionFields={}
    const decisionVersion=async()=>{
      const channel=await read('channels',{action:'info',channel_id:x.channel_id})
      check(channel.state==='active'&&channel.role==='admin','channel_access_denied')
      check(channel.lifecycle==='active','channel_archived')
      return channel.lifecycle_version
    }
    if(decision){
      check(me.inbox&&(!recheckDecision||me.decisionCas),'unsupported');await checkPending()
      if(me.decisionCas)decisionFields={expected_lifecycle_version:await decisionVersion(),expected_actor_version:me.identity_version}
    }
    const selection=kind==='message'?{channel:x.channel,recipients:x.recipients}:null
    const targets=selection?await messageTargets(selection,me):null
    if(targets){
      x.recipients=targets.map(([id])=>id)
      argumentsFor('message',x) // Only canonical UUIDs may be signed or journaled.
    }
    const frame=blob?fileFrame({...x,request_id:id},blob):null
    const q=prepare(m,s.key_id,kind,frame?parseBytes(frame.body):decision?{...x,...decisionFields}:x,s,id)
    if(frame){check(frame.body.equals(q.body));Object.assign(q.headers,frame.headers)}
    const subject={request_id:id,request_digest:q.echo.request_digest}
    const display=kind==='channel'?channelIntent(x):kind==='file'?{file_name:x.name,audience:x.audience,size:blob.length,sha256:parseBytes(frame.body).sha256}:kind==='message'?{channel:x.channel,recipients:x.recipients,reply_to:x.reply_to}:kind==='note'?{channel_id:noteChannel,key:x.key,action:x.operation,if_version:x.if_version,...(x.source_version?{source_version:x.source_version}:{})}:x
    const details={operation:kind,...subject,name:s.name,key_id:s.key_id,identity_id:s.identity_id,credential_version:s.credential_version,identity_version:me.identity_version,requested_scopes:[],...display}
    if(permit)check(kind==='message'&&targets.length===1,'permit_mismatch')
    if(permit&&x.reply_to!==null){
      const parent=await read('get',{seq:x.reply_to})
      check(parent.verified===true&&parent.record.channel===x.channel&&parent.record.identity_id===x.recipients[0]&&parent.record.recipients.includes(s.identity_id),'permit_mismatch')
    }
    const grant=permit?permit(details,targets[0],me.auth_seq):await binding.authorize(details)
    try{
      live();check(isScopeGrant(grant)&&grant.scope===scope&&grant.request_id===id&&grant.request_digest===subject.request_digest&&grant.operation===kind&&grant.key_id===s.key_id&&grant.identity_id===s.identity_id,'owner_proof_unavailable')
      for(const k of ['origin','server_key_id','board_id','migration_id','migration_epoch','log_generation'])check(grant[k]===m[k],'migration_required')
      const rechecked=await preflight(kind);check(same(me.scopes,rechecked.scopes)&&me.auth_seq===rechecked.auth_seq&&me.identity_version===rechecked.identity_version,'authorization_changed')
      if(managed(kind,x))check(rechecked.management,'changed_snapshot')
      if(namedInvite)check(rechecked.inviteByName,'changed_snapshot')
      check(me.privateChannels===rechecked.privateChannels,'changed_snapshot')
      if(blob)check(same(me.file_limits,rechecked.file_limits),'file_limits_mismatch')
      if(changing)check(rechecked.lifecycle&&await inspectLifecycle()===x.expected_lifecycle_version,'stale_version')
      if(decision){
        check(rechecked.inbox&&me.decisionCas===rechecked.decisionCas,'changed_snapshot');await checkPending()
        if(me.decisionCas)check(await decisionVersion()===decisionFields.expected_lifecycle_version,'stale_version')
        if(recheckDecision)await recheckDecision()
      }
      if(targets)check(same(targets,await messageTargets(selection,rechecked)),'authorization_changed')
      check(grant.consume()&&grant.guard(),'owner_proof_unavailable')
      writeFileSync(file(id),JSON.stringify({...subject,kind,body:q.body.toString('base64url')}),{flag:'wx',mode:0o600,flush:true})
      try{
        const {status,value:v}=await send(q,{blob},grant);check(grant.guard())
        if(status===503&&v.code==='BOARD_FROZEN')return {state:'frozen',...subject}
        if(kind==='file'&&fileRejection(status,v.code))return {state:'rejected',code:v.code,...subject}
        if((kind==='channel'&&managementDenials.has(`${status}:${v.code}`))||channelErrors.has(`${status}:${v.code}`)||(kind==='note'&&status===409&&v.code==='NOTE_SCOPE_CONFLICT')||
          ['409:STALE_VERSION','409:IDEMPOTENCY_CONFLICT','403:SCOPE_DENIED','409:RECIPIENT_UNAVAILABLE'].includes(`${status}:${v.code}`))return {state:'rejected',code:v.code,...subject}
        if(kind==='channel')check(v.channel_id===x.channel_id)
        if(kind==='message'&&status===201&&positive(v.seq))floor=Math.max(floor,v.seq)
        return {state:'committed',...subject,...receipt(kind,status,v,x)}
      }catch(e){return {state:e.message==='revoked'?'revoked':'outcome_unknown',...subject}}
    }finally{grant?.finish()}
  }
  async function lookup(id){
    check(uuid(id));live();const old=parseBytes(readFileSync(file(id)));check(old.request_id===id&&mutations.has(old.kind))
    const b=Buffer.from(old.body,'base64url'),raw=parseBytes(b);check(raw.request_id===id)
    const q=prepare(m,s.key_id,old.kind,raw,s,id);check(b.equals(q.body)&&q.echo.request_digest===old.request_digest,'journal_mismatch')
    await preflight('operation');const fields={subject_request_id:id,subject_request_digest:old.request_digest}
    const {status,value:v}=await send(prepare(m,s.key_id,'operation',fields,s))
    if(status===404)return {state:'outcome_unknown'}
    check(status===200&&v.state==='committed'&&v.subject_request_id===id&&v.subject_request_digest===old.request_digest,'lookup_mismatch')
    if(old.kind==='channel')check(v.result.channel_id===raw.channel_id)
    return {state:'committed',...receipt(old.kind,v.status,v.result,raw)}
  }
  async function precheck(channel){const me=await preflight('read',true);live();if(channel!==undefined)check(me.scopes.some(c=>c.channel_id===channel),'membership_required');return {latest:floor,auth_seq:audit,identity_version:me.identity_version}}
  async function predecessor(){
    live();check(s.succession===true&&s.predecessor_credential_version+1===s.credential_version,'manual_review')
    decode(s.predecessor_key_id,32)
    const {status,value}=await exchange(m,{method:'GET',headers:{'bb-challenge':token()},target:'/v2/keys/'+s.predecessor_key_id,body:Buffer.alloc(0)},binding.signal)
    live();check(status===200&&value.credential_status==='retired'&&positive(value.end_auth_seq)&&value.end_auth_seq<=s.auth_seq,'manual_review')
    return value
  }
  async function inboxLatest(){await preflight('inboxRead');return inboxFloor}
  async function inboxPage(since,wait=30){
    check(nat(since)&&nat(wait)&&wait<=45,'invalid_arguments')
    await preflight('inboxRead',wait>0)
    onInboxStage?.('poll')
    check(since<=inboxFloor,'inbox_rollback')
    const {status,value}=await send(prepare(m,s.key_id,'inboxRead',{since,limit:8,wait},s))
    check(status===200,'inbox_read_failed')
    onInboxStage?.('page')
    const page=checkedPage(value,s.identity_id,since,inboxFloor)
    inboxFloor=page.latest;return page
  }
  async function inboxItem(ref){
    check(positive(ref.seq),'invalid_arguments')
    await preflight('inboxGet')
    onInboxStage?.('event')
    check(inboxFloor>=ref.seq,'inbox_rollback')
    const {status,value}=await send(prepare(m,s.key_id,'inboxGet',{seq:ref.seq},s))
    return recheckEvent({status,value},ref,s.identity_id,seq=>{
      onInboxStage?.('message');return read('get',{seq})
    })
  }
  async function permitSnapshot(channel,recipients){
    const me=await preflight('message')
    const targets=await messageTargets({channel,recipients},me)
    return {identity_version:me.identity_version,auth_seq:me.auth_seq,targets}
  }
  async function currentIdentity(){
    const now=await preflight('channels')
    check(now.identity_id===s.identity_id&&now.credential_version===s.credential_version&&now.key_id===s.key_id&&
      Array.isArray(now.scopes)&&now.scopes.every(r=>label(r.channel_id)&&validRole(r.role))&&
      new Set(now.scopes.map(r=>r.channel_id)).size===now.scopes.length,'current_mismatch')
    // wire.verifyResponse already checked the echo for this particular request.
    // Two independent current reads must compare the identity, not their RPC IDs.
    const {request_id,request_digest,...identity}=now
    return {...identity,state:'local_confirmation_required',write_state:'ready'}
  }
  return Object.freeze({read,history,write,lookup,inboxLatest,inboxPage,inboxItem,precheck,predecessor,currentIdentity,permitSnapshot,acceptsManifest:value=>value===trusted})
}
