// Called after the ordinary v2 response signature, challenge and request echo checks.
// Event sequence numbers are NOT message sequence numbers or legacy subscription cursors.
import {check,sha,uuid,decode,positive} from './wire.mjs'
const types={message:['message_seq'],join_request:['application_id','identity_id','key_id','credential_version','name'],
  approved:['role'],rejected:['role'],invited:['role'],role_changed:['role'],removed:['role'],
  note_put:['key','version'],note_delete:['key','version'],note_restore:['key','version'],file_uploaded:['file_id']}
const label=v=>typeof v==='string'&&/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(v)
const nat=n=>Number.isSafeInteger(n)&&n>=0
function eventRef(e,self){
  check(e&&typeof e.type==='string'&&Object.hasOwn(types,e.type)&&positive(e.seq)&&label(e.channel_id)&&
    (e.actor_id===null||uuid(e.actor_id))&&e.actor_id!==self,'invalid_event')
  const fields=['seq','type','channel_id','actor_id',...types[e.type]]
  check(fields.length===Object.keys(e).length&&fields.every(k=>Object.hasOwn(e,k)),'invalid_event')
  switch(e.type){
    case 'message':check(uuid(e.actor_id)&&positive(e.message_seq),'invalid_event');break
    case 'join_request':
      check(uuid(e.application_id)&&uuid(e.identity_id)&&e.actor_id===e.identity_id&&positive(e.credential_version)&&label(e.name),'invalid_event');decode(e.key_id,32);break
    case 'note_put':case 'note_delete':case 'note_restore':check(typeof e.key==='string'&&e.key.isWellFormed()&&e.key.length>0&&!e.key.includes('\0')&&Buffer.byteLength(e.key)<=8192&&positive(e.version),'invalid_event');break
    case 'file_uploaded':check(typeof e.file_id==='string'&&/^[a-f0-9]{32}$/.test(e.file_id),'invalid_event');break
    case 'removed':case 'rejected':check(e.role===null,'invalid_event');break
    default:check(['member','viewer','admin'].includes(e.role),'invalid_event')
  }
  return {seq:e.seq,digest:sha(JSON.stringify(['bb-inbox-event-v1',...fields.map(k=>e[k])]))}
}
export function checkedPage({events,next,latest,has_more},self,since,floor){
  check(uuid(self)&&nat(since)&&nat(floor)&&nat(latest)&&latest>=floor&&nat(next)&&next>=since&&next<=latest&&next-since<=8&&
    has_more===(next<latest)&&(!has_more||next>since)&&Array.isArray(events)&&events.length<=8,'inbox_rollback')
  let last=since
  const refs=events.map(e=>{const ref=eventRef(e,self);check(ref.seq>last&&ref.seq<=next,'invalid_event');last=ref.seq;return ref})
  return {refs,next,latest,has_more}
}
export async function recheckEvent({status,value},ref,self,getMessage){
  check(uuid(self)&&positive(ref.seq),'invalid_event');decode(ref.digest,32)
  if(status===404&&value?.code==='EVENT_NOT_FOUND'&&value.seq===ref.seq)return {seq:ref.seq,invalidated:true,reason:'EVENT_NOT_FOUND'}
  check(status===200,'event_unavailable')
  const e=value.event,verified=eventRef(e,self)
  check(ref.seq===verified.seq&&ref.digest===verified.digest,'checkpoint_mismatch')
  if(e.type!=='message')return {event:e,proof:'server_notification'}
  const message=await getMessage(e.message_seq),r=message?.record
  check(message?.verified===true&&r?.seq===e.message_seq&&r.identity_id===e.actor_id&&r.channel===e.channel_id&&
    Array.isArray(r.recipients)&&(!r.recipients.length||r.recipients.includes(self)),'invalid_delivery')
  return {event:e,proof:'author_verified',body:r.body}
}
