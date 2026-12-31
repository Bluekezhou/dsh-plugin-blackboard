import {uuid,positive,check,decode} from './wire.mjs'
const label=v=>typeof v==='string'&&/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(v)
const roles=['admin','member','viewer']
const settings={mode:['open','approval'],visibility:['public','private','hidden'],posting:['everyone','admins'],member_list:['everyone','members']}
const description=v=>typeof v==='string'&&v.isWellFormed()&&[...v].length<=240&&!/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(v)
const fields=[...Object.keys(settings),'description']
export const lifecycleAction=action=>action==='archive'||action==='restore'
export function lifecycleOf(c){
  if(!Object.hasOwn(c,'lifecycle')&&!Object.hasOwn(c,'lifecycle_version'))return {lifecycle:'active',lifecycle_version:0}
  check(['active','archived'].includes(c.lifecycle)&&positive(c.lifecycle_version),'invalid_channel_result')
  return {lifecycle:c.lifecycle,lifecycle_version:c.lifecycle_version}
}
const states={archive:'archived',restore:'active',create:'created',update:'updated',invite:'active',approve:'active',reject:'rejected',remove:'removed',role:'active'}
const only=(x,keys)=>Object.keys(x).every(k=>keys.includes(k)&&x[k]!==undefined)
function validSettings(x){
  return Object.entries(settings).every(([k,allowed])=>!Object.hasOwn(x,k)||allowed.includes(x[k]))&&
    (!Object.hasOwn(x,'description')||description(x.description))&&
    (!['private','hidden'].includes(x.visibility)||((x.mode??'approval')==='approval'&&(x.posting??'everyone')==='everyone'&&(x.member_list??'members')==='members'))
}
export function validateChannel(x,read=false){
  const {action,channel_id}=x,base=['action','channel_id']
  if(read&&action===undefined){check(!Object.keys(x).length,'invalid_arguments');return}
  check(label(channel_id),'invalid_arguments')
  if(read){check(['info','members','pending'].includes(action)&&only(x,base),'invalid_arguments');return}
  if(lifecycleAction(action)){
    check(only(x,[...base,'expected_lifecycle_version'])&&(!Object.hasOwn(x,'expected_lifecycle_version')||
      (Number.isSafeInteger(x.expected_lifecycle_version)&&x.expected_lifecycle_version>=0)),'invalid_arguments')
    return
  }
  if(['join','leave'].includes(action)){check(only(x,base),'invalid_arguments');return}
  check(Object.hasOwn(states,action),'invalid_arguments')
  if(action==='create'||action==='update'){
    check(only(x,[...base,...fields])&&validSettings(x),'invalid_arguments')
    if(action==='create'&&(x.visibility??'public')==='public')check((x.mode??'open')==='open','invalid_arguments')
    if(action==='update')check(!Object.hasOwn(x,'visibility')&&fields.some(k=>Object.hasOwn(x,k)),'invalid_arguments')
    return
  }
  const roleAllowed=['invite','approve','role'].includes(action),decision=['approve','reject'].includes(action)
  if(action==='invite'&&Object.hasOwn(x,'identity_name')){
    check(only(x,[...base,'identity_name','role'])&&label(x.identity_name)&&
      (!Object.hasOwn(x,'role')||roles.includes(x.role)),'invalid_arguments')
    return
  }
  if(decision)check(Object.hasOwn(x,'application_id')&&uuid(x.application_id),'invalid_arguments')
  check(only(x,[...base,'identity_id','credential_version',...(decision?['application_id']:[]),...(roleAllowed?['role']:[])])&&uuid(x.identity_id)&&positive(x.credential_version),'invalid_arguments')
  if(action==='role'||Object.hasOwn(x,'role'))check(roles.includes(x.role),'invalid_arguments')
}
export function channelIntent(x){
  validateChannel(x)
  const {action,channel_id,...change}=x
  if(lifecycleAction(action))check(Object.hasOwn(change,'expected_lifecycle_version'),'invalid_arguments')
  if(action==='create')return {action,channel_id,change:{mode:(x.visibility??'public')==='public'?'open':'approval',visibility:'public',description:'',posting:'everyone',member_list:'members',...change}}
  if(['invite','approve'].includes(action))change.role??='member'
  return {action,channel_id,change}
}
export const managed=(kind,x)=>kind==='channel'?Object.hasOwn(states,x.action):kind==='channels'&&x.action!==undefined
export function channelResult(x,v,validMembership){
  const valid=c=>c&&validMembership(c)&&settings.mode.includes(c.mode)&&validSettings(c)
  if(!x.action){check(Array.isArray(v.channels)&&v.channels.every(valid),'invalid_channel_result');return v.channels.map(c=>({...c,...lifecycleOf(c)}))}
  if(x.action==='info'){
    check(valid(v.channel)&&v.channel.channel_id===x.channel_id&&fields.every(k=>Object.hasOwn(v.channel,k)),'invalid_channel_result')
    return {...v.channel,...lifecycleOf(v.channel)}
  }
  const seen=new Set(),applications=new Set(),pending=x.action==='pending'
  check(Array.isArray(v.members),'invalid_channel_result')
  for(const row of v.members){
    check(row&&uuid(row.identity_id)&&!seen.has(row.identity_id)&&positive(row.credential_version)&&label(row.name)&&
      row.state===(pending?'pending':'active')&&(roles.includes(row.role)||(pending&&row.role===null)),'invalid_channel_result')
    if((pending&&x.include_application_id===true)||Object.hasOwn(row,'application_id')){
      check(pending&&uuid(row.application_id)&&!applications.has(row.application_id),'invalid_channel_result')
      applications.add(row.application_id)
    }
    decode(row.key_id,32);seen.add(row.identity_id)
  }
  return v.members
}
// Only call with a validated, signed roster for the selected channel. Bare
// UUIDs keep their wire meaning unless they collide with another member's name.
export const targetLabel=value=>label(value)||(typeof value==='string'&&(
  (value.startsWith('name:')&&label(value.slice(5)))||(value.startsWith('id:')&&uuid(value.slice(3)))))
export function resolveTargets(roster,selectors,state='active'){
  const seen=new Set()
  return selectors.map(selector=>{
    check(targetLabel(selector),'invalid_arguments')
    const bareId=uuid(selector),byId=bareId||selector.startsWith('id:')
    const value=selector.slice(selector.indexOf(':')+1)
    if(bareId)check(!roster.some(r=>r.state===state&&r.name===selector&&r.identity_id!==selector),'ambiguous_recipient')
    const rows=roster.filter(r=>r.state===state&&(byId?r.identity_id===value:r.name===value))
    check(rows.length>0,state==='pending'?'not_pending':'recipient_unavailable')
    check(rows.length===1,'ambiguous_recipient')
    const [row]=rows
    check(!seen.has(row.identity_id),'duplicate_recipient');seen.add(row.identity_id)
    return row
  })
}
export function assertPendingApplication(x,members){
  validateChannel(x)
  check(['approve','reject'].includes(x.action),'invalid_arguments')
  check(Array.isArray(members)&&members.some(row=>row?.state==='pending'&&row.identity_id===x.identity_id&&
    row.credential_version===x.credential_version&&row.application_id===x.application_id),'not_pending')
}
export function channelReceipt(x,r,status,validMembership){
  check(r?.channel_id===x.channel_id,'bad_receipt')
  if(['join','leave'].includes(x.action)){
    check(status===200&&validMembership(r),'bad_receipt')
    return {channel_id:r.channel_id,state:r.state,role:r.role}
  }
  check(Object.hasOwn(states,x.action)&&r.action===x.action&&states[x.action]===r.state&&
    (status===200||(x.action==='create'&&status===201)),'bad_receipt')
  if(lifecycleAction(x.action)){
    check(positive(r.lifecycle_version)&&r.lifecycle_version===x.expected_lifecycle_version+1,'bad_receipt')
    return {channel_id:r.channel_id,action:r.action,channel_state:r.state,lifecycle:r.state,lifecycle_version:r.lifecycle_version}
  }
  return {channel_id:r.channel_id,action:r.action,channel_state:r.state}
}
export const managementDenials=new Set(['400:INVALID_REQUEST','403:CHANNEL_REMOVED',...['STALE_VERSION','CHANNEL_EXISTS','CHANNEL_LIMIT','NOT_A_MEMBER','NOT_PENDING','ALREADY_MEMBER','LAST_CHANNEL_ADMIN'].map(code=>'409:'+code)])
