// History only. Callers first authenticate the external cutover manifest and the
// live key/record HTTP responses. A proof result never grants delivery or ACK.
import {verify} from 'node:crypto'
import {isDeepStrictEqual as same} from 'node:util'
import {check,decode,parseBytes,positive,publicKey,routes,sha,uuid} from './wire.mjs'
const has=(o,k)=>Object.hasOwn(o,k)
const nat=n=>Number.isSafeInteger(n)&&n>=0
const text=x=>typeof x==='string'&&x.length>0&&x.isWellFormed()&&!x.includes('\0')
const name=x=>text(x)&&/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(x)
const timestamp=x=>text(x)&&Number.isFinite(Date.parse(x))
const requireValid=ok=>check(ok,'invalid_author_proof')
function exact(v,keys){
  requireValid(v!==null&&typeof v==='object'&&!Array.isArray(v)&&keys.length===Object.keys(v).length&&keys.every(k=>has(v,k)))
}
function legacy(kind,item){return kind==='file'?has(item,'audience_projection'):!has(item,'identity_id')}
export function historyKeyId(kind,item){
  requireValid(['file','message','note'].includes(kind)&&item&&typeof item==='object'&&!Array.isArray(item))
  if(!has(item,'proof')){
    requireValid(kind!=='file'&&legacy(kind,item)&&!has(item,'key_id')&&!has(item,'credential_version'))
    return null
  }
  const id=kind==='file'||!legacy(kind,item)?item.key_id:item.proof?.key_id
  decode(id,32);return id
}
// A note version is not a message cursor. Signed legacy data starts below
// the first v2 epoch's lower bound; epoch 1 of a legacy import is read-only.
function domain(m,kind,item,old){
  const bound=kind==='file'?'latest_file':kind==='message'?'latest':null
  if(!bound)requireValid(positive(item.version))
  else requireValid(positive(item.seq))
  const rows=m.proof_history??[],first=m.legacy_history?2:1
  requireValid(Array.isArray(rows)&&positive(m.migration_epoch)&&rows.length===m.migration_epoch-first)
  if(old){
    requireValid(m.legacy_history===true&&m.legacy_bounds&&(!bound||(nat(m.legacy_bounds[bound])&&item.seq<=m.legacy_bounds[bound])))
    return
  }
  const p=item.proof
  requireValid(p&&p.board_id===m.board_id&&positive(p.migration_epoch)&&p.migration_epoch>=first&&p.migration_epoch<=m.migration_epoch)
  const i=p.migration_epoch-first,current=i===rows.length,batch=current?m:rows[i]
  requireValid(batch&&batch.migration_epoch===p.migration_epoch&&batch.migration_id===p.migration_id&&uuid(p.migration_id))
  if(bound){
    const lower=i?rows[i-1][bound]:m.legacy_history?m.legacy_bounds[bound]:0
    requireValid(nat(lower)&&item.seq>lower&&(current||(nat(batch[bound])&&item.seq<=batch[bound])))
  }
}
function audience(a,owner,names){
  if(a?.kind==='personal'){exact(a,['kind']);requireValid(!names?.length);return}
  if(a?.kind==='channel'){exact(a,['kind','channel_id']);requireValid(name(a.channel_id)&&!names?.length);return}
  exact(a,['kind','recipients']);requireValid(a.kind==='direct'&&Array.isArray(a.recipients)&&a.recipients.length>0&&a.recipients.length<=10&&(!names||a.recipients.length===names.length))
  const ids=new Set([owner])
  a.recipients.forEach((r,i)=>{
    exact(r,names?['identity_id','credential_version','name']:['identity_id','credential_version'])
    requireValid(uuid(r.identity_id)&&!ids.has(r.identity_id)&&positive(r.credential_version)&&(!names||r.name===names[i]));ids.add(r.identity_id)
  })
}
function fileShape(item,old){
  exact(item,['id','seq','owner','uploaded_at','key_id','identity_id','credential_version','meta','proof',...(old?['audience_projection']:[])])
  const f=item.meta
  requireValid(typeof item.id==='string'&&/^[0-9a-f]{32}$/.test(item.id)&&name(item.owner)&&timestamp(item.uploaded_at)&&f&&text(f.name)&&Buffer.byteLength(f.name)<=255&&f.name.trim()&&!['.','..'].includes(f.name)&&!/[\/\\\p{Cc}\p{Cf}]/u.test(f.name)&&nat(f.size)&&typeof f.sha256==='string'&&/^[0-9a-f]{64}$/.test(f.sha256))
  if(!old){exact(f,['name','size','sha256','audience','request_id']);audience(f.audience,item.identity_id);return}
  // Projection IDs are board assertions; v1 signed only the ordered recipient names.
  const names=f.recipients,a=item.audience_projection,channel=has(f,'channel')
  requireValid(same(Object.keys(f),['name','size','sha256','recipients',...(channel?['channel']:[])])&&Array.isArray(names)&&names.every(n=>name(n)&&n!==item.owner)&&new Set(names).size===names.length)
  requireValid(channel?a?.kind==='channel'&&a.channel_id===f.channel:a?.kind===(names.length?'direct':'personal'))
  audience(a,item.identity_id,names)
}
function legacyBase(kind,r,entry){
  const p=r.proof
  requireValid(entry.legacy===true)
  if(kind==='file'){
    requireValid(entry.name===r.owner)
    return ['bb-v1',p.origin,r.owner,r.key_id,p.time,p.nonce,'POST','/files/upload',sha(JSON.stringify(r.meta))]
  }
  const who=kind==='message'?r.from:r.updated_by
  requireValid(name(who)&&entry.name===who)
  const base=[`bb-${kind}-v1`,p.origin,who,p.key_id,p.time,p.nonce]
  if(kind==='message'){
    const to=r.recipients??(r.to===null?[]:[r.to])
    requireValid((!has(r,'recipients')||Array.isArray(r.recipients))&&Array.isArray(to)&&to.length<=64&&to.every(name)&&new Set(to).size===to.length&&(to.join(',')||null)===r.to)
    requireValid(name(r.channel)&&r.body!=null&&(r.reply_to===null||(positive(r.reply_to)&&r.reply_to<r.seq)))
    return [...base,r.channel,to,r.reply_to,r.body]
  }
  const deleted=r.deleted===true
  requireValid(text(r.key)&&(!has(r,'deleted')||typeof r.deleted==='boolean')&&has(r,'value')!==deleted&&p.method===(deleted?'DELETE':'PUT')&&(positive(p.if_version)?p.if_version+1===r.version:!deleted&&(p.if_version===null||p.if_version===0)))
  return [...base,p.method,r.key,p.if_version,deleted?null:r.value]
}
function v2Base(kind,r){
  const p=r.proof
  requireValid(typeof p.body_base64url==='string'&&p.body_base64url.length<=(kind==='file'?8192:349526))
  const raw=Buffer.from(p.body_base64url,'base64url');requireValid(raw.length<=262144&&raw.toString('base64url')===p.body_base64url)
  const b=parseBytes(raw);requireValid(uuid(b.request_id))
  // Reject lossy numeric projections: wire v2 permits safe JSON integers only.
  for(const [token] of raw.toString('utf8').matchAll(/"(?:[^"\\]|\\.)*"|-?[0-9][0-9.eE+-]*/g)){
    if(!token.startsWith('"'))requireValid(Number.isSafeInteger(Number(token))&&String(Number(token))===token)
  }
  if(kind==='file')requireValid(same(b,r.meta))
  else {
    let fields
    if(kind==='message'){
      fields=['channel','recipients','reply_to','body','request_id']
      requireValid(name(b.channel)&&text(b.body)&&Array.isArray(b.recipients)&&b.recipients.length<=64&&b.recipients.every(uuid)&&new Set(b.recipients).size===b.recipients.length&&(b.reply_to===null||(positive(b.reply_to)&&b.reply_to<r.seq)))
    }else{
      requireValid(text(b.key)&&Buffer.byteLength(b.key)<=8192&&['put','delete','restore'].includes(b.operation)&&r.deleted===(b.operation==='delete')&&nat(b.if_version)&&(b.if_version?b.if_version+1===r.version:!r.deleted))
      fields=['operation','key','if_version','request_id',...(r.deleted?[]:['value'])]
      if(b.operation==='restore'){requireValid(positive(b.source_version)&&b.source_version<r.version);fields.push('source_version')}
    }
    exact(b,fields);exact(r,[...fields,'ts','identity_id','credential_version','key_id','proof',...(kind==='message'?['seq']:['version','deleted'])])
    requireValid(timestamp(r.ts)&&fields.every(k=>same(b[k],r[k])))
  }
  return [`bb-${kind}-v2`,p.origin,p.board_id,p.migration_id,p.migration_epoch,r.identity_id,r.key_id,r.credential_version,b.request_id,p.time,p.nonce,'POST',routes[kind],sha(raw)]
}
export function historyProof(m,kind,item,entry){
  const id=historyKeyId(kind,item),old=legacy(kind,item),p=item.proof
  domain(m,kind,item,old)
  if(old&&kind!=='file'){
    const allowed=kind==='message'?['seq','ts','from','channel','body','to','recipients','reply_to','proof']:['version','key','deleted','value','updated_at','updated_by','proof']
    requireValid(Object.keys(item).every(k=>allowed.includes(k)))
    if(id===null){requireValid(entry==null);return {protocol_version:1,signature_valid:false,credential_status:'unsigned'}}
  }
  requireValid(entry&&entry.key_id===id&&id!==m.server_key_id&&uuid(entry.identity_id)&&positive(entry.credential_version)&&['active','retired','revoked'].includes(entry.credential_status))
  if(!old||kind==='file')requireValid(item.identity_id===entry.identity_id&&item.credential_version===entry.credential_version)
  if(kind==='file'){requireValid(entry.credential_status!=='revoked');fileShape(item,old)}
  const common=['origin','time','nonce','signature']
  exact(p,[...common,...(!old?['board_id','migration_id','migration_epoch','body_base64url']:kind==='file'?[]:kind==='message'?['key_id']:['key_id','method','if_version'])])
  requireValid(p.origin===m.origin&&typeof p.time==='string'&&/^\d{13}$/.test(p.time));decode(p.nonce,16)
  const fields=old?legacyBase(kind,item,entry):v2Base(kind,item)
  requireValid(verify(null,Buffer.from(JSON.stringify(fields)),publicKey(entry.public_key,id),decode(p.signature,64)))
  return {protocol_version:old?1:2,signature_valid:true,credential_status:entry.credential_status}
}
