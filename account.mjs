import {setTimeout as delay} from 'node:timers/promises'
// Host-only account boundary. Never pass an account, a scope object, provider or key to tools.
import {credentialKey} from '@deepseek-ai/dsh-credentials'
import {createPrivateKey,createPublicKey,generateKeyPairSync,randomUUID} from 'node:crypto'
import {lstatSync,realpathSync} from 'node:fs'
import {scopeInfo,isScopeGrant} from './scope.mjs'
import {preflight,batchBoundary,missingInboxCapabilities} from './admission.mjs'
import {inboxPlan} from './aggregate.mjs'
import {identityClient} from './client.mjs'
import {activate,activeBinding,checkMigrationSnapshot,loginChoice,checkChoice,restoreActivation} from './activation.mjs'
import {onlineClient} from './online.mjs'
import {isDeepStrictEqual as same} from 'node:util'
import {verifyMigration,selectMapping} from './migration.mjs'
import {check,sha} from './wire.mjs'

const pkg='dsh-plugin-blackboard'
const validName=x=>typeof x==='string'&&/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(x)
const trust=['origin','board_id','server_key_id','migration_id','migration_epoch','log_generation']
const outcome=(state,rest={})=>({state,writable:false,signedIn:false,blocked_reason:state,...rest})
const safe=new Set(['explicit_target_required','direct_request_required','invalid_arguments','ineligible','session_changed','binding_changed','identity_mismatch','already_prepared','owner_proof_unavailable','invalid_intent','migration_required','invalid_local_binding','assignment_mismatch','mapping_not_found','mapping_mismatch','proof_mismatch','scope_or_version_mismatch','unsupported','frozen','read_only','trust_changed','revoked','unconfigured','query_original_only','local_confirmation_required','log_rollback','audit_rollback','not_active','busy','production_not_authorized','changed_snapshot','current_mismatch','credential_inactive','migration_mismatch','audit_watermark_rollback','log_watermark_rollback','cutover_binding_mismatch','owner_declined_or_expired','outcome_unknown'])
const present=(r,state=r.state)=>{
  const out=outcome(state)
  for(const k of ['name','key_id','identity_id','identity_version','credential_version','credential_status','auth_seq','subject_request_id','subject_request_digest','succession','inherit_files','predecessor_key_id','predecessor_credential_version','remote_state','expires_at','request_version','write_state','code'])if(r[k]!==undefined)out[k]=r[k]
  if(state==='signed_in'){out.signedIn=true;out.blocked_reason='per_operation_consent'}
  if(out.write_state&&out.write_state!=='ready')out.blocked_reason=out.write_state
  return out
}
function material(key,name,expectedId,expectedPublic){
  check(validName(name)&&key?.type==='private'&&key.asymmetricKeyType==='ed25519','invalid_local_binding')
  const der=createPublicKey(key).export({type:'spki',format:'der'}),public_key=der.toString('base64url'),key_id=sha(der)
  check(key_id===expectedId&&public_key===expectedPublic,'binding_changed')
  return {name,key_id,public_key,privateKey:key}
}
// Optional provider is installed by Host code only, never selected by the model.
// It supplies PUBLIC evidence only. The private key stays in the original host credential store.
export function createAccounts(ctx,admission,lifetime,dir,legacyProvider){
  batchBoundary(admission)
  const m=admission.trusted,profile=ctx.profileContext.dir,active=new Map(),busy=new Set(),reviewed=new WeakMap()
  check(realpathSync(dir)===dir&&lstatSync(dir).isDirectory()&&(lstatSync(dir).mode&0o077)===0,'unsafe_directory')
  lifetime.addEventListener('abort',()=>active.clear(),{once:true})
  function begin(binding){
    const info=scopeInfo(binding),{scope,session,agent,sessionId,createdAt,inheritedEventCount,seeded}=info
    const descriptor=Object.freeze({profile,sessionId,createdAt,inheritedEventCount,scope})
    const live=()=>!lifetime.aborted&&binding.guard()&&ctx.profileContext.dir===profile&&profile===info.profile&&ctx.agents.get(sessionId)===agent&&agent.session===session&&trust.every(k=>info[k]===m[k])
    const guard=()=>check(live(),'session_changed')
    guard()
    const signal=AbortSignal.any([binding.signal,lifetime])
    const stamp=sha(JSON.stringify(['account-v2',scope,...trust.map(k=>m[k]),m.cutover_sha256]))
    const key=credentialKey(pkg,'v2-'+sha(scope,'hex'))
    const preference=credentialKey(pkg,'resume-'+sha(scope,'hex'))
    const oldKey=credentialKey(pkg,'pilot-'+sha(JSON.stringify([profile,m.origin,sessionId]),'hex'))
    const store=ctx.credentials??ctx.get('credentials')
    check(store&&typeof store.readRecord==='function','unavailable')
    function confirmed(){
      const entry=active.get(scope)
      if(entry&&(entry.session!==session||entry.agent!==agent||entry.stamp!==stamp))active.delete(scope)
      return active.get(scope)?.local
    }
    async function load(action='session'){
      guard()
      const row=await store.readRecord(key);guard()
      if(row!==undefined){
        check(row.kind==='grant'&&row.payload?.stamp===stamp&&row.payload.scope===scope,'binding_changed')
        const r=row.payload
        const data=material(createPrivateKey(r.secret),r.name,r.key_id,r.public_key)
        return {...data,client:identityClient({trusted:m,binding,scope,dir,...data})}
      }
      // Deliberately skip all ordinary and ancestor addresses for a seeded session.
      if(seeded)return null
      const old=await store.readRecord(oldKey);guard()
      if(old===undefined)return null
      // Before evidence is pinned, explicit migration only checks the original grant's public metadata.
      if(action==='migration'&&!legacyProvider){
        const r=old.payload
        check(old.kind==='grant'&&r?.approved===true&&(r.disabled===undefined||r.disabled===false)&&
          r.profile===profile&&r.sessionId===sessionId&&r.origin===m.origin&&inheritedEventCount===0&&
          (r.createdAt===undefined||r.createdAt===createdAt)&&(r.inheritedEventCount===undefined||r.inheritedEventCount===0)&&
          typeof r.keyId==='string'&&/^[\w-]{42}[AEIMQUYcgkosw048]$/.test(r.keyId),'invalid_local_binding')
        if(!r.serverKeyId)return {preflight:outcome('migration_required',{original_pin:'missing'})}
        check(r.serverKeyId===m.server_key_id,'trust_changed')
        return {preflight:outcome('migration_required',{key_id:r.keyId,original_pin:'matched',creation_marker:r.createdAt===undefined?'external_required':'matched'})}
      }
      const review=reviewed.get(agent)
      const verified=review?.session===session&&review.stamp===stamp&&review.keyId===old.payload?.keyId&&performance.now()<review.until
      if(action==='migration'||action==='activate')reviewed.delete(agent)
      const pendingReview=action==='status'&&verified&&!confirmed()
      check(legacyProvider&&(action==='restore'||action==='migration'||(action==='activate'&&verified)||pendingReview||confirmed()),'migration_required')
      const r=old.payload
      check(old.kind==='grant'&&r?.approved===true&&(r.disabled===undefined||r.disabled===false)&&r.profile===profile&&
        r.sessionId===sessionId&&r.origin===m.origin&&r.serverKeyId===m.server_key_id&&typeof r.privatePem==='string'&&
        (r.createdAt===undefined||r.createdAt===createdAt)&&(r.inheritedEventCount===undefined||r.inheritedEventCount===0),'invalid_local_binding')
      const expected=legacyProvider(descriptor,r.keyId);guard()
      const {entry,identity_id}=selectMapping(expected.manifest,expected.rows,r.keyId)
      check(r.identity===entry.identity,'identity_mismatch')
      const data=material(createPrivateKey(r.privatePem),r.identity,r.keyId,entry.public_key)
      if(pendingReview)throw Error('local_confirmation_required')
      const legacy={...descriptor,...data,origin:m.origin,server_key_id:m.server_key_id,approved:true,disabled:false}
      async function recheck(){
        guard()
        const original=await store.readRecord(oldKey);guard()
        const replacement=await store.readRecord(key);guard()
        check(replacement===undefined&&same(original,old)&&same(legacyProvider(descriptor,r.keyId),expected),'binding_changed')
      }
      const current=async()=>{
        await recheck()
        // Only an exact live activation may use current ACLs instead of the historical snapshot.
        const local=confirmed()
        if(local&&action!=='migration'){
          check(activeBinding(local)&&local.identity_id===identity_id&&local.key_id===data.key_id&&local.name===data.name&&
            local.public_key===data.public_key&&local.credential_version===1,'binding_changed')
          const state=active.get(scope)
          const api=onlineClient({trusted:m,binding,local,privateKey:data.privateKey,dir})
          const now=await api.currentIdentity()
          await recheck()
          check(confirmed()===local&&now.identity_version>=state.revision&&now.auth_seq>=state.audit,'binding_changed')
          state.revision=now.identity_version;state.audit=now.auth_seq
          return now
        }
        const r=await verifyMigration({trusted:m,legacy,expected:{...expected,...descriptor,guard:live},signal,cutover:m})
        await recheck()
        // verifyMigration verifies the current credential is active before returning
        // its read-only report; never interpret its result as local activation.
        check(r.auditVerified===true&&r.authorizationRestored===false&&r.state==='local_confirmation_required','proof_mismatch')
        const snapshot={...r,credential_status:'active'}
        if(action==='activate'){
          check(verified&&performance.now()<review.until,'migration_required')
          checkMigrationSnapshot(review.snapshot,snapshot)
        }
        return snapshot
      }
      return {...data,legacy:true,client:{current}}
    }
    async function prepare(name){
      check(validName(name),'invalid_arguments')
      const request_id=randomUUID(),request_digest=sha(JSON.stringify(['bb-prepare-v2',stamp,name,request_id]))
      const grant=await binding.authorize({operation:'prepare',name,requested_scopes:[],request_id,request_digest})
      try{
        guard();check(isScopeGrant(grant)&&grant.scope===scope&&grant.operation==='prepare'&&grant.name===name&&grant.request_id===request_id&&grant.request_digest===request_digest&&trust.every(k=>m[k]===grant[k]),'owner_proof_unavailable')
        const status=await preflight(admission,grant.signal);guard()
        check(status.mode==='ready','frozen');check(grant.consume()&&grant.guard(),'owner_proof_unavailable')
        if(!seeded){check((await store.readRecord(oldKey))===undefined,'migration_required');guard()}
        const {privateKey,publicKey}=generateKeyPairSync('ed25519'),der=publicKey.export({type:'spki',format:'der'}),key_id=sha(der)
        const payload={scope,stamp,name,key_id,public_key:der.toString('base64url'),secret:privateKey.export({format:'pem',type:'pkcs8'}).toString()}
        await store.modifyRecord(key,async old=>{guard();check(old===undefined&&grant.guard(),'binding_changed');return {kind:'grant',payload}})
        guard();check(grant.guard(),'owner_proof_unavailable')
        return outcome('prepared',{origin:m.origin,name,key_id})
      }finally{grant?.finish()}
    }
    return {scope,agent,session,stamp,guard,signal,load,prepare,confirmed,store,preference}
  }
  async function run(binding,args,precise){
    const {action='status',identity,channel_inbox,wait_seconds,...extra}=args
    check(wait_seconds===undefined||(action==='login'&&Number.isInteger(wait_seconds)&&wait_seconds>=0&&wait_seconds<=600),'invalid_arguments')
    check(channel_inbox===undefined||(action==='activate'&&channel_inbox===true)||(action==='login'&&typeof channel_inbox==='boolean'),'invalid_arguments')
    check(!Object.keys(extra).length&&['status','prepare','submit','succession','activate','login','migration'].includes(action)&&
      (identity===undefined||(['prepare','login'].includes(action)&&validName(identity)))&&(action!=='prepare'||identity!==undefined),'invalid_arguments')
    const b=begin(binding),{scope,signal,guard}=b
    check(!busy.has(scope),'busy');busy.add(scope)
    try{
      const health=await preflight(admission,signal);guard()
      if(action==='succession'){
        check(health.capabilities.identity_succession,'unsupported')
      }
      let record=await b.load(action);guard()
      if(record?.preflight)return record.preflight
      if(!record){
        active.delete(scope)
        if(action==='migration')return outcome('migration_required')
        if(!identity)return outcome('unconfigured',{origin:m.origin,write_state:health.mode})
        if(health.mode!=='ready')return outcome(health.mode)
        const prepared=await b.prepare(identity);guard()
        if(action!=='login'||!health.capabilities.direct_application)return prepared
        record=await b.load(action);guard()
        check(record&&!record.legacy&&record.key_id===prepared.key_id&&record.name===identity,'binding_changed')
      }
      if(identity!==undefined&&identity!==record.name)throw Error('identity_mismatch')
      if(action==='prepare')throw Error('already_prepared')
      if(action==='migration'&&!record.legacy)throw Error('invalid_local_binding')
      const {client,key_id,name,public_key}=record
      if(action==='submit'||action==='succession'){
        check(!b.confirmed(),'already_prepared')
        check(!record.legacy,'migration_required')
        if(health.mode!=='ready')return outcome(health.mode)
        const recheck=async()=>{
          const current=await b.load(action);guard()
          check(!b.confirmed()&&current&&!current.legacy&&current.name===name&&current.key_id===key_id&&current.public_key===public_key,'binding_changed')
        }
        const r=await client.create(name,[],action==='succession'?'succession':'create',action==='succession'?recheck:undefined);guard();return {...present(r),origin:m.origin}
      }
      if(!record.legacy){
        let status=await client.status(signal);guard()
        const ordinary=action==='login'&&status.succession!==true
        if(ordinary&&identity===name&&status.state==='unconfigured'&&health.capabilities.direct_application&&health.mode==='ready'){
          // No previous signed request exists. Only this branch may submit once.
          status=await client.create(name);guard()
        }
        if(ordinary&&status.state==='pending'&&status.write_state==='ready'){
          const result=await awaitApproval(status,wait_seconds,signal,guard,poll=>client.status(poll))
          guard();status=result.status
          if(result.timedOut)return {...present(status),wait_timed_out:true,wait_seconds:result.seconds}
        }
        if(status.state==='unconfigured')return outcome('prepared',{origin:m.origin,name,key_id,write_state:health.mode})
        if(status.state!=='current_required'){active.delete(scope);return present(status)}
        if(status.write_state!=='ready')return outcome(status.write_state,{name,key_id})
      }
      const checkKey=async()=>{
        if(!['login','activate'].includes(action)||record.legacy)return
        const fresh=await b.load(action);guard()
        check(fresh&&!fresh.legacy&&fresh.name===name&&fresh.key_id===key_id&&fresh.public_key===public_key,'binding_changed')
      }
      await checkKey()
      const r=await client.current(signal);guard()
      if(r.credential_status!=='active'||r.key_id!==key_id||r.name!==name){active.delete(scope);return present(r)}
      const local=b.confirmed()
      if(local&&!channel_inbox){check(local.key_id===key_id&&local.identity_id===r.identity_id&&local.credential_version===r.credential_version,'binding_changed');return present(r,'signed_in')}
      if(record.legacy&&action==='migration'&&r.write_state==='ready'){
        if(precise)check(precise({operation:'migration',name}),'explicit_target_required')
        reviewed.set(b.agent,{session:b.session,stamp:b.stamp,keyId:key_id,snapshot:r,until:performance.now()+300000})
      }
      if(r.succession&&action!=='activate')return present(r)
      if(!['login','activate'].includes(action)||r.write_state!=='ready')return present(r)
      let inbox
      if(channel_inbox){
        check(missingInboxCapabilities(health.capabilities).length===0,'unsupported')
        inbox=inboxPlan(dir,m,scope,r,public_key,health.inbox_latest)
      }
      const approved=await activate({binding,trusted:m,client,public_key,inbox,migration:record.legacy&&!local?r:undefined});guard()
      await checkKey();guard()
      check(approved.key_id===key_id&&approved.identity_id===r.identity_id,'binding_changed')
      active.set(scope,{session:b.session,agent:b.agent,stamp:b.stamp,local:approved,revision:approved.identity_version,audit:approved.auth_seq})
      return present(r,'signed_in')
    }finally{busy.delete(scope)}
  }
  async function login(binding,args={},precise){
    try{return await run(binding,args,precise)}catch(e){
      if(['binding_changed','credential_inactive','invalid_local_binding','session_changed'].includes(e.message))active.delete(binding?.scope)
      return outcome(safe.has(e.message)?e.message:'unavailable')
    }
  }
  async function session(binding){
    const b=begin(binding),local=b.confirmed()
    check(local,'local_confirmation_required')
    check(!busy.has(b.scope),'busy')
    const health=await preflight(admission,b.signal);b.guard();check(health.mode==='ready',health.mode)
    const record=await b.load();b.guard()
    check(record&&record.key_id===local.key_id&&record.name===local.name&&record.public_key===local.public_key&&b.confirmed()===local,'binding_changed')
    const r=await record.client.current(b.signal);b.guard()
    if(r.credential_status!=='active'||r.key_id!==local.key_id||r.identity_id!==local.identity_id||r.credential_version!==local.credential_version||r.write_state!=='ready'||b.confirmed()!==local){active.delete(b.scope);throw Error(r.state==='revoked'?'revoked':'binding_changed')}
    return {local,privateKey:record.privateKey}
  }
  function stillActive(binding,local){
    const value=active.get(binding.scope),info=scopeInfo(binding)
    return !!value&&value.local===local&&info?.agent===value.agent&&info.session===value.session&&binding.guard()
  }
  function forget(binding){
    const b=begin(binding)
    active.delete(b.scope);reviewed.delete(b.agent)
  }
  async function remember(binding,listen){
    const b=begin(binding),{local,privateKey}=await session(binding);b.guard()
    const payload=loginChoice(local,b.stamp,privateKey,listen)
    await b.store.modifyRecord(b.preference,async()=>{
      b.guard();check(b.confirmed()===local,'binding_changed')
      return {kind:'grant',payload}
    });b.guard()
    return {local,privateKey}
  }
  async function disable(binding,logout=false){
    const b=begin(binding)
    if(logout)forget(binding)
    await b.store.modifyRecord(b.preference,async old=>{
      b.guard()
      if(!old)return undefined
      if(logout)return {kind:'grant',payload:{disabled:true}}
      if(!old.payload?.listen)return undefined
      const {listen,...payload}=old.payload
      return {kind:'grant',payload}
    });b.guard()
  }
  async function restore(binding,healthCheck){
    const b=begin(binding);b.guard()
    const saved=await b.store.readRecord(b.preference);b.guard()
    if(!saved||saved.payload?.disabled===true||b.confirmed())return null
    check(saved.kind==='grant','ineligible')
    const record=await b.load('restore');b.guard()
    check(record&&!record.preflight,'binding_changed')
    const choice=saved.payload
    checkChoice(choice,b.stamp,binding,record)
    const health=await healthCheck();b.guard();check(health.mode==='ready','frozen')
    let inbox
    if(choice.listen&&missingInboxCapabilities(health.capabilities).length===0){
      inbox=inboxPlan(dir,m,b.scope,choice.row,record.public_key,health.inbox_latest)
      // Lost progress cannot be treated as a new first login.
      check(inbox.inbox_resume,'invalid_checkpoint')
    }
    const checkCurrent=async()=>{
      const fresh=await b.load('restore');b.guard()
      check(fresh?.key_id===record.key_id&&fresh.public_key===record.public_key&&fresh.name===record.name&&fresh.legacy===record.legacy,'binding_changed')
      check(same(saved,await b.store.readRecord(b.preference)),'changed_snapshot');b.guard()
    }
    const local=await restoreActivation({binding,trusted:m,record,choice,stamp:b.stamp,inbox,checkCurrent});b.guard()
    check(!b.confirmed(),'binding_changed')
    active.set(b.scope,{session:b.session,agent:b.agent,stamp:b.stamp,local,revision:local.identity_version,audit:local.auth_seq})
    return {local,privateKey:record.privateKey}
  }
  return Object.freeze({login,session,stillActive,remember,disable,forget,restore})
}

// Only the status query is repeatable. A deadline never cancels a server application.
export async function awaitApproval(status,seconds=120,signal,guard,query,now=()=>performance.now(),sleep=delay){
  const ms=seconds*1000,until=now()+ms,timeout=()=>({status,timedOut:true,seconds})
  if(!ms)return timeout()
  const deadline=AbortSignal.timeout(ms),poll=AbortSignal.any([signal,deadline])
  while(status.state==='pending'&&status.write_state==='ready'){
    const remaining=until-now()
    if(remaining<=0||deadline.aborted)return timeout()
    try{
      // Leave time for a last read; do not spin or start a query after expiry.
      const interval=remaining<=100?remaining:Math.min(1000,remaining-80)
      await sleep(Math.max(1,Math.ceil(interval)),undefined,{signal:poll});guard()
      if(deadline.aborted||now()>=until)return timeout()
      const next=await query(poll);guard()
      if(deadline.aborted||now()>=until)return timeout()
      check(next.subject_request_id===status.subject_request_id&&next.subject_request_digest===status.subject_request_digest,'binding_changed')
      status=next
    }catch(e){
      guard()
      if(deadline.aborted&&(e.name==='AbortError'||e.name==='TimeoutError'))return timeout()
      throw e
    }
  }
  return {status}
}
