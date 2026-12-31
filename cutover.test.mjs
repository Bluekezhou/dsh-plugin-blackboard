import test from 'node:test'
import assert from 'node:assert/strict'
import {execFile} from 'node:child_process'
import {promisify} from 'node:util'
import {generateKeyPairSync,sign,randomUUID,randomBytes} from 'node:crypto'
import {mkdtempSync,realpathSync,rmSync,readFileSync,readdirSync,copyFileSync,constants,mkdirSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {DatabaseSync} from 'node:sqlite'
import {startServer} from '../v205/server.mjs'
import {administer} from '../v205/trust.mjs'
import {importSnapshot,verifySnapshot} from '../v205/v2-import.mjs'
import {startV2Server} from '../v205/v2-server.mjs'
import {stageCutover} from '../v205/v2-cutover.mjs'
import {activateAdministrator} from '../v205/web-admin.mjs'
import {offlineAdmission,preflight,batchBoundary,currentBatchReader} from './admission.mjs'
import {activate} from './activation.mjs'
import {onlineClient} from './online.mjs'
import {identityClient} from './client.mjs'
import {bindScope} from './scope.mjs'
import {historyProof} from './history.mjs'
import {exchange,prepare,sha,token} from './wire.mjs'
import {verifyMigration} from './migration.mjs'
import {assertLegacyTransition,verifyLegacyCutover,pauseAtCutover,assertHistoryManifest} from './cutover.mjs'

const json=file=>JSON.parse(readFileSync(file,'utf8'))
const signal=()=>AbortSignal.timeout(5000)
async function setup(t,includeDirect=false){
  const prefix=join(realpathSync(tmpdir()),'dsh-synthetic-cutover-'),root=mkdtempSync(prefix)
  const dataDir=join(root,'legacy'),backup=join(root,'backup'),destination=join(root,'201'),output=join(root,'205')
  let server
  t.after(async()=>{await server?.close();assert.ok(realpathSync(root)===root&&root.startsWith(prefix));rmSync(root,{recursive:true})})
  server=await startServer({host:'127.0.0.1',port:0,dataDir,storage:'sqlite',signed:true,responseSigning:true})
  const origin=server.url,pin=json(join(dataDir,'response-identity.json')),server_key_id=pin.key_id,port=Number(new URL(origin).port)
  const {privateKey,publicKey:pub}=generateKeyPairSync('ed25519'),der=pub.export({type:'spki',format:'der'})
  const name='synthetic',public_key=der.toString('base64url'),key_id=sha(der),nonce=token(),time=String(Date.now()),path='/identities/register'
  const body=JSON.stringify({identity:name,public_key})
  const signature=sign(null,Buffer.from(JSON.stringify(['bb-v1',origin,name,key_id,time,nonce,'POST',path,sha(body)])),privateKey)
  const reply=await fetch(origin+path,{method:'POST',body,signal:signal(),redirect:'error',headers:{connection:'close','content-type':'application/json','x-bb-origin':origin,'x-bb-identity':name,'x-bb-key-id':key_id,'x-bb-time':time,'x-bb-nonce':nonce,'x-bb-signature':signature.toString('base64url')}})
  assert.equal(reply.status,202);assert.equal((await reply.json()).key_id,key_id)
  administer(dataDir,'approve',name,key_id)
  const legacy={privateKey,public_key,key_id,name,origin,server_key_id,approved:true,disabled:false,profile:randomUUID(),sessionId:randomUUID(),createdAt:Date.now(),inheritedEventCount:0}
  const anon=await fetch(origin+'/messages',{method:'POST',headers:{connection:'close','content-type':'application/json'},body:JSON.stringify({from:'other',body:'sample'}),redirect:'error',signal:signal()})
  assert.equal(anon.status,201);await anon.json()
  if(includeDirect){
    const direct=await fetch(origin+'/messages',{method:'POST',headers:{connection:'close','content-type':'application/json'},body:JSON.stringify({from:'fixture-sender',to:'other',body:'historical private label only'}),redirect:'error',signal:signal()})
    assert.equal(direct.status,201);await direct.json()
  }
  await promisify(execFile)(process.execPath,['backup.mjs'],{cwd:join(import.meta.dirname,'../v205'),timeout:10000,env:{HOME:root,BB_DATA:dataDir,BB_BACKUP_DIR:backup,BB_STORAGE:'sqlite',BB_SIGNED:'1',BB_RESPONSE_SIGNING:'1'}})
  await server.close();server=undefined
  const folders=readdirSync(backup);assert.equal(folders.length,1)
  const source=join(backup,folders[0]),opts={source,destination,origin,serverKeyId:server_key_id}
  const anchor=importSnapshot(opts)
  assert.deepEqual(verifySnapshot({...opts,expectedManifest:anchor}),anchor)
  copyFileSync(join(dataDir,'response-private.pem'),join(destination,'response-private.pem'),constants.COPYFILE_EXCL)
  const db=new DatabaseSync(join(destination,'identity-v2.sqlite'),{readOnly:true})
  const rows=db.prepare('SELECT key_id,identity_id,record,scope_digest FROM legacy_keys ORDER BY rowid').all().map(Object.values)
  db.close()
  const expected={profile:legacy.profile,sessionId:legacy.sessionId,createdAt:legacy.createdAt,inheritedEventCount:0,guard:()=>true,manifest:anchor,rows,scopes:[]}
  server=await startV2Server({dataDir:destination,adminDir:join(root,'admin'),port,rehearsal:{source,expectedManifest:anchor}})
  const old=server.manifest,oldResult=await verifyMigration({trusted:old,legacy,expected,signal:signal()})
  await server.close();server=undefined
  // Independent fixture inputs kept OUTSIDE the staged directory. Not a production freeze authorization.
  const highWater={...anchor,write_state:'frozen',reconciled:true,allowFreshLabAdmin:true}
  const result=await stageCutover({kind:'legacy',source:destination,destination:output,legacySnapshot:source,anchor,highWater})
  const raw=readFileSync(join(output,'board','cutover.json')),approvedSha256=result.manifest_sha256
  const approved={raw,approvedSha256,anchor,highWater,pin}
  async function restart(){
    await server?.close();server=undefined
    const start=includeDirect?(await import('../members/http.mjs')).startBoard:startV2Server
    server=await start({dataDir:join(output,'board'),adminDir:join(output,'admin'),port,online:true,handoff:true,cutoverHash:approvedSha256})
    return server.manifest
  }
  const current=await restart()
  return {root,output,legacy,expected,approved,old,oldResult,current,restart,enable:()=>server.enableCutover(approvedSha256),reconcile:()=>verifySnapshot({...opts,expectedManifest:anchor})}
}

test('201 → 205: original pin + independent envelope digest, same-key read-only, stale batch denied, no automatic ACK continuity',{timeout:30000},async t=>{
  const {legacy,expected,approved,old,oldResult,current,restart,enable,reconcile}=await setup(t)
  const {anchor,highWater,raw}=approved,cutover=verifyLegacyCutover(approved)
  const clientBytes=Buffer.from(JSON.stringify(current)),params={clientBytes,approvedDigest:sha(clientBytes,'hex'),origin:current.origin,pin:approved.pin,cutoverBytes:raw,anchor,highWater,test:true}
  const handle=offlineAdmission(params)
  assert.equal((await preflight(handle,signal())).mode,'read_only')
  assert.throws(()=>offlineAdmission({...params,approvedDigest:'0'.repeat(64)}),/digest_mismatch/)
  assert.throws(()=>offlineAdmission({...params,origin:'http://127.0.0.1:123'}),/origin_mismatch/)
  assert.throws(()=>batchBoundary({...handle}),/migration_review_required/)
  for(const change of [{secret:'invalid'},{auth_seq:current.auth_seq+1},{log_generation:randomUUID()}]){
    const bytes=Buffer.from(JSON.stringify({...current,...change}))
    assert.throws(()=>offlineAdmission({...params,clientBytes:bytes,approvedDigest:sha(bytes,'hex')}))
  }
  assert.equal(cutover.legacy_history,true);assert.deepEqual(cutover.legacy_bounds,{latest:1,latest_file:0});assert.deepEqual(cutover.proof_history,[])
  assert.ok(Object.isFrozen(cutover.legacy_bounds)&&Object.isFrozen(cutover.proof_history))
  const verify=(changes={})=>verifyMigration({trusted:current,cutover,legacy,expected,signal:signal(),...changes})
  assert.equal(cutover.migration_epoch,old.migration_epoch+1);assert.notEqual(cutover.log_generation,old.log_generation)
  for(const change of [{approvedSha256:undefined},{approvedSha256:'0'.repeat(64)},{pin:{key_id:legacy.key_id,public_key:legacy.public_key}},{highWater:{...highWater,reconciled:false}},{highWater:{...highWater,latest:2}},{raw:Buffer.concat([raw,Buffer.from('\n')])}])assert.throws(()=>verifyLegacyCutover({...approved,...change}))
  const envelope=JSON.parse(raw),modified=Buffer.from(JSON.stringify({...envelope,signature:Buffer.alloc(64,1).toString('base64url')}))
  assert.throws(()=>verifyLegacyCutover({...approved,raw:modified,approvedSha256:sha(modified,'hex')}),/invalid_cutover_signature/)
  await assert.rejects(verify({cutover:{...cutover}}),/cutover_binding_mismatch/)
  await assert.rejects(verify({cutover:undefined}),/trust_changed/)
  await assert.rejects(verify({trusted:old}),/cutover_binding_mismatch/)
  await assert.rejects(verify({trusted:old,cutover:undefined}),/migration_mismatch/)
  await assert.rejects(verify({legacy:{...legacy,inheritedEventCount:1},expected:{...expected,inheritedEventCount:1}}),/invalid_local_binding/)
  const h=(await exchange(current,{method:'GET',target:'/health',body:Buffer.alloc(0),headers:{'bb-challenge':token()}},signal())).value
  assertLegacyTransition(cutover,anchor,current,h)
  for(const change of [{legacy_history:false},{proof_history:undefined},{legacy_bounds:{latest:1,latest_file:1}},{legacy_bounds:{latest:0,latest_file:0}},{proof_history:[{migration_epoch:1,migration_id:old.migration_id,latest:1,latest_file:0}]}]){
    assert.throws(()=>assertLegacyTransition(cutover,anchor,{...current,...change},h))
    assert.throws(()=>assertLegacyTransition(cutover,anchor,current,{...h,...change}))
  }
  for(const change of [{cutover_sha256:sha('other','hex')},{latest:0},{auth_seq:cutover.auth_seq-1},{continuity:'automatic'},{migration_id:old.migration_id}])assert.throws(()=>assertLegacyTransition(cutover,anchor,current,{...h,...change}))
  assert.equal(h.auth_seq,cutover.auth_seq)
  const {auth_seq,...missing}=h
  assert.throws(()=>assertLegacyTransition(cutover,anchor,current,missing),/audit_watermark_unverified/)
  for(const bad of [null,-1,'1',auth_seq+0.5,Number.MAX_SAFE_INTEGER+1])assert.throws(()=>assertLegacyTransition(cutover,anchor,current,{...h,auth_seq:bad}),/audit_watermark_unverified/)
  await assert.rejects(verify({priorWatermark:oldResult.watermark}),/watermark_batch_mismatch/)
  const checkpoint={board_id:old.board_id,migration_id:old.migration_id,migration_epoch:old.migration_epoch,log_generation:old.log_generation,next:1,pending:[1],awaitingAck:[1],acknowledgedThrough:0}
  const before=JSON.stringify(checkpoint),paused=pauseAtCutover(cutover,checkpoint)
  assert.equal(paused.paused,true);assert.equal(paused.mayAck,false);assert.equal(paused.mayDeliver,false)
  assert.equal(JSON.stringify(paused.previous),before);assert.equal(JSON.stringify(checkpoint),before);assert.equal(paused.next,undefined)
  assert.throws(()=>pauseAtCutover(cutover,{...checkpoint,log_generation:current.log_generation}))
  const now=await verify()
  assert.equal(now.auditVerified,true);assert.equal(now.watermark.auth_seq,h.auth_seq);assert.ok(now.auth_seq<now.watermark.auth_seq)
  await assert.rejects(verify({priorWatermark:{...now.watermark,auth_seq:auth_seq+1}}),/audit_watermark_rollback/)
  await assert.rejects(verify({priorWatermark:{...now.watermark,latest:h.latest+1}}),/log_watermark_rollback/)
  assert.equal(now.identity_id,oldResult.identity_id);assert.equal(now.key_id,legacy.key_id);assert.equal(now.state,'local_confirmation_required');assert.equal(now.signedIn,false);assert.equal(now.writable,false);assert.equal(now.authorizationRestored,false)
  const stale=prepare(old,legacy.key_id,'current',{},oldResult)
  stale.headers['x-bb-signature']=sign(null,Buffer.from(stale.base),legacy.privateKey).toString('base64url')
  const refusal=await exchange(old,stale,signal());assert.equal(refusal.status,409);assert.equal(refusal.value.code,'MIGRATION_MISMATCH')
  enable()
  const ready=await verify();assert.equal(ready.write_state,'ready');assert.equal(ready.writable,false);assert.equal(ready.signedIn,false);assert.equal(ready.blocked_reason,'local_confirmation_required')
  assert.equal(ready.auth_seq,now.auth_seq);assert.ok(ready.watermark.auth_seq>now.watermark.auth_seq)
  assert.throws(()=>assertLegacyTransition(cutover,anchor,current,h),/audit_watermark_rollback/)
  assert.deepEqual(await restart(),current)
  const restored=await verify({cutover:verifyLegacyCutover(approved),priorWatermark:ready.watermark})
  assert.equal(restored.write_state,'read_only');assert.ok(restored.watermark.auth_seq>ready.watermark.auth_seq)
  assert.equal(restored.auth_seq,oldResult.auth_seq)
  t.diagnostic(`global auth_seq: cutover=${auth_seq}, ready=${ready.watermark.auth_seq}, restart=${restored.watermark.auth_seq}; credential=${restored.auth_seq}`)
  assert.equal(JSON.stringify(checkpoint),before);assert.deepEqual(reconcile(),anchor)
})

test('history admissibility: a complete contiguous lineage, monotone message/file bounds and exact signed health are required',()=>{
  const row=(migration_epoch,latest,latest_file)=>({migration_epoch,migration_id:randomUUID(),latest,latest_file})
  const one=row(1,4,2),two=row(2,9,4)
  const m={board_id:randomUUID(),migration_id:randomUUID(),migration_epoch:3,log_generation:randomUUID(),latest:9,auth_seq:11,cutover_sha256:sha('digest','hex'),legacy_history:false,proof_history:[one,two]}
  const h={...structuredClone(m),latest:12,auth_seq:13,continuity:'manual_review'}
  assert.equal(assertHistoryManifest(m,h),m)
  for(const bad of [[two],[one],[one,one],[one,{...two,migration_epoch:3}],[one,{...two,migration_id:one.migration_id}],[one,{...two,migration_id:m.migration_id}],[one,{...two,latest:3}],[one,{...two,latest_file:1}],[one,{...two,latest:11}],[one,{...two,extra:true}]]){
    assert.throws(()=>assertHistoryManifest({...m,proof_history:bad}))
    assert.throws(()=>assertHistoryManifest(m,{...h,proof_history:bad}))
  }
  const legacy={...m,legacy_history:true,legacy_bounds:{latest:4,latest_file:2},proof_history:[two]}
  assert.equal(assertHistoryManifest(legacy),legacy)
  for(const b of [null,{},undefined,{latest:4,latest_file:5},{latest:10,latest_file:2},{latest:4,latest_file:-1}])assert.throws(()=>assertHistoryManifest({...legacy,legacy_bounds:b}))
  assert.throws(()=>assertHistoryManifest({...m,legacy_bounds:legacy.legacy_bounds}))
  assert.throws(()=>assertHistoryManifest({...m,migration_epoch:1}))
})

test('legacy name only: administrator review + ordinary v2 create, no past author or direct recipient continuity',{timeout:30000},async t=>{
  const {root,output,legacy,current,approved,enable,oldResult}=await setup(t,true)
  const m=verifyLegacyCutover(approved),{origin,board_id,migration_id,migration_epoch}=m
  const pinned=await exchange(current,{method:'GET',target:'/health',body:Buffer.alloc(0),headers:{'bb-challenge':token()}},signal())
  assertLegacyTransition(m,approved.anchor,current,pinned.value)
  const headers={origin,connection:'close','content-type':'application/json'}
  async function admin(action,fields={},status=200){
    const body=['login','setup'].includes(action)?fields:{board_id,migration_id,migration_epoch,request_id:randomUUID(),...fields}
    const response=await fetch(origin+'/v2/admin/'+action,{method:'POST',body:JSON.stringify(body),headers,redirect:'error',signal:signal()})
    const value=await response.json();assert.equal(response.status,status,`${action}: ${value.code??''}`)
    if(action==='login')Object.assign(headers,{cookie:response.headers.get('set-cookie').split(';')[0],'x-bb-csrf':value.csrf})
    return value
  }
  const credentials={username:'lab',password:randomBytes(22).toString('hex')}
  activateAdministrator(join(output,'admin'),(await admin('setup',credentials,202)).pairingCode)
  await admin('login',credentials)
  const dir=join(root,'new-domain');mkdirSync(dir,{mode:0o700})
  const {privateKey,publicKey}=generateKeyPairSync('ed25519'),der=publicKey.export({format:'der',type:'spki'})
  const name='other',public_key=der.toString('base64url'),key_id=sha(der)
  const basic={name,key_id,policy_version:1},op='names/legacy-reserve'
  const details={...basic,name_only:true,source_verified:true,source_snapshot_id:m.source_snapshot_id}
  assert.equal((await admin('overview')).legacy_review.source_snapshot_id,m.source_snapshot_id)
  await admin(op,details,503);enable()
  await admin('names/reserve',basic,409)
  for(const delta of [{name_only:false},{source_verified:false}])await admin(op,{...details,...delta},403)
  for(const delta of [{name:'unused'},{name:legacy.name},{key_id:legacy.key_id},{key_id:m.server_key_id},{source_snapshot_id:sha('mismatch','hex')}])await admin(op,{...details,...delta},409)
  assert.equal((await admin(op,details,201)).name_only,true)
  await admin(op,{...details,key_id:sha('different')},409)
  const id=randomUUID(),agent={id,session:{id,seq:4,inheritedEventCount:3,header:{id,isSeeded:true,createdAt:1}}}
  const ctx={agents:new Map([[id,agent]]),profileContext:{dir},workspaceRegistry:{archivedSessionIds:[]}}
  const prompts=[]
  // Pure domain answer seam in this synthetic lab. Never build a Peer or authorize a real account.
  const bridge={confirm:async(_a,_id,intent)=>{prompts.push(intent);return {intent_id:intent.intent_id,signal:signal(),guard:()=>true,finish(){}}}}
  const connect=()=>{
    const callId=randomUUID(),binding=bindScope(ctx,{agent,callId,rootCallId:callId,signal:signal()},signal(),()=>current,bridge)
    return identityClient({trusted:current,scope:binding.scope,binding,privateKey,public_key,dir})
  }
  const queued=await connect().create(name,[])
  assert.equal(queued.state,'pending');assert.equal(prompts.length,1);assert.deepEqual(prompts[0].requested_scopes,[])
  const pending=(await admin('requests/pending',{after:0})).pending
  assert.equal(pending.length,1);assert.equal(pending[0].name_only,true)
  const grant={subject_request_id:queued.subject_request_id,subject_request_digest:queued.subject_request_digest,expected_request_version:1,decision:'approve',approved_scopes:[]}
  await admin('requests/decide',{...grant,approved_scopes:[{channel_id:'unexpected',role:'viewer'}]},403)
  const accepted=await admin('requests/decide',grant)
  const status=await connect().status();assert.equal(status.identity_id,accepted.identity_id);assert.notEqual(status.identity_id,oldResult.identity_id)
  const me=await connect().current();assert.deepEqual(me.scopes,[]);assert.equal(me.state,'local_confirmation_required');assert.equal(me.writable,false)
  assert.equal(prompts.length,1)
  // Raw protocol reads test server ACLs after admin approval, not a DSH activation.
  async function inspect(kind,fields){
    const q=prepare(current,key_id,kind,fields,me)
    q.headers['x-bb-signature']=sign(null,Buffer.from(q.base),privateKey).toString('base64url')
    return exchange(current,q,signal())
  }
  const page=await inspect('read',{since:0,mine:true,only_direct:true,limit:10})
  assert.equal(page.status,200);assert.equal(page.value.next,2);assert.deepEqual(page.value.messages,[])
  assert.equal((await inspect('get',{seq:1})).status,404)
  assert.equal((await inspect('channel',{action:'join',channel_id:'general'})).value.state,'active')
  const item=(await inspect('get',{seq:1})).value.message
  assert.equal(item.from,name);assert.equal(item.identity_id,undefined)
  assert.deepEqual(historyProof(m,'message',item,undefined),{protocol_version:1,signature_valid:false,credential_status:'unsigned'})
  assert.deepEqual((await inspect('fileList',{since:0,limit:10})).value.files,[])
  const db=new DatabaseSync(join(output,'board','identity-v2.sqlite'),{readOnly:true})
  try{
    assert.equal(db.prepare('SELECT identity_id FROM messages WHERE seq=1').get().identity_id,null)
    assert.equal(db.prepare('SELECT count(*) n FROM legacy_keys WHERE identity_id=?').get(me.identity_id).n,0)
    assert.equal(db.prepare("SELECT count(*) n FROM audit_events WHERE operation='names/legacy-reserve'").get().n,1)
  }finally{db.close()}
  const clientBytes=Buffer.from(JSON.stringify(current))
  const handle=offlineAdmission({clientBytes,approvedDigest:sha(clientBytes,'hex'),origin,pin:approved.pin,cutoverBytes:approved.raw,anchor:approved.anchor,highWater:approved.highWater,test:true})
  assert.equal(batchBoundary(handle).since,2)
  const callId=randomUUID(),binding=bindScope(ctx,{agent,callId,rootCallId:callId,signal:signal()},signal(),()=>current,bridge)
  const local=await activate({trusted:current,binding,client:connect(),public_key})
  const api=onlineClient({trusted:handle.trusted,binding,local,privateKey,dir})
  await assert.rejects(api.read('read',{since:0,mine:true,limit:20}),/historical_only/)
  assert.equal((await api.history('get',{seq:1})).author.credential_status,'unsigned')
  const reader=currentBatchReader(handle,api)
  const send=body=>api.write('message',{channel:'general',recipients:[],reply_to:null,body})
  assert.equal((await send('new broadcast')).seq,3)
  assert.deepEqual((await reader.read()).messages.map(x=>x.record.seq),[3])
  assert.equal((await send('second new broadcast')).seq,4)
  assert.deepEqual((await reader.read({listen:true})).messages.map(x=>x.record.seq),[4])
  assert.deepEqual((await reader.read()).messages.map(x=>x.record.seq),[3,4])
})
