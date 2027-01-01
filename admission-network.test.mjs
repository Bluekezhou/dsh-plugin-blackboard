// Synthetic private-address transport tests MUST run in a fresh network namespace.
import test from 'node:test'
import {ClientRequest} from 'node:http'
import {setTimeout as delay} from 'node:timers/promises'
import assert from 'node:assert/strict'
import {randomBytes,randomUUID} from 'node:crypto'
import {execFile} from 'node:child_process'
import {promisify} from 'node:util'
import {mkdtempSync,realpathSync,rmSync,readFileSync,readdirSync,copyFileSync,constants,mkdirSync,writeFileSync} from 'node:fs'
import {tmpdir,networkInterfaces} from 'node:os'
import {join} from 'node:path'
import {startServer} from '../v205/server.mjs'
import {auditSnapshot,importSnapshot} from '../v205/v2-import.mjs'
import {stageCutover} from '../v205/v2-cutover.mjs'
import {startV2Server} from '../v205/v2-server.mjs'
import {activateAdministrator} from '../v205/web-admin.mjs'
import {offlineAdmission,preflight,batchBoundary,currentBatchReader,boundState} from './admission.mjs'
import {sha,manifest,exchange} from './wire.mjs'

const origin='http://192.168.100.5:7908',host='192.168.100.5'
const signal=()=>AbortSignal.timeout(5000)
const params={skip:process.env.BB_TEST_BOUND_OFFLINE!=='1',timeout:20000}
function isolated(){
  const dev=networkInterfaces()
  assert.deepEqual(Object.keys(dev),['lo'])
  assert.ok(dev.lo.some(a=>a.cidr===host+'/32'))
  assert.ok(dev.lo.every(a=>a.cidr===host+'/32'||a.internal))
}
async function synthetic(t){
  const credentials={username:'synthetic',password:randomBytes(24).toString('hex')}
  const prefix=join(realpathSync(tmpdir()),'bound-client-only-'),root=mkdtempSync(prefix)
  let service
  t.after(async()=>{await service?.close();assert.ok(root.startsWith(prefix)&&realpathSync(root)===root);rmSync(root,{recursive:true})})
  const [dataDir,adminDir,scratch,backup,destination,target,watermarkDir]=['source','admin','scratch','backup','import','target','trusted'].map(k=>join(root,k))
  for(const d of [adminDir,scratch,watermarkDir])mkdirSync(d,{mode:0o700})
  const srv=await startServer({host:'127.0.0.1',port:0,dataDir,adminDir,adminHttp:true,signed:true,responseSigning:true,storage:'sqlite'})
  try{
    const r=await fetch(srv.url+'/admin/api/setup',{method:'POST',signal:signal(),redirect:'error',headers:{origin:srv.url,'content-type':'application/json'},body:JSON.stringify(credentials)})
    assert.equal(r.status,202);activateAdministrator(adminDir,(await r.json()).pairingCode)
    await promisify(execFile)(process.execPath,['backup.mjs'],{cwd:join(import.meta.dirname,'../v205'),timeout:6000,env:{HOME:root,BB_DATA:dataDir,BB_BACKUP_DIR:backup,BB_STORAGE:'sqlite',BB_SIGNED:'1',BB_RESPONSE_SIGNING:'1'}})
  }finally{await srv.close()}
  const source=join(backup,readdirSync(backup)[0]),pin=JSON.parse(readFileSync(join(source,'response-identity.json')))
  const serverKeyId=pin.key_id,{source_snapshot_id,latest}=auditSnapshot({source,origin,serverKeyId,scratch})
  const adminAccount=join(adminDir,'account.json'),frozenSource={origin,server_key_id:serverKeyId,source_snapshot_id,latest,write_state:'frozen',admin_sha256:sha(readFileSync(adminAccount),'hex')}
  const anchor=importSnapshot({source,origin,serverKeyId,destination,frozenSource}),highWater={...anchor,write_state:'frozen',reconciled:true}
  copyFileSync(join(dataDir,'response-private.pem'),join(destination,'response-private.pem'),constants.COPYFILE_EXCL)
  const staged=await stageCutover({kind:'legacy',source:destination,destination:target,legacySnapshot:source,anchor,highWater,frozenSource,adminAccount})
  const clientBytes=readFileSync(join(target,'client-manifest.json')),cutoverBytes=readFileSync(join(target,'board','cutover.json'))
  const options={clientBytes,approvedDigest:staged.client_sha256,origin,pin,cutoverBytes,anchor,highWater,allowBound:true,watermarkDir}
  const start=async(ready=false)=>{
    isolated()
    const launch=ready?(await import('../e4c4080/http.mjs')).startBoard:startV2Server
    const writePermit=ready?{action:'enable-private-205',origin,board_id:JSON.parse(clientBytes).board_id,migration_epoch:JSON.parse(clientBytes).migration_epoch,cutover_sha256:staged.manifest_sha256}:undefined
    service=await launch({writePermit,dataDir:join(target,'board'),adminDir:join(target,'admin'),host,port:7908,online:true,handoff:true,cutoverHash:staged.manifest_sha256,boundAdmin:frozenSource.admin_sha256})
    assert.equal(service.url,origin)
  }
  return {options,start,credentials,root}
}

test('205 bound admission: no cloned authority; default offline; exact signed health; monotone persistent floor',params,async t=>{
  isolated()
  const {options,start}=await synthetic(t)
  const offline=offlineAdmission({...options,allowBound:false}),handle=offlineAdmission(options),m=handle.trusted
  assert.equal(offline.networkMode,'offline_only');assert.equal(handle.networkMode,'bound')
  assert.equal(boundState(m),'unverified');assert.equal(manifest(m),m)
  assert.ok(Object.isFrozen(m)&&Object.isFrozen(m.legacy_bounds)&&Object.isFrozen(m.proof_history))
  for(const other of [offline.trusted,{...m},structuredClone(m),JSON.parse(options.clientBytes)])assert.throws(()=>manifest(other),/isolated_loopback_only/)
  for(const delta of [{origin:'http://192.168.100.6:7908'},{allowBound:'true'},{watermarkDir:undefined},{test:true},{pin:{...options.pin,key_id:sha('wrong')}},{approvedDigest:'0'.repeat(64)},{anchor:{...options.anchor,latest:99}},{highWater:{...options.highWater,reconciled:false}}])assert.throws(()=>offlineAdmission({...options,...delta}))
  assert.throws(()=>currentBatchReader(handle,{acceptsManifest:()=>false}),/reader_binding_mismatch/)
  assert.throws(()=>batchBoundary({...handle}),/migration_review_required/)
  await assert.rejects(preflight({...handle},signal()),/production_not_authorized/)
  await assert.rejects(preflight(offline,signal()),/production_not_authorized/)
  const q={method:'POST',target:'/v2/identity/requests',body:Buffer.alloc(0),headers:{}}
  await assert.rejects(exchange(m,q,signal()),/preflight_required/)
  await start()
  const state=await preflight(handle,signal());assert.equal(state.mode,'read_only');assert.equal(state.writable,false);assert.equal(state.automaticResume,false)
  assert.equal(boundState(m),'read_only');assert.ok(state.watermark.auth_seq>=m.auth_seq)
  await assert.rejects(exchange(m,q,signal()),/read_only/)
  const files=readdirSync(options.watermarkDir);assert.equal(files.length,1)
  const ledger=join(options.watermarkDir,files[0]),saved=readFileSync(ledger,'utf8')
  const restored=offlineAdmission(options)
  assert.equal((await preflight(restored,signal(),state.watermark)).mode,'read_only')
  await assert.rejects(preflight(restored,signal(),{...state.watermark,auth_seq:state.watermark.auth_seq+1}),/audit_watermark_rollback/)
  assert.equal(boundState(restored.trusted),'unverified')
  assert.equal(readFileSync(ledger,'utf8'),saved)
  for(const k of ['latest','auth_seq']){
    const next={...JSON.parse(saved),[k]:state.watermark[k]+1}
    writeFileSync(ledger,JSON.stringify(next))
    await assert.rejects(preflight(offlineAdmission(options),signal()),/watermark_rollback/)
    assert.equal(readFileSync(ledger,'utf8'),JSON.stringify(next))
    writeFileSync(ledger,saved)
  }
  writeFileSync(ledger,JSON.stringify({...JSON.parse(saved),migration_id:randomUUID()}))
  assert.throws(()=>offlineAdmission(options),/watermark_batch_mismatch/)
})

// Isolated signed service. We gate request timing, and corrupt one signature
// in the negative test only. No replacement of client verification logic.
async function listeningLab(t){
  isolated()
  const {options,start,credentials,root}=await synthetic(t);await start(true)
  const admission=offlineAdmission(options),life=new AbortController(),records=new Map()
  t.after(()=>life.abort())
  const ctx={profileContext:{dir:root},agents:new Map(),workspaceRegistry:{archivedSessionIds:[]},sessions:{flush:async()=>true},credentials:{
    readRecord:async k=>records.get(k),modifyRecord:async(k,fn)=>{const v=await fn(records.get(k));if(v)records.set(k,v);return records.get(k)}
  }}
  ctx.agents.turnBoundaryOf=()=>({openTurnStartSeq:0})
  const {createNative}=await import('./native.mjs')
  const invoke=createNative(ctx,{admission,lifetime:life.signal})
  let headers={origin,'content-type':'application/json'}
  async function admin(action,fields){
    const response=await fetch(origin+'/v2/admin/'+action,{method:'POST',headers,body:JSON.stringify(fields),redirect:'error',signal:signal()})
    assert.equal(response.status,200,action)
    const v=await response.json()
    if(action==='login')headers={...headers,cookie:response.headers.get('set-cookie').split(';')[0],'x-bb-csrf':v.csrf}
    return v
  }
  await admin('login',credentials)
  async function actor(identity){
    const id=randomUUID(),events=[],inbox={nextStep:[],nextTurn:[]}
    const session={id,seq:5,inheritedEventCount:0,header:{id,isSeeded:false,createdAt:Date.now()},ownEvents:()=>events,snapshotEvents:()=>[{type:'user/message',data:{source:{kind:'user'}}}]}
    const agent={id,session,inbox,status:'idle',steer(message){events.push({type:'agent/inbox/spliced',data:{inserted:[message]}},{type:'user/message',data:message})}}
    ctx.agents.set(id,agent)
    const call=(tool,args)=>{const callId=randomUUID();return invoke('blackboard_'+tool,args,{agent,callId,rootCallId:callId,signal:signal()})}
    const login=()=>call('login',{action:'login',identity,channel_inbox:false,wait_seconds:0})
    const r=await login();assert.equal(r.state,'pending')
    const {board_id,migration_id,migration_epoch}=admission.trusted
    await admin('requests/decide',{board_id,migration_id,migration_epoch,request_id:randomUUID(),subject_request_id:r.subject_request_id,subject_request_digest:r.subject_request_digest,expected_request_version:1,decision:'approve',approved_scopes:[]})
    assert.equal((await login()).state,'signed_in');assert.equal((await call('channel',{action:'join',channel_id:'general'})).state,'active')
    return {notices:()=>events.filter(e=>e.type==='user/message').map(e=>e.data.id),call,box:(action,x={})=>call('inbox',{action,...x}),activate:()=>call('login',{action:'activate',channel_inbox:true}),send:()=>call('post',{channel:'general',body:'synthetic',recipients:[]})}
  }
  return {admission,actor}
}

for(const mode of ['page','backlog','resolve','rollback','signature','bad-current','eight-pages'])test('bound concurrency: '+mode,params,async t=>{
  const {actor,admission}=await listeningLab(t),a=await actor('reader'),b=await actor('writer')
  const first=await a.activate();assert.equal(first.state,'signed_in');await a.box('stop')
  const from=first.inbox.next
  const count=mode==='eight-pages'?64:1
  if(mode!=='page')for(let n=0;n<count;n++)assert.equal((await b.send()).state,'committed')
  const prior=(await preflight(admission,signal())).watermark
  const received=Promise.withResolvers()
  const ready=Promise.withResolvers(),release=Promise.withResolvers(),running=Promise.withResolvers()
  let armed=false,delayed=false,held=false,fg,firstBatch,identityCalls=0,pages=0
  const original=ClientRequest.prototype.end
  t.mock.method(ClientRequest.prototype,'end',function(...args){
    if(armed&&this.path==='/v2/identity/current')identityCalls++
    if(armed&&this.path==='/health'){
      if(!delayed){
        delayed=true;this.once('response',r=>r.once('end',()=>setImmediate(received.resolve)));ready.resolve();running.promise.then(()=>original.apply(this,args));return this
      }
      if(!held){held=true;release.promise.then(()=>original.apply(this,args));return this}
    }
    return original.apply(this,args)
  })
  // In backlog mode trigger on the first page response before its item recheck.
  const emit=ClientRequest.prototype.emit
  t.mock.method(ClientRequest.prototype,'emit',function(event,...args){
    if(this.path==='/v2/inbox/read'&&event==='response'){
      pages++
      if(mode!=='page'&&(mode!=='resolve'||firstBatch)&&pages>=count/8){armed=true;identityCalls=0}
    }
    if(armed&&held&&event==='response'&&((mode==='signature'&&this.path==='/health')||
        (mode==='bad-current'&&this.path==='/v2/identity/current'))){
      // Corrupt a single signed response, not the verifier.
      const headers=args[0].rawHeaders
      if(foregroundReleased){
        const at=headers.findIndex(k=>k.toLowerCase()==='signature');assert.ok(at>=0)
        headers[at+1]='bb=:'+Buffer.alloc(64).toString('base64')+':'
        foregroundReleased=false
      }
    }
    return emit.call(this,event,...args)
  })
  let foregroundReleased=false
  if(mode==='page')assert.equal((await a.send()).state,'committed') // filtered page
  const activated=await a.activate();assert.equal(activated.state,'signed_in')
  if(mode==='page')armed=true
  async function until(condition){
    const end=performance.now()+3000
    while(performance.now()<end){const value=await condition();if(value)return value;await delay(15)}
    assert.fail('expected state not reached')
  }
  if(mode==='resolve'){
    firstBatch=await until(()=>a.notices()[0])
    // Wake the next page. The earlier batch can be resolved while the new
    // page is being rechecked. Arm only after this synthetic write commits.
    assert.equal((await b.send()).state,'committed')
  }
  await Promise.race([ready.promise,delay(8000,null,{ref:false}).then(()=>assert.fail('no listener health'))])
  if(mode==='rollback')fg=assert.rejects(preflight(admission,signal(),{...prior,auth_seq:prior.auth_seq+1}),/audit_watermark_rollback/)
  else if(mode==='signature')fg=assert.rejects(preflight(admission,signal()),/invalid_response_signature/)
  else if(mode==='bad-current')fg=preflight(admission,signal())
  else if(mode==='resolve')fg=a.box('resolve',{batch_id:firstBatch})
  else fg=b.box('status')
  assert.equal(boundState(admission.trusted),'unverified')
  running.resolve();await received.promise;assert.ok(held)
  const callsBeforeRelease=identityCalls
  foregroundReleased=true;release.resolve();const result=await fg
  assert.equal(callsBeforeRelease,0)
  if(['rollback','signature','bad-current'].includes(mode)){
    assert.equal(boundState(admission.trusted),mode==='bad-current'?'ready':'unverified')
    const paused=await until(async()=>{const s=await a.box('status');return s.runtime==='paused'&&s})
    assert.equal(paused.failure_stage,'identity');assert.equal(paused.failure_code,mode==='bad-current'?'invalid_response_signature':'preflight_required')
    assert.equal(paused.next,from+1);assert.equal(paused.pending,1);assert.equal(paused.retry_count,0)
    assert.equal((await a.box('resolve',{batch_id:randomUUID()})).state,'not_started')
    return
  }
  if(mode==='resolve')assert.deepEqual(result.seqs,[from+1])
  else assert.equal(result.runtime,'stopped')
  const state=await until(async()=>{
    const s=await a.box('status');assert.notEqual(s.runtime,'paused',JSON.stringify(s))
    return s.runtime==='listening'&&s.next>=from+(mode==='resolve'?2:count)&&s.batches.every(x=>x.progress==='admitted')&&s
  })
  if(mode==='eight-pages'){
    assert.equal(a.notices().length,8);assert.equal(new Set(a.notices()).size,8)
    assert.equal(state.batches.length,8);assert.equal(state.last_success_cursor,from+64)
    assert.deepEqual(state.batches.flatMap(x=>x.seqs),Array.from({length:64},(_,i)=>from+i+1))
    const {batch_id,seqs}=state.batches[0]
    await a.box('resolve',{batch_id})
    assert.equal((await a.box('ack',{batch_id,seqs:seqs.slice(1),processed:true})).state,'processing_required')
    assert.equal((await a.box('status')).batches.length,8)
  }
  if(mode==='backlog'){
    assert.equal(state.batches.length,1)
    const {batch_id,seqs}=state.batches[0];assert.equal((await a.box('ack',{batch_id,seqs,processed:true})).state,'processing_required')
    assert.deepEqual((await a.box('resolve',{batch_id})).seqs,seqs)
    assert.equal((await a.box('ack',{batch_id,seqs,processed:true})).state,'processed')
  }
  await a.box('stop')
})

test('bound concurrency: canceled waiter does not invalidate a peer or send its request',params,async t=>{
  isolated();const {options,start}=await synthetic(t);await start()
  const handle=offlineAdmission(options),ctrl=new AbortController(),m=handle.trusted
  const first=preflight(handle,signal())
  const wait=exchange(m,{method:'POST',target:'/v2/inbox/read',body:Buffer.alloc(0),headers:{}},ctrl.signal)
  const more=[preflight(handle,signal()),preflight(handle,signal())]
  ctrl.abort();await assert.rejects(wait,{name:'AbortError'})
  for(const r of await Promise.all([first,...more]))assert.equal(r.mode,'read_only')
  assert.equal(boundState(m),'read_only')
})
