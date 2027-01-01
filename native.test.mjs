// Synthetic domains only. Exercise the actual dispatcher and temporary SDK credential store,
// never the real Web Profile, a fabricated principal, or a browser.
import test from 'node:test'
import assert from 'node:assert/strict'
import {randomUUID} from 'node:crypto'
import {setTimeout as delay} from 'node:timers/promises'
import {join,dirname} from 'node:path'
import {readFileSync,readdirSync,writeFileSync,chmodSync,mkdirSync} from 'node:fs'
import {createRequire} from 'node:module'
import {pathToFileURL} from 'node:url'
import {lab205} from './lab205.mjs'
import {createNative,definitions} from './native.mjs'
import {offlineAdmission,missingInboxCapabilities} from './admission.mjs'
import {credentialKey} from '@deepseek-ai/dsh-credentials'

import {legacyEvidence} from './index.mjs'
import {sha} from './wire.mjs'

const sdk=process.env.BB_TEST_SDK
const opts={skip:!sdk,timeout:30000}
const oldOnlineFlags={channel_invite_by_name:false,identity_v2:true,signed_requests:true,signed_responses:true,signed_messages:true,signed_notes:true,search:true,
 files:true,operation_status:true,long_poll:true,legacy_name_application:false,channel_inbox:false,channel_lifecycle:false,channel_decision_cas:false}
function command(agent,text,kind='user',metadata={rpcId:randomUUID(),clientTimeZone:'Asia/Shanghai'}){
 agent.session.snapshotEvents=()=>[{type:'user/message',data:{source:{kind,...metadata},content:[{type:'text',text}]}}]
}
// First current snapshot and two rechecks, then authorization snapshot and its
// two rechecks. Inject a mutation before the last, post-authorization snapshot.
function duringMigration(ctx,slot,fn){
 const original=ctx.credentials.readRecord;let count=0
 ctx.credentials.readRecord=async key=>{
   if(key===slot&&++count===6){ctx.credentials.readRecord=original;await fn()}
   return original(key)
 }
}
function originalContents(dir){
  const out=[]
  for(const e of readdirSync(dir,{withFileTypes:true}).sort((a,b)=>a.name.localeCompare(b.name))){
    const file=join(dir,e.name)
    if(e.isDirectory())out.push([e.name,originalContents(file)])
    else {assert.ok(e.isFile());out.push([e.name,sha(readFileSync(file))])}
  }
  return sha(JSON.stringify(out))
}
async function fixture(t,onlineServer){
  if(!onlineServer)onlineServer=(await import('../members/http.mjs')).startBoard
  const {resolve}=createRequire(join(sdk,'package.json'))
  const load=name=>import(pathToFileURL(resolve('@deepseek-ai/'+name)))
  const {Context,Service}=await load('cordis'),{LocalCredentialProvider}=await load('dsh-credentials-local')
  const disposers=[]
  // Release provider before lab205 removes its private scratch directory.
  const lab=await lab205({after:fn=>disposers.push(fn)},onlineServer)
  const life=new AbortController()
  t.after(async()=>{life.abort();for(const off of disposers.reverse())await off()})
  const {dir,origin,approved:{raw:cutoverBytes,pin,anchor,highWater},clientBytes,approvedDigest}=lab
  const source=join(dirname(dir),'legacy'),snapshot=originalContents(source)
  const admission=offlineAdmission({clientBytes,approvedDigest,origin,pin,cutoverBytes,anchor,highWater,test:true})
  const c=new Context(),store=new LocalCredentialProvider(c,{path:join(dir,'temporary.yaml'),watch:false})
  disposers.push(()=>c.fiber.dispose())
  for await(const off of store[Service.init]())disposers.push(off)
  const accesses=[],ctx={profileContext:{dir},agents:new Map(),workspaceRegistry:{archivedSessionIds:[]},sessions:{flush:async()=>true},credentials:{
    readRecord:async key=>{accesses.push(['read',key]);return store.readRecord(key)},
    modifyRecord:async(key,fn)=>{accesses.push(['modify',key]);return store.modifyRecord(key,fn)}
  }}
  ctx.agents.turnBoundaryOf=()=>({openTurnStartSeq:0})
  const actor=seeded=>{
    const id=randomUUID(),inbox={nextStep:[],nextTurn:[]},events=[]
    const session={id,seq:7,inheritedEventCount:seeded?4:0,header:Object.freeze({id,createdAt:Date.now(),isSeeded:seeded}),ownEvents:()=>events}
    session.snapshotEvents=()=>[{type:'user/message',data:{source:{kind:'user'}}}]
    const a={id,session,inbox,status:'idle',inject(message){inbox.nextStep.push(message);events.push({type:'agent/inbox/spliced',data:{inserted:[message]}})}}
    ctx.agents.set(id,a);return a
  }
  const A=actor(false),B=actor(true),intents=[]
  const bridge={confirm:async(agent,callId,intent,signal,guard)=>{
    assert.equal(intent.sessionId,agent.id);assert.equal(intent.callId,callId);assert.ok(guard());intents.push(intent.operation)
    return {intent_id:intent.intent_id,signal,guard,finish(){}}
  }}
  const fresh=consent=>createNative(ctx,{admission,bridge:consent?bridge:undefined,lifetime:life.signal})
  const dispatch=fresh(true),denied=fresh(false)
  async function call(a,name,args={},use=dispatch){
    const callId=randomUUID(),signal=AbortSignal.timeout(6500)
    const value=await use('blackboard_'+name,args,{agent:a,signal,callId,rootCallId:callId})
    assert.doesNotMatch(JSON.stringify(value),/privatePem|privateKey|BEGIN PRIVATE|"secret"|"intent_id"|"sessionId"|"profile"/)
    return value
  }
  const login=(a,args,use)=>call(a,'login',args,use)
  async function enroll(a,identity,reserve=true){
    const prepared=await login(a,{action:'prepare',identity});assert.equal(prepared.state,'prepared')
    assert.equal(prepared.name,identity);assert.match(prepared.key_id,/^[a-zA-Z0-9_-]{43}$/)
    if(reserve)await lab.admin('names/reserve',{name:identity,key_id:prepared.key_id,policy_version:1},201)
    const request=await login(a,{action:'submit'},denied);assert.equal(request.state,'pending')
    assert.equal((await login(a,{action:'status'})).state,'pending')
    assert.equal((await login(a,{action:'submit'})).state,'query_original_only')
    await lab.admin('requests/decide',{subject_request_id:request.subject_request_id,subject_request_digest:request.subject_request_digest,expected_request_version:request.request_version,decision:'approve',approved_scopes:[]})
    assert.equal((await login(a,{})).state,'local_confirmation_required')
    assert.equal((await login(a,{action:'activate'},fresh(false))).state,'signed_in')
    const result=await login(a,{action:'activate'});assert.equal(result.state,'signed_in');assert.equal(result.key_id,prepared.key_id)
    return result
  }
  return {A,B,actor,ctx,call,login,denied,fresh,accesses,lab,enroll,intents,admission,bridge,life,unchanged:()=>assert.equal(originalContents(source),snapshot)}
}

test('native 205: real temporary credentials, no owner bypass, isolated new accounts and trusted business roundtrip',opts,async t=>{
 const {A,B,call,login,denied,fresh,accesses,lab,enroll,intents,unchanged}=await fixture(t)
 assert.equal((await login(B,{action:'prepare',identity:'blocked'})).state,'read_only')
 assert.deepEqual(intents,[]);lab.enable()
 B.session.snapshotEvents=()=>[]
 assert.equal((await login(B,{})).state,'unconfigured');assert.ok(accesses.every(([op,k])=>op==='read'&&k.includes('/v2-')))
 const b=await enroll(B,'seeded-test');assert.ok(accesses.every(([,k])=>k.includes('/v2-')||k.includes('/resume-')))
 assert.equal((await login(A,{})).state,'unconfigured')
 const a=await enroll(A,'ordinary-test');assert.notEqual(a.key_id,b.key_id);assert.notEqual(a.identity_id,b.identity_id)
 assert.equal(new Set(accesses.filter(([op,k])=>op==='modify'&&!k.includes('/resume-')).map(([,k])=>k)).size,2)
 assert.ok(!Object.hasOwn(definitions,'blackboard_peer'))
 for(const who of [A,B])assert.equal((await call(who,'channel',{action:'join',channel_id:'general'})).state,'active')
 assert.equal((await call(A,'read',{action:'messages'})).result.next,2)
 assert.equal((await call(A,'read',{action:'messages',since:0})).state,'historical_only')
 const history=await call(A,'read',{action:'history_get',seq:1});assert.equal(history.result.author.credential_status,'unsigned');assert.equal(history.result.verified,false)
 const broadcast=await call(A,'post',{channel:'general',body:'broadcast test',recipients:[]});assert.equal(broadcast.state,'committed');assert.equal(broadcast.seq,3)
 const direct=await call(B,'post',{channel:'general',body:'reply test',recipients:[a.identity_id],reply_to:broadcast.seq});assert.equal(direct.state,'committed')
 const read=await call(A,'read',{action:'messages',mine:true});assert.ok(!Object.hasOwn(read,'untrusted'))
 assert.ok(read.result.messages.every(row=>!Object.hasOwn(row,'untrusted')))
 assert.ok(history.result.historyOnly&&!Object.hasOwn(history.result,'untrusted'))
 assert.deepEqual(read.result.messages.map(r=>r.record.seq),[3,4]);assert.ok(read.result.messages.every(r=>r.verified));assert.equal(read.result.messages[1].record.reply_to,3)
 const op=await call(B,'read',{action:'operation',request_id:direct.request_id});assert.equal(op.seq,4)
 const hits=await call(A,'search',{q:'reply test',type:'message'});assert.equal(hits.result.authorVerified,false);assert.equal(hits.result.results[0].seq,4)
 assert.ok(!Object.hasOwn(hits.result,'untrusted'))
 const channels=await call(A,'channel',{action:'list'});assert.deepEqual(Object.keys(channels),['result']);assert.ok(Array.isArray(channels.result))
 const key='@general/shared/测试';const write=await call(A,'note',{action:'put',key,if_version:0,value:'sample'});assert.equal(write.version,1)
 const note=await call(B,'note',{action:'get',key});assert.equal(note.result.verified,true);assert.equal(note.result.record.value,'sample')
 assert.equal((await call(B,'note',{action:'put',key,if_version:1,value:'confirmed'})).version,2)
 const bytes=Buffer.from([0,255,42,13,10]),sent=await call(A,'file',{action:'upload',name:'test.bin',base64url:bytes.toString('base64url'),audience:{kind:'channel',channel_id:'general'}})
 assert.equal(sent.state,'committed');assert.equal((await call(B,'file',{action:'list'})).result.items[0].record.id,sent.id)
  const dl=await call(B,'file',{action:'download',id:sent.id});assert.deepEqual(dl,{state:'verified_in_memory',size:bytes.length,sha256:sha(bytes,'hex')})
 assert.equal((await call(B,'file',{action:'save',id:'bad'})).state,'invalid_file')

   const saveAt=save_dir=>call(B,'file',{action:'save',id:sent.id,save_dir})
   const destination=lab.dir
 assert.equal((await saveAt('../escape')).state,'invalid_arguments');command(B,'下载第 3 个文件到刚才的目录');const custom=await saveAt(destination)

   assert.equal(custom.state,'saved',JSON.stringify(custom));assert.equal(custom.path,join(destination,sent.id+'.bin'));assert.deepEqual(readFileSync(custom.path),bytes)
   assert.equal((await saveAt(destination)).state,'file_exists')
 command(B,'把它保存下来\n谢谢','session-link');const prompts=intents.length
   const saved=await call(B,'file',{action:'save',id:sent.id});assert.equal(saved.state,'saved');assert.deepEqual(readFileSync(saved.path),bytes);assert.equal(intents.length,prompts)
  assert.equal((await call(B,'file',{action:'save',id:sent.id})).state,'file_exists')
 const replacement=fresh(true)
 assert.equal((await login(A,{action:'status'},replacement)).state,'local_confirmation_required')
 assert.equal((await call(A,'read',{},replacement)).state,'local_confirmation_required')
 await lab.admin('credentials/revoke',{identity_id:b.identity_id,expected_identity_version:(await login(B,{})).identity_version,expected_key_id:b.key_id,expected_credential_version:b.credential_version})
 assert.equal((await login(B,{action:'status'})).state,'revoked')
 const count=intents.length
 assert.equal((await call(A,'post',{channel:'general',body:'denied',recipients:[b.identity_id]})).state,'recipient_unavailable')
 assert.equal(intents.length,count)
 assert.notEqual((await call(B,'post',{channel:'general',body:'forbidden',recipients:[]})).state,'committed');unchanged()
})

test('native output: signed user fields named untrusted remain intact',opts,async t=>{
 const {A,lab,call,enroll}=await fixture(t);lab.enable();await enroll(A,'opaque-test')
 await call(A,'channel',{action:'join',channel_id:'general'})
 const key='@general/opaque',value={untrusted:true,items:[{untrusted:false}],verified:false}
 assert.equal((await call(A,'note',{action:'put',key,value,if_version:0})).state,'committed')
 for(const action of ['get','list','history']){
   const out=await call(A,'note',action==='list'?{action}:{action,key})
   const row=action==='get'?out.result:out.result.items[0]
   assert.ok(!Object.hasOwn(out,'untrusted')&&!Object.hasOwn(row,'untrusted'))
   assert.deepEqual(row.record.value,value);assert.equal(row.verified,action==='get')
 }
})

test('native 205: pinned same-key evidence stays local and requires fresh consent',opts,async t=>{
 const {A,B,ctx,lab,admission,bridge,life,login,intents,accesses,call,unchanged}=await fixture(t)
 lab.enable()
 const {dir:profile,origin,legacy,expected}=lab,{key_id,server_key_id,name}=legacy
 command(A,'迁移黑板身份 '+name)
 const slot=credentialKey('dsh-plugin-blackboard','pilot-'+sha(JSON.stringify([profile,origin,A.id]),'hex'))
 const payload={profile,origin,sessionId:A.id,identity:name,keyId:key_id,serverKeyId:server_key_id,approved:true,privatePem:legacy.privateKey.export({format:'pem',type:'pkcs8'}).toString()}
 await ctx.credentials.modifyRecord(slot,async()=>({kind:'grant',payload}))
 const old=await ctx.credentials.readRecord(slot),path=join(profile,'legacy-audit.json')
 const proof={format:1,cutover_sha256:admission.trusted.cutover_sha256,key_id,registered:expected.rows.length,rows:expected.rows,scopes:expected.scopes,
  binding_sha256:sha(JSON.stringify(['bb-legacy-binding-v1',profile,A.id,A.session.header.createdAt,0,origin,server_key_id,key_id]),'hex')}
 const build=(evidence=proof,consent=bridge)=>{
   const bytes=Buffer.from(JSON.stringify(evidence));writeFileSync(path,bytes,{mode:0o600})
   return createNative(ctx,{admission,bridge:consent,lifetime:life.signal,legacyProvider:legacyEvidence({manifestDir:profile,legacyAuditSha256:sha(bytes,'hex')},admission)})
 }
 const check=async(dispatch,state,action='migration',agent=A)=>{const r=await login(agent,{action},dispatch);assert.equal(r.state,state);return r}
 const probe=await check(undefined,'migration_required')
 assert.deepEqual(probe,{capabilities:{...oldOnlineFlags,direct_application:true,private_channels:true,channel_management:true,identity_succession:true,channel_membership_required:true},state:'migration_required',signedIn:false,writable:false,blocked_reason:'migration_required',key_id,original_pin:'matched',creation_marker:'external_required'})
 assert.deepEqual(intents,[])
 const d=build();await check(d,'migration_required','status');await check(d,'migration_required','login')
 await check(d,'migration_required','migration',B)
 await check(build({...proof,binding_sha256:'0'.repeat(64)}),'invalid_local_binding')
 await check(build({...proof,registered:2}),'mapping_mismatch')
 await check(build({...proof,rows:[]}),'mapping_mismatch')
 await check(build({...proof,scopes:[{channel_id:'general',role:'admin'}]}),'scope_or_version_mismatch')
 await check(d,'mapping_mismatch')
 build();chmodSync(path,0o644);await check(d,'unavailable');chmodSync(path,0o600)
 await check(d,'migration_required','activate')
 const result=await check(d,'local_confirmation_required');assert.equal(result.key_id,key_id);assert.equal(result.identity_id,proof.rows[0][1]);assert.equal(result.signedIn,false)
 await check(d,'local_confirmation_required','status')
 const denied=build(proof,null);command(A,'接着上次的迁移任务继续','session-link');await check(denied,'migration_required','activate');await check(denied,'local_confirmation_required');await check(denied,'signed_in','activate');assert.deepEqual(intents,[])

 const active=await check(d,'signed_in','activate');assert.equal(active.key_id,key_id);assert.deepEqual(intents,[])
 assert.ok(Array.isArray((await call(A,'channel',{action:'list'},d)).result))
 await check(build(),'migration_required','status');assert.deepEqual(await ctx.credentials.readRecord(slot),old)
 assert.equal(accesses.filter(([op,k])=>op==='modify'&&!k.includes('/resume-')).length,1)
  const q=build(proof,null);await check(q,'local_confirmation_required');await check(q,'signed_in','activate')
  const interrupted=build(proof,null);await check(interrupted,'local_confirmation_required')
  duringMigration(ctx,slot,()=>ctx.credentials.modifyRecord(slot,async()=>({kind:'grant',payload:{...payload,disabled:true}})))
  await check(interrupted,'binding_changed','activate')
 await check(interrupted,'invalid_local_binding');assert.equal((await ctx.credentials.readRecord(slot)).payload.disabled,true)
 unchanged()
})

for(const scenario of ['control','message','disconnect','credential','audit'])test('recheck '+scenario,opts,async t=>{
 const {A,B,ctx,lab,admission,bridge,life,enroll,login,intents,accesses,call,unchanged}=await fixture(t)
 lab.enable()
 const {dir:profile,origin,legacy,expected}=lab,{key_id,server_key_id,name}=legacy
 command(A,'迁移黑板身份 '+name)
 const slot=credentialKey('dsh-plugin-blackboard','pilot-'+sha(JSON.stringify([profile,origin,A.id]),'hex'))
 const payload={profile,origin,sessionId:A.id,identity:name,keyId:key_id,serverKeyId:server_key_id,approved:true,privatePem:legacy.privateKey.export({format:'pem',type:'pkcs8'}).toString()}
 await ctx.credentials.modifyRecord(slot,async()=>({kind:'grant',payload}))
 const old=await ctx.credentials.readRecord(slot),path=join(profile,'legacy-audit.json')
 const proof={format:1,cutover_sha256:admission.trusted.cutover_sha256,key_id,registered:expected.rows.length,rows:expected.rows,scopes:expected.scopes,
  binding_sha256:sha(JSON.stringify(['bb-legacy-binding-v1',profile,A.id,A.session.header.createdAt,0,origin,server_key_id,key_id]),'hex')}
 const build=(evidence=proof,consent=bridge)=>{
   const bytes=Buffer.from(JSON.stringify(evidence));writeFileSync(path,bytes,{mode:0o600})
   return createNative(ctx,{admission,bridge:consent,lifetime:life.signal,legacyProvider:legacyEvidence({manifestDir:profile,legacyAuditSha256:sha(bytes,'hex')},admission)})
 }
 const check=async(dispatch,state,action='migration',agent=A)=>{const r=await login(agent,{action},dispatch);assert.equal(r.state,state);return r}
 await enroll(B,'unrelated');await call(B,'channel',{action:'join',channel_id:'general'})
  const d=build(proof,null);await check(d,'local_confirmation_required')
  duringMigration(ctx,slot,async()=>{
    if(scenario==='message')assert.equal((await call(B,'post',{channel:'general',body:'unrelated',recipients:[]})).state,'committed')
    if(scenario==='audit')await lab.admin('names/reserve',{name:'unrelated2',key_id:sha('lab-key'),policy_version:1},201)
    if(scenario==='disconnect')life.abort()
    if(scenario==='credential')await ctx.credentials.modifyRecord(slot,async()=>({kind:'grant',payload:{...payload,disabled:true}}))
  })
  const result=await login(A,{action:'activate'},d)
  assert.equal(result.state,({control:'signed_in',message:'signed_in',audit:'signed_in',disconnect:'session_changed',credential:'binding_changed'})[scenario])
 if(scenario!=='credential')assert.deepEqual(await ctx.credentials.readRecord(slot),old)
 unchanged()
})

test('40de045 direct application remains available but cannot downgrade membership policy',opts,async t=>{
 const {startBoard}=await import('../server/http.mjs')
 const {A,B,call,login,lab,enroll,unchanged}=await fixture(t,startBoard);lab.enable()
 const caps={...oldOnlineFlags,channel_membership_required:false,direct_application:true,private_channels:true,channel_management:false,identity_succession:false}
 assert.deepEqual((await call(A,'read',{action:'health'})).capabilities,caps)
 assert.deepEqual((await login(A,{action:'status'})).capabilities,caps)
 const a=await enroll(A,'direct-new',false),b=await enroll(B,'reserved-existing')
 assert.equal((await call(A,'channel',{action:'create',channel_id:'unsupported'})).state,'unsupported')
 assert.equal((await call(A,'channel',{action:'info',channel_id:'unsupported'})).state,'unsupported')
 assert.equal((await call(A,'read',{action:'messages'})).state,'membership_policy_required')
 assert.equal((await call(A,'post',{channel:'general',recipients:[b.identity_id],body:'blocked'})).state,'membership_policy_required')
 assert.equal((await call(A,'note',{action:'get',key:'@team/k'})).state,'membership_policy_required');unchanged()
})

test('40de045 historical name, occupied name and signed rate limit do not silently resubmit',opts,async t=>{
 const {startBoard}=await import('../server/http.mjs')
 const {actor,login,lab,intents}=await fixture(t,startBoard);lab.enable()
 const apply=async identity=>{
   const who=actor(false),prepared=await login(who,{action:'prepare',identity})
   assert.equal(prepared.capabilities.direct_application,true)
   return [who,await login(who,{action:'submit'})]
 }
 assert.equal((await apply('other'))[1].code,'RESERVATION_REQUIRED')
 assert.equal((await apply('synthetic'))[1].code,'NAME_UNAVAILABLE')
 for(let i=0;i<4;i++)assert.equal((await apply('shared'))[1].state,'pending')
 const [who,r]=await apply('shared');assert.equal(r.code,'RATE_LIMITED');assert.equal(r.state,'rate_limited')
 const n=intents.length,status=await login(who,{action:'status'});assert.equal(status.code,'RATE_LIMITED');assert.equal(intents.length,n)
 const retry=await login(who,{action:'submit'});assert.equal(retry.code,'RATE_LIMITED');assert.notEqual(retry.subject_request_id,r.subject_request_id);assert.equal(intents.length,n)
})
test('legacy server never receives a channel note as a global write',opts,async t=>{
 const {A,lab,enroll,call,intents}=await fixture(t,(await import('../server/http.mjs')).startBoard);lab.enable();await enroll(A,'old-server')
 const n=intents.length
 assert.equal((await call(A,'note',{action:'put',key:'@team/k',value:'private',if_version:0})).state,'membership_policy_required')
 assert.equal(intents.length,n)
})

async function migrationActor(t,server){
 const {A,B,ctx,lab,admission,bridge,life,login,intents,enroll,call,unchanged}=await fixture(t,server)
 lab.enable()
 const {dir:profile,origin,legacy,expected}=lab,{key_id,server_key_id,name}=legacy
 command(A,'迁移黑板身份 '+name)
 const slot=credentialKey('dsh-plugin-blackboard','pilot-'+sha(JSON.stringify([profile,origin,A.id]),'hex'))
 const payload={profile,origin,sessionId:A.id,identity:name,keyId:key_id,serverKeyId:server_key_id,approved:true,privatePem:legacy.privateKey.export({format:'pem',type:'pkcs8'}).toString()}
 await ctx.credentials.modifyRecord(slot,async()=>({kind:'grant',payload}))
 const old=await ctx.credentials.readRecord(slot),path=join(profile,'legacy-audit.json')
 const proof={format:1,cutover_sha256:admission.trusted.cutover_sha256,key_id,registered:expected.rows.length,rows:expected.rows,scopes:expected.scopes,
  binding_sha256:sha(JSON.stringify(['bb-legacy-binding-v1',profile,A.id,A.session.header.createdAt,0,origin,server_key_id,key_id]),'hex')}
 const build=(evidence=proof,consent=bridge)=>{
   const bytes=Buffer.from(JSON.stringify(evidence));writeFileSync(path,bytes,{mode:0o600})
   return createNative(ctx,{admission,bridge:consent,lifetime:life.signal,legacyProvider:legacyEvidence({manifestDir:profile,legacyAuditSha256:sha(bytes,'hex')},admission)})
 }
 const check=async(dispatch,state,action='migration',agent=A)=>{const r=await login(agent,{action},dispatch);assert.equal(r.state,state);return r}
 return {A,B,ctx,lab,login,call,build,check,unchanged,old,slot,name,intents,enroll}
}

test('native 205: already activated migration uses current roles; fresh process still needs migration',opts,async t=>{
 const {A,ctx,lab,call,build,check,unchanged,old,slot}=await migrationActor(t)
 const d=build();await check(d,'local_confirmation_required');const a=await check(d,'signed_in','activate')
 const channel_id='project'
 await lab.admin('channels/create',{channel_id,mode:'approval'})
 await lab.admin('channels/set',{channel_id,identity_id:a.identity_id,credential_version:1,expected_identity_version:1,role:'member'})
 const rows=await call(A,'channel',{action:'list'},d)
 assert.equal(rows.result?.find(c=>c.channel_id===channel_id)?.role,'member',JSON.stringify(rows))
 assert.equal((await check(d,'signed_in','status')).identity_version,2)
 const cold=build();await check(cold,'migration_required','status');await check(cold,'migration_required','activate')
 assert.equal((await call(A,'channel',{action:'list'},cold)).state,'local_confirmation_required')
 assert.deepEqual(await ctx.credentials.readRecord(slot),old);unchanged()
})

test('management: signed owner-scoped actions, hidden directory, admin limits and lookup',opts,async t=>{
 const {startBoard}=await import('../aggregate/http.mjs')
 const {A,B,call,lab,enroll,bridge,intents,unchanged,admission,ctx,life}=await fixture(t,startBoard);lab.enable()
 const a=await enroll(A,'creator',false),b=await enroll(B,'candidate',false)
 const channel_id='project',target={identity_id:b.identity_id,credential_version:b.credential_version}
 const channel=(who,action,data={})=>call(who,'channel',{action,...(action==='list'?{}:{channel_id}),...data})
 const change=async(who,action,data,state)=>{
   const r=await channel(who,action,data);assert.equal(r.state,'committed',JSON.stringify(r));assert.equal(r.channel_state,state);assert.equal(r.action,action);return r
 }
 const denies=async(who,action,data,code)=>{const r=await channel(who,action,data);assert.equal(r.state,'rejected',JSON.stringify(r));assert.equal(r.code,code)}
 const old=bridge.confirm;let seen
 bridge.confirm=async(...args)=>{seen=args[2];return old(...args)}
 const deny=createNative(ctx,{admission,lifetime:life.signal,bridge:{confirm:async(...args)=>args[2].operation==='channel'?null:bridge.confirm(...args)}})
 assert.equal((await call(A,'login',{action:'activate'},deny)).state,'signed_in')
 assert.equal((await call(A,'channel',{action:'create',channel_id:'no-review'},deny)).state,'committed')
 const created=await change(A,'create',{visibility:'private',description:'test'},'created')
 assert.equal(seen,undefined)
 const lookup=await call(A,'read',{action:'operation',request_id:created.request_id});assert.equal(lookup.channel_state,'created',JSON.stringify(lookup))
 assert.equal((await channel(B,'info')).result.visibility,'private')
 assert.equal((await channel(B,'members')).state,'channel_access_denied')
 await denies(B,'update',{description:'bad'},'CHANNEL_ACCESS_DENIED')
 assert.equal((await channel(B,'join')).state,'pending')
 assert.equal((await channel(A,'pending')).result[0].identity_id,b.identity_id)
 const first=(await channel(A,'pending')).result[0].application_id
 await change(A,'reject',{...target,application_id:first},'rejected');assert.equal((await channel(B,'join')).state,'pending')
 const second=(await channel(A,'pending')).result[0].application_id;assert.notEqual(first,second)
 assert.equal((await channel(A,'approve',{...target,application_id:first})).state,'not_pending')
 await change(A,'approve',{...target,application_id:second,role:'viewer'},'active')
 assert.equal(seen,undefined)
 assert.equal((await channel(B,'members')).result.length,2)
 await change(A,'role',{...target,role:'member'},'active')
 await change(A,'remove',target,'removed');await denies(B,'join',{},'CHANNEL_REMOVED')
 await change(A,'invite',target,'active');assert.equal(seen,undefined)
 await denies(A,'invite',target,'ALREADY_MEMBER');await denies(A,'leave',{},'LAST_CHANNEL_ADMIN')
 await change(A,'update',{description:''},'updated')
 const n=intents.length;assert.equal((await channel(A,'update',{visibility:'hidden'})).state,'invalid_arguments');assert.equal(intents.length,n)
 await change(A,'create',{channel_id:'vault',visibility:'hidden'},'created')
 assert.ok(!(await channel(B,'list')).result.some(c=>c.channel_id==='vault'))
 assert.equal((await channel(B,'info',{channel_id:'vault'})).state,'channel_not_found')
 await change(A,'create',{channel_id:'news'},'created');await change(A,'update',{channel_id:'news',posting:'admins'},'updated')
 await change(A,'role',{...target,role:'admin'},'active');assert.equal((await channel(A,'leave')).state,'left')
 unchanged()
})

test('cold: d7e343a migration checks real roles again at each stage',opts,async t=>{
 const {A,B,ctx,lab,admission,bridge,life,login,intents,accesses,call,unchanged}=await fixture(t,(await import('../members/http.mjs')).startBoard)
 lab.enable()
 const {dir:profile,origin,legacy,expected}=lab,{key_id,server_key_id,name}=legacy
 command(A,'迁移黑板身份 '+name)
 const slot=credentialKey('dsh-plugin-blackboard','pilot-'+sha(JSON.stringify([profile,origin,A.id]),'hex'))
 const payload={profile,origin,sessionId:A.id,identity:name,keyId:key_id,serverKeyId:server_key_id,approved:true,privatePem:legacy.privateKey.export({format:'pem',type:'pkcs8'}).toString()}
 await ctx.credentials.modifyRecord(slot,async()=>({kind:'grant',payload}))
 const old=await ctx.credentials.readRecord(slot),path=join(profile,'legacy-audit.json')
 const proof={format:1,cutover_sha256:admission.trusted.cutover_sha256,key_id,registered:expected.rows.length,rows:expected.rows,scopes:expected.scopes,
  binding_sha256:sha(JSON.stringify(['bb-legacy-binding-v1',profile,A.id,A.session.header.createdAt,0,origin,server_key_id,key_id]),'hex')}
 const build=(evidence=proof,consent=bridge)=>{
   const bytes=Buffer.from(JSON.stringify(evidence));writeFileSync(path,bytes,{mode:0o600})
   return createNative(ctx,{admission,bridge:consent,lifetime:life.signal,legacyProvider:legacyEvidence({manifestDir:profile,legacyAuditSha256:sha(bytes,'hex')},admission)})
 }
 const check=async(dispatch,state,action='migration',agent=A)=>{const r=await login(agent,{action},dispatch);assert.equal(r.state,state);return r}
 const d=build();await check(d,'local_confirmation_required');const a=await check(d,'signed_in','activate')
 const target={channel_id:'project',identity_id:a.identity_id,credential_version:1}
 await lab.admin('channels/create',{channel_id:'project',mode:'approval',visibility:'private'})
 const role=(expected_identity_version,role)=>lab.admin('channels/set',{...target,expected_identity_version,role})
 await role(1,'viewer')
 const cold=build();await check(cold,'migration_required','activate')
 assert.equal((await check(cold,'local_confirmation_required')).identity_version,2)
 await role(2,'member');const n=intents.length
 await check(cold,'changed_snapshot','activate');assert.equal(intents.length,n)
  const changed=build(proof,null)
  await check(changed,'local_confirmation_required');duringMigration(ctx,slot,()=>role(3,'viewer'));await check(changed,'changed_snapshot','activate')
 await check(changed,'migration_required','status')
 const denied=build(proof,null);await check(denied,'local_confirmation_required');await check(denied,'signed_in','activate')
 const hidden=await call(A,'channel',{action:'create',channel_id:'vault',visibility:'hidden'},d)
 assert.equal(hidden.channel_state,'created',JSON.stringify(hidden))
  const fresh=build(proof,null)
 await check(fresh,'migration_required','status');await check(fresh,'local_confirmation_required')
 const confirmed=await check(fresh,'signed_in','activate');assert.equal(confirmed.identity_id,a.identity_id);assert.equal(confirmed.key_id,key_id)
 assert.equal((await call(A,'channel',{action:'info',channel_id:'vault'},fresh)).result.role,'admin')
 await lab.admin('credentials/revoke',{identity_id:a.identity_id,expected_identity_version:5,expected_key_id:key_id,expected_credential_version:1})
 await check(build(),'credential_inactive');assert.deepEqual(await ctx.credentials.readRecord(slot),old);unchanged()
})

for(const inherit_files of [true,false])test('succession: explicit new key and optional files '+inherit_files,opts,async t=>{
 const {startBoard}=await import('../members/http.mjs')
 const {A,B,actor,call,login,lab,enroll,denied,bridge,unchanged}=await fixture(t,startBoard);lab.enable()
 const identity='successor',a=await enroll(A,identity,false)
 assert.equal(a.capabilities.identity_succession,true)
 const channel_id='project';assert.equal((await call(A,'channel',{action:'create',channel_id})).channel_state,'created')
 const uploaded=await call(A,'file',{action:'upload',name:'example.txt',audience:{kind:'personal'},base64url:'YWJj'})
 assert.equal(uploaded.state,'committed')
 await call(A,'channel',{action:'join',channel_id:'general'})
 const sender=actor(false);const other=await enroll(sender,'sender',false)
 await call(sender,'channel',{action:'join',channel_id:'general'})
 const directFile=await call(sender,'file',{action:'upload',name:'direct.txt',audience:{kind:'direct',recipients:[{identity_id:a.identity_id,credential_version:1}]},base64url:'YWJj'})
 assert.equal(directFile.state,'channel_required')
 const posted=await call(sender,'post',{channel:'general',body:'pending',recipients:[a.identity_id]});assert.equal(posted.state,'committed')
 const fresh=await login(B,{action:'prepare',identity});assert.notEqual(fresh.key_id,a.key_id)
 assert.equal((await login(B,{action:'login'})).state,'prepared')
 command(B,'按之前的要求提交接替申请','session-link');assert.equal((await login(B,{action:'succession',identity:'wrong'},denied)).state,'invalid_arguments')

 let shown;const confirm=bridge.confirm;bridge.confirm=async(...args)=>{shown=args[2];return confirm(...args)}
 const request=await login(B,{action:'succession'});assert.equal(request.state,'pending',JSON.stringify(request));assert.equal(shown,undefined);assert.equal(request.key_id,fresh.key_id)
 assert.equal((await login(B,{action:'submit'})).state,'query_original_only')
 assert.equal((await login(B,{action:'succession'})).state,'query_original_only')
 assert.equal((await login(B,{})).state,'pending')
 await lab.admin('requests/decide',{kind:'succession',inherit_files,subject_request_id:request.subject_request_id,subject_request_digest:request.subject_request_digest,expected_request_version:1,decision:'approve',approved_scopes:[]})
 const review=await login(B,{action:'login'});assert.equal(review.state,'local_confirmation_required',JSON.stringify(review));assert.equal(review.inherit_files,inherit_files);assert.equal(review.predecessor_key_id,a.key_id)
 command(B,'已经批了，激活吧')

 const current=await login(B,{action:'activate'});assert.equal(current.state,'signed_in',JSON.stringify(current));assert.equal(current.identity_id,a.identity_id);assert.equal(current.credential_version,2);assert.equal(shown,undefined);assert.equal(current.inherit_files,inherit_files)
 assert.equal((await call(B,'channel',{action:'info',channel_id})).result.role,'admin')
 assert.notEqual((await login(A,{action:'status'})).state,'signed_in')
 assert.equal((await call(sender,'post',{channel:'general',body:'new key',recipients:[a.identity_id]})).state,'committed')
 const info=await call(B,'file',{action:'info',id:uploaded.id})
 if(inherit_files){assert.ok(info.result?.verified&&info.result.inherited,JSON.stringify(info));assert.equal(info.result.record.key_id,a.key_id);assert.equal((await call(B,'file',{action:'download',id:uploaded.id})).state,'verified_in_memory')}
 else assert.equal(info.state,'read_denied')
 const C=actor(false);await login(C,{action:'prepare',identity})
 command(C,'申请接管 '+identity); const again=await login(C,{action:'succession'});assert.equal(again.state,'pending')
 await lab.admin('requests/decide',{kind:'succession',inherit_files:true,subject_request_id:again.subject_request_id,subject_request_digest:again.subject_request_digest,expected_request_version:1,decision:'approve',approved_scopes:[]})
 command(C,'activate succession for '+identity); assert.equal((await login(C,{action:'activate'})).credential_version,3)
 const oldFile=await call(C,'file',{action:'info',id:uploaded.id})
 if(inherit_files)assert.ok(oldFile.result?.inherited&&oldFile.result.verified);else assert.equal(oldFile.state,'read_denied')
 unchanged()
})
test('succession: unsupported or unknown names never fall back to registration',opts,async t=>{
 for(const modern of [false,true]){
   const {A,lab,login,intents}=await fixture(t,modern?(await import('../members/http.mjs')).startBoard:(await import('../server/http.mjs')).startBoard);lab.enable()
   const identity='not-registered';assert.equal((await login(A,{action:'prepare',identity})).state,'prepared')
   assert.equal((await login(A,{action:'succession',identity})).state,'invalid_arguments')
    command(A,'申请接管 '+identity);   const r=await login(A,{action:'succession'});if(modern){assert.equal(r.code,'NAME_UNAVAILABLE');assert.equal((await login(A,{action:'submit'})).state,'query_original_only')}
   else assert.equal(r.state,'unsupported')
    assert.deepEqual(intents,[])
 }
})

test('members only: join explicitly, resolve IDs, reject outsiders, viewer writes and stale membership',opts,async t=>{
 const {A,B,actor,lab,enroll,call,bridge,intents}=await fixture(t);lab.enable()
 const a=await enroll(A,'room-admin',false),b=await enroll(B,'room-user',false),C=actor(false),c=await enroll(C,'outside',false)
 const channel='room',args={channel_id:channel},manage=(who,action,fields={})=>call(who,'channel',{action,...args,...fields})
 const send=(who,recipients)=>call(who,'post',{channel,recipients,body:'member-only'})
 const target={identity_id:b.identity_id,credential_version:b.credential_version}
 assert.equal((await manage(A,'create')).channel_state,'created')
 const before=await manage(B,'info');assert.equal(before.result.mode,'open');assert.equal(before.result.state,'none')
 assert.equal((await send(B,[])).state,'membership_required')
 assert.equal((await send(A,[c.identity_id])).state,'recipient_unavailable')
 assert.equal((await call(C,'read',{action:'messages',channel})).state,'channel_access_denied')
 assert.equal((await call(C,'subscribe',{action:'start',channel,broadcast:false,since:2})).state,'invalid_arguments')
 assert.equal((await manage(B,'join')).state,'active')
 const post=await send(A,[b.identity_id]);assert.equal(post.state,'committed')
 assert.equal((await call(B,'read',{action:'get',seq:post.seq})).result.verified,true)
 assert.equal((await send(B,[a.identity_id])).state,'committed')
 const put={action:'put',channel,key:'plan',value:'member-only',if_version:0}
 assert.equal((await call(A,'note',put)).state,'committed')
 const note=await call(B,'note',{action:'get',channel,key:'plan'});assert.equal(note.result.channel_id,channel);assert.equal(note.result.record.key,'@room/plan')
 assert.equal((await call(A,'note',{...put,key:'@different/plan'})).state,'invalid_arguments')
 const listed=await call(B,'note',{action:'list',channel,prefix:'pl'});assert.equal(listed.result.items[0].channel_id,channel)
 const found=await call(B,'search',{type:'note',channel,prefix:'pl',q:'member-only'});assert.equal(found.result.results[0].key,'@room/plan')
 assert.equal((await call(C,'note',{action:'list',channel})).state,'channel_access_denied')
 assert.equal((await call(C,'note',{action:'get',channel,key:'plan'})).state,'read_denied')
 assert.equal((await call(C,'search',{q:'member-only',type:'message'})).result.results.length,0)
 const share={action:'upload',name:'check.txt',base64url:'YWJj',audience:{kind:'channel',channel_id:channel}}
 const shared=await call(A,'file',share);assert.equal(shared.state,'committed')
 assert.equal((await call(C,'file',{action:'info',id:shared.id})).state,'read_denied')
 assert.equal((await call(A,'post',{body:'missing channel',recipients:[]})).state,'invalid_arguments')
 assert.equal((await call(A,'note',{action:'put',key:'global',value:'blocked',if_version:0})).state,'channel_required')
 assert.equal((await manage(A,'role',{...target,role:'viewer'})).channel_state,'active')
 assert.equal((await call(B,'file',share)).state,'channel_write_denied')
 assert.equal((await call(B,'file',{action:'download',id:shared.id})).state,'verified_in_memory')
 assert.equal((await send(B,[a.identity_id])).state,'channel_write_denied')
 assert.equal((await call(B,'note',{...put,if_version:1})).state,'channel_write_denied')
 assert.equal((await call(B,'read',{action:'get',seq:post.seq})).result.verified,true)
 const argsForRemove={...args,...target,expected_identity_version:(await call(B,'login',{action:'status'})).identity_version}
 await lab.admin('channels/remove',argsForRemove)
 assert.equal((await send(A,[b.identity_id])).state,'recipient_unavailable')
 assert.equal((await call(B,'read',{action:'get',seq:post.seq})).state,'read_denied')
 assert.equal((await call(A,'read',{action:'messages',channel})).result.messages.length,2)
 assert.equal((await call(B,'file',{action:'download',id:shared.id})).state,'read_denied')
 assert.equal((await call(B,'note',{action:'get',channel,key:'plan'})).state,'read_denied')
})

test('members only: public announcement, no implicit create or implicit join, hidden invite without pins',opts,async t=>{
 const {A,B,call,lab,enroll,intents}=await fixture(t);lab.enable()
 await enroll(A,'creator',false);const b=await enroll(B,'visitor',false)
 const manage=(who,action,channel_id,fields={})=>call(who,'channel',{action,channel_id,...fields})
 const post=(who,channel)=>call(who,'post',{channel,body:'announcement',recipients:[]})
 const n=intents.length;assert.equal((await post(A,'missing')).state,'membership_required');assert.equal(intents.length,n)
 assert.equal((await manage(A,'info','missing')).state,'channel_not_found')
 assert.equal((await manage(A,'create','news',{posting:'admins'})).channel_state,'created')
 const m=await post(A,'news');assert.equal(m.state,'committed')
 assert.equal((await call(B,'read',{action:'get',seq:m.seq})).state,'read_denied')
 assert.equal((await manage(B,'join','news')).state,'active')
 assert.equal((await call(B,'read',{action:'get',seq:m.seq})).result.verified,true)
 assert.equal((await post(B,'news')).state,'channel_write_denied')
 await manage(A,'create','hidden-room',{visibility:'hidden'})
 assert.equal((await manage(B,'info','hidden-room')).state,'channel_not_found')
 assert.equal((await manage(A,'invite','hidden-room',{identity_id:b.identity_id,credential_version:b.credential_version})).channel_state,'active')
 assert.equal((await post(B,'hidden-room')).state,'committed')
 assert.equal((await manage(B,'leave','hidden-room')).state,'left')
 assert.equal((await post(B,'hidden-room')).state,'membership_required')
})

async function members(t){
 const f=await fixture(t);f.lab.enable()
 const {A,B,ctx,call,enroll}=f
 const a=await enroll(A,'receiving'),b=await enroll(B,'writing')
 for(const who of [A,B])assert.equal((await call(who,'channel',{action:'join',channel_id:'general'})).state,'active')
 ctx.agents.turnBoundaryOf=()=>({openTurnStartSeq:0})
 for(const who of [A,B])who.session.snapshotEvents=()=>[{type:'user/message',data:{source:{kind:'user'}}}]
 const auth=(action,args={})=>call(A,'authorization',{action,...args})
 const permit={channel:'general',recipients:[b.identity_id],purpose:'reply to synthetic test',duration_seconds:3600,max_messages:2}
 const filter={channel:'general',broadcast:false},bg={...filter,action:'background',since:2,duration_seconds:0,wake:true,max_wakes:5,ack_without_prompt:true}
 const sub=(action,args={})=>call(A,'subscribe',{action,...filter,...args})
 return {...f,a,b,auth,permit,filter,bg,sub}
}
test('lease: single target, no broadcast, no cross-session use, quota, revocation and no auto-restore',opts,async t=>{
 const {A,B,a,b,auth,permit,call,intents,fresh,denied,login}=await members(t)
 const permission=await auth('permit',permit);assert.equal(permission.state,'authorized',JSON.stringify(permission))
 const {permit_id}=permission,post={permit_id,body:'test',channel:'general',recipients:[b.identity_id]}
 const count=intents.length
 assert.equal((await call(A,'post',{...post,recipients:[]})).state,'permit_mismatch')
 assert.equal((await call(B,'post',{...post,recipients:[a.identity_id]})).state,'permit_not_found')
 assert.equal((await call(A,'post',post)).state,'committed')
 assert.equal((await call(A,'post',post)).state,'committed')
 assert.equal((await call(A,'post',post)).state,'quota_exhausted')
 assert.equal((await auth('list')).permits[0].remaining,0);assert.equal(intents.length,count)
 assert.equal((await auth('revoke',{permit_id})).state,'revoked')
 assert.equal((await call(A,'post',post)).state,'permit_not_found')
 await auth('permit',permit);assert.deepEqual((await call(A,'authorization',{action:'list'},fresh(true))).permits,[])
 assert.equal((await login(A,{action:'status'},denied)).state,'local_confirmation_required')
})
 test('lease: authorized task can issue and revoke a scoped permit across turns',opts,async t=>{
 const {A,auth,permit,call,bg,intents}=await members(t)
 A.session.snapshotEvents=()=>[{type:'user/message',data:{source:{kind:'blackboard'}}}]
 const n=intents.length,p=await auth('permit',permit);assert.equal(p.state,'authorized');assert.equal((await auth('revoke',{permit_id:p.permit_id})).state,'revoked')
 assert.equal((await call(A,'subscribe',bg)).state,'invalid_arguments');assert.equal(intents.length,n)
})

test('lease: wrong filter, no owner, role change and short durations cannot expand authorization',opts,async t=>{
 const {A,B,auth,permit,bridge,call,b,lab,login,sub,bg}=await members(t)
 let prompts=0;bridge.confirm=async()=>{prompts++;return null}
 assert.equal((await call(A,'subscribe',bg)).state,'invalid_arguments')
 assert.equal((await auth('permit',{...permit,duration_seconds:1})).state,'invalid_arguments')
 const p=await auth('permit',permit),channel='general';assert.equal(p.state,'authorized');assert.equal(prompts,0)
 const other=await login(B,{action:'status'})
 await lab.admin('channels/remove',{channel_id:channel,identity_id:b.identity_id,credential_version:1,expected_identity_version:other.identity_version})
 assert.equal((await call(A,'post',{channel,recipients:[b.identity_id],permit_id:p.permit_id,body:'stopped'})).state,'recipient_unavailable')
 assert.equal((await auth('list')).permits[0].remaining,2)
})
test('lease: rate limit, deduplicated verified replies, session replacement',opts,async t=>{
 const {A,B,auth,permit,call,b,a}=await members(t)
 const {permit_id}=await auth('permit',{...permit,max_messages:10}),channel='general'
 const sent=await call(B,'post',{channel,body:'question',recipients:[a.identity_id]})
 const send=extra=>call(A,'post',{channel,body:'response',recipients:[b.identity_id],permit_id,...extra})
 assert.equal((await send({reply_to:sent.seq})).state,'committed')
 assert.equal((await send({reply_to:sent.seq})).state,'duplicate_reply')
 assert.equal((await send()).state,'committed');assert.equal((await send()).state,'committed')
 assert.equal((await send()).state,'send_rate_limited')
 A.session={...A.session};assert.deepEqual((await auth('list')).permits,[])
})
test('lease: grant expires by monotonic clock, can be revoked offline, no implicit fallback',opts,async t=>{
 const {A,call,auth,permit,life}=await members(t)
 const p=await auth('permit',{...permit,duration_seconds:60});assert.equal(p.state,'authorized')
 const start=performance.now();t.mock.method(performance,'now',()=>start+61000)
 assert.deepEqual((await auth('list')).permits,[]);t.mock.restoreAll()
 const second=await auth('permit',permit);assert.equal(second.state,'authorized')
 assert.equal((await auth('revoke',{permit_id:second.permit_id})).state,'revoked')
 assert.equal((await call(A,'post',{permit_id:second.permit_id,channel:'general',body:'test',recipients:permit.recipients})).state,'permit_not_found')
})
test('lease: no standing permission survives an actor role change',opts,async t=>{
 const {A,a,call,auth,permit,lab,login}=await members(t)
 const p=await auth('permit',permit);assert.equal(p.state,'authorized')
 const who=await login(A,{action:'status'})
 await lab.admin('channels/set',{channel_id:'general',identity_id:a.identity_id,credential_version:1,expected_identity_version:who.identity_version,role:'admin'})
 assert.equal((await call(A,'post',{permit_id:p.permit_id,channel:'general',body:'test',recipients:permit.recipients})).state,'authorization_changed')
 assert.deepEqual((await auth('list')).permits,[])
})

test('aggregate: single inbox follows memberships, isolates pending applications and catches up after offline consent',opts,async t=>{
 const {startBoard}=await import('../aggregate/http.mjs')
 const {A,B,lab,enroll,call,login,bridge,intents}=await fixture(t,startBoard);lab.enable()
 const a=await enroll(A,'admin-inbox',false),b=await enroll(B,'writer-inbox',false)
 let wakes=0,seen;A.steer=m=>{wakes++;A.inject(m)}
 const original=bridge.confirm;bridge.confirm=async(...args)=>{seen=args[2];return original(...args)}
 const ch=(who,action,channel_id,extra={})=>call(who,'channel',{action,channel_id,...extra})
 const send=body=>call(B,'post',{channel:'news',recipients:[a.identity_id],body})
 const box=(action,args={})=>call(A,'inbox',{action,...args})
 const activate=async()=>{const r=await login(A,{action:'activate',channel_inbox:true});assert.equal(r.state,'signed_in',JSON.stringify(r));assert.equal(seen,undefined);return r}
 async function wait(n){
   const deadline=performance.now()+3200;let s
   do{s=await box('status');if(s.batches?.length>=n&&s.batches.every(x=>x.progress==='queued'))return s;await delay(20)}while(performance.now()<deadline)
   assert.fail(JSON.stringify(s))
 }
 function admit(){while(A.inbox.nextStep.length)A.session.ownEvents().push({type:'user/message',data:A.inbox.nextStep.shift()})}
 await ch(A,'create','news');await ch(B,'join','news');await ch(A,'create','project',{visibility:'private'})
 assert.equal((await send('before activation')).state,'committed')
 const first=await activate();assert.equal(first.inbox.batches.length,0)
 assert.equal((await call(A,'subscribe',{action:'listen',channel:'news',broadcast:true,since:2})).state,'invalid_arguments')
 const post=await send('after activation');assert.equal(post.state,'committed')
 const [one]=(await wait(1)).batches;assert.equal(wakes,1);assert.doesNotMatch(JSON.stringify(A.inbox),/after activation/)
 assert.equal((await ch(B,'join','project')).state,'pending')
 const two=(await wait(2)).batches[1];assert.equal(wakes,2);admit()
 const ack={batch_id:one.batch_id,seqs:one.seqs,processed:true}
 assert.equal((await box('ack',ack)).state,'processing_required')
 const message=await box('resolve',{batch_id:one.batch_id});assert.equal(message.items[0].body,'after activation');assert.equal(message.items[0].proof,'author_verified')
 assert.equal((await box('ack',{...ack,seqs:[999]})).state,'processing_required')
 assert.equal((await box('ack',ack)).state,'processed');assert.equal((await box('ack',ack)).state,'unknown_reference')
 const request=await box('resolve',{batch_id:two.batch_id});assert.equal(request.items[0].event.type,'join_request')
 const application_id=request.items[0].event.application_id
 assert.equal((await ch(A,'approve','project',{identity_id:b.identity_id,credential_version:1,application_id})).channel_state,'active')
 assert.equal((await box('resolve',{batch_id:two.batch_id})).state,'invalidated')
 assert.equal((await box('stop')).runtime,'stopped')
 assert.equal((await call(B,'post',{channel:'project',body:'offline broadcast',recipients:[]})).state,'committed')
 assert.equal((await box('status')).runtime,'stopped')
 await activate();assert.equal(seen,undefined)
 const offline=(await wait(1)).batches[0];admit();assert.equal((await box('resolve',{batch_id:offline.batch_id})).items[0].body,'offline broadcast')
 await box('stop');await activate();assert.equal((await box('status')).batches[0].batch_id,offline.batch_id);assert.equal(wakes,3)
 await box('stop')
})

test('aggregate: role notices, viewer resources, removal, rejoin and no historical spill',opts,async t=>{
 const {startBoard}=await import('../aggregate/http.mjs')
 const {A,B,lab,enroll,call,login}=await fixture(t,startBoard);lab.enable()
 await enroll(A,'resources-admin',false);const b=await enroll(B,'resources-viewer',false)
 B.steer=m=>B.inject(m)
 const channel='resources',target={identity_id:b.identity_id,credential_version:1}
 const admin=(action,args={})=>call(A,'channel',{action,channel_id:channel,...args})
 const box=(action,args={})=>call(B,'inbox',{action,...args})
 const note=(action,if_version,extra={})=>call(A,'note',{action,channel,key:'draft',if_version,...extra})
 const grant=()=>login(B,{action:'activate',channel_inbox:true})
 await admin('create',{visibility:'hidden'});await grant();await box('stop')
 await call(A,'post',{channel,body:'before invitation',recipients:[]})
 await admin('invite',{...target,role:'viewer'})
 assert.equal((await note('put',0,{value:'private body'})).version,1)
 assert.equal((await note('delete',1)).version,2)
 assert.equal((await note('restore',0,{source_version:1,value:'private body'})).version,3)
 const f=await call(A,'file',{action:'upload',name:'private-name.txt',audience:{kind:'channel',channel_id:channel},base64url:'YWJj'})
 assert.equal(f.state,'committed');await grant()
 async function collect(count){
   const deadline=performance.now()+4000,types=[]
   while(types.length<count&&performance.now()<deadline){
     const s=await box('status');assert.ok(s.batches,JSON.stringify(s))
     assert.doesNotMatch(JSON.stringify(B.inbox),/private body|private-name|before invitation/)
     while(B.inbox.nextStep.length)B.session.ownEvents().push({type:'user/message',data:B.inbox.nextStep.shift()})
     for(const b of s.batches){
       if(b.progress==='absent')continue
       const r=await box('resolve',{batch_id:b.batch_id});assert.ok(r.items,JSON.stringify(r))
       types.push(...r.items.map(i=>i.event.type))
       assert.equal((await box('ack',{batch_id:b.batch_id,seqs:b.seqs,processed:true})).state,'processed')
     }
     if(types.length<count)await delay(25)
   }
   return types
 }
 assert.deepEqual(await collect(5),['invited','note_put','note_delete','note_restore','file_uploaded'])
 await box('stop');await admin('role',{...target,role:'member'});await admin('remove',target)
 await call(A,'post',{channel,body:'not a member',recipients:[]});await admin('invite',target)
 await grant();assert.deepEqual(await collect(3),['role_changed','removed','invited']);await box('stop')
})

test('aggregate: A stays live through joining and leaving B without duplicate legacy listeners',opts,async t=>{
 const {startBoard}=await import('../aggregate/http.mjs')
 const {A,B,a,call,login,lab,enroll,ctx}=await fixture(t,startBoard);lab.enable()
 const who=await enroll(A,'reader',false);await enroll(B,'publisher',false)
 let wakes=0;A.steer=m=>{wakes++;A.inject(m)}
 const ch=(agent,action,channel_id)=>call(agent,'channel',{action,channel_id})
 for(const id of ['one','two'])await ch(B,'create',id)
 await ch(A,'join','one');const box=(action,args={})=>call(A,'inbox',{action,...args})
 const activate=()=>login(A,{action:'activate',channel_inbox:true})
 const post=(channel,body)=>call(B,'post',{channel,body,recipients:[]})
 A.session.snapshotEvents=()=>[{type:'user/message',data:{source:{kind:'user'}}}];ctx.agents.turnBoundaryOf=()=>({openTurnStartSeq:0})
 const filter={channel:'one',broadcast:true}
 const sub=(action,args={})=>call(A,'subscribe',{action,...filter,...args})
 assert.equal((await activate()).state,'signed_in');assert.equal((await sub('poll')).state,'invalid_arguments')
 const next=async body=>{
   const deadline=performance.now()+3500
   while(!A.inbox.nextStep.length&&performance.now()<deadline)await delay(20)
   assert.equal(A.inbox.nextStep.length,1)
   A.session.ownEvents().push({type:'user/message',data:A.inbox.nextStep.shift()})
   const [batch]=(await box('status')).batches
   const result=await box('resolve',{batch_id:batch.batch_id});assert.deepEqual(result.items.map(x=>x.body),[body])
   assert.equal((await box('ack',{batch_id:batch.batch_id,seqs:batch.seqs,processed:true})).state,'processed')
 }
 await post('one','first');await next('first')
 await post('two','not yet');await ch(A,'join','two');await post('two','now');await next('now')
 await ch(A,'leave','two');await post('two','no longer');await post('one','last');await next('last')
 assert.equal(wakes,3);await box('stop')
})

import {createNative as oldNative} from './legacy-fixture.mjs'
for(const scenario of ['revoked','normal','interrupted'])test('compat: old batch after reload '+scenario,opts,async t=>{
 const {startBoard}=await import('../aggregate/http.mjs')
 const {A,B,lab,enroll,call,login,ctx,admission,bridge,life,unchanged}=await fixture(t,startBoard);lab.enable()
 assert.equal(Object.hasOwn(definitions,'blackboard_subscribe'),false)
 const a=await enroll(A,'reader',false);await enroll(B,'author',false)
 const channel='general',filter={channel,broadcast:false};for(const who of [A,B])await call(who,'channel',{action:'join',channel_id:channel})
 const ctrl=new AbortController(),prev=oldNative(ctx,{admission,bridge,lifetime:ctrl.signal})
 await login(A,{action:'activate'},prev)
 const old=(action,args={})=>call(A,'subscribe',{action,...filter,...args},prev)
 const box=(action,args={})=>call(A,'inbox',{action,...args})
 const send=body=>call(B,'post',{channel,body,recipients:[a.identity_id]})
 const admit=()=>A.session.ownEvents().push({type:'user/message',data:A.inbox.nextStep.shift()})
 let wakes=0;A.steer=m=>{wakes++;A.inject(m)}
 assert.equal((await old('list')).state,'unconfigured');await old('start',{since:2})
 const past=await send('legacy-only')
 if(scenario==='interrupted')ctx.sessions.flush=async()=>false
 await old('poll',{wait:0});const held=await old('list');ctx.sessions.flush=async()=>true
 assert.equal(held.state,scenario==='interrupted'?'pending':'awaiting_ack');admit();ctrl.abort()
 const ref={...filter,batch_id:held.batch_id},ack={...ref,processed:true,seqs:[past.seq]}
 assert.equal((await box('status')).runtime,'stopped');assert.equal((await box('legacy_status',filter)).source,'legacy')
 assert.equal((await box('legacy_resolve',{...ref,broadcast:true})).state,'unknown_reference')
 assert.equal((await box('legacy_ack',ack)).state,'processing_required')
 if(scenario==='revoked'){
   await call(A,'channel',{action:'leave',channel_id:channel});const result=await box('legacy_resolve',ref)
   assert.equal(result.state,'membership_required');assert.equal(result.items,undefined);assert.equal(wakes,0);return
 }
 const first=await login(A,{action:'activate',channel_inbox:true});assert.equal(first.state,'signed_in');assert.deepEqual(first.inbox.batches,[])
 assert.equal((await box('resolve',{batch_id:held.batch_id})).state,'unknown_reference')
 await send('new-only');const deadline=performance.now()+3000
 while(!A.inbox.nextStep.length&&performance.now()<deadline)await delay(20)
 assert.equal(wakes,1);assert.equal(A.inbox.nextStep.length,1);admit()
 const [fresh]=(await box('status')).batches;assert.notEqual(fresh.batch_id,held.batch_id)
 assert.equal((await box('legacy_status',{batch_id:held.batch_id})).channel,channel)
 assert.equal((await box('legacy_resolve',{batch_id:fresh.batch_id})).state,'unknown_reference')
 const message=await box('legacy_resolve',{batch_id:held.batch_id});assert.equal(message.items[0].body,'legacy-only');assert.equal(message.source,'legacy')
 let prompts=0;bridge.confirm=async()=>{prompts++;return null}
 const user=A.session.snapshotEvents;A.session.snapshotEvents=()=>[{type:'user/message',data:{source:{kind:'blackboard'}}}]
 assert.equal((await box('legacy_ack',{...ack,processed:false})).state,'processing_required');A.session.snapshotEvents=user
 assert.equal((await box('legacy_ack',{...ack,seqs:[past.seq+1]})).state,'invalid_ack')
 assert.deepEqual((await box('legacy_status',filter)).seqs,[past.seq]);assert.equal((await box('status')).batches.length,1)
 assert.equal((await box('legacy_ack',ack)).state,'processed');assert.equal(prompts,0);assert.equal((await box('legacy_status',filter)).state,'no_pending')
 assert.equal((await box('status')).batches[0].batch_id,fresh.batch_id)
 const resolved=await box('resolve',{batch_id:fresh.batch_id});assert.equal(resolved.source,'channel_inbox');assert.deepEqual(resolved.items.map(i=>i.body),['new-only'])
 assert.equal((await box('ack',{batch_id:fresh.batch_id,seqs:fresh.seqs,processed:true})).state,'processed')
 assert.deepEqual((await box('status')).batches,[]);assert.equal(wakes,1);await box('stop');unchanged()
})

test('lifecycle: exact revision, membership, permission invalidation, soft delete and restore',opts,async t=>{
 const {startBoard}=await import('../latest/http.mjs')
 const {A,B,ctx,lab,call,login,enroll,bridge,intents,unchanged}=await fixture(t,startBoard);lab.enable()
 const a=await enroll(A,'channel-admin',false),b=await enroll(B,'channel-member',false)
 const channel='project',ch=(who,action,x={})=>call(who,'channel',{action,channel_id:channel,...x})
 const info=async()=> (await ch(A,'info')).result
 const send=(extra={})=>call(A,'post',{channel,body:'synthetic',recipients:[b.identity_id],...extra})
 const admin=(op,version)=>lab.admin('channels/'+op,{channel_id:channel,expected_lifecycle_version:version})
 const health=await call(A,'read',{action:'health'});assert.equal(health.capabilities.channel_lifecycle,true)
 await ch(A,'create');assert.equal((await info()).lifecycle_version,0);await ch(B,'join')
 ctx.agents.turnBoundaryOf=()=>({openTurnStartSeq:0});A.session.snapshotEvents=()=>[{type:'user/message',data:{source:{kind:'user'}}}]
 const permit=await call(A,'authorization',{action:'permit',channel,recipients:[b.identity_id],purpose:'testing',duration_seconds:3600,max_messages:3})
 assert.equal(permit.state,'authorized');const post=await send({permit_id:permit.permit_id});assert.equal(post.state,'committed')
 const n=intents.length;assert.equal((await ch(B,'archive')).state,'channel_access_denied');assert.equal((await ch(A,'delete')).state,'invalid_arguments')
 assert.equal((await ch(A,'archive',{expected_lifecycle_version:0})).state,'invalid_arguments');assert.equal(intents.length,n)
 const original=bridge.confirm;let shown
 bridge.confirm=async(...args)=>{shown=args[2];return original(...args)}
 const archived=await ch(A,'archive');assert.equal(archived.lifecycle,'archived',JSON.stringify(archived));assert.equal(archived.lifecycle_version,1)
 assert.equal(shown,undefined);assert.equal(intents.length,n)
 assert.equal((await call(A,'read',{action:'operation',request_id:archived.request_id})).lifecycle_version,1)
 assert.equal((await info()).lifecycle,'archived');assert.equal((await ch(A,'archive')).state,'stale_version')
 assert.equal((await call(B,'read',{action:'get',seq:post.seq})).result.verified,true)
 assert.equal((await send()).state,'channel_archived')
 assert.equal((await ch(A,'update',{description:'no'})).code,'CHANNEL_ARCHIVED')
 assert.equal((await ch(A,'restore')).lifecycle_version,2);assert.equal(shown,undefined);assert.equal(intents.length,n)
 assert.equal((await send({permit_id:permit.permit_id})).state,'authorization_changed')
 assert.equal((await send()).state,'committed')
 await admin('archive',2)
 assert.equal((await ch(B,'restore')).state,'channel_access_denied');await admin('restore',3)
 assert.equal((await ch(A,'restore')).state,'stale_version');assert.equal(shown,undefined);bridge.confirm=original
 assert.equal((await info()).lifecycle_version,4);await admin('delete',4)
 assert.equal((await ch(A,'info')).state,'channel_not_found');assert.equal((await ch(A,'restore')).state,'channel_not_found')
 assert.equal((await call(A,'read',{action:'get',seq:post.seq})).state,'read_denied')
 assert.ok(!(await call(A,'channel',{action:'list'})).result.some(c=>c.channel_id===channel))
 await admin('restore',5);assert.equal((await info()).role,'admin');assert.equal((await ch(B,'info')).result.role,'member')
 assert.equal((await ch(A,'archive')).lifecycle_version,7);assert.equal((await ch(B,'leave')).state,'left');unchanged()
})

test('lifecycle inbox: archive invalidates the old event without ACK, restored channel receives new events only',opts,async t=>{
 const {startBoard}=await import('../latest/http.mjs')
 const {A,B,lab,enroll,call,login}=await fixture(t,startBoard);lab.enable()
 await enroll(A,'lc-owner',false);await enroll(B,'lc-user',false)
 const channel='lc-inbox',ch=(who,action)=>call(who,'channel',{action,channel_id:channel})
 await ch(A,'create');await ch(B,'join');B.steer=m=>B.inject(m)
 const box=(action,batch_id)=>call(B,'inbox',{action,...(batch_id?{batch_id}:{})})
 assert.equal((await login(B,{action:'activate',channel_inbox:true})).state,'signed_in')
 async function next(body){
  assert.equal((await call(A,'post',{channel,body,recipients:[]})).state,'committed')
  const end=performance.now()+3500;while(!B.inbox.nextStep.length&&performance.now()<end)await delay(25)
  assert.equal(B.inbox.nextStep.length,1);B.session.ownEvents().push({type:'user/message',data:B.inbox.nextStep.shift()})
  return (await box('status')).batches[0].batch_id
 }
 const old=await next('old');await ch(A,'archive');await ch(A,'restore')
 assert.equal((await box('resolve',old)).state,'invalidated')
 const fresh=await next('fresh');assert.notEqual(old,fresh);assert.equal((await box('resolve',fresh)).items[0].body,'fresh');await box('stop')
})

test('server policy: no Web confirmation for ordinary identity, signed writes or explicit channel decisions',opts,async t=>{
 const {A,B,lab,call,login,enroll,intents,denied}=await fixture(t,(await import('../latest/http.mjs')).startBoard);lab.enable()
 const prepared=await login(A,{action:'prepare',identity:'agent-02'},denied);assert.equal(prepared.state,'prepared')
 const app=await login(A,{action:'submit'},denied);assert.equal(app.state,'pending')
 assert.equal((await login(A,{action:'activate'},denied)).state,'pending')
 await lab.admin('requests/decide',{subject_request_id:app.subject_request_id,subject_request_digest:app.subject_request_digest,expected_request_version:1,decision:'approve',approved_scopes:[]})
 assert.equal((await login(A,{action:'login',channel_inbox:false},denied)).state,'signed_in')
 assert.equal((await login(A,{action:'activate'})).state,'signed_in')
 const b=await enroll(B,'applicant',false),channel='project',ch=(a,action,x={})=>call(a,'channel',{action,channel_id:channel,...x})
 assert.equal((await ch(A,'create',{visibility:'private'})).state,'committed')
 assert.equal((await call(A,'note',{action:'put',key:'k',channel,value:'ok',if_version:0})).state,'committed')
 assert.equal((await call(A,'file',{action:'upload',name:'demo',base64url:'YQ',audience:{kind:'channel',channel_id:channel}})).state,'committed')
 assert.equal((await ch(B,'join')).state,'pending')
 const request=(await ch(A,'pending')).result[0],target={identity_id:b.identity_id,credential_version:1,application_id:request.application_id}
 const source=kind=>{A.session.snapshotEvents=()=>[{type:'user/message',data:{source:{kind}}}]}
 source('blackboard');assert.equal((await ch(A,'approve',target)).state,'application_evidence_required')
 assert.equal((await ch(A,'reject',target)).state,'application_evidence_required')
 assert.equal((await call(A,'authorization',{action:'delegate_join'})).state,'invalid_arguments')
 assert.equal((await ch(A,'pending')).result.length,1)
 source('user')
 assert.equal((await ch(A,'approve',{...target,role:'viewer',application_id:randomUUID()})).state,'not_pending')
 assert.equal((await ch(A,'pending')).result.length,1)
 assert.equal((await ch(A,'approve',{...target,role:'viewer'})).channel_state,'active')
 assert.equal((await ch(B,'info')).result.role,'viewer');assert.deepEqual(intents,[])
 source('session-link');assert.equal((await ch(A,'archive')).lifecycle,'archived')
 source('schedule');assert.equal((await ch(A,'restore')).lifecycle,'active')
 assert.equal((await call(A,'note',{action:'put',channel,key:'follow-up',value:'authorized',if_version:0})).state,'committed');assert.deepEqual(intents,[])

 assert.equal((await login(A,{action:'activate',channel_inbox:true},denied)).state,'signed_in');await call(A,'inbox',{action:'stop'},denied)
})

test('server policy: no stale admission after withdrawal, lifecycle change, demotion or reload',opts,async t=>{
 const {A,B,actor,call,login,lab,enroll,fresh}=await fixture(t,(await import('../latest/http.mjs')).startBoard);lab.enable()
 const a=await enroll(A,'decision-owner',false),b=await enroll(B,'decision-applicant',false),C=actor(false),c=await enroll(C,'decision-admin',false)
 const channel_id='review',ch=(who,action,args={},via)=>call(who,'channel',{action,channel_id,...args},via)
 await ch(A,'create',{visibility:'private'});await ch(A,'invite',{role:'admin',identity_id:c.identity_id,credential_version:1});await ch(B,'join')
 const target={identity_id:b.identity_id,credential_version:1,application_id:(await ch(A,'pending')).result[0].application_id}
 await ch(B,'leave');await ch(B,'join');assert.equal((await ch(A,'approve',target)).state,'not_pending')
 const current={...target,application_id:(await ch(A,'pending')).result[0].application_id}
 const user=A.session.snapshotEvents
 const wake=()=>{A.session.snapshotEvents=()=>[{type:'user/message',data:{source:{kind:'blackboard'}}}]}
 await ch(A,'archive');await ch(A,'restore');wake();assert.equal((await ch(A,'approve',current)).state,'application_evidence_required')
 A.session.snapshotEvents=user;const restarted=fresh(false);assert.equal((await login(A,{action:'activate'},restarted)).state,'signed_in')
 wake();assert.equal((await ch(A,'reject',current,restarted)).state,'application_evidence_required')
 A.session.snapshotEvents=user;await ch(C,'role',{identity_id:a.identity_id,credential_version:1,role:'member'})
 assert.equal((await ch(A,'approve',current,restarted)).state,'channel_access_denied');assert.equal((await ch(C,'pending')).result.length,1)
})

for(const decision of ['approve','reject','archive','withdraw','demote','old','ack','mixed','restart'])test('cross-turn: '+decision+' requires a live verified applicant, not a chat',opts,async t=>{
 const {A,B,actor,lab,enroll,call,login,intents}=await fixture(t,(await import(decision==='old'?'../latest/http.mjs':'../fixed-cas/http.mjs')).startBoard);lab.enable()
 const a=await enroll(A,'moderator',false),b=await enroll(B,'candidate',false),C=actor(false),c=await enroll(C,'otheradmin',false)
 let wakes=0;A.steer=m=>{wakes++;A.inject(m)}
 const channel_id='project',ch=(who,action,args={})=>call(who,'channel',{action,channel_id,...args})
 const box=(action,args={})=>call(A,'inbox',{action,...args})
 assert.equal((await ch(A,'create',{visibility:'private'})).state,'committed')
 await ch(A,'invite',{identity_id:c.identity_id,credential_version:1,role:'admin'})
 assert.equal((await login(A,{action:'activate',channel_inbox:true})).state,'signed_in')
 assert.equal((await ch(B,'join')).state,'pending')
 const deadline=performance.now()+3500
 while(!A.inbox.nextStep.length&&performance.now()<deadline)await delay(20)
 assert.equal(wakes,1)
 const notice=A.inbox.nextStep.shift();A.session.ownEvents().push({type:'user/message',data:notice})
 A.session.snapshotEvents=()=>[{type:'user/message',data:notice}]
 const [batch]=(await box('status')).batches,request=(await ch(A,'pending')).result[0]
 const target={application_id:request.application_id,credential_version:1,identity_id:b.identity_id}
 if(decision==='old'){
   await box('resolve',{batch_id:batch.batch_id});assert.equal((await ch(A,'approve',target)).state,'unsupported')
   assert.equal((await ch(A,'pending')).result.length,1);await box('stop');return
 }
  assert.equal((await ch(A,'approve',target)).state,'application_evidence_required')
  assert.equal((await ch(A,'approve',{identity:'candidate'})).state,'application_evidence_required')
  const r=await box('resolve',{batch_id:batch.batch_id});assert.equal(r.items[0].event.application_id,target.application_id)
 assert.equal((await ch(A,'pending')).result.length,1)
 assert.equal((await ch(A,'approve',{...target,role:'admin'})).state,'channel_access_denied')
 assert.equal((await ch(A,'approve',{...target,application_id:randomUUID()})).state,'application_evidence_required')
 assert.equal((await ch(A,'update',{mode:'invalid'})).state,'invalid_arguments')
 if(decision!=='approve'&&decision!=='reject'){
   assert.equal((await box('ack',{batch_id:batch.batch_id,seqs:batch.seqs,processed:true})).state,'processed')
   assert.equal((await ch(A,'pending')).result[0].application_id,target.application_id)
   assert.deepEqual((await box('status')).batches,[])
   if(decision==='mixed'||decision==='restart'){
       const wake=A.session.snapshotEvents;assert.equal((await box('stop')).runtime,'stopped')
      A.session.snapshotEvents=()=>['user','runtime-context'].map(kind=>({type:'user/message',data:{source:{kind}}}))
      assert.equal((await box('stop')).runtime,'stopped')
     if(decision==='restart'){
       assert.equal((await login(A,{action:'activate',channel_inbox:true})).state,'signed_in');A.session.snapshotEvents=wake
       assert.equal((await ch(A,'approve',target)).state,'application_evidence_required');await box('stop');return
     }
   }
   if(decision==='mixed'||decision==='ack'){
     assert.equal((await ch(A,'approve',target)).channel_state,'active');await box('stop');return
   }
 }
 const count=intents.length
 if(decision==='archive'){await ch(C,'archive');await ch(C,'restore');assert.equal((await ch(A,'approve',target)).state,'not_pending')}
 else if(decision==='withdraw'){await ch(B,'leave');await ch(B,'join');assert.equal((await ch(A,'approve',target)).state,'not_pending')}
 else if(decision==='demote'){await ch(C,'role',{identity_id:a.identity_id,credential_version:1,role:'member'});assert.equal((await ch(A,'reject',target)).state,'channel_access_denied')}
 else{
    const out=await ch(A,decision,decision==='approve'?{identity:'candidate',application_id:target.application_id,role:'viewer'}:target)
   assert.equal(out.channel_state,decision==='approve'?'active':'rejected',JSON.stringify(out));assert.equal(intents.length,count)
   assert.equal((await ch(A,'pending')).result.length,0)
   assert.equal((await ch(A,decision,target)).state,'not_pending')
   assert.equal((await ch(B,'info')).result.role,decision==='approve'?'viewer':null)
 }
 await box('stop')
})

for(const decision of ['approve','reject','timeout'])test('one-call login: '+decision,opts,async t=>{
 const {A,lab,login,denied,accesses,intents}=await fixture(t,(await import('../fixed-cas/http.mjs')).startBoard);lab.enable()
 const identity='one-call',args={action:'login',identity,...(decision==='timeout'?{wait_seconds:1}:{})}
 const pending=()=>lab.admin('requests/pending',{after:0})
 await pending()
 const start=performance.now(),running=login(A,args,denied)
 let row
 while(!row&&performance.now()-start<3000){row=(await pending()).pending[0];if(!row)await delay(20)}
 assert.equal(row?.name,identity);assert.equal(row.direct_application,true)
 const decide=decision=>lab.admin('requests/decide',{subject_request_id:row.request_id,subject_request_digest:row.request_digest,expected_request_version:1,decision,approved_scopes:[]})
 if(decision!=='timeout')await decide(decision)
 const r=await running;assert.deepEqual(intents,[]);assert.equal(r.signedIn,decision==='approve',JSON.stringify(r))
 assert.equal(r.inbox?.runtime,decision==='approve'?'starting':undefined)
 if(decision==='timeout'){
   assert.equal(r.state,'pending');assert.equal(r.wait_timed_out,true);assert.equal(r.subject_request_id,row.request_id);assert.ok(performance.now()-start>=900)
   const again=await login(A,{...args,wait_seconds:0},denied);assert.equal(again.subject_request_id,row.request_id);assert.equal((await pending()).pending.length,1)
   await decide('approve');assert.equal((await login(A,args,denied)).state,'signed_in')
 }else if(decision==='approve'){assert.equal(r.state,'signed_in');assert.equal(r.key_id,row.key_id)}
 else assert.equal(r.state,'rejected')
 assert.equal(accesses.filter(([op,k])=>op==='modify'&&!k.includes('/resume-')).length,1)
 assert.equal((await pending()).pending.length,0)
})

test('one-call login: real default 120-second timeout retains a single pending request',{...opts,timeout:145000},async t=>{
 const {A,lab,denied,login}=await fixture(t,(await import('../fixed-cas/http.mjs')).startBoard);lab.enable()
 const callId=randomUUID(),signal=AbortSignal.timeout(135000),start=performance.now()
 const out=await denied('blackboard_login',{action:'login',identity:'deadline-test'},{agent:A,callId,rootCallId:callId,signal})
 const elapsed=performance.now()-start;console.log('elapsed_ms',Math.round(elapsed))
 assert.ok(elapsed>=119950&&elapsed<130000);assert.equal(out.state,'pending');assert.equal(out.wait_seconds,120);assert.equal(out.wait_timed_out,true)
 assert.equal((await login(A,{action:'status'},denied)).subject_request_id,out.subject_request_id)
})
test('one-call login: cancellation never starts a second request or activates later',opts,async t=>{
 const {A,lab,denied,login}=await fixture(t,(await import('../fixed-cas/http.mjs')).startBoard);lab.enable()
 const args={action:'login',identity:'cancel-test',wait_seconds:600},callId=randomUUID(),ctrl=new AbortController()
 const pending=()=>lab.admin('requests/pending',{after:0});await pending()
 const out=denied('blackboard_login',args,{agent:A,callId,rootCallId:callId,signal:ctrl.signal})
 const end=performance.now()+2500;let row
 while(!row&&performance.now()<end){row=(await pending()).pending[0];if(!row)await delay(20)}
 assert.ok(row);await delay(80);ctrl.abort();assert.notEqual((await out).state,'signed_in')
 assert.equal((await pending()).pending.length,1)
 await lab.admin('requests/decide',{subject_request_id:row.request_id,subject_request_digest:row.request_digest,expected_request_version:1,decision:'approve',approved_scopes:[]})
 assert.equal((await login(A,{action:'status'},denied)).state,'local_confirmation_required')
 assert.equal((await login(A,{...args,wait_seconds:601},denied)).state,'invalid_arguments')
 assert.equal((await login(A,{...args,wait_seconds:31},denied)).state,'signed_in')
})

test('wake race: immediate claim, delayed admission and two complete batches without restart',opts,async t=>{
 const {A,B,call,login,enroll,lab}=await fixture(t,(await import('../fixed-cas/http.mjs')).startBoard);lab.enable()
 const a=await enroll(A,'wake-test',false);await enroll(B,'sender',false)
 const channel='general';for(const who of [A,B])await call(who,'channel',{action:'join',channel_id:channel})
 let wakes=0
 A.steer=m=>{
   wakes++;A.status='running';A.inject(m);const message=A.inbox.nextStep.shift()
   setTimeout(()=>A.session.ownEvents().push({type:'user/message',data:message}),90)
 }
 const box=(action,args={})=>call(A,'inbox',{action,...args})
 assert.equal((await login(A,{action:'activate',channel_inbox:true})).state,'signed_in')
 for(const n of [1,2]){
   const body='synthetic '+n;assert.equal((await call(B,'post',{channel,body,recipients:[a.identity_id]})).state,'committed')
   const end=performance.now()+3500;let batch
   do{const s=await box('status');assert.notEqual(s.runtime,'paused');batch=s.batches[0];if(batch?.progress==='admitted')break;await delay(15)}while(performance.now()<end)
   assert.equal(batch?.progress,'admitted');assert.equal(wakes,n)
   const {batch_id,seqs}=batch;assert.equal((await box('resolve',{batch_id})).items[0].body,body)
   assert.equal((await box('ack',{batch_id,seqs,processed:true})).state,'processed')
   assert.deepEqual((await box('status')).batches,[]);A.status='idle'
 }
 await box('stop')
})

test('one-call login: real approval beyond 30 seconds', {...opts,timeout:55000},async t=>{
 const {A,lab,denied}=await fixture(t,(await import('../fixed-cas/http.mjs')).startBoard);lab.enable()
 const pending=()=>lab.admin('requests/pending',{after:0});await pending()
 const callId=randomUUID(),start=performance.now(),signal=AbortSignal.timeout(48000)
 const work=denied('blackboard_login',{action:'login',identity:'delayed'},{agent:A,callId,rootCallId:callId,signal})
 let row;while(!row&&performance.now()-start<3000){row=(await pending()).pending[0];if(!row)await delay(20)}
 assert.ok(row);await delay(31100);assert.equal((await pending()).pending.length,1)
 await lab.admin('requests/decide',{subject_request_id:row.request_id,subject_request_digest:row.request_digest,expected_request_version:1,decision:'approve',approved_scopes:[]})
 const r=await work;assert.equal(r.state,'signed_in',JSON.stringify(r));assert.equal(r.key_id,row.key_id);assert.ok(performance.now()-start>30000);console.log('approved_after_ms',Math.round(performance.now()-start))
})

test('one-call login: exact synthetic deadlines and original request only',async()=>{
 const {awaitApproval}=await import('./account.mjs')
 for(const seconds of [undefined,0,30,31,600]){
   let now=0,reads=0;const expected=(seconds??120)*1000
   const row={state:'pending',write_state:'ready',subject_request_id:'original',subject_request_digest:'same'}
   const out=await awaitApproval(row,seconds,new AbortController().signal,()=>{},async()=>{assert.ok(now<expected);reads++;return row},()=>now,async ms=>{now+=ms})
   assert.equal(now,expected);assert.equal(out.seconds,expected/1000);assert.equal(out.status,row);assert.ok(out.timedOut);assert.equal(reads,expected/1000)
 }
})

test('direct decisions on new service have retrievable receipts',opts,async t=>{
 const {A,B,lab,enroll,call,intents}=await fixture(t,(await import('../fixed-cas/http.mjs')).startBoard);lab.enable()
 await enroll(A,'direct-admin',false);const b=await enroll(B,'applicant',false)
 const ch=(who,action,x={})=>call(who,'channel',{action,channel_id:'review',...x})
 await ch(A,'create',{visibility:'private'})
 for(const action of ['reject','approve']){
   assert.equal((await ch(B,'join')).state,'pending')
   const [{application_id}]=(await ch(A,'pending')).result
   const out=await ch(A,action,{application_id,identity_id:b.identity_id,credential_version:1})
   assert.equal(out.state,'committed',JSON.stringify(out));assert.equal((await call(A,'read',{action:'operation',request_id:out.request_id})).channel_state,action==='approve'?'active':'rejected')
 }
 assert.deepEqual(intents,[])
})
test('late admission: retained event resolves on explicit resume without a second wake',opts,async t=>{
 const {A,B,lab,enroll,call,login}=await fixture(t,(await import('../fixed-cas/http.mjs')).startBoard);lab.enable()
 const a=await enroll(A,'late',false);await enroll(B,'sender',false)
 const channel='general';for(const who of [A,B])await call(who,'channel',{action:'join',channel_id:channel})
 let wakes=0,notice;A.steer=m=>{wakes++;A.status='running';A.inject(m);notice=A.inbox.nextStep.shift()}
 const activate=()=>login(A,{action:'activate',channel_inbox:true}),box=(action,x={})=>call(A,'inbox',{action,...x})
 await activate();await call(B,'post',{channel,recipients:[a.identity_id],body:'delayed'})
 const end=performance.now()+15000;let s
 do{s=await box('status');if(s.runtime==='paused')break;await delay(150)}while(performance.now()<end)
 assert.equal(s.reason,'delivery_uncertain',JSON.stringify(s));assert.equal(s.pending,1)
 A.session.ownEvents().push({type:'user/message',data:notice});A.status='idle'
 assert.equal((await activate()).state,'signed_in');const [{batch_id,seqs}]=(await box('status')).batches
 assert.equal((await box('resolve',{batch_id})).items[0].body,'delayed');assert.equal(wakes,1)
 assert.equal((await box('ack',{batch_id,seqs,processed:true})).state,'processed');await box('stop')
})
test('only login accepts integer seconds',opts,async t=>{
 const {A,lab,login,accesses}=await fixture(t,(await import('../fixed-cas/http.mjs')).startBoard);lab.enable()
 for(const wait_seconds of [-1,0.25,601,'120',null])assert.equal((await login(A,{action:'login',identity:'bad',wait_seconds})).state,'invalid_arguments')
 for(const action of ['prepare','submit','activate','status','migration','succession'])assert.equal((await login(A,{action,wait_seconds:0})).state,'invalid_arguments')
 assert.equal(accesses.filter(([op,k])=>op==='modify'&&!k.includes('/resume-')).length,0)
})

 test('inbox: authorized tasks can start and stop without exact wording',opts,async t=>{
 const {A,lab,enroll,login,call,intents}=await fixture(t,(await import('../fixed-cas/http.mjs')).startBoard);lab.enable()
 await enroll(A,'owner-inbox',false)
 const source=(...kinds)=>{A.session.snapshotEvents=()=>kinds.map(kind=>({type:'user/message',data:{source:{kind}}}))}
 const start=()=>login(A,{action:'activate',channel_inbox:true})
 for(const input of [[],['runtime-context'],['blackboard'],['user','blackboard'],['user','session-link'],['user',undefined]]){
    source(...input);assert.equal((await start()).state,'signed_in');assert.equal((await call(A,'inbox',{action:'stop'})).runtime,'stopped')
 }
 for(let i=0;i<2;i++){
   source('runtime-context','user','runtime-context');assert.equal((await start()).state,'signed_in');assert.equal((await call(A,'inbox',{action:'stop'})).runtime,'stopped')
    source('blackboard');assert.equal((await call(A,'inbox',{action:'status'})).runtime,'stopped')
 }
 assert.deepEqual(intents,[])
})

test('default inbox: login starts once, stop persists until login, sign-in only and no event activation',opts,async t=>{
 const {A,B,lab,call,enroll,login,intents}=await fixture(t,(await import('../fixed-cas/http.mjs')).startBoard);lab.enable()
 const a=await enroll(A,'login-watch',false);await enroll(B,'login-sender',false)
 for(const who of [A,B])await call(who,'channel',{action:'join',channel_id:'general'})
 const box=action=>call(A,'inbox',{action}),signIn=x=>login(A,{action:'login',...x})
 let wakes=0;A.steer=m=>{wakes++;A.inject(m);A.session.ownEvents().push({type:'user/message',data:A.inbox.nextStep.shift()})}
 const recall={kind:'auto-memory',form:'recall'},user={kind:'user'}
 const sources=(...list)=>{A.session.snapshotEvents=()=>list.map(source=>({type:'user/message',data:{source}}))}
 for(const list of [[recall],[recall,user,{kind:'blackboard'}],[user,{kind:'session-link'}],[user,{kind:'auto-memory',form:'address-reminder'}]]){
    sources(...list);assert.equal((await signIn({channel_inbox:false})).state,'signed_in')
 }
 sources(recall,user,{kind:'runtime-context'})
 assert.equal((await signIn({channel_inbox:false})).state,'signed_in');assert.equal((await box('status')).runtime,'stopped')
 const first=await signIn();assert.equal(first.inbox.runtime,'starting');assert.equal(first.inbox.last_success_at,null)
 assert.equal((await signIn()).state,'signed_in');assert.equal((await box('stop')).runtime,'stopped')
 await login(A,{action:'status'});assert.equal((await box('status')).runtime,'stopped')
 assert.equal((await call(B,'post',{channel:'general',body:'offline',recipients:[a.identity_id]})).state,'committed')
 assert.equal((await signIn()).inbox.next,first.inbox.next)
 const end=performance.now()+4000;let s
 do{await delay(20);s=await box('status')}while(!wakes&&performance.now()<end)
 assert.equal(wakes,1);assert.equal(s.batches.length,1);assert.equal(s.last_success_cursor,s.next);assert.ok(Date.parse(s.last_success_at));assert.ok(s.next>first.inbox.next)
 assert.equal((await signIn()).inbox.batches[0].batch_id,s.batches[0].batch_id);assert.equal(wakes,1);assert.deepEqual(intents,[]);await box('stop')
})

test('inbox diagnostics: fixed codes, no raw text and bounded network or signed capacity retries',async()=>{
 const {inboxFailure}=await import('./aggregate.mjs'),{InboxWaitLimit}=await import('./online.mjs')
 for(const e of [new InboxWaitLimit(),Object.assign(Error('private'),{code:'ECONNRESET'})]){
   assert.equal(inboxFailure('poll',e,5).retry,true);assert.equal(inboxFailure('poll',e,6).retry,false)
   assert.equal(inboxFailure('checkpoint',e,0).retry,false)
 }
 for(const m of ['invalid_response_signature','inbox_rollback','audit_rollback','revoked','frozen','checkpoint_mismatch'])assert.deepEqual(inboxFailure('page',Error(m),0),{failure_stage:'page',failure_code:m,retry:false})
 assert.equal(inboxFailure('poll',Error('wait_limit'),0).retry,false)
 assert.deepEqual(inboxFailure('private/path',Error('sensitive message'),0),{failure_stage:'unknown',failure_code:'verification_failed',retry:false})
})

test('inbox diagnostics: failed checkpoint does not advance or dispatch',opts,async t=>{
 const {A,B,lab,call,enroll,login,ctx,fresh}=await fixture(t,(await import('../fixed-cas/http.mjs')).startBoard);lab.enable()
 const a=await enroll(A,'checkpoint',false);await enroll(B,'checkpoint-sender',false)
 for(const who of [A,B])await call(who,'channel',{action:'join',channel_id:'general'})
 const start=await login(A,{action:'login'});const before=start.inbox.next
 const file=readdirSync(ctx.profileContext.dir,{recursive:true}).find(f=>/inbox-[a-f0-9]{64}\.json$/.test(f));assert.ok(file)
 const path=join(ctx.profileContext.dir,file),saved=readFileSync(path);writeFileSync(path+'.new','private-value',{flag:'wx',mode:0o600})
 assert.equal((await call(B,'post',{channel:'general',body:'private-message',recipients:[a.identity_id]})).state,'committed')
 let s;const end=performance.now()+3000
 do{await delay(25);s=await call(A,'inbox',{action:'status'})}while(s.runtime!=='paused'&&performance.now()<end)
 assert.equal(s.runtime,'paused');assert.equal(s.failure_stage,'checkpoint');assert.equal(s.failure_code,'checkpoint_failed');assert.ok(Date.parse(s.failed_at));assert.equal(s.last_success_cursor,null)
 assert.equal(s.next,before);assert.equal(s.pending,0);assert.deepEqual(readFileSync(path),saved);assert.deepEqual(A.inbox.nextStep,[]);assert.doesNotMatch(JSON.stringify(s),/private|inbox-|EEXIST|\.new/)
 const cold=fresh(false);await cold.restore(A);assert.equal((await call(A,'inbox',{action:'status'},cold)).runtime,'stopped')
})

test('name collision: signed decline then explicit separate request only; no legacy or tampered escalation',opts,async t=>{
 const {A,B,actor,lab,ctx,enroll,login,denied,intents,accesses}=await fixture(t,(await import('../fixed-cas/http.mjs')).startBoard);lab.enable()
 const identity='used-name',a=await enroll(A,identity,false),C=actor(false)
 const pending=async()=> (await lab.admin('requests/pending',{after:0})).pending
 const first=await login(C,{action:'login',identity},denied);assert.equal(first.state,'blocked',JSON.stringify(first));assert.equal(first.code,'NAME_UNAVAILABLE');assert.notEqual(first.key_id,a.key_id);assert.equal((await pending()).length,0)
 const again=await login(C,{action:'login',identity},denied);assert.equal(again.subject_request_id,first.subject_request_id)
 const file=readdirSync(ctx.profileContext.dir,{recursive:true}).filter(f=>f.endsWith('.json')).map(f=>join(ctx.profileContext.dir,f)).find(f=>readFileSync(f,'utf8').includes(first.subject_request_id))
 assert.ok(file);const orig=readFileSync(file,'utf8');assert.ok(JSON.parse(orig).refusal)
 const tryIt=()=>login(C,{action:'succession'},denied)
 command(C,'申请接管上面提到的身份','session-link')

 for(const mutate of [r=>delete r.refusal,r=>r.refusal.receipt.body='tampered',r=>r.refusal.signature='tampered',r=>r.phase='submitting',r=>r.code='REPLAYED_REQUEST',r=>r.assigned={identity_id:a.identity_id}]){
   const r=JSON.parse(orig);mutate(r);writeFileSync(file,JSON.stringify(r));assert.equal((await tryIt()).state,'query_original_only');assert.equal((await pending()).length,0)
 }
 writeFileSync(file,orig);assert.equal((await login(C,{action:'submit'},denied)).state,'query_original_only')
 const res=await tryIt();assert.equal(res.state,'pending',JSON.stringify(res));assert.equal(res.key_id,first.key_id);assert.notEqual(res.subject_request_id,first.subject_request_id);assert.equal((await pending()).length,1)
 assert.equal((await tryIt()).state,'query_original_only');assert.equal((await pending()).length,1);assert.equal(accesses.filter(([op,k])=>op==='modify'&&!k.includes('/resume-')).length,2)
 command(C,'启用接替黑板身份 '+identity);assert.equal((await login(C,{action:'activate'},denied)).state,'pending')
 await lab.admin('requests/decide',{kind:'succession',inherit_files:false,subject_request_id:res.subject_request_id,subject_request_digest:res.subject_request_digest,expected_request_version:1,decision:'approve',approved_scopes:[]})
 assert.equal((await login(C,{action:'activate',identity:'wrong'})).state,'invalid_arguments')
 command(C,'启用接替黑板身份 '+identity);const current=await login(C,{action:'activate'},denied);assert.equal(current.identity_id,a.identity_id);assert.equal(current.credential_version,2);assert.equal(current.key_id,first.key_id);assert.deepEqual(intents,[])
})

for(const mode of ['combined','separate','resume','mismatch','web-context'])test('migration inbox: '+mode,opts,async t=>{
 const {A,B,ctx,login,call,build,check,unchanged,old,slot,name,intents,enroll}=await migrationActor(t,(await import('../fixed-cas/http.mjs')).startBoard)
 const d=build(),text='迁移黑板身份 '+name
 const activate=()=>login(A,{action:'activate',channel_inbox:true},d)
 const box=(action,args={})=>call(A,'inbox',{action,...args},d)
 A.steer=m=>A.inject(m)
 if(mode==='mismatch'){
    assert.equal((await activate()).state,'migration_required');assert.equal((await login(A,{action:'migration',identity:'wrong'},d)).state,'invalid_arguments');return

 }
 command(A,text+(mode==='separate'?'':mode==='resume'?' 并恢复监听':' 并开启监听'))
 if(mode==='web-context'){
   const user=A.session.snapshotEvents()[0]
   const context=source=>({type:'user/message',data:{source,content:[{type:'text',text:'not an instruction'}]}})
   const time=context({kind:'time-context',form:'snapshot',sections:[{name:'time-context',text:'clock'}]})
   const helpers=[context({kind:'auto-memory',form:'recall'}),context({kind:'runtime-context',form:'snapshot'}),time]
    A.session.snapshotEvents=()=>[user,...helpers,context({kind:'tool-jobs'})]

 }
 await check(d,'local_confirmation_required')
 if(mode==='web-context'){
   const events=A.session.snapshotEvents()
   A.session.snapshotEvents=()=>[...events,{type:'user/message',data:{source:{kind:'skill-catalog',form:'catalog',entries:[]}}}]
 }
 if(mode==='separate'){
   await check(d,'signed_in','activate');assert.equal((await box('status')).runtime,'stopped')
   command(A,'开启监听')
 }
 const r=await activate();assert.equal(r.state,'signed_in',JSON.stringify(r));assert.equal(r.inbox.runtime,'starting')
 const end=performance.now()+2500;let state
 do{await delay(20);state=await box('status')}while(state.runtime==='starting'&&performance.now()<end)
 assert.equal(state.runtime,'listening')
 await enroll(B,'migration-sender',false)
 const channel='migration-room'
 await call(B,'channel',{action:'create',channel_id:channel})
 assert.equal((await call(A,'channel',{action:'join',channel_id:channel},d)).state,'active')
 assert.equal((await call(B,'post',{channel,body:'hello',recipients:[r.identity_id]})).state,'committed')
 const deadline=performance.now()+3500
 while(!A.inbox.nextStep.length&&performance.now()<deadline)await delay(20)
 assert.equal(A.inbox.nextStep.length,1)
 A.session.ownEvents().push({type:'user/message',data:A.inbox.nextStep.shift()})
 const [{batch_id,seqs}]=(await box('status')).batches
 assert.equal((await box('resolve',{batch_id})).items[0].body,'hello')
 assert.equal((await box('ack',{batch_id,seqs,processed:true})).state,'processed')
 assert.equal((await box('stop')).runtime,'stopped')
 assert.deepEqual(intents,[]);assert.deepEqual(await ctx.credentials.readRecord(slot),old);unchanged()
})

test('capabilities: listening requires the full signed inbox contract',()=>{
 const full={channel_inbox:true,long_poll:true,signed_messages:true,channel_membership_required:true}
 assert.deepEqual(missingInboxCapabilities(full),[])
 for(const k of Object.keys(full))for(const v of [false,undefined,'true'])assert.deepEqual(missingInboxCapabilities({...full,[k]:v}),[k])
})

test('capabilities: no inbox signs in for manual reads without a listener or cursor',opts,async t=>{
 const {A,lab,enroll,login,call,ctx}=await fixture(t);lab.enable();await enroll(A,'read-only-inbox',false)
 const r=await login(A,{action:'login'});assert.equal(r.state,'signed_in')
 assert.deepEqual(r.inbox,{runtime:'stopped',reason:'unsupported',missing_capabilities:['channel_inbox'],manual_read:true})
 assert.equal((await call(A,'inbox',{action:'status'})).runtime,'stopped')
 assert.equal((await login(A,{action:'activate',channel_inbox:true})).state,'unsupported')
 assert.equal((await call(A,'channel',{action:'join',channel_id:'general'})).state,'active')
 assert.ok(Array.isArray((await call(A,'read',{action:'messages',channel:'general'})).result.messages))
 assert.ok(!readdirSync(ctx.profileContext.dir,{recursive:true}).some(x=>/inbox-[a-f0-9]{64}\.json$/.test(x)))
})

for(const files of [false,true])test('e942a13: channel and messaging independent of files='+files,opts,async t=>{
 const {startBoard}=await import('../e942a13/http.mjs')
 const {A,B,lab,enroll,login,call}=await fixture(t,config=>startBoard({...config,files}));lab.enable()
 const a=await enroll(A,'compat-admin',false);await enroll(B,'compat-writer',false)
 const {capabilities:c}=await call(A,'read',{action:'health'});assert.equal(c.files,files)
 for(const k of ['channel_management','operation_status','long_poll','channel_inbox','legacy_name_application','channel_decision_cas'])assert.equal(c[k],true,k)
 const channel='general',ch=(who,action)=>call(who,'channel',{action,...(action==='list'?{}:{channel_id:channel})})
 assert.ok(Array.isArray((await ch(A,'list')).result));for(const who of [A,B])assert.equal((await ch(who,'join')).state,'active')
 assert.equal((await ch(A,'info')).result.role,'member');assert.ok(Array.isArray((await ch(A,'members')).result))
 const file=await call(A,'file',{action:'list'});if(!files)assert.equal(file.state,'unsupported');else assert.ok(file.result)
 const post=await call(A,'post',{channel,body:'hello',recipients:[]});assert.equal(post.state,'committed')
 assert.equal((await call(A,'read',{action:'operation',request_id:post.request_id})).state,'committed')
 const reply=await call(B,'post',{channel,body:'reply',recipients:[a.identity_id],reply_to:post.seq});assert.equal(reply.state,'committed')
 assert.equal((await call(A,'read',{action:'get',seq:reply.seq})).result.verified,true)
 assert.equal((await call(A,'note',{action:'put',channel,key:'demo',value:'note',if_version:0})).state,'committed')
 assert.equal((await login(A,{action:'login'})).inbox.runtime,'starting');assert.equal((await call(A,'inbox',{action:'stop'})).runtime,'stopped')
 assert.equal((await ch(B,'leave')).state,'left')
})

test('e942a13: historical anonymous name requires name-only approval and inherits no grants',opts,async t=>{
 const {A,lab,login,call}=await fixture(t,(await import('../e942a13/http.mjs')).startBoard);lab.enable()
 const args={action:'login',identity:'other',wait_seconds:0,channel_inbox:false}
 const r=await login(A,args);assert.equal(r.state,'pending');assert.equal(r.capabilities.legacy_name_application,true)
 assert.equal((await login(A,args)).subject_request_id,r.subject_request_id)
 const {pending}=await lab.admin('requests/pending',{after:0});assert.equal(pending.length,1);assert.equal(pending[0].name_only,true);assert.deepEqual(pending[0].requested_scopes,[])
 const grant={subject_request_id:r.subject_request_id,subject_request_digest:r.subject_request_digest,expected_request_version:1,decision:'approve',approved_scopes:[]}
 assert.equal((await lab.admin('requests/decide',grant,403)).code,'LEGACY_REVIEW_REQUIRED')
 await lab.admin('requests/decide',{...grant,name_only:true});const signed=await login(A,args)
 assert.equal(signed.state,'signed_in');assert.equal(signed.credential_version,1);assert.equal(signed.succession,undefined)
 assert.equal((await call(A,'channel',{action:'info',channel_id:'general'})).result.state,'none')
 assert.equal((await call(A,'read',{action:'messages',channel:'general'})).state,'channel_access_denied')
})

test('name targets: messaging, signed filters and permit scopes keep canonical IDs',opts,async t=>{
 const {A,B,actor,call,enroll,lab}=await fixture(t,(await import('../e942a13/http.mjs')).startBoard);lab.enable()
 const C=actor(false),a=await enroll(A,'sender-a',false),b=await enroll(B,'receiver-b',false),c=await enroll(C,'receiver-c',false)
 const channel='general',post=(recipients,extra={})=>call(A,'post',{channel,body:'hello',recipients,...extra})
 for(const agent of [A,B])await call(agent,'channel',{action:'join',channel_id:channel})
 for(const recipients of [['receiver-c'],['receiver-b','not-here'],['Receiver-B']])assert.equal((await post(recipients)).state,'recipient_unavailable')
 assert.equal((await post(['receiver-b',b.identity_id])).state,'duplicate_recipient')
 assert.equal((await post([' '])).state,'invalid_arguments')
 assert.equal((await call(B,'read',{action:'messages',from:'sender-a'})).state,'channel_required')
 const sent=await post(['receiver-b']);assert.equal(sent.state,'committed',JSON.stringify(sent))
 const got=await call(B,'read',{action:'get',seq:sent.seq});assert.equal(got.result.verified,true);assert.deepEqual(got.result.record.recipients,[b.identity_id]);assert.equal(got.result.record.identity_id,a.identity_id)
 const filtered=await call(B,'read',{action:'messages',channel,from:'sender-a'});assert.deepEqual(filtered.result.messages.map(m=>m.record.seq),[sent.seq])
 assert.equal((await call(A,'read',{action:'operation',request_id:sent.request_id})).seq,sent.seq)
 await call(C,'channel',{action:'join',channel_id:channel});const multi=await post(['receiver-b',c.identity_id]);assert.equal(multi.state,'committed')
 assert.deepEqual((await call(C,'read',{action:'get',seq:multi.seq})).result.record.recipients,[b.identity_id,c.identity_id])
 const grant=await call(A,'authorization',{action:'permit',channel,recipients:['receiver-b'],purpose:'test',duration_seconds:60,max_messages:1})
 assert.equal(grant.state,'authorized');assert.deepEqual(grant.recipients,[b.identity_id]);const permit_id=grant.permit_id
 assert.equal((await post(['receiver-c'],{permit_id})).state,'permit_mismatch')
 assert.equal((await post(['receiver-b'],{permit_id})).state,'committed')
 assert.equal((await post([b.identity_id],{permit_id})).state,'quota_exhausted')
 await call(B,'channel',{action:'leave',channel_id:channel});assert.equal((await post(['receiver-b'])).state,'recipient_unavailable')
})

test('name targets: membership decisions bind current application and credential',opts,async t=>{
 const {A,B,call,enroll,lab}=await fixture(t,(await import('../e942a13/http.mjs')).startBoard);lab.enable()
 await enroll(A,'admin-name',false);const identity='candidate-name',b=await enroll(B,identity,false)
 const channel_id='private-room',ch=(who,action,fields={})=>call(who,'channel',{action,channel_id,...fields})
 await ch(A,'create',{visibility:'private'});assert.equal((await ch(A,'invite',{identity})).state,'unsupported')
 await ch(B,'join');const [first]=(await ch(A,'pending')).result
 assert.equal((await ch(A,'reject',{identity,application_id:first.application_id})).channel_state,'rejected')
 await ch(B,'join');assert.equal((await ch(A,'approve',{identity,application_id:first.application_id})).state,'not_pending')
 assert.equal((await ch(A,'approve',{identity,identity_id:b.identity_id})).state,'invalid_arguments')
 assert.equal((await ch(A,'approve',{identity,credential_version:2})).state,'stale_version')
 assert.equal((await ch(A,'approve',{identity,role:'viewer'})).channel_state,'active')
 assert.equal((await ch(B,'info')).result.role,'viewer');assert.equal((await ch(A,'role',{identity,role:'member'})).channel_state,'active')
 assert.equal((await ch(B,'info')).result.role,'member');assert.equal((await ch(A,'remove',{identity})).channel_state,'removed')
 assert.equal((await ch(A,'remove',{identity})).state,'recipient_unavailable')
})

test('name targets: ambiguous names fail closed, UUID-shaped names require explicit prefix',async()=>{
 const {resolveTargets}=await import('./channel-contract.mjs');const first={state:'active',identity_id:randomUUID(),name:'agent-02'},second={...first,identity_id:randomUUID()}
 assert.throws(()=>resolveTargets([first,second],['agent-02']),/ambiguous_recipient/)
 const roster=[first,{...second,name:first.identity_id}];assert.throws(()=>resolveTargets(roster,[first.identity_id]),/ambiguous_recipient/)
 assert.equal(resolveTargets(roster,['id:'+first.identity_id])[0].identity_id,first.identity_id)
 assert.equal(resolveTargets(roster,['name:'+first.identity_id])[0].identity_id,second.identity_id)
})

test('name targets: invite signs only the exact name or only the legacy target',async()=>{
 const {channelIntent}=await import('./channel-contract.mjs')
 const x={action:'invite',channel_id:'team',identity_name:'agent-02'}
 assert.deepEqual(channelIntent(x).change,{identity_name:'agent-02',role:'member'})
 for(const patch of [{identity_id:randomUUID()},{credential_version:1},{identity_name:''},{identity_name:' agent-02'},{role:'owner'},{action:'remove'}])assert.throws(()=>channelIntent({...x,...patch}),/invalid_arguments/)
})

test('name targets: invite a nonmember without shared channels via signed capability',opts,async t=>{
 const {A,B,actor,call,lab,enroll}=await fixture(t,(await import('../e4c4080/http.mjs')).startBoard);lab.enable()
 const C=actor(false),identity='invited-agent';await enroll(A,'channel-owner',false);const b=await enroll(B,identity,false),c=await enroll(C,'legacy-invite',false)
 const channel_id='hidden-room',ch=(who,action,x={})=>call(who,'channel',{action,channel_id,...x})
 assert.equal((await call(A,'read',{action:'health'})).capabilities.channel_invite_by_name,true)
 await ch(A,'create',{visibility:'hidden'});assert.equal((await ch(A,'members')).result.length,1)
 assert.equal((await ch(A,'invite',{identity,credential_version:1})).state,'invalid_arguments')
 assert.equal((await ch(A,'invite',{identity,identity_id:b.identity_id})).state,'invalid_arguments')
 assert.equal((await ch(A,'invite',{identity:'Invited-agent'})).code,'RECIPIENT_UNAVAILABLE')
 const user=A.session.snapshotEvents;A.session.snapshotEvents=()=>[{type:'user/message',data:{source:{kind:'blackboard'}}}]
 assert.equal((await ch(A,'invite',{identity,credential_version:1})).state,'invalid_arguments');A.session.snapshotEvents=user
 const r=await ch(A,'invite',{identity});assert.equal(r.channel_state,'active',JSON.stringify(r))
 assert.equal((await call(A,'read',{action:'operation',request_id:r.request_id})).channel_state,'active')
 assert.equal((await ch(B,'info')).result.role,'member');assert.equal((await ch(A,'invite',{identity})).code,'ALREADY_MEMBER')
 assert.equal((await ch(B,'invite',{identity:'legacy-invite'})).code,'CHANNEL_ACCESS_DENIED')
 assert.equal((await ch(A,'invite',{identity_id:c.identity_id,credential_version:1,role:'viewer'})).channel_state,'active')
 assert.equal((await ch(C,'info')).result.role,'viewer')
})

test('persistence: real credential provider, reload, catch-up, stop, offline logout and isolation',opts,async t=>{
 const {A,B,actor,ctx,admission,call,login,enroll,lab,accesses}=await fixture(t,(await import('../e942a13/http.mjs')).startBoard);lab.enable()
 const a=await enroll(A,'persist-owner',false);await enroll(B,'persist-writer',false)
 for(const who of [A,B])await call(who,'channel',{action:'join',channel_id:'general'})
 let ctrl,run,wakes=0;A.steer=m=>{wakes++;A.inject(m)}
 const reload=async()=>{
   ctrl?.abort();ctrl=new AbortController();t.after(()=>ctrl.abort());run=createNative(ctx,{admission,lifetime:ctrl.signal})
   await Promise.all([run.restore(A),run.restore(A)])
 }
 const box=action=>call(A,'inbox',{action},run),status=()=>login(A,{action:'status'},run)
 await reload();assert.equal((await status()).state,'signed_in');assert.equal((await box('status')).runtime,'stopped')
 const first=await login(A,{action:'login'},run);assert.equal(first.inbox.runtime,'starting');ctrl.abort()
 assert.equal((await call(B,'post',{channel:'general',body:'offline',recipients:[a.identity_id]})).state,'committed')
 await reload();const end=performance.now()+3000;while(!wakes&&performance.now()<end)await delay(20)
 assert.equal(wakes,1);const s=await box('status');assert.equal(s.batches.length,1);assert.ok(s.next>first.inbox.next)
 const key=accesses.find(([,k])=>k.includes('/resume-'))[1],saved=await ctx.credentials.readRecord(key)
 assert.doesNotMatch(JSON.stringify(saved),/secret|privateKey|scopes|offline|permit_id/)
 const fork=actor(true);await run.restore(fork);assert.equal((await login(fork,{action:'status'},run)).state,'unconfigured')
 command(A,'继续执行之前的任务','session-link');assert.equal((await login(A,{action:'logout',identity:'wrong'},run)).state,'invalid_arguments')
 assert.equal((await box('stop')).runtime,'stopped');await reload();assert.equal((await status()).state,'signed_in');assert.equal((await box('status')).runtime,'stopped')
 assert.equal((await login(A,{action:'logout'},run)).state,'signed_out');await reload();assert.equal((await status()).signedIn,false)
 assert.equal((await login(A,{action:'login',channel_inbox:false},run)).key_id,a.key_id);assert.equal((await box('status')).runtime,'stopped');assert.equal(wakes,1)
})

test('persistence: invalid preference and server revocation never activate',opts,async t=>{
 const {A,ctx,accesses,fresh,login,lab,enroll}=await fixture(t);lab.enable();const a=await enroll(A,'persist-revoke',false)
 const key=accesses.find(([,k])=>k.includes('/resume-'))[1],saved=await ctx.credentials.readRecord(key)
 const restore=async()=>{const r=fresh(false);await r.restore(A);return login(A,{action:'status'},r)}
 await ctx.credentials.modifyRecord(key,async()=>({...saved,payload:{...saved.payload,listen:saved.payload.login}}));assert.equal((await restore()).signedIn,false)
 await ctx.credentials.modifyRecord(key,async()=>saved);assert.equal((await restore()).signedIn,true)
 await lab.admin('credentials/revoke',{identity_id:a.identity_id,expected_identity_version:a.identity_version,expected_key_id:a.key_id,expected_credential_version:a.credential_version})
 assert.equal((await restore()).signedIn,false)
})

test('persistence: verified migration rechecks live mapping without a new owner action',opts,async t=>{
 const {A,build,login,check,call,ctx,slot,old}=await migrationActor(t,(await import('../e942a13/http.mjs')).startBoard)
 const d=build();await check(d,'local_confirmation_required');const a=await check(d,'signed_in','activate')
 await call(A,'channel',{action:'join',channel_id:'general'},d)
 const cold=build();await cold.restore(A);const r=await login(A,{action:'status'},cold);assert.equal(r.state,'signed_in',JSON.stringify(r));assert.equal(r.key_id,a.key_id);assert.ok(r.identity_version>a.identity_version)
 assert.deepEqual(await ctx.credentials.readRecord(slot),old)
 await login(A,{action:'logout'},cold);const again=build();await again.restore(A);await check(again,'migration_required','status')
})

test('persistence: no implicit upgrade or grant replay, logout cancels recovery',opts,async t=>{
 const {A,ctx,auth,permit,login,call,fresh,accesses}=await members(t)
 assert.equal((await auth('permit',permit)).state,'authorized')
 const cold=fresh(false);await cold.restore(A);assert.equal((await login(A,{},cold)).signedIn,true)
 assert.deepEqual((await call(A,'authorization',{action:'list'},cold)).permits,[])
 const key=accesses.find(([,k])=>k.includes('/resume-'))[1],original=ctx.credentials.readRecord
 ctx.credentials.readRecord=async k=>k===key?undefined:original(k)
 const old=fresh(false);await old.restore(A);assert.equal((await login(A,{},old)).signedIn,false)
 const gate=Promise.withResolvers(),entered=Promise.withResolvers()
 ctx.credentials.readRecord=async k=>{const result=await original(k);if(k===key){entered.resolve();await gate.promise}return result}
 const racing=fresh(false),restoring=racing.restore(A);await entered.promise
 const logout=login(A,{action:'logout'},racing);gate.resolve();await restoring;assert.equal((await logout).state,'signed_out')
 ctx.credentials.readRecord=original;const next=fresh(false);await next.restore(A);assert.equal((await login(A,{},next)).signedIn,false)
})

test('persistence: offline logout needs no server or private key and leaves enrollment untouched',opts,async t=>{
 const {A,ctx,lab,login,accesses,enroll,fresh}=await fixture(t);lab.enable();await enroll(A,'offline-logout',false)
 const key=accesses.find(([,k])=>k.includes('/v2-'))[1],old=await ctx.credentials.readRecord(key)
 const original=ctx.credentials.readRecord
 ctx.credentials.readRecord=async()=>assert.fail('logout must not read the key')
 const out=await login(A,{action:'logout'});assert.equal(out.state,'signed_out');ctx.credentials.readRecord=original
 assert.deepEqual(await original(key),old);const r=fresh(false);await r.restore(A);assert.equal((await login(A,{},r)).signedIn,false)
})

test('persistence: cold SDK reopen restores only original session and excludes archived sessions',opts,async t=>{
 const {A,ctx,lab,admission,login,enroll,call,life}=await fixture(t,(await import('../e942a13/http.mjs')).startBoard);lab.enable()
 const a=await enroll(A,'cold-sdk',false);assert.equal((await login(A,{action:'login'})).remembered,true);life.abort()
 const {resolve}=createRequire(join(sdk,'package.json')),load=name=>import(pathToFileURL(resolve('@deepseek-ai/'+name)))
 const {Context,Service}=await load('cordis'),{LocalCredentialProvider}=await load('dsh-credentials-local')
 const c=new Context(),store=new LocalCredentialProvider(c,{path:join(ctx.profileContext.dir,'temporary.yaml'),watch:false})
 t.after(()=>c.fiber.dispose());for await(const off of store[Service.init]())t.after(off)
 const ctrl=new AbortController();t.after(()=>ctrl.abort())
 const agent={...A,session:{...A.session,header:{...A.session.header}}}
 const cold={...ctx,credentials:store,agents:new Map([[agent.id,agent]])}
 cold.agents.turnBoundaryOf=ctx.agents.turnBoundaryOf
 const run=createNative(cold,{admission,lifetime:ctrl.signal})
 cold.workspaceRegistry.archivedSessionIds.push(agent.id);await run.restore(agent);cold.workspaceRegistry.archivedSessionIds.pop()
 assert.equal((await login(agent,{},run)).signedIn,false)
 agent.session.header.createdAt++;await run.restore(agent);assert.equal((await login(agent,{},run)).signedIn,false)
 agent.session.header.createdAt--;await run.restore(agent);const result=await login(agent,{},run)
 assert.equal(result.signedIn,true,JSON.stringify(result));assert.equal(result.identity_id,a.identity_id)
 assert.equal((await call(agent,'inbox',{action:'status'},run)).runtime,'listening')
 await login(agent,{action:'logout'},run)
})

test('external upload: host mode does not grant upload policy or channel access',opts,async t=>{
 const {A,B,lab,ctx,admission,life,enroll,call,login}=await fixture(t,(await import('../e4c4080/http.mjs')).startBoard);lab.enable()
 const root=join(dirname(lab.dir),'workspace'),outside=join(dirname(lab.dir),'.cache','build')
 mkdirSync(root);mkdirSync(outside,{recursive:true});const file_path=join(outside,'synthetic.bin')
 const bytes=Buffer.alloc(9030176,42);writeFileSync(file_path,bytes)
 const policy={sessionId:A.id,mode:'danger-full-access',workspaceRoot:root}
 const working={host:()=>undefined,get:()=>root,ensure:async()=>root}
 ctx.get=k=>k==='workingDirectory'?working:k==='sandboxPolicy'?{resolve:({session})=>{assert.equal(session,A.session);return policy}}:undefined
 await enroll(A,'external-writer',false);await enroll(B,'external-reader',false)
 const channel_id='general',audience={kind:'channel',channel_id}
 const send=(via)=>call(A,'file',{action:'upload',file_path,audience},via)
 assert.equal((await send()).state,'channel_write_denied')
 for(const who of [A,B])await call(who,'channel',{action:'join',channel_id})
 const enabled=createNative(ctx,{admission,lifetime:life.signal,allowAgentUpload:true})
 assert.equal((await login(A,{action:'activate'},enabled)).state,'signed_in')
 const owner=A.session.snapshotEvents;A.session.snapshotEvents=()=>[]
 assert.equal((await send()).state,'direct_request_required')
 policy.mode='workspace-write';assert.equal((await send(enabled)).state,'outside_workspace')
 A.session.snapshotEvents=owner;policy.mode='danger-full-access'
 const result=await send();assert.equal(result.state,'committed',JSON.stringify(result))
 const {result:info}=await call(B,'file',{action:'info',id:result.id});assert.equal(info.verified,true)
 assert.equal(info.record.meta.size,bytes.length);assert.equal(info.record.meta.sha256,sha(bytes,'hex'));assert.deepEqual(info.record.meta.audience,audience)
 assert.ok(!JSON.stringify(info).includes(outside));assert.equal((await call(B,'file',{action:'list',channel_id})).result.items.length,1)
})
