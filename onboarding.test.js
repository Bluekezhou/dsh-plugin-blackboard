import test from 'node:test'
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { once } from 'node:events'
import { mkdtempSync, realpathSync, rmSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { pathToFileURL } from 'node:url'
import { createHash } from 'node:crypto'
import { createRequire } from 'node:module'
import { createBoard } from './board.js'
import { bindingKey, createPilot } from './pilot.js'

const source=process.env.BB_ONBOARD_SOURCE, sdk=process.env.BB_TEST_SDK
const options={skip:!source || !sdk,timeout:20000}
const moduleAt=file=>import(pathToFileURL(join(source,file)))
const hash=x=>createHash('sha256').update(x).digest('base64url')
const signal=()=>AbortSignal.timeout(10000)

// Exercise domain operations with the real temporary provider. No fabricated Peer.
async function lab(t, mock=false) {
  const base=realpathSync(tmpdir()), dir=mkdtempSync(join(base,'dsh-registration-'))
  const dataDir=join(dir,'board')
  const resolve=createRequire(join(sdk,'package.json')).resolve
  const {Context,Service}=await import(pathToFileURL(resolve('@deepseek-ai/cordis')))
  const {LocalCredentialProvider}=await import(pathToFileURL(resolve('@deepseek-ai/dsh-credentials-local')))
  const {administer}=await moduleAt('trust.mjs')
  const disposers=[]
  let server, store
  t.after(async()=>{
    if(server) await server.close()
    for(const fn of disposers.reverse()) await fn()
    assert.ok(dir.startsWith(join(base,'dsh-registration-')) && realpathSync(dir)===dir)
    rmSync(dir,{recursive:true})
  })
  const state={submits:0,probes:0,mode:'normal',supported:true}
  if(mock) {
    const {responseSigner}=await moduleAt('response-signing.mjs')
    const signer=responseSigner(dir,true)
    const http=createServer(async(req,res)=>{
      const raw=Buffer.concat(await Array.fromAsync(req)), body=raw.length?JSON.parse(raw):{}
      req.requestDigest=`sha-256=:${createHash('sha256').update(raw).digest('base64')}:`
      const key_id=body.public_key && hash(Buffer.from(body.public_key,'base64url'))
      const result={identity:body.identity,key_id}
      let status=200, value
      if(req.url==='/health')value={capabilities:{signed_requests:true,signed_messages:true,signed_notes:true,signed_responses:true,registration_status:state.supported},response_signing:signer.info}
      else if(req.url==='/identities/registration-status') {
        state.probes++
        value={...result,status:state.mode==='bad-state'?'unexpected':'absent'}
        if(state.mode==='wrong-author')value.identity='other'
        if(state.mode==='wrong-id')value.key_id=hash('wrong')
        if(state.mode==='bad-status')status=202
      } else if(req.url==='/identities/register') {
        state.submits++;status=202;value={...result,status:'pending'}
        if(state.mode==='disconnect')return res.destroy()
      } else {status=404;value={error:'unexpected request'}}
      const bytes=JSON.stringify(value), type='application/json; charset=utf-8'
      const headers=signer.headers(req,server.url,status,type,bytes)
      res.writeHead(status,{'content-type':type,...headers})
      res.end(bytes+(state.mode==='bad-proof' && req.url.endsWith('-status')?' ':''))
    })
    http.listen(0,'127.0.0.1');await once(http,'listening')
    server={url:`http://127.0.0.1:${http.address().port}`,close:async()=>{const p=once(http,'close');http.close();http.closeAllConnections();await p}}
  } else {
    const {startServer}=await moduleAt('server.mjs')
    server=await startServer({host:'127.0.0.1',port:0,dataDir,signed:true,responseSigning:true,storage:'sqlite'})
  }
  const origin=server.url
  const pin=JSON.parse(readFileSync(join(mock?dir:dataDir,'response-identity.json'),'utf8')).public_key
  const agent=id=>({id,session:{id,header:{id,isSeeded:false}}})
  const a=agent('a'), b=agent('b'),agents=new Map([[a.id,a],[b.id,b]])
  const ctx={agents,profileContext:{dir},workspaceRegistry:{archivedSessionIds:[]},get:k=>k==='credentials'?store:undefined}
  const key=x=>bindingKey(dir,origin,x.id)
  const rows=[{id:'sub',delivery:'wake',lastDelivery:'wake',manualAck:true,next:12,awaitingAck:[12],title:'private title',error:'not for display'}]
  const listener={list:()=>rows}
  async function start(){
    store=new LocalCredentialProvider(new Context(),{path:join(dir,'test.yaml'),watch:false})
    for await(const fn of store[Service.init]())disposers.push(fn)
    const pilot=createPilot(ctx,origin), board=createBoard(origin,pilot,pin)
    const run=pilot.identityOperations(board.request,listener)
    return {board,run,call:(agent,op,guard=()=>true)=>run(agent,op,signal(),guard)}
  }
  return {a,b,agents,ctx,origin,pin,rows,state,start,record:x=>store.readRecord(key(x)),
    change:(x,fn)=>store.modifyRecord(key(x),async r=>({kind:'grant',payload:fn(r.payload)})),
    admin:(op,who,id)=>administer(dataDir,op,who,id), ...await start()}
}

test('onboarding: parallel sessions, admin approval, diagnostic read only, cancel and explicit restart resume',options,async t=>{
  let now=0
  t.mock.method(performance,'now',()=>now)
  const l=await lab(t),{a,b,call,admin}=l
  assert.equal((await l.run(a,'onboard alpha',signal())).kind,'error')
  assert.equal((await call(a,'doctor')).report.state,'unconfigured')
  assert.equal(await l.record(a),undefined)
  const [one,two]=await Promise.all([call(a,'onboard alpha'),call(b,'onboard beta')])
  assert.equal(one.kind,'success',one.text);assert.equal(two.kind,'success',two.text)
  const A=one.report,B=two.report
  assert.equal(A.state,'pending');assert.equal(B.state,'pending');assert.notEqual(A.keyId,B.keyId)
  assert.equal(A.approvalUrl,l.origin+'/#/admin');assert.equal(admin('list').pending.length,2)
  assert.equal((await call(b,'continue '+A.waitId)).kind,'error')
  assert.equal((await call(a,'onboard beta')).kind,'error')
  assert.equal((await call(a,'resume '+B.keyId)).kind,'error')
  const pending=(await call(a,'resume '+A.keyId)).report
  assert.equal(pending.keyId,A.keyId)
  await call(a,'cancel '+pending.waitId)
  admin('approve','alpha',A.keyId)
  assert.equal((await call(a,'continue '+pending.waitId)).kind,'error')
  const before=await l.record(a), diag=await call(a,'doctor')
  assert.equal(diag.report.state,'active');assert.equal(diag.report.localApproved,false)
  assert.equal(diag.report.authorProbeVerified,true);assert.equal(diag.report.serverResponseVerified,true)
  assert.equal(diag.report.wakeExecutionVerified,false);assert.deepEqual(diag.report.subscriptions[0].awaitingAck,[12])
  assert.doesNotMatch(JSON.stringify(diag),/private title|not for display|privatePem|PRIVATE KEY|waitId/)
  assert.deepEqual(await l.record(a),before)
  const restarted=await l.start()
  assert.equal((await restarted.call(b,'continue '+B.waitId)).kind,'error')
  const resumed=await restarted.call(a,'resume '+A.keyId)
  assert.equal(resumed.report.state,'confirmation-pending')
  assert.equal((await l.record(a)).payload.approved,false)
  now+=3100
  const result=await restarted.call(a,'continue '+resumed.report.waitId)
  assert.equal(result.report.localApproved,true);assert.equal((await l.record(b)).payload.approved,false)
  assert.equal((await restarted.board.request('/health')).latest,0)
  admin('reject','beta',B.keyId)
  for(const op of ['onboard beta','resume '+B.keyId])assert.equal((await restarted.call(b,op)).report.state,'absent')
  assert.equal(admin('list').pending.length,0)
  admin('revoke','alpha',A.keyId)
  const revoked=await restarted.call(a,'doctor')
  assert.equal(revoked.report.state,'revoked');assert.equal(revoked.report.identityReady,false)
  await assert.rejects(restarted.board.run({tool:'post',identity:'alpha',body:'denied'},signal(),a),/inactive/)
})

test('onboarding: valid wait confirms only original binding; expiry, replacement, archive and loss of authority stop it',options,async t=>{
  const l=await lab(t),{a,b,call,admin}=l
  let now=0
  t.mock.method(performance,'now',()=>now)
  const A=(await call(a,'onboard alpha')).report,B=(await call(b,'onboard beta')).report
  now+=3100
  const step=await call(a,'continue '+A.waitId)
  assert.equal(step.report.state,'pending')
  admin('approve','alpha',A.keyId);now+=3100
  assert.equal((await call(a,'continue '+A.waitId)).report.localApproved,true)
  now+=120001
  assert.equal((await call(b,'continue '+B.waitId)).kind,'error')
  const resume=async()=> (await call(b,'resume '+B.keyId)).report.waitId
  let wait=await resume();now+=3100
  l.ctx.workspaceRegistry.archivedSessionIds.push(b.id)
  assert.equal((await call(b,'continue '+wait)).kind,'error');l.ctx.workspaceRegistry.archivedSessionIds=[]
  wait=await resume();now+=3100
  l.agents.set(b.id,{...b});assert.equal((await call(b,'continue '+wait)).kind,'error');l.agents.set(b.id,b)
  wait=await resume();now+=3100;admin('approve','beta',B.keyId)
  let guards=0
  assert.equal((await call(b,'continue '+wait,()=>++guards<4)).kind,'error')
  assert.equal((await l.record(b)).payload.approved,false)
  admin('revoke','beta',B.keyId)
  assert.equal((await call(b,'resume '+B.keyId)).report.state,'revoked')
  assert.equal((await l.record(b)).payload.approved,false)
})

test('onboarding: conflict, legacy pending without original server binding, and wrong pin',options,async t=>{
  const l=await lab(t),{a,b,call,admin}=l
  const A=(await call(a,'onboard same')).report
  admin('approve','same',A.keyId)
  assert.equal((await call(b,'onboard same')).report.state,'conflict')
  assert.equal(admin('list').pending.length,0)
  await l.change(a,g=>{const {serverKeyId,...old}=g;return old})
  assert.equal((await call(a,'resume '+A.keyId)).report.state,'manual-confirmation-required')
  assert.equal((await l.record(a)).payload.approved,false)
  assert.equal((await call(a,'confirm '+A.keyId)).kind,'success')
  await l.change(a,g=>({...g,serverKeyId:hash('different')}))
  assert.equal((await call(a,'doctor')).kind,'error')
  await assert.rejects(l.board.run({tool:'post',identity:'same',body:'denied'},signal(),a),/pin changed/)
})

test('onboarding: old capability, invalid probes, and lost registration receipt never trigger automatic resubmission',options,async t=>{
  const l=await lab(t,true),{a,b,state,call}=l
  state.supported=false
  assert.equal((await call(a,'onboard alpha')).report.state,'unsupported')
  assert.equal(await l.record(a),undefined);assert.equal(state.probes,0)
  state.supported=true
  for(const mode of ['bad-proof','wrong-id','wrong-author','bad-state','bad-status']) {
    state.mode=mode
    const r=await call(a,'onboard alpha')
    assert.equal(r.kind,'error',mode)
    assert.doesNotMatch(r.text,/WRITE_OUTCOME_UNKNOWN/)
  }
  assert.equal(state.submits,0)
  state.mode='disconnect'
  const results=await Promise.all([call(b,'onboard beta'),call(b,'onboard beta')])
  assert.equal(results.filter(r=>r.text.includes('WRITE_OUTCOME_UNKNOWN')).length,1)
  assert.equal(state.submits,1)
  const orig=(await l.record(b)).payload
  assert.equal(orig.attempted,true)
  const restart=await l.start()
  assert.equal((await restart.call(b,'onboard beta')).report.state,'absent')
  assert.equal((await restart.call(b,'resume '+orig.keyId)).report.state,'absent')
  assert.equal((await restart.call(b,'register beta')).kind,'error')
  assert.equal(state.submits,1)
})
