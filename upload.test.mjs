import test from 'node:test'
import assert from 'node:assert/strict'
import {createHash,randomUUID,generateKeyPairSync} from 'node:crypto'
import {mkdir,mkdtemp,rm,writeFile,truncate,symlink,link,realpath} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {createServer} from 'node:http'
import {once} from 'node:events'
import {upload,maxFile} from './upload.mjs'
import {checkedLimits} from './online.mjs'
import {fileFrame} from './files.mjs'
import {exchange,sha} from './wire.mjs'

const audience={kind:'channel',channel_id:'general'}
test('adjacent board: signed stream upload and download',{skip:process.env.BB_TEST_ADJACENT!=='1'},async t=>{
  const {lab}=await import('./fixture.mjs')
  const board=await lab(t,true,true,{file_bytes:maxFile,identity_bytes:maxFile,total_bytes:5*maxFile})
  const actor=board.actor('stream-test');await actor.reserve()
  const r=await actor.connect().create(actor.name)
  await board.admin('requests/decide',{subject_request_id:r.subject_request_id,subject_request_digest:r.subject_request_digest,expected_request_version:1,decision:'approve',approved_scopes:[]})
  await actor.connect().status()
  const api=actor.api(await actor.enable()),{root,send}=await fixture(t)
  const path=join(root,'binary'),length=process.env.BB_TEST_GIB==='1'?maxFile:17*2**20
  await writeFile(path,'test');await truncate(path,length)
  const result=await send({file_path:path,audience:{kind:'personal'}},api.write)
  assert.equal(result.state,'committed')
  const info=await api.read('info',{id:result.id});assert.equal(info.verified,true)
  let received=0
  const saved=await api.read('download',{id:result.id},chunk=>{received+=chunk.length})
  assert.equal(received,length);assert.equal(saved.sha256,info.record.meta.sha256)
})
async function fixture(t){
  const root=await mkdtemp(join(await realpath(tmpdir()),'bb-path-'))
  t.after(async()=>{assert.equal(await realpath(root),root);await rm(root,{recursive:true})})
  const working={ensure:async()=>root,get:()=>root,host:()=>undefined}
  const exec={agent:{session:{}},signal:AbortSignal.timeout(60000)}
  const send=(input,write=assert.fail)=>upload({audience,...input},working,exec,write)
  return {root,working,send}
}
test('source validation, encoding and workspace confinement',async t=>{
  const {root,working,send}=await fixture(t)
  const file_path='demo',path=join(root,file_path)
  for(const input of [{},{file_path,base64url:''}])await assert.rejects(send(input),/exactly_one_file_source_required/)
  for(const base64url of ['SGVsbG8sIEJC IQo','YQ==','Zh'])await assert.rejects(send({base64url}),/invalid_base64url/)
  const bytes=Buffer.alloc(65536,255)
  await send({base64url:bytes.toString('base64url'),name:'a'},(kind,meta,b)=>assert.deepEqual(b,bytes))
  await assert.rejects(send({base64url:'a'.repeat(87383)}),/file_too_large/)
  await assert.rejects(send({file_path}),/file_not_found/)
  await assert.rejects(send({file_path:'..'}),/outside_workspace/)
  await assert.rejects(send({file_path:root}),/not_regular_file/)
  await writeFile(path,'abc');await symlink(path,path+'-link')
  await assert.rejects(send({file_path:path+'-link'}),/file_access_denied/)
  await assert.rejects(send({file_path},async(kind,meta,source)=>{
    await writeFile(path,'123');for await(const chunk of source)assert.fail()
  }),/file_changed/)
  await truncate(path,maxFile+1);await assert.rejects(send({file_path}),/file_too_large/)
  await link(path,path+'-hard');await assert.rejects(send({file_path}),/file_access_denied/)
  working.host=()=>({id:'remote'});await assert.rejects(send({file_path}),/local_workspace_required/)
})
test('signed quotas and streamed upload over loopback; reject unsigned response',async t=>{
  const limits={file_bytes:2**30,identity_bytes:2**30,total_bytes:5*2**30}
  assert.deepEqual(checkedLimits({},{file_limits:limits}),limits)
  assert.throws(()=>checkedLimits({},{file_limits:{...limits,file_bytes:2**30+1}}),/file_limits_mismatch/)
  const {root,send}=await fixture(t),path=join(root,'demo.bin')
  const length=process.env.BB_TEST_GIB==='1'?2**30:17*2**20+9
  await writeFile(path,'');await truncate(path,length)
  let size=0,digest
  const server=createServer(async(req,res)=>{
    const hash=createHash('sha256')
    for await(const chunk of req){size+=chunk.length;hash.update(chunk)}
    digest=hash.digest('hex');res.end('{}')
  })
  server.listen(0,'127.0.0.1');await once(server,'listening');t.after(()=>server.close())
  const der=generateKeyPairSync('ed25519').publicKey.export({format:'der',type:'spki'})
  const trusted={origin:`http://127.0.0.1:${server.address().port}`,public_key:der.toString('base64url'),server_key_id:sha(der),board_id:randomUUID(),migration_id:randomUUID(),migration_epoch:1,log_generation:randomUUID()}
  await send({file_path:path},async(kind,meta,source)=>{
    assert.equal(kind,'file');assert.deepEqual(meta,{name:'demo.bin',audience})
    const frame=fileFrame({...meta,request_id:randomUUID()},source)
    await assert.rejects(exchange(trusted,frame,AbortSignal.timeout(60000),{blob:source}))
    assert.equal(size,length);assert.equal(digest,JSON.parse(frame.body).sha256)
  })
})

async function external(t){
  const {root,working}=await fixture(t),other=(await fixture(t)).root
  const id=randomUUID(),session={id},agent={id,session},exec={agent,signal:AbortSignal.timeout(10000)}
  const policy={mode:'danger-full-access',workspaceRoot:root,sessionId:id}
  const service={resolve(req){assert.deepEqual(Object.keys(req),['session']);assert.equal(req.session,session);return policy}}
  const ctx={agents:new Map([[id,agent]]),profileContext:{dir:join(other,'profile')},get:key=>key==='sandboxPolicy'?service:undefined}
  const dir=join(other,'.cache','build');await mkdir(dir,{recursive:true});const path=join(dir,'synthetic.bin')
  await writeFile(path,Buffer.alloc(9030176,42))
  const send=(file_path,write=assert.fail,extra={})=>upload({audience,file_path,...extra},working,exec,write,ctx)
  return {agent,ctx,root,other,working,service,policy,path,send}
}

test('external: only standing full access permits canonical absolute source; target remains bound',async t=>{
  const {root,ctx,service,policy,path,send}=await external(t)
  const target={kind:'channel',channel_id:'general'}
  const result=send(path,async(kind,meta,source)=>{
    assert.equal(kind,'file');assert.deepEqual(meta,{name:'synthetic.bin',audience});assert.equal(source.length,9030176)
    const digest=createHash('sha256');for await(const chunk of source)digest.update(chunk)
    assert.equal(digest.digest('hex'),source.sha256);return 'done'
  },{audience:target});target.channel_id='changed';assert.equal(await result,'done')
  await assert.rejects(send(path,assert.fail,{mode:'danger-full-access'}),/invalid_arguments/)
  await assert.rejects(send('../elsewhere'),/outside_workspace/)
  await assert.rejects(send(root+'/../file'),/outside_workspace/)
  for(const mode of ['workspace-write','read-only','unknown',undefined]){
    policy.mode=mode;policy.additionalWritableRoots=[path];await assert.rejects(send(path),/outside_workspace/)
  }
  policy.mode='danger-full-access';policy.sessionId=randomUUID();await assert.rejects(send(path),/outside_workspace/)
  service.resolve=()=>{throw Error('policy error')};await assert.rejects(send(path),/outside_workspace/)
  ctx.get=()=>undefined;await assert.rejects(send(path),/outside_workspace/)
  await writeFile(join(root,'local'),'ok');await send('local',(_,meta)=>assert.equal(meta.name,'local'))
})

test('external: protected locations, links, owners and special files are never streamed',async t=>{
  const {path,other,send,ctx}=await external(t)
  for(const name of ['.ssh/fake','.config/mock','.env','.git/config','profile/test','credentials.json','demo.pem','test.keystore','.cache/tokens.json']){
    await assert.rejects(send(join(other,name)),/protected_file/)
  }
  await assert.rejects(send(other),/not_regular_file/)
  await symlink(path,path+'-link');await assert.rejects(send(path+'-link'),/file_access_denied/)
  await link(path,path+'-hard');await assert.rejects(send(path),/file_access_denied/)
  ctx.agents.clear();await assert.rejects(send(path),/outside_workspace/)
})

test('external: policy revocation, workspace and session changes stop remaining chunks',async t=>{
  for(const change of [x=>x.policy.mode='read-only',x=>x.ctx.get=()=>undefined,x=>x.policy.workspaceRoot=x.other,x=>x.agent.session={...x.agent.session},x=>x.working.get=()=>x.other]){
    const x=await external(t);let count=0
    await assert.rejects(x.send(x.path,async(_,meta,source)=>{
      for await(const chunk of source){assert.ok(chunk.length);count++;change(x)}
    }),/upload_policy_changed|session_changed/)
    assert.equal(count,1)
  }
})
