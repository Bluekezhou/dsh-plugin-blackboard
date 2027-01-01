import test from 'node:test'
import assert from 'node:assert/strict'
import {createServer} from 'node:http'
import {Readable,pipeline} from 'node:stream'
import {once} from 'node:events'
import {generateKeyPairSync,randomUUID,createHash} from 'node:crypto'
import {mkdtempSync,realpathSync,rmSync,readdirSync,statSync,createReadStream,symlinkSync,mkdirSync,chmodSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {exchange,sha,routes} from './wire.mjs'
import {activate} from './activation.mjs'
import {bindScope} from './scope.mjs'
import {localActions} from './local-actions.mjs'

// Loopback transport, genuine local scope/consent; no external board or credentials.
test('streaming download: verify bytes, clean failed downloads and save exclusively',async t=>{
  const block=Buffer.alloc(2**20,42),hash=createHash('sha256')
  const count=process.env.BB_TEST_GIB==='1'?1024:100
  for(let i=0;i<count;i++)hash.update(block)
  const meta={name:'stream.bin',size:count*block.length,sha256:hash.digest('hex')}
  const server=createServer((req,res)=>{
    req.resume();res.writeHead(200,{'content-length':count*block.length})
    pipeline(Readable.from(Array(count).fill(block)),res,()=>{}) // sink_failure deliberately disconnects
  })
  server.listen(0,'127.0.0.1');await once(server,'listening');t.after(()=>server.close())
  const der=generateKeyPairSync('ed25519').publicKey.export({format:'der',type:'spki'})
  const trusted={origin:`http://127.0.0.1:${server.address().port}`,public_key:der.toString('base64url'),server_key_id:sha(der),
    board_id:randomUUID(),migration_id:randomUUID(),migration_epoch:1,log_generation:randomUUID()}
  const signal=AbortSignal.timeout(30000),q={target:routes.download,method:'POST',body:Buffer.alloc(0),headers:{}}
  const download=onChunk=>exchange(trusted,q,signal,{download:{...meta,onChunk}})
  let largest=0,total=0
  const out=await download(chunk=>{largest=Math.max(largest,chunk.length);total+=chunk.length})
  assert.deepEqual(out,{status:200,size:meta.size,sha256:meta.sha256});assert.equal(total,meta.size);assert.ok(largest<total)
  if(count===1024)return // Optional full-limit wire check without storing a GiB on disk.
  await assert.rejects(download(()=>{throw Error('sink_failure')}),/sink_failure/)
  const prefix=join(realpathSync(tmpdir()),'bb-test-save-'),dir=mkdtempSync(prefix)
  t.after(()=>{assert.ok(realpathSync(dir)===dir&&dir.startsWith(prefix));rmSync(dir,{recursive:true})})
  const id=randomUUID(),agent={id,session:{id,header:{id,createdAt:1,isSeeded:false},seq:1,inheritedEventCount:0}}
  const ctx={profileContext:{dir},agents:new Map([[id,agent]]),workspaceRegistry:{archivedSessionIds:[]}}
  const callId=randomUUID(),binding=bindScope(ctx,{agent,signal,callId,rootCallId:callId},signal,()=>trusted,null,()=>true,()=>true)
  const current={state:'local_confirmation_required',credential_status:'active',write_state:'ready',identity_id:randomUUID(),credential_version:1,
    identity_version:1,name:'receiver',auth_seq:1,scopes:[],key_id:sha(der)}
  const local=await activate({binding,trusted,client:{current:async()=>current},public_key:trusted.public_key})
  const fileId='a'.repeat(32),api={acceptsManifest:()=>true,precheck:async()=>current,read:async(kind,{id},sink)=>{
    assert.equal(id,fileId)
    if(kind==='info')return {verified:true,record:{id,meta}}
    assert.equal(kind,'download');return download(sink)
  }}
  const actions=localActions({trusted,binding,local,dir,api}),original={...meta}
  meta.size=2**30+1;await assert.rejects(actions.save(fileId),/file_too_large/)
  meta.size=original.size;meta.sha256='0'.repeat(64);await assert.rejects(actions.save(fileId),/download_mismatch/)
  const folder=join(dir,readdirSync(dir)[0]);assert.deepEqual(readdirSync(folder),[])
  meta.sha256=original.sha256
  const saved=await actions.save(fileId);assert.equal(saved.state,'saved');assert.equal(statSync(saved.path).mode&0o777,0o600)
  const actual=createHash('sha256');for await(const chunk of createReadStream(saved.path))actual.update(chunk)
  assert.equal(actual.digest('hex'),original.sha256);assert.deepEqual(readdirSync(folder),[fileId+'.bin'])
  await assert.rejects(actions.save(fileId),/file_exists/)
  const dest=join(dir,'custom destination'),alias=join(dir,'alias')
  mkdirSync(dest,{mode:0o700});symlinkSync(dest,alias)
  for(const path of [alias,dest+'/../custom destination','relative',join(dir,'missing')])await assert.rejects(actions.save(fileId,path),/unsafe_directory|invalid_intent/)
  chmodSync(dest,0o777);await assert.rejects(actions.save(fileId,dest),/unsafe_directory/);chmodSync(dest,0o700)
  meta.name='../../not-a-local-path';meta.sha256='0'.repeat(64)
  await assert.rejects(actions.save(fileId,dest),/download_mismatch/);assert.deepEqual(readdirSync(dest),[])
  meta.sha256=original.sha256
  const interrupted=localActions({trusted,binding,local,dir,api:{...api,read:async(kind,args,sink)=>{
    if(kind==='info')return api.read(kind,args)
    await sink(block);throw new Error('transfer_interrupted')
  }}})
  await assert.rejects(interrupted.save(fileId,dest),/transfer_interrupted/);assert.deepEqual(readdirSync(dest),[])
  const result=await actions.save(fileId,dest);assert.equal(result.path,join(dest,fileId+'.bin'))
  assert.equal(statSync(result.path).mode&0o777,0o600);assert.equal(statSync(result.path).size,100*2**20)
  const hash2=createHash('sha256');for await(const chunk of createReadStream(result.path))hash2.update(chunk)
  assert.equal(hash2.digest('hex'),original.sha256);await assert.rejects(actions.save(fileId,dest),/file_exists/)
  assert.deepEqual(readdirSync(dest),[fileId+'.bin'])
})
