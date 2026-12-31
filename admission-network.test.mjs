// Synthetic private-address transport tests MUST run in a fresh network namespace.
import test from 'node:test'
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
  const prefix=join(realpathSync(tmpdir()),'bound-client-only-'),root=mkdtempSync(prefix)
  let service
  t.after(async()=>{await service?.close();assert.ok(root.startsWith(prefix)&&realpathSync(root)===root);rmSync(root,{recursive:true})})
  const [dataDir,adminDir,scratch,backup,destination,target,watermarkDir]=['source','admin','scratch','backup','import','target','trusted'].map(k=>join(root,k))
  for(const d of [adminDir,scratch,watermarkDir])mkdirSync(d,{mode:0o700})
  const srv=await startServer({host:'127.0.0.1',port:0,dataDir,adminDir,adminHttp:true,signed:true,responseSigning:true,storage:'sqlite'})
  try{
    const r=await fetch(srv.url+'/admin/api/setup',{method:'POST',signal:signal(),redirect:'error',headers:{origin:srv.url,'content-type':'application/json'},body:JSON.stringify({username:'synthetic',password:randomBytes(24).toString('hex')})})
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
  const start=async()=>{
    isolated()
    service=await startV2Server({dataDir:join(target,'board'),adminDir:join(target,'admin'),host,port:7908,online:true,handoff:true,cutoverHash:staged.manifest_sha256,boundAdmin:frozenSource.admin_sha256})
    assert.equal(service.url,origin)
  }
  return {options,start}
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
