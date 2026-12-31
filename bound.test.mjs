import test from 'node:test'
import assert from 'node:assert/strict'
import {randomBytes} from 'node:crypto'
import {execFile} from 'node:child_process'
import {promisify} from 'node:util'
import {mkdtempSync,realpathSync,rmSync,readFileSync,readdirSync,copyFileSync,constants,mkdirSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {startServer} from '../v205/server.mjs'
import {auditSnapshot,importSnapshot} from '../v205/v2-import.mjs'
import {stageCutover} from '../v205/v2-cutover.mjs'
import {activateAdministrator} from '../v205/web-admin.mjs'
import {offlineAdmission,batchBoundary,preflight} from './admission.mjs'
import {sha,manifest} from './wire.mjs'

test('offline 7908 record: original pin + two exact digests, zero private network dispatch', {timeout:15000},async t=>{
  const prefix=join(realpathSync(tmpdir()),'dsh-v2-bound-'),root=mkdtempSync(prefix)
  t.after(()=>{assert.ok(realpathSync(root)===root&&root.startsWith(prefix));rmSync(root,{recursive:true})})
  const [dataDir,adminDir,scratch,backup,destination,target]=['source','admin','scratch','backup','import','target'].map(k=>join(root,k))
  for(const d of [scratch,adminDir])mkdirSync(d,{mode:0o700})
  const srv=await startServer({host:'127.0.0.1',port:0,dataDir,adminDir,adminHttp:true,signed:true,responseSigning:true,storage:'sqlite'})
  try{
    const r=await fetch(srv.url+'/admin/api/setup',{method:'POST',signal:AbortSignal.timeout(3000),redirect:'error',headers:{origin:srv.url,'content-type':'application/json'},body:JSON.stringify({username:'synthetic',password:randomBytes(24).toString('hex')})})
    assert.equal(r.status,202);activateAdministrator(adminDir,(await r.json()).pairingCode)
    await promisify(execFile)(process.execPath,['backup.mjs'],{cwd:join(import.meta.dirname,'../v205'),timeout:6000,env:{HOME:root,BB_DATA:dataDir,BB_BACKUP_DIR:backup,BB_STORAGE:'sqlite',BB_SIGNED:'1',BB_RESPONSE_SIGNING:'1'}})
  }finally{await srv.close()}
  // Origin is synthetic metadata only. No server ever binds the private address.
  const origin='http://192.168.100.5:7908',source=join(backup,readdirSync(backup)[0]),pin=JSON.parse(readFileSync(join(source,'response-identity.json')))
  const serverKeyId=pin.key_id,{source_snapshot_id,latest}=auditSnapshot({source,origin,serverKeyId,scratch})
  const adminAccount=join(adminDir,'account.json'),frozenSource={origin,server_key_id:serverKeyId,source_snapshot_id,latest,write_state:'frozen',admin_sha256:sha(readFileSync(adminAccount),'hex')}
  const anchor=importSnapshot({source,destination,origin,serverKeyId,frozenSource}),highWater={...anchor,write_state:'frozen',reconciled:true}
  copyFileSync(join(dataDir,'response-private.pem'),join(destination,'response-private.pem'),constants.COPYFILE_EXCL)
  const staged=await stageCutover({kind:'legacy',source:destination,destination:target,legacySnapshot:source,anchor,highWater,frozenSource,adminAccount})
  const clientBytes=readFileSync(join(target,'client-manifest.json')),cutoverBytes=readFileSync(join(target,'board','cutover.json'))
  const options={clientBytes,approvedDigest:staged.client_sha256,origin,pin,cutoverBytes,anchor,highWater}
  const handle=offlineAdmission(options)
  assert.equal(handle.networkMode,'offline_only');assert.equal(batchBoundary(handle).since,latest)
  assert.throws(()=>manifest(handle.trusted),/isolated_loopback_only/)
  await assert.rejects(preflight(handle,AbortSignal.timeout(100)),/production_not_authorized/)
  assert.throws(()=>offlineAdmission({...options,origin:'http://192.168.100.6:7908'}),/origin_mismatch/)
  assert.throws(()=>offlineAdmission({...options,clientBytes:Buffer.concat([clientBytes,Buffer.from('\n')])}),/digest_mismatch/)
  assert.throws(()=>offlineAdmission({...options,cutoverBytes:Buffer.concat([cutoverBytes,Buffer.from(' ')])}),/cutover_digest_mismatch/)
  assert.doesNotMatch(JSON.stringify(handle),/admin_sha256|account.json|password|privateKey/)
})
