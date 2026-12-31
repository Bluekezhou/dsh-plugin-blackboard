import test from 'node:test'
import assert from 'node:assert/strict'
import {execFile} from 'node:child_process'
import {promisify} from 'node:util'
import {generateKeyPairSync,sign,randomUUID} from 'node:crypto'
import {mkdtempSync,realpathSync,rmSync,readFileSync,readdirSync,copyFileSync,constants} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {DatabaseSync} from 'node:sqlite'
import {startServer} from '../v205/server.mjs'
import {administer} from '../v205/trust.mjs'
import {importSnapshot,verifySnapshot} from '../v205/v2-import.mjs'
import {startV2Server} from '../v205/v2-server.mjs'
import {sha,token} from './wire.mjs'
import {verifyMigration,selectMapping} from './migration.mjs'
import {assertWatermark} from './cutover.mjs'

test('audit: nonnegative global watermark distinct from latest, fail closed on missing, stale or unrelated observations',()=>{
  const a={origin:'http://127.0.0.1:17908',board_id:randomUUID(),migration_id:randomUUID(),migration_epoch:1,log_generation:randomUUID(),server_key_id:sha('test'),latest:0}
  assert.throws(()=>assertWatermark(a,a),/audit_watermark_unverified/)
  const zero=assertWatermark(a,{...a,auth_seq:0});assert.ok(Object.isFrozen(zero))
  const seen=assertWatermark(a,{...a,auth_seq:7,latest:4},zero)
  assert.throws(()=>assertWatermark(a,{...seen,auth_seq:6}),/audit_watermark_rollback/)
  assert.throws(()=>assertWatermark(a,{...seen,latest:3,auth_seq:9}),/log_watermark_rollback/)
  assert.throws(()=>assertWatermark(a,{...seen,log_generation:randomUUID()}),/watermark_batch_mismatch/)
  assert.throws(()=>assertWatermark(a,seen,{...seen,server_key_id:sha('other')}),/watermark_batch_mismatch/)
  assert.deepEqual(assertWatermark(a,seen),seen)
})

const json=file=>JSON.parse(readFileSync(file,'utf8'))
async function setup(t){
  const prefix=join(realpathSync(tmpdir()),'v2-synthetic-migration-'),root=mkdtempSync(prefix)
  const dataDir=join(root,'legacy'),backup=join(root,'backup'),destination=join(root,'destination')
  let server
  t.after(async()=>{await server?.close();assert.ok(realpathSync(root)===root&&root.startsWith(prefix));rmSync(root,{recursive:true})})
  server=await startServer({host:'127.0.0.1',port:0,dataDir,storage:'sqlite',signed:true,responseSigning:true})
  const origin=server.url,{key_id:server_key_id}=json(join(dataDir,'response-identity.json'))
  async function enroll(name){
    const {privateKey,publicKey}=generateKeyPairSync('ed25519'),der=publicKey.export({type:'spki',format:'der'})
    const public_key=der.toString('base64url'),key_id=sha(der),nonce=token(),time=String(Date.now()),path='/identities/register'
    const body=JSON.stringify({identity:name,public_key})
    const signature=sign(null,Buffer.from(JSON.stringify(['bb-v1',origin,name,key_id,time,nonce,'POST',path,sha(body)])),privateKey)
    const reply=await fetch(origin+path,{method:'POST',body,signal:AbortSignal.timeout(5000),redirect:'error',headers:{connection:'close','content-type':'application/json','x-bb-origin':origin,'x-bb-identity':name,'x-bb-key-id':key_id,'x-bb-time':time,'x-bb-nonce':nonce,'x-bb-signature':signature.toString('base64url')}})
    assert.equal(reply.status,202);assert.equal((await reply.json()).key_id,key_id)
    administer(dataDir,'approve',name,key_id)
    return {privateKey,public_key,key_id,name,origin,server_key_id,approved:true,disabled:false,profile:randomUUID(),sessionId:randomUUID(),createdAt:Date.now(),inheritedEventCount:0}
  }
  const retired=await enroll('sample')
  administer(dataDir,'revoke','sample',retired.key_id)
  const legacy=await enroll('sample')
  const anon=await fetch(origin+'/messages',{method:'POST',headers:{connection:'close','content-type':'application/json'},body:JSON.stringify({from:'synthetic',body:'sample'}),redirect:'error',signal:AbortSignal.timeout(5000)})
  assert.equal(anon.status,201);await anon.json()
  await promisify(execFile)(process.execPath,['backup.mjs'],{cwd:join(import.meta.dirname,'../v205'),timeout:10000,env:{HOME:root,BB_DATA:dataDir,BB_BACKUP_DIR:backup,BB_STORAGE:'sqlite',BB_SIGNED:'1',BB_RESPONSE_SIGNING:'1'}})
  await server.close();server=undefined
  const folders=readdirSync(backup);assert.equal(folders.length,1)
  const source=join(backup,folders[0]),opts={source,destination,origin,serverKeyId:server_key_id}
  const manifest=importSnapshot(opts)
  assert.deepEqual(verifySnapshot({...opts,expectedManifest:manifest}),manifest)
  copyFileSync(join(dataDir,'response-private.pem'),join(destination,'response-private.pem'),constants.COPYFILE_EXCL)
  const db=new DatabaseSync(join(destination,'identity-v2.sqlite'),{readOnly:true})
  const rows=db.prepare('SELECT key_id,identity_id,record,scope_digest FROM legacy_keys ORDER BY rowid').all().map(Object.values)
  db.close()
  async function restart(){
    await server?.close();server=undefined
    server=await startV2Server({dataDir:destination,adminDir:join(root,'admin'),port:Number(new URL(origin).port),rehearsal:{source,expectedManifest:manifest}})
  }
  await restart()
  const expect=l=>({profile:l.profile,sessionId:l.sessionId,createdAt:l.createdAt,inheritedEventCount:l.inheritedEventCount,guard:()=>true,manifest,rows,scopes:[]})
  return {restart,legacy,retired,trusted:server.manifest,expected:expect(legacy),previous:expect(retired),reconcile:()=>verifySnapshot({...opts,expectedManifest:manifest})}
}

test('migration: isolated legacy SQLite snapshot → signed format 201 mapping and current; reject stale, wrong scopes, fork and revoked same-name keys',{timeout:30000},async t=>{
  const {legacy,retired,trusted,expected,previous,restart,reconcile}=await setup(t)
  const run=delta=>verifyMigration({trusted,expected,legacy,signal:AbortSignal.timeout(4000),...delta})
  const result=await run()
  assert.equal(result.state,'local_confirmation_required');assert.equal(result.writable,false);assert.equal(result.signedIn,false)
  assert.equal(result.auditVerified,true);assert.equal(result.watermark.auth_seq,3);assert.equal(result.watermark.latest,1)
  await assert.rejects(run({priorWatermark:{...result.watermark,auth_seq:4}}),/audit_watermark_rollback/)
  assert.equal(result.key_id,legacy.key_id);assert.equal(result.identity_id,expected.rows.find(row=>row[0]===legacy.key_id)[1])
  assert.equal(result.cutover_seq,1);assert.equal(result.scope_digest,sha('[[],[],[]]'))
  assert.doesNotMatch(JSON.stringify(result),/privateKey|private_key|BEGIN|sessionId|profile/)
  assert.ok(!JSON.stringify(result).includes(retired.key_id))
  await restart();assert.deepEqual(await run(),result)
  await assert.rejects(run({legacy:retired,expected:previous}),/credential_inactive/)
  await assert.rejects(run({legacy:{...legacy,inheritedEventCount:2},expected:{...expected,inheritedEventCount:2}}),/invalid_local_binding/)
  for(const change of [{approved:false},{disabled:true},{server_key_id:legacy.key_id},{origin:'http://127.0.0.1:81'},{profile:'wrong'},{sessionId:'fork'},{createdAt:0},{inheritedEventCount:10},{name:'other'},{privateKey:retired.privateKey},{public_key:retired.public_key}])await assert.rejects(run({legacy:{...legacy,...change}}))
  for(const change of [{scopes:[{channel_id:'dev',role:'admin'}]},{manifest:{...expected.manifest,latest:2}},{manifest:{...expected.manifest,source_snapshot_id:'0'.repeat(64)}},{manifest:{...expected.manifest,migration_id:randomUUID()}},{rows:expected.rows.slice(1)}])await assert.rejects(run({expected:{...expected,...change}}))
  const rows=structuredClone(expected.rows);rows[1][1]=rows[0][1]
  assert.throws(()=>selectMapping({...expected.manifest,mapping_digest:sha(JSON.stringify(rows),'hex')},rows,legacy.key_id),/ambiguous_mapping/)
  let n=0
  await assert.rejects(run({expected:{...expected,guard:()=>++n<5}}),/binding_changed/)
  assert.deepEqual(reconcile(),expected.manifest)
})
