// Test-only synthetic source, imported 201 and independently anchored 205.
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
import {sha,token} from './wire.mjs'
import {verifyMigration} from './migration.mjs'
const json=file=>JSON.parse(readFileSync(file,'utf8'))
const signal=()=>AbortSignal.timeout(5000)
export async function lab205(t,onlineServer=startV2Server){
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
  const legacy={privateKey,public_key,key_id,name,origin,server_key_id,approved:true,disabled:false,profile:join(root,'profile'),sessionId:randomUUID(),createdAt:Date.now(),inheritedEventCount:0}
  mkdirSync(legacy.profile,{mode:0o700})
  const anon=await fetch(origin+'/messages',{method:'POST',headers:{connection:'close','content-type':'application/json'},body:JSON.stringify({from:'other',body:'sample'}),redirect:'error',signal:signal()})
  assert.equal(anon.status,201);await anon.json()
  {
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
    server=await onlineServer({dataDir:join(output,'board'),adminDir:join(output,'admin'),port,online:true,handoff:true,cutoverHash:approvedSha256})
    return server.manifest
  }
  const current=await restart()
  const {board_id,migration_id,migration_epoch}=current
  const clientBytes=Buffer.from(JSON.stringify(current)),approvedDigest=sha(clientBytes,'hex')
  // The administrator is a synthetic fixture only. No session or password reaches the adapter.
  let auth
  async function post(action,fields,status){
    assert.match(action,/^[a-z-]+(?:\/[a-z-]+)?$/)
    const response=await fetch(origin+'/v2/admin/'+action,{method:'POST',body:JSON.stringify(fields),headers:{origin,connection:'close','content-type':'application/json',...auth},redirect:'error',signal:signal()})
    const value=await response.json()
    assert.equal(response.status,status,action)
    if(action==='login')auth={cookie:response.headers.get('set-cookie').split(';')[0],'x-bb-csrf':value.csrf}
    return value
  }
  async function admin(action,fields={},status=200){
    if(!auth){
      const credentials={username:'lab',password:randomBytes(22).toString('hex')}
      const pair=await post('setup',credentials,202)
      activateAdministrator(join(output,'admin'),pair.pairingCode)
      await post('login',credentials,200)
    }
    assert.ok(!['setup','login','logout'].includes(action))
    return post(action,{...fields,board_id,migration_id,migration_epoch,request_id:randomUUID()},status)
  }
  return {dir:legacy.profile,origin,approved,legacy,expected,clientBytes,approvedDigest,current,enable:()=>server.enableCutover(approvedSha256),admin}
}
