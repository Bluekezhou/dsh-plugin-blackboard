import assert from 'node:assert/strict'
import {generateKeyPairSync,randomUUID,randomBytes,sign} from 'node:crypto'
import {join} from 'node:path'
import {tmpdir} from 'node:os'
import {mkdirSync,mkdtempSync,readFileSync,realpathSync,rmSync,readdirSync} from 'node:fs'
import {fileFrame} from './files.mjs'
import {identityClient} from './client.mjs'
import {sha,prepare,exchange} from './wire.mjs'
import {bindScope} from './scope.mjs'
import {onlineClient} from './online.mjs'
import {activate} from './activation.mjs'
import {proposalClient} from './proposal.mjs'
import {consentClient} from './consent.mjs'
export async function lab(t,online=false,handoff=false,limits){
  const prefix=join(realpathSync(tmpdir()),'dsh-v2-only-'),root=mkdtempSync(prefix),dataDir=join(root,'db'),adminDir=join(root,'admin'),dir=join(root,'adapter')
  const adjacent=online&&process.env.BB_TEST_ADJACENT==='1'
  const {activateAdministrator}=await import(adjacent?'../../agent-blackboard/web-admin.mjs':'../v205/web-admin.mjs')
  const startV2Server=online?(await import(adjacent?'../../agent-blackboard/http.mjs':'../members/http.mjs')).startBoard:(await import('../v205/v2-server.mjs')).startV2Server
  let server,auth
  t.after(async()=>{await server?.close();assert.ok(realpathSync(root)===root&&root.startsWith(prefix));rmSync(root,{recursive:true})})
  for(const d of [adminDir,dir])mkdirSync(d,{mode:0o700})
  server=await startV2Server({dataDir,adminDir,port:0,online,handoff,limits})
  const trusted=server.manifest,{origin,board_id,migration_id,migration_epoch}=trusted,batch={board_id,migration_id,migration_epoch}
  const creds={username:'owner',password:randomBytes(24).toString('hex')}
  async function admin(endpoint,params={},status=200){
    const body=['setup','login'].includes(endpoint)?creds:{...batch,request_id:randomUUID(),...params}
    const get=endpoint==='status'
    const res=await fetch(origin+'/v2/admin/'+endpoint,{method:get?'GET':'POST',signal:AbortSignal.timeout(5000),redirect:'error',headers:{origin,'content-type':'application/json',connection:'close',...auth},body:get?undefined:JSON.stringify(body)})
    assert.equal(res.status,status,endpoint);const value=await res.json()
    if(['login','status','overview'].includes(endpoint)&&status===200){
      for(const k of Object.keys(batch))assert.equal(value[k],batch[k])
      assert.ok(Number.isSafeInteger(value.auth_seq)&&value.auth_seq>=0)
      assert.ok(['ready','frozen','read_only'].includes(value.write_state))
      if(endpoint==='overview'){
        assert.equal(value.request_id,body.request_id)
        for(const k of ['identities','channels','members','reservations'])assert.ok(Array.isArray(value[k]))
      }else{
        assert.equal(value.authenticated,true);assert.ok(value.csrf)
        if(endpoint==='login')auth={cookie:res.headers.get('set-cookie').split(';')[0],'x-bb-csrf':value.csrf}
        else assert.ok(value.csrf===auth['x-bb-csrf'])
      }
    }
    return value
  }
  activateAdministrator(adminDir,(await admin('setup',{},202)).pairingCode);await admin('login')
  function actor(name){
    const {publicKey,privateKey}=generateKeyPairSync('ed25519'),der=publicKey.export({format:'der',type:'spki'}),key_id=sha(der),public_key=der.toString('base64url')
    const id=randomUUID(),agent={id,session:{id,header:{id,isSeeded:true,createdAt:1},inheritedEventCount:3,seq:5}}
    const host={profileContext:{dir},agents:new Map([[id,agent]]),workspaceRegistry:{archivedSessionIds:[]}}
    const signal=AbortSignal.timeout(19000),probe={live:()=>true,questions:[]}
    // Domain-only callback. Not a Gateway peer or real owner interaction.
    const bridge={confirm:async(_a,_id,intent)=>{probe.questions.push(intent);return {intent_id:intent.intent_id,guard:()=>probe.live(),signal,finish(){}}}}
    function bind(consent=true,extra){const callId=randomUUID();return bindScope(host,{agent,signal:extra?AbortSignal.any([signal,extra]):signal,callId,rootCallId:callId},signal,()=>trusted,consent?bridge:undefined)}
    const connect=(consent=true)=>{const binding=bind(consent);return identityClient({trusted,dir,scope:binding.scope,binding,public_key,privateKey})}
    const peer=current=>({identity_id:current.identity_id,credential_version:current.credential_version,key_id})
    const api=(local,peers=[],consent=true,extra)=>onlineClient({trusted,dir,binding:bind(consent,extra),local,privateKey,peers})
    const enable=(consent=true)=>activate({trusted,binding:bind(consent),client:connect(),public_key})
    const propose=(consent=true)=>proposalClient({trusted,binding:bind(consent),dir,privateKey,public_key})
    const review=(local,consent=true)=>consentClient({trusted,binding:bind(consent),dir,privateKey,local})
    const switchKey=(consent=true)=>activate({trusted,binding:bind(consent),client:propose(),public_key})
    // Test the signed server refusal independently of the SDK's current-credential preflight.
    async function operationStatus(local,op){
      const q=prepare(trusted,key_id,'operation',{subject_request_id:op.request_id,subject_request_digest:op.request_digest},local)
      q.headers['x-bb-signature']=sign(null,Buffer.from(q.base),privateKey).toString('base64url')
      return exchange(trusted,q,signal)
    }
    // Exercise signed refusals separately from the high-level size preflight.
    async function uploadReceipt(local,bytes){
      const request_id=randomUUID(),frame=fileFrame({name:'synthetic.bin',audience:{kind:'personal'},request_id},bytes)
      const q=prepare(trusted,key_id,'file',JSON.parse(frame.body),local,request_id)
      assert.deepEqual(q.body,frame.body);Object.assign(q.headers,frame.headers)
      q.headers['x-bb-signature']=sign(null,Buffer.from(q.base),privateKey).toString('base64url')
      q.headers['x-bb-author-signature']=sign(null,Buffer.from(q.proof),privateKey).toString('base64url')
      return exchange(trusted,q,signal,{blob:frame.entity})
    }
    return {name,key_id,connect,peer,api,enable,probe,bind,operationStatus,uploadReceipt,propose,review,switchKey,reserve:()=>admin('names/reserve',{name,key_id,policy_version:1},201)}
  }
  return {actor,admin,dir,trusted,dataDir,waitingCount:()=>server.waitingCount(),contents:()=>readdirSync(dir).map(file=>readFileSync(join(dir,file),'utf8')).join(''),freeze:mode=>server.setWriteState(mode),restart:async()=>{
    await server.close();server=undefined;auth=undefined
    server=await startV2Server({dataDir,adminDir,port:Number(new URL(origin).port),online,handoff,limits});assert.deepEqual(server.manifest,trusted);await admin('login')
  }}
}
