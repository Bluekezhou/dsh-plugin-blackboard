import test from 'node:test'
import assert from 'node:assert/strict'
import {generateKeyPairSync,randomUUID,verify} from 'node:crypto'
import {mkdtempSync,realpathSync,rmSync,mkdirSync,readdirSync,readFileSync} from 'node:fs'
import {join} from 'node:path'
import {tmpdir} from 'node:os'
import {createServer} from 'node:http'
import {once} from 'node:events'
import {responseSigner} from '../v205/response-signing.mjs'
import {proposalClient} from './proposal.mjs'
import {bindScope} from './scope.mjs'
import {rebuild,sha,routes} from './wire.mjs'
import {activate} from './activation.mjs'

// A synthetic, signed protocol responder permits deliberately inconsistent receipts.
// Positive consent uses the domain callback only; no browser or Gateway principal.
async function fixture(t){
  const prefix=join(realpathSync(tmpdir()),'v2-proposal-'),root=mkdtempSync(prefix)
  const signer=responseSigner(root,true),dir=join(root,'test');mkdirSync(dir,{mode:0o700})
  const {publicKey,privateKey}=generateKeyPairSync('ed25519'),der=publicKey.export({format:'der',type:'spki'}),public_key=der.toString('base64url'),key_id=sha(der)
  const proposal={kind:'transfer',name:'test-b',expected_identity_id:randomUUID(),expected_identity_version:7,expected_old_key_id:sha('old'),expected_credential_version:3,requested_scopes:[{channel_id:'team',role:'member'}]}
  const state={mode:'ready',enabled:true,drop:false,proposals:0,queries:0,answers:[],status:{state:'pending',request_version:2},current:{name:proposal.name,public_key,identity_version:8,credential_status:'active',auth_seq:13,scopes:[]}}
  const server=createServer(async(req,res)=>{
    const body=Buffer.concat(await Array.fromAsync(req));req.requestDigest=`sha-256=:${sha(body,'base64')}:`
    let code=200,value
    if(req.url==='/health')value={...trusted,protocol_version:2,minimum_client_protocol:2,capabilities:{identity_v2:true,signed_requests:true,signed_responses:true,rotation:state.enabled,transfer:state.enabled},name_policy:{mode:'admin_reserved',version:1},latest:1,auth_seq:13,write_state:state.mode}
    else {
      const {echo,base}=rebuild({headers:req.headers,method:req.method,target:req.url,body})
      assert.ok(verify(null,Buffer.from(base),publicKey,Buffer.from(req.headers['x-bb-signature'],'base64url')))
      const data=JSON.parse(body);assert.equal(data.request_id,echo.request_id)
      if(req.url===routes.create){
        state.proposals++;assert.equal(data.public_key,public_key);assert.equal(echo.identity_id,null);assert.equal(echo.credential_version,0)
        assert.equal(echo.request_digest,state.answers.at(-1).request_digest)
        state.id=echo.request_id;state.digest=echo.request_digest
        if(state.drop)return res.destroy()
        code=202;value={...echo,state:'awaiting_consent',request_version:1,expires_at:new Date(Date.now()+900000).toISOString()}
      }else if(req.url===routes.status){
        state.queries++;assert.equal(data.subject_request_id,state.id);assert.notEqual(data.request_id,state.id);assert.notEqual(echo.request_digest,state.digest)
        code=state.statusCode??200;value={...echo,subject_request_id:state.id,...state.status}
      }else{
        assert.equal(req.url,routes.current);assert.equal(echo.identity_id,proposal.expected_identity_id);assert.equal(echo.credential_version,4)
        code=state.currentCode??200;value={...echo,...state.current}
      }
    }
    const text=JSON.stringify(value),type='application/json; charset=utf-8'
    res.writeHead(code,{'content-type':type,...signer.headers(req,trusted.origin,code,type,text)});res.end(text)
  })
  server.listen(0,'127.0.0.1');await once(server,'listening')
  t.after(async()=>{const done=once(server,'close');server.close();server.closeAllConnections();await done;assert.ok(root.startsWith(prefix)&&realpathSync(root)===root);rmSync(root,{recursive:true})})
  const trusted={origin:`http://127.0.0.1:${server.address().port}`,board_id:randomUUID(),migration_id:randomUUID(),migration_epoch:1,log_generation:randomUUID(),server_key_id:signer.info.key_id,public_key:signer.info.public_key}
  const id=randomUUID(),agent={id,session:{id,header:{id,isSeeded:false,createdAt:11},inheritedEventCount:0,seq:1}}
  const ctx={profileContext:{dir},agents:new Map([[id,agent]]),workspaceRegistry:{archivedSessionIds:[]}}
  const signal=AbortSignal.timeout(10000)
  const bridge={confirm:async (agent,callId,intent)=>{state.answers.push(intent);return {intent_id:intent.intent_id,guard:()=>true,finish(){},signal}}}
  const bind=(yes=true)=>{const callId=randomUUID();return bindScope(ctx,{agent,rootCallId:callId,callId,signal},signal,()=>trusted,yes?bridge:undefined)}
  const client=(yes=true)=>proposalClient({binding:bind(yes),trusted,dir,privateKey,public_key})
  const approved={state:'approved',request_version:3,assigned_identity_id:proposal.expected_identity_id,assigned_credential_version:4,auth_seq:13}
  return {proposal,state,client,approved,key_id,bind,trusted,public_key,dir}
}

test('proposal: no implicit approval, same key, malformed snapshots, disabled capability and freeze rejected',async t=>{
  const {proposal,state,client,key_id,dir}=await fixture(t)
  for(const patch of [{expected_old_key_id:key_id},{expected_credential_version:0},{expected_identity_version:Number.MAX_SAFE_INTEGER},{kind:'create'},{identity_id:randomUUID()},{requested_scopes:[...proposal.requested_scopes,...proposal.requested_scopes]}])await assert.rejects(client().propose({...proposal,...patch}))
  state.enabled=false;await assert.rejects(client().propose(proposal),/unsupported/)
  state.enabled=true;state.mode='frozen';assert.equal((await client().propose(proposal)).state,'frozen')
  state.mode='ready';await assert.rejects(client(false).propose(proposal),/owner_proof_unavailable/)
  assert.equal(state.proposals,0);assert.equal(state.answers.length,0);assert.deepEqual(readdirSync(dir),[])
})

test('proposal: unknown result is query-only even after restart and signed 404',async t=>{
  const {proposal,state,client,dir}=await fixture(t);state.drop=true
  const result=await client().propose({...proposal,kind:'rotate'});assert.equal(result.state,'outcome_unknown')
  assert.equal(result.subject_request_digest,state.digest)
  state.statusCode=404;state.status={code:'REQUEST_NOT_FOUND'}
  assert.equal((await client().status()).state,'outcome_unknown')
  await assert.rejects(client().propose(proposal),/query_original_only/)
  state.statusCode=200;state.status={state:'awaiting_consent',request_version:1}
  assert.equal((await client().status()).subject_request_id,state.id);assert.equal(state.proposals,1)
  assert.doesNotMatch(readFileSync(join(dir,readdirSync(dir)[0]),'utf8'),/signature|private|intent_id|nonce|sessionId/)
})

test('proposal: reject mismatched assigned ID/version, stale response, scope expansion and inactive target',async t=>{
  const {proposal,state,client,approved,bind,trusted,public_key}=await fixture(t)
  const p=await client().propose(proposal);assert.equal(p.state,'awaiting_consent');assert.equal(p.key_id,state.answers[0].key_id)
  assert.equal((await client().status()).state,'pending')
  for(const patch of [{assigned_identity_id:randomUUID()},{assigned_credential_version:5},{request_version:2},{subject_request_id:randomUUID()},{auth_seq:0}]){
    state.status={...approved,...patch};await assert.rejects(client().status());await assert.rejects(client().current())
  }
  state.status=approved;assert.equal((await client().status()).state,'current_required')
  state.status={state:'pending',request_version:2};await assert.rejects(client().status())
  const current=state.current
  for(const patch of [{name:'other'},{identity_version:9},{auth_seq:12},{scopes:[{channel_id:'team',role:'admin'}]},{scopes:[{channel_id:'other',role:'member'}]}]){
    state.current={...current,...patch};await assert.rejects(client().current())
  }
  state.current=current;assert.equal((await client().current()).writable,false)
  const local=await activate({trusted,binding:bind(),client:client(),public_key});assert.equal(local.identity_id,proposal.expected_identity_id);assert.equal(local.credential_version,4)
  state.currentCode=403;state.current={code:'CREDENTIAL_INACTIVE'};assert.equal((await client().current()).state,'revoked')
  assert.equal(state.proposals,1)
})
