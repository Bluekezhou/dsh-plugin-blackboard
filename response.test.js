import test from 'node:test'
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { once } from 'node:events'
import { createHash, generateKeyPairSync, sign } from 'node:crypto'
import { mkdtempSync, readFileSync, realpathSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { pathToFileURL } from 'node:url'
import { setTimeout as delay } from 'node:timers/promises'
import { createBoard } from './board.js'
import { Listener } from './listener.js'
import { pilotOrigin } from './pilot.js'

function directory(t) {
  const root = realpathSync(tmpdir()), dir = mkdtempSync(join(root,'bb-response-'))
  t.after(() => {
    assert.ok(dir.startsWith(join(root,'bb-response-')) && realpathSync(dir) === dir)
    rmSync(dir,{recursive:true})
  })
  return dir
}

const hash = b => createHash('sha256').update(b).digest()
const digest = b => `sha-256=:${hash(b).toString('base64')}:`
const rejected = e => e.code === 'RESPONSE_UNVERIFIED' && e.status === undefined && e.blocked === true
const unknown = e => e.code === 'WRITE_OUTCOME_UNKNOWN' && e.retryable === false && e.status === undefined && /do not automatically resend/.test(e.message)

async function fixture(t) {
  const {publicKey,privateKey} = generateKeyPairSync('ed25519')
  const der = publicKey.export({type:'spki',format:'der'})
  const pin = der.toString('base64url'), id = hash(der).toString('base64url')
  const state = {calls:[],mode:'ok'}
  const server = createServer(async (req,res) => {
    const challenge = req.headers['bb-challenge']
    const bytes = Buffer.concat(await Array.fromAsync(req))
    state.calls.push({path:req.url,method:req.method,challenge})
    const health = req.url === '/health'
    const mode = health && !['unsupported','wrong-info'].includes(state.mode) ? 'ok' : state.mode
    if (mode === 'disconnect') return res.destroy()
    if (mode === 'timeout') return
    const status = mode === 'redirect' ? 302 : mode.startsWith('error') ? 409 : 200
    const text = JSON.stringify(health ? { capabilities:{signed_responses:mode!=='unsupported'},
      response_signing:{public_key:mode==='wrong-info'?'other':pin,key_id:id} } : status === 409 ?
      {code:'REPLAYED_REQUEST',error:'ignored'} : {seq:7, messages:[], next:9,body:'你好'})
    if (mode==='unsigned') return res.end(text)
    const created = Math.floor(Date.now()/1000) + (mode==='expired'?-60:mode==='future'?10:0)
    const content = digest(text), request = digest(mode==='request'?'different':bytes)
    const type = mode==='type'?'text/plain':'application/json; charset=utf-8'
    const params = `("@status" "content-digest" "content-type" "bb-request-digest" "@method";req "@target-uri";req);created=${created};expires=${created+(mode==='ttl'?61:60)};nonce="${mode==='nonce'?state.calls[0].challenge:challenge}";keyid="${mode==='id'?'wrong':id}";alg="ed25519"`
    const base = [`"@status": ${mode==='status'?201:status}`,`"content-digest": ${content}`,`"content-type": ${type}`,
      `"bb-request-digest": ${request}`,`"@method";req: ${mode==='method'?'POST':req.method}`,
      `"@target-uri";req: ${state.url}${mode==='target'?'/other':req.url}`,`"@signature-params": ${params}`].join('\n')
    const signature = `bb=:${sign(null,Buffer.from(base),privateKey).toString('base64')}:`
    res.writeHead(status,{'content-type':type,'content-digest':content,'bb-request-digest':request,
      'signature-input':'bb='+params+(mode==='extra'?';extra=1':''),signature:mode==='duplicate'?[signature,signature]:signature,
      ...(mode==='redirect'?{location:'/other'}:{})})
    res.end(text+(['body','error-body'].includes(mode)?' ':''))
  })
  server.listen(0,'127.0.0.1'); await once(server,'listening')
  t.after(async () => { const done=once(server,'close');server.close();server.closeAllConnections();await done })
  state.url = `http://127.0.0.1:${server.address().port}`
  state.pin = pin
  state.board = createBoard(state.url,undefined,pin)
  return state
}

test('fixed response profile binds original bytes, challenge, method, target, status and clock', async t => {
  const f = await fixture(t)
  const read = () => f.board.request('/messages',{query:{q:'a + 文',since:0}})
  assert.equal((await read()).body,'你好')
  for (const mode of ['nonce','unsigned','body','request','type','ttl','expired','future','id','target','method','status','extra','duplicate','redirect']) {
    f.mode=mode
    const n=f.calls.length
    await assert.rejects(read(), rejected, mode)
    assert.equal(f.calls.length,n+1)
  }
  const challenges=f.calls.map(c=>c.challenge)
  assert.ok(challenges.every(x=>/^[\w-]{22}$/.test(x)))
  assert.equal(new Set(challenges).size,challenges.length)
  for (const bad of [null,'','not-a-key']) assert.throws(()=>createBoard(f.url,undefined,bad))
  const other=generateKeyPairSync('ed25519').publicKey.export({type:'spki',format:'der'}).toString('base64url')
  f.mode='ok'
  await assert.rejects(createBoard(f.url,undefined,other).request('/health'),rejected)
})

test('unverified error never surfaces HTTP status or triggers retries; health is not a trust source', async t => {
  const f=await fixture(t)
  const send=()=>f.board.run({tool:'post',identity:'lab',body:'测试\nbody'})
  for(const mode of ['unsupported','wrong-info']) { f.mode=mode;await assert.rejects(send(),rejected) }
  assert.ok(f.calls.every(c=>c.method==='GET'))
  f.mode='error-body';await assert.rejects(send(),unknown)
  f.mode='error';await assert.rejects(send(),{status:409,code:'REPLAYED_REQUEST',conflict:false})
  assert.equal(f.calls.filter(c=>c.method==='POST').length,2)
  assert.ok(f.calls.filter(c=>c.method==='POST').every(c=>c.path==='/messages?compact=1'))
})

test('pilot origins require a non-default explicit port; plain HTTP keeps the legacy URL rules', async t => {
  const f = await fixture(t)
  for (const host of ['localhost','127.0.0.1','192.0.2.40']) {
    for (const port of ['',':80',':0',':080',':65536']) {
      const url = `http://${host}${port}`
      assert.throws(() => pilotOrigin(url))
      assert.throws(() => createBoard(url,undefined,f.pin))
      assert.throws(() => createBoard(url,{}))
    }
  }
  assert.doesNotThrow(() => createBoard('http://localhost:80'))
  assert.doesNotThrow(() => createBoard('http://example.org'))
  for(const host of ['0.0.0.0','255.255.255.255','192.0.2.040','192.0.2.256','127.1','0x7f000001','example.org','[::1]']) {
    assert.throws(()=>createBoard(`http://${host}:8123`,undefined,f.pin))
  }
  for(const suffix of ['/api','?test','#x','\\path']) assert.throws(()=>pilotOrigin('http://192.0.2.40:8123'+suffix))
  assert.equal(pilotOrigin('http://192.0.2.40:8123/'),'http://192.0.2.40:8123')
  const url = f.url.replace('127.0.0.1','localhost') + '/'
  assert.equal(pilotOrigin(url), f.url)
  assert.equal((await createBoard(url,undefined,f.pin).request('/health')).capabilities.signed_responses,true)
})

test('post-dispatch timeout, disconnect and invalid receipts never retry, preflight is distinct', async t => {
  const f = await fixture(t)
  for (const board of [f.board,createBoard(f.url)]) {
    for (const [method,mode] of [['POST','timeout'],['PUT','disconnect'],['DELETE','disconnect']]) {
      f.mode=mode
      const start=f.calls.length
      await assert.rejects(board.request(method==='POST'?'/messages':'/notes/demo',{
        method,body:method==='DELETE'?undefined:{body:'sample'},timeout:300,
      }),unknown)
      assert.deepEqual(f.calls.slice(start).filter(c=>c.method!=='GET').map(c=>c.method),[method])
    }
  }
  const n=f.calls.length
  const pilot={headers:async()=>{throw Error('capability unavailable')}}
  await assert.rejects(createBoard(f.url,pilot,f.pin).request('/messages',{method:'POST'}),e=>!e.code && /capability/.test(e.message))
  assert.equal(f.calls.length,n)
})

for (const mode of ['pin','signedPilot']) {
  test(`${mode}: rollback on empty first or second page preserves the original cursor`,async t=>{
    for(const second of [false,true]) {
      const ctx={profileContext:{dir:directory(t)},workspaceRegistry:{archivedSessionIds:[]},agents:{get:()=>({})}}
      const pilot=mode==='signedPilot'?{receiver:async()=>{},verifyItem:async()=>({seq:6})}:undefined
      const requests=[]
      const board={responseKeyId:pilot?undefined:'test',request:async (path,{query})=>{
        if(path==='/health')return {latest:5}
        requests.push(query.since)
        if(second && requests.length===1)return {messages:[{seq:6,channel:'general',from:'sender',to:'lab',body:'x'}],next:6,latest:6}
        return {messages:[],next:query.since,latest:query.since-1}
      }}
      const l=new Listener(ctx,board,'lab',{pilot,batchMs:1})
      t.after(()=>l.close())
      l.put({id:'s',sessionId:'main',next:5,channel:'general',identity:'lab'})
      l.start()
      for(let i=0;i<100&&!l.state.rows.s.paused;i++)await delay(5)
      const row=l.state.rows.s
      assert.match(row.blockedReason,/CURSOR_ROLLBACK.*reconcile manually/)
      assert.equal(row.reconcileThrough,second?6:5)
      assert.equal(row.next,5);assert.equal(row.pending,undefined);assert.equal(row.paused,true)
      assert.deepEqual(requests,second?[5,6]:[5]);assert.equal(l.workers.size,0)
      if(second)await assert.rejects(l.control('main',{action:'resume',id:'s'}),/CURSOR_ROLLBACK/)
    }
  })
  test(`${mode}: restored pending and once ACK survive rollback without redelivery or acknowledgement`,async t=>{
    const ctx={profileContext:{dir:directory(t)},workspaceRegistry:{archivedSessionIds:[]},agents:{get:()=>null}}
    const pilot=mode==='signedPilot'?{receiver:async()=>{}}:undefined
    const board={responseKeyId:pilot?undefined:'test',request:async path=>{assert.equal(path,'/health');return {latest:7}}}
    const init=new Listener(ctx,board,'lab',{pilot})
    const pending={id:'pending',next:9,messages:[{seq:9}]}
    init.put({id:'p',sessionId:'main',next:6,pending})
    init.put({id:'a',sessionId:'main',next:9,once:true,manualAck:true,awaitingAck:[9]})
    init.close()
    const l=new Listener(ctx,board,'lab',{pilot});t.after(()=>l.close());l.start()
    for(let i=0;i<100&&l.workers.size;i++)await delay(5)
    for(const row of Object.values(l.state.rows)) { assert.ok(row.paused);assert.match(row.blockedReason,/CURSOR_ROLLBACK/) }
    await assert.rejects(l.control('main',{action:'ack',id:'a',seqs:[9]}),/reconcile manually/)
    assert.deepEqual(l.state.rows.p.pending,pending);assert.equal(l.state.rows.p.next,6)
    assert.deepEqual(l.state.rows.a.awaitingAck,[9]);assert.equal(l.state.rows.a.next,9)
  })
}

test('unverified poll pauses without cursor or ACK advancement and uses separate checkpoints', async t => {
  const f=await fixture(t),dir=directory(t)
  const ctx={profileContext:{dir},workspaceRegistry:{archivedSessionIds:[]},agents:{get:()=>null}}
  const listener=new Listener(ctx,f.board,f.url)
  t.after(()=>listener.close())
  const legacy=new Listener(ctx,createBoard(f.url),f.url)
  assert.notEqual(listener.file,legacy.file);legacy.close()
  f.mode='body'
  const {subscription:{id}}=await listener.control('test',{action:'subscribe',identity:'lab',since:2,manualAck:true})
  for(let n=0;n<100&&!listener.state.rows[id].paused;n++)await delay(5)
  const row=listener.state.rows[id]
  assert.equal(row.paused,true);assert.equal(row.next,2);assert.equal(row.awaitingAck,undefined)
  assert.equal(row.pending,undefined);assert.equal(f.calls.length,1)
  assert.match(row.blockedReason,/Unverified/)
})

const upstream=process.env.BB_PILOT_SOURCE
test('upstream response-only mode: independent pin, search, compact post, version conflict and delete',
  {skip:!upstream || process.env.BB_RESPONSE_TEST!=='1'},async t=>{
    const dataDir=directory(t)
    const {startServer}=await import(pathToFileURL(join(upstream,'server.mjs')))
    const server=await startServer({host:process.env.BB_IPV4_TEST==='1'?'192.0.2.40':'127.0.0.1',port:0,dataDir,responseSigning:true})
    t.after(()=>server.close())
    const {public_key}=JSON.parse(readFileSync(join(dataDir,'response-identity.json'),'utf8'))
    const api=createBoard(server.url,undefined,public_key)
    const wrong=generateKeyPairSync('ed25519').publicKey.export({type:'spki',format:'der'}).toString('base64url')
    await assert.rejects(createBoard(server.url,undefined,wrong).run({tool:'post',identity:'lab',body:'must not write'}),rejected)
    assert.equal((await api.request('/health')).capabilities.signed_requests,false)
    assert.deepEqual(await api.run({tool:'post',identity:'lab',body:'测试 + demo'}),{ok:true,seq:1})
    assert.equal((await api.run({tool:'search',q:'测试 + demo'})).results[0].seq,1)
    const note={tool:'note',identity:'lab',key:'trial/demo',action:'set',value:'hello',ifVersion:0}
    await api.run(note)
    await assert.rejects(api.run(note),{status:409,code:'NOTE_VERSION_CONFLICT',currentVersion:1})
    await api.run({...note,action:'delete',ifVersion:1})
    await assert.rejects(api.request('/messages/999'),{status:404})
  })
