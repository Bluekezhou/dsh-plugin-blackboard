import test from 'node:test'
import assert from 'node:assert/strict'
import {randomBytes,randomUUID,sign,generateKeyPairSync} from 'node:crypto'
import {sha} from './wire.mjs'
import {historyKeyId,historyProof} from './history.mjs'

// Public projections only; test keys generated for this process, no network.
const {privateKey,publicKey}=generateKeyPairSync('ed25519')
const der=publicKey.export({type:'spki',format:'der'}),key_id=sha(der),identity_id=randomUUID(),credential_version=1
const who={identity_id,key_id,credential_version}
const author={...who,name:'Alice',legacy:true,credential_status:'active',public_key:der.toString('base64url')}
const origin='http://127.0.0.1:17908',board_id=randomUUID(),ts='2030-01-01T00:00:00.000Z',time='1893456000000'
const m={origin,board_id,migration_epoch:4,migration_id:randomUUID(),legacy_history:true,legacy_bounds:{latest:5,latest_file:2},
  proof_history:[{migration_epoch:2,migration_id:randomUUID(),latest:8,latest_file:3},{migration_epoch:3,migration_id:randomUUID(),latest:10,latest_file:6}]}
const file={id:randomBytes(16).toString('hex'),owner:'Alice',uploaded_at:ts,...who},meta={name:'数据.bin',size:4,sha256:sha('data','hex')}
const stamp=fields=>sign(null,Buffer.from(JSON.stringify(fields)),privateKey).toString('base64url')
const nonce=()=>randomBytes(16).toString('base64url')
const active=protocol_version=>({protocol_version,signature_valid:true,credential_status:'active'})
function v2(kind,batch,position,body,raw=JSON.stringify(body,null,2)){
  const p={origin,board_id,migration_epoch:batch.migration_epoch,migration_id:batch.migration_id,time,nonce:nonce(),body_base64url:Buffer.from(raw).toString('base64url')}
  const [domain,path]=({message:['bb-message-v2','/v2/messages'],note:['bb-note-v2','/v2/notes'],file:['bb-file-v2','/v2/files/upload']})[kind]
  p.signature=stamp([domain,origin,board_id,p.migration_id,p.migration_epoch,identity_id,key_id,credential_version,body.request_id,time,p.nonce,'POST',path,sha(raw)])
  if(kind==='file')return {...file,seq:position,meta:body,proof:p}
  return {...who,...body,ts,proof:p,...(kind==='message'?{seq:position}:{version:position,deleted:body.operation==='delete'})}
}
const message={channel:'team',body:'中文 ✓\nsecond line',recipients:[randomUUID()],request_id:randomUUID(),reply_to:1}
const note={operation:'put',key:'demo',if_version:0,value:{text:'history',n:-1},request_id:randomUUID()}
test('history: v1 unsigned records remain non-authoritative; signed names and projections must match',()=>{
  const msg={seq:4,channel:'old',from:'Alice',to:'Bob,Carol',recipients:['Bob','Carol'],reply_to:null,ts,body:{text:'hi'}}
  assert.equal(historyKeyId('message',msg),null)
  assert.deepEqual(historyProof(m,'message',msg,null),{protocol_version:1,signature_valid:false,credential_status:'unsigned'})
  assert.throws(()=>historyProof(m,'message',msg,author))
  assert.throws(()=>historyProof(m,'message',{...msg,seq:6},null))
  assert.throws(()=>historyProof(m,'message',{...msg,proof:null},null))
  const p={origin,time,key_id,nonce:nonce()}
  p.signature=stamp(['bb-message-v1',origin,'Alice',key_id,time,p.nonce,'old',msg.recipients,null,msg.body]);msg.proof=p
  assert.equal(historyKeyId('message',msg),key_id)
  assert.deepEqual(historyProof(m,'message',msg,author),active(1))
  for(const change of [{from:'Bob'},{to:'Bob'},{body:'other'},{identity_id},{proof:{...p,method:'PUT'}}])assert.throws(()=>historyProof(m,'message',{...msg,...change},author))
  for(const patch of [{legacy:false},{name:'alice'},{key_id:sha('x')}])assert.throws(()=>historyProof(m,'message',msg,{...author,...patch}))
  for(const method of ['PUT','DELETE']){
    const proof={origin,time,key_id,method,if_version:10,nonce:nonce()},record={key:'demo',version:11,updated_by:'Alice',updated_at:ts,...(method==='PUT'?{value:{a:'value'}}:{deleted:true}),proof}
    proof.signature=stamp(['bb-note-v1',origin,'Alice',key_id,time,proof.nonce,method,record.key,10,record.value??null])
    assert.deepEqual(historyProof(m,'note',record,author),active(1))
    assert.throws(()=>historyProof(m,'note',{...record,version:13},author))
  }
})
test('history: v1 file names stay in author proof; board ACL projection must agree and revoked files are unavailable',()=>{
  const metadata={...meta,recipients:['Bob']},p={origin,time,nonce:nonce()}
  p.signature=stamp(['bb-v1',origin,'Alice',key_id,time,p.nonce,'POST','/files/upload',sha(JSON.stringify(metadata))])
  const recipient={identity_id:randomUUID(),credential_version:2,name:'Bob'}
  const item={...file,meta:metadata,seq:2,proof:p,audience_projection:{kind:'direct',recipients:[recipient]}}
  assert.equal(historyKeyId('file',item),key_id)
  assert.deepEqual(historyProof(m,'file',item,author),active(1))
  assert.throws(()=>historyProof(m,'file',item,{...author,credential_status:'revoked'}))
  for(const delta of [{name:'somebody'},{identity_id},{credential_version:0}])assert.throws(()=>historyProof(m,'file',{...item,audience_projection:{kind:'direct',recipients:[{...recipient,...delta}]}},author))
  for(const change of [{seq:3},{owner:'Mallory'},{meta:{...metadata,size:5}},{audience_projection:{kind:'personal'}}])assert.throws(()=>historyProof(m,'file',{...item,...change},author))
})
test('history: retired and revoked message proofs verify cryptographically but never grant use',()=>{
  const msg=v2('message',m.proof_history[0],7,message)
  assert.equal(historyKeyId('message',msg),key_id)
  for(const credential_status of ['active','retired','revoked'])assert.deepEqual(historyProof(m,'message',msg,{...author,credential_status}),{...active(2),credential_status})
  for(const patch of [{seq:5},{seq:9},{body:'changed'},{recipients:[]},{identity_id:randomUUID()},{credential_version:2},{proof:{...msg.proof,added:'x'}}])assert.throws(()=>historyProof(m,'message',{...msg,...patch},author))
  const invalid=[{...m,migration_id:randomUUID()},{...m,migration_epoch:1},{...m,migration_epoch:5},{...m.proof_history[0],migration_id:randomUUID()}]
  for(const batch of invalid)assert.throws(()=>historyProof(m,'message',v2('message',batch,11,message),author))
  assert.throws(()=>historyProof(m,'message',v2('message',m,10,message),author))
  assert.deepEqual(historyProof(m,'message',v2('message',m,11,message),author),active(2))
  assert.throws(()=>historyProof({...m,proof_history:[]},'message',msg,author))
})
test('history: note version is not a global sequence, exact signed bytes and deleted projection matter',()=>{
  const n=v2('note',m.proof_history[1],70,note)
  assert.deepEqual(historyProof(m,'note',n,author),active(2))
  const compact=JSON.stringify(note)
  assert.throws(()=>historyProof(m,'note',{...n,proof:{...n.proof,body_base64url:Buffer.from(compact).toString('base64url')}},author))
  assert.throws(()=>historyProof(m,'note',v2('note',m,70,note,compact.replace('{','{"key":"demo",')),author))
  assert.throws(()=>historyProof(m,'note',{...n,deleted:true},author))
  const deleted=v2('note',m,71,{key:'demo',operation:'delete',if_version:70,request_id:randomUUID()})
  assert.deepEqual(historyProof(m,'note',deleted,author),active(2))
  assert.throws(()=>historyProof(m,'note',{...deleted,value:null},author))
})
test('history: standalone v2 file intervals, current and prior batches, retired vs revoked',()=>{
  const b={...meta,audience:{kind:'channel',channel_id:'lab'},request_id:randomUUID()}
  const item=v2('file',m.proof_history[1],4,b)
  assert.deepEqual(historyProof(m,'file',item,{...author,credential_status:'retired'}),{...active(2),credential_status:'retired'})
  assert.throws(()=>historyProof(m,'file',item,{...author,credential_status:'revoked'}))
  for(const seq of [2,3,7])assert.throws(()=>historyProof(m,'file',{...item,seq},author))
  assert.throws(()=>historyProof(m,'file',v2('file',m,6,b),author))
  assert.deepEqual(historyProof(m,'file',v2('file',m,7,b),author),active(2))
  assert.throws(()=>historyProof(m,'file',{...item,meta:{...b,size:9}},author))
})
