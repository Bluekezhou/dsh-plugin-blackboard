import test from 'node:test'
import assert from 'node:assert/strict'
import {randomUUID,randomBytes} from 'node:crypto'
import {readFileSync} from 'node:fs'
import {runInNewContext} from 'node:vm'

// Pure protocol and prompt formatting only. No renderer, browser, or owner impersonation.
const source=readFileSync(new URL('./owner-web.js',import.meta.url),'utf8')
const {valid,review,labels,descriptor,matches}=runInNewContext(source,{URL})
const hash=()=>randomBytes(32).toString('base64url')
const now=Date.now()
const common={sessionId:'synthetic-session',seeded:true,scope:hash(),createdAt:42,inheritedEventCount:5,callId:'root',intent_id:randomUUID(),expiresAt:now+120000,origin:'http://192.168.100.5:7908',server_key_id:hash(),board_id:randomUUID(),migration_id:randomUUID(),migration_epoch:2,log_generation:randomUUID(),name:'synthetic',request_id:randomUUID(),request_digest:hash(),requested_scopes:[]}
const actor={...common,identity_id:randomUUID(),credential_version:2,identity_version:3,key_id:hash()}
const peer={...actor,peer_name:'test-peer',peer_id:randomUUID(),peer_key_id:hash(),peer_version:4}
const file={...actor,operation:'save',file_name:'示例.txt',file_id:'a'.repeat(32),size:128,sha256:'b'.repeat(64)}
const listen={...actor,operation:'listen',channel:'general',broadcast:false,since:76,seqs:[],batch_id:null}
const grant={...actor,channel:'project-1',duration_seconds:0}
const background={...grant,operation:'background',broadcast:true,since:0,wake:true,ack_without_prompt:false,max_wakes:100}
const permit={...grant,operation:'permit',recipients:Array.from({length:10},()=>randomUUID()),purpose:'🟢'.repeat(160),max_messages:1}
test('owner: ongoing grants require exact disjoint shapes and bounded budgets',()=>{
  for(const i of [background,permit]){
    for(const duration_seconds of [0,60,86400])assert.ok(valid({...i,duration_seconds},now))
    for(const key of Object.keys(i)){
      const partial={...i};delete partial[key];assert.equal(valid(partial,now),false,key)
    }
    for(const patch of [{channel:'bad channel'},{requested_scopes:[{channel_id:'room',role:'member'}]},{seqs:[]},{batch_id:null},{extra:true},
      ...[-1,1,59,60.1,86401,'60',null].map(duration_seconds=>({duration_seconds}))])assert.equal(valid({...i,...patch},now),false,JSON.stringify(patch))
    const budget=i===background?'max_wakes':'max_messages'
    for(const n of [0,101,1.5,'1',true])assert.equal(valid({...i,[budget]:n},now),false)
  }
  for(const patch of [{wake:1},{broadcast:'false'},{ack_without_prompt:null},{since:-1},{since:1.5},{since:2**53},{recipients:[]}])assert.equal(valid({...background,...patch},now),false)
  const [id]=permit.recipients
  for(const recipients of [[],[id,id],[id,'bad'],[...permit.recipients,randomUUID()],id,null,Array(1)])assert.equal(valid({...permit,recipients},now),false)
  for(const purpose of ['',null,'  ','\ud800','x\n','x\u202e','x\u2028','x'.repeat(161)])assert.equal(valid({...permit,purpose},now),false)
  assert.equal(valid({...permit,broadcast:false},now),false)
})
test('owner: both grant pages show scope, risks, lifetime, actor and proof in each locale',()=>{
  for(const lang of ['zh','en']){
    const t=k=>{assert.equal(typeof labels[lang][k],'string',k);return labels[lang][k]}
    for(const i of [background,{...background,duration_seconds:60,wake:false,broadcast:false,ack_without_prompt:true,since:123,max_wakes:1},
      permit,{...permit,duration_seconds:86400,recipients:[randomUUID()],purpose:'x',max_messages:100}]){
      assert.ok(valid(i,now));const pages=review(i,t)
      assert.equal(pages.length,2);assert.ok(pages[0].startsWith(t('review'))&&pages[1].startsWith(t('grantFinal')))
      const fields=[i.sessionId,i.origin,i.identity_id,i.name,i.key_id,i.board_id,i.migration_id,i.log_generation,i.server_key_id,i.request_id,i.request_digest,
        t('version')+': 2',t('revision')+': 3',t('channelId')+': "project-1"',t('scopes')+': '+t('empty'),t('duration')+': '+(i.duration_seconds||t('loaded')),
        t('approvalDeadline')+': '+new Date(i.expiresAt).toISOString(),t('lifetime'),t('warning'),t(i.operation)]
      if(i.operation==='background')fields.push(t(i.broadcast?'both':'direct'),t('since')+': '+i.since,t('wake')+': '+t(i.wake?'yes':'no'),
        t('ackPrompt')+': '+t(i.ack_without_prompt?'yes':'no'),t('maxWakes')+': '+i.max_wakes,t('ackRisk'),...(i.wake?[t('wakeRisk')]:[]))
      else fields.push(...i.recipients,t('purpose')+': '+JSON.stringify(i.purpose),t('maxMessages')+': '+i.max_messages,t('permitRisk'))
      for(const page of pages){
        for(const value of fields)assert.ok(page.includes(value),value)
        assert.ok(!page.includes(t('final'))&&!page.includes('undefined'))
      }
    }
  }
})
const text=(i,lang='zh')=>{
  assert.equal(valid(i,now),true)
  const pages=review(i,key=>{assert.equal(typeof labels[lang][key],'string',key);return labels[lang][key]})
  assert.equal(pages.length,2);assert.ok(pages.every(page=>page.length<=900))
  const all=pages.join('\n')
  for(const field of ['sessionId','origin','server_key_id','board_id','migration_id','log_generation','name','request_id','request_digest','identity_id','key_id'])if(i[field])assert.ok(all.includes(i[field]),field)
  return all
}
test('owner: only canonical private 7908 and non-7908 isolated loopback origin shapes',()=>{
  const i={...common,operation:'prepare'}
  for(const origin of ['http://192.168.100.5:7908','http://10.0.0.1:7908','http://172.16.0.1:7908','http://172.31.255.255:7908','http://127.0.0.1:12345'])assert.ok(valid({...i,origin},now),origin)
  for(const origin of ['http://192.168.1.1:7908/','http://127.0.0.1:7908','http://127.1:9999','http://192.168.1.1:07908','http://172.15.0.1:7908','http://172.32.0.1:7908','http://10.0.0.1:7909','http://192.0.2.1:7908','http://localhost:7908','http://10.1.2.3:7908?x=1','https://192.168.1.1:7908','http://10.1.2.3:7908#','http://a:b@10.0.0.1:7908','http://127.0.0.1:0'])assert.equal(valid({...i,origin},now),false,origin)
  assert.match(source,/const id='dsh-plugin-blackboard'/)
  assert.doesNotMatch(source,/tool\.call\.toolview|window\.confirm|blackboard-v2-lab/)
  assert.match(source,/conversation\.input\.left/)
  const frame={state:'pending',intent:i,challenge:hash()}
  assert.ok(matches(frame,i.sessionId));assert.ok(!matches(frame,'different'))
  assert.equal(descriptor.method,'hold');assert.equal(descriptor.parameters.length,2)
})
test('owner: two-stage prompts bind full channel, file, listen, ACK and scope details',()=>{
  assert.deepEqual(Object.keys(labels.zh).sort(),Object.keys(labels.en).sort())
  for(const lang of ['zh','en']){
    text({...common,operation:'prepare'},lang)
    const create=text({...common,operation:'create',key_id:hash(),requested_scopes:[{channel_id:'team-a',role:'member'}]},lang)
    assert.ok(create.includes('team-a')&&create.includes(labels[lang].member))
    const saved=text(file,lang)
    for(const val of [file.file_name,file.file_id,file.sha256,labels[lang].bytes+': 128'])assert.ok(saved.includes(val))
    const batch_id=randomUUID()
    for(const id of [null,batch_id]){
      const list=text({...listen,batch_id:id},lang)
      for(const val of ['120','ACK',labels[lang].direct,labels[lang].since+': 76',listen.channel])assert.ok(list.includes(val))
      if(id)assert.ok(list.includes(id))
    }
    const ack=text({...listen,operation:'ack',since:null,seqs:[1,22],batch_id},lang)
    assert.ok(ack.includes(batch_id)&&ack.includes('1, 22'))
  }
})
test('owner: reject ambiguous or malformed fields, cross-action parameters, expired frames and user paths',()=>{
  assert.equal(valid({...peer,operation:'pin'},now),false)
  for(const [v,changes] of [[file,[{file_id:'b'},{file_name:'../x'},{file_name:'foo\\a'},{sha256:'x'},{size:-1},{path:'/tmp/out'}]],[listen,[{since:-1},{batch_id:'x'},{seqs:[1]},{broadcast:1},{channel:'foo\nbar'}]]]){
    for(const patch of [...changes,{secret:'not-for-display'},{expiresAt:now},{expiresAt:now+200000},{sessionId:''}])assert.equal(valid({...v,...patch},now),false,JSON.stringify(patch))
  }
})
import {channelIntent,validateChannel,channelReceipt} from './channel-contract.mjs'
test('channel owner review: actor and target are distinct, all changes are displayed',()=>{
 const base={channel_id:'project'},target={identity_id:randomUUID(),credential_version:9}
 const decisions=['approve','reject'].map(action=>({action,...target,application_id:randomUUID()}))
 for(const lang of ['zh','en'])for(const raw of [{action:'create'},{action:'create',visibility:'hidden'},{action:'update',description:'🟢'.repeat(240)},...decisions,...['invite','remove','role'].map(action=>({action,...target,...(action==='role'?{role:'admin'}:{})})),{action:'join'},{action:'leave'}]){
   const i={...actor,operation:'channel',...channelIntent({...base,...raw})}
   assert.equal(valid(i,now),true)
   const pages=review(i,k=>{assert.equal(typeof labels[lang][k],'string',k);return labels[lang][k]})
   const out=pages.join('\n');if(raw.description)assert.ok(pages[0].includes(raw.description))
   assert.ok(out.includes(base.channel_id));assert.ok(out.includes(labels[lang]['ch_'+raw.action]))
   if(raw.identity_id){assert.ok(out.includes(target.identity_id));assert.ok(out.includes(actor.identity_id))}
   if(raw.application_id){
     for(const page of pages)assert.ok(page.includes(labels[lang].ch_application+': '+raw.application_id))
     const change={...i.change};delete change.application_id
     assert.equal(valid({...i,change},now),false)
     for(const application_id of [null,123,'bad',randomUUID()+'\n'])assert.equal(valid({...i,change:{...change,application_id}},now),false)
   }else assert.equal(valid({...i,change:{...i.change,application_id:randomUUID()}},now),false)
   if(i.change.role)assert.ok(out.includes(labels[lang][i.change.role]))
   if(raw.action==='create')assert.ok(out.includes(labels[lang]['ch_'+i.change.visibility]))
   assert.equal(valid({...i,change:{...i.change,unshown:'x'}},now),false)
 }
 for(const bad of [{action:'create',visibility:'hidden',mode:'open'},{action:'update'},{action:'update',visibility:'public'},{action:'update',description:'x'.repeat(241)},{action:'update',description:'x\ny'},{action:'invite'},{action:'role',...target},{action:'remove',...target,role:'member'},{action:'join',...target}])assert.throws(()=>validateChannel({...bad,...base}))
 assert.throws(()=>channelReceipt({...base,action:'remove'},{...base,action:'invite',state:'active'},200))
})
const activation={...actor,operation:'activate',requested_scopes:[{channel_id:'read-only',role:'viewer'}]}
const migration={...activation,operation:'migration',seeded:false,inheritedEventCount:0,credential_version:1,source_snapshot_id:'a'.repeat(64),scope_digest:hash()}
const inbox={channel_inbox:true,inbox_since:0,inbox_resume:false}
test('owner: inbox is an optional complete group only on activation and migration',()=>{
  for(const base of [activation,migration]){
    assert.ok(valid(base,now))
    for(let mask=1;mask<7;mask++){
      const partial=Object.fromEntries(Object.entries(inbox).filter((_,n)=>mask&(1<<n)))
      assert.equal(valid({...base,...partial},now),false)
    }
    for(const patch of [{channel_inbox:false},{channel_inbox:1},{inbox_resume:null},{inbox_resume:'false'},{inbox_resume:0},
      ...[-1,1.5,2**53,'0',null,false].map(inbox_since=>({inbox_since}))])assert.equal(valid({...base,...inbox,...patch},now),false)
  }
  for(const base of [background,permit,listen,file,{...common,operation:'prepare'}])assert.equal(valid({...base,...inbox},now),false)
})
test('owner: both inbox pages distinguish first start and catch-up from one-time approval',()=>{
  const successor={...activation,succession:true,predecessor_key_id:hash(),predecessor_credential_version:1,inherit_files:true}
  for(const base of [activation,migration,successor])for(const lang of ['zh','en']){
    const t=k=>{assert.equal(typeof labels[lang][k],'string',k);return labels[lang][k]}
    const legacy=review(base,t)
    assert.ok(legacy[1].startsWith(t('final'))&&legacy.every(page=>!page.includes(t('inboxScope'))))
    for(const fields of [inbox,{...inbox,inbox_since:Number.MAX_SAFE_INTEGER,inbox_resume:true}]){
      const i={...base,...fields};assert.ok(valid(i,now))
      const pages=review(i,t)
      assert.equal(pages.length,2);assert.ok(pages[0].startsWith(t('review'))&&pages[1].startsWith(t('grantFinal')))
      assert.ok(pages[1].includes(t('approvalDeadline')+': '+new Date(i.expiresAt).toISOString()))
      for(const page of pages){
        for(const value of [i.sessionId,i.identity_id,'read-only',t('viewer'),t('inboxScope'),t('inboxLife'),t('inboxAck'),
          t(i.inbox_resume?'inboxResume':'inboxStart')+': '+i.inbox_since])assert.ok(page.includes(value),value)
        if(i.succession)assert.ok(page.includes(i.predecessor_key_id))
        assert.ok(!page.includes(t('final'))&&!page.includes(t(i.inbox_resume?'inboxStart':'inboxResume')))
      }
    }
  }
})
test('cold: full role list is displayed on both migration pages, even above 256',()=>{
 const requested_scopes=Array.from({length:257},(_,n)=>({channel_id:'room'+String(n).padStart(3,'0'),role:n%2?'viewer':'admin'}))
 const i={...actor,seeded:false,inheritedEventCount:0,operation:'migration',credential_version:1,identity_version:300,source_snapshot_id:'a'.repeat(64),scope_digest:hash(),requested_scopes}
 assert.ok(valid(i,now));assert.ok(!valid({...i,credential_version:2},now));assert.ok(!valid({...i,requested_scopes:requested_scopes.slice().reverse()},now))
 for(const lang of ['zh','en'])for(const page of review(i,k=>labels[lang][k])){
  assert.ok(page.includes('300'));for(const row of requested_scopes)assert.ok(page.includes(`"${row.channel_id}" (${labels[lang][row.role]})`))
 }
})
test('succession: show retirement, exact previous key, file decision, and manual-only resume',()=>{
 const proposal={...common,operation:'succession',key_id:hash()}
 const activation={...actor,operation:'activate',succession:true,predecessor_key_id:hash(),predecessor_credential_version:1,inherit_files:false}
 assert.ok(valid(proposal,now));assert.ok(valid(activation,now))
 for(const invalid of [{...activation,inherit_files:null},{...activation,predecessor_key_id:activation.key_id},{...activation,credential_version:3},{...proposal,requested_scopes:[{channel_id:'a',role:'member'}]}])assert.equal(valid(invalid,now),false)
 for(const lang of ['zh','en']){
   const t=k=>labels[lang][k]
   for(const page of review(proposal,t))assert.ok(page.includes(t('successionRisk')))
   for(const page of review(activation,t))assert.ok(page.includes(activation.predecessor_key_id)&&page.includes(t('fileDecision'))&&page.includes(t('no')))
   const resume={...listen,operation:'resume'};assert.ok(valid(resume,now));assert.ok(review(resume,t)[0].includes(t('resume')))
 }
})
test('lifecycle cards show channel and reviewed version on both pages',()=>{
 for(const action of ['archive','restore']){
 const i={...actor,operation:'channel',action,channel_id:'verify',change:{expected_lifecycle_version:action==='archive'?0:1}}
 assert.ok(valid(i,now));assert.equal(valid({...i,action:'delete'},now),false)
 for(const lang of ['zh','en'])for(const s of review(i,k=>labels[lang][k]))assert.ok(s.includes('verify')&&s.includes(labels[lang].ch_lifecycleVersion)&&s.includes(labels[lang]['ch_'+action+'Notice']))
 }
})
