import test from 'node:test'
import assert from 'node:assert/strict'
import {randomUUID} from 'node:crypto'
import {checkedPage,recheckEvent} from './events.mjs'
import {sha} from './wire.mjs'
const self=randomUUID(),actor_id=randomUUID(),channel_id='room',message={seq:4,actor_id,channel_id,type:'message',message_seq:50}
const refs=(events=[message])=>checkedPage({events,next:8,latest:12,has_more:true},self,0,10).refs
const item=(event,read)=>recheckEvent({status:200,value:{event}},refs()[0],self,read)
test('aggregate: gaps and empty pages advance only the independent event cursor',()=>{
 assert.deepEqual(refs([]),[]);assert.equal(refs()[0].seq,4)
 for(const rows of [[message,message],[{...message,actor_id:self}],[{...message,seq:9}],[{...message,body:'not allowed'}],[{...message,type:'unknown'}]])assert.throws(()=>refs(rows))
 for(const change of [{latest:9},{next:0},{has_more:false},{next:9}])assert.throws(()=>checkedPage({events:[],next:8,latest:12,has_more:true,...change},self,0,10))
})
test('aggregate: event digest ignores field order, not changes; authorship and recipients must match',async()=>{
 const record={identity_id:actor_id,channel:channel_id,seq:50,body:'synthetic',recipients:[self]}
 const same=Object.fromEntries(Object.entries(message).reverse())
 const result=await item(same,async seq=>{assert.equal(seq,50);return {verified:true,record}});assert.equal(result.proof,'author_verified')
 await assert.rejects(item({...message,channel_id:'other'},assert.fail),/checkpoint_mismatch/)
 for(const patch of [{seq:4},{identity_id:self},{channel:'other'},{recipients:[actor_id]}])await assert.rejects(item(message,async()=>({verified:true,record:{...record,...patch}})),/invalid_delivery/)
 await assert.rejects(item(message,async()=>({verified:false,record})),/invalid_delivery/)
})
test('aggregate: only an exact signed missing-event response can invalidate a held reference',async()=>{
 const absent=seq=>recheckEvent({status:404,value:{code:'EVENT_NOT_FOUND',seq}},refs()[0],self,assert.fail)
 assert.deepEqual(await absent(4),{seq:4,invalidated:true,reason:'EVENT_NOT_FOUND'});await assert.rejects(absent(50),/event_unavailable/)
})
test('aggregate: application and resource events are references only',async()=>{
 for(const fields of [{type:'join_request',application_id:randomUUID(),identity_id:actor_id,key_id:sha('synthetic'),credential_version:1,name:'applicant'},...['approved','invited','role_changed'].map(type=>({type,role:'viewer',actor_id:null})),...['removed','rejected'].map(type=>({type,role:null})),...['note_put','note_delete','note_restore'].map(type=>({type,key:'@room/test',version:3})),{type:'file_uploaded',file_id:'f'.repeat(32)}]){
  const event={seq:2,channel_id,actor_id,...fields},ref=refs([event])[0];assert.deepEqual(Object.keys(ref),['seq','digest'])
  const r=await recheckEvent({status:200,value:{event}},ref,self,assert.fail);assert.equal(r.proof,'server_notification')
 }
})
