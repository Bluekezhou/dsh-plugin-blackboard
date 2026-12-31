import test from 'node:test'
import assert from 'node:assert/strict'
import {randomUUID} from 'node:crypto'
import {assertPendingApplication,channelIntent,channelResult,validateChannel} from './channel-contract.mjs'

const channel_id='project',target={identity_id:randomUUID(),credential_version:9},application_id=randomUUID()
const pending={action:'pending',channel_id},enhanced={...pending,include_application_id:true}
const legacy={...target,state:'pending',name:'guest',key_id:Buffer.alloc(32).toString('base64url'),role:null}
const row={...legacy,application_id}

for(const action of ['approve','reject']){
  const x={action,channel_id,...target,application_id}
  test(`${action} binds a UUID to the confirmation change`,()=>{
    assert.deepEqual(channelIntent(x).change,{...target,application_id,...(action==='approve'?{role:'member'}:{})})
    assert.throws(()=>channelIntent({action,channel_id,...target}),/invalid_arguments/)
    for(const bad of [null,'',42,'not-a-uuid',undefined])assert.throws(()=>channelIntent({...x,application_id:bad}),/invalid_arguments/)
    if(action==='reject')assert.throws(()=>channelIntent({...x,role:'member'}),/invalid_arguments/)
    else assert.equal(channelIntent({...x,role:'viewer'}).change.role,'viewer')
  })
  test(`${action} requires one exact pending application, even after a rejoin`,()=>{
    assertPendingApplication(x,channelResult(enhanced,{members:[row]}))
    for(const members of [[],[legacy],[{...row,state:'active'}],[{...row,credential_version:10}],
      [{...row,identity_id:randomUUID()}],[{...row,application_id:randomUUID()}],
      [{...row,application_id:randomUUID()},{...row,identity_id:randomUUID()}]]){
      assert.throws(()=>assertPendingApplication(x,members),/not_pending/)
    }
  })
}

test('only pending decisions accept application_id; enhanced read flag stays internal',()=>{
  for(const action of ['invite','remove','role'])assert.throws(()=>validateChannel({action,channel_id,...target,application_id,...(action==='role'?{role:'member'}:{})}),/invalid_arguments/)
  validateChannel(pending,true)
  assert.throws(()=>validateChannel(enhanced,true),/invalid_arguments/)
})

test('legacy reads work; enhanced reads require a unique UUID on every pending row',()=>{
  assert.deepEqual(channelResult(pending,{members:[legacy]}),[legacy])
  assert.deepEqual(channelResult(enhanced,{members:[]}),[])
  for(const members of [[legacy],[{...row,application_id:null}],[{...row,application_id:'invalid'}],
    [row,{...row,identity_id:randomUUID()}],[row,{...row,application_id:randomUUID()}]]){
    assert.throws(()=>channelResult(enhanced,{members}),/invalid_channel_result/)
  }
  assert.throws(()=>channelResult(pending,{members:[{...row,application_id:1}]}),/invalid_channel_result/)
  assert.throws(()=>channelResult({...pending,action:'members'},{members:[{...row,state:'active',role:'member'}]}),/invalid_channel_result/)
})
