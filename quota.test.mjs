import test from 'node:test'
import assert from 'node:assert/strict'
import {randomUUID} from 'node:crypto'
import {lab} from './fixture.mjs'
import {checkedLimits,fileRejection,checkReadProjection} from './online.mjs'
const limits={file_bytes:5,identity_bytes:6,total_bytes:10}
const meta={name:'daily.txt',audience:{kind:'personal'}}

test('file limits: validate signed extension, reject manifest mismatch and mismatched 413 pairs',()=>{
  assert.deepEqual(checkedLimits({},{}),{file_bytes:104857600,identity_bytes:1073741824,total_bytes:5368709120})
  assert.deepEqual(checkedLimits({file_limits:limits},{file_limits:limits}),limits)
  assert.throws(()=>checkedLimits({file_limits:limits},{}),/file_limits_mismatch/)
  for(const invalid of [null,[],{}, {...limits,extra:true},{...limits,file_bytes:0},{...limits,file_bytes:'4'},{...limits,identity_bytes:4},{...limits,total_bytes:5},{...limits,total_bytes:5368709121}])assert.throws(()=>checkedLimits({},{file_limits:invalid}),/file_limits_mismatch/)
  for(const code of ['FILE_TOO_LARGE','FILE_QUOTA_EXCEEDED']){
    assert.equal(fileRejection(413,code),true)
    for(const status of [400,401,409,503,200])assert.equal(fileRejection(status,code),false)
  }
  assert.equal(fileRejection(413,'OTHER'),false)
})

test('205: an unsigned legacy broadcast lacking recipients is historical only, never a deliverable projection',()=>{
  const m={migration_epoch:2,migration_id:randomUUID()},s={identity_id:randomUUID()},sender=randomUUID()
  const current={seq:2,identity_id:sender,proof:{migration_id:m.migration_id,migration_epoch:2},recipients:[s.identity_id]}
  for(const filter of [{mine:true},{mine:true,only_direct:true},{from:sender},{}]){
    assert.throws(()=>checkReadProjection(m,s,filter,{seq:1,from:'former',body:'legacy'}),/^Error: historical_only$/)
    assert.throws(()=>checkReadProjection(m,s,filter,{...current,proof:{migration_epoch:1,migration_id:randomUUID()}}),/historical_only/)
    assert.doesNotThrow(()=>checkReadProjection(m,s,filter,current))
    assert.throws(()=>checkReadProjection(m,s,filter,{...current,recipients:null}),/filter_mismatch/)
  }
})

test('204 joint: signed 413 size and quota, no retry or extra reference, even after restart',{timeout:19000},async t=>{
  const l=await lab(t,true,true,limits)
  async function enroll(name){
    const a=l.actor(name);await a.reserve();const r=await a.connect().create(name)
    assert.equal(r.state,'pending')
    await l.admin('requests/decide',{subject_request_id:r.subject_request_id,subject_request_digest:r.subject_request_digest,expected_request_version:1,decision:'approve',approved_scopes:[]})
    await a.connect().status();const local=await a.enable();return {a,local,api:a.api(local)}
  }
  const {a,local,api}=await enroll('tiny-a')
  const before=a.probe.questions.length
  await assert.rejects(api.write('file',meta,Buffer.alloc(6)),/file_too_large/)
  assert.equal(a.probe.questions.length,before)
  const oversized=await a.uploadReceipt(local,Buffer.alloc(6))
  assert.equal(oversized.status,413);assert.equal(oversized.value.code,'FILE_TOO_LARGE');assert.ok(fileRejection(oversized.status,oversized.value.code))
  const uploaded=await api.write('file',meta,Buffer.alloc(5));assert.equal(uploaded.state,'committed')
  const denied=await api.write('file',meta,Buffer.alloc(2))
  assert.equal(denied.state,'rejected');assert.equal(denied.code,'FILE_QUOTA_EXCEEDED')
  assert.equal(a.probe.questions.length,before+2)
  const second=await enroll('tiny-b');assert.equal((await second.api.write('file',meta,Buffer.alloc(5))).state,'committed')
  await l.restart()
  const full=await api.write('file',meta,Buffer.alloc(1));assert.equal(full.state,'rejected');assert.equal(full.code,'FILE_QUOTA_EXCEEDED')
  assert.equal(a.probe.questions.length,before+3)
  const files=await api.read('fileList',{since:0,limit:20});assert.deepEqual(files.items.map(x=>x.record.id),[uploaded.id])
})
