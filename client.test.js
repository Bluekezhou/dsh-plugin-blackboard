import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {runInNewContext} from 'node:vm'

// Exercise only the pure helpers, with no browser, DOM, module loader or React shim.
const code=readFileSync(new URL('./client.js',import.meta.url),'utf8')
function fixture() {
  let now=0
  const jobs=new Map()
  const api=runInNewContext(code,{URL,AbortSignal,AbortController,clearTimeout:fn=>jobs.delete(fn),setTimeout:(fn,ms)=>{jobs.set(fn,now+ms);return fn}})
  return {...api,jobs,now:()=>now,expire:()=>{now=120001;for(const [fn,end] of jobs)if(end<=now)fn()}}
}
const local={origin:'http://192.0.2.1:17930',serverKeyId:'a'.repeat(43)}
const pending={...local,state:'pending',identity:'lab',keyId:'b'.repeat(43),serverResponseVerified:true,approvalUrl:local.origin+'/#/admin'}
const ok=report=>({ok:true,value:{kind:'success',report}})

test('approval link is pinned to the local status, never to response-only or user input',()=>{
  const {approvalLink,localSnapshot}=fixture()
  assert.equal(approvalLink(pending,local),pending.approvalUrl)
  for (const patch of [{origin:'http://other'},{state:'active'},{serverResponseVerified:false},{keyId:'x'},{serverKeyId:'b'.repeat(43)},
    {approvalUrl:'javascript:alert(1)'},{approvalUrl:'http://other/#/admin'},{approvalUrl:local.origin+'/#/admin?x=1'}]) {
    const remote={...pending,...patch}
    assert.equal(approvalLink(remote,localSnapshot(local,remote)),null)
  }
  const after=localSnapshot(local,pending)
  assert.equal(after.keyId,pending.keyId); assert.equal(after.approvalUrl,undefined)
  assert.equal(approvalLink(after,local),null)
})

test('stopping on link, hide or close cancels once, no continuation, fresh resume required',async()=>{
  const {startJob,jobs,now}=fixture(), calls=[],stops=[]
  const waitId='c'.repeat(43)
  const job=startJob(async op=>{calls.push(op);return ok({...pending,waitId,waitMs:120000})},(data,done)=>{
    assert.equal(done,false);assert.equal(data.waitId,undefined);assert.equal(data.keyId,pending.keyId)
  },r=>stops.push(r),now)
  await job.run('onboard lab');job.stop();job.stop();await Promise.resolve()
  assert.deepEqual(calls,['onboard lab','cancel '+waitId]);assert.deepEqual(stops,['stopped']);assert.equal(jobs.size,0)
  await job.run('continue '+waitId);assert.equal(calls.length,2)
  let latest
  await startJob(async()=>ok({...pending,state:'active',identityReady:true}),r=>{latest=r},assert.fail,now).run('resume '+pending.keyId)
  assert.equal(latest.identityReady,true)
})

test('deadline ignores late completion; disconnect never retries or auto-confirms',async()=>{
  const {startJob,expire,now}=fixture(), reasons=[]
  let resolve
  const job=startJob(()=>new Promise(r=>{resolve=r}),assert.fail,x=>reasons.push(x),now)
  const active=job.run('onboard lab');expire();resolve(ok(pending));await active
  assert.deepEqual(reasons,['timeout'])
  let calls=0
  await startJob(async()=>{calls++;throw Error('disconnect')},assert.fail,x=>reasons.push(x),now).run('doctor')
  assert.equal(calls,1);assert.equal(reasons.at(-1),'error')
})

test('localized results and denied/disabled paths do not echo server error text',()=>{
  const {labels,failure}=fixture()
  assert.deepEqual(Object.keys(labels.zh).sort(),Object.keys(labels.en).sort())
  assert.equal(failure({ok:false,error:{code:'remote-access/denied'}}),'denied')
  assert.equal(failure({ok:false,error:{code:'gateway/invocation-unavailable'}}),'unsigned')
  assert.equal(failure({ok:true,value:{code:'INELIGIBLE'}}),'ineligible')
  assert.equal(failure({ok:true,value:{text:'WRITE_OUTCOME_UNKNOWN'}}),'uncertain')
  assert.equal(failure({ok:true,value:{text:'untrusted'}}),'error')
  assert.equal((code.match(/slots\.register\(/g)||[]).length,1)
  assert.doesNotMatch(code,/sidebar\.panellist|dsh-plugin-blackboard-owner-check|innerHTML/)
})
