import test from 'node:test'
import assert from 'node:assert/strict'
import {setImmediate as turn} from 'node:timers/promises'
import {background} from './background.mjs'

function setup(t,options={}){
  t.mock.timers.enable({apis:['Date','setTimeout'],now:1000})
  const controller=new AbortController(),ends=[]
  const row={state:'active'},guard=()=>true
  const sub={status:()=>row,poll:t.mock.fn(async()=>{row.state='awaiting_ack'})}
  const probe=t.mock.fn(async()=>{})
  const bg=background({sub,signal:controller.signal,guard,probe,onEnd:s=>ends.push(s),...options})
  const stop=async()=>{controller.abort();await bg.settled()}
  t.after(stop)
  const tick=async ms=>{t.mock.timers.tick(ms);await turn()}
  return {bg,sub,row,guard,probe,ends,tick,stop}
}
const offline=()=>Object.assign(Error('private details'),{code:'ECONNRESET'})

test('single loop waits for full ACK; extra notifications do not defer probes',async t=>{
  const {bg,sub,row,guard,probe,ends,tick,stop}=setup(t)
  assert.deepEqual(bg.status(),{runtime:'starting',reason:null,last_check_at:null,retry_at:null})
  bg.start();bg.start();await turn()
  assert.deepEqual(sub.poll.mock.calls[0].arguments,[30,guard])
  assert.equal(bg.status().runtime,'awaiting_ack')
  await tick(29999);bg.notify();await turn()
  assert.equal(probe.mock.callCount(),0)
  await tick(1);await tick(30000)
  assert.equal(probe.mock.callCount(),2)
  assert.equal(sub.poll.mock.callCount(),1)
  row.state='active';bg.notify();await turn()
  assert.equal(sub.poll.mock.callCount(),2)
  await stop();bg.start();bg.notify();await turn()
  assert.deepEqual(ends,[{runtime:'stopped',reason:null,last_check_at:61000,retry_at:null}])
})

test('ACK during a probe is not lost, including a restored batch',async t=>{
  const deferred=Promise.withResolvers()
  const {bg,row,sub,tick}=setup(t,{probe:()=>deferred.promise})
  row.state='awaiting_ack';bg.start();await turn();await tick(30000)
  row.state='active';bg.notify();deferred.resolve();await turn()
  assert.equal(sub.poll.mock.callCount(),1)
})

test('offline poll recovers despite masked subscription state; retry count resets',async t=>{
  const {bg,row,sub,tick}=setup(t)
  sub.poll.mock.mockImplementationOnce(async()=>{
    Object.assign(row,{state:'paused',blocked_reason:'verification_failed'});throw offline()
  })
  bg.start();await turn()
  assert.deepEqual(bg.status(),{runtime:'backoff',reason:'network_error',last_check_at:null,retry_at:2000})
  bg.notify();await tick(999);assert.equal(sub.poll.mock.callCount(),1)
  await tick(1);assert.equal(bg.status().runtime,'awaiting_ack')
  row.state='active';sub.poll.mock.mockImplementationOnce(async()=>{throw Object.assign(Error(),{code:'ABORT_ERR',cause:new DOMException('','TimeoutError')})})
  bg.notify();await turn()
  assert.equal(bg.status().retry_at,3000)
})

test('offline probes have finite retries without polling',async t=>{
  const probe=t.mock.fn(async()=>{throw new DOMException('','TimeoutError')})
  const {bg,sub,tick,ends}=setup(t,{probe})
  bg.start();await turn();await tick(30000)
  for(const ms of [1000,2000,4000,8000,16000,30000]){
    assert.equal(bg.status().retry_at,Date.now()+ms);await tick(ms)
  }
  assert.equal(probe.mock.callCount(),7);assert.equal(sub.poll.mock.callCount(),1)
  assert.deepEqual(ends,[{runtime:'paused',reason:'network_exhausted',last_check_at:1000,retry_at:null}])
})

for(const message of ['invalid_response_signature','revoked','ECONNRESET','ABORT_ERR']){
  test(`fail closed without exposing ${message} or callback errors`,async t=>{
    const ends=[]
    const {bg,sub}=setup(t,{onEnd:async s=>{ends.push([s,bg.status()]);throw Error('private')}})
    sub.poll.mock.mockImplementation(async()=>{throw Object.assign(Error(message),{code:'ABORT_ERR'})})
    bg.start();await turn()
    const expected={runtime:'paused',reason:'verification_failed',last_check_at:null,retry_at:null}
    assert.deepEqual(ends,[[expected,expected]])
    assert.equal(sub.poll.mock.callCount(),1)
  })
}

test('lost guard cancels retries',async t=>{
  let live=true
  const {bg,sub,tick}=setup(t,{guard:()=>live})
  sub.poll.mock.mockImplementation(async()=>{throw offline()})
  bg.start();await turn();live=false;await tick(1000)
  assert.equal(bg.status().reason,'guard_failed');assert.equal(sub.poll.mock.callCount(),1)
})

test('permission denial while waiting for ACK pauses',async t=>{
  const {bg,sub,tick}=setup(t,{probe:()=>false})
  bg.start();await turn();await tick(30000)
  assert.equal(bg.status().reason,'probe_failed');assert.equal(sub.poll.mock.callCount(),1)
})

test('abort interrupts retry timer immediately',async t=>{
  const {bg,sub,stop,ends}=setup(t)
  sub.poll.mock.mockImplementation(async()=>{throw offline()})
  bg.start();await turn();await stop()
  assert.deepEqual(ends,[{runtime:'stopped',reason:null,last_check_at:null,retry_at:null}])
})

test('a transient probe failure cannot bury an ACK notification',async t=>{
  const deferred=Promise.withResolvers()
  const {bg,row,sub,tick}=setup(t,{probe:()=>deferred.promise})
  bg.start();await turn();await tick(30000)
  row.state='active';bg.notify();deferred.reject(offline());await turn()
  assert.equal(sub.poll.mock.callCount(),2)
  await tick(30000);bg.notify();await turn()
  assert.equal(bg.status().retry_at,62000)
  row.state='active';bg.notify();await turn()
  assert.equal(sub.poll.mock.callCount(),3)
})

test('a pre-existing paused state has no evidence for retry',async t=>{
  const {bg,row,sub}=setup(t)
  Object.assign(row,{state:'paused',blocked_reason:'verification_failed'})
  bg.start();await turn()
  assert.equal(bg.status().reason,'subscription_blocked')
  assert.equal(sub.poll.mock.callCount(),0)
})
