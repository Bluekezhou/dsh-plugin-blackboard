import {test} from 'node:test'
import assert from 'node:assert/strict'
import {ownerStream,requestTrace} from './owner-stream.mjs'
import {runInNewContext} from 'node:vm'
import {readFileSync} from 'node:fs'
test('bridge: no peer, no slot and detached snapshots never expose data',async()=>{
  const life=new AbortController()
  const bridge=ownerStream({TypertRemoteService:class{}},life.signal)
  const first=bridge.status()
  assert.deepEqual(first,{listen:'not_seen',ready:false,disconnected:false,last_request:'none',request_end:'none'})
  first.ready=true
  const it=bridge.service.prototype.listen.call({ctx:{}},life.signal)
  assert.deepEqual((await it.next()).value,{state:'denied'})
  assert.equal(await bridge.confirm({},'private',{secret:'private'},life.signal,()=>true),null)
  assert.deepEqual(bridge.status(),{listen:'no_peer',ready:false,disconnected:false,last_request:'no_slot',request_end:'not_started'})
  assert.equal(ownerStream({TypertRemoteService:class{}},life.signal).status().last_request,'none')
})
test('trace: first termination survives cleanup and later requests',()=>{
 for(const [method,reason] of Object.entries({peerLost:'peer_disconnected',cancelled:'stream_cancelled',readError:'uplink_error',expired:'request_expired',invalid:'guard_invalid',context:'context_invalid',streamEnd:'stream_ended',unloaded:'plugin_unloaded',closed:'request_closed'})){
   const trace=requestTrace();trace.pending();trace.response();trace.checking();trace[method]('not retained');trace.closed();trace.streamEnd();trace.followUp(true)
   assert.deepEqual(trace.snapshot(),{last_request:'rechecking',request_end:reason})
   assert.deepEqual(requestTrace().snapshot(),{last_request:'claimed',request_end:'open'})
 }
 for(const done of [true,false]){const trace=requestTrace();trace.followUp(done);trace.closed();assert.equal(trace.snapshot().request_end,done?'uplink_ended':'extra_frame')}
})
