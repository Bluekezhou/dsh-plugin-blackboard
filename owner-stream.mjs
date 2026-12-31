// Host-side only. Takes the installed SDK module, never a principal supplied over the wire.
import {randomBytes} from 'node:crypto'
// Record only a fixed stage and the first termination source. Never retain data from the wire.
export function requestTrace(){
  let stage='claimed',end='open'
  const stop=reason=>{if(end==='open')end=reason}
  return Object.freeze({
    snapshot:()=>({last_request:stage,request_end:end}),
    noSlot:()=>{stage='no_slot';stop('not_started')},
    invalidSlot:()=>{stage='slot_invalid';stop('not_started')},
    invalidBinding:()=>{stage='binding_invalid';stop('not_started')},
    pending:()=>{stage='pending'},
    invalidFrame:()=>{stage='pending_invalid';stop('frame_invalid')},
    response:()=>{stage='response_received'},
    rejected:()=>stop('response_unusable'),
    checking:()=>{stage='rechecking'},
    followUp:done=>stop(done?'uplink_ended':'extra_frame'),
    readError:()=>stop('uplink_error'),
    streamEnd:()=>stop('stream_ended'),
    peerLost:()=>stop('peer_disconnected'),
    cancelled:()=>stop('stream_cancelled'),
    expired:()=>stop('request_expired'),
    invalid:()=>stop('guard_invalid'),
    context:()=>stop('context_invalid'),
    closed:()=>stop('request_closed'),
    unloaded:()=>stop('plugin_unloaded'),
  })
}
export function ownerStream({Remote,TypertRemoteService},lifetime){
  const endpoint='blackboardV2Owner'
  let slot,listenStage='not_seen',latest,disconnected=false
  // Process-wide hints only. Never store frames, errors, peer/session identifiers or decisions.
  const status=()=>({listen:listenStage,ready:!!slot&&!slot.carrier.aborted&&slot.authenticated(),disconnected,...(latest?.snapshot()??{last_request:'none',request_end:'none'})})
  class Owner extends TypertRemoteService {
    constructor(ctx){
      super(ctx,endpoint)
      Remote({mode:'stream'})(Owner.prototype.listen,{kind:'method',name:'listen',static:false,private:false,addInitializer:init=>init.call(this)})
    }
    async *listen(signal){
      listenStage='entered'
      const call=this.ctx.invocation,peer=call?.peer
      const authenticated=()=>!!peer&&call.peer===peer&&peer.principal?.kind==='owner'&&peer.signal?.aborted===false&&call.service===endpoint&&call.request?.namespace===endpoint&&call.request.method==='listen'&&!!signal&&call.signal===signal&&!signal.aborted&&!lifetime.aborted
      if(!authenticated()){listenStage=!peer?'no_peer':peer.principal?.kind!=='owner'?'not_owner':'context_invalid';yield {state:'denied'};return}
      if(slot){listenStage='busy';yield {state:'busy'};return}
      const carrier=AbortSignal.any([signal,peer.signal,lifetime])
      const ticket={...Promise.withResolvers(),authenticated,carrier,peerSignal:peer.signal,streamSignal:signal}
      slot=ticket;listenStage='ready'
      const cancel=()=>ticket.resolve(null)
      carrier.addEventListener('abort',cancel,{once:true})
      let item
      try{
        yield {state:'ready'}
        item=await ticket.promise
      }finally{
        if(slot===ticket){slot=undefined;disconnected=true}
        carrier.removeEventListener('abort',cancel)
      }
      if(!item)return
      try {
        if(!item.live())return
        const input=call.uplink()[Symbol.asyncIterator]()
        const challenge=randomBytes(32).toString('base64url')
        item.progress.pending()
        yield {state:'pending',challenge,intent:item.intent}
        const next=await Promise.race([input.next(),item.done.promise])
        const reply=next?.value
        if(next?.done===false&&reply?.diagnostic==='pending_invalid'&&Object.keys(reply).length===1){
          item.progress.invalidFrame();item.close();yield {state:'denied'};return
        }
        if(next?.done===false)item.progress.response()
        else item.progress.followUp(true)
        if(!item.live()||next?.done!==false||!reply||Object.keys(reply).length!==3||reply.intent_id!==item.intent.intent_id||reply.challenge!==challenge||reply.allow!==true){item.progress.rejected();item.close();yield {state:'denied'};return}
        item.progress.checking()
        void input.next().then(next=>{item.progress.followUp(next?.done===true);item.close()},()=>{item.progress.readError();item.close()})
        item.answer.resolve({intent_id:item.intent.intent_id,signal:item.signal,guard:item.live,finish:item.close})
        yield {state:'approved'}
        await item.done.promise
        yield {state:'closed'}
      }finally{
        item.progress.streamEnd()
        item.close()
      }
    }
  }
  async function confirm(agent,callId,intent,signal,guard){
    const progress=latest=requestTrace()
    const waiting=slot
    if(!waiting){progress.noSlot();return null}
    if(!waiting.authenticated()||waiting.carrier.aborted){progress.invalidSlot();return null}
    if(!guard()||agent.id!==intent.sessionId||callId!==intent.callId){progress.invalidBinding();return null}
    slot=undefined
    const stop=new AbortController(),active=AbortSignal.any([signal,waiting.carrier,stop.signal,lifetime])
    const answer=Promise.withResolvers(),done=Promise.withResolvers()
    const live=()=>{
      if(active.aborted)return false
      if(guard()!==true){progress.invalid();return false}
      if(!waiting.authenticated()){progress.context();return false}
      return true
    }
    const close=()=>{if(!stop.signal.aborted){stop.abort();answer.resolve(null);done.resolve(null)}}
    active.addEventListener('abort',()=>{
      if(lifetime.aborted)progress.unloaded()
      else if(waiting.peerSignal.aborted)progress.peerLost()
      else if(waiting.streamSignal.aborted)progress.cancelled()
      else if(signal.aborted&&signal.reason?.name==='TimeoutError')progress.expired()
      else progress.closed()
      close()
    },{once:true})
    waiting.resolve({progress,intent,signal:active,answer,done,close,live})
    return answer.promise
  }
  return Object.freeze({service:Owner,confirm,status})
}
