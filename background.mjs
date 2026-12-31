// wire.exchange uses node:http with AbortSignal.any([signal, timeout]).
// Never classify a server-supplied message or an arbitrary abort as a timeout.
const transport=new Set(['ECONNREFUSED','ECONNRESET','ETIMEDOUT','EHOSTUNREACH','ENETUNREACH','ENETDOWN','EPIPE','EAI_AGAIN'])
export const transient=e=>transport.has(e?.code)||e?.name==='TimeoutError'||
  (e?.code==='ABORT_ERR'&&e.cause?.name==='TimeoutError')
const delays=[1000,2000,4000,8000,16000,30000]

export function background({sub,signal,guard,probe,onEnd}){
  let runtime='starting',reason=null,last_check_at=null,retry_at=null
  let wake,task
  const status=()=>({runtime,reason,last_check_at,retry_at})
  const notify=()=>wake?.()
  const allowed=()=>{
    try{return !signal.aborted&&guard()===true&&!signal.aborted}catch{return false}
  }
  function wait(ms,interruptible){
    return new Promise(resolve=>{
      function done(){
        clearTimeout(timer)
        signal.removeEventListener('abort',done)
        wake=undefined
        resolve()
      }
      const timer=setTimeout(done,ms)
      if(interruptible)wake=done
      signal.addEventListener('abort',done,{once:true})
      if(signal.aborted)done()
    })
  }
  async function loop(){
    let retries=0,retryPoll=false,probeAt=null
    while(allowed()){
      const {state,blocked_reason}=sub.status()
      // exclusive() masks even transport failures as verification_failed.
      // Only our own failed poll can authorize retrying that paused snapshot.
      const retryMasked=retryPoll&&state==='paused'&&blocked_reason==='verification_failed'
      if(!retryMasked&&!['active','pending','awaiting_ack'].includes(state))return 'subscription_blocked'
      const pendingAck=state==='awaiting_ack'
      if(pendingAck&&retry_at>Date.now()){
        await wait(retry_at-Date.now(),true)
        continue
      }
      runtime=pendingAck?'awaiting_ack':'listening'
      reason=null
      retry_at=null
      if(pendingAck){
        probeAt??=Date.now()+30000
        const remaining=probeAt-Date.now()
        if(remaining>0){await wait(remaining,true);continue}
      }
      try{
        if(pendingAck){
          if(await probe()===false)return 'probe_failed'
        }else{
          await sub.poll(30,guard)
        }
      }catch(e){
        if(!allowed())return 'guard_failed'
        if(!transient(e))return 'verification_failed'
        // ACK may have committed (and notified) while the probe was in flight.
        if(pendingAck&&sub.status().state==='active'){
          retries=0
          continue
        }
        if(retries===delays.length)return 'network_exhausted'
        retryPoll=!pendingAck
        runtime='backoff'
        reason='network_error'
        const delay=delays[retries++]
        retry_at=Date.now()+delay
        if(!pendingAck)await wait(delay,false)
        continue
      }
      last_check_at=Date.now()
      probeAt=last_check_at+30000
      retries=0
      retryPoll=false
    }
    return 'guard_failed'
  }
  async function run(){
    try{reason=await loop()}catch{reason='verification_failed'}
    runtime=signal.aborted?'stopped':'paused'
    if(signal.aborted)reason=null
    retry_at=null
    try{await onEnd(status())}catch{} // never expose callback errors
  }
  return Object.freeze({start(){task??=Promise.resolve().then(run)},status,notify,settled:()=>task??Promise.resolve()})
}
