import {randomBytes} from 'node:crypto'
import {nativeBrowser} from './native-browser.mjs'

// Internal only: never expose queue operations as Agent tools. Authentication
// belongs to the gateway adapter below, not to caller-supplied wire fields.
export function receiptQueue(lifetime){
  const requests=new Map()
  const status=agent=>({transport:'receipt',pending:requests.get(agent?.id)?.agent===agent&&!!agent})
  function confirm(agent,callId,intent,signal,guard){
    const id=agent.id,ttl=intent.expiresAt-Date.now()
    if(!id||intent.sessionId!==id||callId!==intent.callId||requests.has(id)||!Number.isSafeInteger(ttl)||ttl<=0||ttl>120000||signal.aborted||lifetime.aborted||!guard())return null
    const answer=Promise.withResolvers(),done=Promise.withResolvers(),stop=new AbortController()
    const active=AbortSignal.any([stop.signal,lifetime,signal,AbortSignal.timeout(ttl)])
    const challenges=new WeakMap()
    const current=()=>!active.aborted&&Date.now()<intent.expiresAt&&agent.id===id&&guard()===true
    const remove=()=>{if(requests.get(id)===entry)requests.delete(id)}
    const finish=()=>{remove();answer.resolve(null);done.resolve();if(!stop.signal.aborted)stop.abort()}
    const entry={agent,peek(peer){
      if(!current()){finish();return null}
      if(!challenges.has(peer))challenges.set(peer,randomBytes(32).toString('base64url'))
      return {state:'pending',intent,challenge:challenges.get(peer)}
    },decide(peer,reply,lease){
      if(!current()){finish();return false}
      if(requests.get(id)!==entry||peer.signal?.aborted||!reply||Object.getPrototypeOf(reply)!==Object.prototype||Object.keys(reply).length!==3||
        !['intent_id','challenge','allow'].every(k=>Object.hasOwn(reply,k))||reply.intent_id!==intent.intent_id||typeof reply.allow!=='boolean'||
        !challenges.has(peer)||reply.challenge!==challenges.get(peer))return false
      if((reply.allow&&intent.operation==='listen')!==!!lease||lease?.aborted)return false
      // Linearization point. Never await between checking the challenge and taking it.
      remove()
      if(!reply.allow){finish();return true}
      // Browser login revocation still cancels a grant. HTTP completion is not revocation.
      peer.signal?.addEventListener('abort',finish,{once:true,signal:active})
      if(lease)lease.addEventListener('abort',finish,{once:true,signal:active})
      answer.resolve({intent_id:intent.intent_id,signal:active,guard:current,finish})
      return lease?{done:done.promise,finish}:true
    }}
    requests.set(id,entry);active.addEventListener('abort',finish,{once:true})
    return answer.promise
  }
  return {confirm,status,peek:(id,peer)=>requests.get(id)?.peek(peer)??null,
    decide:(id,peer,reply,lease)=>requests.get(id)?.decide(peer,reply,lease)??false}
}

export function ownerReceipts({Remote,TypertRemoteService},lifetime){
  const ns='blackboardV2Owner',queue=receiptQueue(lifetime)
  function browser(ctx,method){
    const call=ctx.invocation
    if(lifetime.aborted||call?.service!==ns||call.request?.namespace!==ns||call.request.method!==method||
       call.signal?.aborted!==false||!nativeBrowser(ctx,call.peer))return null
    return call.peer
  }
  class Owner extends TypertRemoteService{
    constructor(ctx){
      super(ctx,ns)
      for(const name of ['peek','decide','hold']){
        const mark=name==='hold'?Remote({mode:'stream'}):Remote
        mark(Owner.prototype[name],{kind:'method',name,static:false,private:false,addInitializer:init=>init.call(this)})
      }
    }
    async peek(sessionId){
      const peer=browser(this.ctx,'peek')
      return peer?queue.peek(sessionId,peer):{state:'unavailable'}
    }
    async decide(sessionId,reply){
      const peer=browser(this.ctx,'decide')
      return !!peer&&queue.decide(sessionId,peer,reply)===true
    }
    async *hold(sessionId,reply,signal){
      const peer=browser(this.ctx,'hold')
      if(!peer||signal!==this.ctx.invocation.signal)return
      const lease=queue.decide(sessionId,peer,reply,AbortSignal.any([signal,peer.signal,lifetime]))
      if(!lease)return
      try{yield {state:'listening'};await lease.done}finally{lease.finish()}
    }
  }
  return Object.freeze({service:Owner,confirm:queue.confirm,status:queue.status})
}
