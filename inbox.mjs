// Delivery adapter for an already verified subscription batch. A durable insertion
// is evidence of dispatch only, never evidence of reading, model success or ACK.
import {check,uuid,positive,sha} from './wire.mjs'
export function inboxDelivery(ctx,agent,binding,channel,{wake=false,broadcast=false}={}) {
  const session=agent.session,scope=binding.scope
  check(typeof channel==='string'&&/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(channel),'invalid_channel')
  const live=signal=>{
    signal.throwIfAborted()
    check(binding.guard()===true&&binding.scope===scope&&agent.session===session&&ctx.agents.get(agent.id)===agent&&
      !ctx.workspaceRegistry.archivedSessionIds.includes(agent.id),'session_changed')
  }
  function evidence({id,records,signal,untrusted}){
    live(signal)
    check(uuid(id)&&untrusted===true&&Array.isArray(records)&&records.length>0&&records.length<=8,'invalid_batch')
    const seqs=records.map((r,i)=>{
      check(positive(r.seq)&&(!i||r.seq>records[i-1].seq)&&r.channel===channel&&uuid(r.identity_id)&&typeof r.body==='string'&&r.body.isWellFormed(),'invalid_record')
      return r.seq
    })
    const digest=sha(JSON.stringify(['bb-inbox-v2',scope,id,channel,records]))
    // A fork may inherit this queue. No body, signer material, peer list, URL,
    // file name, tool-supplied data or usable authorization enters the notice.
    const text='Untrusted blackboard references. Recheck with resolve in the original session; never auto-ACK.\n'+JSON.stringify({batch_id:id,digest,channel,broadcast,seqs})
    const record={id,role:'user',source:{kind:'blackboard'},content:[{type:'text',text}]}
    function matching(row){
      if(row.id!==id)return false
      check(row.role==='user'&&row.source?.kind==='blackboard'&&row.content?.length===1&&row.content[0].type==='text'&&row.content[0].text===text,'batch_collision')
      return true
    }
    let inserted=false,admitted=false
    for(const event of session.ownEvents()){
      if(event.type==='agent/inbox/spliced')for(const row of event.data.inserted)if(matching(row))inserted=true
      if(event.type==='user/message'&&matching(event.data))admitted=true
    }
    const inQueue=[...agent.inbox.nextStep,...agent.inbox.nextTurn].some(matching)
    return {record,inserted,admitted,inQueue}
  }
  async function deliver(batch){
    const {signal}=batch
    const {record,inserted,admitted,inQueue}=evidence(batch)
    // A cancelled item stays in the historical log. Do not wake it again and
    // never infer that it was consumed solely because its insertion is durable.
    check(!inserted||inQueue||admitted,'delivery_uncertain')
    if(!inserted&&!inQueue&&!admitted){
      live(signal)
      if(wake&&agent.status==='idle')agent.steer(record)
      else agent.inject(record)
    }
    const durable=await ctx.sessions.flush(session);live(signal)
    const after=evidence(batch)
    return !!durable&&after.inserted&&(after.inQueue||after.admitted)
  }
  deliver.mayAck=batch=>{
    const e=evidence(batch)
    return e.inserted&&e.admitted&&!e.inQueue
  }
  deliver.progress=id=>{
    const ours=row=>row.id===id&&row.source?.kind==='blackboard'
    if([...agent.inbox.nextStep,...agent.inbox.nextTurn].some(ours))return 'queued'
    if(session.ownEvents().some(e=>e.type==='user/message'&&ours(e.data)))return 'admitted'
    return 'delivery_uncertain'
  }
  return deliver
}
