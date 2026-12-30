window.__ModuleLoader__.load({
  id: 'dsh-plugin-blackboard-owner-check',
  factory(require) {
    const {createElement:h,useState,useRef,useEffect} = require('react')
    const id = 'dsh-plugin-blackboard-owner-check'
    const labels = {
      zh:{title:'黑板身份验收（仅隔离环境）', name:'身份名', fp:'完整公开指纹', run:'执行', busy:'处理中…',
        auto:'发起或续接原身份。独立管理员批准后，在本会话自动本地确认。等待最多 120 秒。',stop:'停止等待', stopped:'已停止等待，请用 doctor 核对状态。未撤回服务端申请。',
        help:'只填公开指纹，确认或固定前请独立核验。停用本地身份不等于服务端撤销。', failure:'未完成：',
        halted:'尚未接入。请先核对本地指纹、审批和服务能力，不要重复申请。旧记录需所有者手动确认。',
        error:'调用失败，请核对权限及状态，不要自动重试。', confirm:'确认对当前会话执行以下操作？', action:'操作'},
      en:{title:'Blackboard identity check (isolated only)',name:'Identity',fp:'Full public fingerprint',run:'Run',busy:'Working…',
        auto:'Start or resume this identity. After independent administrator approval, confirm locally in this session. Wait up to 120 seconds.',stop:'Stop waiting',stopped:'Waiting stopped. Check doctor. The server application was not withdrawn.',
        help:'Public fingerprints only. Verify independently before confirming or pinning. Local disable does not revoke on the server.', failure:'Failed: ',
        halted:'Not enabled. Check fingerprint, approval and capabilities. Do not resubmit. Legacy records may need manual confirmation.',
        error:'Request failed. Check permissions and state before retrying.',confirm:'Apply this operation to this session?',action:'Action'},
    }
    return {inject:['slots','locale','connection'],apply(ctx) {
      ctx.effect(()=>ctx.locale.register(id,labels))
      const t=ctx.locale.bind(id)
      function Panel({sessionId}) {
        const [op,setOp]=useState('status'), [name,setName]=useState(''), [fp,setFp]=useState('')
        const [output,setOutput]=useState(''), [busy,setBusy]=useState(false), active=useRef(null)
        const call=(operation,signal)=>ctx.connection.rpc.call('/api','blackboardIdentity/manage',{args:{sessionId,operation}},signal)
        function cancel() {
          const job=active.current
          if(!job)return
          job.abort()
          if(job.waitId) void call('cancel '+job.waitId,AbortSignal.timeout(5000)).catch(()=>{})
          active.current=null
        }
        function stop() {
          if(!active.current)return
          cancel();setBusy(false);setOutput(s=>s+'\n'+t('stopped'))
        }
        useEffect(()=>{
          const hide=()=>{if(document.hidden)stop()}
          window.addEventListener('pagehide',stop)
          document.addEventListener('visibilitychange',hide)
          return ()=>{window.removeEventListener('pagehide',stop);document.removeEventListener('visibilitychange',hide);cancel()}
        },[])
        const automatic=['onboard','resume'].includes(op)
        const withName=['onboard','register','pin','unpin'].includes(op), withFp=['resume','confirm','disable','pin','unpin'].includes(op)
        const valid=(!withName || /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(name)) && (!withFp || /^[\w-]{43}$/.test(fp))
        async function submit() {
          if (!valid || active.current) return
          let operation=[op,withName && name,withFp && fp].filter(Boolean).join(' ')
          if (!['status','doctor'].includes(op) && !window.confirm(`${t('confirm')}\n${sessionId}\n${operation}\n${automatic?t('auto'):''}`)) return
          const controller=active.current=new AbortController()
          setBusy(true); setOutput('')
          try {
            const end=performance.now()+120000
            while (!controller.signal.aborted) {
              const r=await call(operation,controller.signal)
              if (controller.signal.aborted) return
              const report=r?.value?.report
              if (!r?.ok || r.value.kind!=='success') { setOutput(t('failure')+(r?.value?.text??t('error'))); return }
              if (!report) {setOutput(r.value.text);return}
              const {waitId,waitMs,...visible}=report
              setOutput((automatic && !report.identityReady && !waitId ? t('halted')+'\n' : '')+JSON.stringify(visible,null,2))
              if (!automatic || !waitId || !['pending','confirmation-pending'].includes(report.state)) return
              controller.waitId=waitId
              const remaining=Math.min(waitMs,end-performance.now())
              if (remaining<=3100) {stop();return}
              await new Promise(resolve=>setTimeout(resolve,3100))
              if (document.hidden || performance.now()>=end) {if(active.current===controller)stop();return}
              operation='continue '+waitId
            }
          } catch { if (!controller.signal.aborted) setOutput(t('error')) }
          finally { if (active.current===controller) {active.current=null;setBusy(false)} }
        }
        return h('details',null,h('summary',null,t('title')),h('code',null,sessionId),
          h('p',null,automatic?t('auto'):t('help')),
          h('div',{style:{display:'flex',flexWrap:'wrap',gap:'6px'},onKeyDown:e=>e.stopPropagation()},
            h('select',{'aria-label':t('action'),value:op,disabled:busy,onChange:e=>{setOp(e.target.value);setFp('');setName('');setOutput('')}},
              ['status','doctor','onboard','resume','register','confirm','pin','unpin','disable'].map(k=>h('option',{key:k,value:k},k))),
            withName && h('input',{placeholder:t('name'),'aria-label':t('name'),value:name,maxLength:64,disabled:busy,onChange:e=>setName(e.target.value)}),
            withFp && h('input',{placeholder:t('fp'),'aria-label':t('fp'),value:fp,disabled:busy,onChange:e=>setFp(e.target.value)}),
            h('button',{type:'button',disabled:!valid||busy,onClick:submit},t(busy?'busy':'run')),
            busy && automatic && h('button',{type:'button',onClick:stop},t('stop'))),
          h('output',{style:{overflowWrap:'anywhere',whiteSpace:'pre-wrap'},'aria-live':'polite'},output))
      }
      function Dock({sessionId,session}) {
        return sessionId && session.openState==='open' && !session.subagent && !session.removed ? h(Panel,{key:sessionId,sessionId}) : null
      }
      ctx.slots.inject('conversation.input.dock',()=>ctx.slots.register({name:'conversation.input.dock',id,order:75},Dock))
    }}
  },
})
