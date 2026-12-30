window.__ModuleLoader__.load({
  id: 'dsh-plugin-blackboard-owner-check',
  factory(require) {
    const {createElement:h,useState,useRef,useEffect} = require('react')
    const id = 'dsh-plugin-blackboard-owner-check'
    const labels = {
      zh:{title:'黑板身份验收（仅隔离环境）', name:'身份名', fp:'完整公开指纹', run:'执行', busy:'处理中…',
        help:'只填公开指纹，确认或固定前请独立核验。停用本地身份不等于服务端撤销。', failure:'未完成：',
        error:'调用失败，请核对权限及状态，不要自动重试。', confirm:'确认对当前会话执行以下操作？', action:'操作'},
      en:{title:'Blackboard identity check (isolated only)',name:'Identity',fp:'Full public fingerprint',run:'Run',busy:'Working…',
        help:'Public fingerprints only. Verify independently before confirming or pinning. Local disable does not revoke on the server.', failure:'Failed: ',
        error:'Request failed. Check permissions and state before retrying.',confirm:'Apply this operation to this session?',action:'Action'},
    }
    return {inject:['slots','locale','connection'],apply(ctx) {
      ctx.effect(()=>ctx.locale.register(id,labels))
      const t=ctx.locale.bind(id)
      function Panel({sessionId}) {
        const [op,setOp]=useState('status'), [name,setName]=useState(''), [fp,setFp]=useState('')
        const [output,setOutput]=useState(''), [busy,setBusy]=useState(false), active=useRef(null)
        useEffect(()=>()=>active.current?.abort(),[])
        const withName=['register','pin','unpin'].includes(op), withFp=!['status','register'].includes(op)
        const valid=(!withName || /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(name)) && (!withFp || /^[\w-]{43}$/.test(fp))
        async function submit() {
          if (!valid || active.current) return
          const operation=[op,withName && name,withFp && fp].filter(Boolean).join(' ')
          if (op!=='status' && !window.confirm(`${t('confirm')}\n${sessionId}\n${operation}`)) return
          const controller=active.current=new AbortController()
          setBusy(true); setOutput('')
          try {
            const r=await ctx.connection.rpc.call('/api','blackboardIdentity/manage',{args:{sessionId,operation}},controller.signal)
            if (!controller.signal.aborted) setOutput(r?.ok && typeof r.value?.text==='string' ?
              (r.value.kind==='success' ? '' : t('failure')) + r.value.text : t('error'))
          } catch { if (!controller.signal.aborted) setOutput(t('error')) }
          finally { active.current=null; if (!controller.signal.aborted) setBusy(false) }
        }
        return h('details',null,h('summary',null,t('title')),h('code',null,sessionId),
          h('p',null,t('help')),
          h('div',{style:{display:'flex',flexWrap:'wrap',gap:'6px'},onKeyDown:e=>e.stopPropagation()},
            h('select',{'aria-label':t('action'),value:op,disabled:busy,onChange:e=>{setOp(e.target.value);setFp('');setName('');setOutput('')}},
              ['status','register','confirm','pin','unpin','disable'].map(k=>h('option',{key:k,value:k},k))),
            withName && h('input',{placeholder:t('name'),'aria-label':t('name'),value:name,maxLength:64,disabled:busy,onChange:e=>setName(e.target.value)}),
            withFp && h('input',{placeholder:t('fp'),'aria-label':t('fp'),value:fp,disabled:busy,onChange:e=>setFp(e.target.value)}),
            h('button',{type:'button',disabled:!valid||busy,onClick:submit},t(busy?'busy':'run'))),
          h('output',{style:{overflowWrap:'anywhere'},'aria-live':'polite'},output))
      }
      function Dock({sessionId,session}) {
        return sessionId && session.openState==='open' && !session.subagent && !session.removed ? h(Panel,{key:sessionId,sessionId}) : null
      }
      ctx.slots.inject('conversation.input.dock',()=>ctx.slots.register({name:'conversation.input.dock',id,order:75},Dock))
    }}
  },
})
