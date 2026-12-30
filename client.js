// Plain Web client, no sidebar or model-callable enrollment path.
;(() => {
  const id = 'dsh-plugin-blackboard'
  const fingerprint = value => typeof value === 'string' && /^[\w-]{43}$/.test(value)
  const identity = value => typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(value)
  const pending = state => state === 'pending' || state === 'confirmation-pending'
  function approvalLink(report, local) {
    if (report?.state !== 'pending' || report.serverResponseVerified !== true || !fingerprint(local?.serverKeyId) ||
        report.serverKeyId !== local.serverKeyId || report.origin !== local.origin || !fingerprint(report.keyId)) return null
    try {
      const url = new URL(local.origin)
      if (url.origin !== local.origin || url.protocol !== 'http:' || !url.port || url.port === '0' ||
          !/^\d+\.\d+\.\d+\.\d+$/.test(url.hostname) || ['0.0.0.0','255.255.255.255'].includes(url.hostname)) return null
      const href = url.origin + '/#/admin'
      return href === report.approvalUrl ? href : null
    } catch { return null }
  }
  function failure(result) {
    const code = result?.ok ? result.value?.code : result?.error?.code
    if (code === 'OWNER_REQUIRED' || code === 'remote-access/denied') return 'denied'
    if (code === 'INELIGIBLE') return 'ineligible'
    if (['gateway/invocation-unavailable','gateway/method-unavailable','gateway/definition-unavailable'].includes(code)) return 'unsigned'
    const text=result?.value?.text || ''
    if (/WRITE_OUTCOME_UNKNOWN/.test(text)) return 'uncertain'
    if (/RESPONSE_UNVERIFIED|pin changed/.test(text)) return 'unverified'
    if (/fingerprint|identity differs|binding changed/.test(text)) return 'mismatch'
    if (/expired|timed out/.test(text)) return 'timeout'
    if (/already running/.test(text)) return 'conflictingJob'
    return 'error'
  }
  // A wait belongs to one open panel. Never persist its handle or restart it on focus.
  function startJob(call, onResult, onStop, now=()=>performance.now()) {
    const ctrl = new AbortController(), end=now()+120000
    let timer, deadline, waitId, stopped=false
    function stop(reason='stopped') {
      if (stopped) return
      stopped=true
      clearTimeout(timer);clearTimeout(deadline);ctrl.abort()
      if (waitId) void Promise.resolve().then(()=>call('cancel '+waitId,AbortSignal.timeout(5000))).catch(()=>{})
      if (reason) onStop(reason)
    }
    async function run(operation) {
      if (stopped) return
      if (now()>=end) return stop('timeout')
      try {
        const r=await call(operation,ctrl.signal)
        if (stopped) return
        if (!r?.ok || r.value?.kind!=='success') return stop(failure(r))
        const report=r.value.report
        if (report?.waitId) {
          if (!pending(report.state) || !fingerprint(report.waitId) || !Number.isFinite(report.waitMs) ||
              (waitId && report.waitId!==waitId)) return stop('error')
          waitId=report.waitId
          const {waitId: ignored,waitMs,...visible}=report
          onResult(visible,false)
          const remaining=Math.min(waitMs,end-now())
          if (remaining<=3100) return stop('timeout')
          timer=setTimeout(()=>{ if (document.hidden) stop(); else void run('continue '+waitId) },3100)
        } else {
          stopped=true;clearTimeout(deadline)
          onResult(report,true)
        }
      } catch { if (!stopped) stop('error') }
    }
    deadline=setTimeout(()=>stop('timeout'),120000)
    return {run,stop}
  }
  const labels={
    zh:{title:'黑板身份', status:'查看本地状态', doctor:'只读诊断', onboard:'一键注册', resume:'续接审批',
      register:'手动登记',confirm:'手动确认',pin:'固定对方指纹',unpin:'移除对方指纹',disable:'停用本地身份',more:'更多操作',
      session:'当前会话',origin:'黑板地址',name:'身份名',peer:'对方身份名',fp:'完整公开指纹',server:'服务端指纹',
      run:'执行',copy:'复制指纹',copied:'指纹已复制',copyFailed:'无法自动复制，请选中上方完整指纹手动复制。',
      help:'仅填写公开信息。身份名以字母或数字开头，最多 64 位，另可包含点、下划线和连字符。',
      secure:'请通过独立渠道核对完整指纹。停用本地身份不会撤销服务端登记。',
      auto:'管理员独立批准后，将在本会话复核并确认身份。最多等待 120 秒。',
      switchHint:'打开审批链接、隐藏页面、收起面板或切换会话都会停止等待。返回原会话后先诊断，再点「续接审批」。',
      stopped:'等待已停止，不会自动继续。申请可能已送达，请先诊断，再续接。',timeout:'等待超时。请核对状态，勿重复申请；返回原会话后可续接。',
      stop:'停止等待',busy:'处理中…',approve:'停止等待并打开审批页 ↗',open:'打开审批页 ↗',
      unsigned:'未启用签名或身份服务不可用。请联系所有者核对配置；现有匿名订阅不变。',
      denied:'仅已登录的实例所有者可管理身份。',ineligible:'该会话未配置签名或不是可用的独立主会话。',
      unverified:'响应验签失败或服务端指纹已变更。请独立核对地址和公钥，勿降级。',mismatch:'名称、指纹或会话绑定不匹配。请重新核对本地状态。',
      uncertain:'申请结果未知。请先诊断并与管理员核对，禁止自动重报。',error:'连接中断或操作未完成。请检查权限与本地状态，再决定是否续接。',
      unconfigured:'本会话尚未登记',disabled:'本地身份已停用',unsupported:'服务暂不支持自动接入，请联系管理员。',
      absent:'服务端无登记记录。请核对申请是否已被清理或拒绝，不要重复申请。',conflict:'身份名或密钥冲突，请联系管理员。',revoked:'身份已撤销，请联系管理员换钥。',
      pending:'待管理员审批',active:'服务端已批准',ready:'已复核，本地身份已启用',
      'confirmation-pending':'审批通过，正在复核当前会话…','manual-confirmation-required':'旧身份需要所有者手动核对指纹并确认。',
      'local-active':'本地已启用，远端状态请点「只读诊断」','local-pending':'本地已生成密钥，待核实审批状态',
      noPin:'一键注册和在线诊断需要预先固定服务端公钥。请联系管理员。',done:'操作已完成',yes:'是',no:'否',
      verified:'服务响应已验签',probe:'登记查询已验签',local:'本地已批准',subscription:'当前会话订阅',empty:'尚无签名订阅',
      evidence:'只读诊断不发送业务消息。请求唤醒不代表已执行或已读。',paused:'已暂停',blocked:'受阻',wake:'自动唤醒',queue:'仅入队',
      cursor:'游标',ack:'待确认',lastAck:'上次确认',last:'最近投递',none:'无记录',limited:'已限流',running:'运行中入队',
      prompt:'确认以下操作？',invalid:'请检查身份名或 43 位公开指纹。',cap:'能力',signed_messages:'消息签名',signed_notes:'笔记签名',registration_status:'登记查询',signed_requests:'请求签名',signed_responses:'响应签名'},
    en:{title:'Blackboard identity',status:'Local status',doctor:'Diagnostics',onboard:'Enroll',resume:'Resume approval',register:'Manual registration',confirm:'Confirm locally',pin:'Pin peer',unpin:'Unpin peer',disable:'Disable locally',more:'More actions',session:'Session',origin:'Board',name:'Identity',peer:'Peer name',fp:'Full public fingerprint',server:'Server fingerprint',run:'Run',copy:'Copy fingerprint',copied:'Copied',copyFailed:'Select the full fingerprint above and copy it manually.',help:'Public values only. Names start with a letter or number, up to 64 characters including dots, underscores and hyphens.',secure:'Check fingerprints independently. Disabling locally does not revoke server approval.',auto:'After independent admin approval, verify and confirm locally in this session. Wait up to 120 seconds.',switchHint:'Opening approval, hiding this page, closing the panel or switching sessions stops waiting. Check diagnostics and resume in this session.',stopped:'Stopped. The request may have reached the server. Check diagnostics before resuming.',timeout:'Timed out. Check status and resume, do not resubmit.',stop:'Stop waiting',busy:'Working…',approve:'Stop and open approval ↗',open:'Open approval ↗',unsigned:'Signing is off or the identity service is unavailable. Anonymous subscriptions are unchanged.',denied:'Only the authenticated owner can manage identities.',ineligible:'Session not selected or not an eligible main session.',unverified:'Response verification failed or the pin changed. Recheck the origin and key independently.',mismatch:'Check the session, name and fingerprint.',uncertain:'Unknown result. Check with the administrator before retrying.',error:'Disconnected or incomplete. Check permissions and local status.',unconfigured:'Not enrolled',disabled:'Disabled locally',unsupported:'Automatic enrollment is unsupported.',absent:'Registration missing. Reconcile before resubmitting.',conflict:'Name or key conflict. Contact the administrator.',revoked:'Revoked. Request key rotation.',pending:'Pending approval',active:'Approved by server',ready:'Verified and enabled locally','confirmation-pending':'Approved; rechecking this session…','manual-confirmation-required':'Legacy identity requires manual confirmation.','local-active':'Locally enabled. Verify online in Diagnostics.','local-pending':'Local key exists. Check approval status.',noPin:'Automatic enrollment and diagnostics require a pinned server key.',done:'Done',yes:'Yes',no:'No',verified:'Server response verified',probe:'Registration probe verified',local:'Approved locally',subscription:'Session subscriptions',empty:'No signed subscriptions',evidence:'No test message was sent. A wake request does not prove delivery or reading.',paused:'Paused',blocked:'Blocked',wake:'Auto-wake',queue:'Queue only',cursor:'Cursor',ack:'Awaiting ACK',lastAck:'Last ACK',last:'Last delivery',none:'No record',limited:'Rate limited',running:'Queued while running',prompt:'Confirm this action?',invalid:'Check the name or 43-character public fingerprint.',cap:'Capabilities',signed_messages:'Signed messages',signed_notes:'Signed notes',registration_status:'Registration status',signed_requests:'Signed requests',signed_responses:'Signed responses'},
  }
  Object.assign(labels.zh,{recheck:'请重新查看本地状态或运行诊断。',record:'本地身份已保存，远端状态待核实',
    conflictingJob:'本会话已有操作正在进行，请稍后诊断。',noAccess:'未启用签名或无法访问身份服务，请核对所有者权限和会话配置。'})
  Object.assign(labels.en,{recheck:'Check local status or diagnostics again.',record:'Local identity saved. Check remote status.',
    conflictingJob:'Another operation is running. Check diagnostics later.',noAccess:'Signing is off or unavailable. Check owner access and session configuration.'})
  function localSnapshot(local,data) {
    if(!local)return null
    const {identity,keyId}=data??local
    return {identity,keyId,origin:local.origin,serverKeyId:local.serverKeyId,state:keyId?'record':'recheck'}
  }
  if (typeof window==='undefined') return {approvalLink,startJob,labels,failure,localSnapshot}
  window.__ModuleLoader__.load({id,factory(require){
    const {createElement:h,useRef,useState,useEffect}=require('react')
    return {inject:['slots','locale','connection'],apply(ctx){
      ctx.effect(()=>ctx.locale.register(id,labels))
      const t=ctx.locale.bind(id)
      const row={display:'flex',flexWrap:'wrap',alignItems:'center',gap:8}
      const style={font:'inherit',color:'inherit',background:'var(--dsw-alias-bg-layer-1)',border:'1px solid var(--dsw-alias-border-l2)',borderRadius:6,padding:'5px 9px',maxWidth:'100%',minWidth:0}
      function Panel({sessionId}) {
        const [local,setLocal]=useState(null),[report,setReport]=useState(null),[note,setNote]=useState('')
        const [action,setAction]=useState('onboard'),[name,setName]=useState(''),[fp,setFp]=useState('')
        const [busy,setBusy]=useState(false),[copied,setCopied]=useState(''),active=useRef(null)
        const call=(operation,signal)=>ctx.connection.rpc.call('/api','blackboardIdentity/manage',{args:{sessionId,operation}},signal)
        function stop(reason='stopped'){active.current?.stop(reason)}
        useEffect(()=>{
          const leave=()=>stop(), hide=()=>{if(document.hidden)leave()}
          window.addEventListener('pagehide',leave);document.addEventListener('visibilitychange',hide)
          return ()=>{window.removeEventListener('pagehide',leave);document.removeEventListener('visibilitychange',hide);stop(null)}
        },[])
        const button=(label,fn,disabled=false)=>h('button',{type:'button',style,disabled,onClick:fn},t(label))
        const info=report??local, link=approvalLink(report,local)
        const yes=v=>t(v?'yes':'no')
        const withPeer=['pin','unpin'].includes(action), withName=withPeer||['onboard','register'].includes(action)
        const withFp=withPeer||['confirm','disable'].includes(action)
        const valid=(!withName||identity(name))&&(!withFp||fingerprint(fp))
        function submit(op,args=[]) {
          if (active.current || document.hidden) return
          if (!['status','doctor'].includes(op) && !window.confirm([t('prompt'),t(op),sessionId,local?.origin,...args,
              t(['onboard','resume'].includes(op)?'auto':'secure')].join('\n'))) return
          const automatic=['onboard','resume'].includes(op)
          setBusy(op);setNote('');setCopied('');setReport(null)
          setLocal(prev=>op==='status'?null:localSnapshot(prev))
          const job=startJob(call,(data,done)=>{
            if (active.current!==job)return
            if(data){
              if(op==='status')setLocal(data)
              else {setLocal(prev=>localSnapshot(prev,data));setReport(data)}
            } else setNote('done')
            if(done){active.current=null;setBusy(false)}
          },reason=>{
            if(active.current!==job)return
            active.current=null;setBusy(false);setReport(null)
            if (['denied','ineligible','unsigned'].includes(reason)) setLocal(null)
            setNote(!automatic && ['stopped','timeout'].includes(reason)?'recheck':reason)
          })
          active.current=job
          void job.run([op,...args].join(' '))
        }
        const copy=async value=>{try{await navigator.clipboard.writeText(value);setCopied('copied')}catch{setCopied('copyFailed')}}
        const keyRow=(k,value)=>fingerprint(value)&&h('div',{style:row},h('span',null,t(k)),h('code',{translate:'no',style:{minWidth:0,userSelect:'all',overflowWrap:'anywhere'}},value),
          h('button',{type:'button',style,'aria-label':t('copy')+' · '+t(k),onClick:()=>copy(value)},t('copy')))
        const input=(label,value,change)=>h('input',{style,placeholder:t(label),'aria-label':t(label),disabled:busy,value,autoComplete:'off',onChange:e=>change(e.target.value.trim())})
        const canResume=fingerprint(info?.keyId)&&!['disabled','revoked','conflict','absent'].includes(info?.state)&&!info.identityReady
        return h('details',{style:{fontSize:13,overflowWrap:'anywhere'},onToggle:e=>{
          if(e.currentTarget.open)submit('status');else stop()
        }},h('summary',{style:{cursor:'pointer',padding:'3px 0'}},t('title')),
        h('div',{style:{...style,display:'grid',gap:8,maxHeight:'44vh',overflow:'auto'},onKeyDown:e=>e.stopPropagation()},
          h('small',null,t('session')+' · '+sessionId),
          local && h('div',null,t('origin')+' · '+local.origin),
          h('strong',{'aria-live':'polite'},info && (info.identity?info.identity+' · ':'')+t(info.identityReady?'ready':info.state)),
          keyRow('fp',info?.keyId),keyRow('server',local?.serverKeyId),
          copied&&h('span',{role:'status'},t(copied)),
          !busy&&local&&!local.serverKeyId&&h('span',null,t('noPin')),
          link&&h('div',null,h('a',{href:link,target:'_blank',rel:'noopener noreferrer',onClick:()=>stop()},t(busy?'approve':'open')),h('p',null,t('switchHint'))),
          h('div',{style:row},button('status',()=>submit('status'),busy),button('doctor',()=>submit('doctor'),busy||!local?.serverKeyId),
            canResume&&button('resume',()=>submit('resume',[info.keyId]),busy||!local?.serverKeyId),
            busy&&h('span',{role:'status'},t('busy')),['onboard','resume'].includes(busy)&&button('stop',()=>stop())),
          local&&h('div',{style:row},h('select',{'aria-label':t('more'),style,disabled:busy,value:action,onChange:e=>{setAction(e.target.value);setName('');setFp('')}},
            ['onboard','register','confirm','pin','unpin','disable'].map(k=>h('option',{key:k,value:k},t(k)))),
            withName&&input(withPeer?'peer':'name',name,setName),withFp&&input('fp',fp,setFp),
            button(action,()=>submit(action,[...(withName?[name]:[]),...(withFp?[fp]:[])]),busy||!valid||(action==='onboard'&&!local.serverKeyId))),
          local&&h('small',null,action==='onboard'?t('auto')+' '+t('help'):t('secure')),
          local&&!valid&&(name||fp)&&h('span',null,t('invalid')),
          note&&h('strong',{role:'status'},t(note==='error'&&!local?'noAccess':note)),
          report?.capabilities&&h('div',null,t('cap')+' · '+Object.keys(report.capabilities).filter(k=>Object.hasOwn(labels.zh,k)).map(k=>t(k)+': '+yes(report.capabilities[k])).join(' · ')),
          report?.subscriptions&&h('section',null,
            h('div',null,`${t('verified')}: ${yes(report.serverResponseVerified)} · ${t('probe')}: ${yes(report.authorProbeVerified)} · ${t('local')}: ${yes(report.localApproved)}`),
            h('strong',null,t('subscription')),!report.subscriptions.length&&h('div',null,t('empty')),
            report.subscriptions.map(s=>h('p',{key:s.id},[s.id,t(s.blocked||s.error?'blocked':s.paused?'paused':s.mode),t('cursor')+': '+s.next,
              t('last')+': '+t(s.lastDelivery||'none'),t('ack')+': '+(s.awaitingAck.join(', ')||'—'),t('lastAck')+': '+(s.acknowledgedThrough??'—')].join(' · '))),
            h('small',null,t('evidence')))))
      }
      function Dock({sessionId,session}) {
        return sessionId && session.openState==='open' && !session.subagent && !session.removed ? h(Panel,{key:sessionId,sessionId}) : null
      }
      ctx.slots.inject('conversation.input.dock',()=>ctx.slots.register({name:'conversation.input.dock',id:id+'.identity',order:75},Dock))
    }}
  }})
})()
