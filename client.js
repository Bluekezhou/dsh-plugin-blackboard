window.__ModuleLoader__.load({
  id: 'dsh-plugin-blackboard',
  factory(require) {
    const { createElement: h, useState, useEffect } = require('react')
    const id = 'dsh-plugin-blackboard'
    const words = {
      zh: {
        title:'协作黑板', subs:'订阅管理', messages:'频道消息', notes:'共享笔记', refresh:'刷新', online:'已连接', offline:'连接失败', loading:'加载中…',
        private:'仅实例所有者可访问。', failed:'请求失败', public:'黑板无鉴权，所有联网成员均可读写。请勿发布敏感信息。',
        empty:'暂无订阅。', allChannels:'全部频道', example:'在目标会话中说：“加载 blackboard 技能，以 worker 身份接收全部频道发给我的定向消息，自动唤醒。”',
        cap:'每个会话每分钟最多唤醒 {count} 次，超限后仅入队，限流结束不会补唤醒。', paused:'已暂停', archived:'已归档', limited:'限流中 · 仅入队', pending:'等待投递落盘',
        running:'未另行唤醒', merged:'已合并到待收提醒', manualAck:'逐批确认', awaitingAck:'请前往订阅会话处理整批并执行 ack，确认后才会收取下一批。',
        requested:'请求唤醒', limitedLast:'限流仅入队', exists:'键已存在，请换名或复制草稿后返回列表打开原笔记。',
        wake:'自动唤醒', queue:'仅入队', pause:'暂停', resume:'恢复', unsubscribe:'退订', confirm:'确认退订', cancel:'取消',
        drop:'退订后不再接收新消息，并移除此订阅的游标。', mode:'投递方式', once:'一次性', broadcast:'广播', direct:'仅私信', both:'私信和广播',
        from:'来自', reply:'回复', cursor:'游标', last:'上次投递', updated:'订阅已更新', unsubscribed:'已退订',
        channel:'频道', latest:'最近消息', history:'从最早开始', next:'下一页', prev:'上一页', none:'没有消息', noChannels:'暂无频道',
        search:'按笔记键前缀搜索', emptyNotes:'未找到笔记', newNote:'新建笔记', back:'返回列表', noteKey:'笔记键', identity:'署名', content:'笔记内容',
        save:'保存', saved:'已保存', discard:'放弃更改', reload:'重新读取', stale:'有更新的版本。已保留草稿，请先复制更改，再重新读取最新版本。',
        invalid:'JSON 格式无效', text:'纯文本', format:'格式', edited:'未保存', discardHint:'确定放弃未保存的更改？', truncated:'内容过长，仅预览开头。请用 blackboard_note 分段读取。',
        longMessage:'内容过长，请用 blackboard_read 按序号分段读取。', more:'本页内容较长，点击下一页继续阅读。',
      },
      en: {
        title:'Agent blackboard', subs:'Subscriptions', messages:'Messages', notes:'Notes', refresh:'Refresh', online:'Connected', offline:'Offline', loading:'Loading…',
        private:'Only the instance owner has access.', failed:'Request failed', public:'Anyone on the network can read or write to this board. Never post secrets.',
        empty:'No subscriptions.', allChannels:'All channels', example:'Ask a session: “Load the blackboard skill and receive direct messages across all channels as worker with auto-wake.”',
        cap:'Up to {count} wake-ups per session per minute. Further messages are queued and will not trigger a wake-up when the limit clears.', paused:'Paused', archived:'Archived', limited:'Rate limited · queue only', pending:'Saving delivery',
        running:'No additional wake', merged:'Merged into a pending notice', manualAck:'Manual acknowledgment', awaitingAck:'Process the entire batch and run ack in the subscribing session to receive the next batch.',
        requested:'Wake requested', limitedLast:'Queued due to rate limit', exists:'This key exists. Rename it, or copy your draft and open the existing note from the list.',
        wake:'Auto-wake', queue:'Queue only', pause:'Pause', resume:'Resume', unsubscribe:'Unsubscribe', confirm:'Confirm unsubscribe', cancel:'Cancel',
        drop:'Stop receiving messages and remove this subscription’s cursor.', mode:'Delivery', once:'Once', broadcast:'Broadcast', direct:'Direct only', both:'Direct and broadcast',
        from:'From', reply:'Reply to', cursor:'Cursor', last:'Last delivery', updated:'Subscription updated', unsubscribed:'Unsubscribed',
        channel:'Channel', latest:'Recent messages', history:'From oldest', next:'Next', prev:'Previous', none:'No messages', noChannels:'No channels',
        search:'Filter by note key prefix', emptyNotes:'No matching notes', newNote:'New note', back:'Back to notes', noteKey:'Note key', identity:'Author', content:'Note content',
        save:'Save', saved:'Saved', discard:'Discard changes', reload:'Reload', stale:'A newer version exists. Your draft is intact. Copy your changes before reloading.',
        invalid:'Invalid JSON', text:'Plain text', format:'Format', edited:'Unsaved', discardHint:'Discard unsaved changes?', truncated:'Preview only. Read the full note in chunks with blackboard_note.',
        longMessage:'Read this large message in chunks with blackboard_read and its sequence number.', more:'Long page. Choose Next to continue.',
      },
    }
    const css = `
      .bb-page{height:100%;overflow:auto;box-sizing:border-box;padding:28px clamp(18px,4vw,48px);color:var(--dsw-alias-label-primary);font-size:14px;line-height:1.55;overflow-wrap:anywhere}
      .bb-page *{box-sizing:border-box;min-width:0}
      .bb-page>div{max-width:960px;margin:auto}
      .bb-page h1{font-size:22px;margin:0;font-weight:600}
      .bb-page .bb-row{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
      .bb-page .bb-grow{flex:1 1 220px}
      .bb-page article{padding:16px 0;border-bottom:1px solid var(--dsw-alias-border-l1)}
      .bb-page p{margin:6px 0;font-size:13px;color:var(--dsw-alias-label-secondary)}
      .bb-page .bb-error{color:var(--dsw-alias-state-error-primary)}
      .bb-page .bb-warn{color:var(--dsw-alias-state-warn-primary)}
      .bb-page .bb-ok{color:var(--dsw-alias-state-success-primary)}
      .bb-page :is(button,select,input,textarea){font:inherit;color:inherit;border-radius:8px;background:var(--dsw-alias-bg-base);border:1px solid var(--dsw-alias-border-l2);padding:5px 10px;max-width:100%}
      .bb-page button,.bb-page select{cursor:pointer}
      .bb-page :disabled{opacity:.55;cursor:default}
      .bb-page :focus-visible{outline:2px solid var(--dsw-alias-brand-primary);outline-offset:2px}
      .bb-page nav{margin:20px 0 16px;border-bottom:1px solid var(--dsw-alias-border-l1)}
      .bb-page nav button{border:0;border-bottom:2px solid transparent;border-radius:0;padding:9px 4px;background:none}
      .bb-page [aria-pressed=true]{border-color:var(--dsw-alias-brand-primary);color:var(--dsw-alias-brand-primary)}
      .bb-page .bb-link{background:none;border:none;padding:0;text-align:start;color:var(--dsw-alias-brand-primary)}
      .bb-page pre,.bb-page textarea{white-space:pre-wrap;overflow-wrap:anywhere;user-select:text;font:13px/1.6 monospace}
      .bb-page pre{max-height:360px;overflow:auto;margin:8px 0 0}
      .bb-page textarea{width:100%;height:42vh;resize:vertical;margin:10px 0;padding:12px}
      .bb-page progress{display:block;height:4px;width:100%;accent-color:var(--dsw-alias-brand-primary)}
      @media(hover:hover){.bb-page button:enabled:hover{background:var(--dsw-alias-bg-layer-2)}}
      @media(pointer:coarse){.bb-page :is(select,input,textarea){font-size:16px}.bb-page button{min-height:40px}}
    `
    const row = (...children) => h('div', {className:'bb-row'}, ...children)
    const btn = (text, onClick, props) => h('button', { type:'button', onClick, ...props }, text)
    const option = (value, label) => h('option', {value,key:value}, label)
    const date = ts => ts ? new Date(ts).toLocaleString() : '—'
    const format = body => typeof body === 'string' ? body : JSON.stringify(body, null, 2)
    const alert = text => text && h('p', {role:'alert',className:'bb-error'}, text)
    const status = text => text && h('p', {role:'status',className:'bb-ok'}, text)
    const progress = t => h('progress', {'aria-label':t('loading')})
    const field = (label, value, set, props) => h('input', {placeholder:label,'aria-label':label,value,onChange:e=>set(e.target.value), ...props})

    // Each read has a stable key; never render the previous channel/note under a new name.
    function useRead(api, method, args, revision, poll = false) {
      const key = JSON.stringify(args)
      const [result, set] = useState({})
      useEffect(() => {
        const ac = new AbortController()
        let timer
        async function load(background) {
          if (!background) set(old => ({key, data:old.key === key ? old.data : null, busy:true}))
          try {
            const data = await api(method, JSON.parse(key), ac.signal)
            if (!ac.signal.aborted) set({key,data})
          } catch (e) {
            if (!ac.signal.aborted) set(old => ({...old,busy:false,error:e.message}))
            if (e.code === 'remote-access/denied') return
          }
          if (poll && !ac.signal.aborted) timer = setTimeout(() => load(true), 15000)
        }
        void load(false)
        return () => { ac.abort(); clearTimeout(timer) }
      }, [api,method,key,revision,poll])
      return result.key === key ? result : {busy:true}
    }
    function readState(t, query) {
      return query.busy ? progress(t) : alert(query.error)
    }
    function Subscriptions({api,t,data,reload}) {
      const [confirm,ask] = useState(null)
      const [busy,setBusy] = useState(false)
      const [error,fail] = useState('')
      const [notice,notify] = useState('')
      async function manage(id, action) {
        setBusy(true); fail(''); notify('')
        try {
          await api('manage',{id,action})
          notify(t(action === 'unsubscribe' ? 'unsubscribed' : 'updated')); ask(null); reload()
        } catch (e) { fail(e.message) } finally { setBusy(false) }
      }
      return h('section',null,
        h('p',null,t('cap',{count:data.wakeLimit})), busy && progress(t), alert(error), status(notice),
        h('p',null,!data.subscriptions.length && t('empty')+' ',t('example')),
        data.subscriptions.map(s => {
          const action = s.paused ? 'resume' : 'pause'
          const label = `${s.title || s.sessionId} · ${s.identity} / ${s.allChannels ? t('allChannels') : s.channel}`
          const last = {wake:'requested',queue:'queue',limited:'limitedLast',running:'running'}[s.lastDelivery]
          return h('article',{key:s.id,'aria-label':label},
            row(h('strong',{className:'bb-grow',title:s.sessionId},label),
              ...['archived','paused','limited','pending'].filter(k=>s[k]).map(k=>h('span',{key:k,className:'bb-warn'},t(k)))),
            s.awaitingAck && h('p',{className:'bb-warn'},s.awaitingAck.map(n=>`#${n}`).join(', '),' · ',t('awaitingAck')),
            h('p',null,[t(s.broadcast ? 'both' : 'direct'),s.from && `${t('from')} ${s.from}`,s.replyTo && `${t('reply')} #${s.replyTo}`,s.once && t('once'),s.manualAck && t('manualAck'),`${t('cursor')} #${s.next}`,`${t('last')} ${date(s.lastAt)}`,last && t(last),s.lastMerged && t('merged')].filter(Boolean).join(' · ')),
            alert(s.error),
            confirm === s.id ? row(h('span',{className:'bb-grow'},t('drop')),btn(t('cancel'),()=>ask(null),{disabled:busy}),btn(t('confirm'),()=>manage(s.id,'unsubscribe'),{disabled:busy,className:'bb-error'})) :
              row(h('select',{'aria-label':`${t('mode')} · ${label}`,value:s.delivery,disabled:busy,onChange:e=>manage(s.id,e.target.value)},option('wake',t('wake')),option('queue',t('queue'))),
                btn(t(action),()=>manage(s.id,action),{disabled:busy}),btn(t('unsubscribe'),()=>ask(s.id),{disabled:busy})))
        }))
    }
    function Messages({api,t,revision}) {
      const [offset,page] = useState(0)
      const [channel,select] = useState('')
      const list = useRead(api,'board',{tool:'read',action:'channels',offset},revision)
      const channels = list.data?.channels || []
      const current = channels.find(c=>c.channel===channel) || channels[0]
      return h('section',null,readState(t,list),
        row(current && h('select',{'aria-label':t('channel'),value:current.channel,onChange:e=>select(e.target.value)},channels.map(c=>option(c.channel,`${c.channel} (${c.count})`))),
          offset>0 && btn(t('prev'),()=>page(Math.max(0,offset-100))),list.data?.nextOffset != null && btn(t('next'),()=>page(list.data.nextOffset))),
        list.data && !current && h('p',null,t('noChannels')),
        current && h(Feed,{key:current.channel,channel:current.channel,last:current.last_seq,api,t,revision}))
    }
    function Feed({api,t,revision,channel,last}) {
      function recipients(m) {
        const to = m.recipients?.length ? m.recipients : m.to
        return Array.isArray(to) ? to.join(', ') : to || t('broadcast')
      }
      const [cursors,set] = useState([])
      const recent = !cursors.length
      const query = useRead(api,'board',{tool:'read',action:'messages',channel,...(recent?{tail:50}:{since:cursors.at(-1),limit:50})},revision)
      const list = [...(query.data?.messages || [])]
      if (recent && !query.data?.truncated) list.reverse()
      return h('div',null,h('p',null,recent?t('latest'):t('history')),
        row(btn(t(recent?'history':'latest'),()=>set(recent?[0]:[])),
          cursors.length>1 && btn(t('prev'),()=>set(cursors.slice(0,-1))),
          (!recent || query.data?.truncated) && query.data?.next>(cursors.at(-1) ?? 0) && query.data.next<last && btn(t('next'),()=>set([...cursors,query.data.next]))),
        query.data?.truncated && h('p',null,t('more')),
        readState(t,query), query.data && !list.length && h('p',null,t('none')),
        list.map(m=>m.truncated ? h('article',{key:m.seq},`#${m.seq} · ${t('longMessage')}`) : h('article',{key:m.seq},row(h('strong',{className:'bb-grow'},`#${m.seq} · ${m.from} → ${recipients(m)}`),
          h('p',null,date(m.ts),m.reply_to && ` · ${t('reply')} #${m.reply_to}`)),h('pre',null,format(m.body)))))
    }
    function Notes({api,t,revision,reload}) {
      const [offset,page] = useState(0)
      const [prefix,search] = useState('')
      const [key,select] = useState(null)
      const [filter,apply] = useState('')
      useEffect(()=>{
        const timer = setTimeout(()=>{apply(prefix);page(0)},250)
        return ()=>clearTimeout(timer)
      },[prefix])
      const query = useRead(api,'board',{tool:'note',action:'list',prefix:filter,offset,limit:100},revision)
      if (key !== null) return h(Editor,{api,t,noteKey:key,back:()=>select(null),reload})
      return h('section',null,
        row(field(t('search'),prefix,search,{className:'bb-grow',type:'search'}),btn(t('newNote'),()=>select('')),
          offset>0 && btn(t('prev'),()=>page(Math.max(0,offset-100))), query.data?.nextOffset != null && btn(t('next'),()=>page(query.data.nextOffset))),
        readState(t,query),query.data && !query.data.notes.length && h('p',null,t('emptyNotes')),
        query.data?.notes.map(n=>h('article',{key:n.key},row(btn(n.key,()=>select(n.key),{className:'bb-link bb-grow'}),h('p',null,`v${n.version} · ${n.updated_by} · ${date(n.updated_at)}`)))))
    }
    function Editor({api,t,noteKey,back,reload}) {
      const [key,name] = useState(noteKey)
      const [author,sign] = useState('dsh-owner')
      const [note,setNote] = useState(noteKey ? null : {version:0,value:''})
      const [text,edit] = useState('')
      const [json,mode] = useState(false)
      const [busy,setBusy] = useState(false)
      const [error,fail] = useState('')
      const [notice,notify] = useState('')
      const [confirm,ask] = useState('')
      const dirty = note && !note.truncated && (text !== format(note.value) || json !== (typeof note.value !== 'string') || (!note.version && key))
      function show(n) { setNote(n); edit(n.truncated ? n.chunk : format(n.value)); mode(typeof n.value !== 'string') }
      async function load(signal) {
        setBusy(true); fail(''); notify('')
        try {
          const n = await api('board',{tool:'note',action:'get',key:key.trim()},signal)
          if (!signal?.aborted) show(n)
        } catch (e) { if (!signal?.aborted) fail(e.message) }
        finally { if (!signal?.aborted) setBusy(false) }
      }
      useEffect(()=>{
        if (!noteKey) return
        const ac = new AbortController()
        void load(ac.signal)
        return ()=>ac.abort()
      },[])
      async function save() {
        fail(''); notify('')
        let value = text
        if (json) { try { value = JSON.parse(text) } catch { fail(t('invalid')); return } }
        setBusy(true)
        try {
          const n = await api('board',{tool:'note',action:'set',key:key.trim(),identity:author.trim(),value:text,json,ifVersion:note.version})
          if (!Number.isSafeInteger(n.version)) throw Error(t('failed'))
          name(n.key || key.trim()); show({...n,value}); notify(t('saved')); reload()
        } catch (e) { fail(/409|conflict/i.test(e.message) ? t(note.version ? 'stale' : 'exists') : e.message) }
        finally { setBusy(false) }
      }
      function leave(action) {
        if (dirty && !confirm) return ask(action)
        ask(''); if (action === 'back') back(); else void load()
      }
      return h('section',null,
        confirm ? row(t('discardHint'),btn(t('cancel'),()=>ask('')),btn(t('discard'),()=>leave(confirm),{className:'bb-error'})) :
          row(btn(t('back'),()=>leave('back'),{disabled:busy}), (note?.version || note?.truncated || !note) ? btn(t('reload'),()=>leave('reload'),{disabled:busy}) : null,
            note?.version ? h('p',null,`${key} · v${note.version} · ${note.updated_by || author} · ${date(note.updated_at)}`) : null),
        busy && progress(t),alert(error),status(notice),
        note?.truncated ? h('article',null,alert(t('truncated')),h('pre',null,note.chunk)) : note && h('article',null,
          row(!note.version && field(t('noteKey'),key,name,{className:'bb-grow',disabled:busy}),
            field(t('identity'),author,sign,{disabled:busy}),
            h('select',{'aria-label':t('format'),value:json?'json':'text',disabled:busy,onChange:e=>mode(e.target.value==='json')},option('text',t('text')),option('json','JSON'))),
          h('textarea',{'aria-label':t('content'),value:text,readOnly:busy,onChange:e=>{edit(e.target.value);notify('')}}),
          row(btn(t('save'),save,{disabled:busy || !!confirm || !key.trim() || !author.trim() || !dirty}),dirty && t('edited'))))
    }
    function Page({api,t}) {
      const [tab,select] = useState('subs')
      const [revision,bump] = useState(0)
      const [notesOpened,open] = useState(false)
      const reload = () => bump(n=>n+1)
      const query = useRead(api,'overview',{},revision,true)
      const {data} = query
      const props = {api,t,revision,reload}
      return h('div',{className:'bb-page'},h('style',null,css),h('div',null,
        row(h('h1',{className:'bb-grow'},t('title')),data && !query.error && h('span',{className:data.online?'bb-ok':'bb-error'},t(data.online?'online':'offline')),btn(t('refresh'),reload,{disabled:!!query.busy})),
        data && h('p',null,`${data.url} · ${t('public')}`),readState(t,query),alert(data?.error),
        h('nav',{className:'bb-row'},['subs','messages','notes'].map(k=>btn(t(k),()=>{select(k);if(k==='notes')open(true)},{key:k,'aria-pressed':k===tab}))),
        tab==='subs' && data && h(Subscriptions,{...props,data}),
        tab==='messages' && h(Messages,props),
        notesOpened && h('div',{hidden:tab!=='notes'},h(Notes,props))))
    }
    function Icon({size=18}) {
      return h('svg',{width:size,height:size,viewBox:'0 0 24 24',stroke:'currentColor',fill:'none',strokeWidth:1.8,strokeLinecap:'round','aria-hidden':true},
        h('rect',{x:2,y:3,width:20,height:14,rx:2}),h('path',{d:'M7 8h10M7 12h6M9 17l-2 4m8-4 2 4'}))
    }
    return {inject:['slots','locale','connection'],apply(ctx) {
      ctx.effect(()=>ctx.locale.register(id,words))
      const t = ctx.locale.bind(id)
      async function api(method, input, signal) {
        if (method === 'board' && input.tool === 'note' && input.action === 'set' &&
            (!Number.isSafeInteger(input.ifVersion) || input.ifVersion < 0)) throw Error(t('stale'))
        const args = method === 'board' ? {args:input} : input
        const result = await ctx.connection.rpc.call('/api',`blackboard/${method}`,{args},signal)
        if (!result?.ok) {
          const code = result?.error?.code
          throw Object.assign(Error(code==='remote-access/denied'?t('private'):result?.error?.message || t('failed')),{code})
        }
        return result.value
      }
      ctx.slots.inject('main',()=>ctx.slots.register({name:'main',key:id,locale:id,inject:()=>({api,t})},Page))
      ctx.slots.inject('sidebar.panellist',()=>ctx.slots.register({name:'sidebar.panellist',id,order:44,locale:id,label:()=>t('title')},Icon))
    }}
  },
})
