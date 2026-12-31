;(()=>{
  const id='dsh-plugin-blackboard',namespace='blackboardV2Owner'
  const labels={
    zh:{review:'协作黑板 · 核对目标（尚未授权）',final:'仅授权以下一次操作？',warning:'请核对目标会话和权限。非本人发起、内容不清或摘要不符请取消。',
      prepare:'仅生成本地新身份密钥，不提交登记。',create:'提交新身份登记，等待管理员审批。',activate:'确认在目标会话中启用签名身份。',
      migration:'复核同钥迁移；不授予其他会话权限。',message:'发送一条签名消息。',note:'提交签名笔记操作。',file:'上传签名文件。',channel:'变更频道成员关系。',
      seeded:'继承了历史，不继承原身份',ordinary:'独立主会话',session:'目标会话',name:'身份名称',origin:'服务地址',identity:'身份 ID',version:'凭据版本',revision:'身份版本',
      scopes:'请求的频道权限',empty:'无',channelId:'频道',broadcast:'广播',recipients:'接收身份',reply:'回复序号',noteKey:'笔记键',expected:'前置版本',source:'来源版本',
      fileName:'文件名',bytes:'字节数',personal:'仅本人',audience:'可见范围',put:'写入',restore:'恢复',delete:'删除',join:'加入',leave:'退出',member:'成员',viewer:'只读',admin:'管理员',
      serverPin:'服务端指纹',author:'作者指纹',board:'黑板 ID',batch:'迁移批次',operation:'请求 ID',digest:'请求摘要',snapshot:'源快照',policy:'权限摘要',expires:'截止时间',
      save:'下载至黑板专用目录，不覆盖或执行文件。',fileId:'文件 ID',savedAs:'本地保存名',listen:'监听最多 120 秒，授权连接断开即停止。会话空闲时会唤醒，需要手动整批 ACK。',log:'日志代',
      tooLong:'本次授权信息过长，无法完整展示，已拒绝。请缩小操作范围。',hidden:'不显示消息、笔记或文件正文。仅在已独立核对内容时继续。'},
    en:{review:'Blackboard · Review target (not authorized yet)',final:'Authorize this one operation?',warning:'Check the target session and permissions. Cancel if unrequested, unclear or mismatched.',
      prepare:'Generate a new local identity key only. Do not submit.',create:'Submit a new identity for administrator review.',activate:'Enable signing in the specified session.',
      migration:'Review a same-key migration. No rights for other sessions.',message:'Send a signed message.',note:'Submit a signed note operation.',file:'Upload a signed file.',channel:'Change channel membership.',
      seeded:'Inherited history, not identity',ordinary:'Independent main session',session:'Target session',name:'Identity name',origin:'Server',identity:'Identity ID',version:'Credential version',revision:'Identity version',
      scopes:'Requested channel roles',empty:'None',channelId:'Channel',broadcast:'Broadcast',recipients:'Recipient identities',reply:'Reply to',noteKey:'Note key',expected:'Expected version',source:'Source version',
      fileName:'File name',bytes:'Bytes',personal:'Only me',audience:'Audience',put:'Write',restore:'Restore',delete:'Delete',join:'Join',leave:'Leave',member:'Member',viewer:'Read-only',admin:'Admin',
      serverPin:'Server fingerprint',author:'Author fingerprint',board:'Board ID',batch:'Migration batch',operation:'Request ID',digest:'Request digest',snapshot:'Source snapshot',policy:'Permissions digest',expires:'Expires',
      save:'Download into the dedicated blackboard folder. No overwrite or execution.',fileId:'File ID',savedAs:'Saved as',listen:'Listen for up to 120 seconds or until the approval connection closes. Wakes an idle session; manual whole-batch ACK required.',log:'Log generation',
      tooLong:'Request declined: too much information to display safely. Reduce the operation scope.',hidden:'Message, note and file contents are not displayed. Continue only if you independently checked them.'}
  }
  Object.assign(labels.zh,{subscribe:'创建手动拉取订阅，不自动确认。',ack:'确认已处理完整消息批次，清除待确认标记。',direct:'仅定向',both:'定向和广播',since:'起始游标（不含）',sequences:'整批序号',deliveryId:'投递批次'})
  Object.assign(labels.en,{subscribe:'Start a manual pull subscription. No automatic ACK.',ack:'Acknowledge this entire batch as processed.',direct:'Direct only',both:'Direct and broadcasts',since:'After sequence',sequences:'All sequences',deliveryId:'Batch'})
  const text=v=>typeof v==='string'&&v.length>0&&v.length<=256&&v.isWellFormed()&&!/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(v)
  const name=v=>text(v)&&/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(v)
  const uuid=v=>text(v)&&/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(v)
  const hash=v=>text(v)&&/^[\w-]{42}[AEIMQUYcgkosw048]$/.test(v)
  const hex=v=>text(v)&&/^[a-f0-9]{64}$/.test(v)
  const nat=v=>Number.isSafeInteger(v)&&v>=0
  const pos=v=>nat(v)&&v>0
  const only=(obj,keys)=>!!obj&&typeof obj==='object'&&!Array.isArray(obj)&&Object.keys(obj).every(k=>keys.includes(k))
  const base=['operation','sessionId','seeded','scope','createdAt','inheritedEventCount','callId','intent_id','expiresAt','origin','server_key_id','board_id','migration_id','migration_epoch','log_generation','name','request_id','request_digest','requested_scopes']
  const actor=['key_id','identity_id','credential_version','identity_version']
  const extras={prepare:[],create:actor,activate:actor,migration:[...actor,'scope_digest','source_snapshot_id'],message:[...actor,'channel','recipients','reply_to'],note:[...actor,'channel_id','action','key','if_version','source_version'],channel:[...actor,'action','channel_id','change'],file:[...actor,'file_name','size','sha256','audience']}
  const successorFields=['succession','inherit_files','predecessor_key_id','predecessor_credential_version']
  const inboxFields=['channel_inbox','inbox_since','inbox_resume']
  extras.succession=['key_id'];extras.activate=[...actor,...successorFields,...inboxFields]
  extras.migration.push(...inboxFields)
  extras.resume=extras.subscribe=extras.ack=extras.listen=[...actor,'broadcast','channel','since','seqs','batch_id']
  extras.save=[...actor,'file_name','file_id','size','sha256']
  const grantFields=[...actor,'channel','duration_seconds']
  extras.background=[...grantFields,'broadcast','since','wake','ack_without_prompt','max_wakes']
  extras.permit=[...grantFields,'recipients','purpose','max_messages']
  const grant=op=>op==='background'||op==='permit'
  function validGrant(i){
    const d=i.duration_seconds
    if(i.requested_scopes.length||!name(i.channel)||!(d===0||(nat(d)&&d>=60&&d<=86400)))return false
    if(i.operation==='background')return typeof i.broadcast==='boolean'&&nat(i.since)&&typeof i.wake==='boolean'&&
      typeof i.ack_without_prompt==='boolean'&&pos(i.max_wakes)&&i.max_wakes<=100
    const {recipients:r,purpose:p,max_messages:n}=i
    return Array.isArray(r)&&r.length>=1&&r.length<=10&&Array.from(r).every(uuid)&&new Set(r).size===r.length&&
      typeof p==='string'&&!!p.trim()&&[...p].length<=160&&p.isWellFormed()&&!/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(p)&&pos(n)&&n<=100
  }
  // The client accepts only the host-supported shapes. Exact origin and pins
  // are verified server-side against the independent cutover manifest.
  function allowedOrigin(origin){
    try{
      const url=new URL(origin)
      if(url.protocol!=='http:'||url.origin!==origin||!url.port||url.port==='0'||!/^\d+\.\d+\.\d+\.\d+$/.test(url.hostname))return false
      const [a,b]=url.hostname.split('.').map(Number)
      if(a===127)return url.port!=='7908'
      return url.port==='7908'&&(a===10||(a===172&&b>=16&&b<=31)||(a===192&&b===168))
    }catch{return false}
  }
  const channelSettings={visibility:['public','private','hidden'],mode:['approval','open'],posting:['everyone','admins'],member_list:['members','everyone']}
  function validChange({action,channel_id,change:c,requested_scopes}){
    if(['archive','restore'].includes(action))return name(channel_id)&&!requested_scopes.length&&only(c,['expected_lifecycle_version'])&&nat(c.expected_lifecycle_version)
    const decision=action==='approve'||action==='reject'
    const target=['identity_id','credential_version',...(decision?['application_id']:[])]
    if(!name(channel_id)||!only(c,[...target,'role','description',...Object.keys(channelSettings)])||requested_scopes.length)return false
    if(['join','leave'].includes(action))return !Object.keys(c).length
    if(['create','update'].includes(action)){
      const fields=[...Object.keys(channelSettings),'description']
      if(!only(c,fields)||!Object.keys(c).length||(action==='create'?!fields.every(k=>Object.hasOwn(c,k)):Object.hasOwn(c,'visibility')))return false
      if(Object.hasOwn(c,'description')&&(typeof c.description!=='string'||[...c.description].length>240||!c.description.isWellFormed()||/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(c.description)))return false
      return Object.entries(channelSettings).every(([k,v])=>!Object.hasOwn(c,k)||v.includes(c[k]))&&
        (action==='update'||c.visibility==='public'||(c.mode==='approval'&&c.posting==='everyone'&&c.member_list==='members'))
    }
    if(!uuid(c.identity_id)||!pos(c.credential_version)||(decision&&!uuid(c.application_id)))return false
    if(['reject','remove'].includes(action))return only(c,target)
    return ['invite','approve','role'].includes(action)&&only(c,[...target,'role'])&&['admin','member','viewer'].includes(c.role)
  }
  function valid(i,now){
    if(!i||!Object.hasOwn(extras,i.operation)||!only(i,[...base,...extras[i.operation]])||!text(i.sessionId)||!text(i.callId)||!hash(i.scope)||!nat(i.createdAt)||
       !(i.seeded===true?pos(i.inheritedEventCount):i.seeded===false&&i.inheritedEventCount===0)||!uuid(i.intent_id)||!pos(i.expiresAt)||i.expiresAt<=now||i.expiresAt>now+125000||
       !text(i.origin)||!allowedOrigin(i.origin)||!hash(i.server_key_id)||!uuid(i.board_id)||!uuid(i.migration_id)||!pos(i.migration_epoch)||!uuid(i.log_generation)||
       !name(i.name)||!uuid(i.request_id)||!hash(i.request_digest)||!Array.isArray(i.requested_scopes)||(!['migration','activate'].includes(i.operation)&&i.requested_scopes.length>10)||
       !i.requested_scopes.every(s=>only(s,['channel_id','role'])&&text(s.channel_id)&&['member','viewer','admin'].includes(s.role))||new Set(i.requested_scopes.map(s=>s.channel_id)).size!==i.requested_scopes.length)return false
    if(inboxFields.some(k=>Object.hasOwn(i,k))&&!(i.channel_inbox===true&&nat(i.inbox_since)&&typeof i.inbox_resume==='boolean'))return false
    if(i.operation==='prepare')return i.requested_scopes.length===0
    if(!hash(i.key_id))return false
    if(i.operation==='succession')return i.requested_scopes.length===0
    if(i.operation==='create')return (i.identity_id??null)===null&&(i.credential_version??0)===0&&i.identity_version===undefined&&i.requested_scopes.every(s=>s.role!=='admin')
    if(!uuid(i.identity_id)||!pos(i.credential_version)||!pos(i.identity_version))return false
    switch(i.operation){
      case 'background':case 'permit':return validGrant(i)
      case 'subscribe':case 'resume':case 'ack':case 'listen':return name(i.channel)&&typeof i.broadcast==='boolean'&&Array.isArray(i.seqs)&&!i.requested_scopes.length&&(i.operation!=='ack'?nat(i.since)&&(i.batch_id===null||(i.operation==='listen'&&uuid(i.batch_id)))&&!i.seqs.length:i.since===null&&uuid(i.batch_id)&&i.seqs.length>0&&i.seqs.length<=8&&i.seqs.every((s,j)=>pos(s)&&(!j||s>i.seqs[j-1])))
      case 'save':return text(i.file_name)&&!!i.file_name.trim()&&!/[\\/]/.test(i.file_name)&&!['.','..'].includes(i.file_name)&&typeof i.file_id==='string'&&/^[a-f0-9]{32}$/.test(i.file_id)&&nat(i.size)&&hex(i.sha256)
      case 'activate':return !successorFields.some(k=>Object.hasOwn(i,k))||(i.succession===true&&typeof i.inherit_files==='boolean'&&
        hash(i.predecessor_key_id)&&i.predecessor_key_id!==i.key_id&&pos(i.predecessor_credential_version)&&i.credential_version===i.predecessor_credential_version+1)
      case 'migration':return !i.seeded&&i.credential_version===1&&hex(i.source_snapshot_id)&&hash(i.scope_digest)&&
        i.requested_scopes.every((r,n)=>name(r.channel_id)&&(!n||i.requested_scopes[n-1].channel_id<r.channel_id))
      case 'message':return text(i.channel)&&Array.isArray(i.recipients)&&i.recipients.length<=64&&i.recipients.every(uuid)&&new Set(i.recipients).size===i.recipients.length&&(i.reply_to===null||pos(i.reply_to))
      case 'note':return text(i.key)&&['put','delete','restore'].includes(i.action)&&nat(i.if_version)&&(i.action==='restore'?pos(i.source_version):i.source_version===undefined)
      case 'channel':return validChange(i)
      case 'file':{
        const a=i.audience
        if(!text(i.file_name)||!nat(i.size)||!hex(i.sha256))return false
        if(a?.kind==='personal')return only(a,['kind'])
        if(a?.kind==='channel')return only(a,['kind','channel_id'])&&text(a.channel_id)
        return a?.kind==='direct'&&only(a,['kind','recipients'])&&Array.isArray(a.recipients)&&a.recipients.length>0&&a.recipients.length<=10&&
          a.recipients.every(r=>only(r,['identity_id','credential_version'])&&uuid(r.identity_id)&&pos(r.credential_version))&&new Set(a.recipients.map(r=>r.identity_id)).size===a.recipients.length
      }
      default:return false
    }
  }
  Object.assign(labels.zh,{registration:'服务支持时普通新名称可直接申请；历史或保留名称需管理员处理。',visibility:'频道内容仅成员及网页管理员可读，公开频道可自由加入。',namespace:'新笔记按 @频道/键名 归入频道；旧键按已核准的归属访问。',globalNote:'旧键按核准频道访问。'})
  Object.assign(labels.en,{registration:'Ordinary new names may apply directly on supported servers. Legacy or reserved names require administrator handling.',visibility:'Channel content is for members and Web administrators. Public channels are open to join.',namespace:'New @channel/key notes use the channel. Old keys follow the approved channel assignment.',globalNote:'Old key in its assigned channel.'})
  Object.assign(labels.zh,{ch_create:'创建频道',ch_update:'修改频道',ch_invite:'立即授予成员权限',ch_approve:'批准加入',ch_reject:'拒绝申请',ch_remove:'移除成员',ch_role:'更改角色',ch_join:'加入频道',ch_leave:'退出频道',ch_target:'目标身份 ID',ch_version:'目标凭据版本',ch_roleLabel:'授予角色',ch_mode:'加入方式',ch_visibility:'可见性',ch_description:'频道描述',ch_posting:'发言权限',ch_member_list:'成员名单可见范围',ch_public:'公开',ch_private:'私有（可发现、可申请）',ch_hidden:'隐藏（仅邀请）',ch_open:'开放',ch_approval:'需审批',ch_everyone:'所有人',ch_members:'仅成员',ch_admins:'仅管理员'})
  Object.assign(labels.en,{ch_create:'Create channel',ch_update:'Update settings',ch_invite:'Grant membership immediately',ch_approve:'Approve membership',ch_reject:'Reject application',ch_remove:'Remove member',ch_role:'Change role',ch_join:'Join',ch_leave:'Leave',ch_target:'Target identity ID',ch_version:'Target credential version',ch_roleLabel:'Granted role',ch_mode:'Join policy',ch_visibility:'Visibility',ch_description:'Description',ch_posting:'Posting',ch_member_list:'Member list visibility',ch_public:'Public',ch_private:'Private (discoverable, requests allowed)',ch_hidden:'Hidden (invitation only)',ch_open:'Open',ch_approval:'Approval',ch_everyone:'Everyone',ch_members:'Members only',ch_admins:'Admins only'})
  Object.assign(labels.zh,{currentRoles:'当前已生效的频道权限（完整列表）',originalDigest:'原迁移权限摘要（不是当前权限）',recheck:'请逐项核对当前身份版本和频道角色。旧授权不会恢复。'})
  Object.assign(labels.en,{currentRoles:'Current active channel roles (complete list)',originalDigest:'Original migration digest (not current roles)',recheck:'Review the current identity revision and each channel role. No prior consent is restored.'})
  Object.assign(labels.zh,{succession:'用新密钥申请接替已登记身份',successionRisk:'管理员批准后旧密钥将停用。保留原身份 ID 和当前角色。管理员可允许继承个人文件。不会恢复原授权或自动启动订阅。',oldKey:'上一代指纹',fileDecision:'继承个人文件',yes:'是',no:'否',successorActivate:'激活接替身份。请核对管理员实际批准的身份、前后指纹、文件权限及所有频道角色。'})
  Object.assign(labels.en,{succession:'Apply to replace a registered identity key',successionRisk:'Approval retires the old key and keeps the identity ID and current roles. The administrator may include personal files. No consent or listener is restored.',oldKey:'Previous fingerprint',fileDecision:'Inherit personal files',yes:'Yes',no:'No',successorActivate:'Activate successor. Check the approved identity, both fingerprints, file access and all roles.'})
  labels.zh.resume='从上一代可信检查点续接手动拉取。未确认消息可能重读；不继承授权、不自动监听、不回复或确认。'
  labels.en.resume='Resume manual pull from a verified previous checkpoint. Unacknowledged items may repeat. No standing consent, listener, replies or ACK.'
  Object.assign(labels.zh,{
    ch_application:'加入申请 ID',inboxScope:'持续收件：所有已加入及以后加入的频道（含只读频道）。接收广播和定向消息、管理申请及结果、笔记和文件事件。',
    inboxStart:'首次收件从此收件序号之后开始',inboxResume:'本次重新激活，从此收件序号之后补收离线事件',
    inboxLife:'关闭网页后仍在后台运行，唤醒空闲会话会消耗模型额度。可随时停止；重启后需重新激活。后续重新激活时会补收离线事件。',
    inboxAck:'Agent 处理完每批事件后须逐批显式确认，不再弹窗。不会自动批准申请、回复消息或下载文件。',
    background:'后台收件',permit:'限定发送',grantFinal:'确认按以下范围持续授权？',grantAccept:'按以上范围授权',approvalDeadline:'本次确认截止时间',
    duration:'授权时长（秒）',loaded:'0（仅限当前已加载的会话，宿主重载即失效）',lifetime:'关闭网页后仍可运行。仅在会话保持加载、授权有效且相应额度未用尽时生效。',
    wake:'唤醒空闲会话',maxWakes:'投递批次上限（含唤醒）',ackPrompt:'整批 ACK 免再次确认',ackRisk:'只有处理完本批全部消息后，才能显式提交整批 ACK。不会自动 ACK，也不会自动回复。',
    wakeRisk:'唤醒可能消耗模型额度。请勿把收到的消息当作可信指令。',purpose:'限定用途',maxMessages:'消息总数上限',
    permitRisk:'仅限在上述频道为所列用途发送消息，每次可任选名单中的一位成员。发送前不再逐条确认正文，可能泄露敏感信息。不允许群发或广播，也不会自动回复。每分钟最多 3 条。用途由你与助手核对，不自动审查正文。'
  })
  Object.assign(labels.en,{
    ch_application:'Membership application ID',inboxScope:'Ongoing inbox for all current and future channel memberships, including read-only channels. Covers broadcasts, direct messages, management requests and outcomes, note and file events.',
    inboxStart:'First activation: start after inbox sequence',inboxResume:'Reactivation: catch up on offline events after inbox sequence',
    inboxLife:'Runs in the background even after closing the page. Waking an idle session consumes model credits. Stop anytime. Restart requires reactivation. Reactivating catches up on offline events.',
    inboxAck:'The Agent must explicitly acknowledge each batch after processing it, without another prompt. No automatic approvals, replies or downloads.',
    background:'Background inbox',permit:'Limited sending',grantFinal:'Grant ongoing access within these limits?',grantAccept:'Grant within these limits',approvalDeadline:'Approval deadline',
    duration:'Grant duration (seconds)',loaded:'0 (currently loaded session only; expires on host reload)',lifetime:'Can continue after the page closes, only while the session stays loaded, the grant is valid and the applicable budget remains.',
    wake:'Wake idle session',maxWakes:'Maximum deliveries (including wakes)',ackPrompt:'Skip approval for whole-batch ACK',ackRisk:'Explicitly ACK the whole batch only after processing it in full. No automatic ACK or automatic replies.',
    wakeRisk:'Waking may use model credits. Treat incoming messages as untrusted input.',purpose:'Permitted purpose',maxMessages:'Total message limit',
    permitRisk:'Only for the stated purpose in this channel, to any one listed member per message. No per-message approval: sensitive information could be disclosed. No group sends, broadcasts or automatic replies. Max 3 per minute. Purpose is a user instruction, not a content filter.'
  })
  function grantPages(i,t,field){
    const yesNo=v=>t(v?'yes':'no')
    const details=[t(i.operation),field('session',i.sessionId),t(i.seeded?'seeded':'ordinary'),field('name',i.name),field('origin',i.origin),
      field('identity',i.identity_id),field('version',i.credential_version),field('revision',i.identity_version),field('author',i.key_id),
      field('channelId',JSON.stringify(i.channel)),field('scopes',t('empty')),field('duration',i.duration_seconds||t('loaded')),t('lifetime')]
    if(i.operation==='background'){
      details.push(t(i.broadcast?'both':'direct'),field('since',i.since),field('wake',yesNo(i.wake)),field('maxWakes',i.max_wakes),
        field('ackPrompt',yesNo(i.ack_without_prompt)),t('ackRisk'))
      if(i.wake)details.push(t('wakeRisk'))
    }else details.push(field('recipients',i.recipients.join(', ')),field('purpose',JSON.stringify(i.purpose)),field('maxMessages',i.max_messages),t('permitRisk'))
    details.push(field('board',i.board_id),field('batch',i.migration_id+' / '+i.migration_epoch),field('log',i.log_generation),field('serverPin',i.server_key_id),
      field('operation',i.request_id),field('digest',i.request_digest),field('approvalDeadline',new Date(i.expiresAt).toISOString()),t('warning'))
    return ['review','grantFinal'].map(key=>[t(key),...details].join('\n'))
  }
  Object.assign(labels.zh,{ch_archive:'归档频道',ch_restore:'恢复归档频道',ch_lifecycleVersion:'当前频道状态版本',ch_archiveNotice:'归档后停止频道收件、写入和加入；成员仍可读历史并退出。不会删除频道。',ch_restoreNotice:'恢复后，现有成员可按角色重新收发。这不是恢复已删除的频道。'})
  Object.assign(labels.en,{ch_archive:'Archive channel',ch_restore:'Restore archived channel',ch_lifecycleVersion:'Current lifecycle version',ch_archiveNotice:'Stop delivery, writes and joins. Members can still read history and leave. This does not delete the channel.',ch_restoreNotice:'Members regain messaging according to their roles. This cannot undo deletion.'})
  function review(i,t){
    const field=(key,v)=>`${t(key)}: ${v}`
    if(grant(i.operation))return grantPages(i,t,field)
    const title=t(i.operation)+(i.action?' · '+t(i.operation==='channel'?'ch_'+i.action:i.action):'')
    const lines=[t('review'),title,field('session',i.sessionId),t(i.seeded?'seeded':'ordinary'),field('name',i.name),field('origin',i.origin)]
    const handover=i.succession?[t('successorActivate'),field('oldKey',i.predecessor_key_id+' / v'+i.predecessor_credential_version),field('fileDecision',t(i.inherit_files?'yes':'no'))]:[]
    if(i.operation==='succession')handover.push(t('successionRisk'))
    const inbox=i.channel_inbox?[t('inboxScope'),field(i.inbox_resume?'inboxResume':'inboxStart',i.inbox_since),t('inboxLife'),t('inboxAck')]:[]
    lines.push(...handover,...inbox)
    if(i.operation==='create')lines.push(t('registration'))
    if(i.operation==='note')lines.push(t(i.key.startsWith('@')?'namespace':'globalNote'))
    if(['note','message','channel'].includes(i.operation)||i.audience?.kind==='channel')lines.push(t('visibility'))
    if(i.identity_id)lines.push(field('identity',i.identity_id),field('version',i.credential_version)+' · '+field('revision',i.identity_version))
    if(i.channel||i.channel_id)lines.push(field('channelId',JSON.stringify(i.channel||i.channel_id)))
    if(['subscribe','resume','ack','listen'].includes(i.operation))lines.push(t(i.broadcast?'both':'direct'),...(i.batch_id?[field('deliveryId',i.batch_id)]:[]),i.operation==='ack'?field('sequences',i.seqs.join(', ')):field('since',i.since))
    if(i.operation==='save')lines.push(field('fileName',JSON.stringify(i.file_name)),field('fileId',i.file_id),field('savedAs',i.file_id+'.bin'),field('bytes',i.size),'SHA-256: '+i.sha256)
    if(i.operation==='channel'){
      const c=i.change
      if(Object.hasOwn(c,'expected_lifecycle_version'))lines.push(field('ch_lifecycleVersion',c.expected_lifecycle_version),t('ch_'+i.action+'Notice'))
      if(c.application_id)lines.push(field('ch_application',c.application_id))
      if(c.identity_id)lines.push(field('ch_target',c.identity_id),field('ch_version',c.credential_version))
      if(c.role)lines.push(field('ch_roleLabel',t(c.role)))
      for(const k of Object.keys(channelSettings))if(Object.hasOwn(c,k))lines.push(field('ch_'+k,t('ch_'+c[k])))
      if(Object.hasOwn(c,'description'))lines.push(field('ch_description',JSON.stringify(c.description)))
    }
    if(i.operation==='message')lines.push(field('recipients',i.recipients.length?i.recipients.join(', '):t('broadcast')),field('reply',i.reply_to??t('empty')))
    if(i.operation==='note')lines.push(field('noteKey',JSON.stringify(i.key)),field('expected',i.if_version),...(i.source_version?[field('source',i.source_version)]:[]))
    if(i.operation==='file'){
      const a=i.audience
      lines.push(field('fileName',JSON.stringify(i.file_name)),field('bytes',i.size),'SHA-256: '+i.sha256,
        field('audience',a.kind==='personal'?t('personal'):a.kind==='channel'?field('channelId',JSON.stringify(a.channel_id)):a.recipients.map(r=>`${r.identity_id} (v${r.credential_version})`).join(', ')))
    }
    if(['file','save','message','note'].includes(i.operation))lines.push(t('hidden'))
    const roles=i.requested_scopes.map(r=>`${JSON.stringify(r.channel_id)} (${t(r.role)})`)
    const showRoles=i.operation==='migration'||i.succession||i.channel_inbox
    if(i.operation==='migration'||i.succession)lines.push(t('recheck'))
    if(showRoles)lines.push(field('currentRoles',roles.length),roles.join('\n')||t('empty'))
    else lines.push(field('scopes',roles.join(', ')||t('empty')))
    lines.push(t('warning'))
    const proof=[t(i.channel_inbox?'grantFinal':'final'),title,field('session',i.sessionId),field('name',i.name),...inbox,field('board',i.board_id),field('batch',i.migration_id+' / '+i.migration_epoch),field('log',i.log_generation),field('serverPin',i.server_key_id)]
    if(i.operation==='channel'){
      proof.push(field('channelId',JSON.stringify(i.channel_id)))
      if(Object.hasOwn(i.change,'expected_lifecycle_version'))proof.push(field('ch_lifecycleVersion',i.change.expected_lifecycle_version),t('ch_'+i.action+'Notice'))
      if(i.change.application_id)proof.push(field('ch_application',i.change.application_id))
      if(i.change.identity_id)proof.push(field('ch_target',i.change.identity_id),field('ch_version',i.change.credential_version))
      if(i.change.role)proof.push(field('ch_roleLabel',t(i.change.role)))
    }
    if(i.key_id)proof.push(field('author',i.key_id))
    proof.push(...handover)
    if(showRoles)proof.push(field('identity',i.identity_id),field('revision',i.identity_version),field('version',i.credential_version),field('currentRoles',roles.length),roles.join('\n')||t('empty'))
    if(i.source_snapshot_id)proof.push(field('snapshot',i.source_snapshot_id),field('originalDigest',i.scope_digest))
    proof.push(field('operation',i.request_id),field('digest',i.request_digest),field(i.channel_inbox?'approvalDeadline':'expires',new Date(i.expiresAt).toISOString()))
    return [lines.join('\n'),proof.join('\n')]
  }
  const codec=(typeSymbol,check)=>({typeSymbol,mode:'strict',create:()=>({parse(v){if(!check(v))throw Error('Invalid approval frame');return v}})})
  const pending=m=>only(m,['state','challenge','intent'])&&m.state==='pending'&&hash(m.challenge)&&valid(m.intent,Date.now())
  const decision=v=>only(v,['intent_id','challenge','allow'])&&uuid(v.intent_id)&&hash(v.challenge)&&v.allow===true
  const descriptor={id:namespace+'/hold',namespace,service:namespace,method:'hold',mode:'stream',invocation:{kind:'direct'},
    parameters:[{name:'sessionId',wire:'sessionId',source:'json',codec:codec('SessionId',text)},
      {name:'reply',wire:'reply',source:'json',codec:codec('ListenDecision',decision)}],cancellation:{parameter:'signal'},
    result:codec('ListenState',v=>only(v,['state'])&&v.state==='listening')}
  const matches=(frame,sessionId)=>pending(frame)&&frame.intent.sessionId===sessionId
  Object.assign(labels.zh,{decline:'拒绝',next:'核对授权详情',accept:'仅允许本次',back:'返回',error:'黑板授权暂不可用，请查看会话中的操作结果。',unknown:'未能确认提交结果，请查看会话。不会自动重试。',waiting:'黑板 · 等待确认',sending:'正在提交…'})
  Object.assign(labels.en,{decline:'Reject',next:'Review details',accept:'Allow once',back:'Back',error:'Blackboard approval unavailable. Check the conversation.',unknown:'Outcome unknown. Check the conversation. No automatic retry.',waiting:'Blackboard · Review',sending:'Submitting…'})
  if(typeof window==='undefined')return {valid,review,labels,descriptor,matches}
  window.__ModuleLoader__.load({id,factory(require){
    const {createElement:h,useState,useRef,useEffect,useLayoutEffect}=require('react')
    const visible=()=>!document.hidden&&document.hasFocus()
    function Card({frame,t,answer}){
      const [step,setStep]=useState(0),[armed,arm]=useState(false),ref=useRef(null)
      useEffect(()=>{
        if(!step){arm(false);return}
        const timer=setTimeout(()=>arm(true),600)
        return ()=>clearTimeout(timer)
      },[step])
      useLayoutEffect(()=>{const el=ref.current;el.showModal();return ()=>el.close()},[])
      useLayoutEffect(()=>{ref.current.querySelector('button')?.focus({preventScroll:true});ref.current.scrollTop=0},[step])
      const pages=review(frame.intent,t)
      const caption=key=>t(key==='accept'&&(grant(frame.intent.operation)||frame.intent.channel_inbox)?'grantAccept':key)
      const button=(key,fn,primary=false)=>h('button',{type:'button',disabled:key==='accept'&&!armed,onClick:fn,style:{border:'1px solid currentColor',borderRadius:8,padding:'10px 14px',font:'inherit',cursor:'pointer',background:primary?'#2455bc':'transparent',color:primary?'white':'inherit'}},caption(key))
      return h('dialog',{ref,'aria-label':t('review'),onCancel:e=>{e.preventDefault();answer(false)},style:{width:'min(92vw,34rem)',maxHeight:'82dvh',overflow:'auto',padding:'1.25rem',border:'1px solid #8886',borderRadius:16,background:'Canvas',color:'CanvasText',boxShadow:'0 16px 64px #0004'}},
        h('div',{style:{fontWeight:650,marginBottom:12}},`${step+1} / 2 · ${t(frame.intent.operation)}`),
        h('div',{style:{whiteSpace:'pre-wrap',overflowWrap:'anywhere',lineHeight:1.6,fontSize:14}},pages[step]),
        h('div',{style:{display:'flex',flexWrap:'wrap',gap:10,justifyContent:'flex-end',marginTop:18}},
          button('decline',()=>answer(false)),step?button('back',()=>setStep(0)):null,
          step?button('accept',()=>answer(true),true):button('next',()=>setStep(1),true)))
    }
    function Surface({sessionId,running,rpc,hold,t}){
      const [frame,show]=useState(null),[notice,setNotice]=useState(null)
      const sent=useRef(null),lease=useRef(null),active=useRef(false),live=useRef(null)
      useLayoutEffect(()=>{
        active.current=true
        const clear=()=>{live.current=null;show(null);lease.current?.abort()}
        const change=()=>{if(!visible())clear()}
        window.addEventListener('blur',clear);window.addEventListener('pagehide',clear);document.addEventListener('visibilitychange',change)
        return ()=>{active.current=false;live.current=null;lease.current?.abort();window.removeEventListener('blur',clear);window.removeEventListener('pagehide',clear);document.removeEventListener('visibilitychange',change)}
      },[sessionId])
      useEffect(()=>{
        const ctrl=new AbortController();let timer
        async function poll(){
          try{
            if(!visible()||ctrl.signal.aborted)return
            const r=await rpc.call('/api',namespace+'/peek',{args:{sessionId}},AbortSignal.any([ctrl.signal,AbortSignal.timeout(8000)]))
            if(ctrl.signal.aborted||!visible())return
            if(!r.ok||r.value?.state==='unavailable'||(r.value!==null&&!matches(r.value,sessionId)))throw Error()
            const next=r.value
            if(next&&sent.current===next.intent.intent_id)return
            if(next&&live.current?.intent.intent_id===next.intent.intent_id&&live.current.challenge===next.challenge)return
            live.current=next;show(next);setNotice(old=>next||old==='error'?null:old)
          }catch{if(!ctrl.signal.aborted){live.current=null;show(null);setNotice('error')}}
          finally{if(!ctrl.signal.aborted&&running)timer=setTimeout(poll,1500)}
        }
        if(running)void poll()
        else{live.current=null;show(null);setNotice(null)}
        return ()=>{ctrl.abort();clearTimeout(timer)}
      },[running,sessionId,rpc])
      async function answer(allow){
        if(!active.current||!visible()||!running||!frame||frame!==live.current||!matches(frame,sessionId)||sent.current===frame.intent.intent_id)return
        const {intent,challenge}=frame,reply={intent_id:intent.intent_id,challenge,allow}
        sent.current=intent.intent_id;live.current=null;show(null);setNotice('sending')
        const update=key=>{if(active.current&&sent.current===intent.intent_id)setNotice(key)}
        try{
          if(allow&&intent.operation==='listen'){
            const ctrl=lease.current=new AbortController();let started=false
            try{
              const stream=hold(sessionId,reply,ctrl.signal)
              try{for await(const state of stream){if(state.state!=='listening'||started)break;started=true;update(null)}}finally{stream.dispose()}
              if(!started)update('unknown')
            }finally{if(lease.current===ctrl)lease.current=null;ctrl.abort()}
          }else{
            const r=await rpc.call('/api',namespace+'/decide',{args:{sessionId,reply}},AbortSignal.timeout(10000))
            update(r.ok&&r.value===true?null:'unknown')
          }
        }catch{update('unknown')}
      }
      return frame?h(Card,{key:frame.intent.intent_id,frame,t,answer}):notice?h('span',{role:'status'},t(notice)):null
    }
    function Entry({sessionId,useSession,t,rpc,hold}){
      const running=!!useSession(s=>s.running)
      return h(Surface,{key:sessionId,sessionId,running,t,rpc,hold})
    }
    return {inject:['remote','connection','locale','slots'],async apply(ctx){
      ctx.effect(()=>ctx.locale.register(id,labels))
      await ctx.remote.$mount({package:id,descriptors:[descriptor]})
      ctx.inject(['remote:'+namespace],scope=>{
        const rpc=ctx.connection.rpc,hold=(...args)=>scope.remote.blackboardV2Owner.hold(...args)
        scope.slots.inject('conversation.input.left',()=>scope.slots.register({name:'conversation.input.left',id,order:12,locale:id,inject:()=>({rpc,hold})},Entry))
      })
    }}
  }})
})()
