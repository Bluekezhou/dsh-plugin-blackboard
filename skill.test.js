import test from 'node:test'
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { mkdtempSync, mkdirSync, readFileSync, realpathSync, rmSync, unlinkSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { pathToFileURL } from 'node:url'
import { setTimeout as delay } from 'node:timers/promises'
import Blackboard, { fallbackProvider, activateOnDemand } from './index.js'
import { AgentToolRegistry } from '@deepseek-ai/dsh-tools/pipeline'

const name = 'agent-blackboard'
const sdk = process.env.BB_TEST_SDK
const cli = process.env.BB_CLI_SKILL
const fallback = 'dsh-blackboard-fallback'

test('the bundle offers one native-only fallback and no alias', async () => {
  const provider = fallbackProvider()
  const entries = await provider.list({})
  assert.deepEqual(entries.map(c => c.name), [name])
  assert.equal(provider.name, fallback)
  assert.ok(entries[0].rank > 600)
  const skill = await provider.get(entries[0], {})
  assert.equal(skill.name, name)
  assert.equal(skill.resourceBase, undefined)
  assert.match(skill.content, /Only main sessions can subscribe/)
  assert.equal(await provider.get({locator:'blackboard'}, {}), undefined)
})

async function lab(t) {
  const resolve = createRequire(join(sdk,'package.json')).resolve
  const load = pkg => import(pathToFileURL(resolve('@deepseek-ai/'+pkg)))
  const {Context} = await load('cordis')
  const {SkillRegistry} = await load('dsh-skill')
  const {createScope,bindScopeParent} = await load('dsh-scope')
  const fs = await load('dsh-skill-filesystem')
  const tool = await load('dsh-tool-skill')
  const root = new Context()
  const base = realpathSync(tmpdir()), dir = mkdtempSync(join(base,'dsh-board-skill-'))
  t.after(async () => {
    await root.fiber.dispose()
    assert.ok(dir.startsWith(join(base,'dsh-board-skill-')) && realpathSync(dir) === dir)
    rmSync(dir,{recursive:true})
  })
  const cwd = join(dir,'project'), agentsHome = join(dir,'agents'), dshHome = join(dir,'dsh')
  for (const folder of [cwd,agentsHome,dshHome]) mkdirSync(folder)
  const file = join(agentsHome,'skills',name,'SKILL.md')
  const install = (target,text) => {
    mkdirSync(join(target,'..'),{recursive:true})
    writeFileSync(target,text)
  }
  const general = cli ? readFileSync(cli,'utf8').replaceAll('{{BASE_URL}}','http://127.0.0.1:17908') :
    `---\nname: ${name}\ndescription: shared\n---\nUse blackboard_post first.`
  await root.plugin(SkillRegistry)
  const key = {}, agent = {id:'a',session:{id:'a',header:{},requestHeader:()=>({})}}
  bindScopeParent(agent,key)
  let scope
  await root.plugin({inject:['skills'],apply(ctx){ scope=createScope(ctx,key) }})
  const mount = (ctx,watch=false) => fs.apply(ctx,{agentsHome,dshHome,watch,watchStabilityThresholdMs:20,watchPollIntervalMs:20})
  const skills = root.skills
  const view = {cwd,scope:agent}
  const winner = async options => {
    const rows=(await skills.list(options)).filter(s=>[name,'blackboard'].includes(s.name))
    assert.deepEqual(rows.map(s=>s.name),[name])
    return rows[0]
  }
  // Use the installed loader and pre-step handler; only the caller/agent shell is simulated.
  function loader(excludedSkills=[]) {
    let definition, direct
    tool.apply({skills,tools:{register:d=>{definition=d}},get:()=>undefined,
      workingDirectory:{host:()=>undefined,ensure:async()=>cwd},
      on:(event,fn)=>{ if(event==='agent/pre-step') direct ??= fn }}, {excludedSkills})
    const signal = new AbortController().signal
    return {
      invoke: (skill=name)=>definition.execute({name:skill},{signal,agent}),
      direct: async ()=>(await direct({agent,signal,messages:[{source:{kind:'user'},content:[{type:'text',text:'/'+name}]}]},
        async()=>({kind:'accept',messages:[]}))).messages,
    }
  }
  return {root,scope:scope.ctx,agent,general,mount,install,file,cwd,view,skills,winner,loader}
}

for (const order of ['filesystem first','fallback first']) test(`SDK same layer: ${order}`,{skip:!sdk}, async t=>{
  const {root,mount,install,file,general,skills,view,winner,loader}=await lab(t)
  install(file,general)
  if (order==='filesystem first') mount(root)
  const off=skills.registerProvider(fallbackProvider)
  if (order==='fallback first') mount(root)
  assert.equal((await winner(view)).source,'user-agents')
  const loaded=await loader().invoke()
  assert.match(loaded.content,/blackboard_post/)
  assert.equal(loaded.provider,'filesystem')
  await assert.rejects(loader().invoke('blackboard'),/unknown or no longer available/)
  off()
  assert.equal((await winner(view)).source,'user-agents')
})

test('SDK preset view: real CLI file appears, refreshes, disappears and reappears', {skip:!sdk || !cli,timeout:15000}, async t=>{
  const {scope,agent,mount,install,file,general,skills,view,winner,loader}=await lab(t)
  const registry = new AgentToolRegistry(), events={}
  for(const tool of ['blackboard_post','blackboard_subscribe']) registry.register({name:tool,description:tool,parameters:{type:'object'},output:{schema:{type:'object'},render:()=>[]},execute:async()=>({})})
  activateOnDemand({skills,agents:{list:()=>[agent],get:()=>agent},tools:{include(){}},on:(k,fn)=>{events[k]=fn}},registry)
  mount(scope,true)
  const waitFor = async provider => {
    for(let i=0;i<120;i++) {
      if((await winner(view)).provider===provider) return
      await delay(25)
    }
    assert.fail('No catalog refresh to '+provider)
  }
  assert.equal((await winner(view)).provider,fallback)
  assert.equal((await loader().invoke()).provider,fallback)
  install(file,general)
  await waitFor('filesystem')
  assert.equal((await winner({cwd:view.cwd})).provider,fallback)
  const load=loader(), result=await load.invoke()
  assert.match(result.content,/After subscribing, end the turn/)
  assert.equal(registry.getAll(agent).length,0)
  events['tools/result']({agent,name:'skill',arguments:{name}},{isError:false,value:result})
  assert.equal(registry.getAll(agent).length,2)
  const [message]=await load.direct()
  assert.equal(message.source.name,name)
  assert.equal(message.source.kind,'skill-invocation')
  install(file,general+'\nBODY-REFRESH\n')
  assert.match((await load.invoke()).content,/BODY-REFRESH/)
  assert.equal(realpathSync(file),file)
  unlinkSync(file)
  await waitFor(fallback)
  assert.equal((await load.invoke()).provider,fallback)
  install(file,general)
  await waitFor('filesystem')
  assert.equal(registry.getAll(agent).length,2)
})

test('SDK resolves by cwd and respects disabled invocation and loader exclusions', {skip:!sdk}, async t=>{
  const {scope,install,file,general,mount,skills,view,winner,loader,cwd}=await lab(t)
  skills.registerProvider(fallbackProvider)
  install(file,general)
  install(join(cwd,'.dsh','skills','local.md'),`---\nname: ${name}\ndescription: project policy\ndisable-model-invocation: true\nuser-invocable: false\n---\nPolicy`)
  mount(scope)
  assert.equal((await winner(view)).source,'project-dsh')
  assert.equal((await winner({...view,cwd:join(cwd,'..')})).source,'user-agents')
  await assert.rejects(loader().invoke(),/not available for model/)
  assert.deepEqual(await loader().direct(),[])
  await assert.rejects(loader([name]).invoke(),/unknown or no longer available/)
  assert.deepEqual(await loader([name]).direct(),[])
})

test('SDK: native tools gated by actual skill results, child access checked again at execution', {skip:!sdk},async t=>{
  const {agent,scope,skills,mount,loader,install,file,general,cwd}=await lab(t)
  const child={id:'child',session:{id:'child',header:{origin:'subagent',delegationDepth:1},requestHeader:()=>({})}}
  const agents=new Map([[agent.id,agent],[child.id,child]])
  const hooks={}, cleanup=[]
  let registry
  const ctx={skills,profileContext:{dir:cwd},workspaceRegistry:{archivedSessionIds:[]},
    agents:{get:id=>agents.get(id),list:()=>[...agents.values()]},
    on:(key,fn)=>{hooks[key]=fn},effect:fn=>cleanup.push(fn()),tools:{include:r=>{registry=r}}}
  t.after(()=>{for(const fn of cleanup.reverse()) if(typeof fn==='function')fn()})
  install(file,general); mount(scope)
  new Blackboard(ctx,{url:'http://127.0.0.1:1'})
  const event=(actor,isError)=>hooks['tools/result']({agent:actor,name:'skill',arguments:{name}},{isError})
  const excluded=loader([name])
  await assert.rejects(excluded.invoke(),/unknown or no longer available/)
  assert.deepEqual(await excluded.direct(),[])
  event(agent,true)
  assert.equal(registry.getAll(agent).length,0)
  const [msg]=await loader().direct()
  hooks['session/event'](agent.session,{type:'user/message',data:msg})
  assert.equal(registry.getAll(agent).length,5)
  assert.equal(registry.getAll(child).length,0)
  event(child,false)
  assert.equal(registry.getAll(child).length,4)
  assert.equal(registry.getAll(child).some(t=>t.name==='blackboard_subscribe'),false)
  const sub=registry.getAll(agent).find(t=>t.name==='blackboard_subscribe')
  await assert.rejects(sub.execute({action:'list'},{agent:child,signal:AbortSignal.timeout(1000)}),/Only main sessions/)
})

test('SDK: incomplete scoped discovery is retried and does not permanently select fallback', {skip:!sdk},async t=>{
  const {scope,skills,view,winner}=await lab(t)
  skills.registerProvider(fallbackProvider)
  let ready=false
  const candidate={name,provider:'lab-provider',source:'custom',description:'scoped source',
    invocation:{modelInvocable:true,userInvocable:true},locator:name,rank:900}
  const off=scope.skills.registerProvider(()=>({name:candidate.provider,
    list:async()=>ready?[candidate]:{complete:false,candidates:[]},
    get:async()=>({...candidate,content:'available'})}))
  const initial=await skills.snapshot(view)
  assert.equal(initial.complete,false)
  assert.equal(initial.skills[0].provider,fallback)
  ready=true
  assert.equal((await winner(view)).provider,candidate.provider)
  off()
  assert.equal((await winner(view)).provider,fallback)
})
