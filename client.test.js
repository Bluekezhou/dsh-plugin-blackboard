import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { runInNewContext } from 'node:vm'

function load(call) {
  let plugin, translations
  const entries = []
  const window = { __ModuleLoader__: { load: mod => { plugin = mod } } }
  runInNewContext(readFileSync(new URL('./client.js', import.meta.url), 'utf8'), {window})
  plugin.factory(name => { assert.equal(name, 'react'); return {} }).apply({
    effect: fn => fn(), connection: {rpc:{call}},
    locale: { register: (_, dict) => { translations = dict }, bind: () => key => translations.zh[key] },
    slots: { inject: (_, fn) => fn(), register: (options, component) => {
      assert.equal(typeof component, 'function'); entries.push(options)
    } },
  })
  const [panel, icon] = entries
  assert.equal(panel.name, 'main'); assert.equal(panel.key, plugin.id)
  assert.equal(icon.name, 'sidebar.panellist'); assert.equal(icon.id, panel.key)
  assert.equal(icon.label(), '协作黑板')
  assert.deepEqual(Object.keys(translations.zh).sort(), Object.keys(translations.en).sort())
  return panel.inject().api
}

test('blackboard client registers linked slots and sends named gateway arguments', async () => {
  const calls = []
  const api = load(async (route, method, args, signal) => {
    calls.push([route,method,JSON.parse(JSON.stringify(args)),signal])
    return {ok:true,value:{ok:true}}
  })
  const {signal} = new AbortController()
  await api('overview',{},signal)
  await api('manage',{id:'a',action:'queue'})
  const note = {tool:'note',action:'set',identity:'me',key:'a/b',value:'draft',ifVersion:2}
  await api('board',note)
  await assert.rejects(api('board',{...note,ifVersion:undefined}), /版本/)
  assert.deepEqual(calls,[
    ['/api','blackboard/overview',{args:{}},signal],
    ['/api','blackboard/manage',{args:{id:'a',action:'queue'}},undefined],
    ['/api','blackboard/board',{args:{args:note}},undefined],
  ])
})

test('blackboard client surfaces conflict details and localizes access denials', async () => {
  const api = load(async (_,method) => ({ok:false,error:method.endsWith('/board')
    ? {message:'Blackboard HTTP 409'} : {code:'remote-access/denied'}}))
  await assert.rejects(api('overview',{}), /所有者/)
  await assert.rejects(api('board',{tool:'note',action:'set',ifVersion:0}), /409/)
})
