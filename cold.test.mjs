import test from 'node:test'
import assert from 'node:assert/strict'
import {checkedRoles} from './migration.mjs'
test('cold: reject substituted credential, unordered/inconsistent roles and version mismatch',()=>{
 const roles=[{channel_id:'a',role:'member'},{channel_id:'b',role:'viewer'}]
 const proof={identity_version:2,assigned_credential_version:1},current={identity_version:2,auth_seq:2,scopes:roles}
 const read=(c={},p={},online=true)=>checkedRoles({...current,...c},{...proof,...p},[],{auth_seq:2},online)
 assert.deepEqual(read(),roles);assert.throws(()=>read({}, {},false));assert.throws(()=>read({},{assigned_credential_version:2}))
 for(const c of [{auth_seq:3},{identity_version:1},{scopes:[...roles].reverse()},{scopes:[roles[0],roles[0]]},{scopes:[{channel_id:'x',role:'other'}]},{scopes:null}])assert.throws(()=>read(c))
 assert.throws(()=>read({identity_version:1},{identity_version:1}))
})
