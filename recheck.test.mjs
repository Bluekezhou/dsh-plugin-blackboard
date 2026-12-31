import test from 'node:test'
import assert from 'node:assert/strict'
import {checkMigrationSnapshot as check} from './activation.mjs'
test('only board counters may advance, never identity, scope, batch or credentials',()=>{
 const before={identity_id:'one',identity_version:1,credential_version:1,key_id:'key',auth_seq:2,scopes:[{channel_id:'x',role:'member'}],watermark:{board_id:'board',latest:5,auth_seq:9,log_generation:'gen'}}
 const next={...before,watermark:{...before.watermark,latest:6,auth_seq:10}}
 check(before,next);check(before,before)
 for(const patch of [{identity_id:'other'},{identity_version:2},{credential_version:2},{key_id:'other'},{auth_seq:3},{scopes:[]},{unrecognized:true}])assert.throws(()=>check(before,{...next,...patch}),/changed_snapshot/)
 for(const patch of [{board_id:'other'},{log_generation:'other'},{latest:NaN},{auth_seq:undefined}])assert.throws(()=>check(before,{...next,watermark:{...next.watermark,...patch}}),/changed_snapshot/)
 assert.throws(()=>check(before,{...next,watermark:{...next.watermark,latest:4}}),/log_watermark_rollback/)
 assert.throws(()=>check(before,{...next,watermark:{...next.watermark,auth_seq:8}}),/audit_watermark_rollback/)
})
