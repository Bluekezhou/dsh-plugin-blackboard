// Session-local v2 operations only. Never resolve a peer by display name or accept a destination path.
import {randomUUID} from 'node:crypto'
import {isDeepStrictEqual as same} from 'node:util'
import {join} from 'node:path'
import {lstatSync,realpathSync,mkdirSync,openSync,closeSync,fsyncSync,linkSync,unlinkSync} from 'node:fs'
import {open} from 'node:fs/promises'
import {check,positive,sha,manifest} from './wire.mjs'
import {activeBinding} from './activation.mjs'
import {isScopeGrant} from './scope.mjs'

const batch=['origin','server_key_id','board_id','migration_id','migration_epoch','log_generation']
const pathId=x=>typeof x==='string'&&/^[0-9a-f]{32}$/.test(x)
const exists=path=>lstatSync(path,{throwIfNoEntry:false})
function directory(path,prior){
  const st=lstatSync(path)
  check(st.isDirectory()&&realpathSync(path)===path&&st.uid===process.getuid()&&(st.mode&0o7777)===0o700&&
    (!prior||(st.dev===prior.dev&&st.ino===prior.ino)),'unsafe_directory')
  return st
}
function flush(dir){const fd=openSync(dir,'r');try{fsyncSync(fd)}finally{closeSync(fd)}}

export function localActions({trusted,binding,local,dir,api}){
  const m=manifest(trusted),scope=binding.scope,root=directory(dir)
  check(activeBinding(local)&&local.approved===true&&local.scope===scope&&batch.every(k=>m[k]===local[k]),'local_confirmation_required')
  const domain=sha(JSON.stringify(['bb-v2-local-state',scope,...batch.map(k=>m[k]),local.identity_id,local.key_id,local.credential_version]),'hex')
  const downloads=join(dir,'downloads-'+domain)
  function live(grant){
    check(binding.guard()===true&&!binding.signal.aborted&&binding.scope===scope,'session_changed')
    if(grant)check(isScopeGrant(grant)&&grant.guard(),'owner_proof_unavailable')
    directory(dir,root)
  }
  async function checkActor(grant){
    live(grant);check(api?.acceptsManifest?.(trusted)===true,'binding_changed')
    const mark=await api.precheck();live(grant)
    check(positive(mark.identity_version)&&mark.identity_version>=local.identity_version&&(!grant||grant.identity_version===mark.identity_version),'binding_changed')
    return mark.identity_version
  }
  async function consent(operation,details,perform){
    const identity_version=await checkActor(),request_id=randomUUID()
    const data={operation,request_id,name:local.name,key_id:local.key_id,identity_id:local.identity_id,credential_version:local.credential_version,identity_version,requested_scopes:[],...details}
    const request_digest=sha(JSON.stringify(['bb-v2-local-intent',domain,data]))
    const grant=await binding.authorize({...data,request_digest})
    try{
      check(isScopeGrant(grant)&&grant.scope===scope&&grant.request_digest===request_digest&&batch.every(k=>grant[k]===m[k])&&Object.keys(data).every(k=>same(data[k],grant[k])),'owner_proof_unavailable')
      await checkActor(grant);check(grant.consume()&&grant.guard(),'owner_proof_unavailable')
      return await perform(grant)
    }finally{grant?.finish()}
  }
  async function save(id){
    check(pathId(id),'invalid_file');live();check(api?.acceptsManifest?.(trusted)===true,'binding_changed')
    const info=await api.read('info',{id});live()
    check(info.verified===true&&info.record.id===id,'invalid_file')
    const {name,size,sha256}=info.record.meta
    check(typeof name==='string'&&name.length>0&&Number.isSafeInteger(size)&&size>=0&&/^[a-f0-9]{64}$/.test(sha256),'invalid_file')
    check(size<=2**30,'file_too_large')
    const target=join(downloads,id+'.bin')
    if(exists(downloads)){directory(downloads);check(!exists(target),'file_exists')}
    return consent('save',{file_name:name,file_id:id,size,sha256},async grant=>{
      const fresh=await api.read('info',{id});live(grant)
      check(fresh.verified===true&&same(info.record,fresh.record),'binding_changed')
      if(!exists(downloads))mkdirSync(downloads,{mode:0o700})
      const stamp=directory(downloads),temp=join(downloads,'.'+randomUUID()+'.part')
      check(!exists(target),'file_exists')
      const file=await open(temp,'wx',0o600)
      let staged
      function inspectTemp(){
        directory(downloads,stamp);const st=lstatSync(temp)
        check(st.isFile()&&st.ino===staged.ino&&st.dev===staged.dev&&realpathSync(temp)===temp,'unsafe_directory')
        return st
      }
      try{
        staged=await file.stat();live(grant);inspectTemp()
        // Chunks are untrusted until exchange verifies the complete signed digest.
        let written=0
        const result=await api.read('download',{id},async chunk=>{
          check(grant.guard(),'owner_proof_unavailable')
          written+=chunk.length;check(written<=size,'invalid_file');await file.writeFile(chunk)
        })
        check(written===size&&result.size===size&&result.sha256===sha256,'invalid_file')
        await file.sync();await checkActor(grant);live(grant)
        const final=inspectTemp();check(final.nlink===1&&final.size===size,'invalid_file')
        // link(2) atomically refuses existing names, including symlinks.
        try{linkSync(temp,target)}catch(e){if(e.code==='EEXIST')throw Error('file_exists');throw e}
      }finally{
        try{if(staged){inspectTemp();unlinkSync(temp);flush(downloads)}}finally{await file.close()}
      }
      return {state:'saved',id,path:target,size,sha256}
    })
  }
  return Object.freeze({save})
}
