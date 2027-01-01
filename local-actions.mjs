// Never derive a local path from remote metadata. Only the owner can select a directory.
import {randomUUID} from 'node:crypto'
import {isDeepStrictEqual as same} from 'node:util'
import {join,isAbsolute,resolve} from 'node:path'
import {constants,lstatSync,realpathSync,mkdirSync,openSync,closeSync,fsyncSync,linkSync,unlinkSync} from 'node:fs'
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

// Pin the existing directory for both publication and cleanup. Shared /tmp is
// allowed only with sticky-bit protection. Other directories must be user owned.
async function destination(path,perform){
  check(process.platform==='linux'&&typeof path==='string'&&isAbsolute(path)&&resolve(path)===path&&
    path!=='/'&&path.isWellFormed()&&!/[\p{Cc}\p{Cf}]/u.test(path),'unsafe_directory')
  let folder
  try{
    check(realpathSync(path)===path,'unsafe_directory')
    folder=await open(path,constants.O_DIRECTORY|constants.O_RDONLY|constants.O_NOFOLLOW)
  }catch{throw Error('unsafe_directory')}
  try{
    const pinned=`/proc/self/fd/${folder.fd}`,stamp=await folder.stat()
    function validate(){
      const st=exists(path)
      check(st?.isDirectory()&&st.dev===stamp.dev&&st.ino===stamp.ino&&realpathSync(pinned)===path&&realpathSync(path)===path&&
        (path==='/tmp'?st.uid===0&&(st.mode&0o1000)!==0:st.uid===process.getuid()&&(st.mode&0o022)===0),'unsafe_directory')
    }
    validate();return await perform(pinned,validate)
  }finally{await folder.close()}
}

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
  async function save(id,save_dir){
    check(pathId(id),'invalid_file');live();check(api?.acceptsManifest?.(trusted)===true,'binding_changed')
    const info=await api.read('info',{id});live()
    check(info.verified===true&&info.record.id===id,'invalid_file')
    const {name,size,sha256}=info.record.meta
    check(typeof name==='string'&&name.length>0&&Number.isSafeInteger(size)&&size>=0&&/^[a-f0-9]{64}$/.test(sha256),'invalid_file')
    check(size<=2**30,'file_too_large')
    const custom=save_dir!==undefined,folder=custom?save_dir:downloads
    return consent('save',{file_name:name,file_id:id,size,sha256,...(custom?{save_dir}:{})},async grant=>{
      const fresh=await api.read('info',{id});live(grant)
      check(fresh.verified===true&&same(info.record,fresh.record),'binding_changed')
      if(!custom){
        if(!exists(downloads))mkdirSync(downloads,{mode:0o700})
        directory(downloads)
      }
      return destination(folder,(pinned,validate)=>writeVerified(pinned,validate,grant))
    })
    async function writeVerified(pinned,validate,grant){
      const temp=join(pinned,'.'+randomUUID()+'.part'),target=join(pinned,id+'.bin')
      check(!exists(target),'file_exists')
      const file=await open(temp,'wx',0o600)
      let staged
      function inspectTemp(){
        const st=lstatSync(temp)
        check(st.isFile()&&st.ino===staged.ino&&st.dev===staged.dev&&(st.mode&0o777)===0o600,'unsafe_directory')
        return st
      }
      try{
        staged=await file.stat();live(grant);validate();inspectTemp()
        // Chunks are untrusted until exchange verifies the complete signed digest.
        let written=0
        const result=await api.read('download',{id},async chunk=>{
          check(grant.guard(),'owner_proof_unavailable')
          written+=chunk.length;check(written<=size,'invalid_file');await file.writeFile(chunk)
        })
        check(written===size&&result.size===size&&result.sha256===sha256,'invalid_file')
        await file.sync();await checkActor(grant);live(grant)
        validate();const final=inspectTemp();check(final.nlink===1&&final.size===size,'invalid_file')
        // link(2) atomically refuses existing names, including symlinks.
        try{linkSync(temp,target)}catch(e){if(e.code==='EEXIST')throw Error('file_exists');throw e}
      }finally{
        try{if(staged){inspectTemp();unlinkSync(temp);flush(pinned)}}finally{await file.close()}
      }
      return {state:'saved',id,path:join(folder,id+'.bin'),size,sha256}
    }
  }
  return Object.freeze({save})
}
