import {constants as fs} from 'node:fs'
import {lstat,open,realpath} from 'node:fs/promises'
import {basename,isAbsolute,relative,resolve} from 'node:path'
import {createHash} from 'node:crypto'

export const maxFile=2**30
const streams=new WeakMap()
export const isUpload=value=>streams.has(value)
export const checkUpload=value=>streams.get(value)?.()
const fail=reason=>{throw Error(reason)}
const hash=chunk=>createHash('sha256').update(chunk).digest('hex')
const block=512*1024

// Resolve only the standing session mode. Never use model arguments, a parent
// execution's temporary escalation or additional writable roots for external reads.
function fullAccess(ctx,agent,session,root){
  try{
    if(!session.id||agent.id!==session.id||ctx.agents.get(agent.id)!==agent)return false
    const policy=ctx.get('sandboxPolicy')?.resolve({session})
    return policy?.mode==='danger-full-access'&&policy.sessionId===session.id&&policy.workspaceRoot===root
  }catch{return false}
}

function protectedSource(target,profile){
  if(!profile||!isAbsolute(profile)||target===profile||target.startsWith(profile+'/'))return true
  if(/^\/(?:proc|sys|dev|run|etc|boot|root|var\/(?:lib|log|run|spool))(?:\/|$)/i.test(target))return true
  // Permit ordinary build caches, not dotfiles or private application stores.
  return target.split('/').some(part=>
    (part.startsWith('.')&&part!=='.cache')||
    /^(?:credentials?|secrets?|tokens?|passwords?|cookies|login data|keyrings?|keychains?|wallets?|auth|id_(?:rsa|dsa|ecdsa|ed25519))(?:[._-]|$)/i.test(part)||
    /\.(?:key|pem|p12|pfx|jks|keystore|kdbx|gpg|kubeconfig|env|sqlite3?|db)$/i.test(part))
}

// Pin the descriptor, not a pathname. Validate again before emitting each
// block so concurrent edits cannot send bytes outside the approved digest.
async function snapshot(handle,length,guard){
  const checks=[],digest=createHash('sha256')
  async function read(start){
    guard()
    const chunk=Buffer.allocUnsafe(Math.min(block,length-start))
    for(let offset=0;offset<chunk.length;){
      guard()
      const {bytesRead}=await handle.read(chunk,offset,chunk.length-offset,start+offset)
      if(!bytesRead)fail('file_changed')
      offset+=bytesRead
    }
    return chunk
  }
  for(let pos=0;pos<length;pos+=block){
    const chunk=await read(pos)
    checks.push(hash(chunk));digest.update(chunk)
  }
  const source=Object.freeze({length,sha256:digest.digest('hex'),async *[Symbol.asyncIterator](){
    guard()
    for(let pos=0;pos<length;pos+=block){
      const chunk=await read(pos)
      if(hash(chunk)!==checks[pos/block])fail('file_changed')
      guard();yield chunk
    }
  }})
  streams.set(source,guard)
  return source
}

export async function upload(input,working,exec,write,ctx){
  const {file_path:path,base64url,...meta}=input
  if(Object.keys(meta).some(k=>!['name','audience'].includes(k)))fail('invalid_arguments')
  const bound=structuredClone(meta)
  if(Object.hasOwn(input,'file_path')===Object.hasOwn(input,'base64url'))fail('exactly_one_file_source_required')
  if(!Object.hasOwn(input,'file_path')){
    if(typeof base64url!=='string')fail('invalid_base64url')
    if(base64url.length>87382)fail('file_too_large')
    const bytes=Buffer.from(base64url,'base64url')
    if(bytes.toString('base64url')!==base64url)fail('invalid_base64url')
    return write('file',bound,bytes)
  }
  if(typeof path!=='string'||!path||path.includes('\0')||!path.isWellFormed())fail('invalid_file_path')
  const {agent,signal}=exec,session=agent.session
  if(!working||process.platform!=='linux'||working.host(session))fail('local_workspace_required')
  const root=await working.ensure(agent,signal)
  if(!isAbsolute(root))fail('local_workspace_required')
  const target=resolve(root,path),rel=relative(root,target)
  const outside=rel==='..'||rel.startsWith('../')||isAbsolute(rel)
  if(outside){
    if(!isAbsolute(path)||path!==target||!fullAccess(ctx,agent,session,root))fail('outside_workspace')
    if(protectedSource(target,ctx.profileContext?.dir))fail('protected_file')
  }
  const guard=()=>{
    signal.throwIfAborted()
    if(agent.session!==session||working.host(session)||working.get(session)!==root)fail('session_changed')
    if(outside&&!fullAccess(ctx,agent,session,root))fail('upload_policy_changed')
  }
  guard()
  bound.name??=basename(target)
  let handle,source
  try{
    try{
      if(await realpath(target)!==target)fail('file_access_denied')
      const before=await lstat(target)
      if(!before.isFile())fail('not_regular_file')
      if(before.nlink!==1)fail('file_access_denied')
      guard()
      handle=await open(target,fs.O_RDONLY|fs.O_NOFOLLOW|fs.O_NONBLOCK|fs.O_NOCTTY)
      if(await realpath(`/proc/self/fd/${handle.fd}`)!==target)fail('file_access_denied')
      const st=await handle.stat()
      if(st.dev!==before.dev||st.ino!==before.ino)fail('file_changed')
      if(!st.isFile())fail('not_regular_file')
      if(st.nlink!==1)fail('file_access_denied')
      if(st.size>maxFile)fail('file_too_large')
      source=await snapshot(handle,st.size,guard)
      guard()
    }catch(e){
      if(['ENOENT','ENOTDIR'].includes(e.code))fail('file_not_found')
      if(['EPERM','EACCES'].includes(e.code))fail('file_permission_denied')
      if(e.code==='ELOOP')fail('file_access_denied')
      if(e.code&&e.name!=='AbortError')fail('file_read_failed')
      throw e
    }
    return await write('file',bound,source)
  }finally{await handle?.close()}
}
