import {constants as fs} from 'node:fs'
import {open,realpath} from 'node:fs/promises'
import {basename,isAbsolute,relative,resolve} from 'node:path'
import {createHash} from 'node:crypto'

export const maxFile=2**30
const streams=new WeakSet()
export const isUpload=value=>streams.has(value)
const fail=reason=>{throw Error(reason)}
const hash=chunk=>createHash('sha256').update(chunk).digest('hex')
const block=512*1024

// Pin the descriptor, not a pathname. Validate again before emitting each
// block so concurrent edits cannot send bytes outside the approved digest.
async function snapshot(handle,length,guard){
  const checks=[],digest=createHash('sha256')
  async function read(start){
    guard()
    const chunk=Buffer.allocUnsafe(Math.min(block,length-start))
    for(let offset=0;offset<chunk.length;){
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
    for(let pos=0;pos<length;pos+=block){
      const chunk=await read(pos)
      if(hash(chunk)!==checks[pos/block])fail('file_changed')
      guard();yield chunk
    }
  }})
  streams.add(source)
  return source
}

export async function upload(input,working,exec,write){
  const {file_path:path,base64url,...meta}=input
  if(Object.hasOwn(input,'file_path')===Object.hasOwn(input,'base64url'))fail('exactly_one_file_source_required')
  if(!Object.hasOwn(input,'file_path')){
    if(typeof base64url!=='string')fail('invalid_base64url')
    if(base64url.length>87382)fail('file_too_large')
    const bytes=Buffer.from(base64url,'base64url')
    if(bytes.toString('base64url')!==base64url)fail('invalid_base64url')
    return write('file',meta,bytes)
  }
  if(typeof path!=='string'||!path||path.includes('\0')||!path.isWellFormed())fail('invalid_file_path')
  const {agent,signal}=exec
  if(!working||process.platform!=='linux'||working.host(agent.session))fail('local_workspace_required')
  const root=await working.ensure(agent,signal)
  const guard=()=>{
    signal.throwIfAborted()
    if(working.host(agent.session)||working.get(agent.session)!==root)fail('session_changed')
  }
  guard()
  const target=resolve(root,path),rel=relative(root,target)
  if(!isAbsolute(root)||rel==='..'||rel.startsWith('../')||isAbsolute(rel))fail('file_access_denied')
  meta.name??=basename(target)
  let handle,source
  try{
    try{
      if(await realpath(target)!==target)fail('file_access_denied')
      handle=await open(target,fs.O_RDONLY|fs.O_NOFOLLOW|fs.O_NONBLOCK|fs.O_NOCTTY)
      if(await realpath(`/proc/self/fd/${handle.fd}`)!==target)fail('file_access_denied')
      const st=await handle.stat()
      if(!st.isFile())fail('not_regular_file')
      if(st.nlink!==1)fail('file_access_denied')
      if(st.size>maxFile)fail('file_too_large')
      source=await snapshot(handle,st.size,guard)
      guard()
    }catch(e){
      if(['ENOENT','ENOTDIR'].includes(e.code))fail('file_not_found')
      if(['EPERM','EACCES','ELOOP'].includes(e.code))fail('file_access_denied')
      if(e.code&&e.name!=='AbortError')fail('file_read_failed')
      throw e
    }
    return await write('file',meta,source)
  }finally{await handle?.close()}
}
