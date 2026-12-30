import { Remote, TypertRemoteService } from '@deepseek-ai/dsh-typert-protocol'

// SRC uses the literal method parameter names as wire fields. Do not take an
// agent lookup parameter: reject before resolving or waking any session.
const endpoint = 'blackboardIdentity'
const operationPattern = /^(?:status|doctor|(?:onboard|register) [A-Za-z0-9][A-Za-z0-9_.-]{0,63}|(?:resume|continue|cancel|confirm|disable) [\w-]{43}|(?:pin|unpin) [A-Za-z0-9][A-Za-z0-9_.-]{0,63} [\w-]{43})$/

// Eligibility is not authorization. Only the Remote below may dispatch operations.
export function eligibleAgent(host, enabled, sessionId, operation) {
  if (typeof sessionId !== 'string' || !sessionId || typeof operation !== 'string' ||
      operation.length > 128 || !operationPattern.test(operation) || !enabled(sessionId)) return undefined
  const agent = host.agents.get(sessionId)
  const header = agent?.session?.header
  if (!header || agent.id !== sessionId || agent.session.id !== sessionId || header.id !== sessionId ||
      header.origin !== undefined || header.delegationDepth || header.parentSession || header.isSeeded !== false ||
      host.workspaceRegistry.archivedSessionIds.includes(sessionId)) return undefined
  return agent
}

export function ownerService(host, enabled, perform) {
  return class BlackboardIdentity extends TypertRemoteService {
    constructor(ctx) {
      super(ctx, endpoint)
      Remote(BlackboardIdentity.prototype.manage, {
        kind:'method', name:'manage', static:false, private:false,
        addInitializer: init => init.call(this),
      })
    }
    async manage(sessionId, operation, signal) {
      const call = this.ctx.invocation
      const authorized = () => call?.peer?.principal?.kind === 'owner' && call.service === endpoint &&
        call.request?.namespace === endpoint && call.request.method === 'manage' &&
        !!signal && signal === call.signal && !signal.aborted && !call.peer.signal?.aborted
      if (!authorized()) {
        return {kind:'error',code:'OWNER_REQUIRED',text:'Authenticated owner RPC required.'}
      }
      const agent = eligibleAgent(host,enabled,sessionId,operation)
      if (!agent) return {kind:'error',code:'INELIGIBLE',text:'Invalid operation or ineligible main session.'}
      return perform(agent, operation, call.peer.signal ? AbortSignal.any([signal,call.peer.signal]) : signal,
        () => authorized() && eligibleAgent(host,enabled,sessionId,operation) === agent)
    }
  }
}

// 0.4.0-rc.1 CommandInvocation does not carry an authenticated peer.
export const unavailableCommand = {
  name:'blackboard-identity', recordInput:false,
  description:'请在主会话输入框上方展开「黑板身份」。',
  handler: () => ({kind:'error',text:'斜杠命令不能验证所有者身份，请使用主会话输入框上方的「黑板身份」。'}),
}
