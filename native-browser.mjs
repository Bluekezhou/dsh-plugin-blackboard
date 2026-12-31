import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { realpathSync } from 'node:fs';

// rc.1: TokenLoginPeers are owned directly by Token. /connect uses a child
// scope, and paired Remote logins also bind to DeviceHub but have another
// creator. Pin this invariant; never infer browser identity from IDs or headers.
function tokenProvider() {
  try {
    // DSH_INSTALL_DIR may only be exported to tools, not to the Host process.
    const bin = process.env.DSH_INSTALL_DIR ? undefined : realpathSync(process.argv[1]);
    const root = bin ? dirname(dirname(bin)) : process.env.DSH_INSTALL_DIR;
    const load = createRequire(join(root, 'package.json'));
    const cli = load('./package.json');
    if (cli.name !== '@deepseek-ai/dsh' || cli.version !== '0.4.0-rc.1' ||
        (bin && bin !== join(root, 'lib/bin.js'))) return;
    const name = '@deepseek-ai/dsh-host-authentication-token';
    if (load(`${name}/package.json`).version === '0.4.0-rc.1') return load(name).apply;
  } catch { /* No verifiable Host installation: refuse. */ }
}
let token;

export function nativeBrowser(ctx, peer) {
  try {
    // Host plugin imports run concurrently. Resolve only after admission,
    // when the Token module has finished loading, and cache only success.
    token ??= tokenProvider();
    return typeof token === 'function' && peer?.principal?.kind === 'owner' &&
      peer.signal?.aborted === false && peer.interactions === 'answer' &&
      peer.ctx?.fiber?.parent?.fiber?.runtime?.callback === token &&
      !!ctx.get('deviceHub')?.lookup(peer);
  } catch { return false; }
}
