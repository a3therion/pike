# Pike for TypeScript

Opens a tunnel from Node.js 20+ or Bun by running the `pike` program, which must be installed and logged in (`pike login`). No runtime dependencies. Not published to npm yet; the package name is a placeholder.

```ts
import { connect } from '@pike/tunnel';

const tunnel = await connect({ port: 3000, subdomain: 'my-app' });
console.log(tunnel.url);
await tunnel.close();
```

Pass `private: true` with a `subdomain` for a tunnel the relay cannot read; see [private tunnels](../../deploy/PRIVATE-TUNNELS.md).

- `connect` resolves when the URL works and rejects with Pike's own message if it exits first. Pike keeps retrying when the network or relay is down, so pass `signal: AbortSignal.timeout(60_000)` to give up. The signal also closes an open tunnel; for a timeout that only covers connecting, use an `AbortController`.
- `onEvent` receives `ready`, `reconnecting` and `error` events.
- `tunnel.closed` resolves when the tunnel ends for any reason.
- The tunnel stops when your process exits. If a signal such as SIGTERM ends it, call `tunnel.close()` in your handler, or the `pike` process stays running.

Build with `bun install && bun run build`; test with `bun run test`.
