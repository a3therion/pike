import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';

export type TunnelEvent =
  | { event: 'ready'; url: string }
  | { event: 'reconnecting'; reason: string; attempt: number }
  /** A problem Pike keeps retrying, such as a failed certificate request. */
  | { event: 'error'; message: string };

export interface ConnectOptions {
  /** Local port to expose. */
  port: number;
  /** Local host, `127.0.0.1` by default. */
  host?: string;
  /** Keep the same URL across runs. Required with `private`. */
  subdomain?: string;
  /** End TLS on this machine, so the relay only carries encrypted traffic. */
  private?: boolean;
  /** Path to the `pike` program; found on PATH by default. */
  binary?: string;
  /** Path to a Pike config file; `pike login` writes the default one. */
  config?: string;
  /** Aborting closes the tunnel, also while it is still connecting. */
  signal?: AbortSignal;
  onEvent?: (event: TunnelEvent) => void;
}

export interface Tunnel {
  /** Public address. Read it again after a reconnect without a subdomain. */
  readonly url: string;
  /** Resolves when the tunnel has ended, however it ended. */
  readonly closed: Promise<void>;
  close(): Promise<void>;
  [Symbol.asyncDispose](): Promise<void>;
}

function parse(line: string): TunnelEvent | undefined {
  let value: unknown;
  try {
    value = JSON.parse(line);
  } catch {
    return undefined;
  }
  if (typeof value !== 'object' || value === null || !('event' in value)) return undefined;
  if (value.event === 'ready' && 'url' in value && typeof value.url === 'string') {
    return { event: 'ready', url: value.url };
  }
  if (value.event === 'error' && 'message' in value && typeof value.message === 'string') {
    return { event: 'error', message: value.message };
  }
  if (
    value.event === 'reconnecting' &&
    'reason' in value && typeof value.reason === 'string' &&
    'attempt' in value && typeof value.attempt === 'number'
  ) {
    return { event: 'reconnecting', reason: value.reason, attempt: value.attempt };
  }
  return undefined;
}

/**
 * Open an HTTP tunnel to a local port by running the `pike` program.
 *
 * Resolves once visitors can reach the URL. With `private` that includes getting
 * a certificate, which takes a few seconds the first time.
 */
export async function connect(options: ConnectOptions): Promise<Tunnel> {
  options.signal?.throwIfAborted();
  const args = ['--json'];
  if (options.config !== undefined) args.push(`--config=${options.config}`);
  args.push('http', String(options.port));
  if (options.host !== undefined) args.push(`--host=${options.host}`);
  if (options.subdomain !== undefined) args.push(`--subdomain=${options.subdomain}`);
  if (options.private) args.push('--private');

  const child = spawn(options.binary ?? 'pike', args, { stdio: ['ignore', 'pipe', 'pipe'] });
  const stop = () => { child.kill(); };
  // Not run when a signal kills this process: close the tunnel in your handler.
  process.once('exit', stop);
  options.signal?.addEventListener('abort', stop, { once: true });

  let log = '';
  child.stderr.setEncoding('utf8').on('data', (text: string) => {
    log = (log + text).slice(-4000);
  });
  let failure: Error | undefined;
  child.once('error', error => { failure = error; });
  const closed = new Promise<void>(resolve => {
    child.once('close', () => {
      process.off('exit', stop);
      options.signal?.removeEventListener('abort', stop);
      resolve();
    });
  });

  let url = '';
  await new Promise<void>((resolve, reject) => {
    createInterface({ input: child.stdout }).on('line', line => {
      const event = parse(line);
      if (!event) return;
      if (event.event === 'ready') {
        url = event.url;
        resolve();
      }
      options.onEvent?.(event);
    });
    void closed.then(() => {
      reject(options.signal?.aborted
        ? options.signal.reason
        : failure ?? new Error(log.trim() || 'pike stopped before the tunnel was ready'));
    });
  });

  const close = () => {
    stop();
    return closed;
  };
  return { get url() { return url; }, closed, close, [Symbol.asyncDispose]: close };
}
