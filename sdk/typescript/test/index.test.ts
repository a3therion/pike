import assert from 'node:assert/strict';
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, test } from 'node:test';
import { connect, type TunnelEvent } from '../src/index.ts';

const directory = mkdtempSync(join(tmpdir(), 'pike-sdk-'));
after(() => rmSync(directory, { recursive: true }));

/** A stand-in for the CLI, whose body sees its own arguments as `args`. */
function fake(name: string, body: string) {
  const path = join(directory, name);
  writeFileSync(path, `#!${process.execPath}\nconst args = process.argv.slice(2);\nconst say = event => console.log(JSON.stringify(event));\n${body}\n`);
  chmodSync(path, 0o755);
  return path;
}
const running = 'setInterval(() => {}, 1000);';

test('resolves with the URL, reports events and closes', async () => {
  const events: TunnelEvent[] = [];
  const binary = fake('ok', `
    console.log('not an event');
    say({ event: 'error', message: args.join(' ') });
    say({ event: 'ready', url: 'https://one.example' });
    setTimeout(() => say({ event: 'reconnecting', reason: 'lost', attempt: 1 }), 20);
    setTimeout(() => say({ event: 'ready', url: 'https://two.example' }), 40);
    ${running}`);
  const reconnected = Promise.withResolvers<void>();
  const tunnel = await connect({
    binary, port: 3000, subdomain: 'demo', private: true, config: 'a b.toml',
    onEvent: event => {
      events.push(event);
      if (event.event === 'ready' && event.url.includes('two')) reconnected.resolve();
    },
  });
  await reconnected.promise;
  assert.equal(tunnel.url, 'https://two.example');
  assert.deepEqual(events.map(event => event.event), ['error', 'ready', 'reconnecting', 'ready']);
  assert.deepEqual(events[0], { event: 'error', message: '--json --config=a b.toml http 3000 --subdomain=demo --private' });
  await tunnel.close();
  await tunnel.closed;
});

test('rejects with what pike printed', async () => {
  const binary = fake('fails', `console.error("subdomain 'app' is reserved"); process.exit(1);`);
  await assert.rejects(connect({ binary, port: 3000 }), /is reserved/);
});

test('rejects when pike is not installed', async () => {
  await assert.rejects(connect({ binary: join(directory, 'missing'), port: 3000 }), { code: 'ENOENT' });
});

test('an abort stops a tunnel that never becomes ready', async () => {
  const binary = fake('hangs', running);
  await assert.rejects(connect({ binary, port: 3000, signal: AbortSignal.timeout(100) }), { name: 'TimeoutError' });
});
