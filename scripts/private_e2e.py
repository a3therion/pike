#!/usr/bin/env python3
"""`pike http --private` against real CLI and relay processes and a local ACME CA.

Needs Pebble, Let's Encrypt's test CA, and its DNS helper on PATH or in --pebble-dir:
  go install github.com/letsencrypt/pebble/v2/cmd/{pebble,pebble-challtestsrv}@latest
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import ssl
import subprocess
import tempfile
import threading
import urllib.request

import local_tunnel_smoke as fixture
from tls_e2e import certificate, openssl, rejected, wait_for

HOST = 'vault.private.' + fixture.DOMAIN
SECRET = b'plaintext-only-the-owner-may-see'
MARKER = b'visitor-request-marker'


class App(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, *args):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers['Content-Length']))
        reply = SECRET + hashlib.sha256(body).hexdigest().encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)


class Wire:
    """Forwards to a local port, optionally behind a PROXY header, and records every byte."""

    def __init__(self, target, header=b''):
        self.target, self.header, self.seen = target, header, bytearray()
        self.listener = socket.create_server(('127.0.0.1', 0))
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            try:
                visitor, _ = self.listener.accept()
            except OSError:
                return
            relay = socket.create_connection(('127.0.0.1', self.target))
            relay.sendall(self.header)
            for pair in [(visitor, relay), (relay, visitor)]:
                threading.Thread(target=self.copy, args=pair, daemon=True).start()

    def copy(self, source, sink):
        try:
            while data := source.recv(65536):
                self.seen += data
                sink.sendall(data)
            sink.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def request(context, port, body):
    """One HTTPS POST; returns the reply and the certificate the visitor was shown."""
    with socket.create_connection(('127.0.0.1', port), timeout=10) as raw:
        with context.wrap_socket(raw, server_hostname=HOST) as sock:
            assert sock.selected_alpn_protocol() == 'http/1.1', sock.selected_alpn_protocol()
            sock.sendall(f'POST / HTTP/1.1\r\nHost: {HOST}\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n'.encode() + body)
            reply = b''
            while chunk := sock.recv(65536):
                reply += chunk
            assert reply.endswith(SECRET + hashlib.sha256(body).hexdigest().encode()), reply[-200:]
            return sock.getpeercert(binary_form=True)


def run(transport, tools, renewal=False):
    processes, logs, checks = [], [], []
    with tempfile.TemporaryDirectory(prefix='pike-private-') as folder, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as blackhole:
        root = Path(folder)
        blackhole.bind(('127.0.0.1', 0))

        def start(args, name, env=None):
            path = root / f'{name}-{len(logs)}.log'
            logs.append(path)
            process = fixture.start_process([str(arg) for arg in args], env={**os.environ, 'NO_COLOR': '1', **(env or {})}, log_path=path)
            processes.append(process)
            return process

        def start_cli(*args):
            """The CLI in --json mode, and a function that waits for its URL."""
            path = root / f'cli-{len(logs)}.out'
            logs.extend([path, path.with_suffix('.err')])
            with path.open('w') as out, path.with_suffix('.err').open('w') as err:
                process = subprocess.Popen([fixture.CLI_BIN, '--config', client, '--json', *map(str, args)], stdout=out,
                                           stderr=err, env={**os.environ, 'RUST_LOG': 'info', 'SSL_CERT_FILE': str(ca)})
            processes.append(process)

            def ready():
                assert process.poll() is None, 'CLI exited'
                # Every complete stdout line must be an event; logs belong on stderr.
                events = [json.loads(line) for line in path.read_text().splitlines(True) if line.endswith('\n')]
                return next((event['url'] for event in events if event['event'] == 'ready'), None)
            return process, path, lambda: wait_for(ready, 'tunnel URL', 45)

        ports = [fixture.reserve_free_port() for _ in range(8)]
        http_port, tls_port, management, acme, roots, dns, dns_api, inspector = ports
        relay_port = fixture.reserve_free_port(socket.SOCK_DGRAM)
        # One run fronts the relay the way the hosted nginx does, with PROXY headers.
        proxied = transport == 'websocket'
        wire = Wire(tls_port, b'PROXY TCP4 203.0.113.9 127.0.0.1 50000 443\r\n' if proxied else b'')
        # Plain ws:// between relay and CLI, so this sees exactly what the relay sends.
        link = Wire(http_port)
        ca = root / 'ca.pem'
        openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-keyout', root / 'ca.key', '-out', ca,
                '-subj', '/CN=Pike private fixture CA', '-addext', 'keyUsage=critical,keyCertSign,cRLSign')
        api_cert, api_key = certificate(root, 'localhost', 'acme-api', ca)
        (root / 'pebble.json').write_text(json.dumps({'pebble': {
            'listenAddress': f'127.0.0.1:{acme}', 'managementListenAddress': f'127.0.0.1:{roots}',
            'certificate': str(api_cert), 'privateKey': str(api_key), 'httpPort': http_port, 'tlsPort': wire.port,
            'externalAccountBindingRequired': False,
            'profiles': {'default': {'description': 'test', 'validityPeriod': 15 if renewal else 86400}}}}))
        fixture.write_server_config(root / 'server.toml', relay_port, http_port, management)
        with (root / 'server.toml').open('a') as config:
            config.write(f'\n[public_tls]\nbind_addr = "127.0.0.1:{tls_port}"\npassthrough_domain = "private.{fixture.DOMAIN}"\n'
                         f'public_port = {wire.port}\nproxy_protocol = {str(proxied).lower()}\n')
        client = root / 'client' / 'client.toml'
        client.parent.mkdir()
        fixture.write_client_config(client, relay_port if transport == 'quic' else blackhole.getsockname()[1],
                                    inspector, link.port, transport)
        with client.open('a') as config:
            config.write(f'\n[private]\nacme_directory = "https://localhost:{acme}/dir"\n')
        app = http.server.ThreadingHTTPServer(('127.0.0.1', 0), App)
        threading.Thread(target=app.serve_forever, daemon=True).start()

        def tunnel():
            process, path, ready = start_cli('http', app.server_address[1], '--private', '--subdomain', 'vault')
            assert ready() == f'https://{HOST}:{wire.port}'
            return process, path

        try:
            start([tools / 'pebble-challtestsrv', '-defaultIPv4', '127.0.0.1', '-defaultIPv6', '', '-dnsserver', f'127.0.0.1:{dns}',
                   '-management', f'127.0.0.1:{dns_api}', '-http01', '', '-https01', '', '-tlsalpn01', '', '-doh', ''], 'dns')
            start([tools / 'pebble', '-config', root / 'pebble.json', '-strict', '-dnsserver', f'127.0.0.1:{dns}'], 'pebble',
                  {'PEBBLE_VA_NOSLEEP': '1', 'PEBBLE_WFE_NONCEREJECT': '5'})
            logs.append(root / 'relay.log')
            relay = fixture.start_relay(root / 'server.toml', dict(os.environ, RUST_LOG='info'), root / 'relay.log')
            processes.append(relay)
            fixture.wait_for_http(f'http://127.0.0.1:{http_port}/health', expected_status=200,
                                  headers={'Host': fixture.DOMAIN}, timeout=30, process=relay)
            trusted = ssl.create_default_context(cafile=ca)
            issuer = wait_for(lambda: urllib.request.urlopen(f'https://localhost:{roots}/roots/0', context=trusted).read(), 'CA root')
            visitor = ssl.create_default_context(cadata=issuer.decode())
            visitor.set_alpn_protocols(['h2', 'http/1.1'])

            cli, output = tunnel()
            shown = request(visitor, wire.port, MARKER)
            store = client.parent / 'private' / 'localhost'

            def stored():
                saved = (store / f'{HOST}.pem').read_text()
                assert 'PRIVATE KEY' in saved
                leaf = saved[saved.index('-----BEGIN CERTIFICATE'):].split('-----END CERTIFICATE-----')[0]
                return ssl.PEM_cert_to_DER_cert(leaf + '-----END CERTIFICATE-----')
            assert stored() == shown
            if renewal:
                renewed = wait_for(lambda: (new := request(visitor, wire.port, b'x')) != shown and new, 'renewal', 20)
                assert stored() == renewed and cli.poll() is None
                assert output.read_text().count('"ready"') == 1
                print(json.dumps({'state': 'passed', 'checks': ['a 15-second certificate is replaced and saved while the tunnel stays up']}), flush=True)
                return
            for path in store.iterdir():
                assert path.stat().st_mode & 0o777 == 0o600, path
            checks.append('certificate issued through the tunnel; its key exists only in the client directory, mode 0600')

            if transport == 'websocket':
                assert link.seen and MARKER not in link.seen
                _, _, ready = start_cli('http', app.server_address[1], '--subdomain', 'control')
                ready()
                control = http.client.HTTPConnection('127.0.0.1', http_port, timeout=5)
                control.request('POST', '/', MARKER, {'Host': f'control.{fixture.DOMAIN}'})
                assert control.getresponse().read().startswith(SECRET)
                assert MARKER in link.seen
                checks.append('the request the relay hands to the CLI is unreadable; the same request on an ordinary tunnel is not')

            with ThreadPoolExecutor(8) as pool:
                for result in [pool.submit(request, visitor, wire.port, os.urandom(3_000_000)) for _ in range(8)]:
                    assert result.result() == shown
            checks.append('8 concurrent 3 MB uploads arrive intact')

            plain = http.client.HTTPConnection('127.0.0.1', http_port, timeout=5)
            plain.request('GET', '/', headers={'Host': HOST})
            reply = plain.getresponse()
            assert reply.status in (301, 302, 307, 308) and SECRET not in reply.read(), reply.status
            checks.append('plain HTTP never reaches the private tunnel')

            cli.send_signal(signal.SIGTERM)
            assert cli.wait(timeout=10) == 0
            rejected(lambda: request(visitor, wire.port, b'x'))
            checks.append('SIGTERM unregisters the tunnel and exits cleanly')

            tunnel()
            assert request(visitor, wire.port, b'x') == shown
            checks.append('a restart reuses the saved certificate instead of requesting another')
            result = {'transport': transport, 'proxy_protocol': proxied, 'state': 'passed', 'checks': checks,
                      'scope': 'Loopback with Pebble; no public CA or deployed relay'}
            print(json.dumps(result), flush=True)
            return result
        except Exception:
            for path in logs:
                if path.exists():
                    print('==', path.name, path.read_text()[-5000:], flush=True)
            raise
        finally:
            for process in reversed(processes):
                fixture.stop_process(process, 'private fixture')
            app.shutdown()
            wire.listener.close()
            link.listener.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--transport', choices=['quic', 'websocket', 'both'], default='both')
    parser.add_argument('--pebble-dir', type=Path)
    args = parser.parse_args()
    found = args.pebble_dir or (shutil.which('pebble') and Path(shutil.which('pebble')).parent)
    if not found:
        parser.error('pebble not found; see --help')
    for name in ['quic', 'websocket'] if args.transport == 'both' else [args.transport]:
        run(name, found)
    run('quic', found, renewal=True)
