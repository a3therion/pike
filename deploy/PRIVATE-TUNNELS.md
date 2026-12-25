# Private tunnels

`pike http <port> --private --subdomain <name>` ends TLS on the tunnel owner's machine. The relay routes each connection by the server name in its first packet and copies the encrypted bytes; it has no key to decrypt them.

## What it protects, and what it does not

Protected from the relay, its operator and anyone who copies the relay's traffic, memory or disk: paths, headers, cookies, bodies and responses.

Still visible to the relay: the tunnel's hostname, visitor IP addresses, connection times and byte counts.

**An active, dishonest operator is not ruled out.** Whoever runs the relay controls DNS for the zone, so they could request their own certificate for your hostname and place themselves in the middle. They could not hide it: browsers require certificates to appear in public transparency logs, where you can look up your hostname (for example on crt.sh) and compare it with the certificate in `~/.pike/private`. If that risk matters, encrypt inside your application, or run your own relay.

The same public logs reveal the hostname to everyone. Do not treat a hard-to-guess name as access control.

## What stops working

- The inspector, request logs, replay, Basic/JWT/OIDC visitor sign-in and client certificates. All need readable traffic.
- `X-Forwarded-For` and similar headers. The app sees connections from `127.0.0.1`. Tell it that its public address is HTTPS if it builds absolute URLs or secure cookies.
- Custom hostnames.
- HTTP/2, unless the app itself speaks cleartext HTTP/2 and you pass `--upstream-protocol http2`.
- IP allowlists. They still apply, but they also block the certificate authority, so issuing and renewal fail. Denylists are fine.

## Switching a name

On a hosted account a name keeps its tunnel type, so a name already used by an ordinary HTTP tunnel is refused with a 409. Delete that tunnel in the dashboard, or pick another name. The address changes too, from `name.pike.example` to `name.private.pike.example`. To go back, delete the private tunnel and run the command without `--private`.

## Certificates

The CLI uses ACME TLS-ALPN-01 through the tunnel itself. The account and one file per hostname live in `private/<CA host>` beside the Pike config, readable only by you. Deleting a file makes the next start request a new certificate. Renewal starts with a third of the lifetime left. After a failure it retries after 2 minutes, then backs off to hourly; an existing certificate stays in use meanwhile.

`[private] acme_directory` in the client config selects another ACME directory, such as Let's Encrypt staging for tests.

## Relay setup

```toml
[public_tls]
bind_addr = "127.0.0.1:8444"
passthrough_domain = "private.pike.example"
public_port = 443
proxy_protocol = true
```

- **`passthrough_domain`** puts every passthrough tunnel under its own zone, one label below `domain`. Use it. Without it these tunnels share the main zone, where the relay usually holds a wildcard certificate and could therefore impersonate them. Existing passthrough tunnels move to the new hostname. The zone's own name cannot be registered.
- **Port 443 is required.** The CA connects there, whatever `public_port` says. If nginx already owns it, route by server name with the `stream` module, as below, and set `public_port`.
- **`proxy_protocol`** reads the visitor's address from a PROXY v1 header, so IP rules keep working behind that router. It is accepted only on a loopback `bind_addr`, because the header can be forged.
- **DNS:** `*.private.pike.example` must point at the relay directly, not through a CDN that decrypts.

```nginx
stream {
    map $ssl_preread_server_name $backend {
        hostnames;
        default 127.0.0.1:8443;                    # your HTTPS sites
        *.private.pike.example 127.0.0.1:8444;     # relay, still encrypted
    }
    server {
        listen 443;
        ssl_preread on;
        proxy_pass $backend;
        proxy_protocol on;
        proxy_timeout 1h;
    }
}
```

The HTTPS sites then listen on `127.0.0.1:8443 ssl proxy_protocol` with `set_real_ip_from 127.0.0.1` and `real_ip_header proxy_protocol`.

If people you don't know can create tunnels, do two more things. Ask for the zone to be added to the [Public Suffix List](https://publicsuffix.org/), so one tunnel's site cannot set cookies for another. And check the CA's limits: Let's Encrypt issues about 50 new certificates a week per registered domain, which all tunnels share until the zone is on that list or the CA grants an exception.

## Checking it

`python3 scripts/private_e2e.py` runs a real CLI and relay against Let's Encrypt's test CA (Pebble) over QUIC and WebSocket, and records what the relay sends to the CLI. It fails if a visitor's request is readable there, using an ordinary tunnel as a control that must be readable. It also checks renewal and that a restart reuses the certificate.
