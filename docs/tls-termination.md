# Control-Plane TLS Termination Guide

`control-server` serves `/api/v1` over plain HTTP on localhost or a private bind address (`FLUXPEER_CONTROL_ADDR`). Production deployments enforcing `control_tls = verified-tls13`, `hybrid-preferred`, or `hybrid-required` terminate TLS 1.3 at an external reverse proxy in front of `control-server`.

## Requirements

1. Terminate TLS 1.3 at the edge proxy and bind `control-server` to loopback (`127.0.0.1:8080`).
2. Present a certificate signed by a trusted public or private CA whose SAN matches the configured control origin hostname.
3. For `hybrid-required`, configure the edge proxy with RFC 10024 `X25519MLKEM768` support (for example, Go 1.24+ / Caddy 2.9+, OpenSSL 3.5+ / nginx, or Envoy with BoringSSL/AWS-LC) and disable TLS 1.2 and 0-RTT early data.
4. Preserve `If-Match`, `ETag`, `Authorization`, and WebSocket upgrade headers on `/api/v1/devices/*/watch`.

## Example Caddy Configuration

```caddyfile
control.example.org {
    tls {
        protocols tls1.3
    }
    reverse_proxy 127.0.0.1:8080 {
        flush_interval -1
    }
}
```

## Verification

Verify the actual edge terminator independently of client claims:

```bash
openssl s_client -connect control.example.org:443 -servername control.example.org -tls1_3 -groups X25519MLKEM768 </dev/null
```

Check that the output reports `Protocol: TLSv1.3`, `Server Temp Key: X25519MLKEM768`, and `Verify return code: 0 (ok)`. Note that control-plane TLS protects the HTTP/WSS management hop only; peer-to-peer tunnel confidentiality is tracked and verified separately.
