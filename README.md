# AegisDomain

**AegisDomain** is a high-security, open-source **Subdomain & Custom-Domain Provider Platform** built with TypeScript, Fastify, and Node's built-in `node:sqlite`.

It enables platforms, SaaS providers, and self-hosters to let users claim managed subdomains or connect custom domains with **SSRF-safe DNS TXT ownership verification, DNSSEC & CAA policy checks, automated TLS lifecycle management, scoped API keys, and immutable audit logging**.

## Key Security Features

- **SSRF-Safe Verification**: Verifies custom domain ownership via `_aegis-verify.<domain>` TXT records using pinned DNS resolvers and HTTPS DoH (`redirect: 'error'`) — never connects to user-controlled IPs.
- **Private IP & Metadata Blocking**: Rejects `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.169.254`, `100.64.0.0/10`, `::1`, `fe80::/10`, `fc00::/7`, and IPv4-mapped IPv6 (`::ffff:127.0.0.1`) in `A`/`AAAA` DNS records.
- **DNSSEC & CAA Posture Checks**: Evaluates DNSSEC `AD` bit and `CAA` records on verification; supports `REQUIRE_DNSSEC_FOR_CUSTOM_DOMAINS=true` and `ALLOWED_CAA_ISSUERS` allowlists.
- **Managed Subdomain Hardening**: Auto-provisions default `CAA` (`0 issue`, `0 iodef`) records, blocks reserved/homograph (`xn--`) labels, and tracks HSTS + TLS state.
- **RFC 1034 DNS Correctness**: Enforces zone apex CNAME rules, CNAME exclusivity, CNAME self-loop protection, and BIND zone file export (`GET /api/domains/:id/zone`).
- **Zero-Native-Build SQLite**: Uses Node.js built-in `node:sqlite` (`DatabaseSync`) with WAL mode and foreign-key constraints—runs cleanly on Windows, macOS, and Linux without C++ compilers.
- **Hardened Web Dashboard**: Strict Content Security Policy (`script-src 'self'`), scrypt password hashing, HMAC-SHA256 tokens, SHA-256 hashed scoped API keys, rate limiting, and audit logs.

## Quick Start

```bash
# 1. Install dependencies (requires Node.js >= 22.5)
npm install

# 2. Configure environment (optional for local dev)
cp .env.example .env

# 3. Verify types & run test suite
npm run typecheck
npm test

# 4. Build & start
npm run build
npm start
```

Open `http://127.0.0.1:3000` in your browser.

## Docker Deployment

```bash
docker compose up --build -d
```

> **Production note:** Always set `NODE_ENV=production` and a strong random `SESSION_SECRET` (at least 32 characters) before starting in production.

## API Overview

| Method | Path | Scope / Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/health` | Public | Health & active security policy |
| `POST` | `/api/auth/register` | Public | Register a new account |
| `POST` | `/api/auth/login` | Public | Obtain HMAC-SHA256 bearer token |
| `GET` | `/api/domains` | `domains:read` | List domains, challenges & TLS status |
| `POST` | `/api/domains/subdomain` | `domains:write` | Claim `<label>.<BASE_ZONE>` |
| `POST` | `/api/domains/custom` | `domains:write` | Register custom domain & issue TXT challenge |
| `POST` | `/api/domains/:id/verify` | `verify:run` | Verify TXT challenge, DNSSEC & CAA |
| `POST` | `/api/domains/:id/records` | `dns:write` | Create validated DNS record (`A`, `AAAA`, `CNAME`, `TXT`, `MX`, `CAA`) |
| `GET` | `/api/domains/:id/zone` | `domains:read` | Export RFC 1035 BIND zone file |
| `POST` | `/api/keys` | `keys:manage` | Create scoped API key (`aegis_live_...`) |
| `GET` | `/api/audit` | `audit:read` | Inspect immutable security audit log |

## License

MIT — see [LICENSE](./LICENSE).
