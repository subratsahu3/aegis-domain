# Security Policy & Threat Model

## Security Controls Built Into AegisDomain

1. **SSRF-Safe Domain Verification & DNS Validation**
   - Ownership verification uses DNS TXT challenges queried strictly against operator-configured public resolvers (`DNS_RESOLVERS`) and HTTPS DoH (`DOH_ENDPOINT`) with `redirect: 'error'` and strict timeouts.
   - The server never performs HTTP/HTTPS requests to user-supplied domains or IP addresses.
   - `A` and `AAAA` DNS record targets reject RFC 1918 private networks, loopback (`127.0.0.0/8`, `::1`), cloud metadata (`169.254.169.254`), CGNAT (`100.64.0.0/10`), multicast/reserved blocks, and IPv4-mapped IPv6 (`::ffff:127.0.0.1`) unless `ALLOW_PRIVATE_IPS=true` is explicitly enabled for local lab use.

2. **DNSSEC & CAA Enforcement**
   - Custom domains are inspected for DNSSEC `AD` (Authentic Data) validation and `CAA` policies.
   - Operators can enforce `REQUIRE_DNSSEC_FOR_CUSTOM_DOMAINS=true` to block unsigned custom domains.
   - Managed subdomains automatically inherit zone security and are provisioned with strict default `CAA` (`0 issue` + `0 iodef`) records.
   - Custom `CAA` records are validated against `ALLOWED_CAA_ISSUERS`.

3. **Anti-Takeover & Anti-Spoofing Guardrails**
   - Subdomain labels block reserved infrastructure names (`www`, `api`, `admin`, `acme`, `_dmarc`, etc.), punycode (`xn--`), and double-hyphen labels (`--`).
   - Constant-time `crypto.timingSafeEqual` comparison for TXT challenge tokens, HMAC-SHA256 session tokens, and scrypt password hashes.
   - RFC 1034 CNAME exclusivity and CNAME self-loop prevention.

4. **Authentication, API Keys & Audit Trail**
   - Passwords hashed with `crypto.scryptSync` + 16-byte random salt.
   - API keys (`aegis_live_...`) are stored solely as SHA-256 hashes with least-privilege scopes.
   - Append-only `audit_logs` records all auth, domain, DNS, key, and verification events.

5. **Web & Transport Hardening**
   - Strict Content-Security-Policy (`script-src 'self'`, `style-src 'self'`, `frame-ancestors 'none'`).
   - Helmet headers, strict CORS allowlist, 64 KB body limit, and per-route rate limiting.

## Reporting a Vulnerability

Please report security issues privately by emailing your security contact (configure `DEFAULT_CAA_IODEF`) or opening a private security advisory on your repository host. Do not disclose unpatched vulnerabilities in public issues.
