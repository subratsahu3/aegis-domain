import { afterEach, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { buildApp } from '../src/app.js';
import { loadConfig } from '../src/config.js';
import { openDatabase } from '../src/db/database.js';
import type { DnsLookupProvider, DnssecAndCaaReport } from '../src/services/dnsLookup.js';

class MockDnsLookup implements DnsLookupProvider {
  public txtMap = new Map<string, string[]>();
  public postureMap = new Map<string, DnssecAndCaaReport>();

  async resolveTxt(fqdn: string): Promise<string[]> {
    return this.txtMap.get(fqdn) ?? [];
  }

  async checkDnssecAndCaa(fqdn: string): Promise<DnssecAndCaaReport> {
    return (
      this.postureMap.get(fqdn) ?? {
        dnssecValidated: false,
        dnssecStatus: 'unsigned',
        caaRecords: [],
      }
    );
  }
}

describe('AegisDomain API Integration', () => {
  const appsToClose: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (appsToClose.length > 0) {
      const fn = appsToClose.pop();
      if (fn) await fn();
    }
  });

  async function createTestHarness(overrides: Record<string, string> = {}) {
    const dnsLookup = new MockDnsLookup();
    const config = loadConfig({
      NODE_ENV: 'test',
      DB_PATH: ':memory:',
      SESSION_SECRET: 'test-secret-minimum-32-characters-long-123456',
      BASE_ZONE: 'aegis.example.net',
      ...overrides,
    });
    const db = openDatabase(':memory:');
    const { app } = await buildApp({ config, db, dnsLookup });
    appsToClose.push(async () => {
      await app.close();
      db.close();
    });
    return { app, dnsLookup, config };
  }

  async function registerAndGetToken(
    app: Awaited<ReturnType<typeof createTestHarness>>['app'],
    email = 'alice@example.com'
  ): Promise<string> {
    const res = await app.inject({
      method: 'POST',
      url: '/api/auth/register',
      payload: { email, password: 'StrongPassword123' },
    });
    assert.equal(res.statusCode, 201);
    const body = res.json() as { token: string };
    return body.token;
  }

  it('serves health check and strict CSP headers', async () => {
    const { app } = await createTestHarness();
    const res = await app.inject({ method: 'GET', url: '/health' });
    assert.equal(res.statusCode, 200);
    const data = res.json() as { status: string; securityPolicy: { ssrfProtection: boolean } };
    assert.equal(data.status, 'ok');
    assert.equal(data.securityPolicy.ssrfProtection, true);
    assert.match(String(res.headers['content-security-policy']), /script-src 'self'/);
  });

  it('claims managed subdomain with auto CAA/TLS and enforces SSRF & CNAME rules', async () => {
    const { app } = await createTestHarness();
    const token = await registerAndGetToken(app);

    // Reserved label rejected
    const reservedRes = await app.inject({
      method: 'POST',
      url: '/api/domains/subdomain',
      headers: { Authorization: `Bearer ${token}` },
      payload: { label: 'admin' },
    });
    assert.equal(reservedRes.statusCode, 400);

    // Valid subdomain claimed
    const claimRes = await app.inject({
      method: 'POST',
      url: '/api/domains/subdomain',
      headers: { Authorization: `Bearer ${token}` },
      payload: { label: 'rocket' },
    });
    assert.equal(claimRes.statusCode, 201);
    const claimed = claimRes.json() as {
      domain: { id: string; fqdn: string; status: string; tls_status: string; caa_compliant: number };
      defaultRecords: Array<{ type: string; value: string }>;
    };
    assert.equal(claimed.domain.fqdn, 'rocket.aegis.example.net');
    assert.equal(claimed.domain.status, 'active');
    assert.equal(claimed.domain.tls_status, 'issued');
    assert.equal(claimed.domain.caa_compliant, 1);
    assert.equal(claimed.defaultRecords.length, 2);

    // SSRF metadata IP blocked on A record
    const ssrfRes = await app.inject({
      method: 'POST',
      url: `/api/domains/${claimed.domain.id}/records`,
      headers: { Authorization: `Bearer ${token}` },
      payload: { name: '@', type: 'A', value: '169.254.169.254', ttl: 300 },
    });
    assert.equal(ssrfRes.statusCode, 400);

    // IPv4-mapped IPv6 loopback blocked on AAAA record
    const v6SsrfRes = await app.inject({
      method: 'POST',
      url: `/api/domains/${claimed.domain.id}/records`,
      headers: { Authorization: `Bearer ${token}` },
      payload: { name: '@', type: 'AAAA', value: '::ffff:127.0.0.1', ttl: 300 },
    });
    assert.equal(v6SsrfRes.statusCode, 400);

    // Public IPv4 A record succeeds
    const validARes = await app.inject({
      method: 'POST',
      url: `/api/domains/${claimed.domain.id}/records`,
      headers: { Authorization: `Bearer ${token}` },
      payload: { name: 'app', type: 'A', value: '93.184.216.34', ttl: 300 },
    });
    assert.equal(validARes.statusCode, 201);

    // RFC 1034 CNAME cannot coexist with A record on same name
    const cnameConflict = await app.inject({
      method: 'POST',
      url: `/api/domains/${claimed.domain.id}/records`,
      headers: { Authorization: `Bearer ${token}` },
      payload: { name: 'app', type: 'CNAME', value: 'edge.example.org', ttl: 300 },
    });
    assert.equal(cnameConflict.statusCode, 409);

    // Zone export works
    const zoneRes = await app.inject({
      method: 'GET',
      url: `/api/domains/${claimed.domain.id}/zone`,
      headers: { Authorization: `Bearer ${token}` },
    });
    assert.equal(zoneRes.statusCode, 200);
    assert.match(zoneRes.body, /\$ORIGIN rocket\.aegis\.example\.net\./);
    assert.match(zoneRes.body, /93\.184\.216\.34/);
  });

  it('verifies custom domains via TXT challenge with DNSSEC and CAA checks', async () => {
    const { app, dnsLookup } = await createTestHarness({
      REQUIRE_DNSSEC_FOR_CUSTOM_DOMAINS: 'true',
    });
    const token = await registerAndGetToken(app, 'bob@example.com');

    const regRes = await app.inject({
      method: 'POST',
      url: '/api/domains/custom',
      headers: { Authorization: `Bearer ${token}` },
      payload: { fqdn: 'portal.bobcloud.org' },
    });
    assert.equal(regRes.statusCode, 201);
    const { domain, challenge } = regRes.json() as {
      domain: { id: string; fqdn: string; status: string };
      challenge: { record_name: string; token: string };
    };
    assert.equal(challenge.record_name, '_aegis-verify.portal.bobcloud.org');

    // Missing TXT fails
    const failVerify = await app.inject({
      method: 'POST',
      url: `/api/domains/${domain.id}/verify`,
      headers: { Authorization: `Bearer ${token}` },
    });
    assert.equal(failVerify.statusCode, 422);

    // Publish TXT, but unsigned DNSSEC fails because policy requires DNSSEC
    dnsLookup.txtMap.set(challenge.record_name, [challenge.token]);
    dnsLookup.postureMap.set('portal.bobcloud.org', {
      dnssecValidated: false,
      dnssecStatus: 'unsigned',
      caaRecords: ['0 issue "letsencrypt.org"'],
    });
    const unsignedVerify = await app.inject({
      method: 'POST',
      url: `/api/domains/${domain.id}/verify`,
      headers: { Authorization: `Bearer ${token}` },
    });
    assert.equal(unsignedVerify.statusCode, 422);

    // Enable DNSSEC validation -> succeeds and issues TLS
    dnsLookup.postureMap.set('portal.bobcloud.org', {
      dnssecValidated: true,
      dnssecStatus: 'validated',
      caaRecords: ['0 issue "letsencrypt.org"'],
    });
    const passVerify = await app.inject({
      method: 'POST',
      url: `/api/domains/${domain.id}/verify`,
      headers: { Authorization: `Bearer ${token}` },
    });
    assert.equal(passVerify.statusCode, 200);
    const verifiedBody = passVerify.json() as {
      verified: boolean;
      domain: { status: string; dnssec_verified: number; caa_compliant: number; tls_status: string };
    };
    assert.equal(verifiedBody.verified, true);
    assert.equal(verifiedBody.domain.status, 'active');
    assert.equal(verifiedBody.domain.dnssec_verified, 1);
    assert.equal(verifiedBody.domain.caa_compliant, 1);
    assert.equal(verifiedBody.domain.tls_status, 'issued');
  });

  it('enforces scoped API keys, cross-tenant isolation, and audit logging', async () => {
    const { app } = await createTestHarness();
    const aliceToken = await registerAndGetToken(app, 'alice2@example.com');
    const eveToken = await registerAndGetToken(app, 'eve@example.com');

    // Alice claims domain
    const claimRes = await app.inject({
      method: 'POST',
      url: '/api/domains/subdomain',
      headers: { Authorization: `Bearer ${aliceToken}` },
      payload: { label: 'aliceapp' },
    });
    assert.equal(claimRes.statusCode, 201);
    const aliceDomainId = (claimRes.json() as { domain: { id: string } }).domain.id;

    // Eve cannot read Alice's domain
    const eveRead = await app.inject({
      method: 'GET',
      url: `/api/domains/${aliceDomainId}`,
      headers: { Authorization: `Bearer ${eveToken}` },
    });
    assert.equal(eveRead.statusCode, 403);

    // Alice creates read-only API key
    const keyRes = await app.inject({
      method: 'POST',
      url: '/api/keys',
      headers: { Authorization: `Bearer ${aliceToken}` },
      payload: { name: 'readonly-monitor', scopes: ['domains:read', 'audit:read'] },
    });
    assert.equal(keyRes.statusCode, 201);
    const { id: keyId, secretKey } = keyRes.json() as { id: string; secretKey: string };
    assert.ok(secretKey.startsWith('aegis_live_'));

    // Read-only key can list domains
    const readWithKey = await app.inject({
      method: 'GET',
      url: '/api/domains',
      headers: { Authorization: `Bearer ${secretKey}` },
    });
    assert.equal(readWithKey.statusCode, 200);

    // Read-only key is forbidden from writing DNS records
    const writeWithKey = await app.inject({
      method: 'POST',
      url: `/api/domains/${aliceDomainId}/records`,
      headers: { Authorization: `Bearer ${secretKey}` },
      payload: { name: 'www', type: 'A', value: '93.184.216.34', ttl: 300 },
    });
    assert.equal(writeWithKey.statusCode, 403);

    // Audit log recorded Alice's actions
    const auditRes = await app.inject({
      method: 'GET',
      url: '/api/audit',
      headers: { Authorization: `Bearer ${secretKey}` },
    });
    assert.equal(auditRes.statusCode, 200);
    const logs = (auditRes.json() as { logs: Array<{ action: string }> }).logs;
    assert.ok(logs.some((l) => l.action === 'domain.claim_subdomain'));

    // Revoking key immediately blocks access
    const revokeRes = await app.inject({
      method: 'DELETE',
      url: `/api/keys/${keyId}`,
      headers: { Authorization: `Bearer ${aliceToken}` },
    });
    assert.equal(revokeRes.statusCode, 200);

    const revokedUse = await app.inject({
      method: 'GET',
      url: '/api/domains',
      headers: { Authorization: `Bearer ${secretKey}` },
    });
    assert.equal(revokedUse.statusCode, 401);
  });

  it('blocks static path traversal, dotfiles, weak passwords, and oversized bodies', async () => {
    const { app } = await createTestHarness();

    // Path traversal & dotfile checks
    for (const badPath of ['/../package.json', '/..%2fpackage.json', '/.env', '/.gitignore']) {
      const res = await app.inject({ method: 'GET', url: badPath });
      assert.notEqual(res.statusCode, 200, `Path ${badPath} must not return 200`);
    }

    // Weak password rejected
    const weakReg = await app.inject({
      method: 'POST',
      url: '/api/auth/register',
      payload: { email: 'weak@example.com', password: 'password123' },
    });
    assert.equal(weakReg.statusCode, 400);

    // Oversized body (> 64 KB) rejected with 413
    const hugeBody = { email: 'big@example.com', password: 'A'.repeat(70 * 1024) };
    const bigRes = await app.inject({
      method: 'POST',
      url: '/api/auth/register',
      payload: hugeBody,
    });
    assert.equal(bigRes.statusCode, 413);
  });

  it('supports Vercel runtime defaults and clean DNS record/domain deletion', async () => {
    const vercelCfg = loadConfig({
      NODE_ENV: 'production',
      VERCEL: '1',
      VERCEL_URL: 'aegis-domain-demo.vercel.app',
      SESSION_SECRET: 'prod-secret-at-least-32-characters-long-987654',
    });
    assert.equal(vercelCfg.dbPath, '/tmp/aegis-domain.sqlite');
    assert.equal(vercelCfg.trustProxy, true);
    assert.ok(vercelCfg.corsOrigins.includes('https://aegis-domain-demo.vercel.app'));

    const { app } = await createTestHarness();
    const token = await registerAndGetToken(app, 'del@example.com');
    const claim = await app.inject({
      method: 'POST',
      url: '/api/domains/subdomain',
      headers: { Authorization: `Bearer ${token}` },
      payload: { label: 'ephemeral' },
    });
    assert.equal(claim.statusCode, 201);
    const { domain, defaultRecords } = claim.json() as {
      domain: { id: string };
      defaultRecords: Array<{ id: string }>;
    };

    const delRec = await app.inject({
      method: 'DELETE',
      url: `/api/domains/${domain.id}/records/${defaultRecords[0]!.id}`,
      headers: { Authorization: `Bearer ${token}` },
    });
    assert.equal(delRec.statusCode, 200);

    const delDom = await app.inject({
      method: 'DELETE',
      url: `/api/domains/${domain.id}`,
      headers: { Authorization: `Bearer ${token}` },
    });
    assert.equal(delDom.statusCode, 200);
  });
});
