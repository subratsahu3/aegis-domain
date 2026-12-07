import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { assertIpAllowedForDnsTarget, inspectIpAddress } from '../src/security/ssrfGuard.js';
import {
  validateCustomFqdn,
  validateDnsRecordInput,
  validateSubdomainLabel,
} from '../src/security/dnsValidation.js';

describe('SSRF & IP Guard', () => {
  it('blocks private, loopback, metadata, CGNAT, and IPv4-mapped IPv6 addresses', () => {
    const blockedCases = [
      '127.0.0.1',
      '10.0.0.5',
      '172.16.0.1',
      '192.168.1.10',
      '169.254.169.254',
      '100.64.1.2',
      '0.0.0.0',
      '224.0.0.1',
      '::1',
      'fe80::1',
      'fc00::1',
      '::ffff:127.0.0.1',
      '::ffff:169.254.169.254',
      '2001:db8::1',
    ];

    for (const ip of blockedCases) {
      const res = inspectIpAddress(ip);
      assert.equal(res.blocked, true, `Expected IP ${ip} to be blocked`);
    }
  });

  it('allows valid public IPv4 and IPv6 addresses', () => {
    assert.doesNotThrow(() => assertIpAllowedForDnsTarget('93.184.216.34', 4, false));
    assert.doesNotThrow(() =>
      assertIpAllowedForDnsTarget('2606:2800:220:1:248:1893:25c8:1946', 6, false)
    );
  });
});

describe('DNS & Subdomain Validation', () => {
  it('rejects reserved, punycode, and malformed subdomain labels', () => {
    for (const bad of ['admin', 'www', 'api', '_dmarc', 'xn--pple-43d', 'foo--bar', 'a', '-bad']) {
      assert.throws(() => validateSubdomainLabel(bad), `Expected "${bad}" to throw`);
    }
    assert.equal(validateSubdomainLabel('MyApp-01'), 'myapp-01');
  });

  it('prevents registering baseZone or local domains as custom domains', () => {
    assert.throws(() => validateCustomFqdn('app.aegis.example.net', 'aegis.example.net'));
    assert.throws(() => validateCustomFqdn('service.internal', 'aegis.example.net'));
    assert.equal(validateCustomFqdn('App.Custom.ORG.', 'aegis.example.net'), 'app.custom.org');
  });

  it('enforces RFC 1034 CNAME rules and CAA issuer allowlist', () => {
    assert.throws(() =>
      validateDnsRecordInput(
        { name: '@', type: 'CNAME', value: 'edge.example.net', ttl: 300 },
        'myapp.aegis.example.net',
        { allowPrivateIps: false, allowedCaaIssuers: ['letsencrypt.org'] }
      )
    );

    assert.throws(() =>
      validateDnsRecordInput(
        { name: 'www', type: 'CNAME', value: 'www.myapp.aegis.example.net', ttl: 300 },
        'myapp.aegis.example.net',
        { allowPrivateIps: false, allowedCaaIssuers: ['letsencrypt.org'] }
      )
    );

    assert.throws(() =>
      validateDnsRecordInput(
        { name: '@', type: 'CAA', value: '0 issue "evil-ca.invalid"', ttl: 300 },
        'myapp.aegis.example.net',
        { allowPrivateIps: false, allowedCaaIssuers: ['letsencrypt.org'] }
      )
    );

    const validCaa = validateDnsRecordInput(
      { name: '@', type: 'CAA', value: '0 issue "letsencrypt.org"', ttl: 3600 },
      'myapp.aegis.example.net',
      { allowPrivateIps: false, allowedCaaIssuers: ['letsencrypt.org'] }
    );
    assert.equal(validCaa.value, '0 issue "letsencrypt.org"');
  });
});
