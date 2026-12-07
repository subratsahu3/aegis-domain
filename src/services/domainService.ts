import crypto from 'node:crypto';
import type { SqliteDb } from '../db/database.js';
import type { AppConfig } from '../config.js';
import {
  validateCustomFqdn,
  validateDnsRecordInput,
  validateSubdomainLabel,
  type DnsRecordType,
} from '../security/dnsValidation.js';
import type { DnsLookupProvider } from './dnsLookup.js';
import type { TlsProvisioner } from './tlsProvisioner.js';

export interface DomainRow {
  id: string;
  owner_id: string;
  fqdn: string;
  kind: 'managed_subdomain' | 'custom_domain';
  status: 'pending_verification' | 'active' | 'suspended';
  dnssec_verified: number;
  dnssec_status: string;
  caa_compliant: number;
  caa_summary: string;
  tls_status: 'pending' | 'issued' | 'failed' | 'disabled';
  tls_issuer: string | null;
  tls_expires_at: string | null;
  hsts_enabled: number;
  verified_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface DnsRecordRow {
  id: string;
  domain_id: string;
  name: string;
  type: DnsRecordType;
  value: string;
  ttl: number;
  priority: number | null;
  proxied: number;
  created_at: string;
  updated_at: string;
}

export interface DomainChallengeRow {
  id: string;
  domain_id: string;
  record_name: string;
  token: string;
  status: 'pending' | 'verified' | 'expired' | 'failed';
  expires_at: string;
  checked_at: string | null;
  failure_reason: string | null;
  created_at: string;
}

export class DomainError extends Error {
  constructor(
    public readonly statusCode: number,
    message: string
  ) {
    super(message);
    this.name = 'DomainError';
  }
}

function timingSafeStringEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export class DomainService {
  constructor(
    private readonly db: SqliteDb,
    private readonly config: AppConfig,
    private readonly dnsLookup: DnsLookupProvider,
    private readonly tlsProvisioner: TlsProvisioner
  ) {}

  private assertDomainQuota(ownerId: string): void {
    const row = this.db
      .prepare('SELECT COUNT(*) AS cnt FROM domains WHERE owner_id = ?')
      .get(ownerId) as { cnt: number };
    if (row.cnt >= this.config.maxDomainsPerUser) {
      throw new DomainError(
        403,
        `Domain quota reached (${this.config.maxDomainsPerUser} domains maximum per account).`
      );
    }
  }

  listDomainsForOwner(ownerId: string): DomainRow[] {
    return this.db
      .prepare(
        `SELECT * FROM domains WHERE owner_id = ? ORDER BY created_at DESC`
      )
      .all(ownerId) as unknown as DomainRow[];
  }

  getDomainOwnedBy(domainId: string, ownerId: string, isAdmin = false): DomainRow {
    const row = this.db
      .prepare('SELECT * FROM domains WHERE id = ?')
      .get(domainId) as DomainRow | undefined;
    if (!row) {
      throw new DomainError(404, 'Domain not found.');
    }
    if (!isAdmin && row.owner_id !== ownerId) {
      throw new DomainError(403, 'You do not have permission to access this domain.');
    }
    return row;
  }

  claimManagedSubdomain(
    ownerId: string,
    rawLabel: string,
    hstsEnabled = true
  ): { domain: DomainRow; defaultRecords: DnsRecordRow[] } {
    this.assertDomainQuota(ownerId);

    let label: string;
    try {
      label = validateSubdomainLabel(rawLabel);
    } catch (err) {
      throw new DomainError(400, err instanceof Error ? err.message : 'Invalid subdomain label');
    }

    const fqdn = `${label}.${this.config.baseZone}`;
    const existing = this.db
      .prepare('SELECT id FROM domains WHERE fqdn = ?')
      .get(fqdn) as { id: string } | undefined;
    if (existing) {
      throw new DomainError(409, `Subdomain "${fqdn}" is already claimed.`);
    }

    const now = new Date().toISOString();
    const domainId = crypto.randomUUID();
    const defaultCaaIssue = `0 issue "${this.config.defaultCaaIssuer}"`;
    const defaultCaaIodef = `0 iodef "mailto:${this.config.defaultCaaIodef}"`;

    this.db
      .prepare(
        `INSERT INTO domains
         (id, owner_id, fqdn, kind, status, dnssec_verified, dnssec_status, caa_compliant, caa_summary, tls_status, hsts_enabled, verified_at, created_at, updated_at)
         VALUES (?, ?, ?, 'managed_subdomain', 'active', 1, 'inherited_zone_signed', 1, ?, 'pending', ?, ?, ?, ?)`
      )
      .run(
        domainId,
        ownerId,
        fqdn,
        `${defaultCaaIssue}; ${defaultCaaIodef}`,
        hstsEnabled ? 1 : 0,
        now,
        now,
        now
      );

    // Provision strict default CAA records automatically
    const defaultRecords: DnsRecordRow[] = [];
    for (const caaVal of [defaultCaaIssue, defaultCaaIodef]) {
      const recId = crypto.randomUUID();
      this.db
        .prepare(
          `INSERT INTO dns_records
           (id, domain_id, name, type, value, ttl, priority, proxied, created_at, updated_at)
           VALUES (?, ?, '@', 'CAA', ?, 3600, NULL, 0, ?, ?)`
        )
        .run(recId, domainId, caaVal, now, now);
      defaultRecords.push({
        id: recId,
        domain_id: domainId,
        name: '@',
        type: 'CAA',
        value: caaVal,
        ttl: 3600,
        priority: null,
        proxied: 0,
        created_at: now,
        updated_at: now,
      });
    }

    this.tlsProvisioner.provisionForDomain(domainId, fqdn, true);
    const domain = this.getDomainOwnedBy(domainId, ownerId);
    return { domain, defaultRecords };
  }

  registerCustomDomain(
    ownerId: string,
    rawFqdn: string,
    hstsEnabled = true
  ): { domain: DomainRow; challenge: DomainChallengeRow } {
    this.assertDomainQuota(ownerId);

    let fqdn: string;
    try {
      fqdn = validateCustomFqdn(rawFqdn, this.config.baseZone);
    } catch (err) {
      throw new DomainError(400, err instanceof Error ? err.message : 'Invalid custom domain');
    }

    const existing = this.db
      .prepare('SELECT id, owner_id, status FROM domains WHERE fqdn = ?')
      .get(fqdn) as { id: string; owner_id: string; status: string } | undefined;

    if (existing) {
      if (existing.owner_id === ownerId) {
        throw new DomainError(409, `You have already registered "${fqdn}".`);
      }
      if (existing.status === 'active') {
        throw new DomainError(409, `Domain "${fqdn}" is already verified by another account.`);
      }
      throw new DomainError(
        409,
        `Domain "${fqdn}" currently has an active verification claim on another account.`
      );
    }

    const now = new Date();
    const nowIso = now.toISOString();
    const expiresIso = new Date(
      now.getTime() + this.config.challengeTtlMinutes * 60 * 1000
    ).toISOString();

    const domainId = crypto.randomUUID();
    this.db
      .prepare(
        `INSERT INTO domains
         (id, owner_id, fqdn, kind, status, dnssec_verified, dnssec_status, caa_compliant, caa_summary, tls_status, hsts_enabled, verified_at, created_at, updated_at)
         VALUES (?, ?, ?, 'custom_domain', 'pending_verification', 0, 'unchecked', 0, 'unchecked', 'pending', ?, NULL, ?, ?)`
      )
      .run(domainId, ownerId, fqdn, hstsEnabled ? 1 : 0, nowIso, nowIso);

    const challenge = this.createChallenge(domainId, fqdn, nowIso, expiresIso);
    const domain = this.getDomainOwnedBy(domainId, ownerId);
    return { domain, challenge };
  }

  private createChallenge(
    domainId: string,
    fqdn: string,
    nowIso: string,
    expiresIso: string
  ): DomainChallengeRow {
    // Expire previous pending challenges
    this.db
      .prepare(
        `UPDATE domain_challenges SET status = 'expired' WHERE domain_id = ? AND status = 'pending'`
      )
      .run(domainId);

    const challenge: DomainChallengeRow = {
      id: crypto.randomUUID(),
      domain_id: domainId,
      record_name: `_aegis-verify.${fqdn}`,
      token: `aegis-verify=${crypto.randomBytes(20).toString('hex')}`,
      status: 'pending',
      expires_at: expiresIso,
      checked_at: null,
      failure_reason: null,
      created_at: nowIso,
    };

    this.db
      .prepare(
        `INSERT INTO domain_challenges
         (id, domain_id, record_name, token, status, expires_at, checked_at, failure_reason, created_at)
         VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, ?)`
      )
      .run(
        challenge.id,
        challenge.domain_id,
        challenge.record_name,
        challenge.token,
        challenge.status,
        challenge.expires_at,
        challenge.created_at
      );

    return challenge;
  }

  getLatestChallenge(domainId: string): DomainChallengeRow | null {
    const row = this.db
      .prepare(
        `SELECT * FROM domain_challenges WHERE domain_id = ? ORDER BY created_at DESC LIMIT 1`
      )
      .get(domainId) as DomainChallengeRow | undefined;
    return row ?? null;
  }

  rotateChallenge(domainId: string, ownerId: string): DomainChallengeRow {
    const domain = this.getDomainOwnedBy(domainId, ownerId);
    if (domain.kind !== 'custom_domain') {
      throw new DomainError(400, 'Managed subdomains do not require TXT ownership challenges.');
    }
    const now = new Date();
    const expiresIso = new Date(
      now.getTime() + this.config.challengeTtlMinutes * 60 * 1000
    ).toISOString();
    return this.createChallenge(domain.id, domain.fqdn, now.toISOString(), expiresIso);
  }

  async verifyCustomDomain(
    domainId: string,
    ownerId: string
  ): Promise<{
    verified: boolean;
    domain: DomainRow;
    challenge: DomainChallengeRow;
    dnssecValidated: boolean;
    caaCompliant: boolean;
    reason?: string;
  }> {
    const domain = this.getDomainOwnedBy(domainId, ownerId);
    if (domain.kind !== 'custom_domain') {
      throw new DomainError(400, 'Managed subdomains are already verified.');
    }
    if (domain.status === 'suspended') {
      throw new DomainError(403, 'Suspended domains cannot be verified.');
    }

    const challenge = this.getLatestChallenge(domain.id);
    if (!challenge || challenge.status !== 'pending') {
      throw new DomainError(
        400,
        'No pending verification challenge found. Rotate/create a new challenge first.'
      );
    }

    const nowIso = new Date().toISOString();
    if (new Date(challenge.expires_at).getTime() <= Date.now()) {
      this.db
        .prepare(
          `UPDATE domain_challenges SET status = 'expired', checked_at = ?, failure_reason = ? WHERE id = ?`
        )
        .run(nowIso, 'Challenge expired before verification', challenge.id);
      const updatedChallenge = this.getLatestChallenge(domain.id)!;
      return {
        verified: false,
        domain,
        challenge: updatedChallenge,
        dnssecValidated: false,
        caaCompliant: false,
        reason: 'Verification challenge expired. Generate a fresh challenge token.',
      };
    }

    const txtValues = await this.dnsLookup.resolveTxt(challenge.record_name);
    const tokenMatched = txtValues.some((val) =>
      timingSafeStringEqual(val.trim(), challenge.token)
    );

    if (!tokenMatched) {
      const reason = `Expected TXT record at "${challenge.record_name}" containing "${challenge.token}".`;
      this.db
        .prepare(
          `UPDATE domain_challenges SET checked_at = ?, failure_reason = ? WHERE id = ?`
        )
        .run(nowIso, reason, challenge.id);
      const updatedChallenge = this.getLatestChallenge(domain.id)!;
      return {
        verified: false,
        domain,
        challenge: updatedChallenge,
        dnssecValidated: false,
        caaCompliant: false,
        reason,
      };
    }

    const posture = await this.dnsLookup.checkDnssecAndCaa(domain.fqdn);
    const caaEval = this.tlsProvisioner.evaluateCaaCompliance(posture.caaRecords);

    if (this.config.requireDnssecForCustomDomains && !posture.dnssecValidated) {
      const reason = `DNSSEC validation is required by server policy (current status: ${posture.dnssecStatus}).`;
      this.db
        .prepare(
          `UPDATE domain_challenges SET checked_at = ?, failure_reason = ? WHERE id = ?`
        )
        .run(nowIso, reason, challenge.id);
      this.db
        .prepare(
          `UPDATE domains SET dnssec_verified = 0, dnssec_status = ?, caa_compliant = ?, caa_summary = ?, updated_at = ? WHERE id = ?`
        )
        .run(
          posture.dnssecStatus,
          caaEval.compliant ? 1 : 0,
          caaEval.summary,
          nowIso,
          domain.id
        );
      return {
        verified: false,
        domain: this.getDomainOwnedBy(domain.id, ownerId),
        challenge: this.getLatestChallenge(domain.id)!,
        dnssecValidated: posture.dnssecValidated,
        caaCompliant: caaEval.compliant,
        reason,
      };
    }

    this.db
      .prepare(
        `UPDATE domain_challenges SET status = 'verified', checked_at = ?, failure_reason = NULL WHERE id = ?`
      )
      .run(nowIso, challenge.id);

    this.db
      .prepare(
        `UPDATE domains
         SET status = 'active',
             dnssec_verified = ?,
             dnssec_status = ?,
             caa_compliant = ?,
             caa_summary = ?,
             verified_at = COALESCE(verified_at, ?),
             updated_at = ?
         WHERE id = ?`
      )
      .run(
        posture.dnssecValidated ? 1 : 0,
        posture.dnssecStatus,
        caaEval.compliant ? 1 : 0,
        caaEval.summary,
        nowIso,
        nowIso,
        domain.id
      );

    this.tlsProvisioner.provisionForDomain(domain.id, domain.fqdn, caaEval.compliant);

    return {
      verified: true,
      domain: this.getDomainOwnedBy(domain.id, ownerId),
      challenge: this.getLatestChallenge(domain.id)!,
      dnssecValidated: posture.dnssecValidated,
      caaCompliant: caaEval.compliant,
    };
  }

  listDnsRecords(domainId: string, ownerId: string, isAdmin = false): DnsRecordRow[] {
    this.getDomainOwnedBy(domainId, ownerId, isAdmin);
    return this.db
      .prepare(
        `SELECT * FROM dns_records WHERE domain_id = ? ORDER BY type ASC, name ASC, created_at ASC`
      )
      .all(domainId) as unknown as DnsRecordRow[];
  }

  createDnsRecord(
    domainId: string,
    ownerId: string,
    input: {
      name: string;
      type: DnsRecordType;
      value: string;
      ttl: number;
      priority?: number | null;
      proxied?: boolean;
    },
    isAdmin = false
  ): DnsRecordRow {
    const domain = this.getDomainOwnedBy(domainId, ownerId, isAdmin);
    if (domain.status === 'suspended') {
      throw new DomainError(403, 'Cannot modify DNS records on a suspended domain.');
    }
    if (domain.status !== 'active') {
      throw new DomainError(
        409,
        'Verify domain ownership before managing DNS records.'
      );
    }

    const existingRecords = this.listDnsRecords(domain.id, ownerId, isAdmin);
    if (existingRecords.length >= this.config.maxRecordsPerDomain) {
      throw new DomainError(
        403,
        `Record limit reached (${this.config.maxRecordsPerDomain} records max per domain).`
      );
    }

    let validated;
    try {
      const recordValidationInput: {
        name: string;
        type: DnsRecordType;
        value: string;
        ttl: number;
        priority?: number | null;
      } = {
        name: input.name,
        type: input.type,
        value: input.value,
        ttl: input.ttl,
      };
      if (input.priority !== undefined) {
        recordValidationInput.priority = input.priority;
      }
      validated = validateDnsRecordInput(recordValidationInput, domain.fqdn, {
        allowPrivateIps: this.config.allowPrivateIps,
        allowedCaaIssuers: this.config.allowedCaaIssuers,
      });
    } catch (err) {
      throw new DomainError(400, err instanceof Error ? err.message : 'Invalid DNS record');
    }

    // RFC 1034 CNAME exclusivity check
    const sameNameRecords = existingRecords.filter((r) => r.name === validated.name);
    if (validated.type === 'CNAME' && sameNameRecords.length > 0) {
      throw new DomainError(
        409,
        `CNAME cannot coexist with other records at "${validated.name}".`
      );
    }
    if (validated.type !== 'CNAME' && sameNameRecords.some((r) => r.type === 'CNAME')) {
      throw new DomainError(
        409,
        `Cannot add ${validated.type} record at "${validated.name}" because a CNAME already exists.`
      );
    }

    // Duplicate exact record guard
    const duplicate = sameNameRecords.find(
      (r) =>
        r.type === validated.type &&
        r.value === validated.value &&
        r.priority === validated.priority
    );
    if (duplicate) {
      throw new DomainError(409, 'An identical DNS record already exists.');
    }

    const nowIso = new Date().toISOString();
    const proxied =
      input.proxied && (validated.type === 'A' || validated.type === 'AAAA' || validated.type === 'CNAME')
        ? 1
        : 0;

    const record: DnsRecordRow = {
      id: crypto.randomUUID(),
      domain_id: domain.id,
      name: validated.name,
      type: validated.type,
      value: validated.value,
      ttl: validated.ttl,
      priority: validated.priority,
      proxied,
      created_at: nowIso,
      updated_at: nowIso,
    };

    this.db
      .prepare(
        `INSERT INTO dns_records
         (id, domain_id, name, type, value, ttl, priority, proxied, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        record.id,
        record.domain_id,
        record.name,
        record.type,
        record.value,
        record.ttl,
        record.priority,
        record.proxied,
        record.created_at,
        record.updated_at
      );

    if (validated.type === 'CAA') {
      this.refreshManagedCaaSummary(domain.id);
    }

    return record;
  }

  deleteDnsRecord(
    domainId: string,
    recordId: string,
    ownerId: string,
    isAdmin = false
  ): void {
    const domain = this.getDomainOwnedBy(domainId, ownerId, isAdmin);
    if (domain.status === 'suspended') {
      throw new DomainError(403, 'Cannot modify DNS records on a suspended domain.');
    }
    const existing = this.db
      .prepare('SELECT id, type FROM dns_records WHERE id = ? AND domain_id = ?')
      .get(recordId, domain.id) as { id: string; type: DnsRecordType } | undefined;
    if (!existing) {
      throw new DomainError(404, 'DNS record not found.');
    }

    this.db
      .prepare('DELETE FROM dns_records WHERE id = ? AND domain_id = ?')
      .run(recordId, domain.id);

    if (existing.type === 'CAA') {
      this.refreshManagedCaaSummary(domain.id);
    }
  }

  deleteDomain(domainId: string, ownerId: string, isAdmin = false): DomainRow {
    const domain = this.getDomainOwnedBy(domainId, ownerId, isAdmin);
    this.db.prepare('DELETE FROM domains WHERE id = ?').run(domain.id);
    return domain;
  }

  updateSecuritySettings(
    domainId: string,
    ownerId: string,
    settings: { hstsEnabled?: boolean }
  ): DomainRow {
    const domain = this.getDomainOwnedBy(domainId, ownerId);
    if (typeof settings.hstsEnabled === 'boolean') {
      this.db
        .prepare('UPDATE domains SET hsts_enabled = ?, updated_at = ? WHERE id = ?')
        .run(settings.hstsEnabled ? 1 : 0, new Date().toISOString(), domain.id);
    }
    return this.getDomainOwnedBy(domain.id, ownerId);
  }

  private refreshManagedCaaSummary(domainId: string): void {
    const caaRows = this.db
      .prepare(`SELECT value FROM dns_records WHERE domain_id = ? AND type = 'CAA'`)
      .all(domainId) as Array<{ value: string }>;
    const evalRes = this.tlsProvisioner.evaluateCaaCompliance(caaRows.map((r) => r.value));
    this.db
      .prepare(
        `UPDATE domains SET caa_compliant = ?, caa_summary = ?, updated_at = ? WHERE id = ?`
      )
      .run(evalRes.compliant ? 1 : 0, evalRes.summary, new Date().toISOString(), domainId);
  }
}
