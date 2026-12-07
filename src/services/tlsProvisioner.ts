import crypto from 'node:crypto';
import type { SqliteDb } from '../db/database.js';
import type { AppConfig } from '../config.js';

export interface TlsCertificateRecord {
  id: string;
  domain_id: string;
  fqdn: string;
  provider: string;
  serial_number: string;
  fingerprint_sha256: string;
  status: 'issued' | 'revoked' | 'expired';
  issued_at: string;
  expires_at: string;
}

export interface TlsProvisionResult {
  issued: boolean;
  issuer: string;
  expiresAt: string | null;
  reason?: string;
  certificate?: TlsCertificateRecord;
}

export class TlsProvisioner {
  constructor(
    private readonly db: SqliteDb,
    private readonly config: AppConfig
  ) {}

  evaluateCaaCompliance(caaRecords: string[]): { compliant: boolean; summary: string } {
    if (caaRecords.length === 0) {
      return { compliant: true, summary: 'no_caa_restriction (open)' };
    }
    const issueValues = caaRecords
      .map((rec) => {
        const m = /\b(issue|issuewild)\s+"?([^"\s;]+)/i.exec(rec);
        return m ? (m[2] ?? '').toLowerCase() : null;
      })
      .filter((v): v is string => v !== null);

    if (issueValues.length === 0) {
      return { compliant: true, summary: caaRecords.join('; ') };
    }

    const matchesAllowed = issueValues.some((issuer) =>
      this.config.allowedCaaIssuers.includes(issuer)
    );
    return {
      compliant: matchesAllowed,
      summary: caaRecords.join('; '),
    };
  }

  provisionForDomain(
    domainId: string,
    fqdn: string,
    caaCompliant: boolean
  ): TlsProvisionResult {
    if (!caaCompliant) {
      const reason = `CAA policy blocks configured issuers (${this.config.allowedCaaIssuers.join(', ')})`;
      this.db
        .prepare(
          `UPDATE domains
           SET tls_status = 'failed', tls_issuer = NULL, tls_expires_at = NULL, updated_at = ?
           WHERE id = ?`
        )
        .run(new Date().toISOString(), domainId);
      return { issued: false, issuer: this.config.defaultCaaIssuer, expiresAt: null, reason };
    }

    const now = new Date();
    const expires = new Date(now.getTime() + 90 * 24 * 60 * 60 * 1000);
    const serialNumber = crypto.randomBytes(16).toString('hex');
    const fingerprintSha256 = crypto
      .createHash('sha256')
      .update(`${fqdn}:${serialNumber}:${now.toISOString()}`)
      .digest('hex');

    // Mark any prior issued cert as expired/superseded
    this.db
      .prepare(
        `UPDATE tls_certificates SET status = 'expired' WHERE domain_id = ? AND status = 'issued'`
      )
      .run(domainId);

    const cert: TlsCertificateRecord = {
      id: crypto.randomUUID(),
      domain_id: domainId,
      fqdn,
      provider: `acme-dns01:${this.config.defaultCaaIssuer}`,
      serial_number: serialNumber,
      fingerprint_sha256: fingerprintSha256,
      status: 'issued',
      issued_at: now.toISOString(),
      expires_at: expires.toISOString(),
    };

    this.db
      .prepare(
        `INSERT INTO tls_certificates
         (id, domain_id, fqdn, provider, serial_number, fingerprint_sha256, status, issued_at, expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        cert.id,
        cert.domain_id,
        cert.fqdn,
        cert.provider,
        cert.serial_number,
        cert.fingerprint_sha256,
        cert.status,
        cert.issued_at,
        cert.expires_at
      );

    this.db
      .prepare(
        `UPDATE domains
         SET tls_status = 'issued', tls_issuer = ?, tls_expires_at = ?, updated_at = ?
         WHERE id = ?`
      )
      .run(this.config.defaultCaaIssuer, expires.toISOString(), now.toISOString(), domainId);

    return {
      issued: true,
      issuer: this.config.defaultCaaIssuer,
      expiresAt: expires.toISOString(),
      certificate: cert,
    };
  }

  getLatestCertificate(domainId: string): TlsCertificateRecord | null {
    const row = this.db
      .prepare(
        `SELECT id, domain_id, fqdn, provider, serial_number, fingerprint_sha256, status, issued_at, expires_at
         FROM tls_certificates
         WHERE domain_id = ?
         ORDER BY issued_at DESC
         LIMIT 1`
      )
      .get(domainId) as TlsCertificateRecord | undefined;
    return row ?? null;
  }
}
