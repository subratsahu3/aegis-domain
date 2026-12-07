import dns from 'node:dns';

export interface DnssecAndCaaReport {
  dnssecValidated: boolean;
  dnssecStatus: 'validated' | 'unsigned' | 'bogus_or_unchecked';
  caaRecords: string[];
  lookupError?: string;
}

export interface DnsLookupProvider {
  resolveTxt(fqdn: string): Promise<string[]>;
  checkDnssecAndCaa(fqdn: string): Promise<DnssecAndCaaReport>;
}

interface DohAnswer {
  name: string;
  type: number;
  TTL: number;
  data: string;
}

interface DohResponse {
  Status: number;
  AD?: boolean;
  Answer?: DohAnswer[];
}

export class TrustedDnsLookupProvider implements DnsLookupProvider {
  private readonly resolver: dns.promises.Resolver;

  constructor(
    resolvers: string[],
    private readonly dohEndpoint: string
  ) {
    this.resolver = new dns.promises.Resolver();
    if (resolvers.length > 0) {
      this.resolver.setServers(resolvers);
    }
  }

  async resolveTxt(fqdn: string): Promise<string[]> {
    // Primary: direct DNS query to pinned public resolvers (no HTTP SSRF possible)
    try {
      const records = await this.resolver.resolveTxt(fqdn);
      return records.map((chunks) => chunks.join('')).filter(Boolean);
    } catch {
      // Fallback: trusted operator-configured DoH endpoint
      const doh = await this.queryDoh(fqdn, 'TXT');
      if (!doh || !doh.Answer) return [];
      return doh.Answer.filter((a) => a.type === 16).map((a) =>
        a.data.replace(/^"|"$/g, '').replace(/"\s*"/g, '')
      );
    }
  }

  async checkDnssecAndCaa(fqdn: string): Promise<DnssecAndCaaReport> {
    try {
      // Query A/SOA with DO=1 via trusted DoH to read Authentic Data (AD) DNSSEC flag
      const [soaResp, caaResp] = await Promise.all([
        this.queryDoh(fqdn, 'SOA'),
        this.queryDoh(fqdn, 'CAA'),
      ]);

      const dnssecValidated = Boolean(soaResp?.AD);
      const dnssecStatus: DnssecAndCaaReport['dnssecStatus'] = soaResp
        ? dnssecValidated
          ? 'validated'
          : 'unsigned'
        : 'bogus_or_unchecked';

      const caaRecords = (caaResp?.Answer ?? [])
        .filter((a) => a.type === 257)
        .map((a) => a.data.trim())
        .filter(Boolean);

      return {
        dnssecValidated,
        dnssecStatus,
        caaRecords,
      };
    } catch (err) {
      return {
        dnssecValidated: false,
        dnssecStatus: 'bogus_or_unchecked',
        caaRecords: [],
        lookupError: err instanceof Error ? err.message : 'DNSSEC/CAA lookup failed',
      };
    }
  }

  private async queryDoh(fqdn: string, type: 'TXT' | 'SOA' | 'CAA'): Promise<DohResponse | null> {
    const endpoint = new URL(this.dohEndpoint);
    if (endpoint.protocol !== 'https:') {
      throw new Error('DoH endpoint must use HTTPS.');
    }
    endpoint.searchParams.set('name', fqdn);
    endpoint.searchParams.set('type', type);
    endpoint.searchParams.set('do', '1');

    const response = await fetch(endpoint.toString(), {
      method: 'GET',
      headers: {
        Accept: 'application/dns-json',
      },
      redirect: 'error',
      signal: AbortSignal.timeout(5000),
    });

    if (!response.ok) {
      return null;
    }
    return (await response.json()) as DohResponse;
  }
}
