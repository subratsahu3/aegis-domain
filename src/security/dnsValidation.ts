import url from 'node:url';
import { assertIpAllowedForDnsTarget } from './ssrfGuard.js';

export const RESERVED_SUBDOMAIN_LABELS = new Set<string>([
  'www',
  'api',
  'admin',
  'administrator',
  'root',
  'system',
  'sysadmin',
  'postmaster',
  'hostmaster',
  'webmaster',
  'abuse',
  'security',
  'sec',
  'noc',
  'support',
  'billing',
  'status',
  'health',
  'metrics',
  'auth',
  'login',
  'signin',
  'signup',
  'sso',
  'oauth',
  'oidc',
  'ns',
  'ns1',
  'ns2',
  'ns3',
  'ns4',
  'dns',
  'mx',
  'mail',
  'smtp',
  'imap',
  'pop',
  'pop3',
  'ftp',
  'sftp',
  'ssh',
  'vpn',
  'proxy',
  'gateway',
  'cdn',
  'edge',
  'acme',
  'localhost',
  'internal',
  'intranet',
  'metadata',
  'cloud',
  '_acme-challenge',
  '_dmarc',
  '_domainkey',
  '_aegis-verify',
]);

export type DnsRecordType = 'A' | 'AAAA' | 'CNAME' | 'TXT' | 'MX' | 'CAA';

export interface ValidatedDnsRecordInput {
  name: string;
  type: DnsRecordType;
  value: string;
  ttl: number;
  priority: number | null;
}

const LABEL_REGEX = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const UNDERSCORE_RECORD_LABEL_REGEX = /^_?[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?$/;

export function normalizeDomainName(raw: string): string {
  const cleaned = raw.trim().replace(/\.+$/, '').toLowerCase();
  if (!cleaned || cleaned.length > 253) {
    throw new Error('Domain name must be between 1 and 253 characters.');
  }
  // Reject whitespace or control characters before IDNA conversion
  if (/[\s\u0000-\u001f\u007f]/.test(cleaned)) {
    throw new Error('Domain name contains invalid whitespace or control characters.');
  }

  // Convert IDN safely; reject mixed/invalid punycode abuse if conversion fails
  const ascii = url.domainToASCII(cleaned);
  if (!ascii || ascii.length > 253) {
    throw new Error('Domain name failed IDNA/ASCII normalization.');
  }
  return ascii.toLowerCase();
}

export function validateSubdomainLabel(rawLabel: string): string {
  const label = rawLabel.trim().toLowerCase();
  if (!label || label.length < 2 || label.length > 63) {
    throw new Error('Subdomain label must be between 2 and 63 characters.');
  }
  if (!LABEL_REGEX.test(label)) {
    throw new Error(
      'Subdomain label must start and end with [a-z0-9] and contain only lowercase letters, digits, or hyphens.'
    );
  }
  if (label.startsWith('xn--')) {
    throw new Error('Punycode (xn--) subdomain labels are disabled to prevent homograph spoofing.');
  }
  if (label.includes('--')) {
    throw new Error('Double-hyphen labels are reserved and disallowed.');
  }
  if (RESERVED_SUBDOMAIN_LABELS.has(label)) {
    throw new Error(`Subdomain label "${label}" is reserved by security policy.`);
  }
  return label;
}

export function validateCustomFqdn(rawFqdn: string, baseZone: string): string {
  const fqdn = normalizeDomainName(rawFqdn);
  const labels = fqdn.split('.');
  if (labels.length < 2) {
    throw new Error('Custom domain must be a valid fully qualified domain name (e.g. app.example.com).');
  }
  for (const label of labels) {
    if (!LABEL_REGEX.test(label)) {
      throw new Error(`Invalid DNS label "${label}" in custom domain "${fqdn}".`);
    }
  }
  const tld = labels[labels.length - 1] ?? '';
  if (/^\d+$/.test(tld) || tld.length < 2) {
    throw new Error('Custom domain must end with a valid top-level domain.');
  }
  if (fqdn === baseZone || fqdn.endsWith(`.${baseZone}`)) {
    throw new Error(`Use managed subdomain claiming for names under "${baseZone}".`);
  }
  if (
    fqdn === 'localhost' ||
    fqdn.endsWith('.localhost') ||
    fqdn.endsWith('.local') ||
    fqdn.endsWith('.internal')
  ) {
    throw new Error('Local/internal hostnames cannot be registered as custom domains.');
  }
  return fqdn;
}

export function validateFqdnTarget(rawTarget: string): string {
  const fqdn = normalizeDomainName(rawTarget);
  const labels = fqdn.split('.');
  if (labels.length < 2) {
    throw new Error(`Target hostname "${fqdn}" must be a valid FQDN.`);
  }
  for (const label of labels) {
    if (!LABEL_REGEX.test(label)) {
      throw new Error(`Invalid DNS label "${label}" in target "${fqdn}".`);
    }
  }
  if (fqdn === 'localhost' || fqdn.endsWith('.localhost') || fqdn.endsWith('.internal')) {
    throw new Error(`Target hostname "${fqdn}" resolves to a restricted internal namespace.`);
  }
  return fqdn;
}

export function validateDnsRecordName(rawName: string): string {
  const name = rawName.trim().toLowerCase().replace(/\.+$/, '');
  if (name === '' || name === '@') {
    return '@';
  }
  if (name === '*') {
    return '*';
  }
  const parts = name.split('.');
  if (parts.length > 8) {
    throw new Error('Record name depth exceeds maximum allowed labels (8).');
  }
  for (let i = 0; i < parts.length; i++) {
    const part = parts[i] ?? '';
    if (i === 0 && part === '*') continue;
    if (!UNDERSCORE_RECORD_LABEL_REGEX.test(part)) {
      throw new Error(`Invalid DNS record name label "${part}".`);
    }
  }
  return parts.join('.');
}

export function validateCaaValue(rawValue: string, allowedIssuers: string[]): string {
  const trimmed = rawValue.trim();
  const match = /^(0|128)\s+(issue|issuewild|iodef)\s+"([^"]+)"$/i.exec(trimmed);
  if (!match) {
    throw new Error(
      'CAA value must match `<flags: 0|128> <tag: issue|issuewild|iodef> "<value>"`, e.g. `0 issue "letsencrypt.org"`.'
    );
  }
  const flags = match[1] ?? '0';
  const tag = (match[2] ?? '').toLowerCase();
  const tagValue = (match[3] ?? '').trim();

  if (!tagValue || tagValue.length > 255 || /["\\\r\n]/.test(tagValue)) {
    throw new Error('Invalid CAA tag value.');
  }

  if ((tag === 'issue' || tag === 'issuewild') && tagValue !== ';') {
    const issuerHost = tagValue.split(';')[0]?.trim().toLowerCase() ?? '';
    if (!allowedIssuers.includes(issuerHost)) {
      throw new Error(
        `CAA issuer "${issuerHost}" is not in allowed issuers policy (${allowedIssuers.join(', ')}).`
      );
    }
  }

  if (tag === 'iodef') {
    const lower = tagValue.toLowerCase();
    if (!lower.startsWith('mailto:') && !lower.startsWith('https://')) {
      throw new Error('CAA iodef value must begin with mailto: or https://.');
    }
  }

  return `${flags} ${tag} "${tagValue}"`;
}

export function validateDnsRecordInput(
  input: {
    name: string;
    type: DnsRecordType;
    value: string;
    ttl: number;
    priority?: number | null;
  },
  domainFqdn: string,
  options: { allowPrivateIps: boolean; allowedCaaIssuers: string[] }
): ValidatedDnsRecordInput {
  const name = validateDnsRecordName(input.name);
  const ttl = Math.trunc(input.ttl);
  if (!Number.isInteger(ttl) || ttl < 60 || ttl > 86400) {
    throw new Error('TTL must be between 60 and 86400 seconds.');
  }

  const rawValue = input.value.trim();
  if (!rawValue) {
    throw new Error('Record value cannot be empty.');
  }

  switch (input.type) {
    case 'A': {
      assertIpAllowedForDnsTarget(rawValue, 4, options.allowPrivateIps);
      return { name, type: 'A', value: rawValue, ttl, priority: null };
    }
    case 'AAAA': {
      assertIpAllowedForDnsTarget(rawValue, 6, options.allowPrivateIps);
      return { name, type: 'AAAA', value: rawValue, ttl, priority: null };
    }
    case 'CNAME': {
      if (name === '@') {
        throw new Error('CNAME records are not allowed at the zone apex (@) per RFC 1034.');
      }
      const target = validateFqdnTarget(rawValue);
      const fullRecordName = `${name}.${domainFqdn}`;
      if (target === fullRecordName || target === domainFqdn) {
        throw new Error('CNAME target cannot point to itself (loop protection).');
      }
      return { name, type: 'CNAME', value: target, ttl, priority: null };
    }
    case 'TXT': {
      if (rawValue.length > 512) {
        throw new Error('TXT record value exceeds 512 characters.');
      }
      if (/[\u0000-\u001f\u007f]/.test(rawValue)) {
        throw new Error('TXT record contains invalid control characters.');
      }
      return { name, type: 'TXT', value: rawValue, ttl, priority: null };
    }
    case 'MX': {
      const target = validateFqdnTarget(rawValue);
      const priority = input.priority ?? 10;
      if (!Number.isInteger(priority) || priority < 0 || priority > 65535) {
        throw new Error('MX priority must be an integer between 0 and 65535.');
      }
      return { name, type: 'MX', value: target, ttl, priority };
    }
    case 'CAA': {
      const caa = validateCaaValue(rawValue, options.allowedCaaIssuers);
      return { name, type: 'CAA', value: caa, ttl, priority: null };
    }
  }
}
