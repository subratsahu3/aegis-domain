import net from 'node:net';

export interface IpSafetyResult {
  valid: boolean;
  version: 4 | 6 | null;
  blocked: boolean;
  reason?: string;
}

function ipv4ToInt(ip: string): number {
  const parts = ip.split('.');
  if (parts.length !== 4) return -1;
  let result = 0;
  for (const part of parts) {
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) return -1;
    result = (result << 8) | n;
  }
  return result >>> 0;
}

function inCidr4(ipInt: number, base: string, prefixLen: number): boolean {
  const baseInt = ipv4ToInt(base);
  if (baseInt < 0) return false;
  const mask = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0;
  return (ipInt & mask) === (baseInt & mask);
}

const BLOCKED_V4_RANGES: ReadonlyArray<[string, number, string]> = [
  ['0.0.0.0', 8, 'unspecified/this-network (0.0.0.0/8)'],
  ['10.0.0.0', 8, 'RFC 1918 private network (10.0.0.0/8)'],
  ['100.64.0.0', 10, 'RFC 6598 CGNAT shared address space (100.64.0.0/10)'],
  ['127.0.0.0', 8, 'loopback address (127.0.0.0/8)'],
  ['169.254.0.0', 16, 'link-local / cloud metadata (169.254.0.0/16)'],
  ['172.16.0.0', 12, 'RFC 1918 private network (172.16.0.0/12)'],
  ['192.0.0.0', 24, 'IETF protocol assignments (192.0.0.0/24)'],
  ['192.0.2.0', 24, 'TEST-NET-1 documentation (192.0.2.0/24)'],
  ['192.88.99.0', 24, 'deprecated 6to4 relay (192.88.99.0/24)'],
  ['192.168.0.0', 16, 'RFC 1918 private network (192.168.0.0/16)'],
  ['198.18.0.0', 15, 'benchmarking network (198.18.0.0/15)'],
  ['198.51.100.0', 24, 'TEST-NET-2 documentation (198.51.100.0/24)'],
  ['203.0.113.0', 24, 'TEST-NET-3 documentation (203.0.113.0/24)'],
  ['224.0.0.0', 4, 'multicast address (224.0.0.0/4)'],
  ['240.0.0.0', 4, 'reserved / broadcast address (240.0.0.0/4)'],
];

function expandIpv6(raw: string): number[] | null {
  const withoutZone = raw.split('%')[0] ?? raw;
  const lower = withoutZone.toLowerCase();

  // Handle embedded IPv4 tail (e.g. ::ffff:127.0.0.1)
  const lastColon = lower.lastIndexOf(':');
  let v6Str = lower;
  let embeddedV4Words: [number, number] | null = null;
  if (lastColon !== -1 && lower.slice(lastColon + 1).includes('.')) {
    const v4Part = lower.slice(lastColon + 1);
    if (net.isIPv4(v4Part) === false) return null;
    const octets = v4Part.split('.').map(Number);
    if (octets.length !== 4) return null;
    embeddedV4Words = [
      ((octets[0] ?? 0) << 8) | (octets[1] ?? 0),
      ((octets[2] ?? 0) << 8) | (octets[3] ?? 0),
    ];
    v6Str = lower.slice(0, lastColon + 1) + '0:0';
  }

  const halves = v6Str.split('::');
  if (halves.length > 2) return null;

  const left = halves[0] ? halves[0].split(':').filter(Boolean) : [];
  const right = halves[1] ? halves[1].split(':').filter(Boolean) : [];

  const totalExplicit = left.length + right.length;
  if (halves.length === 1 && totalExplicit !== 8) return null;
  if (halves.length === 2 && totalExplicit >= 8) return null;

  const missing = 8 - totalExplicit;
  const groups = [
    ...left,
    ...Array.from({ length: missing }, () => '0'),
    ...right,
  ];
  if (groups.length !== 8) return null;

  const words: number[] = [];
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    words.push(parseInt(g, 16));
  }

  if (embeddedV4Words) {
    words[6] = embeddedV4Words[0];
    words[7] = embeddedV4Words[1];
  }

  return words;
}

function checkIpv4(ip: string): IpSafetyResult {
  const ipInt = ipv4ToInt(ip);
  if (ipInt < 0) {
    return { valid: false, version: null, blocked: true, reason: 'Invalid IPv4 address' };
  }
  for (const [base, prefix, reason] of BLOCKED_V4_RANGES) {
    if (inCidr4(ipInt, base, prefix)) {
      return { valid: true, version: 4, blocked: true, reason };
    }
  }
  return { valid: true, version: 4, blocked: false };
}

function checkIpv6(ip: string): IpSafetyResult {
  const words = expandIpv6(ip);
  if (!words || words.length !== 8) {
    return { valid: false, version: null, blocked: true, reason: 'Invalid IPv6 address' };
  }

  const w0 = words[0] ?? 0;
  const w1 = words[1] ?? 0;
  const w2 = words[2] ?? 0;
  const w3 = words[3] ?? 0;
  const w4 = words[4] ?? 0;
  const w5 = words[5] ?? 0;
  const w6 = words[6] ?? 0;
  const w7 = words[7] ?? 0;

  // Unspecified ::
  if (words.every((w) => w === 0)) {
    return { valid: true, version: 6, blocked: true, reason: 'IPv6 unspecified address (::)' };
  }
  // Loopback ::1
  if (w0 === 0 && w1 === 0 && w2 === 0 && w3 === 0 && w4 === 0 && w5 === 0 && w6 === 0 && w7 === 1) {
    return { valid: true, version: 6, blocked: true, reason: 'IPv6 loopback address (::1)' };
  }
  // IPv4-mapped ::ffff:0:0/96
  if (w0 === 0 && w1 === 0 && w2 === 0 && w3 === 0 && w4 === 0 && w5 === 0xffff) {
    const mappedV4 = `${(w6 >> 8) & 0xff}.${w6 & 0xff}.${(w7 >> 8) & 0xff}.${w7 & 0xff}`;
    const v4Res = checkIpv4(mappedV4);
    if (v4Res.blocked) {
      return {
        valid: true,
        version: 6,
        blocked: true,
        reason: `IPv4-mapped IPv6 targets blocked IPv4: ${v4Res.reason ?? mappedV4}`,
      };
    }
  }
  // NAT64 64:ff9b::/96
  if (w0 === 0x0064 && w1 === 0xff9b && w2 === 0 && w3 === 0 && w4 === 0 && w5 === 0) {
    const mappedV4 = `${(w6 >> 8) & 0xff}.${w6 & 0xff}.${(w7 >> 8) & 0xff}.${w7 & 0xff}`;
    const v4Res = checkIpv4(mappedV4);
    if (v4Res.blocked) {
      return {
        valid: true,
        version: 6,
        blocked: true,
        reason: `NAT64 IPv6 targets blocked IPv4: ${v4Res.reason ?? mappedV4}`,
      };
    }
  }
  // Unique local fc00::/7
  if ((w0 & 0xfe00) === 0xfc00) {
    return { valid: true, version: 6, blocked: true, reason: 'IPv6 unique local address (fc00::/7)' };
  }
  // Link-local fe80::/10
  if ((w0 & 0xffc0) === 0xfe80) {
    return { valid: true, version: 6, blocked: true, reason: 'IPv6 link-local address (fe80::/10)' };
  }
  // Multicast ff00::/8
  if ((w0 & 0xff00) === 0xff00) {
    return { valid: true, version: 6, blocked: true, reason: 'IPv6 multicast address (ff00::/8)' };
  }
  // Documentation 2001:db8::/32
  if (w0 === 0x2001 && w1 === 0x0db8) {
    return { valid: true, version: 6, blocked: true, reason: 'IPv6 documentation range (2001:db8::/32)' };
  }

  return { valid: true, version: 6, blocked: false };
}

export function inspectIpAddress(ip: string): IpSafetyResult {
  const trimmed = ip.trim();
  const version = net.isIP(trimmed);
  if (version === 4) return checkIpv4(trimmed);
  if (version === 6) return checkIpv6(trimmed);
  return { valid: false, version: null, blocked: true, reason: 'Not a valid IPv4 or IPv6 literal' };
}

export function assertIpAllowedForDnsTarget(
  ip: string,
  expectedVersion: 4 | 6,
  allowPrivateIps: boolean
): void {
  const res = inspectIpAddress(ip);
  if (!res.valid || res.version !== expectedVersion) {
    throw new Error(`Invalid IPv${expectedVersion} address: "${ip}"`);
  }
  if (res.blocked && !allowPrivateIps) {
    throw new Error(`SSRF/Security policy rejected IP "${ip}": ${res.reason ?? 'non-public IP'}`);
  }
}
