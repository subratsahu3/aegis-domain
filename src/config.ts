import crypto from 'node:crypto';
import { z } from 'zod';

const envSchema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  HOST: z.string().min(1).default('127.0.0.1'),
  PORT: z.coerce.number().int().min(0).max(65535).default(3000),
  DB_PATH: z.string().min(1).optional(),
  TRUST_PROXY: z
    .enum(['true', 'false'])
    .optional(),
  SESSION_SECRET: z.string().optional(),
  BASE_ZONE: z
    .string()
    .min(3)
    .default('aegis.example.net')
    .transform((v) => v.trim().toLowerCase().replace(/\.+$/, '')),
  ALLOW_PRIVATE_IPS: z
    .enum(['true', 'false'])
    .default('false')
    .transform((v) => v === 'true'),
  REQUIRE_DNSSEC_FOR_CUSTOM_DOMAINS: z
    .enum(['true', 'false'])
    .default('false')
    .transform((v) => v === 'true'),
  ALLOWED_CAA_ISSUERS: z
    .string()
    .default('letsencrypt.org,pki.goog,digicert.com')
    .transform((v) =>
      v
        .split(',')
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean)
    ),
  DEFAULT_CAA_ISSUER: z.string().min(3).default('letsencrypt.org'),
  DEFAULT_CAA_IODEF: z.string().email().default('security@aegis.example.net'),
  DNS_RESOLVERS: z
    .string()
    .default('1.1.1.1,9.9.9.9')
    .transform((v) =>
      v
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean)
    ),
  DOH_ENDPOINT: z.string().url().default('https://cloudflare-dns.com/dns-query'),
  CORS_ORIGINS: z
    .string()
    .default('http://127.0.0.1:3000,http://localhost:3000')
    .transform((v) =>
      v
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean)
    ),
  MAX_DOMAINS_PER_USER: z.coerce.number().int().min(1).max(1000).default(10),
  MAX_RECORDS_PER_DOMAIN: z.coerce.number().int().min(1).max(1000).default(50),
  RATE_LIMIT_MAX: z.coerce.number().int().min(10).max(10000).default(120),
  RATE_LIMIT_WINDOW_MS: z.coerce.number().int().min(1000).default(60_000),
  CHALLENGE_TTL_MINUTES: z.coerce.number().int().min(5).max(1440).default(60),
});

export interface AppConfig {
  nodeEnv: 'development' | 'test' | 'production';
  host: string;
  port: number;
  dbPath: string;
  trustProxy: boolean;
  sessionSecret: string;
  baseZone: string;
  allowPrivateIps: boolean;
  requireDnssecForCustomDomains: boolean;
  allowedCaaIssuers: string[];
  defaultCaaIssuer: string;
  defaultCaaIodef: string;
  dnsResolvers: string[];
  dohEndpoint: string;
  corsOrigins: string[];
  maxDomainsPerUser: number;
  maxRecordsPerDomain: number;
  rateLimitMax: number;
  rateLimitWindowMs: number;
  challengeTtlMinutes: number;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): AppConfig {
  const parsed = envSchema.parse(env);
  const isVercel = Boolean(env.VERCEL);

  let sessionSecret = parsed.SESSION_SECRET;
  if (!sessionSecret || sessionSecret.length < 32) {
    if (parsed.NODE_ENV === 'production') {
      throw new Error(
        'FATAL: SESSION_SECRET must be set and at least 32 characters in production.'
      );
    }
    sessionSecret = crypto.randomBytes(48).toString('hex');
  }

  const dbPath =
    parsed.DB_PATH ?? (isVercel ? '/tmp/aegis-domain.sqlite' : './data/aegis-domain.sqlite');
  const trustProxy = parsed.TRUST_PROXY ? parsed.TRUST_PROXY === 'true' : isVercel;

  const corsOrigins = [...parsed.CORS_ORIGINS];
  for (const hostVar of [env.VERCEL_URL, env.VERCEL_BRANCH_URL, env.VERCEL_PROJECT_PRODUCTION_URL]) {
    if (hostVar) {
      const origin = hostVar.startsWith('http') ? hostVar : `https://${hostVar}`;
      if (!corsOrigins.includes(origin)) {
        corsOrigins.push(origin);
      }
    }
  }

  return {
    nodeEnv: parsed.NODE_ENV,
    host: parsed.HOST,
    port: parsed.PORT,
    dbPath,
    trustProxy,
    sessionSecret,
    baseZone: parsed.BASE_ZONE,
    allowPrivateIps: parsed.ALLOW_PRIVATE_IPS,
    requireDnssecForCustomDomains: parsed.REQUIRE_DNSSEC_FOR_CUSTOM_DOMAINS,
    allowedCaaIssuers: parsed.ALLOWED_CAA_ISSUERS,
    defaultCaaIssuer: parsed.DEFAULT_CAA_ISSUER,
    defaultCaaIodef: parsed.DEFAULT_CAA_IODEF,
    dnsResolvers: parsed.DNS_RESOLVERS,
    dohEndpoint: parsed.DOH_ENDPOINT,
    corsOrigins,
    maxDomainsPerUser: parsed.MAX_DOMAINS_PER_USER,
    maxRecordsPerDomain: parsed.MAX_RECORDS_PER_DOMAIN,
    rateLimitMax: parsed.RATE_LIMIT_MAX,
    rateLimitWindowMs: parsed.RATE_LIMIT_WINDOW_MS,
    challengeTtlMinutes: parsed.CHALLENGE_TTL_MINUTES,
  };
}
