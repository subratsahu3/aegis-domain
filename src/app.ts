import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import Fastify, { type FastifyInstance, type FastifyReply, type FastifyRequest } from 'fastify';
import cors from '@fastify/cors';
import helmet from '@fastify/helmet';
import rateLimit from '@fastify/rate-limit';
import { z, ZodError } from 'zod';
import { loadConfig, type AppConfig } from './config.js';
import { openDatabase, type SqliteDb } from './db/database.js';
import {
  ALL_USER_SCOPES,
  authenticateAuthorizationHeader,
  generateApiKey,
  hashPassword,
  hasScope,
  signSessionToken,
  verifyPassword,
  type AuthActor,
  type Scope,
} from './security/auth.js';
import { AuditService } from './services/audit.js';
import { TrustedDnsLookupProvider, type DnsLookupProvider } from './services/dnsLookup.js';
import { DomainError, DomainService } from './services/domainService.js';
import { TlsProvisioner } from './services/tlsProvisioner.js';

export interface BuildAppOptions {
  config?: AppConfig;
  db?: SqliteDb;
  dnsLookup?: DnsLookupProvider;
}

const registerSchema = z.object({
  email: z.string().trim().email().max(254).transform((s) => s.toLowerCase()),
  password: z
    .string()
    .min(10, 'Password must be at least 10 characters.')
    .max(128)
    .refine(
      (p) => /[a-z]/.test(p) && /[A-Z]/.test(p) && /\d/.test(p),
      'Password must include lowercase, uppercase, and at least one digit.'
    ),
});

const loginSchema = z.object({
  email: z.string().trim().email().max(254).transform((s) => s.toLowerCase()),
  password: z.string().min(1).max(128),
});

const createApiKeySchema = z.object({
  name: z.string().trim().min(2).max(64),
  scopes: z
    .array(
      z.enum([
        'domains:read',
        'domains:write',
        'dns:write',
        'verify:run',
        'keys:manage',
        'audit:read',
      ])
    )
    .min(1)
    .default([...ALL_USER_SCOPES]),
  expiresInDays: z.number().int().min(1).max(365).optional(),
});

const claimSubdomainSchema = z.object({
  label: z.string().trim().min(2).max(63),
  hstsEnabled: z.boolean().optional(),
});

const registerCustomDomainSchema = z.object({
  fqdn: z.string().trim().min(3).max(253),
  hstsEnabled: z.boolean().optional(),
});

const createDnsRecordSchema = z.object({
  name: z.string().trim().min(1).max(253).default('@'),
  type: z.enum(['A', 'AAAA', 'CNAME', 'TXT', 'MX', 'CAA']),
  value: z.string().trim().min(1).max(512),
  ttl: z.coerce.number().int().min(60).max(86400).default(300),
  priority: z.coerce.number().int().min(0).max(65535).nullable().optional(),
  proxied: z.boolean().optional(),
});

const securityPatchSchema = z.object({
  hstsEnabled: z.boolean(),
});

function requireActor(
  db: SqliteDb,
  config: AppConfig,
  requiredScope?: Scope
) {
  return async (request: FastifyRequest, reply: FastifyReply): Promise<AuthActor | void> => {
    const actor = authenticateAuthorizationHeader(
      db,
      config.sessionSecret,
      request.headers.authorization
    );
    if (!actor) {
      return reply.status(401).send({
        error: 'Unauthorized',
        message: 'Valid Bearer session token or API key required.',
      });
    }
    if (requiredScope && !hasScope(actor, requiredScope)) {
      return reply.status(403).send({
        error: 'Forbidden',
        message: `Missing required scope: ${requiredScope}`,
      });
    }
    (request as FastifyRequest & { actor?: AuthActor }).actor = actor;
  };
}

function getActor(request: FastifyRequest): AuthActor {
  const actor = (request as FastifyRequest & { actor?: AuthActor }).actor;
  if (!actor) {
    throw new Error('Auth actor missing on authenticated route');
  }
  return actor;
}

export async function buildApp(options: BuildAppOptions = {}): Promise<{
  app: FastifyInstance;
  db: SqliteDb;
  config: AppConfig;
}> {
  const config = options.config ?? loadConfig();
  const db = options.db ?? openDatabase(config.dbPath);
  const ownsDb = !options.db;
  const dnsLookup =
    options.dnsLookup ?? new TrustedDnsLookupProvider(config.dnsResolvers, config.dohEndpoint);

  const audit = new AuditService(db);
  const tlsProvisioner = new TlsProvisioner(db, config);
  const domainService = new DomainService(db, config, dnsLookup, tlsProvisioner);

  const app = Fastify({
    logger: config.nodeEnv === 'development',
    bodyLimit: 64 * 1024, // 64 KB strict payload limit
    trustProxy: config.trustProxy,
  });

  if (ownsDb) {
    app.addHook('onClose', async () => {
      db.close();
    });
  }

  await app.register(helmet, {
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'"],
        styleSrc: ["'self'"],
        imgSrc: ["'self'", 'data:'],
        connectSrc: ["'self'"],
        objectSrc: ["'none'"],
        frameAncestors: ["'none'"],
        baseUri: ["'self'"],
        formAction: ["'self'"],
      },
    },
    hsts:
      config.nodeEnv === 'production'
        ? { maxAge: 31536000, includeSubDomains: true, preload: true }
        : false,
  });

  await app.register(cors, {
    origin: (origin, cb) => {
      if (!origin) {
        cb(null, true);
        return;
      }
      if (config.corsOrigins.includes(origin)) {
        cb(null, true);
        return;
      }
      cb(new Error('Origin not allowed by CORS policy'), false);
    },
    methods: ['GET', 'POST', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization'],
  });

  await app.register(rateLimit, {
    max: config.rateLimitMax,
    timeWindow: config.rateLimitWindowMs,
  });

  const currentDir = path.dirname(fileURLToPath(import.meta.url));
  const publicDir = path.resolve(currentDir, '../public');
  if (!process.env.VERCEL && fs.existsSync(publicDir)) {
    const { default: fastifyStatic } = await import('@fastify/static');
    await app.register(fastifyStatic, {
      root: publicDir,
      prefix: '/',
      dotfiles: 'ignore',
    });
  }

  app.setErrorHandler((err, _request, reply) => {
    if (err instanceof ZodError) {
      return reply.status(400).send({
        error: 'ValidationError',
        message: err.issues[0]?.message ?? 'Invalid request payload',
        issues: err.issues.map((i) => ({ path: i.path.join('.'), message: i.message })),
      });
    }
    if (err instanceof DomainError) {
      return reply.status(err.statusCode).send({
        error: 'DomainError',
        message: err.message,
      });
    }
    const statusCode =
      typeof (err as { statusCode?: unknown }).statusCode === 'number'
        ? (err as { statusCode: number }).statusCode
        : 500;
    if (statusCode >= 500) {
      app.log.error(err);
      return reply.status(500).send({
        error: 'InternalServerError',
        message:
          config.nodeEnv === 'production'
            ? 'An unexpected internal error occurred.'
            : err instanceof Error
              ? err.message
              : 'Internal error',
      });
    }
    return reply.status(statusCode).send({
      error: 'RequestError',
      message: err instanceof Error ? err.message : 'Request failed',
    });
  });

  // Health & public policy endpoint
  app.get('/health', async () => ({
    status: 'ok',
    service: 'aegis-domain',
    baseZone: config.baseZone,
    securityPolicy: {
      ssrfProtection: !config.allowPrivateIps,
      requireDnssecForCustomDomains: config.requireDnssecForCustomDomains,
      allowedCaaIssuers: config.allowedCaaIssuers,
      defaultCaaIssuer: config.defaultCaaIssuer,
    },
    timestamp: new Date().toISOString(),
  }));

  // --- Auth Routes ---
  app.post(
    '/api/auth/register',
    {
      config: {
        rateLimit: {
          max: 20,
          timeWindow: 60_000,
        },
      },
    },
    async (request, reply) => {
      const body = registerSchema.parse(request.body);
      const existing = db
        .prepare('SELECT id FROM users WHERE email = ?')
        .get(body.email) as { id: string } | undefined;
      if (existing) {
        audit.record({
          actorType: 'anonymous',
          ipAddress: request.ip,
          action: 'auth.register',
          targetType: 'user',
          outcome: 'denied',
          metadata: { email: body.email, reason: 'email_exists' },
        });
        return reply.status(409).send({
          error: 'Conflict',
          message: 'An account with this email already exists.',
        });
      }

      const id = crypto.randomUUID();
      const now = new Date().toISOString();
      const passwordHash = hashPassword(body.password);

      db.prepare(
        `INSERT INTO users (id, email, password_hash, role, is_active, created_at)
         VALUES (?, ?, ?, 'user', 1, ?)`
      ).run(id, body.email, passwordHash, now);

      const token = signSessionToken({ id, email: body.email, role: 'user' }, config.sessionSecret);
      audit.record({
        actorUserId: id,
        actorType: 'user',
        ipAddress: request.ip,
        action: 'auth.register',
        targetType: 'user',
        targetId: id,
        outcome: 'success',
      });

      return reply.status(201).send({
        token,
        user: { id, email: body.email, role: 'user', createdAt: now },
      });
    }
  );

  app.post(
    '/api/auth/login',
    {
      config: {
        rateLimit: {
          max: 30,
          timeWindow: 60_000,
        },
      },
    },
    async (request, reply) => {
      const body = loginSchema.parse(request.body);
      const user = db
        .prepare('SELECT id, email, password_hash, role, is_active, created_at FROM users WHERE email = ?')
        .get(body.email) as
        | {
            id: string;
            email: string;
            password_hash: string;
            role: 'user' | 'admin';
            is_active: number;
            created_at: string;
          }
        | undefined;

      if (!user || user.is_active !== 1 || !verifyPassword(body.password, user.password_hash)) {
        audit.record({
          actorUserId: user?.id ?? null,
          actorType: 'anonymous',
          ipAddress: request.ip,
          action: 'auth.login',
          targetType: 'user',
          targetId: user?.id ?? null,
          outcome: 'denied',
          metadata: { email: body.email },
        });
        return reply.status(401).send({
          error: 'Unauthorized',
          message: 'Invalid email or password.',
        });
      }

      const token = signSessionToken(
        { id: user.id, email: user.email, role: user.role },
        config.sessionSecret
      );
      audit.record({
        actorUserId: user.id,
        actorType: 'user',
        ipAddress: request.ip,
        action: 'auth.login',
        targetType: 'user',
        targetId: user.id,
        outcome: 'success',
      });

      return {
        token,
        user: {
          id: user.id,
          email: user.email,
          role: user.role,
          createdAt: user.created_at,
        },
      };
    }
  );

  app.get('/api/auth/me', { preHandler: requireActor(db, config) }, async (request) => {
    const actor = getActor(request);
    return {
      userId: actor.userId,
      email: actor.email,
      role: actor.role,
      actorType: actor.actorType,
      scopes: actor.scopes,
    };
  });

  // --- API Keys ---
  app.get(
    '/api/keys',
    { preHandler: requireActor(db, config, 'keys:manage') },
    async (request) => {
      const actor = getActor(request);
      const rows = db
        .prepare(
          `SELECT id, name, key_prefix, scopes, last_used_at, expires_at, revoked_at, created_at
           FROM api_keys
           WHERE user_id = ?
           ORDER BY created_at DESC`
        )
        .all(actor.userId);
      return { keys: rows };
    }
  );

  app.post(
    '/api/keys',
    { preHandler: requireActor(db, config, 'keys:manage') },
    async (request, reply) => {
      const actor = getActor(request);
      const body = createApiKeySchema.parse(request.body);
      const { rawKey, prefix, keyHash } = generateApiKey();
      const id = crypto.randomUUID();
      const now = new Date();
      const expiresAt = body.expiresInDays
        ? new Date(now.getTime() + body.expiresInDays * 24 * 60 * 60 * 1000).toISOString()
        : null;

      db.prepare(
        `INSERT INTO api_keys (id, user_id, name, key_prefix, key_hash, scopes, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(
        id,
        actor.userId,
        body.name,
        prefix,
        keyHash,
        body.scopes.join(','),
        expiresAt,
        now.toISOString()
      );

      audit.record({
        actorUserId: actor.userId,
        actorType: actor.actorType,
        ipAddress: request.ip,
        action: 'api_key.create',
        targetType: 'api_key',
        targetId: id,
        outcome: 'success',
        metadata: { name: body.name, scopes: body.scopes },
      });

      return reply.status(201).send({
        id,
        name: body.name,
        prefix,
        scopes: body.scopes,
        expiresAt,
        secretKey: rawKey,
        warning: 'Store this key securely now. It will never be shown again.',
      });
    }
  );

  app.delete(
    '/api/keys/:keyId',
    { preHandler: requireActor(db, config, 'keys:manage') },
    async (request, reply) => {
      const actor = getActor(request);
      const { keyId } = request.params as { keyId: string };
      const res = db
        .prepare(
          `UPDATE api_keys SET revoked_at = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL`
        )
        .run(new Date().toISOString(), keyId, actor.userId);

      if (res.changes === 0) {
        return reply.status(404).send({ error: 'NotFound', message: 'Active API key not found.' });
      }

      audit.record({
        actorUserId: actor.userId,
        actorType: actor.actorType,
        ipAddress: request.ip,
        action: 'api_key.revoke',
        targetType: 'api_key',
        targetId: keyId,
        outcome: 'success',
      });

      return { revoked: true, id: keyId };
    }
  );

  // --- Domains ---
  app.get(
    '/api/domains',
    { preHandler: requireActor(db, config, 'domains:read') },
    async (request) => {
      const actor = getActor(request);
      const domains = domainService.listDomainsForOwner(actor.userId).map((d) => ({
        ...d,
        challenge: d.kind === 'custom_domain' ? domainService.getLatestChallenge(d.id) : null,
        certificate: tlsProvisioner.getLatestCertificate(d.id),
      }));
      return { domains, baseZone: config.baseZone };
    }
  );

  app.post(
    '/api/domains/subdomain',
    { preHandler: requireActor(db, config, 'domains:write') },
    async (request, reply) => {
      const actor = getActor(request);
      const body = claimSubdomainSchema.parse(request.body);
      try {
        const result = domainService.claimManagedSubdomain(
          actor.userId,
          body.label,
          body.hstsEnabled ?? true
        );
        audit.record({
          actorUserId: actor.userId,
          actorType: actor.actorType,
          ipAddress: request.ip,
          action: 'domain.claim_subdomain',
          targetType: 'domain',
          targetId: result.domain.id,
          outcome: 'success',
          metadata: { fqdn: result.domain.fqdn },
        });
        return reply.status(201).send(result);
      } catch (err) {
        audit.record({
          actorUserId: actor.userId,
          actorType: actor.actorType,
          ipAddress: request.ip,
          action: 'domain.claim_subdomain',
          targetType: 'domain',
          outcome: err instanceof DomainError && err.statusCode < 500 ? 'denied' : 'error',
          metadata: {
            label: body.label,
            reason: err instanceof Error ? err.message : 'unknown',
          },
        });
        throw err;
      }
    }
  );

  app.post(
    '/api/domains/custom',
    { preHandler: requireActor(db, config, 'domains:write') },
    async (request, reply) => {
      const actor = getActor(request);
      const body = registerCustomDomainSchema.parse(request.body);
      try {
        const result = domainService.registerCustomDomain(
          actor.userId,
          body.fqdn,
          body.hstsEnabled ?? true
        );
        audit.record({
          actorUserId: actor.userId,
          actorType: actor.actorType,
          ipAddress: request.ip,
          action: 'domain.register_custom',
          targetType: 'domain',
          targetId: result.domain.id,
          outcome: 'success',
          metadata: { fqdn: result.domain.fqdn },
        });
        return reply.status(201).send(result);
      } catch (err) {
        audit.record({
          actorUserId: actor.userId,
          actorType: actor.actorType,
          ipAddress: request.ip,
          action: 'domain.register_custom',
          targetType: 'domain',
          outcome: err instanceof DomainError && err.statusCode < 500 ? 'denied' : 'error',
          metadata: {
            fqdn: body.fqdn,
            reason: err instanceof Error ? err.message : 'unknown',
          },
        });
        throw err;
      }
    }
  );

  app.get(
    '/api/domains/:domainId',
    { preHandler: requireActor(db, config, 'domains:read') },
    async (request) => {
      const actor = getActor(request);
      const { domainId } = request.params as { domainId: string };
      const domain = domainService.getDomainOwnedBy(
        domainId,
        actor.userId,
        actor.role === 'admin'
      );
      const records = domainService.listDnsRecords(
        domainId,
        actor.userId,
        actor.role === 'admin'
      );
      const challenge =
        domain.kind === 'custom_domain' ? domainService.getLatestChallenge(domainId) : null;
      const certificate = tlsProvisioner.getLatestCertificate(domainId);
      return { domain, records, challenge, certificate };
    }
  );

  app.post(
    '/api/domains/:domainId/verify',
    { preHandler: requireActor(db, config, 'verify:run') },
    async (request, reply) => {
      const actor = getActor(request);
      const { domainId } = request.params as { domainId: string };
      const result = await domainService.verifyCustomDomain(domainId, actor.userId);
      audit.record({
        actorUserId: actor.userId,
        actorType: actor.actorType,
        ipAddress: request.ip,
        action: 'domain.verify_custom',
        targetType: 'domain',
        targetId: domainId,
        outcome: result.verified ? 'success' : 'denied',
        metadata: {
          fqdn: result.domain.fqdn,
          verified: result.verified,
          dnssecValidated: result.dnssecValidated,
          caaCompliant: result.caaCompliant,
          reason: result.reason ?? null,
        },
      });
      if (!result.verified) {
        return reply.status(422).send(result);
      }
      return result;
    }
  );

  app.post(
    '/api/domains/:domainId/challenge/rotate',
    { preHandler: requireActor(db, config, 'verify:run') },
    async (request) => {
      const actor = getActor(request);
      const { domainId } = request.params as { domainId: string };
      const challenge = domainService.rotateChallenge(domainId, actor.userId);
      audit.record({
        actorUserId: actor.userId,
        actorType: actor.actorType,
        ipAddress: request.ip,
        action: 'domain.rotate_challenge',
        targetType: 'domain',
        targetId: domainId,
        outcome: 'success',
      });
      return { challenge };
    }
  );

  app.patch(
    '/api/domains/:domainId/security',
    { preHandler: requireActor(db, config, 'domains:write') },
    async (request) => {
      const actor = getActor(request);
      const { domainId } = request.params as { domainId: string };
      const body = securityPatchSchema.parse(request.body);
      const domain = domainService.updateSecuritySettings(domainId, actor.userId, {
        hstsEnabled: body.hstsEnabled,
      });
      audit.record({
        actorUserId: actor.userId,
        actorType: actor.actorType,
        ipAddress: request.ip,
        action: 'domain.update_security',
        targetType: 'domain',
        targetId: domainId,
        outcome: 'success',
        metadata: { hstsEnabled: body.hstsEnabled },
      });
      return { domain };
    }
  );

  app.post(
    '/api/domains/:domainId/tls/renew',
    { preHandler: requireActor(db, config, 'domains:write') },
    async (request, reply) => {
      const actor = getActor(request);
      const { domainId } = request.params as { domainId: string };
      const domain = domainService.getDomainOwnedBy(domainId, actor.userId);
      if (domain.status !== 'active') {
        return reply.status(409).send({
          error: 'Conflict',
          message: 'Domain must be active before provisioning TLS certificates.',
        });
      }
      const tlsResult = tlsProvisioner.provisionForDomain(
        domain.id,
        domain.fqdn,
        domain.caa_compliant === 1
      );
      audit.record({
        actorUserId: actor.userId,
        actorType: actor.actorType,
        ipAddress: request.ip,
        action: 'domain.tls_renew',
        targetType: 'domain',
        targetId: domain.id,
        outcome: tlsResult.issued ? 'success' : 'denied',
        metadata: { fqdn: domain.fqdn, reason: tlsResult.reason ?? null },
      });
      if (!tlsResult.issued) {
        return reply.status(422).send(tlsResult);
      }
      return tlsResult;
    }
  );

  app.delete(
    '/api/domains/:domainId',
    { preHandler: requireActor(db, config, 'domains:write') },
    async (request) => {
      const actor = getActor(request);
      const { domainId } = request.params as { domainId: string };
      const deleted = domainService.deleteDomain(
        domainId,
        actor.userId,
        actor.role === 'admin'
      );
      audit.record({
        actorUserId: actor.userId,
        actorType: actor.actorType,
        ipAddress: request.ip,
        action: 'domain.delete',
        targetType: 'domain',
        targetId: domainId,
        outcome: 'success',
        metadata: { fqdn: deleted.fqdn },
      });
      return { deleted: true, id: deleted.id, fqdn: deleted.fqdn };
    }
  );

  // --- DNS Records ---
  app.get(
    '/api/domains/:domainId/records',
    { preHandler: requireActor(db, config, 'domains:read') },
    async (request) => {
      const actor = getActor(request);
      const { domainId } = request.params as { domainId: string };
      const records = domainService.listDnsRecords(
        domainId,
        actor.userId,
        actor.role === 'admin'
      );
      return { records };
    }
  );

  app.post(
    '/api/domains/:domainId/records',
    { preHandler: requireActor(db, config, 'dns:write') },
    async (request, reply) => {
      const actor = getActor(request);
      const { domainId } = request.params as { domainId: string };
      const body = createDnsRecordSchema.parse(request.body);
      try {
        const recordInput: {
          name: string;
          type: 'A' | 'AAAA' | 'CNAME' | 'TXT' | 'MX' | 'CAA';
          value: string;
          ttl: number;
          priority?: number | null;
          proxied?: boolean;
        } = {
          name: body.name,
          type: body.type,
          value: body.value,
          ttl: body.ttl,
        };
        if (body.priority !== undefined) {
          recordInput.priority = body.priority;
        }
        if (body.proxied !== undefined) {
          recordInput.proxied = body.proxied;
        }
        const record = domainService.createDnsRecord(
          domainId,
          actor.userId,
          recordInput,
          actor.role === 'admin'
        );
        audit.record({
          actorUserId: actor.userId,
          actorType: actor.actorType,
          ipAddress: request.ip,
          action: 'dns_record.create',
          targetType: 'dns_record',
          targetId: record.id,
          outcome: 'success',
          metadata: {
            domainId,
            type: record.type,
            name: record.name,
            value: record.value,
          },
        });
        return reply.status(201).send({ record });
      } catch (err) {
        audit.record({
          actorUserId: actor.userId,
          actorType: actor.actorType,
          ipAddress: request.ip,
          action: 'dns_record.create',
          targetType: 'dns_record',
          targetId: domainId,
          outcome: err instanceof DomainError && err.statusCode < 500 ? 'denied' : 'error',
          metadata: {
            domainId,
            type: body.type,
            name: body.name,
            reason: err instanceof Error ? err.message : 'unknown',
          },
        });
        throw err;
      }
    }
  );

  app.delete(
    '/api/domains/:domainId/records/:recordId',
    { preHandler: requireActor(db, config, 'dns:write') },
    async (request) => {
      const actor = getActor(request);
      const { domainId, recordId } = request.params as {
        domainId: string;
        recordId: string;
      };
      domainService.deleteDnsRecord(
        domainId,
        recordId,
        actor.userId,
        actor.role === 'admin'
      );
      audit.record({
        actorUserId: actor.userId,
        actorType: actor.actorType,
        ipAddress: request.ip,
        action: 'dns_record.delete',
        targetType: 'dns_record',
        targetId: recordId,
        outcome: 'success',
        metadata: { domainId },
      });
      return { deleted: true, id: recordId };
    }
  );

  // RFC 1035 Bind Zone Export
  app.get(
    '/api/domains/:domainId/zone',
    { preHandler: requireActor(db, config, 'domains:read') },
    async (request, reply) => {
      const actor = getActor(request);
      const { domainId } = request.params as { domainId: string };
      const domain = domainService.getDomainOwnedBy(
        domainId,
        actor.userId,
        actor.role === 'admin'
      );
      const records = domainService.listDnsRecords(
        domainId,
        actor.userId,
        actor.role === 'admin'
      );

      const lines: string[] = [
        `; AegisDomain Zone Export for ${domain.fqdn}`,
        `; Generated at ${new Date().toISOString()}`,
        `$ORIGIN ${domain.fqdn}.`,
        `$TTL 300`,
        ``,
      ];

      for (const r of records) {
        const ownerName = r.name === '@' ? '@' : r.name;
        if (r.type === 'MX') {
          lines.push(`${ownerName}\t${r.ttl}\tIN\tMX\t${r.priority ?? 10} ${r.value}.`);
        } else if (r.type === 'CNAME') {
          lines.push(`${ownerName}\t${r.ttl}\tIN\tCNAME\t${r.value}.`);
        } else if (r.type === 'TXT') {
          const escaped = r.value.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
          lines.push(`${ownerName}\t${r.ttl}\tIN\tTXT\t"${escaped}"`);
        } else {
          lines.push(`${ownerName}\t${r.ttl}\tIN\t${r.type}\t${r.value}`);
        }
      }

      return reply.type('text/plain; charset=utf-8').send(lines.join('\n') + '\n');
    }
  );

  // --- Audit Logs ---
  app.get(
    '/api/audit',
    { preHandler: requireActor(db, config, 'audit:read') },
    async (request) => {
      const actor = getActor(request);
      const query = request.query as { limit?: string };
      const limit = query.limit ? Number(query.limit) : 50;
      const logs =
        actor.role === 'admin'
          ? audit.listAll(Number.isFinite(limit) ? limit : 50)
          : audit.listForUser(actor.userId, Number.isFinite(limit) ? limit : 50);
      return { logs };
    }
  );

  return { app, db, config };
}
