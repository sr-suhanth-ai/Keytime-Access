import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import tls from 'node:tls';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import express, { type NextFunction, type Request, type Response } from 'express';
import { Client as DuoClient } from '@duosecurity/duo_universal';
import { Client as LdapClient } from 'ldapts';
import { Client as SshClient, type ClientChannel } from 'ssh2';
import { WebSocket, WebSocketServer } from 'ws';
import {
  decodeRDCleanPathRequest,
  encodeRDCleanPathError,
  encodeRDCleanPathResponse,
} from './server-rdcleanpath.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// Load .env and .env.local relative to server.ts (does not override already-set OS env vars)
dotenv.config({ path: path.resolve(__dirname, '.env') });
dotenv.config({ path: path.resolve(__dirname, '.env.local') });

function envBool(value: string | undefined): boolean {
  return (value ?? '').trim().toLowerCase() === 'true';
}

function envFalse(value: string | undefined): boolean {
  return (value ?? '').trim().toLowerCase() === 'false';
}

const PORT = Number(process.env.PORT || 3000);
const IS_PROD = process.env.NODE_ENV === 'production';

const DATA_DIR = path.resolve(__dirname, 'data');
const STORE_PATH = path.resolve(DATA_DIR, 'gateway-store.json');

// Created once and kept, so saved passwords and the Duo secret stay readable after a restart.
function persistedSessionSecret(): string {
  const file = path.resolve(DATA_DIR, 'session-secret');
  fs.mkdirSync(DATA_DIR, { recursive: true });
  try {
    fs.writeFileSync(file, crypto.randomBytes(32).toString('hex'), { flag: 'wx', mode: 0o600 });
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'EEXIST') throw err;
  }
  const secret = fs.readFileSync(file, 'utf8').trim();
  if (secret.length < 16) throw new Error(`${file} is damaged. Delete it and restart.`);
  return secret;
}

const SESSION_SECRET =
  process.env.SESSION_SECRET && process.env.SESSION_SECRET.trim().length >= 16
    ? process.env.SESSION_SECRET.trim()
    : persistedSessionSecret();

const VAULT_KEY_SOURCE =
  process.env.CREDENTIAL_VAULT_KEY && process.env.CREDENTIAL_VAULT_KEY.trim().length > 0
    ? process.env.CREDENTIAL_VAULT_KEY.trim()
    : SESSION_SECRET;
const VAULT_KEY = crypto.createHash('sha256').update(VAULT_KEY_SOURCE).digest();

const ENV_ALLOW_PRIVATE = envBool(process.env.ALLOW_PRIVATE_RDP_TARGETS);
const ENV_DENY_PRIVATE = envFalse(process.env.ALLOW_PRIVATE_RDP_TARGETS);
const ENV_ALLOW_LOCALHOST = envBool(process.env.ALLOW_LOCALHOST_RDP_TARGETS);
const ENV_DENY_LOCALHOST = envFalse(process.env.ALLOW_LOCALHOST_RDP_TARGETS);
const ENV_SSO_SECRET = (process.env.SSO_CLIENT_SECRET || '').trim();
const ENV_DISABLE_2FA = envBool(process.env.GATEWAY_DISABLE_2FA);
const GUACD_HOST = (process.env.GUACD_HOST || '').trim();
const GUACD_PORT = Math.max(1, Math.min(65535, Number(process.env.GUACD_PORT || 4822) || 4822));
const GUACD_ENABLED = GUACD_HOST.length > 0;

// ── Types ─────────────────────────────────────────────────────────────────────

type LogoMarkId = 'lattice' | 'shield' | 'cube' | 'layers' | 'terminal' | 'globe';
type LoginLayoutStyle = 'left-split' | 'right-split' | 'centered';
type ServerOsProfile = 'windows-server' | 'windows-desktop' | 'linux-desktop';
type ServerGroup = 'Workstations' | 'Production' | 'Apps' | 'Custom';
type SecurityLevel = 'nla-required' | 'tls-encrypted' | 'negotiate';

interface BrandingConfig {
  brandName: string;
  organizationName: string;
  portalTagline: string;
  loginHeadline: string;
  loginSubtitle: string;
  footerNotice: string;
  supportLabel: string;
  supportUrl: string;
  accentColor: string;
  logoMark: LogoMarkId;
  logoDataUrl: string | null;
  loginLayout: LoginLayoutStyle;
  showBackdropPhoto: boolean;
  showDomainField: boolean;
  defaultDomain: string;
  showSecurityNote: boolean;
}

interface GatewaySettings {
  gatewayHostname: string;
  gatewayPort: number;
  enforceNla: boolean;
  minTlsVersion: '1.2' | '1.3';
  sessionTimeoutMinutes: number;
  allowClipboardRedirection: boolean;
  allowDriveRedirection: boolean;
  allowAudioRedirection: boolean;
  allowLocalhostTargets: boolean;
  allowPrivateTargets: boolean;
  idleWarningMinutes: number;
  nativeRelayHint: string;
}

interface ProbeResult {
  reachable: boolean;
  status: 'reachable' | 'unreachable' | 'timeout' | 'policy-blocked' | 'dns-error';
  latencyMs: number | null;
  resolvedIp: string | null;
  message: string;
  checkedAt: string;
}

interface RemoteServer {
  id: string;
  name: string;
  hostname: string;
  port: number;
  username: string;
  domain: string;
  group: ServerGroup;
  osProfile: ServerOsProfile;
  description: string;
  securityLevel: SecurityLevel;
  defaultWidth: number;
  defaultHeight: number;
  colorDepth: 16 | 24 | 32;
  clipboardEnabled: boolean;
  audioEnabled: boolean;
  driveEnabled: boolean;
  useGateway: boolean;
  lastConnectedAt: string | null;
  lastProbe: ProbeResult | null;
  createdAt: string;
}

interface AuditEntry {
  id: string;
  timestamp: string;
  actor: string;
  category: 'auth' | 'server' | 'session' | 'branding' | 'gateway' | 'probe';
  action: string;
  target: string;
  outcome: 'success' | 'warning' | 'failure';
}

type UserRole = 'admin' | 'user';
type UserStatus = 'active' | 'disabled';
type AuthSource = 'env' | 'local' | 'sso' | 'ldap';
type CustomTwoFactorMode = 'webhook' | 'popup';
type CustomTwoFactorScope = 'all' | 'users' | 'admins';

interface AdminRecord {
  username: string;
  domain: string;
  salt: string;
  passwordHash: string;
  tokenVersion?: number;
  createdAt: string;
}

interface UserRecord {
  id: string;
  username: string;
  displayName: string;
  domain: string;
  allowedDomains?: string[];
  role: UserRole;
  status: UserStatus;
  authSource?: 'local' | 'sso' | 'ldap';
  salt: string;
  passwordHash: string;
  tokenVersion: number;
  allowedServerIds: string[];
  mustChangePassword: boolean;
  createdAt: string;
  updatedAt: string;
  lastLoginAt: string | null;
  createdBy: string;
}

interface EncryptedCredential {
  iv: string;
  tag: string;
  data: string;
  updatedAt: string;
}

interface SsoConfig {
  enabled: boolean;
  providerName: string;
  buttonLabel: string;
  authorizeUrl: string;
  tokenUrl: string;
  userInfoUrl: string;
  clientId: string;
  clientSecretEnc: EncryptedCredential | null;
  allowPkcePublicClient: boolean;
  scope: string;
  usernameClaim: string;
  autoCreateUsers: boolean;
  defaultRole: UserRole;
  updatedAt: string | null;
}

interface LdapConfig {
  enabled: boolean;
  url: string;
  useStartTls: boolean;
  tlsRejectUnauthorized: boolean;
  bindDn: string;
  bindPasswordEnc: EncryptedCredential | null;
  baseDn: string;
  userFilter: string;
  directBindPattern: string;
  displayNameAttr: string;
  domains: string[];
  autoCreateUsers: boolean;
  defaultRole: UserRole;
  defaultAllServers: boolean;
  updatedAt: string | null;
}

interface CustomTwoFactorConfig {
  enabled: boolean;
  mode: CustomTwoFactorMode;
  applyTo: CustomTwoFactorScope;
  label: string;
  verifyUrl: string;
  portalUrl: string;
  sharedSecretEnc: EncryptedCredential | null;
  updatedAt: string | null;
}

interface StoreSchema {
  admin: AdminRecord | null;
  users: UserRecord[];
  hostingDomain: string;
  hostingOrigin: string;
  loginDomains: string[];
  branding: BrandingConfig;
  gateway: GatewaySettings;
  sso: SsoConfig;
  ldap: LdapConfig;
  twoFactor: CustomTwoFactorConfig;
  duo: DuoConfig;
  servers: RemoteServer[];
  serverCredentials: Record<string, EncryptedCredential>;
  auditLog: AuditEntry[];
}

interface AuthPayload {
  uid: string;
  username: string;
  displayName?: string;
  domain: string;
  role: UserRole;
  authSource: AuthSource;
  tv: number;
  allowedServerIds: string[];
  mustChangePassword?: boolean;
  iat: number;
  exp: number;
  jti: string;
}

interface LiveSession {
  id: string;
  ownerId: string;
  ownerUsername: string;
  serverId: string;
  serverName: string;
  hostname: string;
  port: number;
  username: string;
  domain: string;
  osProfile: ServerOsProfile;
  startedAt: string;
  lastActivityAt: string;
  width: number;
  height: number;
  clipboardCount: number;
  inputEventsCount: number;
  transportMode: string;
  clipboardBuffer: string;
  ws: WebSocket;
}

interface AuthenticatedRequest extends Request {
  authUser?: AuthPayload;
  rawToken?: string;
}

// ── Default Seed State ────────────────────────────────────────────────────────

function defaultBranding(): BrandingConfig {
  return {
    brandName: 'Keytime Access',
    organizationName: 'Keytime Systems',
    portalTagline: 'Secure Remote Desktop Gateway',
    loginHeadline: 'Secure workspace access from anywhere.',
    loginSubtitle:
      'Sign in with your account credentials to launch encrypted remote desktops and managed servers.',
    footerNotice: 'Protected by TLS encryption and Network Level Authentication.',
    supportLabel: 'IT Help Desk',
    supportUrl: '',
    accentColor: '#0D7377',
    logoMark: 'lattice',
    logoDataUrl: null,
    loginLayout: 'left-split',
    showBackdropPhoto: true,
    showDomainField: true,
    defaultDomain: '',
    showSecurityNote: true,
  };
}

function defaultGateway(): GatewaySettings {
  return {
    gatewayHostname: '',
    gatewayPort: 443,
    enforceNla: true,
    minTlsVersion: '1.3',
    sessionTimeoutMinutes: 60,
    allowClipboardRedirection: true,
    allowDriveRedirection: false,
    allowAudioRedirection: true,
    allowLocalhostTargets: true,
    allowPrivateTargets: false,
    idleWarningMinutes: 15,
    nativeRelayHint: 'Connect guacd or FreeRDP proxy to bridge raw TCP 3389 graphics.',
  };
}

function defaultServers(): RemoteServer[] {
  return [];
}

function defaultSso(): SsoConfig {
  return {
    enabled: false,
    providerName: 'SSO Provider',
    buttonLabel: 'Sign in with SSO',
    authorizeUrl: '',
    tokenUrl: '',
    userInfoUrl: '',
    clientId: '',
    clientSecretEnc: null,
    allowPkcePublicClient: false,
    scope: 'openid profile email',
    usernameClaim: 'preferred_username',
    autoCreateUsers: false,
    defaultRole: 'user',
    updatedAt: null,
  };
}

function defaultLdap(): LdapConfig {
  return {
    enabled: false,
    url: '',
    useStartTls: false,
    tlsRejectUnauthorized: true,
    bindDn: '',
    bindPasswordEnc: null,
    baseDn: '',
    userFilter: '(|(sAMAccountName={{username}})(uid={{username}})(userPrincipalName={{username}}))',
    directBindPattern: '{{username}}@{{domain}}',
    displayNameAttr: 'displayName',
    domains: [],
    autoCreateUsers: true,
    defaultRole: 'user',
    defaultAllServers: true,
    updatedAt: null,
  };
}

function defaultTwoFactor(): CustomTwoFactorConfig {
  return {
    enabled: false,
    mode: 'webhook',
    applyTo: 'all',
    label: 'Two-factor verification',
    verifyUrl: '',
    portalUrl: '',
    sharedSecretEnc: null,
    updatedAt: null,
  };
}

interface DuoConfig {
  enabled: boolean;
  clientId: string;
  clientSecretEnc: EncryptedCredential | null;
  apiHost: string;
  applyTo: 'all' | 'admins' | 'users';
}

function defaultDuo(): DuoConfig {
  return { enabled: false, clientId: '', clientSecretEnc: null, apiHost: '', applyTo: 'all' };
}

// ── Store Persistence ─────────────────────────────────────────────────────────

function ensureDataDir(): void {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
}

const LOGIN_DOMAIN_RE = /^[a-zA-Z0-9._-]{1,64}$/;

function loadStore(): StoreSchema {
  ensureDataDir();
  if (!fs.existsSync(STORE_PATH)) {
    const initial: StoreSchema = {
      admin: null,
      users: [],
      hostingDomain: '',
      hostingOrigin: '',
      loginDomains: [],
      branding: defaultBranding(),
      gateway: defaultGateway(),
      sso: defaultSso(),
      ldap: defaultLdap(),
      twoFactor: defaultTwoFactor(),
      duo: defaultDuo(),
      servers: defaultServers(),
      serverCredentials: {},
      auditLog: [],
    };
    saveStore(initial);
    return initial;
  }
  try {
    const raw = fs.readFileSync(STORE_PATH, 'utf8');
    const parsed = JSON.parse(raw) as Partial<StoreSchema>;
    const legacySeedDomain =
      parsed.loginDomains === undefined
        ? (parsed.admin?.domain || parsed.branding?.defaultDomain || '').trim()
        : '';
    const loginDomains = Array.isArray(parsed.loginDomains)
      ? Array.from(
          new Set(
            parsed.loginDomains
              .filter((d): d is string => typeof d === 'string')
              .map((d) => d.trim())
              .filter((d) => d.length > 0 && d.length <= 64),
          ),
        )
      : legacySeedDomain && LOGIN_DOMAIN_RE.test(legacySeedDomain)
        ? [legacySeedDomain]
        : [];
    return {
      admin: parsed.admin ?? null,
      users: Array.isArray(parsed.users) ? parsed.users : [],
      hostingDomain: typeof parsed.hostingDomain === 'string' ? parsed.hostingDomain : '',
      hostingOrigin: typeof parsed.hostingOrigin === 'string' ? parsed.hostingOrigin : '',
      loginDomains,
      branding: { ...defaultBranding(), ...(parsed.branding ?? {}) },
      gateway: { ...defaultGateway(), ...(parsed.gateway ?? {}) },
      sso: { ...defaultSso(), ...(parsed.sso ?? {}) },
      ldap: { ...defaultLdap(), ...(parsed.ldap ?? {}) },
      twoFactor: { ...defaultTwoFactor(), ...(parsed.twoFactor ?? {}) },
      duo: { ...defaultDuo(), ...(parsed.duo ?? {}) },
      servers: Array.isArray(parsed.servers) ? parsed.servers : defaultServers(),
      serverCredentials:
        parsed.serverCredentials && typeof parsed.serverCredentials === 'object'
          ? parsed.serverCredentials
          : {},
      auditLog: Array.isArray(parsed.auditLog) ? parsed.auditLog.slice(0, 200) : [],
    };
  } catch {
    const fallback: StoreSchema = {
      admin: null,
      users: [],
      hostingDomain: '',
      hostingOrigin: '',
      loginDomains: [],
      branding: defaultBranding(),
      gateway: defaultGateway(),
      sso: defaultSso(),
      ldap: defaultLdap(),
      twoFactor: defaultTwoFactor(),
      duo: defaultDuo(),
      servers: defaultServers(),
      serverCredentials: {},
      auditLog: [],
    };
    saveStore(fallback);
    return fallback;
  }
}

function encryptSecret(plaintext: string): EncryptedCredential {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', VAULT_KEY, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    iv: iv.toString('base64'),
    tag: tag.toString('base64'),
    data: encrypted.toString('base64'),
    updatedAt: new Date().toISOString(),
  };
}

function decryptSecret(record: EncryptedCredential | undefined): string | null {
  if (!record || !record.iv || !record.tag || !record.data) return null;
  try {
    const iv = Buffer.from(record.iv, 'base64');
    const tag = Buffer.from(record.tag, 'base64');
    const data = Buffer.from(record.data, 'base64');
    const decipher = crypto.createDecipheriv('aes-256-gcm', VAULT_KEY, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(data), decipher.final()]).toString('utf8');
  } catch {
    return null;
  }
}

function serializeServer(srv: RemoteServer) {
  const cred = store.serverCredentials[srv.id];
  return {
    ...srv,
    hasSavedPassword: Boolean(cred && cred.data),
    passwordUpdatedAt: cred?.updatedAt ?? null,
  };
}

function saveStore(next: StoreSchema): void {
  ensureDataDir();
  const tmpPath = `${STORE_PATH}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(next, null, 2), 'utf8');
  fs.renameSync(tmpPath, STORE_PATH);
}

const store: StoreSchema = loadStore();
const serverStartedAt = Date.now();
// Kept on disk: with a lasting secret, a restart would otherwise revive logged-out tokens.
const REVOKED_PATH = path.resolve(DATA_DIR, 'revoked-tokens.json');
const revokedTokens = new Map<string, number>( // jti -> exp ms
  fs.existsSync(REVOKED_PATH) ? JSON.parse(fs.readFileSync(REVOKED_PATH, 'utf8')) : [],
);
const activeSessions = new Map<string, LiveSession>();
const rateLimitBuckets = new Map<string, { count: number; resetAt: number }>();

const DUMMY_CREDENTIAL = (() => {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(crypto.randomBytes(24).toString('hex'), salt, 64).toString('hex');
  return { salt, hash };
})();

setInterval(() => {
  const now = Date.now();
  for (const [jti, exp] of revokedTokens.entries()) {
    if (now > exp) revokedTokens.delete(jti);
  }
  for (const [key, bucket] of rateLimitBuckets.entries()) {
    if (now > bucket.resetAt) rateLimitBuckets.delete(key);
  }
}, 60_000).unref();

function addAudit(
  actor: string,
  category: AuditEntry['category'],
  action: string,
  target: string,
  outcome: AuditEntry['outcome'],
): void {
  const entry: AuditEntry = {
    id: `aud-${crypto.randomUUID().slice(0, 8)}`,
    timestamp: new Date().toISOString(),
    actor: cleanSingleLine(actor, 64) || 'system',
    category,
    action: cleanSingleLine(action, 120),
    target: cleanSingleLine(target, 120),
    outcome,
  };
  store.auditLog.unshift(entry);
  if (store.auditLog.length > 200) {
    store.auditLog.length = 200;
  }
  saveStore(store);
}

// ── Security & Validation Helpers ─────────────────────────────────────────────

function cleanSingleLine(value: unknown, maxLen: number): string {
  if (typeof value !== 'string') return '';
  return value.replace(/[\r\n\t\x00-\x1f\x7f]/g, ' ').trim().slice(0, maxLen);
}

function cleanRdpValue(value: string): string {
  return value.replace(/[\r\n\x00-\x1f\x7f]/g, '').trim();
}

function revokeToken(jti: string, exp: number): void {
  revokedTokens.set(jti, exp);
  fs.writeFileSync(REVOKED_PATH, JSON.stringify([...revokedTokens]), 'utf8');
}

function hashPassword(password: string, saltHex?: string): { salt: string; hash: string } {
  const salt = saltHex ?? crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return { salt, hash: derived };
}

function verifyPassword(password: string, salt: string, expectedHashHex: string): boolean {
  try {
    const derived = crypto.scryptSync(password, salt, 64);
    const expected = Buffer.from(expectedHashHex, 'hex');
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

function envAdminCredentials(): { username: string; password: string } | null {
  return null;
}

function safeEqualStrings(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) {
    crypto.timingSafeEqual(bufA, bufA);
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

const USERNAME_RE = /^[a-zA-Z0-9._-]{3,32}$/;

function validateUsername(raw: unknown): { ok: true; value: string } | { ok: false; error: string } {
  const val = cleanSingleLine(raw, 64);
  if (!USERNAME_RE.test(val)) {
    return {
      ok: false,
      error: 'Username must be 3–32 characters using letters, numbers, dots, underscores, or hyphens.',
    };
  }
  return { ok: true, value: val };
}

function validatePasswordStrength(password: unknown): { ok: true; value: string } | { ok: false; error: string } {
  if (typeof password !== 'string') {
    return { ok: false, error: 'Password is required.' };
  }
  if (password.length < 10) {
    return { ok: false, error: 'Password must be at least 10 characters long.' };
  }
  if (password.length > 128) {
    return { ok: false, error: 'Password must be 128 characters or fewer.' };
  }
  const hasLower = /[a-z]/.test(password);
  const hasUpper = /[A-Z]/.test(password);
  const hasDigit = /\d/.test(password);
  if (password.length < 14 && !(hasLower && hasUpper && hasDigit)) {
    return {
      ok: false,
      error: 'Password must include uppercase, lowercase, and a number (or be 14+ characters).',
    };
  }
  return { ok: true, value: password };
}

function isUsernameTaken(username: string, excludeUserId?: string): boolean {
  const lower = username.toLowerCase();
  const envCreds = envAdminCredentials();
  if (envCreds && envCreds.username.toLowerCase() === lower && excludeUserId !== 'env-admin') {
    return true;
  }
  if (store.admin && store.admin.username.toLowerCase() === lower && excludeUserId !== 'local-admin') {
    return true;
  }
  return store.users.some(
    (u) => u.id !== excludeUserId && u.username.toLowerCase() === lower,
  );
}

function countActiveAdmins(): number {
  let count = 0;
  if (envAdminCredentials()) count += 1;
  if (store.admin && !envAdminCredentials()) count += 1;
  count += store.users.filter((u) => u.role === 'admin' && u.status === 'active').length;
  return count;
}

function validateLoginDomainEntry(
  raw: unknown,
): { ok: true; value: string } | { ok: false; error: string } {
  const val = cleanSingleLine(raw, 64);
  if (!val || !LOGIN_DOMAIN_RE.test(val)) {
    return {
      ok: false,
      error: 'Each domain must be 1–64 characters using letters, numbers, dots, underscores, or hyphens.',
    };
  }
  return { ok: true, value: val };
}

function findCanonicalLoginDomain(raw: string): string | null {
  const target = raw.trim().toLowerCase();
  if (!target) return null;
  const match = store.loginDomains.find((d) => d.toLowerCase() === target);
  return match ?? null;
}

function resolveUserAllowedDomains(u: UserRecord): string[] {
  if (Array.isArray(u.allowedDomains)) return u.allowedDomains;
  if (u.role === 'admin') return ['*'];
  return u.domain ? [u.domain] : [];
}

function sanitizeAllowedDomains(
  raw: unknown,
  role: UserRole,
  fallbackDomain?: string,
): string[] {
  if (Array.isArray(raw)) {
    if (raw.includes('*')) return ['*'];
    const deduped: string[] = [];
    const seen = new Set<string>();
    for (const entry of raw) {
      if (typeof entry !== 'string') continue;
      const trimmed = cleanSingleLine(entry, 64);
      if (!trimmed || !LOGIN_DOMAIN_RE.test(trimmed)) continue;
      const canonical =
        store.loginDomains.length > 0 ? findCanonicalLoginDomain(trimmed) : trimmed;
      if (!canonical) continue;
      const key = canonical.toLowerCase();
      if (!seen.has(key)) {
        seen.add(key);
        deduped.push(canonical);
      }
    }
    return deduped;
  }
  if (role === 'admin') return ['*'];
  if (fallbackDomain) {
    const canonical =
      store.loginDomains.length > 0
        ? findCanonicalLoginDomain(fallbackDomain)
        : cleanSingleLine(fallbackDomain, 64);
    if (canonical) return [canonical];
  }
  return store.loginDomains.length > 0 ? [] : ['*'];
}

function isDomainAllowedForUser(
  user: UserRecord,
  submittedDomain: string,
): { ok: true; canonicalDomain: string } | { ok: false } {
  const cleanSubmitted = cleanSingleLine(submittedDomain, 64);
  const allowed = resolveUserAllowedDomains(user);

  if (store.loginDomains.length > 0) {
    const canonical = findCanonicalLoginDomain(cleanSubmitted);
    if (!canonical) return { ok: false };
    if (allowed.includes('*')) return { ok: true, canonicalDomain: canonical };
    const isPermitted = allowed.some((d) => d.toLowerCase() === canonical.toLowerCase());
    return isPermitted ? { ok: true, canonicalDomain: canonical } : { ok: false };
  }

  if (allowed.includes('*') || allowed.length === 0) {
    return { ok: true, canonicalDomain: cleanSubmitted || user.domain };
  }
  const match = allowed.find((d) => d.toLowerCase() === cleanSubmitted.toLowerCase());
  return match ? { ok: true, canonicalDomain: match } : { ok: false };
}

function sanitizeAllowedServerIds(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  if (raw.includes('*')) return ['*'];
  const validIds = new Set(store.servers.map((s) => s.id));
  const filtered = Array.from(
    new Set(raw.filter((v): v is string => typeof v === 'string' && validIds.has(v))),
  );
  return filtered;
}

function serializeUser(u: UserRecord) {
  return {
    id: u.id,
    username: u.username,
    displayName: u.displayName,
    domain: u.domain,
    allowedDomains: resolveUserAllowedDomains(u),
    role: u.role,
    status: u.status,
    authSource: u.authSource || 'local',
    allowedServerIds: u.allowedServerIds,
    mustChangePassword: u.mustChangePassword,
    createdAt: u.createdAt,
    updatedAt: u.updatedAt,
    lastLoginAt: u.lastLoginAt,
    createdBy: u.createdBy,
  };
}

function canAccessServer(user: AuthPayload, serverId: string): boolean {
  if (user.role === 'admin') return true;
  if (user.allowedServerIds.includes('*')) return true;
  return user.allowedServerIds.includes(serverId);
}

function isActorAllowedForServer(actorId: string, serverId: string): boolean {
  if (actorId === 'env-admin') return Boolean(envAdminCredentials());
  if (actorId === 'local-admin') return !envAdminCredentials() && Boolean(store.admin);
  const user = store.users.find((u) => u.id === actorId);
  if (!user || user.status !== 'active') return false;
  if (user.role === 'admin') return true;
  return user.allowedServerIds.includes('*') || user.allowedServerIds.includes(serverId);
}

function closeUserSessions(userId: string, reason: string): void {
  for (const [sid, session] of activeSessions.entries()) {
    if (session.ownerId !== userId) continue;
    try {
      if (session.transportMode.includes('guacd')) {
        session.ws.send(encodeGuac('error', reason, '776'));
      } else if (session.transportMode.includes('IronRDP')) {
        session.ws.send(encodeRDCleanPathError({ errorCode: 1, httpStatusCode: 403 }));
      } else if (session.transportMode.includes('SSH')) {
        session.ws.send(JSON.stringify({ type: 'ssh:exit', reason }));
      } else {
        session.ws.send(JSON.stringify({ type: 'terminated', reason }));
      }
      session.ws.close(1000, 'Session revoked');
    } catch {
      // ignore closed socket
    }
    activeSessions.delete(sid);
  }
}

function signToken(payload: AuthPayload): string {
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(encoded)
    .digest('base64url');
  return `${encoded}.${sig}`;
}

function resolveActiveUser(payload: AuthPayload): AuthPayload | null {
  if (payload.uid === 'env-admin') {
    const envCreds = envAdminCredentials();
    if (!envCreds) return null;
    return {
      ...payload,
      username: envCreds.username,
      role: 'admin',
      authSource: 'env',
      allowedServerIds: ['*'],
      mustChangePassword: false,
    };
  }
  if (payload.uid === 'local-admin') {
    if (envAdminCredentials()) return null;
    if (!store.admin) return null;
    const tv = store.admin.tokenVersion ?? 1;
    if (payload.tv !== tv) return null;
    return {
      ...payload,
      username: store.admin.username,
      role: 'admin',
      authSource: 'local',
      allowedServerIds: ['*'],
      mustChangePassword: false,
    };
  }
  const user = store.users.find((u) => u.id === payload.uid);
  if (!user || user.status !== 'active') return null;
  if (payload.tv !== user.tokenVersion) return null;
  return {
    ...payload,
    username: user.username,
    displayName: user.displayName,
    role: user.role,
    authSource: user.authSource || 'local',
    allowedServerIds: user.role === 'admin' ? ['*'] : user.allowedServerIds,
    mustChangePassword: user.mustChangePassword,
  };
}

function verifyToken(token: string): AuthPayload | null {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [encoded, sig] = parts;
  if (!encoded || !sig) return null;

  const expectedSig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(encoded)
    .digest('base64url');
  if (!safeEqualStrings(sig, expectedSig)) return null;

  try {
    const payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8')) as AuthPayload;
    if (!payload.jti || !payload.exp || !payload.uid) return null;
    if (revokedTokens.has(payload.jti)) return null;
    if (Date.now() > payload.exp) return null;
    return resolveActiveUser(payload);
  } catch {
    return null;
  }
}

function issueToken(params: {
  uid: string;
  username: string;
  displayName?: string;
  domain: string;
  role: UserRole;
  authSource: AuthSource;
  tv: number;
  allowedServerIds: string[];
  mustChangePassword?: boolean;
}): string {
  const ttlMs = Math.max(5, Math.min(480, store.gateway.sessionTimeoutMinutes || 60)) * 60 * 1000;
  const now = Date.now();
  return signToken({
    uid: params.uid,
    username: params.username,
    displayName: params.displayName || params.username,
    domain: params.domain,
    role: params.role,
    authSource: params.authSource,
    tv: params.tv,
    allowedServerIds: params.role === 'admin' ? ['*'] : params.allowedServerIds,
    mustChangePassword: Boolean(params.mustChangePassword),
    iat: now,
    exp: now + ttlMs,
    jti: crypto.randomUUID(),
  });
}

function bumpBucket(key: string, maxAttempts: number, windowMs: number): boolean {
  const now = Date.now();
  const existing = rateLimitBuckets.get(key);
  if (!existing || now > existing.resetAt) {
    if (rateLimitBuckets.size > 5000) {
      for (const [k, b] of rateLimitBuckets.entries()) {
        if (now > b.resetAt) rateLimitBuckets.delete(k);
      }
    }
    rateLimitBuckets.set(key, { count: 1, resetAt: now + windowMs });
    return true;
  }
  if (existing.count >= maxAttempts) return false;
  existing.count += 1;
  return true;
}

function checkLoginRateLimit(ip: string, username: string): boolean {
  const windowMs = 5 * 60 * 1000;
  const ipOk = bumpBucket(`ip:${ip}`, 20, windowMs);
  const userKey = `user:${ip}:${username.trim().toLowerCase()}`;
  const userOk = bumpBucket(userKey, 8, windowMs);
  return ipOk && userOk;
}

function clearLoginRateLimit(ip: string, username: string): void {
  rateLimitBuckets.delete(`user:${ip}:${username.trim().toLowerCase()}`);
}

function extractBearer(req: Request): string | null {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) return null;
  return header.slice(7).trim() || null;
}

function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  const token = extractBearer(req);
  if (!token) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  const payload = verifyToken(token);
  if (!payload) {
    res.status(401).json({ error: 'Session expired or invalid. Please sign in again.' });
    return;
  }
  req.authUser = payload;
  req.rawToken = token;
  next();
}

function requireAdmin(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  requireAuth(req, res, () => {
    if (req.authUser?.role !== 'admin') {
      res.status(403).json({ error: 'Administrator privileges are required for this action.' });
      return;
    }
    next();
  });
}

// ── Host Validation & SSRF-Safe TCP Reachability Probe ────────────────────────

function isValidHostnameOrIp(raw: string): boolean {
  const host = raw.trim();
  if (!host || host.length > 253) return false;
  if (/[\s\/\\?#@:\x00-\x1f]/.test(host)) {
    // Allow plain IPv6 literal without brackets
    if (net.isIPv6(host)) return true;
    return false;
  }
  if (net.isIPv4(host)) return true;
  // RFC 1123 hostname
  return /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/.test(
    host,
  );
}

function isPrivateLanAllowed(): boolean {
  if (ENV_DENY_PRIVATE) return false;
  return ENV_ALLOW_PRIVATE || Boolean(store.gateway.allowPrivateTargets);
}

function isLocalhostAllowed(): boolean {
  if (ENV_DENY_LOCALHOST) return false;
  return ENV_ALLOW_LOCALHOST || Boolean(store.gateway.allowLocalhostTargets);
}

function classifyIpBlock(ip: string): string | null {
  const allowLocalhost = isLocalhostAllowed();
  const allowPrivate = isPrivateLanAllowed();

  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number);
    if (parts.length !== 4 || parts.some((p) => Number.isNaN(p) || p < 0 || p > 255)) {
      return 'Invalid IPv4 address.';
    }
    const [a, b] = parts;
    if (a === 0) return 'Unspecified addresses (0.0.0.0/8) are blocked by gateway policy.';
    if (a === 127 && !allowLocalhost) {
      return 'Loopback addresses (127.0.0.0/8) are blocked by gateway egress policy. Set ALLOW_LOCALHOST_RDP_TARGETS=true to enable.';
    }
    if (a === 169 && b === 254) {
      return 'Link-local and cloud metadata addresses (169.254.0.0/16) are blocked by gateway policy.';
    }
    if (a >= 224) return 'Multicast and reserved addresses are blocked by gateway policy.';
    if (!allowPrivate && a !== 127) {
      if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) {
        return 'Private LAN ranges are blocked by gateway egress policy. Set ALLOW_PRIVATE_RDP_TARGETS=true to enable.';
      }
      if (a === 100 && b >= 64 && b <= 127) {
        return 'Carrier-grade NAT ranges are blocked by gateway policy unless private LAN targets are enabled.';
      }
    }
    return null;
  }

  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    if (lower === '::') {
      return 'Unspecified IPv6 address (::) is blocked by gateway policy.';
    }
    if (lower === '::1' && !allowLocalhost) {
      return 'IPv6 loopback (::1) is blocked by gateway egress policy. Set ALLOW_LOCALHOST_RDP_TARGETS=true to enable.';
    }
    if (lower.startsWith('fe80:') || lower.startsWith('fe9') || lower.startsWith('fea') || lower.startsWith('feb')) {
      return 'IPv6 link-local addresses are blocked by gateway policy.';
    }
    if (lower.startsWith('ff')) {
      return 'IPv6 multicast addresses are blocked by gateway policy.';
    }
    if (lower.startsWith('::ffff:')) {
      const v4 = lower.slice('::ffff:'.length);
      if (net.isIPv4(v4)) return classifyIpBlock(v4);
    }
    if (!allowPrivate && (lower.startsWith('fc') || lower.startsWith('fd'))) {
      return 'IPv6 unique-local private ranges are blocked unless private LAN targets are enabled.';
    }
    return null;
  }

  return 'Unrecognized IP address format.';
}

async function probeTcpHost(hostname: string, port: number): Promise<ProbeResult> {
  const checkedAt = new Date().toISOString();
  if (!isValidHostnameOrIp(hostname) || !Number.isInteger(port) || port < 1 || port > 65535) {
    return {
      reachable: false,
      status: 'policy-blocked',
      latencyMs: null,
      resolvedIp: null,
      message: 'Enter a valid FQDN or IP address and TCP port (1–65535).',
      checkedAt,
    };
  }

  const lowerHost = hostname.trim().toLowerCase();
  if ((lowerHost === 'localhost' || lowerHost.endsWith('.localhost')) && !isLocalhostAllowed()) {
    return {
      reachable: false,
      status: 'policy-blocked',
      latencyMs: null,
      resolvedIp: null,
      message:
        'Localhost probing is blocked by gateway egress policy. Set ALLOW_LOCALHOST_RDP_TARGETS=true to enable.',
      checkedAt,
    };
  }

  let resolvedIp: string;
  if (net.isIP(lowerHost)) {
    const blocked = classifyIpBlock(lowerHost);
    if (blocked) {
      return {
        reachable: false,
        status: 'policy-blocked',
        latencyMs: null,
        resolvedIp: lowerHost,
        message: blocked,
        checkedAt,
      };
    }
    resolvedIp = lowerHost;
  } else {
    try {
      const results = await dns.lookup(lowerHost, { all: true, verbatim: false });
      if (!results.length) {
        return {
          reachable: false,
          status: 'dns-error',
          latencyMs: null,
          resolvedIp: null,
          message: `No DNS record found for ${lowerHost}.`,
          checkedAt,
        };
      }
      for (const entry of results) {
        const blocked = classifyIpBlock(entry.address);
        if (blocked) {
          return {
            reachable: false,
            status: 'policy-blocked',
            latencyMs: null,
            resolvedIp: entry.address,
            message: blocked,
            checkedAt,
          };
        }
      }
      resolvedIp = results[0].address;
    } catch {
      return {
        reachable: false,
        status: 'dns-error',
        latencyMs: null,
        resolvedIp: null,
        message: `Unable to resolve ${lowerHost}. Verify DNS or use an internal gateway relay.`,
        checkedAt,
      };
    }
  }

  const start = Date.now();
  return new Promise<ProbeResult>((resolve) => {
    const socket = new net.Socket();
    let settled = false;
    const finish = (result: ProbeResult) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(result);
    };

    socket.setTimeout(3200);
    socket.on('connect', () => {
      const latencyMs = Date.now() - start;
      finish({
        reachable: true,
        status: 'reachable',
        latencyMs,
        resolvedIp,
        message: `TCP port ${port} accepted connection in ${latencyMs} ms.`,
        checkedAt,
      });
    });
    socket.on('timeout', () => {
      finish({
        reachable: false,
        status: 'timeout',
        latencyMs: Date.now() - start,
        resolvedIp,
        message: `Connection to ${resolvedIp}:${port} timed out after 3.2 s.`,
        checkedAt,
      });
    });
    socket.on('error', (err) => {
      finish({
        reachable: false,
        status: 'unreachable',
        latencyMs: Date.now() - start,
        resolvedIp,
        message: `Port ${port} refused or unreachable (${err.message}).`,
        checkedAt,
      });
    });
    socket.connect(port, resolvedIp);
  });
}

// ── Sanitizers for Payloads ───────────────────────────────────────────────────

const VALID_LOGO_MARKS = new Set<LogoMarkId>([
  'lattice',
  'shield',
  'cube',
  'layers',
  'terminal',
  'globe',
]);
const VALID_LAYOUTS = new Set<LoginLayoutStyle>(['left-split', 'right-split', 'centered']);
const VALID_GROUPS = new Set<ServerGroup>(['Workstations', 'Production', 'Apps', 'Custom']);
const VALID_OS_PROFILES = new Set<ServerOsProfile>([
  'windows-server',
  'windows-desktop',
  'linux-desktop',
]);
const VALID_SECURITY = new Set<SecurityLevel>(['nla-required', 'tls-encrypted', 'negotiate']);

function sanitizeHttpUrl(raw: unknown): string {
  if (typeof raw !== 'string') return '';
  const trimmed = raw.trim();
  if (!trimmed) return '';
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
      return parsed.toString().slice(0, 300);
    }
    return '';
  } catch {
    return '';
  }
}

function sanitizeRasterDataUrl(raw: unknown): string | null | undefined {
  if (raw === null) return null;
  if (typeof raw !== 'string') return undefined;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (trimmed.length > 720_000) return undefined;
  if (!/^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+$/.test(trimmed)) {
    return undefined;
  }
  return trimmed;
}

function serializeSession(s: LiveSession) {
  return {
    id: s.id,
    ownerId: s.ownerId,
    ownerUsername: s.ownerUsername,
    serverId: s.serverId,
    serverName: s.serverName,
    hostname: s.hostname,
    port: s.port,
    username: s.username,
    domain: s.domain,
    osProfile: s.osProfile,
    startedAt: s.startedAt,
    lastActivityAt: s.lastActivityAt,
    width: s.width,
    height: s.height,
    clipboardCount: s.clipboardCount,
    inputEventsCount: s.inputEventsCount,
    transportMode: s.transportMode,
  };
}

function buildRdpFileContent(server: RemoteServer, gateway: GatewaySettings): string {
  const host = cleanRdpValue(server.hostname);
  const fullAddr = server.port === 3389 ? host : `${host}:${server.port}`;
  const gwHost = cleanRdpValue(gateway.gatewayHostname);
  const gwAddr = gateway.gatewayPort === 443 ? gwHost : `${gwHost}:${gateway.gatewayPort}`;
  const username = server.domain
    ? `${cleanRdpValue(server.domain)}\\${cleanRdpValue(server.username)}`
    : cleanRdpValue(server.username);

  const authLevel =
    gateway.enforceNla || server.securityLevel === 'nla-required'
      ? 2
      : server.securityLevel === 'tls-encrypted'
        ? 1
        : 0;
  const enableCredSsp = gateway.enforceNla || server.securityLevel === 'nla-required' ? 1 : 0;
  const allowClipboard =
    gateway.allowClipboardRedirection && server.clipboardEnabled ? 1 : 0;
  const allowDrives = gateway.allowDriveRedirection && server.driveEnabled ? 1 : 0;
  const allowAudio = gateway.allowAudioRedirection && server.audioEnabled ? 0 : 2;
  const useGw = server.useGateway && gwHost.length > 0 ? 1 : 0;

  const lines = [
    'screen mode id:i:2',
    'use multimon:i:0',
    `desktopwidth:i:${server.defaultWidth}`,
    `desktopheight:i:${server.defaultHeight}`,
    `session bpp:i:${server.colorDepth}`,
    'compression:i:1',
    'keyboardhook:i:2',
    `audiomode:i:${allowAudio}`,
    `redirectclipboard:i:${allowClipboard}`,
    `redirectdrives:i:${allowDrives}`,
    'redirectprinters:i:0',
    'redirectcomports:i:0',
    'redirectsmartcards:i:0',
    'displayconnectionbar:i:1',
    'autoreconnection enabled:i:1',
    `authentication level:i:${authLevel}`,
    `enablecredsspsupport:i:${enableCredSsp}`,
    'negotiate security layer:i:1',
    'prompt for credentials:i:1',
    `full address:s:${fullAddr}`,
    `username:s:${username}`,
    `gatewayusagemethod:i:${useGw}`,
    `gatewayhostname:s:${useGw ? gwAddr : ''}`,
    `gatewaycredentialssource:i:4`,
    `gatewayprofileusagemethod:i:${useGw}`,
    `promptcredentialonce:i:1`,
    'videoplaybackmode:i:1',
    'connection type:i:7',
    'networkautodetect:i:1',
    'bandwidthautodetect:i:1',
  ];

  return `${lines.join('\r\n')}\r\n`;
}

// ── Express Application ───────────────────────────────────────────────────────

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(express.json({ limit: '1mb' }));

// Security headers (no X-Frame-Options so AI Studio preview iframe works cleanly)
app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  next();
});

// Serve IronRDP WebAssembly binary cleanly for direct browser-side RDP protocol execution
app.get('/wasm/rdp_client_bg.wasm', (_req, res) => {
  const wasmPath = path.resolve(__dirname, 'node_modules/ironrdp-wasm/pkg/rdp_client_bg.wasm');
  if (!fs.existsSync(wasmPath)) {
    res.status(404).end();
    return;
  }
  res.setHeader('Content-Type', 'application/wasm');
  res.setHeader('Cache-Control', 'public, max-age=86400');
  fs.createReadStream(wasmPath).pipe(res);
});

// ── SSO & Custom 2FA Helpers ────────────────────────────────────────────────

const OAUTH_STATE_COOKIE = 'oauth_state_nonce';
const SSO_HANDOFF_COOKIE = 'sso_handoff';
const MFA_STATE_COOKIE = 'mfa_state_nonce';
const MFA_HANDOFF_COOKIE = 'mfa_handoff';

interface PendingSsoState {
  nonceHash: string;
  codeVerifier: string;
  redirectUri: string;
  expiresAt: number;
}

interface SsoHandoffEntry {
  uid: string;
  username: string;
  displayName: string;
  domain: string;
  role: UserRole;
  tv: number;
  allowedServerIds: string[];
  expiresAt: number;
}

interface PendingMfaChallenge {
  id: string;
  uid: string;
  username: string;
  displayName: string;
  domain: string;
  role: UserRole;
  authSource: AuthSource;
  tv: number;
  allowedServerIds: string[];
  mustChangePassword: boolean;
  attempts: number;
  expiresAt: number;
  popupState?: string;
  popupNonceHash?: string;
  popupVerified?: boolean;
  popupHandoffId?: string;
  duo?: boolean;
  duoState?: string;
  duoNonceHash?: string;
  duoHandoffId?: string;
}

const ssoGlobalStore = globalThis as typeof globalThis & {
  __ssoPendingStates?: Map<string, PendingSsoState>;
  __ssoHandoffs?: Map<string, SsoHandoffEntry>;
  __mfaChallenges?: Map<string, PendingMfaChallenge>;
};

const ssoPendingStates = (ssoGlobalStore.__ssoPendingStates ??= new Map());
const ssoHandoffs = (ssoGlobalStore.__ssoHandoffs ??= new Map());
const mfaChallenges = (ssoGlobalStore.__mfaChallenges ??= new Map());

function sha256Hex(value: string): string {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

function parseCookies(cookieHeader: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!cookieHeader) return out;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (!key) continue;
    try {
      out[key] = decodeURIComponent(val);
    } catch {
      out[key] = val;
    }
  }
  return out;
}

function isHttpsRequest(req: Request): boolean {
  if (req.secure) return true;
  const proto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
  if (proto === 'https') return true;
  const host = String(req.headers['x-forwarded-host'] || req.headers.host || '')
    .split(',')[0]
    .trim()
    .toLowerCase();
  if (host.startsWith('localhost:') || host === 'localhost' || host.startsWith('127.0.0.1:') || host === '127.0.0.1') {
    return false;
  }
  const appUrl = (process.env.APP_URL || '').trim();
  return appUrl.startsWith('https://');
}

function authCookieOptions(req: Request, cookiePath: string, maxAgeMs: number) {
  const https = isHttpsRequest(req);
  return {
    httpOnly: true,
    secure: https,
    sameSite: (https ? 'none' : 'lax') as 'none' | 'lax',
    path: cookiePath,
    maxAge: maxAgeMs,
  };
}

function normalizeHostingDomain(
  raw: unknown,
): { ok: true; domain: string; origin: string } | { ok: false; error: string } {
  if (raw === undefined || raw === null) return { ok: true, domain: '', origin: '' };
  if (typeof raw !== 'string') {
    return { ok: false, error: 'Hosting domain must be a string.' };
  }
  const trimmed = raw.trim().replace(/\/+$/, '');
  if (!trimmed) return { ok: true, domain: '', origin: '' };
  if (trimmed.length > 253 || /[\s\x00-\x1f]/.test(trimmed)) {
    return { ok: false, error: 'Enter a valid domain name or URL without spaces.' };
  }

  let candidate = trimmed;
  if (!/^https?:\/\//i.test(candidate)) {
    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(candidate)) {
      return { ok: false, error: 'Hosting domain must use https:// or http:// (or omit the scheme).' };
    }
    const lowerHost = candidate.split('/')[0].split(':')[0].toLowerCase();
    const scheme = lowerHost === 'localhost' || lowerHost === '127.0.0.1' ? 'http://' : 'https://';
    candidate = `${scheme}${candidate}`;
  }

  try {
    const parsed = new URL(candidate);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      return { ok: false, error: 'Hosting domain must use https:// or http://.' };
    }
    if (parsed.username || parsed.password) {
      return { ok: false, error: 'Hosting domain cannot contain credentials.' };
    }
    const bareHost = parsed.hostname.replace(/^\[|\]$/g, '');
    if (!isValidHostnameOrIp(bareHost)) {
      return { ok: false, error: 'Enter a valid domain name (for example, portal.example.com).' };
    }
    return { ok: true, domain: parsed.host, origin: parsed.origin };
  } catch {
    return { ok: false, error: 'Enter a valid domain name (for example, portal.example.com).' };
  }
}

function getBaseOriginForRequest(req: Request): string {
  if (store.hostingOrigin) {
    return store.hostingOrigin;
  }
  const envAppUrl = (process.env.APP_URL || '').trim().replace(/\/+$/, '');
  if (envAppUrl) {
    try {
      return new URL(envAppUrl).origin;
    } catch {
      // fall through
    }
  }
  const forwardedHost = String(req.headers['x-forwarded-host'] || req.headers.host || 'localhost:3000')
    .split(',')[0]
    .trim();
  const proto = isHttpsRequest(req) ? 'https' : 'http';
  try {
    return new URL(`${proto}://${forwardedHost}`).origin;
  } catch {
    return `http://localhost:${PORT}`;
  }
}

function isSameOriginMutation(req: Request): boolean {
  const origin = req.headers.origin;
  if (!origin) return false;
  if (store.hostingOrigin && origin === store.hostingOrigin) return true;
  const envAppUrl = (process.env.APP_URL || '').trim().replace(/\/+$/, '');
  if (envAppUrl) {
    try {
      if (origin === new URL(envAppUrl).origin) return true;
    } catch {
      // ignore invalid APP_URL
    }
  }
  const hostHeader = String(req.headers['x-forwarded-host'] || req.headers.host || '')
    .split(',')[0]
    .trim();
  if (!hostHeader) return false;
  const proto = isHttpsRequest(req) ? 'https' : 'http';
  try {
    return origin === new URL(`${proto}://${hostHeader}`).origin;
  } catch {
    return false;
  }
}

function validateExternalUrl(raw: unknown): { ok: true; value: string } | { ok: false; error: string } {
  if (typeof raw !== 'string') {
    return { ok: false, error: 'URL must be a string.' };
  }
  const trimmed = raw.trim();
  if (!trimmed) return { ok: true, value: '' };
  if (trimmed.length > 512) {
    return { ok: false, error: 'URL must be 512 characters or fewer.' };
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.username || parsed.password) {
      return { ok: false, error: 'URL cannot contain embedded credentials.' };
    }
    const host = parsed.hostname.toLowerCase();
    const isLoopback = host === 'localhost' || host === '127.0.0.1' || host === '::1';
    if (parsed.protocol === 'https:') {
      return { ok: true, value: parsed.toString() };
    }
    if (parsed.protocol === 'http:' && isLoopback && isLocalhostAllowed()) {
      return { ok: true, value: parsed.toString() };
    }
    return {
      ok: false,
      error: 'External auth URLs must use https:// (http:// is only allowed for localhost).',
    };
  } catch {
    return { ok: false, error: 'Enter a valid URL starting with https://.' };
  }
}

async function assertSafeOutboundUrl(rawUrl: string): Promise<URL> {
  const parsed = new URL(rawUrl);
  if (parsed.username || parsed.password) {
    throw new Error('Blocked URL with embedded credentials.');
  }
  const host = parsed.hostname.toLowerCase();
  if (net.isIP(host)) {
    const blocked = classifyIpBlock(host);
    if (blocked) throw new Error(blocked);
    return parsed;
  }
  if ((host === 'localhost' || host.endsWith('.localhost')) && !isLocalhostAllowed()) {
    throw new Error('Localhost auth endpoints are blocked.');
  }
  const records = await dns.lookup(host, { all: true, verbatim: false });
  if (!records.length) {
    throw new Error(`Could not resolve host "${host}".`);
  }
  for (const r of records) {
    const blocked = classifyIpBlock(r.address);
    if (blocked) throw new Error(blocked);
  }
  return parsed;
}

function validateLdapUrl(raw: unknown): { ok: true; value: string } | { ok: false; error: string } {
  const val = cleanSingleLine(raw, 256);
  if (!val) return { ok: true, value: '' };
  try {
    const parsed = new URL(val);
    if (parsed.protocol !== 'ldap:' && parsed.protocol !== 'ldaps:') {
      return { ok: false, error: 'LDAP URL must start with ldap:// or ldaps://' };
    }
    if (!parsed.hostname) {
      return { ok: false, error: 'LDAP URL must include a hostname or IP address.' };
    }
    if (parsed.username || parsed.password) {
      return { ok: false, error: 'Enter service bind credentials separately instead of embedding them in the URL.' };
    }
    const lowerHost = parsed.hostname.toLowerCase();
    if (lowerHost.startsWith('169.254.') || lowerHost === 'metadata.google.internal') {
      return { ok: false, error: 'Cloud metadata addresses cannot be used as LDAP hosts.' };
    }
    return { ok: true, value: `${parsed.protocol}//${parsed.host}` };
  } catch {
    return { ok: false, error: 'Invalid LDAP server URL.' };
  }
}

function escapeLdapFilter(value: string): string {
  return value.replace(/[\0*()\\]/g, (ch) => {
    switch (ch) {
      case '\\':
        return '\\5c';
      case '*':
        return '\\2a';
      case '(':
        return '\\28';
      case ')':
        return '\\29';
      case '\0':
        return '\\00';
      default:
        return ch;
    }
  });
}

function escapeLdapDnValue(value: string): string {
  let escaped = value.replace(/[\\,+<>;"#=]/g, (ch) => `\\${ch}`);
  if (escaped.startsWith(' ')) escaped = `\\${escaped}`;
  if (escaped.endsWith(' ')) escaped = `${escaped.slice(0, -1)}\\ `;
  return escaped;
}

function isLdapConfiguredAndEnabled(): boolean {
  const ldap = store.ldap;
  if (!ldap.enabled || !ldap.url || ldap.domains.length === 0) return false;
  if (!validateLdapUrl(ldap.url).ok) return false;
  const hasSearch = Boolean(ldap.baseDn.trim() && ldap.userFilter.trim());
  const hasDirect = Boolean(ldap.directBindPattern.trim());
  return hasSearch || hasDirect;
}

function findCanonicalLdapDomain(raw: string): string | null {
  const target = raw.trim().replace(/^LDAP:/i, '').trim().toLowerCase();
  if (!target) return null;
  const match = store.ldap.domains.find((d) => d.toLowerCase() === target);
  return match ?? null;
}

async function testLdapConnection(params: {
  url: string;
  useStartTls: boolean;
  tlsRejectUnauthorized: boolean;
  bindDn: string;
  bindPassword: string;
  baseDn: string;
}): Promise<{ ok: boolean; latencyMs: number; message: string }> {
  const start = Date.now();
  const tlsOptions = { rejectUnauthorized: params.tlsRejectUnauthorized };
  const client = new LdapClient({
    url: params.url,
    timeout: 6000,
    connectTimeout: 6000,
    tlsOptions,
  });

  try {
    if (params.useStartTls && params.url.toLowerCase().startsWith('ldap://')) {
      await client.startTLS(tlsOptions);
    }
    if (params.bindDn.trim()) {
      await client.bind(params.bindDn.trim(), params.bindPassword);
    }
    let foundMsg = 'LDAP bind succeeded.';
    if (params.baseDn.trim()) {
      const { searchEntries } = await client.search(params.baseDn.trim(), {
        filter: '(objectClass=*)',
        scope: 'base',
        attributes: ['dn'],
        sizeLimit: 1,
      });
      foundMsg = `Connected and verified base DN (${searchEntries.length} root entry).`;
    }
    return {
      ok: true,
      latencyMs: Date.now() - start,
      message: foundMsg,
    };
  } catch (err) {
    return {
      ok: false,
      latencyMs: Date.now() - start,
      message: err instanceof Error ? err.message : 'Unable to connect to LDAP server.',
    };
  } finally {
    await client.unbind().catch(() => {});
  }
}

async function authenticateWithLdap(
  username: string,
  password: string,
  canonicalDomain: string,
): Promise<{ ok: true; displayName: string } | { ok: false; reason: string }> {
  if (!password || password.length === 0) {
    return { ok: false, reason: 'Password is required.' };
  }
  const ldap = store.ldap;
  const tlsOptions = { rejectUnauthorized: ldap.tlsRejectUnauthorized };
  const client = new LdapClient({
    url: ldap.url,
    timeout: 6000,
    connectTimeout: 6000,
    tlsOptions,
  });

  try {
    if (ldap.useStartTls && ldap.url.toLowerCase().startsWith('ldap://')) {
      await client.startTLS(tlsOptions);
    }

    let targetBindDn = '';
    let displayName = username;

    if (ldap.baseDn.trim() && ldap.userFilter.trim()) {
      if (ldap.bindDn.trim()) {
        const bindPass = decryptSecret(ldap.bindPasswordEnc ?? undefined) || '';
        await client.bind(ldap.bindDn.trim(), bindPass);
      }

      const safeUser = escapeLdapFilter(username);
      const safeDomain = escapeLdapFilter(canonicalDomain);
      const filter = ldap.userFilter
        .replace(/\{\{\s*username\s*\}\}/gi, safeUser)
        .replace(/\{\{\s*domain\s*\}\}/gi, safeDomain);

      const displayAttr = cleanSingleLine(ldap.displayNameAttr, 48) || 'displayName';
      const { searchEntries } = await client.search(ldap.baseDn.trim(), {
        filter,
        scope: 'sub',
        attributes: ['dn', displayAttr, 'displayName', 'cn', 'mail', 'sAMAccountName', 'uid'],
        sizeLimit: 2,
      });

      if (searchEntries.length !== 1 || !searchEntries[0].dn) {
        return { ok: false, reason: 'Directory entry not found or ambiguous.' };
      }

      const entry = searchEntries[0];
      targetBindDn = entry.dn;
      const rawDisplay =
        entry[displayAttr] ?? entry.displayName ?? entry.cn ?? username;
      const picked = Array.isArray(rawDisplay) ? rawDisplay[0] : rawDisplay;
      if (typeof picked === 'string' || picked instanceof Buffer) {
        displayName = cleanSingleLine(picked.toString(), 64) || username;
      }
    } else if (ldap.directBindPattern.trim()) {
      const pattern = ldap.directBindPattern.trim();
      const isDnPattern = pattern.includes('=');
      const subUser = isDnPattern ? escapeLdapDnValue(username) : username;
      const subDomain = isDnPattern ? escapeLdapDnValue(canonicalDomain) : canonicalDomain;
      targetBindDn = pattern
        .replace(/\{\{\s*username\s*\}\}/gi, subUser)
        .replace(/\{\{\s*domain\s*\}\}/gi, subDomain);
    } else {
      return { ok: false, reason: 'LDAP bind configuration is incomplete.' };
    }

    await client.bind(targetBindDn, password);
    return { ok: true, displayName };
  } catch (err) {
    return {
      ok: false,
      reason: err instanceof Error ? err.message : 'LDAP authentication failed.',
    };
  } finally {
    await client.unbind().catch(() => {});
  }
}

function getEffectiveSsoSecret(): string {
  if (ENV_SSO_SECRET) return ENV_SSO_SECRET;
  return decryptSecret(store.sso.clientSecretEnc ?? undefined) || '';
}

function isSsoConfiguredAndEnabled(): boolean {
  const sso = store.sso;
  if (!sso.enabled) return false;
  if (!sso.authorizeUrl || !sso.tokenUrl || !sso.clientId.trim()) return false;
  if (!validateExternalUrl(sso.authorizeUrl).ok || !validateExternalUrl(sso.tokenUrl).ok) return false;
  const hasSecret = getEffectiveSsoSecret().length > 0;
  return hasSecret || Boolean(sso.allowPkcePublicClient);
}

function isTwoFactorConfigured(): boolean {
  if (ENV_DISABLE_2FA || !store.twoFactor.enabled) return false;
  if (store.twoFactor.mode === 'popup') {
    return Boolean(store.twoFactor.portalUrl) && (Boolean(store.twoFactor.sharedSecretEnc) || Boolean(store.twoFactor.verifyUrl));
  }
  return Boolean(store.twoFactor.verifyUrl);
}

// Deliberately ignores whether the secret still decrypts: a broken Duo setup must block, not skip, 2FA.
function doesDuoApplyToRole(role: UserRole): boolean {
  if (ENV_DISABLE_2FA || !store.duo.enabled) return false;
  if (store.duo.applyTo === 'admins') return role === 'admin';
  if (store.duo.applyTo === 'users') return role === 'user';
  return true;
}

function createDuoClient(req: Request, config: DuoConfig): DuoClient {
  return new DuoClient({
    clientId: config.clientId,
    clientSecret: decryptSecret(config.clientSecretEnc ?? undefined) || '',
    apiHost: config.apiHost,
    redirectUrl: `${getBaseOriginForRequest(req)}/auth/duo-callback`,
  });
}

function doesTwoFactorApplyToRole(role: UserRole): boolean {
  if (doesDuoApplyToRole(role)) return true;
  if (!isTwoFactorConfigured()) return false;
  if (store.twoFactor.applyTo === 'admins') return role === 'admin';
  if (store.twoFactor.applyTo === 'users') return role === 'user';
  return true;
}

function serializeAuthSecurity(req: Request) {
  const origin = getBaseOriginForRequest(req);
  return {
    hostingDomain: store.hostingDomain,
    hostingOrigin: store.hostingOrigin,
    sso: {
      enabled: store.sso.enabled,
      providerName: store.sso.providerName,
      buttonLabel: store.sso.buttonLabel,
      authorizeUrl: store.sso.authorizeUrl,
      tokenUrl: store.sso.tokenUrl,
      userInfoUrl: store.sso.userInfoUrl,
      clientId: store.sso.clientId,
      hasClientSecret: getEffectiveSsoSecret().length > 0,
      envClientSecretActive: ENV_SSO_SECRET.length > 0,
      allowPkcePublicClient: store.sso.allowPkcePublicClient,
      scope: store.sso.scope,
      usernameClaim: store.sso.usernameClaim,
      autoCreateUsers: store.sso.autoCreateUsers,
      defaultRole: store.sso.defaultRole,
      callbackUrl: `${origin}/auth/callback`,
      updatedAt: store.sso.updatedAt,
    },
    ldap: {
      enabled: store.ldap.enabled,
      url: store.ldap.url,
      useStartTls: store.ldap.useStartTls,
      tlsRejectUnauthorized: store.ldap.tlsRejectUnauthorized,
      bindDn: store.ldap.bindDn,
      hasBindPassword: Boolean(store.ldap.bindPasswordEnc?.data),
      baseDn: store.ldap.baseDn,
      userFilter: store.ldap.userFilter,
      directBindPattern: store.ldap.directBindPattern,
      displayNameAttr: store.ldap.displayNameAttr,
      domains: store.ldap.domains,
      autoCreateUsers: store.ldap.autoCreateUsers,
      defaultRole: store.ldap.defaultRole,
      defaultAllServers: store.ldap.defaultAllServers,
      updatedAt: store.ldap.updatedAt,
    },
    duo: {
      enabled: store.duo.enabled,
      clientId: store.duo.clientId,
      apiHost: store.duo.apiHost,
      applyTo: store.duo.applyTo,
      hasClientSecret: Boolean(store.duo.clientSecretEnc?.data),
      redirectUrl: `${origin}/auth/duo-callback`,
    },
    twoFactor: {
      enabled: store.twoFactor.enabled,
      mode: store.twoFactor.mode,
      applyTo: store.twoFactor.applyTo,
      label: store.twoFactor.label,
      verifyUrl: store.twoFactor.verifyUrl,
      portalUrl: store.twoFactor.portalUrl,
      hasSharedSecret: Boolean(store.twoFactor.sharedSecretEnc?.data),
      callbackUrl: `${origin}/auth/2fa-callback`,
      envDisabled: ENV_DISABLE_2FA,
      updatedAt: store.twoFactor.updatedAt,
    },
  };
}

function pruneBoundedMap<T extends { expiresAt: number }>(map: Map<string, T>, maxEntries: number): void {
  const now = Date.now();
  for (const [key, item] of map.entries()) {
    if (now > item.expiresAt) map.delete(key);
  }
  while (map.size >= maxEntries) {
    const oldest = map.keys().next().value;
    if (!oldest) break;
    map.delete(oldest);
  }
}

function signMfaChallengeToken(challengeId: string, expiresAt: number): string {
  const payload = Buffer.from(JSON.stringify({ kind: 'mfa-challenge', cid: challengeId, exp: expiresAt }), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

function verifyMfaChallengeToken(token: unknown): PendingMfaChallenge | null {
  if (typeof token !== 'string' || !token.includes('.')) return null;
  const [payload, sig] = token.split('.');
  if (!payload || !sig) return null;
  const expectedSig = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
  if (!safeEqualStrings(sig, expectedSig)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as {
      kind?: string;
      cid?: string;
      exp?: number;
    };
    if (parsed.kind !== 'mfa-challenge' || !parsed.cid || !parsed.exp || Date.now() > parsed.exp) {
      return null;
    }
    const entry = mfaChallenges.get(parsed.cid);
    if (!entry || Date.now() > entry.expiresAt) {
      if (parsed.cid) mfaChallenges.delete(parsed.cid);
      return null;
    }
    return entry;
  } catch {
    return null;
  }
}

function createMfaChallengeResponse(params: {
  uid: string;
  username: string;
  displayName: string;
  domain: string;
  role: UserRole;
  authSource: AuthSource;
  tv: number;
  allowedServerIds: string[];
  mustChangePassword: boolean;
}) {
  pruneBoundedMap(mfaChallenges, 2000);
  const id = crypto.randomBytes(24).toString('hex');
  const expiresAt = Date.now() + 5 * 60 * 1000;
  mfaChallenges.set(id, {
    id,
    ...params,
    duo: doesDuoApplyToRole(params.role),
    attempts: 0,
    expiresAt,
  });
  return {
    mfaRequired: true as const,
    challengeToken: signMfaChallengeToken(id, expiresAt),
    mode: doesDuoApplyToRole(params.role) ? ('duo' as const) : store.twoFactor.mode,
    label: doesDuoApplyToRole(params.role) ? 'Duo Security' : store.twoFactor.label || 'Two-factor verification',
    portalUrl: store.twoFactor.portalUrl || null,
    username: params.username,
  };
}

function issueUserSessionFromChallenge(challenge: PendingMfaChallenge) {
  const verifiedUser = resolveActiveUser({
    uid: challenge.uid,
    username: challenge.username,
    displayName: challenge.displayName,
    domain: challenge.domain,
    role: challenge.role,
    authSource: challenge.authSource,
    tv: challenge.tv,
    allowedServerIds: challenge.allowedServerIds,
    mustChangePassword: challenge.mustChangePassword,
    iat: Date.now(),
    exp: Date.now() + 60_000,
    jti: 'challenge-check',
  });
  if (!verifiedUser) return null;

  const token = issueToken({
    uid: verifiedUser.uid,
    username: verifiedUser.username,
    displayName: verifiedUser.displayName,
    domain: verifiedUser.domain,
    role: verifiedUser.role,
    authSource: verifiedUser.authSource,
    tv: verifiedUser.tv,
    allowedServerIds: verifiedUser.allowedServerIds,
    mustChangePassword: verifiedUser.mustChangePassword,
  });

  return {
    token,
    user: {
      id: verifiedUser.uid,
      username: verifiedUser.username,
      displayName: verifiedUser.displayName || verifiedUser.username,
      domain: verifiedUser.domain,
      role: verifiedUser.role,
      authSource: verifiedUser.authSource,
      allowedServerIds: verifiedUser.allowedServerIds,
      mustChangePassword: Boolean(verifiedUser.mustChangePassword),
    },
  };
}

async function callCustom2faWebhook(
  targetUrl: string,
  sharedSecret: string,
  payload: Record<string, unknown>,
): Promise<{ ok: boolean; status: number; message: string }> {
  const validatedUrl = await assertSafeOutboundUrl(targetUrl);
  const bodyStr = JSON.stringify(payload);
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    Accept: 'application/json',
  };
  if (sharedSecret) {
    headers.Authorization = `Bearer ${sharedSecret}`;
    headers['X-Keytime-Signature'] = `sha256=${crypto
      .createHmac('sha256', sharedSecret)
      .update(bodyStr)
      .digest('hex')}`;
  }
  const resp = await fetch(validatedUrl.toString(), {
    method: 'POST',
    headers,
    body: bodyStr,
    redirect: 'error',
    signal: AbortSignal.timeout(8000),
  });
  const text = await resp.text();
  let json: Record<string, unknown> | null = null;
  try {
    json = text ? (JSON.parse(text) as Record<string, unknown>) : null;
  } catch {
    json = null;
  }
  if (!resp.ok) {
    const errMsg =
      (json && typeof json.error === 'string' && json.error) ||
      (json && typeof json.message === 'string' && json.message) ||
      `2FA endpoint rejected verification (HTTP ${resp.status}).`;
    return { ok: false, status: resp.status, message: errMsg };
  }
  if (json) {
    if (json.verified === false || json.ok === false || json.valid === false || json.success === false) {
      const errMsg =
        (typeof json.error === 'string' && json.error) ||
        (typeof json.message === 'string' && json.message) ||
        'Verification code rejected by custom 2FA service.';
      return { ok: false, status: resp.status, message: errMsg };
    }
    const explicitPass =
      json.verified === true || json.ok === true || json.valid === true || json.success === true;
    if (!explicitPass) {
      return {
        ok: false,
        status: resp.status,
        message: 'Custom 2FA endpoint must return JSON { "verified": true } (or ok/valid/success: true).',
      };
    }
    return { ok: true, status: resp.status, message: 'Verified' };
  }
  return {
    ok: false,
    status: resp.status,
    message: 'Custom 2FA endpoint must return JSON { "verified": true }.',
  };
}

function renderPopupCallbackHtml(
  eventType: 'OAUTH_AUTH_SUCCESS' | 'OAUTH_AUTH_ERROR' | 'MFA_AUTH_SUCCESS' | 'MFA_AUTH_ERROR',
  errorMessage?: string,
): string {
  const payload =
    eventType.endsWith('_SUCCESS')
      ? { type: eventType }
      : { type: eventType, error: errorMessage || 'Verification failed' };
  const safeJson = JSON.stringify(payload).replace(/</g, '\\u003c');
  const statusText = eventType.endsWith('_SUCCESS')
    ? 'Authentication complete. This window will close automatically.'
    : 'Authentication could not be completed. You may close this window and try again.';
  return `<!doctype html>
<html>
  <head><meta charset="utf-8" /><title>Keytime Access Authentication</title></head>
  <body style="font-family:system-ui,sans-serif;padding:24px;color:#0f172a;">
    <script>
      (function () {
        var msg = ${safeJson};
        if (window.opener) {
          window.opener.postMessage(msg, window.location.origin);
          window.close();
        } else {
          window.location.href = '/';
        }
      })();
    </script>
    <p>${statusText}</p>
  </body>
</html>`;
}

// Public health & branding endpoints
app.get('/api/health', (_req, res) => {
  res.json({
    ok: true,
    uptimeSeconds: Math.floor((Date.now() - serverStartedAt) / 1000),
    guacdEnabled: GUACD_ENABLED,
  });
});

app.get('/api/branding', (_req, res) => {
  res.json(store.branding);
});

app.get('/api/auth/status', (_req, res) => {
  const envCreds = envAdminCredentials();
  const ssoReady = isSsoConfiguredAndEnabled();
  const ldapReady = isLdapConfiguredAndEnabled();
  res.json({
    needsSetup: !envCreds && store.admin === null,
    envManaged: Boolean(envCreds),
    allowLocalhostTargets: isLocalhostAllowed(),
    allowPrivateTargets: isPrivateLanAllowed(),
    guacdEnabled: GUACD_ENABLED,
    guacdHost: GUACD_ENABLED ? `${GUACD_HOST}:${GUACD_PORT}` : '',
    hostingDomain: store.hostingDomain,
    hostingOrigin: store.hostingOrigin,
    loginDomains: store.loginDomains,
    sso: ssoReady
      ? {
          enabled: true,
          buttonLabel: store.sso.buttonLabel || 'Sign in with SSO',
          providerName: store.sso.providerName || 'SSO Provider',
        }
      : null,
    ldap: ldapReady
      ? {
          enabled: true,
          domains: store.ldap.domains,
        }
      : null,
    custom2faEnabled: isTwoFactorConfigured(),
  });
});

// One-time first-run admin setup
app.post('/api/auth/setup', (req, res) => {
  const ip = req.ip || req.socket.remoteAddress || 'unknown';
  if (!bumpBucket(`setup:${ip}`, 10, 5 * 60 * 1000)) {
    res.status(429).json({ error: 'Too many setup attempts. Please wait a few minutes.' });
    return;
  }
  const envCreds = envAdminCredentials();
  if (envCreds || store.admin !== null) {
    res.status(403).json({ error: 'Gateway administrator is already configured.' });
    return;
  }

  const hostingCheck = normalizeHostingDomain(req.body?.hostingDomain);
  if (!hostingCheck.ok) {
    res.status(400).json({ error: hostingCheck.error });
    return;
  }
  const userCheck = validateUsername(req.body?.username);
  if (!userCheck.ok) {
    res.status(400).json({ error: userCheck.error });
    return;
  }
  const passCheck = validatePasswordStrength(req.body?.password);
  if (!passCheck.ok) {
    res.status(400).json({ error: passCheck.error });
    return;
  }
  const domain = cleanSingleLine(req.body?.domain, 64);
  if (domain && !LOGIN_DOMAIN_RE.test(domain)) {
    res.status(400).json({
      error: 'Login domain must use letters, numbers, dots, underscores, or hyphens.',
    });
    return;
  }

  const { salt, hash } = hashPassword(passCheck.value);
  store.hostingDomain = hostingCheck.domain;
  store.hostingOrigin = hostingCheck.origin;
  if (domain && !store.loginDomains.some((d) => d.toLowerCase() === domain.toLowerCase())) {
    store.loginDomains.push(domain);
    if (!store.branding.defaultDomain) {
      store.branding.defaultDomain = domain;
    }
  }
  store.admin = {
    username: userCheck.value,
    domain,
    salt,
    passwordHash: hash,
    tokenVersion: 1,
    createdAt: new Date().toISOString(),
  };
  saveStore(store);

  const token = issueToken({
    uid: 'local-admin',
    username: userCheck.value,
    displayName: userCheck.value,
    domain,
    role: 'admin',
    authSource: 'local',
    tv: 1,
    allowedServerIds: ['*'],
  });
  addAudit(
    userCheck.value,
    'auth',
    'Initial gateway administrator configured',
    hostingCheck.domain || userCheck.value,
    'success',
  );

  res.status(201).json({
    token,
    hostingDomain: store.hostingDomain,
    hostingOrigin: store.hostingOrigin,
    user: {
      id: 'local-admin',
      username: userCheck.value,
      displayName: userCheck.value,
      domain,
      role: 'admin',
      authSource: 'local',
      allowedServerIds: ['*'],
      mustChangePassword: false,
    },
  });
});

// Sign In (timing-safe across env admin, primary local admin, LDAP directory, and store.users)
app.post('/api/auth/login', async (req, res) => {
  const ip = req.ip || req.socket.remoteAddress || 'unknown';
  const username = cleanSingleLine(req.body?.username, 64);
  const rawDomain = cleanSingleLine(req.body?.domain, 70);
  const domain = rawDomain.replace(/^LDAP:/i, '').trim();
  const password = typeof req.body?.password === 'string' ? req.body.password : '';

  if (!checkLoginRateLimit(ip, username)) {
    res.status(429).json({ error: 'Too many sign-in attempts. Please wait a few minutes.' });
    return;
  }

  if (!username || !password || password.length > 128) {
    res.status(400).json({ error: 'Enter both username and password.' });
    return;
  }

  const lower = username.toLowerCase();
  const envCreds = envAdminCredentials();
  if (envCreds && safeEqualStrings(lower, envCreds.username.toLowerCase())) {
    const passOk = safeEqualStrings(password, envCreds.password);
    if (!passOk) {
      addAudit(username, 'auth', 'Failed gateway sign-in', 'env-admin', 'failure');
      res.status(401).json({ error: 'Invalid credentials. Check your username and password.' });
      return;
    }
    clearLoginRateLimit(ip, username);
    if (doesTwoFactorApplyToRole('admin')) {
      res.json(
        createMfaChallengeResponse({
          uid: 'env-admin',
          username: envCreds.username,
          displayName: envCreds.username,
          domain,
          role: 'admin',
          authSource: 'env',
          tv: 1,
          allowedServerIds: ['*'],
          mustChangePassword: false,
        }),
      );
      return;
    }
    const token = issueToken({
      uid: 'env-admin',
      username: envCreds.username,
      displayName: envCreds.username,
      domain,
      role: 'admin',
      authSource: 'env',
      tv: 1,
      allowedServerIds: ['*'],
    });
    addAudit(envCreds.username, 'auth', 'Signed in to gateway', domain || 'default', 'success');
    res.json({
      token,
      user: {
        id: 'env-admin',
        username: envCreds.username,
        displayName: envCreds.username,
        domain,
        role: 'admin',
        authSource: 'env',
        allowedServerIds: ['*'],
        mustChangePassword: false,
      },
    });
    return;
  }

  if (!envCreds && store.admin && safeEqualStrings(lower, store.admin.username.toLowerCase())) {
    const passOk = verifyPassword(password, store.admin.salt, store.admin.passwordHash);
    let canonicalAdminDomain = domain || store.admin.domain;
    let domainOk = true;
    if (store.loginDomains.length > 0) {
      const matched = findCanonicalLoginDomain(domain);
      if (matched) {
        canonicalAdminDomain = matched;
      } else {
        domainOk = false;
      }
    }
    if (!passOk || !domainOk) {
      addAudit(
        username,
        'auth',
        !passOk ? 'Failed gateway sign-in' : 'Blocked admin sign-in from unlisted domain',
        store.admin.username,
        'failure',
      );
      res.status(401).json({ error: 'Invalid credentials or domain. Check your username, domain, and password.' });
      return;
    }
    clearLoginRateLimit(ip, username);
    const activeDomain = canonicalAdminDomain;
    const tv = store.admin.tokenVersion ?? 1;
    if (doesTwoFactorApplyToRole('admin')) {
      res.json(
        createMfaChallengeResponse({
          uid: 'local-admin',
          username: store.admin.username,
          displayName: store.admin.username,
          domain: activeDomain,
          role: 'admin',
          authSource: 'local',
          tv,
          allowedServerIds: ['*'],
          mustChangePassword: false,
        }),
      );
      return;
    }
    const token = issueToken({
      uid: 'local-admin',
      username: store.admin.username,
      displayName: store.admin.username,
      domain: activeDomain,
      role: 'admin',
      authSource: 'local',
      tv,
      allowedServerIds: ['*'],
    });
    addAudit(store.admin.username, 'auth', 'Signed in to gateway', activeDomain || 'local', 'success');
    res.json({
      token,
      user: {
        id: 'local-admin',
        username: store.admin.username,
        displayName: store.admin.username,
        domain: activeDomain,
        role: 'admin',
        authSource: 'local',
        allowedServerIds: ['*'],
        mustChangePassword: false,
      },
    });
    return;
  }

  const matchedUser = store.users.find((u) => u.username.toLowerCase() === lower);
  const ldapReady = isLdapConfiguredAndEnabled();
  const ldapDomain = ldapReady ? findCanonicalLdapDomain(domain) : null;
  const shouldUseLdap = Boolean(
    ldapDomain && (!matchedUser || matchedUser.authSource === 'ldap'),
  );

  if (shouldUseLdap && ldapDomain) {
    const canonicalDomain =
      store.loginDomains.length > 0 ? findCanonicalLoginDomain(domain) : ldapDomain;
    if (!canonicalDomain) {
      addAudit(username, 'auth', 'Blocked LDAP sign-in from unlisted domain', domain, 'failure');
      res.status(401).json({ error: 'Invalid credentials or domain. Check your username, domain, and password.' });
      return;
    }

    if (matchedUser) {
      const domainCheck = isDomainAllowedForUser(matchedUser, canonicalDomain);
      if (matchedUser.status !== 'active' || !domainCheck.ok) {
        addAudit(
          username,
          'auth',
          matchedUser.status !== 'active'
            ? 'Blocked LDAP sign-in to disabled account'
            : 'Blocked LDAP sign-in from unassigned domain',
          `${matchedUser.username} (${canonicalDomain})`,
          'failure',
        );
        res.status(401).json({ error: 'Invalid credentials or domain. Check your username, domain, and password.' });
        return;
      }
    }

    const ldapResult = await authenticateWithLdap(username, password, canonicalDomain);
    if (!ldapResult.ok) {
      addAudit(
        username,
        'auth',
        'Failed LDAP sign-in',
        `${username} (${canonicalDomain})`,
        'failure',
      );
      res.status(401).json({ error: 'Invalid credentials or domain. Check your username, domain, and password.' });
      return;
    }

    let account = matchedUser;
    if (!account) {
      if (!store.ldap.autoCreateUsers) {
        addAudit(
          username,
          'auth',
          'Blocked unprovisioned LDAP sign-in',
          `${username} (${canonicalDomain})`,
          'failure',
        );
        res.status(403).json({
          error: 'Your LDAP account is valid, but no portal account exists. Ask an administrator to add your account.',
        });
        return;
      }
      const nowIso = new Date().toISOString();
      const { salt, hash } = hashPassword(crypto.randomBytes(24).toString('hex'));
      const newRole: UserRole = store.ldap.defaultRole === 'admin' ? 'admin' : 'user';
      account = {
        id: `usr-${crypto.randomUUID().slice(0, 8)}`,
        username,
        displayName: ldapResult.displayName || username,
        domain: canonicalDomain,
        allowedDomains: [canonicalDomain],
        role: newRole,
        status: 'active',
        authSource: 'ldap',
        salt,
        passwordHash: hash,
        tokenVersion: 1,
        allowedServerIds: newRole === 'admin' || store.ldap.defaultAllServers ? ['*'] : [],
        mustChangePassword: false,
        createdAt: nowIso,
        updatedAt: nowIso,
        lastLoginAt: nowIso,
        createdBy: 'ldap',
      };
      store.users.push(account);
      saveStore(store);
      addAudit(account.username, 'auth', 'Auto-created LDAP account', canonicalDomain, 'success');
    } else {
      account.displayName = ldapResult.displayName || account.displayName;
      account.domain = canonicalDomain;
    }

    clearLoginRateLimit(ip, username);
    if (doesTwoFactorApplyToRole(account.role)) {
      res.json(
        createMfaChallengeResponse({
          uid: account.id,
          username: account.username,
          displayName: account.displayName,
          domain: canonicalDomain,
          role: account.role,
          authSource: 'ldap',
          tv: account.tokenVersion,
          allowedServerIds: account.role === 'admin' ? ['*'] : account.allowedServerIds,
          mustChangePassword: false,
        }),
      );
      return;
    }

    account.lastLoginAt = new Date().toISOString();
    saveStore(store);

    const token = issueToken({
      uid: account.id,
      username: account.username,
      displayName: account.displayName,
      domain: canonicalDomain,
      role: account.role,
      authSource: 'ldap',
      tv: account.tokenVersion,
      allowedServerIds: account.role === 'admin' ? ['*'] : account.allowedServerIds,
      mustChangePassword: false,
    });
    addAudit(account.username, 'auth', 'Signed in via LDAP', canonicalDomain, 'success');
    res.json({
      token,
      user: {
        id: account.id,
        username: account.username,
        displayName: account.displayName,
        domain: canonicalDomain,
        role: account.role,
        authSource: 'ldap',
        allowedServerIds: account.role === 'admin' ? ['*'] : account.allowedServerIds,
        mustChangePassword: false,
      },
    });
    return;
  }

  if (!matchedUser) {
    // Burn comparable CPU to prevent username-enumeration timing oracle
    verifyPassword(password, DUMMY_CREDENTIAL.salt, DUMMY_CREDENTIAL.hash);
    if (!envCreds && !store.admin && store.users.length === 0) {
      res.status(409).json({ error: 'Complete initial administrator setup first.' });
      return;
    }
    addAudit(username, 'auth', 'Failed gateway sign-in', username, 'failure');
    res.status(401).json({ error: 'Invalid credentials or domain. Check your username, domain, and password.' });
    return;
  }

  const passOk =
    matchedUser.authSource !== 'sso' &&
    matchedUser.authSource !== 'ldap' &&
    verifyPassword(password, matchedUser.salt, matchedUser.passwordHash);
  const domainCheck = isDomainAllowedForUser(matchedUser, domain);
  if (!passOk || matchedUser.status !== 'active' || !domainCheck.ok) {
    addAudit(
      username,
      'auth',
      matchedUser.status !== 'active'
        ? 'Blocked sign-in to disabled account'
        : !passOk
          ? 'Failed gateway sign-in'
          : 'Blocked sign-in from unassigned domain',
      `${matchedUser.username}${domain ? ` (${domain})` : ''}`,
      'failure',
    );
    res.status(401).json({ error: 'Invalid credentials or domain. Check your username, domain, and password.' });
    return;
  }

  clearLoginRateLimit(ip, username);
  const activeDomain = domainCheck.canonicalDomain;
  if (doesTwoFactorApplyToRole(matchedUser.role)) {
    res.json(
      createMfaChallengeResponse({
        uid: matchedUser.id,
        username: matchedUser.username,
        displayName: matchedUser.displayName,
        domain: activeDomain,
        role: matchedUser.role,
        authSource: matchedUser.authSource || 'local',
        tv: matchedUser.tokenVersion,
        allowedServerIds: matchedUser.role === 'admin' ? ['*'] : matchedUser.allowedServerIds,
        mustChangePassword: matchedUser.mustChangePassword,
      }),
    );
    return;
  }

  matchedUser.lastLoginAt = new Date().toISOString();
  saveStore(store);

  const token = issueToken({
    uid: matchedUser.id,
    username: matchedUser.username,
    displayName: matchedUser.displayName,
    domain: activeDomain,
    role: matchedUser.role,
    authSource: matchedUser.authSource || 'local',
    tv: matchedUser.tokenVersion,
    allowedServerIds: matchedUser.role === 'admin' ? ['*'] : matchedUser.allowedServerIds,
    mustChangePassword: matchedUser.mustChangePassword,
  });
  addAudit(matchedUser.username, 'auth', 'Signed in to gateway', activeDomain || 'local', 'success');
  res.json({
    token,
    user: {
      id: matchedUser.id,
      username: matchedUser.username,
      displayName: matchedUser.displayName,
      domain: activeDomain,
      role: matchedUser.role,
      authSource: matchedUser.authSource || 'local',
      allowedServerIds: matchedUser.role === 'admin' ? ['*'] : matchedUser.allowedServerIds,
      mustChangePassword: matchedUser.mustChangePassword,
    },
  });
});

app.get('/api/auth/me', requireAuth, (req: AuthenticatedRequest, res) => {
  const user = req.authUser!;
  res.json({
    id: user.uid,
    username: user.username,
    displayName: user.displayName || user.username,
    domain: user.domain,
    role: user.role,
    authSource: user.authSource,
    allowedServerIds: user.allowedServerIds,
    mustChangePassword: Boolean(user.mustChangePassword),
  });
});

app.post('/api/auth/change-password', requireAuth, (req: AuthenticatedRequest, res) => {
  const user = req.authUser!;
  const ip = req.ip || req.socket.remoteAddress || 'unknown';
  if (!bumpBucket(`pwd:${ip}:${user.uid}`, 10, 5 * 60 * 1000)) {
    res.status(429).json({ error: 'Too many password change attempts. Please wait a few minutes.' });
    return;
  }
  if (user.authSource === 'env') {
    res.status(400).json({
      error: 'This account is managed by GATEWAY_ADMIN_PASSWORD in your server environment.',
    });
    return;
  }
  if (user.authSource === 'sso') {
    res.status(400).json({
      error: 'This account signs in through SSO. Manage its password at your identity provider.',
    });
    return;
  }
  const currentPassword = typeof req.body?.currentPassword === 'string' ? req.body.currentPassword : '';
  const newCheck = validatePasswordStrength(req.body?.newPassword);
  if (!currentPassword) {
    res.status(400).json({ error: 'Enter your current password.' });
    return;
  }
  if (!newCheck.ok) {
    res.status(400).json({ error: newCheck.error });
    return;
  }

  if (user.uid === 'local-admin' && store.admin) {
    if (!verifyPassword(currentPassword, store.admin.salt, store.admin.passwordHash)) {
      res.status(401).json({ error: 'Current password is incorrect.' });
      return;
    }
    const { salt, hash } = hashPassword(newCheck.value);
    store.admin.salt = salt;
    store.admin.passwordHash = hash;
    store.admin.tokenVersion = (store.admin.tokenVersion ?? 1) + 1;
    saveStore(store);
    revokeToken(user.jti, user.exp);
    const freshToken = issueToken({
      uid: 'local-admin',
      username: store.admin.username,
      displayName: store.admin.username,
      domain: user.domain,
      role: 'admin',
      authSource: 'local',
      tv: store.admin.tokenVersion,
      allowedServerIds: ['*'],
    });
    addAudit(user.username, 'auth', 'Changed account password', user.username, 'success');
    res.json({ ok: true, token: freshToken });
    return;
  }

  const record = store.users.find((u) => u.id === user.uid);
  if (!record) {
    res.status(404).json({ error: 'Account not found.' });
    return;
  }
  if (!verifyPassword(currentPassword, record.salt, record.passwordHash)) {
    res.status(401).json({ error: 'Current password is incorrect.' });
    return;
  }
  const { salt, hash } = hashPassword(newCheck.value);
  record.salt = salt;
  record.passwordHash = hash;
  record.tokenVersion += 1;
  record.mustChangePassword = false;
  record.updatedAt = new Date().toISOString();
  saveStore(store);
  revokeToken(user.jti, user.exp);
  const freshToken = issueToken({
    uid: record.id,
    username: record.username,
    displayName: record.displayName,
    domain: user.domain,
    role: record.role,
    authSource: 'local',
    tv: record.tokenVersion,
    allowedServerIds: record.role === 'admin' ? ['*'] : record.allowedServerIds,
    mustChangePassword: false,
  });
  addAudit(user.username, 'auth', 'Changed account password', user.username, 'success');
  res.json({ ok: true, token: freshToken });
});

app.post('/api/auth/logout', requireAuth, (req: AuthenticatedRequest, res) => {
  const user = req.authUser!;
  revokeToken(user.jti, user.exp);
  addAudit(user.username, 'auth', 'Signed out of gateway', user.username, 'success');
  res.json({ ok: true });
});

// ── SSO (OAuth 2.0 / OIDC Popup Flow) & Custom 2FA Routes ─────────────────────

app.get('/api/auth/sso/url', (req, res) => {
  const ip = req.ip || req.socket.remoteAddress || 'unknown';
  if (!bumpBucket(`sso-url:${ip}`, 30, 5 * 60 * 1000)) {
    res.status(429).json({ error: 'Too many SSO requests. Please wait a few minutes.' });
    return;
  }
  if (!isSsoConfiguredAndEnabled()) {
    res.status(404).json({ error: 'Single Sign-On is not configured on this gateway.' });
    return;
  }
  pruneBoundedMap(ssoPendingStates, 1000);
  const state = crypto.randomBytes(32).toString('hex');
  const nonce = crypto.randomBytes(32).toString('hex');
  const codeVerifier = crypto.randomBytes(32).toString('base64url');
  const codeChallenge = crypto.createHash('sha256').update(codeVerifier).digest('base64url');
  const redirectUri = `${getBaseOriginForRequest(req)}/auth/callback`;

  ssoPendingStates.set(state, {
    nonceHash: sha256Hex(nonce),
    codeVerifier,
    redirectUri,
    expiresAt: Date.now() + 10 * 60 * 1000,
  });

  res.cookie(OAUTH_STATE_COOKIE, nonce, authCookieOptions(req, '/auth/callback', 10 * 60 * 1000));

  const authUrl = new URL(store.sso.authorizeUrl);
  authUrl.searchParams.set('client_id', store.sso.clientId.trim());
  authUrl.searchParams.set('redirect_uri', redirectUri);
  authUrl.searchParams.set('response_type', 'code');
  authUrl.searchParams.set('scope', store.sso.scope.trim() || 'openid profile email');
  authUrl.searchParams.set('state', state);
  authUrl.searchParams.set('code_challenge', codeChallenge);
  authUrl.searchParams.set('code_challenge_method', 'S256');

  res.json({ url: authUrl.toString() });
});

app.get(['/auth/callback', '/auth/callback/'], async (req, res) => {
  const errParam = typeof req.query.error === 'string' ? cleanSingleLine(req.query.error, 120) : undefined;
  const errDesc =
    typeof req.query.error_description === 'string'
      ? cleanSingleLine(req.query.error_description, 160)
      : undefined;
  const code = typeof req.query.code === 'string' ? req.query.code : undefined;
  const state = typeof req.query.state === 'string' ? req.query.state : undefined;
  const cookies = parseCookies(req.headers.cookie);
  const nonceCookie = cookies[OAUTH_STATE_COOKIE];

  res.clearCookie(OAUTH_STATE_COOKIE, {
    ...authCookieOptions(req, '/auth/callback', 0),
    maxAge: undefined,
  });

  if (errParam || !code || !state || !nonceCookie) {
    res
      .status(400)
      .type('html')
      .send(renderPopupCallbackHtml('OAUTH_AUTH_ERROR', errDesc || errParam || 'Invalid SSO callback request.'));
    return;
  }

  const stateEntry = ssoPendingStates.get(state);
  ssoPendingStates.delete(state);
  if (!stateEntry || Date.now() > stateEntry.expiresAt) {
    res
      .status(400)
      .type('html')
      .send(renderPopupCallbackHtml('OAUTH_AUTH_ERROR', 'SSO sign-in session expired. Please try again.'));
    return;
  }
  const expectedBuf = Buffer.from(stateEntry.nonceHash, 'utf8');
  const actualBuf = Buffer.from(sha256Hex(nonceCookie), 'utf8');
  if (expectedBuf.length !== actualBuf.length || !crypto.timingSafeEqual(expectedBuf, actualBuf)) {
    res
      .status(400)
      .type('html')
      .send(renderPopupCallbackHtml('OAUTH_AUTH_ERROR', 'Invalid SSO state binding.'));
    return;
  }

  if (!isSsoConfiguredAndEnabled()) {
    res
      .status(400)
      .type('html')
      .send(renderPopupCallbackHtml('OAUTH_AUTH_ERROR', 'SSO is no longer enabled.'));
    return;
  }

  try {
    const safeTokenUrl = await assertSafeOutboundUrl(store.sso.tokenUrl);
    const params = new URLSearchParams({
      grant_type: 'authorization_code',
      client_id: store.sso.clientId.trim(),
      code,
      redirect_uri: stateEntry.redirectUri,
      code_verifier: stateEntry.codeVerifier,
    });
    const clientSecret = getEffectiveSsoSecret();
    if (clientSecret) {
      params.set('client_secret', clientSecret);
    }

    const tokenResp = await fetch(safeTokenUrl.toString(), {
      method: 'POST',
      headers: {
        Accept: 'application/json',
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: params.toString(),
      redirect: 'error',
      signal: AbortSignal.timeout(10_000),
    });

    const tokenText = await tokenResp.text();
    let tokenData: Record<string, unknown> = {};
    try {
      tokenData = JSON.parse(tokenText) as Record<string, unknown>;
    } catch {
      const qs = new URLSearchParams(tokenText);
      if (qs.get('access_token')) tokenData = { access_token: qs.get('access_token') || '' };
    }

    if (!tokenResp.ok || (!tokenData.access_token && !tokenData.id_token)) {
      throw new Error(
        (typeof tokenData.error_description === 'string' && tokenData.error_description) ||
          (typeof tokenData.error === 'string' && tokenData.error) ||
          'Token exchange failed',
      );
    }

    let claims: Record<string, unknown> = {};
    if (store.sso.userInfoUrl && typeof tokenData.access_token === 'string' && tokenData.access_token) {
      const safeUserInfoUrl = await assertSafeOutboundUrl(store.sso.userInfoUrl);
      const infoResp = await fetch(safeUserInfoUrl.toString(), {
        headers: {
          Accept: 'application/json',
          Authorization: `Bearer ${tokenData.access_token}`,
        },
        redirect: 'error',
        signal: AbortSignal.timeout(8000),
      });
      if (infoResp.ok) {
        claims = (await infoResp.json()) as Record<string, unknown>;
      }
    }

    if (Object.keys(claims).length === 0 && typeof tokenData.id_token === 'string') {
      const parts = tokenData.id_token.split('.');
      if (parts.length === 3) {
        try {
          claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')) as Record<string, unknown>;
        } catch {
          // ignore malformed id_token
        }
      }
    }

    const claimKey = store.sso.usernameClaim.trim() || 'preferred_username';
    const rawCandidate =
      (typeof claims[claimKey] === 'string' && claims[claimKey]) ||
      (typeof claims.preferred_username === 'string' && claims.preferred_username) ||
      (typeof claims.email === 'string' && claims.email) ||
      (typeof claims.login === 'string' && claims.login) ||
      (typeof claims.username === 'string' && claims.username) ||
      (typeof claims.sub === 'string' && claims.sub) ||
      '';

    const sanitizedUser = rawCandidate
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9._-]/g, '_')
      .slice(0, 32);

    if (!sanitizedUser || sanitizedUser.length < 3) {
      res
        .status(400)
        .type('html')
        .send(
          renderPopupCallbackHtml(
            'OAUTH_AUTH_ERROR',
            'SSO provider did not return a valid username claim.',
          ),
        );
      return;
    }

    const displayFromClaim = cleanSingleLine(
      (typeof claims.name === 'string' && claims.name) || rawCandidate,
      64,
    );

    let account = store.users.find((u) => u.username.toLowerCase() === sanitizedUser);
    if (!account) {
      if (!store.sso.autoCreateUsers) {
        addAudit(sanitizedUser, 'auth', 'Blocked unprovisioned SSO sign-in', sanitizedUser, 'failure');
        res
          .status(403)
          .type('html')
          .send(
            renderPopupCallbackHtml(
              'OAUTH_AUTH_ERROR',
              'No portal account matches your SSO user. Ask an administrator to create your account.',
            ),
          );
        return;
      }
      const nowIso = new Date().toISOString();
      const { salt, hash } = hashPassword(crypto.randomBytes(24).toString('hex'));
      const newRole: UserRole = store.sso.defaultRole === 'admin' ? 'admin' : 'user';
      account = {
        id: `usr-${crypto.randomUUID().slice(0, 8)}`,
        username: sanitizedUser,
        displayName: displayFromClaim || sanitizedUser,
        domain: store.branding.defaultDomain || '',
        role: newRole,
        status: 'active',
        authSource: 'sso',
        salt,
        passwordHash: hash,
        tokenVersion: 1,
        allowedServerIds: newRole === 'admin' ? ['*'] : [],
        mustChangePassword: false,
        createdAt: nowIso,
        updatedAt: nowIso,
        lastLoginAt: nowIso,
        createdBy: 'sso',
      };
      store.users.push(account);
      saveStore(store);
      addAudit(account.username, 'auth', 'Auto-created SSO account', `${account.role}`, 'success');
    } else if (account.status !== 'active') {
      addAudit(account.username, 'auth', 'Blocked SSO sign-in to disabled account', account.username, 'failure');
      res
        .status(403)
        .type('html')
        .send(renderPopupCallbackHtml('OAUTH_AUTH_ERROR', 'This account has been disabled.'));
      return;
    }

    pruneBoundedMap(ssoHandoffs, 1000);
    const handoffId = crypto.randomBytes(32).toString('hex');
    ssoHandoffs.set(handoffId, {
      uid: account.id,
      username: account.username,
      displayName: account.displayName,
      domain: account.domain || store.branding.defaultDomain || '',
      role: account.role,
      tv: account.tokenVersion,
      allowedServerIds: account.role === 'admin' ? ['*'] : account.allowedServerIds,
      expiresAt: Date.now() + 120_000,
    });

    res.cookie(
      SSO_HANDOFF_COOKIE,
      handoffId,
      authCookieOptions(req, '/api/auth/sso/session', 120_000),
    );
    res.type('html').send(renderPopupCallbackHtml('OAUTH_AUTH_SUCCESS'));
  } catch (err) {
    console.error('SSO callback error:', err);
    res
      .status(500)
      .type('html')
      .send(renderPopupCallbackHtml('OAUTH_AUTH_ERROR', 'SSO identity exchange failed.'));
  }
});

app.post('/api/auth/sso/session', (req, res) => {
  if (!isSameOriginMutation(req)) {
    res.status(403).json({ error: 'Cross-origin SSO completion rejected.' });
    return;
  }
  const cookies = parseCookies(req.headers.cookie);
  const handoffId = cookies[SSO_HANDOFF_COOKIE];
  res.clearCookie(SSO_HANDOFF_COOKIE, {
    ...authCookieOptions(req, '/api/auth/sso/session', 0),
    maxAge: undefined,
  });

  if (!handoffId) {
    res.status(401).json({ error: 'Missing SSO completion session. Please try again.' });
    return;
  }
  const entry = ssoHandoffs.get(handoffId);
  ssoHandoffs.delete(handoffId);
  if (!entry || Date.now() > entry.expiresAt) {
    res.status(401).json({ error: 'SSO session expired. Please sign in again.' });
    return;
  }

  const account = store.users.find((u) => u.id === entry.uid);
  if (!account || account.status !== 'active' || account.tokenVersion !== entry.tv) {
    res.status(403).json({ error: 'Account is disabled or session revoked.' });
    return;
  }

  if (doesTwoFactorApplyToRole(account.role)) {
    res.json(
      createMfaChallengeResponse({
        uid: account.id,
        username: account.username,
        displayName: account.displayName,
        domain: entry.domain,
        role: account.role,
        authSource: 'sso',
        tv: account.tokenVersion,
        allowedServerIds: account.role === 'admin' ? ['*'] : account.allowedServerIds,
        mustChangePassword: false,
      }),
    );
    return;
  }

  account.lastLoginAt = new Date().toISOString();
  saveStore(store);

  const token = issueToken({
    uid: account.id,
    username: account.username,
    displayName: account.displayName,
    domain: entry.domain,
    role: account.role,
    authSource: 'sso',
    tv: account.tokenVersion,
    allowedServerIds: account.role === 'admin' ? ['*'] : account.allowedServerIds,
    mustChangePassword: false,
  });
  addAudit(account.username, 'auth', 'Signed in via SSO', store.sso.providerName || 'SSO', 'success');
  res.json({
    token,
    user: {
      id: account.id,
      username: account.username,
      displayName: account.displayName,
      domain: entry.domain,
      role: account.role,
      authSource: 'sso',
      allowedServerIds: account.role === 'admin' ? ['*'] : account.allowedServerIds,
      mustChangePassword: false,
    },
  });
});

app.post('/api/auth/2fa/verify', async (req, res) => {
  const ip = req.ip || req.socket.remoteAddress || 'unknown';
  const challenge = verifyMfaChallengeToken(req.body?.challengeToken);
  if (!challenge || challenge.duo) {
    res.status(401).json({ error: '2FA challenge expired or invalid. Please sign in again.' });
    return;
  }
  if (!bumpBucket(`mfa:${ip}:${challenge.id}`, 8, 5 * 60 * 1000)) {
    mfaChallenges.delete(challenge.id);
    res.status(429).json({ error: 'Too many verification attempts. Please sign in again.' });
    return;
  }

  const code = cleanSingleLine(req.body?.code, 128);
  if (!code) {
    res.status(400).json({ error: 'Enter your verification code.' });
    return;
  }
  if (!isTwoFactorConfigured() || !store.twoFactor.verifyUrl) {
    res.status(503).json({ error: 'Custom 2FA verification endpoint is not configured.' });
    return;
  }

  try {
    const secret = decryptSecret(store.twoFactor.sharedSecretEnc ?? undefined) || '';
    const check = await callCustom2faWebhook(store.twoFactor.verifyUrl, secret, {
      event: 'verify_2fa',
      username: challenge.username,
      displayName: challenge.displayName,
      role: challenge.role,
      authMethod: challenge.authSource,
      code,
      challengeId: challenge.id,
      timestamp: new Date().toISOString(),
    });
    if (!check.ok) {
      challenge.attempts += 1;
      if (challenge.attempts >= 5) {
        mfaChallenges.delete(challenge.id);
      }
      addAudit(challenge.username, 'auth', 'Failed custom 2FA check', store.twoFactor.verifyUrl, 'failure');
      res.status(401).json({ error: check.message });
      return;
    }

    mfaChallenges.delete(challenge.id);
    const issued = issueUserSessionFromChallenge(challenge);
    if (!issued) {
      res.status(403).json({ error: 'Account is disabled or unavailable.' });
      return;
    }
    const managed = store.users.find((u) => u.id === challenge.uid);
    if (managed) {
      managed.lastLoginAt = new Date().toISOString();
      saveStore(store);
    }
    addAudit(challenge.username, 'auth', 'Completed custom 2FA sign-in', challenge.authSource, 'success');
    res.json(issued);
  } catch (err) {
    res.status(500).json({
      error: err instanceof Error ? err.message : 'Unable to reach custom 2FA verification URL.',
    });
  }
});

app.post('/api/auth/2fa/popup-url', (req, res) => {
  const challenge = verifyMfaChallengeToken(req.body?.challengeToken);
  if (!challenge || challenge.duo) {
    res.status(401).json({ error: '2FA challenge expired or invalid. Please sign in again.' });
    return;
  }
  if (!isTwoFactorConfigured() || store.twoFactor.mode !== 'popup' || !store.twoFactor.portalUrl) {
    res.status(400).json({ error: 'External 2FA popup URL is not configured.' });
    return;
  }

  const state = crypto.randomBytes(24).toString('hex');
  const nonce = crypto.randomBytes(24).toString('hex');
  challenge.popupState = state;
  challenge.popupNonceHash = sha256Hex(nonce);
  challenge.popupVerified = false;

  res.cookie(MFA_STATE_COOKIE, nonce, authCookieOptions(req, '/auth/2fa-callback', 5 * 60 * 1000));

  const callbackUrl = `${getBaseOriginForRequest(req)}/auth/2fa-callback`;
  let targetRaw = store.twoFactor.portalUrl;
  const hasUserPlaceholder = targetRaw.includes('{username}');
  const hasStatePlaceholder = targetRaw.includes('{state}');
  const hasCallbackPlaceholder = targetRaw.includes('{callback}');
  targetRaw = targetRaw
    .replaceAll('{username}', encodeURIComponent(challenge.username))
    .replaceAll('{state}', encodeURIComponent(state))
    .replaceAll('{callback}', encodeURIComponent(callbackUrl));

  const parsed = new URL(targetRaw);
  if (!hasUserPlaceholder) parsed.searchParams.set('username', challenge.username);
  if (!hasStatePlaceholder) parsed.searchParams.set('state', state);
  if (!hasCallbackPlaceholder) parsed.searchParams.set('callback', callbackUrl);

  res.json({ url: parsed.toString() });
});

app.get(['/auth/2fa-callback', '/auth/2fa-callback/'], async (req, res) => {
  const state = typeof req.query.state === 'string' ? req.query.state : '';
  const sig = typeof req.query.sig === 'string' ? req.query.sig.trim() : '';
  const approvalCode =
    (typeof req.query.code === 'string' && req.query.code.trim()) ||
    (typeof req.query.token === 'string' && req.query.token.trim()) ||
    '';
  const errParam = typeof req.query.error === 'string' ? cleanSingleLine(req.query.error, 120) : '';
  const cookies = parseCookies(req.headers.cookie);
  const nonceCookie = cookies[MFA_STATE_COOKIE];

  res.clearCookie(MFA_STATE_COOKIE, {
    ...authCookieOptions(req, '/auth/2fa-callback', 0),
    maxAge: undefined,
  });

  if (errParam || !state || !nonceCookie) {
    res
      .status(400)
      .type('html')
      .send(renderPopupCallbackHtml('MFA_AUTH_ERROR', errParam || 'Missing 2FA callback parameters.'));
    return;
  }

  let matched: PendingMfaChallenge | undefined;
  for (const ch of mfaChallenges.values()) {
    if (ch.popupState && safeEqualStrings(ch.popupState, state)) {
      matched = ch;
      break;
    }
  }
  if (!matched || Date.now() > matched.expiresAt || !matched.popupNonceHash) {
    res
      .status(400)
      .type('html')
      .send(renderPopupCallbackHtml('MFA_AUTH_ERROR', '2FA challenge expired or not found.'));
    return;
  }

  const expectedBuf = Buffer.from(matched.popupNonceHash, 'utf8');
  const actualBuf = Buffer.from(sha256Hex(nonceCookie), 'utf8');
  if (expectedBuf.length !== actualBuf.length || !crypto.timingSafeEqual(expectedBuf, actualBuf)) {
    res
      .status(400)
      .type('html')
      .send(renderPopupCallbackHtml('MFA_AUTH_ERROR', 'Invalid 2FA session binding.'));
    return;
  }

  const secret = decryptSecret(store.twoFactor.sharedSecretEnc ?? undefined) || '';
  let verified = false;

  if (store.twoFactor.verifyUrl) {
    try {
      const check = await callCustom2faWebhook(store.twoFactor.verifyUrl, secret, {
        event: 'verify_2fa_callback',
        username: matched.username,
        displayName: matched.displayName,
        state,
        code: approvalCode,
        timestamp: new Date().toISOString(),
      });
      verified = check.ok;
    } catch {
      verified = false;
    }
  }

  if (!verified && secret && sig) {
    const cleanSig = sig.replace(/^sha256=/i, '').toLowerCase();
    const expectedA = crypto.createHmac('sha256', secret).update(state).digest('hex');
    const expectedB = crypto
      .createHmac('sha256', secret)
      .update(`${state}:${matched.username}`)
      .digest('hex');
    verified = safeEqualStrings(cleanSig, expectedA) || safeEqualStrings(cleanSig, expectedB);
  }

  if (!verified) {
    addAudit(matched.username, 'auth', 'Rejected unverified 2FA callback', 'popup', 'failure');
    res
      .status(403)
      .type('html')
      .send(
        renderPopupCallbackHtml(
          'MFA_AUTH_ERROR',
          '2FA callback signature or server verification failed.',
        ),
      );
    return;
  }

  const handoffId = crypto.randomBytes(24).toString('hex');
  matched.popupVerified = true;
  matched.popupHandoffId = handoffId;
  matched.popupState = undefined;

  res.cookie(
    MFA_HANDOFF_COOKIE,
    handoffId,
    authCookieOptions(req, '/api/auth/2fa/complete', 120_000),
  );
  res.type('html').send(renderPopupCallbackHtml('MFA_AUTH_SUCCESS'));
});

app.post('/api/auth/2fa/complete', (req, res) => {
  if (!isSameOriginMutation(req)) {
    res.status(403).json({ error: 'Cross-origin 2FA completion rejected.' });
    return;
  }
  const challenge = verifyMfaChallengeToken(req.body?.challengeToken);
  const cookies = parseCookies(req.headers.cookie);
  const handoffCookie = cookies[MFA_HANDOFF_COOKIE];
  res.clearCookie(MFA_HANDOFF_COOKIE, {
    ...authCookieOptions(req, '/api/auth/2fa/complete', 0),
    maxAge: undefined,
  });

  if (!challenge || !challenge.popupVerified || !challenge.popupHandoffId || !handoffCookie) {
    res.status(401).json({ error: '2FA approval has not completed.' });
    return;
  }
  if (!safeEqualStrings(handoffCookie, challenge.popupHandoffId)) {
    res.status(401).json({ error: '2FA approval token mismatch.' });
    return;
  }

  mfaChallenges.delete(challenge.id);
  const issued = issueUserSessionFromChallenge(challenge);
  if (!issued) {
    res.status(403).json({ error: 'Account is disabled or unavailable.' });
    return;
  }
  const managed = store.users.find((u) => u.id === challenge.uid);
  if (managed) {
    managed.lastLoginAt = new Date().toISOString();
    saveStore(store);
  }
  addAudit(challenge.username, 'auth', 'Completed external URL 2FA', challenge.authSource, 'success');
  res.json(issued);
});

// ── Duo Universal Prompt (Web SDK v4) ─────────────────────────────────────────

const DUO_STATE_COOKIE = 'duo_state_nonce';
const DUO_HANDOFF_COOKIE = 'duo_handoff';

app.post('/api/auth/duo/start', async (req, res) => {
  const challenge = verifyMfaChallengeToken(req.body?.challengeToken);
  if (!challenge?.duo) {
    res.status(401).json({ error: '2FA challenge expired or invalid. Please sign in again.' });
    return;
  }
  try {
    const duo = createDuoClient(req, store.duo);
    await duo.healthCheck();
    const state = duo.generateState();
    const nonce = crypto.randomBytes(24).toString('hex');
    challenge.duoState = state;
    challenge.duoNonceHash = sha256Hex(nonce);
    res.cookie(DUO_STATE_COOKIE, nonce, authCookieOptions(req, '/auth/duo-callback', 5 * 60 * 1000));
    res.json({ url: await duo.createAuthUrl(challenge.username, state) });
  } catch (err) {
    // Fail closed: no Duo, no sign-in.
    addAudit(challenge.username, 'auth', 'Duo unavailable', err instanceof Error ? err.message : 'error', 'failure');
    res.status(503).json({ error: 'Duo is unavailable or misconfigured. Contact your administrator.' });
  }
});

app.get(['/auth/duo-callback', '/auth/duo-callback/'], async (req, res) => {
  const state = typeof req.query.state === 'string' ? req.query.state : '';
  const code = typeof req.query.duo_code === 'string' ? req.query.duo_code : '';
  const nonce = parseCookies(req.headers.cookie)[DUO_STATE_COOKIE];
  res.clearCookie(DUO_STATE_COOKIE, { ...authCookieOptions(req, '/auth/duo-callback', 0), maxAge: undefined });

  const challenge = [...mfaChallenges.values()].find((c) => state && c.duoState === state);
  if (!challenge || !code || !nonce || Date.now() > challenge.expiresAt || sha256Hex(nonce) !== challenge.duoNonceHash) {
    res.redirect('/?duo=error');
    return;
  }
  challenge.duoState = undefined; // single use

  try {
    // The SDK verifies the token signature, issuer, audience, expiry and username.
    const result = await createDuoClient(req, store.duo).exchangeAuthorizationCodeFor2FAResult(code, challenge.username);
    if (result.auth_result?.result !== 'allow') throw new Error('Duo denied the sign-in');
  } catch (err) {
    mfaChallenges.delete(challenge.id);
    addAudit(challenge.username, 'auth', 'Failed Duo check', err instanceof Error ? err.message : 'error', 'failure');
    res.redirect('/?duo=error');
    return;
  }

  challenge.duoHandoffId = crypto.randomBytes(24).toString('hex');
  res.cookie(DUO_HANDOFF_COOKIE, challenge.duoHandoffId, authCookieOptions(req, '/api/auth/duo/session', 120_000));
  res.redirect('/?duo=done');
});

app.post('/api/auth/duo/session', (req, res) => {
  if (!isSameOriginMutation(req)) {
    res.status(403).json({ error: 'Cross-origin request rejected.' });
    return;
  }
  const handoff = parseCookies(req.headers.cookie)[DUO_HANDOFF_COOKIE];
  res.clearCookie(DUO_HANDOFF_COOKIE, { ...authCookieOptions(req, '/api/auth/duo/session', 0), maxAge: undefined });

  const challenge = [...mfaChallenges.values()].find((c) => handoff && c.duoHandoffId === handoff);
  if (!challenge || Date.now() > challenge.expiresAt) {
    res.status(401).json({ error: 'Duo sign-in expired. Please sign in again.' });
    return;
  }
  mfaChallenges.delete(challenge.id);
  const issued = issueUserSessionFromChallenge(challenge);
  if (!issued) {
    res.status(403).json({ error: 'Account is disabled or unavailable.' });
    return;
  }
  const managed = store.users.find((u) => u.id === challenge.uid);
  if (managed) {
    managed.lastLoginAt = new Date().toISOString();
    saveStore(store);
  }
  addAudit(challenge.username, 'auth', 'Completed Duo 2FA sign-in', challenge.authSource, 'success');
  res.json(issued);
});

// ── Admin-only SSO & Custom 2FA Configuration ─────────────────────────────────

app.get('/api/auth/security', requireAdmin, (req: AuthenticatedRequest, res) => {
  res.json(serializeAuthSecurity(req));
});

app.put('/api/auth/security', requireAdmin, async (req: AuthenticatedRequest, res) => {
  const body = req.body ?? {};
  if (typeof body.hostingDomain === 'string') {
    const hostingCheck = normalizeHostingDomain(body.hostingDomain);
    if (!hostingCheck.ok) {
      res.status(400).json({ error: hostingCheck.error });
      return;
    }
    store.hostingDomain = hostingCheck.domain;
    store.hostingOrigin = hostingCheck.origin;
  }
  if (body.sso && typeof body.sso === 'object') {
    const s = body.sso as Record<string, unknown>;
    const nextSso: SsoConfig = { ...store.sso };
    if (typeof s.enabled === 'boolean') nextSso.enabled = s.enabled;
    if (typeof s.providerName === 'string') {
      nextSso.providerName = cleanSingleLine(s.providerName, 48) || 'SSO Provider';
    }
    if (typeof s.buttonLabel === 'string') {
      nextSso.buttonLabel = cleanSingleLine(s.buttonLabel, 48) || 'Sign in with SSO';
    }
    if (typeof s.authorizeUrl === 'string') {
      const check = validateExternalUrl(s.authorizeUrl);
      if (!check.ok) {
        res.status(400).json({ error: `Authorization URL: ${check.error}` });
        return;
      }
      nextSso.authorizeUrl = check.value;
    }
    if (typeof s.tokenUrl === 'string') {
      const check = validateExternalUrl(s.tokenUrl);
      if (!check.ok) {
        res.status(400).json({ error: `Token URL: ${check.error}` });
        return;
      }
      nextSso.tokenUrl = check.value;
    }
    if (typeof s.userInfoUrl === 'string') {
      const check = validateExternalUrl(s.userInfoUrl);
      if (!check.ok) {
        res.status(400).json({ error: `UserInfo URL: ${check.error}` });
        return;
      }
      nextSso.userInfoUrl = check.value;
    }
    if (typeof s.clientId === 'string') {
      nextSso.clientId = cleanSingleLine(s.clientId, 160);
    }
    if (typeof s.scope === 'string') {
      nextSso.scope = cleanSingleLine(s.scope, 200) || 'openid profile email';
    }
    if (typeof s.usernameClaim === 'string') {
      nextSso.usernameClaim = cleanSingleLine(s.usernameClaim, 64) || 'preferred_username';
    }
    if (typeof s.allowPkcePublicClient === 'boolean') {
      nextSso.allowPkcePublicClient = s.allowPkcePublicClient;
    }
    if (typeof s.autoCreateUsers === 'boolean') {
      nextSso.autoCreateUsers = s.autoCreateUsers;
    }
    if (s.defaultRole === 'admin' || s.defaultRole === 'user') {
      nextSso.defaultRole = s.defaultRole;
    }
    if (s.clearClientSecret === true) {
      nextSso.clientSecretEnc = null;
    } else if (typeof s.clientSecret === 'string' && s.clientSecret.trim().length > 0) {
      nextSso.clientSecretEnc = encryptSecret(s.clientSecret.trim());
    }

    if (nextSso.enabled) {
      if (!nextSso.authorizeUrl || !nextSso.tokenUrl || !nextSso.clientId) {
        res.status(400).json({
          error: 'Authorization URL, Token URL, and Client ID are required when enabling SSO.',
        });
        return;
      }
      const hasSecret =
        ENV_SSO_SECRET.length > 0 || Boolean(nextSso.clientSecretEnc?.data);
      if (!hasSecret && !nextSso.allowPkcePublicClient) {
        res.status(400).json({
          error: 'Provide a Client Secret (or enable Public PKCE client mode) before enabling SSO.',
        });
        return;
      }
    }
    nextSso.updatedAt = new Date().toISOString();
    store.sso = nextSso;
  }

  if (body.ldap && typeof body.ldap === 'object') {
    const l = body.ldap as Record<string, unknown>;
    const nextLdap: LdapConfig = { ...store.ldap };
    if (typeof l.enabled === 'boolean') nextLdap.enabled = l.enabled;
    if (typeof l.url === 'string') {
      const check = validateLdapUrl(l.url);
      if (!check.ok) {
        res.status(400).json({ error: `LDAP Server URL: ${check.error}` });
        return;
      }
      nextLdap.url = check.value;
    }
    if (typeof l.useStartTls === 'boolean') nextLdap.useStartTls = l.useStartTls;
    if (typeof l.tlsRejectUnauthorized === 'boolean') {
      nextLdap.tlsRejectUnauthorized = l.tlsRejectUnauthorized;
    }
    if (typeof l.bindDn === 'string') nextLdap.bindDn = cleanSingleLine(l.bindDn, 256);
    if (typeof l.baseDn === 'string') nextLdap.baseDn = cleanSingleLine(l.baseDn, 256);
    if (typeof l.userFilter === 'string') {
      nextLdap.userFilter =
        cleanSingleLine(l.userFilter, 256) ||
        '(|(sAMAccountName={{username}})(uid={{username}})(userPrincipalName={{username}}))';
    }
    if (typeof l.directBindPattern === 'string') {
      nextLdap.directBindPattern = cleanSingleLine(l.directBindPattern, 256);
    }
    if (typeof l.displayNameAttr === 'string') {
      nextLdap.displayNameAttr = cleanSingleLine(l.displayNameAttr, 48) || 'displayName';
    }
    if (typeof l.autoCreateUsers === 'boolean') nextLdap.autoCreateUsers = l.autoCreateUsers;
    if (l.defaultRole === 'admin' || l.defaultRole === 'user') {
      nextLdap.defaultRole = l.defaultRole;
    }
    if (typeof l.defaultAllServers === 'boolean') {
      nextLdap.defaultAllServers = l.defaultAllServers;
    }
    if (Array.isArray(l.domains)) {
      if (l.domains.length > 32) {
        res.status(400).json({ error: 'Maximum of 32 LDAP domains supported.' });
        return;
      }
      const nextLdapDomains: string[] = [];
      const seen = new Set<string>();
      for (const item of l.domains) {
        const cleanItem = typeof item === 'string' ? item.replace(/^LDAP:/i, '').trim() : item;
        const check = validateLoginDomainEntry(cleanItem);
        if (!check.ok) {
          res.status(400).json({ error: check.error });
          return;
        }
        const key = check.value.toLowerCase();
        if (!seen.has(key)) {
          seen.add(key);
          nextLdapDomains.push(check.value);
        }
      }
      nextLdap.domains = nextLdapDomains;
    }
    if (l.clearBindPassword === true) {
      nextLdap.bindPasswordEnc = null;
    } else if (typeof l.bindPassword === 'string' && l.bindPassword.length > 0) {
      nextLdap.bindPasswordEnc = encryptSecret(l.bindPassword);
    }

    if (nextLdap.enabled) {
      if (!nextLdap.url) {
        res.status(400).json({ error: 'Enter an LDAP Server URL (ldap:// or ldaps://) before enabling LDAP.' });
        return;
      }
      const hasSearch = Boolean(nextLdap.baseDn.trim() && nextLdap.userFilter.trim());
      const hasDirect = Boolean(nextLdap.directBindPattern.trim());
      if (!hasSearch && !hasDirect) {
        res.status(400).json({
          error: 'Configure either Base DN + User Filter or a Direct Bind Pattern before enabling LDAP.',
        });
        return;
      }
      if (nextLdap.domains.length === 0) {
        res.status(400).json({
          error: 'Select or add at least one domain for LDAP sign-in before enabling LDAP.',
        });
        return;
      }
      for (const ld of nextLdap.domains) {
        if (!store.loginDomains.some((existing) => existing.toLowerCase() === ld.toLowerCase())) {
          store.loginDomains.push(ld);
        }
      }
      if (!store.branding.defaultDomain && store.loginDomains.length > 0) {
        store.branding.defaultDomain = store.loginDomains[0];
      }
    }
    nextLdap.updatedAt = new Date().toISOString();
    store.ldap = nextLdap;
  }

  if (body.twoFactor && typeof body.twoFactor === 'object') {
    const tf = body.twoFactor as Record<string, unknown>;
    const nextTf: CustomTwoFactorConfig = { ...store.twoFactor };
    if (typeof tf.enabled === 'boolean') nextTf.enabled = tf.enabled;
    if (tf.mode === 'webhook' || tf.mode === 'popup') nextTf.mode = tf.mode;
    if (tf.applyTo === 'all' || tf.applyTo === 'users' || tf.applyTo === 'admins') {
      nextTf.applyTo = tf.applyTo;
    }
    if (typeof tf.label === 'string') {
      nextTf.label = cleanSingleLine(tf.label, 64) || 'Two-factor verification';
    }
    if (typeof tf.verifyUrl === 'string') {
      const check = validateExternalUrl(tf.verifyUrl);
      if (!check.ok) {
        res.status(400).json({ error: `2FA Verification URL: ${check.error}` });
        return;
      }
      nextTf.verifyUrl = check.value;
    }
    if (typeof tf.portalUrl === 'string') {
      const check = validateExternalUrl(tf.portalUrl);
      if (!check.ok) {
        res.status(400).json({ error: `2FA Portal URL: ${check.error}` });
        return;
      }
      nextTf.portalUrl = check.value;
    }
    if (tf.clearSharedSecret === true) {
      nextTf.sharedSecretEnc = null;
    } else if (typeof tf.sharedSecret === 'string' && tf.sharedSecret.trim().length > 0) {
      nextTf.sharedSecretEnc = encryptSecret(tf.sharedSecret.trim());
    }

    if (nextTf.enabled) {
      if (nextTf.mode === 'webhook' && !nextTf.verifyUrl) {
        res.status(400).json({
          error: 'Enter a 2FA Verification URL before enabling Webhook 2FA.',
        });
        return;
      }
      if (nextTf.mode === 'popup') {
        if (!nextTf.portalUrl) {
          res.status(400).json({
            error: 'Enter an External 2FA Page URL before enabling Popup 2FA.',
          });
          return;
        }
        if (!nextTf.sharedSecretEnc?.data && !nextTf.verifyUrl) {
          res.status(400).json({
            error: 'Popup 2FA requires either a Shared Signing Secret or a Verification API URL so callbacks cannot be forged.',
          });
          return;
        }
      }
    }
    nextTf.updatedAt = new Date().toISOString();
    store.twoFactor = nextTf;
  }

  if (body.duo && typeof body.duo === 'object') {
    const d = body.duo as Record<string, unknown>;
    const next: DuoConfig = {
      enabled: d.enabled === true,
      clientId: cleanSingleLine(d.clientId, 64),
      apiHost: cleanSingleLine(d.apiHost, 128).toLowerCase(),
      applyTo: d.applyTo === 'admins' || d.applyTo === 'users' ? d.applyTo : 'all',
      clientSecretEnc:
        typeof d.clientSecret === 'string' && d.clientSecret.trim()
          ? encryptSecret(d.clientSecret.trim().slice(0, 64))
          : store.duo.clientSecretEnc,
    };
    if (next.apiHost && !/^api-[a-z0-9]+\.duo(security|federal)\.com$/.test(next.apiHost)) {
      res.status(400).json({ error: 'Duo API hostname must look like api-xxxxxxxx.duosecurity.com.' });
      return;
    }
    if (next.enabled) {
      // Verifies the credentials with Duo so a typo cannot lock everyone out.
      try {
        await createDuoClient(req, next).healthCheck();
      } catch (err) {
        res.status(400).json({ error: `Duo check failed: ${err instanceof Error ? err.message : 'unknown error'}` });
        return;
      }
    }
    store.duo = next;
  }

  saveStore(store);
  addAudit(
    req.authUser!.username,
    'auth',
    'Updated SSO & 2FA settings',
    `sso=${store.sso.enabled}, 2fa=${store.twoFactor.enabled}`,
    'success',
  );
  res.json(serializeAuthSecurity(req));
});

app.post('/api/auth/security/test-2fa', requireAdmin, async (req: AuthenticatedRequest, res) => {
  const verifyUrlRaw = typeof req.body?.verifyUrl === 'string' ? req.body.verifyUrl : store.twoFactor.verifyUrl;
  const checkUrl = validateExternalUrl(verifyUrlRaw);
  if (!checkUrl.ok || !checkUrl.value) {
    res.status(400).json({ error: !checkUrl.ok ? checkUrl.error : 'Provide a 2FA Verification URL to test.' });
    return;
  }
  const secretOverride = typeof req.body?.sharedSecret === 'string' && req.body.sharedSecret.trim()
    ? req.body.sharedSecret.trim()
    : decryptSecret(store.twoFactor.sharedSecretEnc ?? undefined) || '';
  const testCode = cleanSingleLine(req.body?.testCode, 64) || '000000';

  try {
    const result = await callCustom2faWebhook(checkUrl.value, secretOverride, {
      event: 'test_2fa',
      username: req.authUser!.username,
      displayName: req.authUser!.displayName || req.authUser!.username,
      role: req.authUser!.role,
      code: testCode,
      timestamp: new Date().toISOString(),
    });
    res.json({
      ok: result.ok,
      httpStatus: result.status,
      message: result.message,
    });
  } catch (err) {
    res.status(400).json({
      error: err instanceof Error ? err.message : 'Unable to reach 2FA verification URL.',
    });
  }
});

app.post('/api/auth/security/test-ldap', requireAdmin, async (req: AuthenticatedRequest, res) => {
  const urlCheck = validateLdapUrl(
    typeof req.body?.url === 'string' ? req.body.url : store.ldap.url,
  );
  if (!urlCheck.ok || !urlCheck.value) {
    res.status(400).json({ error: !urlCheck.ok ? urlCheck.error : 'Provide an LDAP Server URL to test.' });
    return;
  }
  const useStartTls =
    typeof req.body?.useStartTls === 'boolean' ? req.body.useStartTls : store.ldap.useStartTls;
  const tlsRejectUnauthorized =
    typeof req.body?.tlsRejectUnauthorized === 'boolean'
      ? req.body.tlsRejectUnauthorized
      : store.ldap.tlsRejectUnauthorized;
  const bindDn =
    typeof req.body?.bindDn === 'string' ? cleanSingleLine(req.body.bindDn, 256) : store.ldap.bindDn;
  const bindPassword =
    typeof req.body?.bindPassword === 'string' && req.body.bindPassword.length > 0
      ? req.body.bindPassword
      : decryptSecret(store.ldap.bindPasswordEnc ?? undefined) || '';
  const baseDn =
    typeof req.body?.baseDn === 'string' ? cleanSingleLine(req.body.baseDn, 256) : store.ldap.baseDn;

  const result = await testLdapConnection({
    url: urlCheck.value,
    useStartTls,
    tlsRejectUnauthorized,
    bindDn,
    bindPassword,
    baseDn,
  });
  res.json(result);
});

app.post('/api/gateway/reset-all', requireAdmin, (req: AuthenticatedRequest, res) => {
  for (const session of activeSessions.values()) {
    try {
      session.ws.close(1000, 'Portal reset');
    } catch {
      // ignore closed socket
    }
  }
  activeSessions.clear();
  ssoPendingStates.clear();
  ssoHandoffs.clear();
  mfaChallenges.clear();

  if (req.authUser?.jti) {
    revokeToken(req.authUser.jti, req.authUser.exp);
  }

  store.admin = null;
  store.users = [];
  store.hostingDomain = '';
  store.hostingOrigin = '';
  store.loginDomains = [];
  store.branding = defaultBranding();
  store.gateway = defaultGateway();
  store.sso = defaultSso();
  store.ldap = defaultLdap();
  store.twoFactor = defaultTwoFactor();
  store.duo = defaultDuo();
  store.servers = defaultServers();
  store.serverCredentials = {};
  store.auditLog = [];
  saveStore(store);

  res.json({ ok: true, needsSetup: !envAdminCredentials() });
});

// ── Admin-only Login Domain Management ────────────────────────────────────────

app.get('/api/domains', requireAdmin, (_req, res) => {
  res.json({ domains: store.loginDomains });
});

app.put('/api/domains', requireAdmin, (req: AuthenticatedRequest, res) => {
  const rawList = req.body?.domains;
  if (!Array.isArray(rawList)) {
    res.status(400).json({ error: 'Domains must be an array of domain names.' });
    return;
  }
  if (rawList.length > 32) {
    res.status(400).json({ error: 'Maximum of 32 login domains supported.' });
    return;
  }

  const nextDomains: string[] = [];
  const seen = new Set<string>();
  for (const item of rawList) {
    const check = validateLoginDomainEntry(item);
    if (!check.ok) {
      res.status(400).json({ error: check.error });
      return;
    }
    const key = check.value.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      nextDomains.push(check.value);
    }
  }

  store.loginDomains = nextDomains;

  if (store.ldap.domains.length > 0) {
    store.ldap.domains = store.ldap.domains
      .map((d) => nextDomains.find((nd) => nd.toLowerCase() === d.toLowerCase()))
      .filter((d): d is string => Boolean(d));
  }

  if (nextDomains.length > 0) {
    const curDefault = store.branding.defaultDomain || '';
    if (!nextDomains.some((d) => d.toLowerCase() === curDefault.toLowerCase())) {
      store.branding.defaultDomain = nextDomains[0];
    }
  }

  for (const u of store.users) {
    if (!Array.isArray(u.allowedDomains) || u.allowedDomains.includes('*')) continue;
    if (nextDomains.length === 0) continue;
    const filtered = u.allowedDomains
      .map((d) => nextDomains.find((nd) => nd.toLowerCase() === d.toLowerCase()))
      .filter((d): d is string => Boolean(d));
    if (JSON.stringify(filtered) !== JSON.stringify(u.allowedDomains)) {
      u.allowedDomains = filtered;
      u.domain = filtered[0] || '';
      u.tokenVersion += 1;
      closeUserSessions(u.id, 'Your assigned sign-in domain was removed by an administrator.');
    }
  }

  saveStore(store);
  addAudit(
    req.authUser!.username,
    'auth',
    'Updated managed sign-in domains',
    nextDomains.join(', ') || 'none',
    'success',
  );
  res.json({ domains: store.loginDomains });
});

// ── Admin-only Account Management ─────────────────────────────────────────────

app.get('/api/users', requireAdmin, (_req, res) => {
  const envCreds = envAdminCredentials();
  const primary: Array<{
    id: string;
    username: string;
    displayName: string;
    domain: string;
    allowedDomains: string[];
    role: UserRole;
    status: UserStatus;
    allowedServerIds: string[];
    mustChangePassword: boolean;
    createdAt: string;
    updatedAt: string;
    lastLoginAt: string | null;
    createdBy: string;
    builtIn?: boolean;
    authSource?: 'env' | 'local';
  }> = [];

  if (envCreds) {
    primary.push({
      id: 'env-admin',
      username: envCreds.username,
      displayName: 'Environment Admin',
      domain: store.branding.defaultDomain || '',
      allowedDomains: ['*'],
      role: 'admin',
      status: 'active',
      allowedServerIds: ['*'],
      mustChangePassword: false,
      createdAt: new Date(serverStartedAt).toISOString(),
      updatedAt: new Date(serverStartedAt).toISOString(),
      lastLoginAt: null,
      createdBy: 'environment',
      builtIn: true,
      authSource: 'env',
    });
  } else if (store.admin) {
    primary.push({
      id: 'local-admin',
      username: store.admin.username,
      displayName: 'Primary Admin',
      domain: store.admin.domain,
      allowedDomains: ['*'],
      role: 'admin',
      status: 'active',
      allowedServerIds: ['*'],
      mustChangePassword: false,
      createdAt: store.admin.createdAt,
      updatedAt: store.admin.createdAt,
      lastLoginAt: null,
      createdBy: 'setup',
      builtIn: true,
      authSource: 'local',
    });
  }

  res.json([...primary, ...store.users.map(serializeUser)]);
});

app.post('/api/users', requireAdmin, (req: AuthenticatedRequest, res) => {
  const body = req.body ?? {};
  const userCheck = validateUsername(body.username);
  if (!userCheck.ok) {
    res.status(400).json({ error: userCheck.error });
    return;
  }
  if (isUsernameTaken(userCheck.value)) {
    res.status(409).json({ error: 'An account with that username already exists.' });
    return;
  }
  const passCheck = validatePasswordStrength(body.password);
  if (!passCheck.ok) {
    res.status(400).json({ error: passCheck.error });
    return;
  }
  const role: UserRole = body.role === 'admin' ? 'admin' : 'user';
  const displayName = cleanSingleLine(body.displayName, 64) || userCheck.value;
  const rawDomain = cleanSingleLine(body.domain, 64);
  const allowedDomains = sanitizeAllowedDomains(body.allowedDomains, role, rawDomain);
  if (store.loginDomains.length > 0 && role !== 'admin' && allowedDomains.length === 0) {
    res.status(400).json({ error: 'Assign at least one allowed login domain for this user.' });
    return;
  }
  const domain = allowedDomains.includes('*') ? rawDomain : (allowedDomains[0] || rawDomain);
  const allowedServerIds = role === 'admin' ? ['*'] : sanitizeAllowedServerIds(body.allowedServerIds);
  const mustChangePassword = Boolean(body.mustChangePassword);

  const { salt, hash } = hashPassword(passCheck.value);
  const now = new Date().toISOString();
  const created: UserRecord = {
    id: `usr-${crypto.randomUUID().slice(0, 8)}`,
    username: userCheck.value,
    displayName,
    domain,
    allowedDomains,
    role,
    status: 'active',
    salt,
    passwordHash: hash,
    tokenVersion: 1,
    allowedServerIds,
    mustChangePassword,
    createdAt: now,
    updatedAt: now,
    lastLoginAt: null,
    createdBy: req.authUser!.username,
  };
  store.users.push(created);
  saveStore(store);
  addAudit(req.authUser!.username, 'auth', `Created ${role} account`, created.username, 'success');
  res.status(201).json(serializeUser(created));
});

app.put('/api/users/:id', requireAdmin, (req: AuthenticatedRequest, res) => {
  const userId = String(req.params.id);
  const record = store.users.find((u) => u.id === userId);
  if (!record) {
    res.status(404).json({ error: 'Managed account not found.' });
    return;
  }
  const body = req.body ?? {};
  const nextRole: UserRole =
    body.role === 'admin' || body.role === 'user' ? body.role : record.role;
  const nextStatus: UserStatus =
    body.status === 'active' || body.status === 'disabled' ? body.status : record.status;

  if (record.id === req.authUser!.uid && nextStatus === 'disabled') {
    res.status(400).json({ error: 'You cannot disable your own active account.' });
    return;
  }
  if (record.id === req.authUser!.uid && nextRole !== 'admin') {
    res.status(400).json({ error: 'You cannot remove your own administrator role.' });
    return;
  }
  if (
    record.role === 'admin' &&
    record.status === 'active' &&
    (nextRole !== 'admin' || nextStatus !== 'active') &&
    countActiveAdmins() <= 1
  ) {
    res.status(400).json({ error: 'At least one active administrator account is required.' });
    return;
  }

  let revokeExisting = false;
  if (typeof body.displayName === 'string') {
    record.displayName = cleanSingleLine(body.displayName, 64) || record.username;
  }
  if (body.allowedDomains !== undefined) {
    const nextAllowedDomains = sanitizeAllowedDomains(
      body.allowedDomains,
      nextRole,
      typeof body.domain === 'string' ? body.domain : record.domain,
    );
    if (store.loginDomains.length > 0 && nextRole !== 'admin' && nextAllowedDomains.length === 0) {
      res.status(400).json({ error: 'Assign at least one allowed login domain for this user.' });
      return;
    }
    if (JSON.stringify(nextAllowedDomains) !== JSON.stringify(resolveUserAllowedDomains(record))) {
      record.allowedDomains = nextAllowedDomains;
      revokeExisting = true;
    }
    if (!nextAllowedDomains.includes('*')) {
      record.domain = nextAllowedDomains[0] || '';
    } else if (typeof body.domain === 'string') {
      record.domain = cleanSingleLine(body.domain, 64);
    }
  } else if (typeof body.domain === 'string') {
    record.domain = cleanSingleLine(body.domain, 64);
  }
  if (nextRole !== record.role) {
    record.role = nextRole;
    revokeExisting = true;
  }
  if (nextStatus !== record.status) {
    record.status = nextStatus;
    revokeExisting = true;
  }
  if (body.allowedServerIds !== undefined) {
    const nextAllowed = nextRole === 'admin' ? ['*'] : sanitizeAllowedServerIds(body.allowedServerIds);
    if (JSON.stringify(nextAllowed) !== JSON.stringify(record.allowedServerIds)) {
      record.allowedServerIds = nextAllowed;
      revokeExisting = true;
    }
  } else if (nextRole === 'admin') {
    record.allowedServerIds = ['*'];
  } else if (record.allowedServerIds.includes('*')) {
    record.allowedServerIds = [];
    revokeExisting = true;
  }
  if (typeof body.mustChangePassword === 'boolean') {
    record.mustChangePassword = body.mustChangePassword;
  }

  record.updatedAt = new Date().toISOString();
  if (revokeExisting) {
    record.tokenVersion += 1;
    closeUserSessions(record.id, 'Your account permissions were updated by an administrator.');
  }
  saveStore(store);
  addAudit(req.authUser!.username, 'auth', 'Updated user account', `${record.username} (${record.role}, ${record.status})`, 'success');
  res.json(serializeUser(record));
});

app.post('/api/users/:id/reset-password', requireAdmin, (req: AuthenticatedRequest, res) => {
  const userId = String(req.params.id);
  const record = store.users.find((u) => u.id === userId);
  if (!record) {
    res.status(404).json({ error: 'Managed account not found.' });
    return;
  }
  const passCheck = validatePasswordStrength(req.body?.password);
  if (!passCheck.ok) {
    res.status(400).json({ error: passCheck.error });
    return;
  }
  const { salt, hash } = hashPassword(passCheck.value);
  record.salt = salt;
  record.passwordHash = hash;
  record.tokenVersion += 1;
  record.mustChangePassword = req.body?.mustChangePassword === true;
  record.updatedAt = new Date().toISOString();
  saveStore(store);
  closeUserSessions(record.id, 'Your password was reset by an administrator.');
  addAudit(req.authUser!.username, 'auth', 'Reset user password', record.username, 'warning');
  res.json(serializeUser(record));
});

app.delete('/api/users/:id', requireAdmin, (req: AuthenticatedRequest, res) => {
  const userId = String(req.params.id);
  if (userId === req.authUser!.uid) {
    res.status(400).json({ error: 'You cannot delete your own active account.' });
    return;
  }
  const idx = store.users.findIndex((u) => u.id === userId);
  if (idx === -1) {
    res.status(404).json({ error: 'Managed account not found.' });
    return;
  }
  const target = store.users[idx];
  if (target.role === 'admin' && target.status === 'active' && countActiveAdmins() <= 1) {
    res.status(400).json({ error: 'At least one active administrator account is required.' });
    return;
  }
  store.users.splice(idx, 1);
  saveStore(store);
  closeUserSessions(target.id, 'Your account was removed by an administrator.');
  addAudit(req.authUser!.username, 'auth', 'Deleted user account', target.username, 'warning');
  res.json({ ok: true });
});

// Branding management (admin-only update)
app.put('/api/branding', requireAdmin, (req: AuthenticatedRequest, res) => {
  const body = req.body ?? {};
  const next: BrandingConfig = { ...store.branding };

  if (typeof body.brandName === 'string') {
    const val = cleanSingleLine(body.brandName, 48);
    if (!val) {
      res.status(400).json({ error: 'Brand name cannot be empty.' });
      return;
    }
    next.brandName = val;
  }
  if (typeof body.organizationName === 'string') {
    next.organizationName = cleanSingleLine(body.organizationName, 64);
  }
  if (typeof body.portalTagline === 'string') {
    next.portalTagline = cleanSingleLine(body.portalTagline, 90);
  }
  if (typeof body.loginHeadline === 'string') {
    next.loginHeadline = cleanSingleLine(body.loginHeadline, 120);
  }
  if (typeof body.loginSubtitle === 'string') {
    next.loginSubtitle = cleanSingleLine(body.loginSubtitle, 240);
  }
  if (typeof body.footerNotice === 'string') {
    next.footerNotice = cleanSingleLine(body.footerNotice, 160);
  }
  if (typeof body.supportLabel === 'string') {
    next.supportLabel = cleanSingleLine(body.supportLabel, 48);
  }
  if (typeof body.supportUrl === 'string') {
    const url = body.supportUrl.trim();
    if (url.length > 0 && !sanitizeHttpUrl(url)) {
      res.status(400).json({ error: 'Support URL must start with http:// or https://.' });
      return;
    }
    next.supportUrl = sanitizeHttpUrl(url);
  }
  if (typeof body.accentColor === 'string') {
    if (!/^#[0-9a-fA-F]{6}$/.test(body.accentColor.trim())) {
      res.status(400).json({ error: 'Accent color must be a valid 6-digit hex code.' });
      return;
    }
    next.accentColor = body.accentColor.trim().toUpperCase();
  }
  if (body.logoMark !== undefined) {
    if (!VALID_LOGO_MARKS.has(body.logoMark as LogoMarkId)) {
      res.status(400).json({ error: 'Unsupported logo mark.' });
      return;
    }
    next.logoMark = body.logoMark as LogoMarkId;
  }
  if (body.loginLayout !== undefined) {
    if (!VALID_LAYOUTS.has(body.loginLayout as LoginLayoutStyle)) {
      res.status(400).json({ error: 'Unsupported login layout.' });
      return;
    }
    next.loginLayout = body.loginLayout as LoginLayoutStyle;
  }
  if (body.logoDataUrl !== undefined) {
    const cleaned = sanitizeRasterDataUrl(body.logoDataUrl);
    if (cleaned === undefined) {
      res.status(400).json({ error: 'Logo upload must be a PNG, JPEG, or WebP image under 500 KB.' });
      return;
    }
    next.logoDataUrl = cleaned;
  }
  if (typeof body.showBackdropPhoto === 'boolean') next.showBackdropPhoto = body.showBackdropPhoto;
  if (typeof body.showDomainField === 'boolean') next.showDomainField = body.showDomainField;
  if (typeof body.defaultDomain === 'string') {
    next.defaultDomain = cleanSingleLine(body.defaultDomain, 64);
  }
  if (typeof body.showSecurityNote === 'boolean') next.showSecurityNote = body.showSecurityNote;

  store.branding = next;
  saveStore(store);
  addAudit(req.authUser!.username, 'branding', 'Updated portal branding layout', next.brandName, 'success');
  res.json(store.branding);
});

app.post('/api/branding/reset', requireAdmin, (req: AuthenticatedRequest, res) => {
  store.branding = defaultBranding();
  saveStore(store);
  addAudit(req.authUser!.username, 'branding', 'Reset branding to defaults', store.branding.brandName, 'success');
  res.json(store.branding);
});

// Gateway settings
app.get('/api/gateway', requireAuth, (_req, res) => {
  res.json({
    ...store.gateway,
    allowLocalhostTargets: isLocalhostAllowed(),
    allowPrivateTargets: isPrivateLanAllowed(),
  });
});

app.put('/api/gateway', requireAdmin, (req: AuthenticatedRequest, res) => {
  const body = req.body ?? {};
  const next: GatewaySettings = { ...store.gateway };

  if (typeof body.gatewayHostname === 'string') {
    const host = cleanSingleLine(body.gatewayHostname, 253);
    if (host && !isValidHostnameOrIp(host)) {
      res.status(400).json({ error: 'Enter a valid gateway FQDN or IP address.' });
      return;
    }
    next.gatewayHostname = host;
  }
  if (body.gatewayPort !== undefined) {
    const port = Number(body.gatewayPort);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      res.status(400).json({ error: 'Gateway port must be between 1 and 65535.' });
      return;
    }
    next.gatewayPort = port;
  }
  if (typeof body.enforceNla === 'boolean') next.enforceNla = body.enforceNla;
  if (body.minTlsVersion === '1.2' || body.minTlsVersion === '1.3') {
    next.minTlsVersion = body.minTlsVersion;
  }
  if (body.sessionTimeoutMinutes !== undefined) {
    const mins = Number(body.sessionTimeoutMinutes);
    if (!Number.isInteger(mins) || mins < 5 || mins > 480) {
      res.status(400).json({ error: 'Session timeout must be 5 to 480 minutes.' });
      return;
    }
    next.sessionTimeoutMinutes = mins;
  }
  if (body.idleWarningMinutes !== undefined) {
    const mins = Number(body.idleWarningMinutes);
    if (!Number.isInteger(mins) || mins < 1 || mins > 120) {
      res.status(400).json({ error: 'Idle warning must be 1 to 120 minutes.' });
      return;
    }
    next.idleWarningMinutes = mins;
  }
  if (typeof body.allowClipboardRedirection === 'boolean') {
    next.allowClipboardRedirection = body.allowClipboardRedirection;
  }
  if (typeof body.allowDriveRedirection === 'boolean') {
    next.allowDriveRedirection = body.allowDriveRedirection;
  }
  if (typeof body.allowAudioRedirection === 'boolean') {
    next.allowAudioRedirection = body.allowAudioRedirection;
  }
  if (typeof body.allowLocalhostTargets === 'boolean') {
    next.allowLocalhostTargets = body.allowLocalhostTargets;
  }
  if (typeof body.allowPrivateTargets === 'boolean') {
    next.allowPrivateTargets = body.allowPrivateTargets;
  }
  if (typeof body.nativeRelayHint === 'string') {
    next.nativeRelayHint = cleanSingleLine(body.nativeRelayHint, 200);
  }

  store.gateway = next;
  saveStore(store);
  addAudit(req.authUser!.username, 'gateway', 'Updated gateway security policy', next.gatewayHostname || 'gateway', 'success');
  res.json({
    ...store.gateway,
    allowLocalhostTargets: isLocalhostAllowed(),
    allowPrivateTargets: isPrivateLanAllowed(),
  });
});

// Remote server CRUD (passwords are never returned to clients)
app.get('/api/servers', requireAuth, (req: AuthenticatedRequest, res) => {
  const user = req.authUser!;
  res.json(
    store.servers
      .filter((srv) => canAccessServer(user, srv.id))
      .map(serializeServer),
  );
});

app.post('/api/servers', requireAdmin, (req: AuthenticatedRequest, res) => {
  const body = req.body ?? {};
  const name = cleanSingleLine(body.name, 80);
  const hostname = cleanSingleLine(body.hostname, 253);
  const port = Number(body.port ?? 3389);

  if (!name) {
    res.status(400).json({ error: 'Display name is required.' });
    return;
  }
  if (!isValidHostnameOrIp(hostname)) {
    res.status(400).json({ error: 'Enter a valid hostname or IP address.' });
    return;
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    res.status(400).json({ error: 'Port must be between 1 and 65535.' });
    return;
  }

  const group: ServerGroup = VALID_GROUPS.has(body.group as ServerGroup)
    ? (body.group as ServerGroup)
    : 'Workstations';
  const osProfile: ServerOsProfile = VALID_OS_PROFILES.has(body.osProfile as ServerOsProfile)
    ? (body.osProfile as ServerOsProfile)
    : 'windows-server';
  const securityLevel: SecurityLevel = VALID_SECURITY.has(body.securityLevel as SecurityLevel)
    ? (body.securityLevel as SecurityLevel)
    : 'nla-required';
  const colorDepth: 16 | 24 | 32 =
    body.colorDepth === 16 || body.colorDepth === 24 || body.colorDepth === 32
      ? body.colorDepth
      : 32;

  const created: RemoteServer = {
    id: `srv-${crypto.randomUUID().slice(0, 8)}`,
    name,
    hostname,
    port,
    username: cleanSingleLine(body.username, 64),
    domain: cleanSingleLine(body.domain, 64),
    group,
    osProfile,
    description: cleanSingleLine(body.description, 220),
    securityLevel,
    defaultWidth: Math.min(3840, Math.max(800, Number(body.defaultWidth) || 1440)),
    defaultHeight: Math.min(2160, Math.max(600, Number(body.defaultHeight) || 900)),
    colorDepth,
    clipboardEnabled: body.clipboardEnabled !== false,
    audioEnabled: Boolean(body.audioEnabled),
    driveEnabled: Boolean(body.driveEnabled),
    useGateway: body.useGateway !== false,
    lastConnectedAt: null,
    lastProbe: null,
    createdAt: new Date().toISOString(),
  };

  store.servers.unshift(created);
  if (typeof body.savedPassword === 'string' && body.savedPassword.length > 0) {
    store.serverCredentials[created.id] = encryptSecret(body.savedPassword.slice(0, 256));
  }
  saveStore(store);
  addAudit(req.authUser!.username, 'server', 'Added remote server profile', `${created.name} (${created.hostname}:${created.port})`, 'success');
  res.status(201).json(serializeServer(created));
});

app.put('/api/servers/:id', requireAdmin, (req: AuthenticatedRequest, res) => {
  const idx = store.servers.findIndex((s) => s.id === req.params.id);
  if (idx === -1) {
    res.status(404).json({ error: 'Server profile not found.' });
    return;
  }
  const current = store.servers[idx];
  const body = req.body ?? {};
  const next: RemoteServer = { ...current };

  if (typeof body.name === 'string') {
    const name = cleanSingleLine(body.name, 80);
    if (!name) {
      res.status(400).json({ error: 'Display name is required.' });
      return;
    }
    next.name = name;
  }
  if (typeof body.hostname === 'string') {
    const hostname = cleanSingleLine(body.hostname, 253);
    if (!isValidHostnameOrIp(hostname)) {
      res.status(400).json({ error: 'Enter a valid hostname or IP address.' });
      return;
    }
    next.hostname = hostname;
  }
  if (body.port !== undefined) {
    const port = Number(body.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      res.status(400).json({ error: 'Port must be between 1 and 65535.' });
      return;
    }
    next.port = port;
  }
  if (typeof body.username === 'string') next.username = cleanSingleLine(body.username, 64);
  if (typeof body.domain === 'string') next.domain = cleanSingleLine(body.domain, 64);
  if (typeof body.description === 'string') next.description = cleanSingleLine(body.description, 220);
  if (VALID_GROUPS.has(body.group as ServerGroup)) next.group = body.group as ServerGroup;
  if (VALID_OS_PROFILES.has(body.osProfile as ServerOsProfile)) {
    next.osProfile = body.osProfile as ServerOsProfile;
  }
  if (VALID_SECURITY.has(body.securityLevel as SecurityLevel)) {
    next.securityLevel = body.securityLevel as SecurityLevel;
  }
  if (body.colorDepth === 16 || body.colorDepth === 24 || body.colorDepth === 32) {
    next.colorDepth = body.colorDepth;
  }
  if (body.defaultWidth !== undefined) {
    next.defaultWidth = Math.min(3840, Math.max(800, Number(body.defaultWidth) || current.defaultWidth));
  }
  if (body.defaultHeight !== undefined) {
    next.defaultHeight = Math.min(2160, Math.max(600, Number(body.defaultHeight) || current.defaultHeight));
  }
  if (typeof body.clipboardEnabled === 'boolean') next.clipboardEnabled = body.clipboardEnabled;
  if (typeof body.audioEnabled === 'boolean') next.audioEnabled = body.audioEnabled;
  if (typeof body.driveEnabled === 'boolean') next.driveEnabled = body.driveEnabled;
  if (typeof body.useGateway === 'boolean') next.useGateway = body.useGateway;

  store.servers[idx] = next;
  if (body.clearSavedPassword === true) {
    delete store.serverCredentials[next.id];
  } else if (typeof body.savedPassword === 'string' && body.savedPassword.length > 0) {
    store.serverCredentials[next.id] = encryptSecret(body.savedPassword.slice(0, 256));
  }
  saveStore(store);
  addAudit(req.authUser!.username, 'server', 'Updated remote server profile', `${next.name} (${next.hostname}:${next.port})`, 'success');
  res.json(serializeServer(next));
});

// Update or clear saved server credentials (admin only)
app.put('/api/servers/:id/credentials', requireAdmin, (req: AuthenticatedRequest, res) => {
  const srv = store.servers.find((s) => s.id === req.params.id);
  if (!srv) {
    res.status(404).json({ error: 'Server profile not found.' });
    return;
  }
  const body = req.body ?? {};
  if (typeof body.username === 'string') {
    srv.username = cleanSingleLine(body.username, 64);
  }
  if (typeof body.domain === 'string') {
    srv.domain = cleanSingleLine(body.domain, 64);
  }
  if (body.clearPassword === true) {
    delete store.serverCredentials[srv.id];
  } else if (typeof body.password === 'string' && body.password.length > 0) {
    store.serverCredentials[srv.id] = encryptSecret(body.password.slice(0, 256));
  }
  saveStore(store);
  addAudit(
    req.authUser!.username,
    'server',
    body.clearPassword ? 'Cleared saved server password' : 'Updated saved server credentials',
    `${srv.name} (${srv.username || 'no username'})`,
    'success',
  );
  res.json(serializeServer(srv));
});

app.delete('/api/servers/:id/credentials', requireAdmin, (req: AuthenticatedRequest, res) => {
  const srv = store.servers.find((s) => s.id === req.params.id);
  if (!srv) {
    res.status(404).json({ error: 'Server profile not found.' });
    return;
  }
  delete store.serverCredentials[srv.id];
  saveStore(store);
  addAudit(req.authUser!.username, 'server', 'Cleared saved server password', srv.name, 'warning');
  res.json(serializeServer(srv));
});

app.delete('/api/servers/:id', requireAdmin, (req: AuthenticatedRequest, res) => {
  const idx = store.servers.findIndex((s) => s.id === req.params.id);
  if (idx === -1) {
    res.status(404).json({ error: 'Server profile not found.' });
    return;
  }
  const [removed] = store.servers.splice(idx, 1);
  delete store.serverCredentials[removed.id];
  saveStore(store);
  // Close any live WebSocket sessions pointing to this server
  for (const [sid, session] of activeSessions.entries()) {
    if (session.serverId === removed.id) {
      try {
        session.ws.send(JSON.stringify({ type: 'terminated', reason: 'Server profile removed by administrator.' }));
        session.ws.close(1000, 'Server removed');
      } catch {
        // Ignore closed socket
      }
      activeSessions.delete(sid);
    }
  }
  addAudit(req.authUser!.username, 'server', 'Deleted remote server profile', removed.name, 'warning');
  res.json({ ok: true });
});

// Real TCP port probe
app.post('/api/servers/:id/probe', requireAuth, async (req: AuthenticatedRequest, res) => {
  const srv = store.servers.find((s) => s.id === req.params.id);
  if (!srv) {
    res.status(404).json({ error: 'Server profile not found.' });
    return;
  }
  if (!canAccessServer(req.authUser!, srv.id)) {
    res.status(403).json({ error: 'You do not have access to this server.' });
    return;
  }
  const result = await probeTcpHost(srv.hostname, srv.port);
  srv.lastProbe = result;
  saveStore(store);
  addAudit(
    req.authUser!.username,
    'probe',
    `TCP probe ${result.status}`,
    `${srv.hostname}:${srv.port}`,
    result.reachable ? 'success' : 'warning',
  );
  res.json(result);
});

app.post('/api/probe', requireAdmin, async (req: AuthenticatedRequest, res) => {
  const hostname = cleanSingleLine(req.body?.hostname, 253);
  const port = Number(req.body?.port ?? 3389);
  const result = await probeTcpHost(hostname, port);
  addAudit(
    req.authUser!.username,
    'probe',
    `Ad-hoc TCP probe ${result.status}`,
    `${hostname}:${port}`,
    result.reachable ? 'success' : 'warning',
  );
  res.json(result);
});

// Standards-compliant .rdp download
app.get('/api/servers/:id/rdp-file', requireAuth, (req: AuthenticatedRequest, res) => {
  const srv = store.servers.find((s) => s.id === req.params.id);
  if (!srv) {
    res.status(404).json({ error: 'Server profile not found.' });
    return;
  }
  if (!canAccessServer(req.authUser!, srv.id)) {
    res.status(403).json({ error: 'You do not have access to this server.' });
    return;
  }
  const content = buildRdpFileContent(srv, store.gateway);
  const safeFileBase = srv.name.toLowerCase().replace(/[^a-z0-9-_]+/g, '-').replace(/^-+|-+$/g, '') || 'remote-desktop';
  addAudit(req.authUser!.username, 'server', 'Exported native .rdp launcher', `${srv.name}.rdp`, 'success');
  res.setHeader('Content-Type', 'application/x-rdp; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="${safeFileBase}.rdp"`);
  res.send(content);
});

// Live WebSocket sessions management (users see & terminate only their own; admins see all)
app.get('/api/sessions', requireAuth, (req: AuthenticatedRequest, res) => {
  const user = req.authUser!;
  const all = Array.from(activeSessions.values());
  const visible = user.role === 'admin' ? all : all.filter((s) => s.ownerId === user.uid);
  res.json(visible.map(serializeSession));
});

app.delete('/api/sessions/:id', requireAuth, (req: AuthenticatedRequest, res) => {
  const sessionId = String(req.params.id);
  const session = activeSessions.get(sessionId);
  if (!session) {
    res.status(404).json({ error: 'Active session not found.' });
    return;
  }
  if (req.authUser!.role !== 'admin' && session.ownerId !== req.authUser!.uid) {
    res.status(403).json({ error: 'You can only disconnect your own sessions.' });
    return;
  }
  try {
    if (session.transportMode.includes('guacd')) {
      session.ws.send(encodeGuac('error', `Terminated by ${req.authUser!.username}.`, '776'));
    } else if (session.transportMode.includes('IronRDP')) {
      session.ws.send(encodeRDCleanPathError({ errorCode: 1, httpStatusCode: 403 }));
    } else if (session.transportMode.includes('SSH')) {
      session.ws.send(JSON.stringify({ type: 'ssh:exit', reason: `Terminated by ${req.authUser!.username}.` }));
    } else {
      session.ws.send(JSON.stringify({ type: 'terminated', reason: `Terminated by ${req.authUser!.username}.` }));
    }
    session.ws.close(1000, 'Terminated by user');
  } catch {
    // Already closed
  }
  activeSessions.delete(sessionId);
  addAudit(req.authUser!.username, 'session', 'Terminated active RDP session', `${session.serverName} (${session.id})`, 'warning');
  res.json({ ok: true });
});

// Audit log (admin only)
app.get('/api/audit', requireAdmin, (_req, res) => {
  res.json(store.auditLog);
});

// ── Single-use Guacamole Connect Tickets (in-memory only, 30s TTL) ────────────

interface GuacTicket {
  id: string;
  actor: string;
  actorId: string;
  serverId: string;
  username: string;
  domain: string;
  password: string;
  width: number;
  height: number;
  ignoreCert: boolean;
  expiresAt: number;
}

const guacTickets = new Map<string, GuacTicket>();

setInterval(() => {
  const now = Date.now();
  for (const [id, t] of guacTickets.entries()) {
    if (now > t.expiresAt) {
      t.password = '';
      guacTickets.delete(id);
    }
  }
}, 30_000).unref();

app.post('/api/guac/ticket', requireAuth, (req: AuthenticatedRequest, res) => {
  res.setHeader('Cache-Control', 'no-store');
  if (!GUACD_ENABLED) {
    res.status(503).json({
      error:
        'Live desktop streaming (guacd) is not configured on this server. Set GUACD_HOST and GUACD_PORT (for example via docker compose -f cloudflare/docker-compose.yml up -d --build).',
    });
    return;
  }

  const serverId = cleanSingleLine(req.body?.serverId, 64);
  const srv = store.servers.find((s) => s.id === serverId);
  if (!srv) {
    res.status(404).json({ error: 'Server profile not found.' });
    return;
  }
  if (!canAccessServer(req.authUser!, srv.id)) {
    res.status(403).json({ error: 'You do not have access to this server.' });
    return;
  }

  const useSaved = req.body?.useSavedCredentials === true;
  const shouldSave = req.body?.saveCredentials === true;
  if (shouldSave && req.authUser!.role !== 'admin') {
    res.status(403).json({ error: 'Only administrators can update saved server credentials.' });
    return;
  }
  const username = cleanSingleLine(req.body?.username, 128) || srv.username;
  const domain =
    typeof req.body?.domain === 'string' ? cleanSingleLine(req.body.domain, 128) : srv.domain;
  let password = typeof req.body?.password === 'string' ? req.body.password.slice(0, 256) : '';
  const width = Math.min(3840, Math.max(640, Number(req.body?.width) || srv.defaultWidth));
  const height = Math.min(2160, Math.max(480, Number(req.body?.height) || srv.defaultHeight));
  const ignoreCert = req.body?.ignoreCert !== false;

  if (!username) {
    res.status(400).json({ error: 'Enter the remote machine username.' });
    return;
  }

  if (useSaved && !password) {
    const decrypted = decryptSecret(store.serverCredentials[srv.id]);
    if (decrypted === null) {
      res.status(400).json({
        error:
          'No saved password could be read on the server. Enter a password (and optionally save it).',
      });
      return;
    }
    password = decrypted;
  }

  if (shouldSave && typeof req.body?.password === 'string' && req.body.password.length > 0) {
    srv.username = cleanSingleLine(username, 64);
    srv.domain = cleanSingleLine(domain, 64);
    store.serverCredentials[srv.id] = encryptSecret(password);
    saveStore(store);
    addAudit(req.authUser!.username, 'server', 'Updated saved server credentials', srv.name, 'success');
  }

  const ticketId = crypto.randomBytes(24).toString('base64url');
  guacTickets.set(ticketId, {
    id: ticketId,
    actor: req.authUser!.username,
    actorId: req.authUser!.uid,
    serverId: srv.id,
    username,
    domain,
    password,
    width,
    height,
    ignoreCert,
    expiresAt: Date.now() + 30_000,
  });

  res.status(201).json({ ticket: ticketId, server: serializeServer(srv) });
});

// Single-use IronRDP RDCleanPath tickets (browser performs NLA/CredSSP directly inside WASM)
interface RdpTicket {
  id: string;
  actor: string;
  actorId: string;
  serverId: string;
  destination: string;
  hostname: string;
  port: number;
  expiresAt: number;
}

const rdpTickets = new Map<string, RdpTicket>();

setInterval(() => {
  const now = Date.now();
  for (const [id, t] of rdpTickets.entries()) {
    if (now > t.expiresAt) rdpTickets.delete(id);
  }
}, 30_000).unref();

app.post('/api/rdp/ticket', requireAuth, (req: AuthenticatedRequest, res) => {
  res.setHeader('Cache-Control', 'no-store');
  const serverId = cleanSingleLine(req.body?.serverId, 64);
  const srv = store.servers.find((s) => s.id === serverId);
  if (!srv) {
    res.status(404).json({ error: 'Server profile not found.' });
    return;
  }
  if (!canAccessServer(req.authUser!, srv.id)) {
    res.status(403).json({ error: 'You do not have access to this server.' });
    return;
  }

  const useSaved = req.body?.useSavedCredentials === true;
  const shouldSave = req.body?.saveCredentials === true;
  if (shouldSave && req.authUser!.role !== 'admin') {
    res.status(403).json({ error: 'Only administrators can update saved server credentials.' });
    return;
  }
  let savedCredential: { username: string; domain: string; password: string } | undefined;

  if (useSaved) {
    const decrypted = decryptSecret(store.serverCredentials[srv.id]);
    if (decrypted === null) {
      res.status(400).json({
        error:
          'No saved password could be read on the server. Enter a password to connect and save it.',
      });
      return;
    }
    savedCredential = {
      username: cleanSingleLine(req.body?.username, 128) || srv.username,
      domain:
        typeof req.body?.domain === 'string' ? cleanSingleLine(req.body.domain, 128) : srv.domain,
      password: decrypted,
    };
  } else if (shouldSave && typeof req.body?.password === 'string' && req.body.password.length > 0) {
    const nextUser = cleanSingleLine(req.body?.username, 64);
    const nextDomain =
      typeof req.body?.domain === 'string' ? cleanSingleLine(req.body.domain, 64) : srv.domain;
    if (nextUser) srv.username = nextUser;
    srv.domain = nextDomain;
    store.serverCredentials[srv.id] = encryptSecret(req.body.password.slice(0, 256));
    saveStore(store);
    addAudit(req.authUser!.username, 'server', 'Updated saved server credentials', srv.name, 'success');
  }

  const destination = `${srv.hostname}:${srv.port}`;
  const ticketId = crypto.randomBytes(24).toString('base64url');
  rdpTickets.set(ticketId, {
    id: ticketId,
    actor: req.authUser!.username,
    actorId: req.authUser!.uid,
    serverId: srv.id,
    destination,
    hostname: srv.hostname,
    port: srv.port,
    expiresAt: Date.now() + 30_000,
  });

  res.status(201).json({
    ticket: ticketId,
    destination,
    ...(savedCredential ? { savedCredential } : {}),
    server: serializeServer(srv),
  });
});

// Single-use SSH Remote CMD/Shell tickets (in-memory only, 30s TTL; connects to remote host)
interface SshTicket {
  id: string;
  actor: string;
  actorId: string;
  serverId: string;
  hostname: string;
  port: number;
  username: string;
  password: string;
  cols: number;
  rows: number;
  expiresAt: number;
}

const sshTickets = new Map<string, SshTicket>();

setInterval(() => {
  const now = Date.now();
  for (const [id, t] of sshTickets.entries()) {
    if (now > t.expiresAt) {
      t.password = '';
      sshTickets.delete(id);
    }
  }
}, 30_000).unref();

app.post('/api/ssh/ticket', requireAuth, (req: AuthenticatedRequest, res) => {
  res.setHeader('Cache-Control', 'no-store');
  const serverId = cleanSingleLine(req.body?.serverId, 64);
  const srv = store.servers.find((s) => s.id === serverId);
  if (!srv) {
    res.status(404).json({ error: 'Server profile not found.' });
    return;
  }
  if (!canAccessServer(req.authUser!, srv.id)) {
    res.status(403).json({ error: 'You do not have access to this server.' });
    return;
  }

  const parsedPort = Number(req.body?.port ?? 22);
  const port = Number.isInteger(parsedPort) && parsedPort >= 1 && parsedPort <= 65535 ? parsedPort : 22;
  const useSaved = req.body?.useSavedCredentials === true;
  const shouldSave = req.body?.saveCredentials === true;
  if (shouldSave && req.authUser!.role !== 'admin') {
    res.status(403).json({ error: 'Only administrators can update saved server credentials.' });
    return;
  }
  const rawUsername = cleanSingleLine(req.body?.username, 128) || srv.username;
  const domain =
    typeof req.body?.domain === 'string' ? cleanSingleLine(req.body.domain, 64) : srv.domain;
  let password = typeof req.body?.password === 'string' ? req.body.password.slice(0, 256) : '';
  const cols = Math.min(300, Math.max(20, Math.floor(Number(req.body?.cols) || 100)));
  const rows = Math.min(120, Math.max(10, Math.floor(Number(req.body?.rows) || 30)));

  if (!rawUsername) {
    res.status(400).json({ error: 'Enter the remote machine username.' });
    return;
  }

  if (useSaved && !password) {
    const decrypted = decryptSecret(store.serverCredentials[srv.id]);
    if (decrypted === null) {
      res.status(400).json({
        error:
          'No saved password could be read on the server. Enter a password (and optionally save it).',
      });
      return;
    }
    password = decrypted;
  }

  if (!password) {
    res.status(400).json({ error: 'Enter the remote machine password.' });
    return;
  }

  if (shouldSave && typeof req.body?.password === 'string' && req.body.password.length > 0) {
    srv.username = cleanSingleLine(rawUsername, 64);
    srv.domain = domain;
    store.serverCredentials[srv.id] = encryptSecret(password);
    saveStore(store);
    addAudit(req.authUser!.username, 'server', 'Updated saved server credentials', srv.name, 'success');
  }

  const effectiveSshUser =
    domain && !rawUsername.includes('\\') && !rawUsername.includes('@')
      ? `${domain}\\${rawUsername}`
      : rawUsername;

  const ticketId = crypto.randomBytes(24).toString('base64url');
  sshTickets.set(ticketId, {
    id: ticketId,
    actor: req.authUser!.username,
    actorId: req.authUser!.uid,
    serverId: srv.id,
    hostname: srv.hostname,
    port,
    username: effectiveSshUser,
    password,
    cols,
    rows,
    expiresAt: Date.now() + 30_000,
  });

  res.status(201).json({ ticket: ticketId, server: serializeServer(srv) });
});

// Unknown /api route
app.use('/api', (_req, res) => {
  res.status(404).json({ error: 'Endpoint not found.' });
});

// ── Guacamole Protocol Framing Helpers ────────────────────────────────────────

function encodeGuac(...elements: string[]): string {
  const parts = elements.map((el) => {
    const str = String(el ?? '');
    return `${Array.from(str).length}.${str}`;
  });
  return `${parts.join(',')};`;
}

function parseNextGuacInstruction(buffer: string): { elements: string[]; rest: string } | null {
  const elements: string[] = [];
  let idx = 0;

  while (idx < buffer.length) {
    const dotIdx = buffer.indexOf('.', idx);
    if (dotIdx === -1) return null;
    const lenStr = buffer.slice(idx, dotIdx);
    const len = Number(lenStr);
    if (!Number.isInteger(len) || len < 0 || !/^\d+$/.test(lenStr)) {
      throw new Error('Malformed Guacamole frame length');
    }

    // Advance by Unicode code points (Guacamole specifies code-point length)
    let pos = dotIdx + 1;
    let count = 0;
    while (count < len) {
      if (pos >= buffer.length) return null;
      const cp = buffer.codePointAt(pos);
      pos += cp !== undefined && cp > 0xffff ? 2 : 1;
      count += 1;
    }

    if (pos >= buffer.length) return null;
    const value = buffer.slice(dotIdx + 1, pos);
    const sep = buffer[pos];
    elements.push(value);
    idx = pos + 1;

    if (sep === ';') {
      return { elements, rest: buffer.slice(idx) };
    }
    if (sep !== ',') {
      throw new Error('Malformed Guacamole frame separator');
    }
  }
  return null;
}

// ── HTTP + WebSocket Server ───────────────────────────────────────────────────

const httpServer = http.createServer(app);
const wss = new WebSocketServer({ noServer: true, maxPayload: 128 * 1024 });
const guacWss = new WebSocketServer({ noServer: true, maxPayload: 4 * 1024 * 1024 });
const ironRdpWss = new WebSocketServer({ noServer: true, maxPayload: 8 * 1024 * 1024 });
const sshWss = new WebSocketServer({ noServer: true, maxPayload: 512 * 1024 });

httpServer.on('upgrade', (request, socket, head) => {
  let pathname = '';
  try {
    pathname = new URL(request.url || '/', 'http://localhost').pathname;
  } catch {
    socket.destroy();
    return;
  }

  if (pathname === '/ws/rdp') {
    wss.handleUpgrade(request, socket, head, (ws) => {
      wss.emit('connection', ws, request);
    });
    return;
  }

  if (pathname === '/ws/guac') {
    guacWss.handleUpgrade(request, socket, head, (ws) => {
      guacWss.emit('connection', ws, request);
    });
    return;
  }

  if (pathname === '/ws/ironrdp') {
    ironRdpWss.handleUpgrade(request, socket, head, (ws) => {
      ironRdpWss.emit('connection', ws, request);
    });
    return;
  }

  if (pathname === '/ws/ssh') {
    sshWss.handleUpgrade(request, socket, head, (ws) => {
      sshWss.emit('connection', ws, request);
    });
    return;
  }

  socket.destroy();
});

// ── Direct IronRDP WASM RDCleanPath WebSocket <-> TCP+TLS Relay (no guacd) ────

function readTpktPacket(socket: net.Socket, timeoutMs = 8000): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    let acc = Buffer.alloc(0);
    const timer = setTimeout(() => {
      cleanup();
      reject(new Error('Timed out waiting for X.224 Connection Confirm'));
    }, timeoutMs);

    const onData = (chunk: Buffer) => {
      acc = Buffer.concat([acc, chunk]);
      if (acc.length >= 4) {
        const tpktLen = acc.readUInt16BE(2);
        if (tpktLen < 4 || tpktLen > 65535) {
          cleanup();
          reject(new Error('Invalid TPKT length from RDP server'));
          return;
        }
        if (acc.length >= tpktLen) {
          cleanup();
          if (acc.length > tpktLen) {
            socket.unshift(acc.subarray(tpktLen));
          }
          resolve(acc.subarray(0, tpktLen));
        }
      }
    };
    const onError = (err: Error) => {
      cleanup();
      reject(err);
    };
    const onClose = () => {
      cleanup();
      reject(new Error('RDP server closed connection before X.224 confirm'));
    };
    const cleanup = () => {
      clearTimeout(timer);
      socket.off('data', onData);
      socket.off('error', onError);
      socket.off('close', onClose);
    };

    socket.on('data', onData);
    socket.on('error', onError);
    socket.on('close', onClose);
  });
}

function extractCertChainDer(tlsSocket: tls.TLSSocket): Buffer[] {
  const chain: Buffer[] = [];
  const seen = new Set<string>();
  let cert = tlsSocket.getPeerCertificate(true);
  while (cert && cert.raw && cert.raw.length > 0) {
    const fp = cert.fingerprint256 || crypto.createHash('sha256').update(cert.raw).digest('hex');
    if (seen.has(fp)) break;
    seen.add(fp);
    chain.push(Buffer.from(cert.raw));
    if (!cert.issuerCertificate || cert.issuerCertificate === cert) break;
    cert = cert.issuerCertificate;
  }
  return chain;
}

ironRdpWss.on('connection', (ws) => {
  let tcpSocket: net.Socket | null = null;
  let tlsSocket: tls.TLSSocket | null = null;
  let sessionId = '';
  let ticketActor = 'unknown';
  let serverName = 'RDP Host';
  let handshakeCompleted = false;
  let closed = false;

  const cleanup = () => {
    if (closed) return;
    closed = true;
    if (sessionId) {
      activeSessions.delete(sessionId);
      addAudit(ticketActor, 'session', 'Ended direct IronRDP session', `${serverName} (${sessionId})`, 'success');
      sessionId = '';
    }
    try {
      tlsSocket?.destroy();
    } catch {
      // ignore
    }
    try {
      tcpSocket?.destroy();
    } catch {
      // ignore
    }
    try {
      if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
        ws.close(1000, 'Closed');
      }
    } catch {
      // ignore
    }
  };

  const failCleanPath = (opts: {
    errorCode?: number;
    httpStatusCode?: number;
    wsaLastError?: number;
  }) => {
    if (ws.readyState === WebSocket.OPEN) {
      ws.send(encodeRDCleanPathError(opts));
    }
    cleanup();
  };

  const handshakeTimer = setTimeout(() => {
    if (!handshakeCompleted) {
      failCleanPath({ errorCode: 103, httpStatusCode: 504 });
    }
  }, 15_000);

  ws.on('message', async (data, isBinary) => {
    const raw = Buffer.isBuffer(data)
      ? data
      : Array.isArray(data)
        ? Buffer.concat(data)
        : Buffer.from(data as ArrayBuffer);

    if (handshakeCompleted) {
      if (tlsSocket && !tlsSocket.destroyed && tlsSocket.writable) {
        const s = sessionId ? activeSessions.get(sessionId) : null;
        if (s) s.lastActivityAt = new Date().toISOString();
        tlsSocket.write(raw);
      }
      return;
    }

    if (!isBinary) {
      failCleanPath({ errorCode: 1, httpStatusCode: 400 });
      return;
    }

    let reqPdu;
    try {
      reqPdu = decodeRDCleanPathRequest(raw);
    } catch {
      failCleanPath({ errorCode: 1, httpStatusCode: 400 });
      return;
    }

    const ticket = rdpTickets.get(reqPdu.proxyAuth);
    rdpTickets.delete(reqPdu.proxyAuth); // Single-use only

    if (!ticket || Date.now() > ticket.expiresAt) {
      failCleanPath({ errorCode: 1, httpStatusCode: 401 });
      return;
    }

    if (!isActorAllowedForServer(ticket.actorId, ticket.serverId)) {
      failCleanPath({ errorCode: 1, httpStatusCode: 403 });
      return;
    }

    ticketActor = ticket.actor;
    const srv = store.servers.find((s) => s.id === ticket.serverId);
    if (!srv) {
      failCleanPath({ errorCode: 103, httpStatusCode: 404 });
      return;
    }
    serverName = srv.name;

    if (!reqPdu.x224ConnectionPdu) {
      failCleanPath({ errorCode: 1, httpStatusCode: 400 });
      return;
    }

    // Resolve and enforce SSRF egress policy
    let resolvedIp: string;
    const host = ticket.hostname.trim().toLowerCase();
    if ((host === 'localhost' || host.endsWith('.localhost')) && !isLocalhostAllowed()) {
      failCleanPath({ errorCode: 103, httpStatusCode: 403 });
      return;
    }

    if (net.isIP(host)) {
      if (classifyIpBlock(host)) {
        failCleanPath({ errorCode: 103, httpStatusCode: 403 });
        return;
      }
      resolvedIp = host;
    } else {
      try {
        const records = await dns.lookup(host, { all: true, verbatim: false });
        if (!records.length || records.some((r) => Boolean(classifyIpBlock(r.address)))) {
          failCleanPath({ errorCode: 103, httpStatusCode: 403 });
          return;
        }
        resolvedIp = records[0].address;
      } catch {
        failCleanPath({ errorCode: 103, wsaLastError: 10065 });
        return;
      }
    }

    // Connect raw TCP to the real Windows/Linux RDP port
    const socket = net.connect({ host: resolvedIp, port: ticket.port });
    tcpSocket = socket;
    socket.setNoDelay(true);

    try {
      await new Promise<void>((resolve, reject) => {
        const t = setTimeout(() => reject(new Error('timeout')), 6000);
        socket.once('connect', () => {
          clearTimeout(t);
          resolve();
        });
        socket.once('error', (err) => {
          clearTimeout(t);
          reject(err);
        });
      });
    } catch (err) {
      const code = err instanceof Error && err.message === 'timeout' ? 10060 : 10061;
      failCleanPath({ errorCode: 103, wsaLastError: code });
      return;
    }

    // Step 1: Forward X.224 Connection Request and read X.224 Connection Confirm
    let x224Confirm: Buffer;
    try {
      socket.write(reqPdu.x224ConnectionPdu);
      x224Confirm = await readTpktPacket(socket, 8000);
    } catch {
      failCleanPath({ errorCode: 2, wsaLastError: 10054 });
      return;
    }

    // Step 2: Upgrade socket to TLS to retrieve the real peer certificate chain
    const upgraded = tls.connect({
      socket,
      servername: net.isIP(ticket.hostname) ? undefined : ticket.hostname,
      rejectUnauthorized: false,
      minVersion: 'TLSv1.2',
    });
    tlsSocket = upgraded;

    try {
      await new Promise<void>((resolve, reject) => {
        const t = setTimeout(() => reject(new Error('tls-timeout')), 8000);
        upgraded.once('secureConnect', () => {
          clearTimeout(t);
          resolve();
        });
        upgraded.once('error', (err) => {
          clearTimeout(t);
          reject(err);
        });
      });
    } catch {
      failCleanPath({ errorCode: 105, httpStatusCode: 502 });
      return;
    }

    const certChain = extractCertChainDer(upgraded);
    if (!certChain.length) {
      failCleanPath({ errorCode: 105, httpStatusCode: 502 });
      return;
    }

    clearTimeout(handshakeTimer);
    handshakeCompleted = true;

    sessionId = `rdp-wasm-${crypto.randomUUID().slice(0, 8)}`;
    const now = new Date().toISOString();
    activeSessions.set(sessionId, {
      id: sessionId,
      ownerId: ticket.actorId,
      ownerUsername: ticket.actor,
      serverId: srv.id,
      serverName: srv.name,
      hostname: srv.hostname,
      port: srv.port,
      username: srv.username || ticket.actor,
      domain: srv.domain,
      osProfile: srv.osProfile,
      startedAt: now,
      lastActivityAt: now,
      width: srv.defaultWidth,
      height: srv.defaultHeight,
      clipboardCount: 0,
      inputEventsCount: 0,
      transportMode: 'Direct RDP (IronRDP WASM)',
      clipboardBuffer: '',
      ws,
    });
    srv.lastConnectedAt = now;
    saveStore(store);
    addAudit(
      ticket.actor,
      'session',
      'Started direct IronRDP session',
      `${srv.name} (${resolvedIp}:${ticket.port})`,
      'success',
    );

    if (ws.readyState === WebSocket.OPEN) {
      ws.send(
        encodeRDCleanPathResponse({
          x224ConfirmPdu: x224Confirm,
          serverCertChain: certChain,
          serverAddr: `${resolvedIp}:${ticket.port}`,
        }),
      );
    }

    // Step 3: Bidirectional raw binary RDP stream between target PC and browser WASM
    upgraded.on('data', (chunk) => {
      if (ws.readyState === WebSocket.OPEN) {
        const s = sessionId ? activeSessions.get(sessionId) : null;
        if (s) {
          s.lastActivityAt = new Date().toISOString();
          s.inputEventsCount += 1;
        }
        ws.send(chunk);
      }
    });
    upgraded.on('error', cleanup);
    upgraded.on('close', cleanup);
  });

  ws.on('close', () => {
    clearTimeout(handshakeTimer);
    cleanup();
  });
  ws.on('error', () => {
    clearTimeout(handshakeTimer);
    cleanup();
  });
});

// ── Remote CMD / Interactive Shell Relay via SSH (/ws/ssh) ────────────────────

sshWss.on('connection', async (ws, req) => {
  let ticketId = '';
  try {
    const parsedUrl = new URL(req.url || '/', 'http://localhost');
    ticketId = parsedUrl.searchParams.get('ticket') || '';
  } catch {
    ticketId = '';
  }

  const ticket = sshTickets.get(ticketId);
  sshTickets.delete(ticketId); // Strictly single-use

  const sendJson = (payload: Record<string, unknown>) => {
    if (ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify(payload));
    }
  };

  if (!ticket || Date.now() > ticket.expiresAt) {
    if (ticket) ticket.password = '';
    sendJson({ type: 'ssh:error', message: 'Invalid or expired remote shell ticket.' });
    ws.close(4003, 'Invalid ticket');
    return;
  }

  if (!isActorAllowedForServer(ticket.actorId, ticket.serverId)) {
    ticket.password = '';
    sendJson({ type: 'ssh:error', message: 'Account disabled or server access revoked.' });
    ws.close(4003, 'Forbidden');
    return;
  }

  const srv = store.servers.find((s) => s.id === ticket.serverId);
  if (!srv) {
    ticket.password = '';
    sendJson({ type: 'ssh:error', message: 'Target server profile not found.' });
    ws.close(4004, 'Server not found');
    return;
  }

  // Enforce SSRF egress policy before opening outbound SSH socket
  const host = ticket.hostname.trim().toLowerCase();
  if ((host === 'localhost' || host.endsWith('.localhost')) && !isLocalhostAllowed()) {
    ticket.password = '';
    sendJson({
      type: 'ssh:error',
      message:
        'Localhost connections are blocked by gateway egress policy. Set ALLOW_LOCALHOST_RDP_TARGETS=true to enable.',
    });
    ws.close(4003, 'Blocked by egress policy');
    return;
  }

  let resolvedIp = '';
  if (net.isIP(host)) {
    const blocked = classifyIpBlock(host);
    if (blocked) {
      ticket.password = '';
      sendJson({ type: 'ssh:error', message: blocked });
      ws.close(4003, 'Blocked by egress policy');
      return;
    }
    resolvedIp = host;
  } else {
    try {
      const records = await dns.lookup(host, { all: true, verbatim: false });
      const blockedReason = records.map((r) => classifyIpBlock(r.address)).find(Boolean);
      if (!records.length || blockedReason) {
        ticket.password = '';
        sendJson({
          type: 'ssh:error',
          message: blockedReason || 'Target hostname could not be resolved.',
        });
        ws.close(4003, 'Blocked by egress policy');
        return;
      }
      resolvedIp = records[0].address;
    } catch {
      ticket.password = '';
      sendJson({
        type: 'ssh:error',
        message: `Could not resolve hostname ${ticket.hostname}.`,
      });
      ws.close(4005, 'DNS lookup failed');
      return;
    }
  }

  const conn = new SshClient();
  let stream: ClientChannel | null = null;
  let sessionId = '';
  let closed = false;

  const cleanup = (exitReason?: string) => {
    if (closed) return;
    closed = true;
    if (sessionId) {
      activeSessions.delete(sessionId);
      addAudit(
        ticket.actor,
        'session',
        'Ended remote CMD / SSH session',
        `${srv.name} (${sessionId})`,
        'success',
      );
      sessionId = '';
    }
    try {
      stream?.end();
      stream?.destroy();
    } catch {
      // ignore
    }
    try {
      conn.end();
      conn.destroy();
    } catch {
      // ignore
    }
    if (exitReason && ws.readyState === WebSocket.OPEN) {
      sendJson({ type: 'ssh:exit', reason: exitReason });
    }
    try {
      if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
        ws.close(1000, 'Closed');
      }
    } catch {
      // ignore
    }
  };

  ws.on('message', (data, isBinary) => {
    if (isBinary) return;
    let msg: Record<string, unknown>;
    try {
      msg = JSON.parse(String(data)) as Record<string, unknown>;
    } catch {
      return;
    }

    const type = typeof msg.type === 'string' ? msg.type : '';
    const live = sessionId ? activeSessions.get(sessionId) : null;
    if (live) {
      live.lastActivityAt = new Date().toISOString();
    }

    if (type === 'input' && typeof msg.data === 'string' && stream && stream.writable) {
      if (live) live.inputEventsCount += 1;
      stream.write(msg.data);
      return;
    }

    if (type === 'resize' && stream) {
      const cols = Math.min(300, Math.max(20, Math.floor(Number(msg.cols) || 100)));
      const rows = Math.min(120, Math.max(10, Math.floor(Number(msg.rows) || 30)));
      try {
        stream.setWindow(rows, cols, 0, 0);
      } catch {
        // ignore resize errors on closing streams
      }
      return;
    }

    if (type === 'close') {
      cleanup('Disconnected by user.');
    }
  });

  ws.on('close', () => cleanup());
  ws.on('error', () => cleanup());

  conn.on('ready', () => {
    conn.shell(
      { term: 'xterm-256color', cols: ticket.cols, rows: ticket.rows },
      (err, shellStream) => {
        if (err) {
          sendJson({
            type: 'ssh:error',
            message: `Failed to open remote shell: ${err.message}`,
          });
          cleanup();
          return;
        }
        stream = shellStream;
        sessionId = `ssh-cmd-${crypto.randomUUID().slice(0, 8)}`;
        const now = new Date().toISOString();
        activeSessions.set(sessionId, {
          id: sessionId,
          ownerId: ticket.actorId,
          ownerUsername: ticket.actor,
          serverId: srv.id,
          serverName: srv.name,
          hostname: srv.hostname,
          port: ticket.port,
          username: ticket.username,
          domain: srv.domain,
          osProfile: srv.osProfile,
          startedAt: now,
          lastActivityAt: now,
          width: srv.defaultWidth,
          height: srv.defaultHeight,
          clipboardCount: 0,
          inputEventsCount: 0,
          transportMode: 'Remote CMD / SSH',
          clipboardBuffer: '',
          ws,
        });
        srv.lastConnectedAt = now;
        saveStore(store);
        addAudit(
          ticket.actor,
          'session',
          'Started remote CMD / SSH session',
          `${srv.name} (${resolvedIp}:${ticket.port})`,
          'success',
        );

        sendJson({
          type: 'ssh:ready',
          sessionId,
          host: `${srv.hostname}:${ticket.port}`,
          username: ticket.username,
        });

        shellStream.on('data', (chunk: Buffer) => {
          const s = sessionId ? activeSessions.get(sessionId) : null;
          if (s) s.lastActivityAt = new Date().toISOString();
          sendJson({ type: 'output', data: chunk.toString('utf8') });
        });

        shellStream.stderr.on('data', (chunk: Buffer) => {
          sendJson({ type: 'output', data: chunk.toString('utf8') });
        });

        shellStream.on('close', () => {
          cleanup('Remote shell session ended.');
        });
      },
    );
  });

  conn.on('error', (err) => {
    const rawMsg = err?.message || 'SSH connection error.';
    const friendly = rawMsg.toLowerCase().includes('authentication')
      ? 'Authentication failed. Check the remote username and password.'
      : rawMsg.toLowerCase().includes('econnrefused')
        ? `Connection refused on ${ticket.hostname}:${ticket.port}. Ensure OpenSSH Server is running on the target PC.`
        : rawMsg.toLowerCase().includes('timed out')
          ? `Timed out connecting to ${ticket.hostname}:${ticket.port}.`
          : `SSH connection failed: ${rawMsg}`;
    sendJson({ type: 'ssh:error', message: friendly });
    cleanup();
  });

  conn.on('close', () => {
    cleanup('Remote SSH connection closed.');
  });

  const passwordToUse = ticket.password;
  ticket.password = ''; // Wipe from ticket memory immediately before handshake

  try {
    conn.connect({
      host: resolvedIp,
      port: ticket.port,
      username: ticket.username,
      password: passwordToUse,
      readyTimeout: 10_000,
      keepaliveInterval: 15_000,
      tryKeyboard: false,
    });
  } catch (err) {
    sendJson({
      type: 'ssh:error',
      message: err instanceof Error ? err.message : 'Unable to initiate SSH connection.',
    });
    cleanup();
  }
});

guacWss.on('connection', (ws, req) => {
  let ticketId = '';
  try {
    const parsedUrl = new URL(req.url || '/', 'http://localhost');
    ticketId = parsedUrl.searchParams.get('ticket') || '';
  } catch {
    ticketId = '';
  }

  const ticket = guacTickets.get(ticketId);
  guacTickets.delete(ticketId); // Strictly single-use

  if (!ticket || Date.now() > ticket.expiresAt || !GUACD_ENABLED) {
    if (ticket) ticket.password = '';
    if (ws.readyState === WebSocket.OPEN) {
      ws.send(encodeGuac('error', 'Invalid or expired connection ticket.', '769'));
    }
    ws.close(4003, 'Invalid ticket');
    return;
  }

  if (!isActorAllowedForServer(ticket.actorId, ticket.serverId)) {
    ticket.password = '';
    if (ws.readyState === WebSocket.OPEN) {
      ws.send(encodeGuac('error', 'Account disabled or server access revoked.', '776'));
    }
    ws.close(4003, 'Forbidden');
    return;
  }

  const srv = store.servers.find((s) => s.id === ticket.serverId);
  if (!srv) {
    ticket.password = '';
    if (ws.readyState === WebSocket.OPEN) {
      ws.send(encodeGuac('error', 'Target server profile not found.', '516'));
    }
    ws.close(4004, 'Server not found');
    return;
  }

  const sessionId = `rdp-live-${crypto.randomUUID().slice(0, 8)}`;
  const now = new Date().toISOString();
  const liveSession: LiveSession = {
    id: sessionId,
    ownerId: ticket.actorId,
    ownerUsername: ticket.actor,
    serverId: srv.id,
    serverName: srv.name,
    hostname: srv.hostname,
    port: srv.port,
    username: ticket.username,
    domain: ticket.domain,
    osProfile: srv.osProfile,
    startedAt: now,
    lastActivityAt: now,
    width: ticket.width,
    height: ticket.height,
    clipboardCount: 0,
    inputEventsCount: 0,
    transportMode: 'Live RDP Stream (guacd)',
    clipboardBuffer: '',
    ws,
  };
  activeSessions.set(sessionId, liveSession);
  srv.lastConnectedAt = now;
  saveStore(store);

  addAudit(
    ticket.actor,
    'session',
    'Started live guacd RDP session',
    `${srv.name} (${srv.hostname}:${srv.port})`,
    'success',
  );

  const guacdSocket = net.connect({ host: GUACD_HOST, port: GUACD_PORT });
  guacdSocket.setNoDelay(true);
  let handshakeDone = false;
  let guacBuffer = '';
  let closed = false;

  const cleanup = () => {
    if (closed) return;
    closed = true;
    ticket.password = '';
    activeSessions.delete(sessionId);
    try {
      guacdSocket.destroy();
    } catch {
      // ignore
    }
    try {
      if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
        ws.close(1000, 'Session closed');
      }
    } catch {
      // ignore
    }
    addAudit(
      ticket.actor,
      'session',
      'Ended live guacd RDP session',
      `${srv.name} (${sessionId})`,
      'success',
    );
  };

  guacdSocket.on('connect', () => {
    guacdSocket.write(encodeGuac('select', 'rdp'));
  });

  guacdSocket.on('data', (chunk) => {
    guacBuffer += chunk.toString('utf8');
    while (true) {
      let parsed: { elements: string[]; rest: string } | null = null;
      try {
        parsed = parseNextGuacInstruction(guacBuffer);
      } catch {
        if (ws.readyState === WebSocket.OPEN) {
          ws.send(encodeGuac('error', 'Protocol error from guacd daemon.', '519'));
        }
        cleanup();
        return;
      }
      if (!parsed) break;
      guacBuffer = parsed.rest;
      const [opcode, ...args] = parsed.elements;

      if (!handshakeDone && opcode === 'args') {
        const argMap: Record<string, string> = {
          hostname: srv.hostname,
          port: String(srv.port),
          username: ticket.username,
          password: ticket.password,
          domain: ticket.domain,
          width: String(ticket.width),
          height: String(ticket.height),
          dpi: '96',
          'color-depth': String(srv.colorDepth),
          security:
            store.gateway.enforceNla || srv.securityLevel === 'nla-required'
              ? 'nla'
              : srv.securityLevel === 'tls-encrypted'
                ? 'tls'
                : 'any',
          'ignore-cert': ticket.ignoreCert ? 'true' : 'false',
          'enable-drive': store.gateway.allowDriveRedirection && srv.driveEnabled ? 'true' : 'false',
          'disable-audio':
            store.gateway.allowAudioRedirection && srv.audioEnabled ? 'false' : 'true',
          'disable-copy':
            store.gateway.allowClipboardRedirection && srv.clipboardEnabled ? 'false' : 'true',
          'disable-paste':
            store.gateway.allowClipboardRedirection && srv.clipboardEnabled ? 'false' : 'true',
          'resize-method': 'display-update',
          'client-name': store.branding.brandName || 'Keytime Access',
          'enable-font-smoothing': 'true',
          'enable-wallpaper': 'true',
        };

        // First arg from guacd is typically protocol version; reply with ordered parameter values
        const connectValues = args.map((paramName, idx) => {
          if (idx === 0 && paramName.startsWith('VERSION_')) return paramName;
          return Object.prototype.hasOwnProperty.call(argMap, paramName) ? argMap[paramName] : '';
        });

        guacdSocket.write(encodeGuac('size', String(ticket.width), String(ticket.height), '96'));
        guacdSocket.write(encodeGuac('audio', 'audio/L16;rate=44100,channels=2'));
        guacdSocket.write(encodeGuac('video'));
        guacdSocket.write(encodeGuac('image', 'image/png', 'image/jpeg', 'image/webp'));
        guacdSocket.write(encodeGuac('connect', ...connectValues));

        // Immediately wipe password from memory once sent to guacd
        ticket.password = '';
        handshakeDone = true;
        continue;
      }

      if (ws.readyState === WebSocket.OPEN) {
        liveSession.lastActivityAt = new Date().toISOString();
        ws.send(encodeGuac(opcode, ...args));
      }
    }
  });

  ws.on('message', (data) => {
    if (!handshakeDone || !guacdSocket.writable) return;
    liveSession.lastActivityAt = new Date().toISOString();
    const raw = data.toString('utf8');
    if (raw.startsWith('5.mouse,') || raw.startsWith('3.key,')) {
      liveSession.inputEventsCount += 1;
    } else if (raw.startsWith('9.clipboard,')) {
      liveSession.clipboardCount += 1;
    }
    guacdSocket.write(raw);
  });

  guacdSocket.on('error', (err) => {
    if (ws.readyState === WebSocket.OPEN) {
      ws.send(
        encodeGuac(
          'error',
          `Cannot reach guacd at ${GUACD_HOST}:${GUACD_PORT} (${err.message}).`,
          '519',
        ),
      );
    }
    cleanup();
  });

  guacdSocket.on('close', cleanup);
  ws.on('close', cleanup);
  ws.on('error', cleanup);
});

function sendJson(ws: WebSocket, payload: Record<string, unknown>): void {
  if (ws.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify(payload));
  }
}

wss.on('connection', (ws) => {
  let boundSession: LiveSession | null = null;
  const authTimer = setTimeout(() => {
    if (!boundSession) {
      sendJson(ws, { type: 'error', message: 'Authentication timeout.' });
      ws.close(4001, 'Auth timeout');
    }
  }, 6000);

  ws.on('message', async (raw) => {
    let msg: Record<string, unknown>;
    try {
      msg = JSON.parse(raw.toString('utf8')) as Record<string, unknown>;
    } catch {
      sendJson(ws, { type: 'error', message: 'Invalid frame payload.' });
      return;
    }

    const type = typeof msg.type === 'string' ? msg.type : '';

    // First message must authenticate using Bearer token (never sent in URL)
    if (!boundSession) {
      if (type !== 'auth') {
        sendJson(ws, { type: 'error', message: 'Authenticate session first.' });
        ws.close(4001, 'Unauthenticated');
        return;
      }
      const token = typeof msg.token === 'string' ? msg.token : '';
      const serverId = typeof msg.serverId === 'string' ? msg.serverId : '';
      const payload = verifyToken(token);
      if (!payload) {
        sendJson(ws, { type: 'error', message: 'Invalid or expired gateway token.' });
        ws.close(4003, 'Unauthorized');
        return;
      }
      const srv = store.servers.find((s) => s.id === serverId);
      if (!srv) {
        sendJson(ws, { type: 'error', message: 'Target server profile not found.' });
        ws.close(4004, 'Not found');
        return;
      }
      if (!canAccessServer(payload, srv.id)) {
        sendJson(ws, { type: 'error', message: 'You do not have access to this server.' });
        ws.close(4003, 'Forbidden');
        return;
      }

      clearTimeout(authTimer);
      const sessionId = `rdp-${crypto.randomUUID().slice(0, 8)}`;
      const now = new Date().toISOString();
      boundSession = {
        id: sessionId,
        ownerId: payload.uid,
        ownerUsername: payload.username,
        serverId: srv.id,
        serverName: srv.name,
        hostname: srv.hostname,
        port: srv.port,
        username: srv.username || payload.username,
        domain: srv.domain || payload.domain,
        osProfile: srv.osProfile,
        startedAt: now,
        lastActivityAt: now,
        width: Number(msg.width) || srv.defaultWidth,
        height: Number(msg.height) || srv.defaultHeight,
        clipboardCount: 0,
        inputEventsCount: 0,
        transportMode: 'WebSocket Broker Channel',
        clipboardBuffer: '',
        ws,
      };
      activeSessions.set(sessionId, boundSession);
      srv.lastConnectedAt = now;
      saveStore(store);
      addAudit(
        payload.username,
        'session',
        'Opened WebSocket RDP session',
        `${srv.name} (${srv.hostname}:${srv.port})`,
        'success',
      );

      sendJson(ws, {
        type: 'ready',
        session: serializeSession(boundSession),
        gateway: {
          enforceNla: store.gateway.enforceNla,
          minTlsVersion: store.gateway.minTlsVersion,
          allowClipboard: store.gateway.allowClipboardRedirection && srv.clipboardEnabled,
          allowAudio: store.gateway.allowAudioRedirection && srv.audioEnabled,
          allowDrives: store.gateway.allowDriveRedirection && srv.driveEnabled,
        },
        lastProbe: srv.lastProbe,
      });

      // Run a live TCP reachability check for the connected host
      probeTcpHost(srv.hostname, srv.port).then((probe) => {
        if (!boundSession) return;
        srv.lastProbe = probe;
        saveStore(store);
        sendJson(ws, { type: 'probe:result', probe });
      });
      return;
    }

    boundSession.lastActivityAt = new Date().toISOString();

    if (type === 'ping') {
      sendJson(ws, { type: 'pong', ts: Date.now(), sentTs: msg.ts });
      return;
    }

    if (type === 'display:resize') {
      const w = Math.min(3840, Math.max(640, Number(msg.width) || boundSession.width));
      const h = Math.min(2160, Math.max(480, Number(msg.height) || boundSession.height));
      boundSession.width = w;
      boundSession.height = h;
      sendJson(ws, { type: 'display:ack', width: w, height: h });
      return;
    }

    if (type === 'input:event') {
      boundSession.inputEventsCount += 1;
      const action = cleanSingleLine(msg.action, 40);
      if (action === 'ctrl-alt-del') {
        addAudit(boundSession.username, 'session', 'Sent Ctrl+Alt+Del SAS', boundSession.serverName, 'success');
      }
      sendJson(ws, { type: 'input:ack', count: boundSession.inputEventsCount, action });
      return;
    }

    if (type === 'clipboard:push') {
      const srv = store.servers.find((s) => s.id === boundSession!.serverId);
      if (!store.gateway.allowClipboardRedirection || !srv?.clipboardEnabled) {
        sendJson(ws, { type: 'clipboard:blocked', message: 'Clipboard redirection is disabled by security policy.' });
        return;
      }
      const text = typeof msg.text === 'string' ? msg.text.slice(0, 32_768) : '';
      boundSession.clipboardBuffer = text;
      boundSession.clipboardCount += 1;
      sendJson(ws, {
        type: 'clipboard:synced',
        length: text.length,
        count: boundSession.clipboardCount,
        preview: text.slice(0, 120),
        syncedAt: new Date().toISOString(),
      });
      return;
    }

    if (type === 'clipboard:pull') {
      sendJson(ws, {
        type: 'clipboard:data',
        text: boundSession.clipboardBuffer,
      });
      return;
    }

    // Safe diagnostic console commands (NO shell execution)
    if (type === 'command:exec') {
      const rawCmd = cleanSingleLine(msg.command, 160);
      const cmd = rawCmd.toLowerCase();
      const srv = store.servers.find((s) => s.id === boundSession!.serverId);

      if (cmd === 'help' || cmd === '') {
        sendJson(ws, {
          type: 'command:output',
          lines: [
            'Gateway diagnostic commands:',
            '  help        Show available commands',
            '  whoami      Display authenticated session identity',
            '  session     Show active WebSocket broker session details',
            '  server      Display target RDP host configuration',
            '  probe       Run live TCP reachability check to target host',
            '  policy      Show enforced gateway TLS/NLA & redirection policy',
            '  date        Show gateway UTC timestamp',
            '  clear       Clear console output',
          ],
        });
        return;
      }
      if (cmd === 'clear') {
        sendJson(ws, { type: 'command:clear' });
        return;
      }
      if (cmd === 'whoami') {
        const identity = boundSession.domain
          ? `${boundSession.domain}\\${boundSession.username}`
          : boundSession.username;
        sendJson(ws, { type: 'command:output', lines: [identity] });
        return;
      }
      if (cmd === 'date') {
        sendJson(ws, { type: 'command:output', lines: [new Date().toUTCString()] });
        return;
      }
      if (cmd === 'session') {
        sendJson(ws, {
          type: 'command:output',
          lines: [
            `Session ID:     ${boundSession.id}`,
            `Transport:      ${boundSession.transportMode}`,
            `Display:        ${boundSession.width}x${boundSession.height}`,
            `Started:        ${boundSession.startedAt}`,
            `Input Events:   ${boundSession.inputEventsCount}`,
            `Clipboard Sync: ${boundSession.clipboardCount}`,
          ],
        });
        return;
      }
      if (cmd === 'server' && srv) {
        sendJson(ws, {
          type: 'command:output',
          lines: [
            `Name:           ${srv.name}`,
            `Target:         ${srv.hostname}:${srv.port}`,
            `OS Profile:     ${srv.osProfile}`,
            `Security:       ${srv.securityLevel}`,
            `Color Depth:    ${srv.colorDepth}-bit`,
            `Gateway Route:  ${srv.useGateway ? `${store.gateway.gatewayHostname}:${store.gateway.gatewayPort}` : 'Direct'}`,
          ],
        });
        return;
      }
      if (cmd === 'policy') {
        sendJson(ws, {
          type: 'command:output',
          lines: [
            `Enforce NLA:    ${store.gateway.enforceNla ? 'Enabled' : 'Disabled'}`,
            `Minimum TLS:    TLS ${store.gateway.minTlsVersion}`,
            `Clipboard:      ${store.gateway.allowClipboardRedirection && srv?.clipboardEnabled ? 'Allowed' : 'Blocked'}`,
            `Audio:          ${store.gateway.allowAudioRedirection && srv?.audioEnabled ? 'Allowed' : 'Blocked'}`,
            `Drives:         ${store.gateway.allowDriveRedirection && srv?.driveEnabled ? 'Allowed' : 'Blocked'}`,
            `Idle Warning:   ${store.gateway.idleWarningMinutes} min`,
            `Localhost:      ${isLocalhostAllowed() ? 'Allowed' : 'Blocked'}`,
            `Private Probes: ${isPrivateLanAllowed() ? 'Allowed' : 'Blocked'}`,
          ],
        });
        return;
      }
      if (cmd === 'probe' && srv) {
        sendJson(ws, {
          type: 'command:output',
          lines: [`Checking TCP reachability to ${srv.hostname}:${srv.port}...`],
        });
        const probe = await probeTcpHost(srv.hostname, srv.port);
        srv.lastProbe = probe;
        saveStore(store);
        sendJson(ws, { type: 'probe:result', probe });
        sendJson(ws, {
          type: 'command:output',
          lines: [
            `Status:         ${probe.status}`,
            `Resolved IP:    ${probe.resolvedIp || 'n/a'}`,
            `Latency:        ${probe.latencyMs !== null ? `${probe.latencyMs} ms` : 'n/a'}`,
            `Detail:         ${probe.message}`,
          ],
        });
        return;
      }
      sendJson(ws, {
        type: 'command:output',
        lines: [`Unknown command '${rawCmd}'. Type 'help' for gateway diagnostics.`],
      });
    }
  });

  ws.on('close', () => {
    clearTimeout(authTimer);
    if (boundSession) {
      activeSessions.delete(boundSession.id);
      addAudit(
        boundSession.username,
        'session',
        'Closed WebSocket RDP session',
        `${boundSession.serverName} (${boundSession.id})`,
        'success',
      );
      boundSession = null;
    }
  });

  ws.on('error', () => {
    clearTimeout(authTimer);
    if (boundSession) {
      activeSessions.delete(boundSession.id);
      boundSession = null;
    }
  });
});

// ── Vite Dev Middleware or Static Production Build ───────────────────────────

async function start(): Promise<void> {
  if (!IS_PROD) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('/{*splat}', (_req, res) => {
      res.sendFile(path.resolve(distDir, 'index.html'));
    });
  }

  httpServer.listen(PORT, '0.0.0.0', () => {
    console.log(`Gateway server listening on http://localhost:${PORT}`);
    console.log(
      `Gateway egress policy: localhost=${isLocalhostAllowed()}, privateLan=${isPrivateLanAllowed()}`,
    );
  });
}

start().catch((err) => {
  console.error('Failed to start gateway server:', err);
  process.exit(1);
});
