export type LogoMarkId =
  | 'lattice'
  | 'shield'
  | 'cube'
  | 'layers'
  | 'terminal'
  | 'globe';

export type LoginLayoutStyle = 'left-split' | 'right-split' | 'centered';

export interface BrandingConfig {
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
  defaultDomain?: string;
  showSecurityNote: boolean;
}

export interface GatewaySettings {
  gatewayHostname: string;
  gatewayPort: number;
  enforceNla: boolean;
  minTlsVersion: '1.2' | '1.3';
  sessionTimeoutMinutes: number;
  allowClipboardRedirection: boolean;
  allowDriveRedirection: boolean;
  allowAudioRedirection: boolean;
  allowLocalhostTargets?: boolean;
  allowPrivateTargets?: boolean;
  idleWarningMinutes: number;
  nativeRelayHint: string;
}

export type ServerOsProfile = 'windows-server' | 'windows-desktop' | 'linux-desktop';
export type ServerGroup = 'Workstations' | 'Production' | 'Apps' | 'Custom';
export type SecurityLevel = 'nla-required' | 'tls-encrypted' | 'negotiate';

export interface RemoteServer {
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
  hasSavedPassword?: boolean;
  passwordUpdatedAt?: string | null;
}

export interface ServerSavePayload extends Partial<RemoteServer> {
  savedPassword?: string;
  clearSavedPassword?: boolean;
}

export interface ProbeResult {
  reachable: boolean;
  status: 'reachable' | 'unreachable' | 'timeout' | 'policy-blocked' | 'dns-error';
  latencyMs: number | null;
  resolvedIp: string | null;
  message: string;
  checkedAt: string;
}

export interface ActiveSession {
  id: string;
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
  ownerId?: string;
  ownerUsername?: string;
}

export interface AuditEntry {
  id: string;
  timestamp: string;
  actor: string;
  category: 'auth' | 'server' | 'session' | 'branding' | 'gateway' | 'probe';
  action: string;
  target: string;
  outcome: 'success' | 'warning' | 'failure';
}

export type UserRole = 'admin' | 'user';
export type UserStatus = 'active' | 'disabled';

export type AuthSource = 'env' | 'local' | 'sso' | 'ldap';

export interface AuthUser {
  id?: string;
  username: string;
  displayName?: string;
  domain: string;
  role: UserRole;
  authSource: AuthSource;
  allowedServerIds?: string[];
  mustChangePassword?: boolean;
}

export interface UserAccount {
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
  authSource?: AuthSource;
}

export interface CreateUserPayload {
  username: string;
  displayName: string;
  domain: string;
  allowedDomains?: string[];
  password: string;
  role: UserRole;
  allowedServerIds: string[];
  mustChangePassword?: boolean;
}

export interface UpdateUserPayload {
  displayName?: string;
  domain?: string;
  allowedDomains?: string[];
  role?: UserRole;
  status?: UserStatus;
  allowedServerIds?: string[];
  mustChangePassword?: boolean;
}

export type CustomTwoFactorMode = 'webhook' | 'popup';
export type CustomTwoFactorScope = 'all' | 'users' | 'admins';

export interface SsoPublicInfo {
  enabled: boolean;
  buttonLabel: string;
  providerName: string;
}

export interface LdapPublicInfo {
  enabled: boolean;
  domains: string[];
}

export interface AuthStatus {
  needsSetup: boolean;
  envManaged: boolean;
  allowLocalhostTargets?: boolean;
  allowPrivateTargets: boolean;
  guacdEnabled: boolean;
  guacdHost: string;
  hostingDomain?: string;
  hostingOrigin?: string;
  loginDomains: string[];
  sso: SsoPublicInfo | null;
  ldap: LdapPublicInfo | null;
  custom2faEnabled?: boolean;
}

export interface SsoAdminConfig {
  enabled: boolean;
  providerName: string;
  buttonLabel: string;
  authorizeUrl: string;
  tokenUrl: string;
  userInfoUrl: string;
  clientId: string;
  hasClientSecret: boolean;
  envClientSecretActive: boolean;
  allowPkcePublicClient: boolean;
  scope: string;
  usernameClaim: string;
  autoCreateUsers: boolean;
  defaultRole: UserRole;
  callbackUrl: string;
  updatedAt: string | null;
}

export interface CustomTwoFactorAdminConfig {
  enabled: boolean;
  mode: CustomTwoFactorMode;
  applyTo: CustomTwoFactorScope;
  label: string;
  verifyUrl: string;
  portalUrl: string;
  hasSharedSecret: boolean;
  callbackUrl: string;
  envDisabled: boolean;
  updatedAt: string | null;
}

export interface LdapAdminConfig {
  enabled: boolean;
  url: string;
  useStartTls: boolean;
  tlsRejectUnauthorized: boolean;
  bindDn: string;
  hasBindPassword: boolean;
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

export interface AuthSecurityConfig {
  hostingDomain: string;
  hostingOrigin: string;
  sso: SsoAdminConfig;
  ldap: LdapAdminConfig;
  twoFactor: CustomTwoFactorAdminConfig;
  duo: DuoAdminConfig;
}

export interface DuoAdminConfig {
  enabled: boolean;
  clientId: string;
  apiHost: string;
  applyTo: CustomTwoFactorScope;
  hasClientSecret: boolean;
  redirectUrl: string;
}

export interface AuthSecurityUpdatePayload {
  hostingDomain?: string;
  sso?: Partial<Omit<SsoAdminConfig, 'hasClientSecret' | 'envClientSecretActive' | 'callbackUrl' | 'updatedAt'>> & {
    clientSecret?: string;
    clearClientSecret?: boolean;
  };
  ldap?: Partial<Omit<LdapAdminConfig, 'hasBindPassword' | 'updatedAt'>> & {
    bindPassword?: string;
    clearBindPassword?: boolean;
  };
  twoFactor?: Partial<Omit<CustomTwoFactorAdminConfig, 'hasSharedSecret' | 'callbackUrl' | 'envDisabled' | 'updatedAt'>> & {
    sharedSecret?: string;
    clearSharedSecret?: boolean;
  };
  duo?: Partial<Omit<DuoAdminConfig, 'hasClientSecret' | 'redirectUrl'>> & { clientSecret?: string };
}

export interface MfaChallengeInfo {
  mfaRequired: true;
  challengeToken: string;
  mode: CustomTwoFactorMode | 'duo';
  label: string;
  portalUrl: string | null;
  username: string;
}

export type LoginResult =
  | { token: string; user: AuthUser }
  | MfaChallengeInfo;

export interface GuacTicketRequest {
  serverId: string;
  username: string;
  domain: string;
  password: string;
  width: number;
  height: number;
  ignoreCert: boolean;
  useSavedCredentials?: boolean;
  saveCredentials?: boolean;
}
