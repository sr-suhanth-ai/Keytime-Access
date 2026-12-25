import type {
  ActiveSession,
  AuditEntry,
  AuthSecurityConfig,
  AuthSecurityUpdatePayload,
  AuthStatus,
  AuthUser,
  BrandingConfig,
  CreateUserPayload,
  GatewaySettings,
  GuacTicketRequest,
  LoginResult,
  ProbeResult,
  RemoteServer,
  ServerSavePayload,
  UpdateUserPayload,
  UserAccount,
} from '../types';

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function request<T>(
  path: string,
  options: RequestInit = {},
  token?: string | null,
): Promise<T> {
  const headers = new Headers(options.headers || {});
  if (options.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  if (token) {
    headers.set('Authorization', `Bearer ${token}`);
  }

  const res = await fetch(path, { ...options, headers });
  const contentType = res.headers.get('content-type') || '';
  const data = contentType.includes('application/json') ? await res.json() : null;

  // A static-only host answers /api/* with index.html and status 200.
  if (res.ok && data === null) {
    throw new ApiError(res.status, 'The gateway API is not running at this address.');
  }
  if (!res.ok) {
    const message =
      data && typeof data.error === 'string'
        ? data.error
        : `Request failed (${res.status})`;
    throw new ApiError(res.status, message);
  }
  return data as T;
}

export const api = {
  getBranding: () => request<BrandingConfig>('/api/branding'),
  getAuthStatus: () => request<AuthStatus>('/api/auth/status'),
  setupAdmin: (payload: {
    username: string;
    domain: string;
    password: string;
    hostingDomain?: string;
  }) =>
    request<{ token: string; user: AuthUser; hostingDomain?: string; hostingOrigin?: string }>(
      '/api/auth/setup',
      {
        method: 'POST',
        body: JSON.stringify(payload),
      },
    ),
  login: (payload: { username: string; domain: string; password: string }) =>
    request<LoginResult>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  getSsoUrl: () =>
    request<{ url: string }>('/api/auth/sso/url', {
      credentials: 'include',
    }),
  completeSsoSession: () =>
    request<LoginResult>('/api/auth/sso/session', {
      method: 'POST',
      credentials: 'include',
    }),
  startDuo: (challengeToken: string) =>
    request<{ url: string }>('/api/auth/duo/start', {
      method: 'POST',
      credentials: 'include',
      body: JSON.stringify({ challengeToken }),
    }),
  completeDuo: () =>
    request<{ token: string; user: AuthUser }>('/api/auth/duo/session', {
      method: 'POST',
      credentials: 'include',
    }),
  verify2fa: (payload: { challengeToken: string; code: string }) =>
    request<{ token: string; user: AuthUser }>('/api/auth/2fa/verify', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  get2faPopupUrl: (challengeToken: string) =>
    request<{ url: string }>('/api/auth/2fa/popup-url', {
      method: 'POST',
      credentials: 'include',
      body: JSON.stringify({ challengeToken }),
    }),
  complete2faPopup: (challengeToken: string) =>
    request<{ token: string; user: AuthUser }>('/api/auth/2fa/complete', {
      method: 'POST',
      credentials: 'include',
      body: JSON.stringify({ challengeToken }),
    }),
  logout: (token: string) =>
    request<{ ok: boolean }>('/api/auth/logout', { method: 'POST' }, token),
  me: (token: string) => request<AuthUser>('/api/auth/me', {}, token),
  changePassword: (token: string, payload: { currentPassword: string; newPassword: string }) =>
    request<{ ok: boolean; token: string }>(
      '/api/auth/change-password',
      { method: 'POST', body: JSON.stringify(payload) },
      token,
    ),

  getAuthSecurity: (token: string) =>
    request<AuthSecurityConfig>('/api/auth/security', {}, token),
  updateAuthSecurity: (token: string, payload: AuthSecurityUpdatePayload) =>
    request<AuthSecurityConfig>(
      '/api/auth/security',
      { method: 'PUT', body: JSON.stringify(payload) },
      token,
    ),
  testCustom2fa: (
    token: string,
    payload: { verifyUrl?: string; sharedSecret?: string; testCode?: string },
  ) =>
    request<{ ok: boolean; httpStatus: number; message: string }>(
      '/api/auth/security/test-2fa',
      { method: 'POST', body: JSON.stringify(payload) },
      token,
    ),
  testLdap: (
    token: string,
    payload: {
      url?: string;
      useStartTls?: boolean;
      tlsRejectUnauthorized?: boolean;
      bindDn?: string;
      bindPassword?: string;
      baseDn?: string;
    },
  ) =>
    request<{ ok: boolean; latencyMs: number; message: string }>(
      '/api/auth/security/test-ldap',
      { method: 'POST', body: JSON.stringify(payload) },
      token,
    ),
  resetAllData: (token: string) =>
    request<{ ok: boolean; needsSetup: boolean }>(
      '/api/gateway/reset-all',
      { method: 'POST' },
      token,
    ),

  getDomains: (token: string) => request<{ domains: string[] }>('/api/domains', {}, token),
  updateDomains: (token: string, domains: string[]) =>
    request<{ domains: string[] }>(
      '/api/domains',
      { method: 'PUT', body: JSON.stringify({ domains }) },
      token,
    ),

  getUsers: (token: string) => request<UserAccount[]>('/api/users', {}, token),
  createUser: (token: string, payload: CreateUserPayload) =>
    request<UserAccount>(
      '/api/users',
      { method: 'POST', body: JSON.stringify(payload) },
      token,
    ),
  updateUser: (token: string, id: string, payload: UpdateUserPayload) =>
    request<UserAccount>(
      `/api/users/${encodeURIComponent(id)}`,
      { method: 'PUT', body: JSON.stringify(payload) },
      token,
    ),
  resetUserPassword: (
    token: string,
    id: string,
    payload: { password: string; mustChangePassword?: boolean },
  ) =>
    request<UserAccount>(
      `/api/users/${encodeURIComponent(id)}/reset-password`,
      { method: 'POST', body: JSON.stringify(payload) },
      token,
    ),
  deleteUser: (token: string, id: string) =>
    request<{ ok: boolean }>(`/api/users/${encodeURIComponent(id)}`, { method: 'DELETE' }, token),

  updateBranding: (token: string, branding: Partial<BrandingConfig>) =>
    request<BrandingConfig>(
      '/api/branding',
      { method: 'PUT', body: JSON.stringify(branding) },
      token,
    ),
  resetBranding: (token: string) =>
    request<BrandingConfig>('/api/branding/reset', { method: 'POST' }, token),

  getGateway: (token: string) =>
    request<GatewaySettings & { allowPrivateTargets: boolean }>('/api/gateway', {}, token),
  updateGateway: (token: string, settings: Partial<GatewaySettings>) =>
    request<GatewaySettings & { allowPrivateTargets: boolean }>(
      '/api/gateway',
      { method: 'PUT', body: JSON.stringify(settings) },
      token,
    ),

  getServers: (token: string) => request<RemoteServer[]>('/api/servers', {}, token),
  createServer: (token: string, server: ServerSavePayload) =>
    request<RemoteServer>(
      '/api/servers',
      { method: 'POST', body: JSON.stringify(server) },
      token,
    ),
  updateServer: (token: string, id: string, server: ServerSavePayload) =>
    request<RemoteServer>(
      `/api/servers/${encodeURIComponent(id)}`,
      { method: 'PUT', body: JSON.stringify(server) },
      token,
    ),
  updateServerCredentials: (
    token: string,
    id: string,
    payload: { username?: string; domain?: string; password?: string; clearPassword?: boolean },
  ) =>
    request<RemoteServer>(
      `/api/servers/${encodeURIComponent(id)}/credentials`,
      { method: 'PUT', body: JSON.stringify(payload) },
      token,
    ),
  clearServerCredentials: (token: string, id: string) =>
    request<RemoteServer>(
      `/api/servers/${encodeURIComponent(id)}/credentials`,
      { method: 'DELETE' },
      token,
    ),
  deleteServer: (token: string, id: string) =>
    request<{ ok: boolean }>(`/api/servers/${encodeURIComponent(id)}`, { method: 'DELETE' }, token),
  probeServer: (token: string, id: string) =>
    request<ProbeResult>(`/api/servers/${encodeURIComponent(id)}/probe`, { method: 'POST' }, token),
  probeHost: (token: string, hostname: string, port: number) =>
    request<ProbeResult>(
      '/api/probe',
      { method: 'POST', body: JSON.stringify({ hostname, port }) },
      token,
    ),

  getSessions: (token: string) => request<ActiveSession[]>('/api/sessions', {}, token),
  terminateSession: (token: string, id: string) =>
    request<{ ok: boolean }>(`/api/sessions/${encodeURIComponent(id)}`, { method: 'DELETE' }, token),

  getAudit: (token: string) => request<AuditEntry[]>('/api/audit', {}, token),

  createGuacTicket: (token: string, payload: GuacTicketRequest) =>
    request<{ ticket: string; server?: RemoteServer }>(
      '/api/guac/ticket',
      { method: 'POST', body: JSON.stringify(payload) },
      token,
    ),

  createRdpTicket: (
    token: string,
    serverId: string,
    options?: {
      useSavedCredentials?: boolean;
      saveCredentials?: boolean;
      username?: string;
      domain?: string;
      password?: string;
    },
  ) =>
    request<{
      ticket: string;
      destination: string;
      savedCredential?: { username: string; domain: string; password: string };
      server?: RemoteServer;
    }>(
      '/api/rdp/ticket',
      { method: 'POST', body: JSON.stringify({ serverId, ...(options || {}) }) },
      token,
    ),

  createSshTicket: (
    token: string,
    payload: {
      serverId: string;
      port: number;
      username: string;
      domain?: string;
      password?: string;
      cols?: number;
      rows?: number;
      useSavedCredentials?: boolean;
      saveCredentials?: boolean;
    },
  ) =>
    request<{ ticket: string; server?: RemoteServer }>(
      '/api/ssh/ticket',
      { method: 'POST', body: JSON.stringify(payload) },
      token,
    ),

  downloadRdpFile: async (token: string, serverId: string, serverName: string) => {
    const res = await fetch(`/api/servers/${encodeURIComponent(serverId)}/rdp-file`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    if (!res.ok) {
      let msg = 'Could not generate .rdp launcher file.';
      try {
        const data = await res.json();
        if (typeof data?.error === 'string') msg = data.error;
      } catch {
        // fallback message
      }
      throw new ApiError(res.status, msg);
    }
    const blob = await res.blob();
    const safeName =
      serverName.toLowerCase().replace(/[^a-z0-9-_]+/g, '-').replace(/^-+|-+$/g, '') ||
      'remote-desktop';
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `${safeName}.rdp`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  },
};
