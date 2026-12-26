import { useEffect, useState, type FormEvent } from 'react';
import {
  Check,
  Copy,
  Eye,
  EyeOff,
  FlaskConical,
  FolderKey,
  Globe,
  KeyRound,
  Plus,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  Trash2,
} from 'lucide-react';
import type {
  AuthSecurityConfig,
  CustomTwoFactorMode,
  CustomTwoFactorScope,
  UserRole,
} from '../types';
import { api, ApiError } from '../lib/api';

interface AuthSecurityViewProps {
  token: string;
  accentColor: string;
  loginDomains?: string[];
  onUpdated: () => Promise<void> | void;
  onResetAll?: () => Promise<void> | void;
  onNotify: (notice: { type: 'ok' | 'err'; text: string }) => void;
  onAuthError: (err: unknown) => boolean;
}

function previewOriginFromDomain(raw: string, fallbackOrigin: string): string {
  const trimmed = raw.trim().replace(/\/+$/, '');
  if (!trimmed) return fallbackOrigin;
  let candidate = trimmed;
  if (!/^https?:\/\//i.test(candidate)) {
    const lowerHost = candidate.split('/')[0].split(':')[0].toLowerCase();
    candidate = `${lowerHost === 'localhost' || lowerHost === '127.0.0.1' ? 'http://' : 'https://'}${candidate}`;
  }
  try {
    return new URL(candidate).origin;
  } catch {
    return fallbackOrigin;
  }
}

export function AuthSecurityView({
  token,
  accentColor,
  loginDomains = [],
  onUpdated,
  onResetAll,
  onNotify,
  onAuthError,
}: AuthSecurityViewProps) {
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [testing2fa, setTesting2fa] = useState(false);
  const [testingLdap, setTestingLdap] = useState(false);
  const [erasingAll, setErasingAll] = useState(false);
  const [eraseConfirmText, setEraseConfirmText] = useState('');
  const [config, setConfig] = useState<AuthSecurityConfig | null>(null);
  const [copiedField, setCopiedField] = useState<string | null>(null);
  const [hostingDomain, setHostingDomain] = useState('');

  // SSO state
  const [ssoEnabled, setSsoEnabled] = useState(false);
  const [providerName, setProviderName] = useState('Corporate SSO');
  const [buttonLabel, setButtonLabel] = useState('Sign in with SSO');
  const [authorizeUrl, setAuthorizeUrl] = useState('');
  const [tokenUrl, setTokenUrl] = useState('');
  const [userInfoUrl, setUserInfoUrl] = useState('');
  const [clientId, setClientId] = useState('');
  const [clientSecret, setClientSecret] = useState('');
  const [clearClientSecret, setClearClientSecret] = useState(false);
  const [showClientSecret, setShowClientSecret] = useState(false);
  const [allowPkcePublicClient, setAllowPkcePublicClient] = useState(false);
  const [scope, setScope] = useState('openid profile email');
  const [usernameClaim, setUsernameClaim] = useState('preferred_username');
  const [autoCreateUsers, setAutoCreateUsers] = useState(false);
  const [defaultRole, setDefaultRole] = useState<UserRole>('user');

  // LDAP state
  const [ldapEnabled, setLdapEnabled] = useState(false);
  const [ldapUrl, setLdapUrl] = useState('');
  const [ldapStartTls, setLdapStartTls] = useState(false);
  const [ldapVerifyCert, setLdapVerifyCert] = useState(true);
  const [ldapBindDn, setLdapBindDn] = useState('');
  const [ldapBindPassword, setLdapBindPassword] = useState('');
  const [clearBindPassword, setClearBindPassword] = useState(false);
  const [showBindPassword, setShowBindPassword] = useState(false);
  const [ldapBaseDn, setLdapBaseDn] = useState('');
  const [ldapUserFilter, setLdapUserFilter] = useState(
    '(|(sAMAccountName={{username}})(uid={{username}})(userPrincipalName={{username}}))',
  );
  const [ldapDirectPattern, setLdapDirectPattern] = useState('{{username}}@{{domain}}');
  const [ldapDisplayAttr, setLdapDisplayAttr] = useState('displayName');
  const [ldapDomains, setLdapDomains] = useState<string[]>([]);
  const [newLdapDomain, setNewLdapDomain] = useState('');
  const [ldapAutoCreate, setLdapAutoCreate] = useState(true);
  const [ldapDefaultRole, setLdapDefaultRole] = useState<UserRole>('user');
  const [ldapDefaultAllServers, setLdapDefaultAllServers] = useState(true);
  const [ldapTestResult, setLdapTestResult] = useState<{
    ok: boolean;
    latencyMs: number;
    message: string;
  } | null>(null);

  const [duo, setDuo] = useState({
    enabled: false,
    clientId: '',
    clientSecret: '',
    apiHost: '',
    applyTo: 'all' as CustomTwoFactorScope,
  });

  // Custom 2FA state
  const [tfEnabled, setTfEnabled] = useState(false);
  const [tfMode, setTfMode] = useState<CustomTwoFactorMode>('webhook');
  const [tfApplyTo, setTfApplyTo] = useState<CustomTwoFactorScope>('all');
  const [tfLabel, setTfLabel] = useState('Two-factor verification');
  const [tfVerifyUrl, setTfVerifyUrl] = useState('');
  const [tfPortalUrl, setTfPortalUrl] = useState('');
  const [tfSharedSecret, setTfSharedSecret] = useState('');
  const [clearSharedSecret, setClearSharedSecret] = useState(false);
  const [showSharedSecret, setShowSharedSecret] = useState(false);
  const [testCode, setTestCode] = useState('123456');
  const [testResult, setTestResult] = useState<{
    ok: boolean;
    httpStatus: number;
    message: string;
  } | null>(null);

  function applyServerConfig(data: AuthSecurityConfig) {
    setConfig(data);
    setHostingDomain(data.hostingDomain || '');
    setSsoEnabled(data.sso.enabled);
    setProviderName(data.sso.providerName);
    setButtonLabel(data.sso.buttonLabel);
    setAuthorizeUrl(data.sso.authorizeUrl);
    setTokenUrl(data.sso.tokenUrl);
    setUserInfoUrl(data.sso.userInfoUrl);
    setClientId(data.sso.clientId);
    setClientSecret('');
    setClearClientSecret(false);
    setAllowPkcePublicClient(data.sso.allowPkcePublicClient);
    setScope(data.sso.scope);
    setUsernameClaim(data.sso.usernameClaim);
    setAutoCreateUsers(data.sso.autoCreateUsers);
    setDefaultRole(data.sso.defaultRole);

    if (data.ldap) {
      setLdapEnabled(data.ldap.enabled);
      setLdapUrl(data.ldap.url);
      setLdapStartTls(data.ldap.useStartTls);
      setLdapVerifyCert(data.ldap.tlsRejectUnauthorized);
      setLdapBindDn(data.ldap.bindDn);
      setLdapBindPassword('');
      setClearBindPassword(false);
      setLdapBaseDn(data.ldap.baseDn);
      setLdapUserFilter(data.ldap.userFilter);
      setLdapDirectPattern(data.ldap.directBindPattern);
      setLdapDisplayAttr(data.ldap.displayNameAttr);
      setLdapDomains(data.ldap.domains);
      setLdapAutoCreate(data.ldap.autoCreateUsers);
      setLdapDefaultRole(data.ldap.defaultRole);
      setLdapDefaultAllServers(data.ldap.defaultAllServers);
    }

    const { enabled, clientId: duoClientId, apiHost, applyTo } = data.duo;
    setDuo({ enabled, clientId: duoClientId, clientSecret: '', apiHost, applyTo });

    setTfEnabled(data.twoFactor.enabled);
    setTfMode(data.twoFactor.mode);
    setTfApplyTo(data.twoFactor.applyTo);
    setTfLabel(data.twoFactor.label);
    setTfVerifyUrl(data.twoFactor.verifyUrl);
    setTfPortalUrl(data.twoFactor.portalUrl);
    setTfSharedSecret('');
    setClearSharedSecret(false);
  }

  async function loadConfig() {
    setLoading(true);
    try {
      const data = await api.getAuthSecurity(token);
      applyServerConfig(data);
    } catch (err) {
      if (!onAuthError(err)) {
        onNotify({
          type: 'err',
          text: err instanceof Error ? err.message : 'Unable to load SSO & 2FA settings.',
        });
      }
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void loadConfig();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [token]);

  async function copyText(id: string, value: string) {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedField(id);
      setTimeout(() => setCopiedField((cur) => (cur === id ? null : cur)), 1800);
    } catch {
      onNotify({ type: 'err', text: 'Clipboard access was blocked by the browser.' });
    }
  }

  function generateSharedSecret() {
    const bytes = new Uint8Array(24);
    crypto.getRandomValues(bytes);
    const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
    setTfSharedSecret(hex);
    setClearSharedSecret(false);
    setShowSharedSecret(true);
  }

  function toggleLdapDomain(item: string) {
    setLdapDomains((prev) =>
      prev.some((d) => d.toLowerCase() === item.toLowerCase())
        ? prev.filter((d) => d.toLowerCase() !== item.toLowerCase())
        : [...prev, item],
    );
  }

  function handleAddLdapDomain() {
    const trimmed = newLdapDomain.trim().replace(/^LDAP:/i, '').trim();
    if (!/^[a-zA-Z0-9._-]{1,64}$/.test(trimmed)) {
      onNotify({
        type: 'err',
        text: 'Domain must be 1–64 characters using letters, numbers, dots, underscores, or hyphens.',
      });
      return;
    }
    if (!ldapDomains.some((d) => d.toLowerCase() === trimmed.toLowerCase())) {
      setLdapDomains((prev) => [...prev, trimmed]);
    }
    setNewLdapDomain('');
  }

  async function handleSave(e: FormEvent) {
    e.preventDefault();
    setSaving(true);
    try {
      const updated = await api.updateAuthSecurity(token, {
        hostingDomain: hostingDomain.trim(),
        sso: {
          enabled: ssoEnabled,
          providerName: providerName.trim(),
          buttonLabel: buttonLabel.trim(),
          authorizeUrl: authorizeUrl.trim(),
          tokenUrl: tokenUrl.trim(),
          userInfoUrl: userInfoUrl.trim(),
          clientId: clientId.trim(),
          allowPkcePublicClient,
          scope: scope.trim(),
          usernameClaim: usernameClaim.trim(),
          autoCreateUsers,
          defaultRole,
          ...(clientSecret.trim() ? { clientSecret: clientSecret.trim() } : {}),
          ...(clearClientSecret ? { clearClientSecret: true } : {}),
        },
        ldap: {
          enabled: ldapEnabled,
          url: ldapUrl.trim(),
          useStartTls: ldapStartTls,
          tlsRejectUnauthorized: ldapVerifyCert,
          bindDn: ldapBindDn.trim(),
          baseDn: ldapBaseDn.trim(),
          userFilter: ldapUserFilter.trim(),
          directBindPattern: ldapDirectPattern.trim(),
          displayNameAttr: ldapDisplayAttr.trim(),
          domains: ldapDomains,
          autoCreateUsers: ldapAutoCreate,
          defaultRole: ldapDefaultRole,
          defaultAllServers: ldapDefaultAllServers,
          ...(ldapBindPassword ? { bindPassword: ldapBindPassword } : {}),
          ...(clearBindPassword ? { clearBindPassword: true } : {}),
        },
        duo,
        twoFactor: {
          enabled: tfEnabled,
          mode: tfMode,
          applyTo: tfApplyTo,
          label: tfLabel.trim(),
          verifyUrl: tfVerifyUrl.trim(),
          portalUrl: tfPortalUrl.trim(),
          ...(tfSharedSecret.trim() ? { sharedSecret: tfSharedSecret.trim() } : {}),
          ...(clearSharedSecret ? { clearSharedSecret: true } : {}),
        },
      });
      applyServerConfig(updated);
      await onUpdated();
      onNotify({ type: 'ok', text: 'SSO, LDAP, and custom 2FA settings saved.' });
    } catch (err) {
      if (!onAuthError(err)) {
        onNotify({
          type: 'err',
          text:
            err instanceof ApiError
              ? err.message
              : 'Failed to save authentication security settings.',
        });
      }
    } finally {
      setSaving(false);
    }
  }

  async function handleTestLdap() {
    setTestingLdap(true);
    setLdapTestResult(null);
    try {
      const res = await api.testLdap(token, {
        url: ldapUrl.trim(),
        useStartTls: ldapStartTls,
        tlsRejectUnauthorized: ldapVerifyCert,
        bindDn: ldapBindDn.trim(),
        bindPassword: ldapBindPassword || undefined,
        baseDn: ldapBaseDn.trim(),
      });
      setLdapTestResult(res);
    } catch (err) {
      if (!onAuthError(err)) {
        setLdapTestResult({
          ok: false,
          latencyMs: 0,
          message: err instanceof Error ? err.message : 'Unable to reach LDAP server.',
        });
      }
    } finally {
      setTestingLdap(false);
    }
  }

  async function handleTest2fa() {
    setTesting2fa(true);
    setTestResult(null);
    try {
      const res = await api.testCustom2fa(token, {
        verifyUrl: tfVerifyUrl.trim(),
        sharedSecret: tfSharedSecret.trim() || undefined,
        testCode: testCode.trim() || '123456',
      });
      setTestResult(res);
    } catch (err) {
      if (!onAuthError(err)) {
        setTestResult({
          ok: false,
          httpStatus: 0,
          message: err instanceof Error ? err.message : 'Unable to test 2FA URL.',
        });
      }
    } finally {
      setTesting2fa(false);
    }
  }

  async function handleEraseAllData() {
    if (eraseConfirmText.trim().toUpperCase() !== 'ERASE' || erasingAll) return;
    setErasingAll(true);
    try {
      await api.resetAllData(token);
      setEraseConfirmText('');
      if (onResetAll) {
        await onResetAll();
      }
    } catch (err) {
      if (!onAuthError(err)) {
        onNotify({
          type: 'err',
          text: err instanceof Error ? err.message : 'Failed to erase gateway data.',
        });
      }
    } finally {
      setErasingAll(false);
    }
  }

  if (loading && !config) {
    return (
      <div className="bg-white border border-slate-200 rounded-lg p-12 text-center text-sm text-slate-500">
        Loading authentication security settings...
      </div>
    );
  }

  const fallbackOrigin = window.location.origin;
  const effectiveOrigin = previewOriginFromDomain(
    hostingDomain,
    config?.hostingOrigin || fallbackOrigin,
  );
  const ssoCallbackUrl = `${effectiveOrigin}/auth/callback`;
  const mfaCallbackUrl = `${effectiveOrigin}/auth/2fa-callback`;
  const wsOrigin = effectiveOrigin.replace(/^http/i, 'ws');
  const combinedDomainPool = Array.from(new Set([...loginDomains, ...ldapDomains]));

  return (
    <form onSubmit={handleSave} className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
            SSO, LDAP &amp; Custom 2FA
          </h1>
          <p className="text-sm text-slate-600 mt-1">
            Configure your hosting domain, OAuth 2.0 / OIDC Single Sign-On, LDAP directory authentication, and URL-based two-factor verification.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={loadConfig}
            className="h-9 px-3.5 rounded-md text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap shrink-0"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            <span>Reload</span>
          </button>
          <button
            type="submit"
            disabled={saving}
            className="h-9 px-4 rounded-md text-xs font-semibold text-white inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-60 whitespace-nowrap shrink-0"
            style={{ backgroundColor: accentColor }}
          >
            <Check className="w-3.5 h-3.5" />
            <span>{saving ? 'Saving...' : 'Save settings'}</span>
          </button>
        </div>
      </div>

      {/* ── Hosting Domain & Generated URLs ── */}
      <section className="bg-white border border-slate-200 rounded-lg p-5 space-y-4">
        <div className="flex items-center gap-2">
          <Globe className="w-4 h-4 text-slate-700" />
          <h2 className="text-base font-semibold text-slate-900">Portal hosting domain</h2>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 items-start">
          <div>
            <label htmlFor="sec-hosting-domain" className="block text-xs font-medium text-slate-700 mb-1.5">
              Public domain or URL
            </label>
            <input
              id="sec-hosting-domain"
              type="text"
              value={hostingDomain}
              onChange={(e) => setHostingDomain(e.target.value)}
              placeholder="portal.example.com"
              className="w-full h-10 px-3 text-xs font-mono bg-white border border-slate-300 rounded-md focus:outline-none focus:border-slate-500"
            />
            <p className="text-[11px] text-slate-500 mt-1">
              Leave blank to use the current browser host automatically, or set your domain (for example, example.com).
            </p>
          </div>
          <div className="bg-slate-50 border border-slate-200 rounded-md p-3 space-y-1.5 text-xs">
            <div className="font-medium text-slate-700">Active portal endpoints</div>
            <div className="font-mono text-slate-800 truncate">Portal: {effectiveOrigin}</div>
            <div className="font-mono text-slate-800 truncate">SSO callback: {ssoCallbackUrl}</div>
            <div className="font-mono text-slate-800 truncate">2FA callback: {mfaCallbackUrl}</div>
            <div className="font-mono text-slate-600 truncate">RDP / SSH WS: {wsOrigin}/ws/ironrdp</div>
          </div>
        </div>
      </section>

      {/* ── Section 1: Single Sign-On (OAuth 2.0 / OIDC) ── */}
      <section className="bg-white border border-slate-200 rounded-lg divide-y divide-slate-200">
        <div className="p-5 flex flex-wrap items-center justify-between gap-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <KeyRound className="w-4 h-4 text-slate-700" />
              <h2 className="text-base font-semibold text-slate-900">
                Single Sign-On (OAuth 2.0 / OIDC)
              </h2>
            </div>
            <p className="text-xs text-slate-600">
              {ssoEnabled
                ? 'Enabled — the SSO sign-in button will appear on the portal login screen.'
                : 'Disabled — the SSO sign-in button remains hidden until configured and enabled.'}
            </p>
          </div>

          <label className="inline-flex items-center gap-2.5 cursor-pointer select-none">
            <input
              type="checkbox"
              checked={ssoEnabled}
              onChange={(e) => setSsoEnabled(e.target.checked)}
              className="sr-only peer"
            />
            <span className="relative w-10 h-5 bg-slate-300 rounded-full transition-colors peer-checked:bg-emerald-600 after:content-[''] after:absolute after:top-0.5 after:left-0.5 after:w-4 after:h-4 after:bg-white after:rounded-full after:transition-transform peer-checked:after:translate-x-5" />
            <span className="text-xs font-medium text-slate-800">
              {ssoEnabled ? 'Enabled' : 'Disabled'}
            </span>
          </label>
        </div>

        <div className="p-5 space-y-5">
          {/* Callback URL */}
          <div className="bg-slate-50 border border-slate-200 rounded-md p-3.5 flex flex-wrap items-center justify-between gap-3">
            <div className="min-w-0 flex-1">
              <div className="text-xs font-medium text-slate-700">
                Authorized Redirect / Callback URL
              </div>
              <div className="text-xs font-mono text-slate-900 truncate mt-1">
                {ssoCallbackUrl}
              </div>
            </div>
            <button
              type="button"
              onClick={() => copyText('sso-cb', ssoCallbackUrl)}
              className="h-8 px-3 rounded text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-100 inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap shrink-0"
            >
              {copiedField === 'sso-cb' ? (
                <>
                  <Check className="w-3.5 h-3.5 text-emerald-600" />
                  <span>Copied</span>
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5" />
                  <span>Copy URL</span>
                </>
              )}
            </button>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label htmlFor="sso-provider" className="block text-xs font-medium text-slate-700 mb-1.5">
                Identity provider name
              </label>
              <input
                id="sso-provider"
                type="text"
                value={providerName}
                onChange={(e) => setProviderName(e.target.value)}
                placeholder="Authentik, Keycloak, Entra ID, Okta"
                className="w-full h-10 px-3 text-sm bg-white border border-slate-300 rounded-md focus:outline-none focus:border-slate-500"
              />
            </div>

            <div>
              <label htmlFor="sso-btn-label" className="block text-xs font-medium text-slate-700 mb-1.5">
                Login button label
              </label>
              <input
                id="sso-btn-label"
                type="text"
                value={buttonLabel}
                onChange={(e) => setButtonLabel(e.target.value)}
                placeholder="Sign in with SSO"
                className="w-full h-10 px-3 text-sm bg-white border border-slate-300 rounded-md focus:outline-none focus:border-slate-500"
              />
            </div>

            <div className="md:col-span-2">
              <label htmlFor="sso-auth-url" className="block text-xs font-medium text-slate-700 mb-1.5">
                Authorization URL
              </label>
              <input
                id="sso-auth-url"
                type="url"
                value={authorizeUrl}
                onChange={(e) => setAuthorizeUrl(e.target.value)}
                placeholder="https://idp.example.com/application/o/authorize/"
                className="w-full h-10 px-3 text-xs font-mono bg-white border border-slate-300 rounded-md focus:outline-none focus:border-slate-500"
              />
            </div>

            <div>
              <label htmlFor="sso-token-url" className="block text-xs font-medium text-slate-700 mb-1.5">
                Token endpoint URL
              </label>
              <input
                id="sso-token-url"
                type="url"
                value={tokenUrl}
                onChange={(e) => setTokenUrl(e.target.value)}
                placeholder="https://idp.example.com/application/o/token/"
                className="w-full h-10 px-3 text-xs font-mono bg-white border border-slate-300 rounded-md focus:outline-none focus:border-slate-500"
              />
            </div>

            <div>
              <label htmlFor="sso-userinfo-url" className="block text-xs font-medium text-slate-700 mb-1.5">
                UserInfo URL (optional if ID token includes claims)
              </label>
              <input
                id="sso-userinfo-url"
                type="url"
                value={userInfoUrl}
                onChange={(e) => setUserInfoUrl(e.target.value)}
                placeholder="https://idp.example.com/application/o/userinfo/"
                className="w-full h-10 px-3 text-xs font-mono bg-white border border-slate-300 rounded-md focus:outline-none focus:border-slate-500"
              />
            </div>

            <div>
              <label htmlFor="sso-client-id" className="block text-xs font-medium text-slate-700 mb-1.5">
                Client ID
              </label>
              <input
                id="sso-client-id"
                type="text"
                value={clientId}
                onChange={(e) => setClientId(e.target.value)}
                placeholder="client-id-from-idp"
                className="w-full h-10 px-3 text-xs font-mono bg-white border border-slate-300 rounded-md focus:outline-none focus:border-slate-500"
              />
            </div>

            <div>
              <div className="flex items-center justify-between mb-1.5">
                <label htmlFor="sso-client-secret" className="text-xs font-medium text-slate-700">
                  Client secret
                </label>
                {config?.sso.envClientSecretActive ? (
                  <span className="text-[11px] text-emerald-700 font-medium">
                    Using SSO_CLIENT_SECRET env
                  </span>
                ) : config?.sso.hasClientSecret && !clearClientSecret ? (
                  <button
                    type="button"
                    onClick={() => {
                      setClearClientSecret(true);
                      setClientSecret('');
                    }}
                    className="text-[11px] text-red-700 hover:underline cursor-pointer"
                  >
                    Clear saved secret
                  </button>
                ) : null}
              </div>
              <div className="relative">
                <input
                  id="sso-client-secret"
                  type={showClientSecret ? 'text' : 'password'}
                  value={clientSecret}
                  onChange={(e) => {
                    setClientSecret(e.target.value);
                    if (e.target.value) setClearClientSecret(false);
                  }}
                  placeholder={
                    clearClientSecret
                      ? 'Secret will be cleared on save'
                      : config?.sso.hasClientSecret
                        ? 'Encrypted secret saved (enter new value to replace)'
                        : 'Optional when using Public PKCE client'
                  }
                  className="w-full h-10 pl-3 pr-9 text-xs font-mono bg-white border border-slate-300 rounded-md focus:outline-none focus:border-slate-500"
                />
                <button
                  type="button"
                  onClick={() => setShowClientSecret((v) => !v)}
                  aria-label={showClientSecret ? 'Hide client secret' : 'Show client secret'}
                  className="absolute right-2 top-1/2 -translate-y-1/2 p-1 text-slate-400 hover:text-slate-700"
                >
                  {showClientSecret ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                </button>
              </div>
            </div>

            <div>
              <label htmlFor="sso-scope" className="block text-xs font-medium text-slate-700 mb-1.5">
                OAuth scopes
              </label>
              <input
                id="sso-scope"
                type="text"
                value={scope}
                onChange={(e) => setScope(e.target.value)}
                placeholder="openid profile email"
                className="w-full h-10 px-3 text-xs font-mono bg-white border border-slate-300 rounded-md focus:outline-none focus:border-slate-500"
              />
            </div>

            <div>
              <label htmlFor="sso-claim" className="block text-xs font-medium text-slate-700 mb-1.5">
                Username claim
              </label>
              <input
                id="sso-claim"
                type="text"
                value={usernameClaim}
                onChange={(e) => setUsernameClaim(e.target.value)}
                placeholder="preferred_username"
                className="w-full h-10 px-3 text-xs font-mono bg-white border border-slate-300 rounded-md focus:outline-none focus:border-slate-500"
              />
            </div>
          </div>

          <div className="pt-2 grid grid-cols-1 md:grid-cols-3 gap-4 border-t border-slate-100">
            <label className="flex items-start gap-2.5 text-xs text-slate-700 cursor-pointer pt-2">
              <input
                type="checkbox"
                checked={allowPkcePublicClient}
                onChange={(e) => setAllowPkcePublicClient(e.target.checked)}
                className="mt-0.5 rounded border-slate-300"
              />
              <span>
                <span className="font-medium text-slate-900 block">Public PKCE client</span>
                <span className="text-slate-500">Allow OAuth exchange without a client secret</span>
              </span>
            </label>

            <label className="flex items-start gap-2.5 text-xs text-slate-700 cursor-pointer pt-2">
              <input
                type="checkbox"
                checked={autoCreateUsers}
                onChange={(e) => setAutoCreateUsers(e.target.checked)}
                className="mt-0.5 rounded border-slate-300"
              />
              <span>
                <span className="font-medium text-slate-900 block">Auto-create accounts</span>
                <span className="text-slate-500">Provision new SSO users on first sign-in</span>
              </span>
            </label>

            <div className="pt-1">
              <label htmlFor="sso-default-role" className="block text-xs font-medium text-slate-700 mb-1">
                Default role for new SSO users
              </label>
              <select
                id="sso-default-role"
                value={defaultRole}
                onChange={(e) => setDefaultRole(e.target.value as UserRole)}
                disabled={!autoCreateUsers}
                className="w-full h-9 px-2.5 text-xs bg-white border border-slate-300 rounded-md disabled:opacity-50"
              >
                <option value="user">Standard user</option>
                <option value="admin">Administrator</option>
              </select>
            </div>
          </div>
        </div>
      </section>

      {/* ── Section 2: LDAP Directory Authentication ── */}
      <section className="bg-white border border-slate-200 rounded-lg divide-y divide-slate-200">
        <div className="p-5 flex flex-wrap items-center justify-between gap-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <FolderKey className="w-4 h-4 text-slate-700" />
              <h2 className="text-base font-semibold text-slate-900">
                LDAP Directory Authentication
              </h2>
            </div>
            <p className="text-xs text-slate-600">
              {ldapEnabled
                ? 'Enabled — domains selected below display as LDAP:(domain) on sign-in and verify against your directory.'
                : 'Disabled — all domains use standard gateway credentials until LDAP is enabled.'}
            </p>
          </div>

          <label className="inline-flex items-center gap-2.5 cursor-pointer select-none">
            <input
              type="checkbox"
              checked={ldapEnabled}
              onChange={(e) => setLdapEnabled(e.target.checked)}
              className="sr-only peer"
            />
            <span className="relative w-10 h-5 bg-slate-300 rounded-full transition-colors peer-checked:bg-emerald-600 after:content-[''] after:absolute after:top-0.5 after:left-0.5 after:w-4 after:h-4 after:bg-white after:rounded-full after:transition-transform peer-checked:after:translate-x-5" />
            <span className="text-xs font-medium text-slate-800">
              {ldapEnabled ? 'Enabled' : 'Disabled'}
            </span>
          </label>
        </div>

        <div className="p-5 space-y-5">
          {/* LDAP Domains Assignment */}
          <div className="bg-slate-50 border border-slate-200 rounded-md p-4 space-y-3">
            <div>
              <div className="text-xs font-semibold text-slate-800">
                LDAP sign-in domains
              </div>
              <p className="text-[11px] text-slate-600 mt-0.5">
                Only checked domains show as <span className="font-mono text-slate-800">LDAP:(domain)</span> on the sign-in screen and authenticate through this LDAP server.
              </p>
            </div>

            {combinedDomainPool.length > 0 && (
              <div className="flex flex-wrap gap-2">
                {combinedDomainPool.map((item) => {
                  const active = ldapDomains.some(
                    (d) => d.toLowerCase() === item.toLowerCase(),
                  );
                  return (
                    <label
                      key={item}
                      className={`inline-flex items-center gap-2 px-3 py-1.5 rounded-md border text-xs font-mono cursor-pointer transition-colors ${
                        active
                          ? 'border-slate-900 bg-white text-slate-900 font-medium'
                          : 'border-slate-200 bg-white/70 text-slate-600 hover:border-slate-300'
                      }`}
                    >
                      <input
                        type="checkbox"
                        checked={active}
                        onChange={() => toggleLdapDomain(item)}
                      />
                      <span>{active ? `LDAP:${item}` : item}</span>
                    </label>
                  );
                })}
              </div>
            )}

            <div className="flex items-center gap-2">
              <input
                type="text"
                value={newLdapDomain}
                onChange={(e) => setNewLdapDomain(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') {
                    e.preventDefault();
                    handleAddLdapDomain();
                  }
                }}
                placeholder="Add domain (e.g. corp.local)"
                aria-label="Add LDAP domain"
                className="h-9 w-56 px-3 text-xs font-mono bg-white border border-slate-300 rounded-md focus:outline-none focus:border-slate-500"
              />
              <button
                type="button"
                disabled={!newLdapDomain.trim()}
                onClick={handleAddLdapDomain}
                className="h-9 px-3 rounded-md text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-100 inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-45 whitespace-nowrap shrink-0"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>Add domain</span>
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="md:col-span-2">
              <label htmlFor="ldap-url" className="block text-xs font-medium text-slate-700 mb-1.5">
                LDAP Server URL
              </label>
              <input
                id="ldap-url"
                type="text"
                value={ldapUrl}
                onChange={(e) => setLdapUrl(e.target.value)}
                placeholder="ldaps://dc01.example.com:636 or ldap://10.0.0.10:389"
                className="w-full h-10 px-3 text-xs font-mono bg-white border border-slate-300 rounded-md focus:outline-none focus:border-slate-500"
              />
            </div>

            <div>
              <label htmlFor="ldap-bind-dn" className="block text-xs font-medium text-slate-700 mb-1.5">
                Service Bind DN (for user search)
              </label>
              <input
                id="ldap-bind-dn"
                type="text"
                value={ldapBindDn}
                onChange={(e) => setLdapBindDn(e.target.value)}
                placeholder="cn=svc-keytime,ou=Service,dc=example,dc=com"
                className="w-full h-10 px-3 text-xs font-mono bg-white border border-slate-300 rounded-md focus:outline-none focus:border-slate-500"
              />
            </div>

            <div>
              <div className="flex items-center justify-between mb-1.5">
                <label htmlFor="ldap-bind-pass" className="text-xs font-medium text-slate-700">
                  Service Bind Password
                </label>
                {config?.ldap?.hasBindPassword && !clearBindPassword && (
                  <button
                    type="button"
                    onClick={() => {
                      setClearBindPassword(true);
                      setLdapBindPassword('');
                    }}
                    className="text-[11px] text-red-700 hover:underline cursor-pointer"
                  >
                    Clear saved password
                  </button>
                )}
              </div>
              <div className="relative">
                <input
                  id="ldap-bind-pass"
                  type={showBindPassword ? 'text' : 'password'}
                  value={ldapBindPassword}
                  onChange={(e) => {
                    setLdapBindPassword(e.target.value);
                    if (e.target.value) setClearBindPassword(false);
                  }}
                  placeholder={
                    clearBindPassword
                      ? 'Password will be cleared on save'
                      : config?.ldap?.hasBindPassword
                        ? 'Encrypted password saved (enter new value to replace)'
                        : 'Optional for Direct Bind mode'
                  }
                  className="w-full h-10 pl-3 pr-9 text-xs font-mono bg-white border border-slate-300 rounded-md focus:outline-none focus:border-slate-500"
                />
                <button
                  type="button"
                  onClick={() => setShowBindPassword((v) => !v)}
                  aria-label={showBindPassword ? 'Hide bind password' : 'Show bind password'}
                  className="absolute right-2 top-1/2 -translate-y-1/2 p-1 text-slate-400 hover:text-slate-700"
                >
                  {showBindPassword ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                </button>
              </div>
            </div>

            <div>
              <label htmlFor="ldap-base-dn" className="block text-xs font-medium text-slate-700 mb-1.5">
                Search Base DN
              </label>
              <input
                id="ldap-base-dn"
                type="text"
                value={ldapBaseDn}
                onChange={(e) => setLdapBaseDn(e.target.value)}
                placeholder="dc=example,dc=com"
                className="w-full h-10 px-3 text-xs font-mono bg-white border border-slate-300 rounded-md focus:outline-none focus:border-slate-500"
              />
            </div>

            <div>
              <label htmlFor="ldap-user-filter" className="block text-xs font-medium text-slate-700 mb-1.5">
                User Search Filter
              </label>
              <input
                id="ldap-user-filter"
                type="text"
                value={ldapUserFilter}
                onChange={(e) => setLdapUserFilter(e.target.value)}
                placeholder="(|(sAMAccountName={{username}})(uid={{username}}))"
                className="w-full h-10 px-3 text-xs font-mono bg-white border border-slate-300 rounded-md focus:outline-none focus:border-slate-500"
              />
            </div>

            <div>
              <label htmlFor="ldap-direct-pattern" className="block text-xs font-medium text-slate-700 mb-1.5">
                Direct Bind Pattern (fallback when Search Base DN is blank)
              </label>
              <input
                id="ldap-direct-pattern"
                type="text"
                value={ldapDirectPattern}
                onChange={(e) => setLdapDirectPattern(e.target.value)}
                placeholder="{{username}}@{{domain}}"
                className="w-full h-10 px-3 text-xs font-mono bg-white border border-slate-300 rounded-md focus:outline-none focus:border-slate-500"
              />
            </div>

            <div>
              <label htmlFor="ldap-display-attr" className="block text-xs font-medium text-slate-700 mb-1.5">
                Display Name Attribute
              </label>
              <input
                id="ldap-display-attr"
                type="text"
                value={ldapDisplayAttr}
                onChange={(e) => setLdapDisplayAttr(e.target.value)}
                placeholder="displayName"
                className="w-full h-10 px-3 text-xs font-mono bg-white border border-slate-300 rounded-md focus:outline-none focus:border-slate-500"
              />
            </div>
          </div>

          <div className="pt-2 grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4 border-t border-slate-100">
            <label className="flex items-start gap-2.5 text-xs text-slate-700 cursor-pointer pt-2">
              <input
                type="checkbox"
                checked={ldapStartTls}
                onChange={(e) => setLdapStartTls(e.target.checked)}
                className="mt-0.5 rounded border-slate-300"
              />
              <span>
                <span className="font-medium text-slate-900 block">Use StartTLS</span>
                <span className="text-slate-500">Upgrade ldap:// connection to TLS</span>
              </span>
            </label>

            <label className="flex items-start gap-2.5 text-xs text-slate-700 cursor-pointer pt-2">
              <input
                type="checkbox"
                checked={ldapVerifyCert}
                onChange={(e) => setLdapVerifyCert(e.target.checked)}
                className="mt-0.5 rounded border-slate-300"
              />
              <span>
                <span className="font-medium text-slate-900 block">Verify TLS cert</span>
                <span className="text-slate-500">Uncheck for internal self-signed DCs</span>
              </span>
            </label>

            <label className="flex items-start gap-2.5 text-xs text-slate-700 cursor-pointer pt-2">
              <input
                type="checkbox"
                checked={ldapAutoCreate}
                onChange={(e) => setLdapAutoCreate(e.target.checked)}
                className="mt-0.5 rounded border-slate-300"
              />
              <span>
                <span className="font-medium text-slate-900 block">Auto-create accounts</span>
                <span className="text-slate-500">Provision LDAP users on first login</span>
              </span>
            </label>

            <label className="flex items-start gap-2.5 text-xs text-slate-700 cursor-pointer pt-2">
              <input
                type="checkbox"
                checked={ldapDefaultAllServers}
                disabled={!ldapAutoCreate}
                onChange={(e) => setLdapDefaultAllServers(e.target.checked)}
                className="mt-0.5 rounded border-slate-300"
              />
              <span>
                <span className="font-medium text-slate-900 block">Allow all servers</span>
                <span className="text-slate-500">Grant server access to new LDAP users</span>
              </span>
            </label>
          </div>

          <div className="pt-4 border-t border-slate-200 flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <label htmlFor="ldap-default-role" className="text-xs font-medium text-slate-700">
                New LDAP user role
              </label>
              <select
                id="ldap-default-role"
                value={ldapDefaultRole}
                onChange={(e) => setLdapDefaultRole(e.target.value as UserRole)}
                disabled={!ldapAutoCreate}
                className="h-9 px-2.5 text-xs bg-white border border-slate-300 rounded-md disabled:opacity-50"
              >
                <option value="user">Standard user</option>
                <option value="admin">Administrator</option>
              </select>
            </div>

            <div className="flex flex-wrap items-center gap-3">
              <button
                type="button"
                disabled={testingLdap || !ldapUrl.trim()}
                onClick={handleTestLdap}
                className="h-9 px-3.5 rounded-md text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50 whitespace-nowrap shrink-0"
              >
                <FlaskConical className="w-3.5 h-3.5" />
                <span>{testingLdap ? 'Testing LDAP...' : 'Test LDAP connection'}</span>
              </button>
              {ldapTestResult && (
                <span
                  className={`text-xs font-medium tabular-nums ${
                    ldapTestResult.ok ? 'text-emerald-700' : 'text-amber-700'
                  }`}
                >
                  {ldapTestResult.latencyMs > 0 ? `${ldapTestResult.latencyMs}ms · ` : ''}
                  {ldapTestResult.message}
                </span>
              )}
            </div>
          </div>
        </div>
      </section>

      {/* ── Duo Security (Web SDK v4) ── */}
      <section className="bg-white border border-slate-200 rounded-lg p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900">Duo Security (2FA)</h2>
            <p className="text-xs text-slate-600 mt-1">
              After password, LDAP or SSO sign-in, users approve with Duo. When on, it replaces Custom 2FA for the chosen users.
              Portal usernames must match Duo usernames. Requires HTTPS.
            </p>
          </div>
          <label className="inline-flex items-center gap-2 text-xs font-medium text-slate-800 cursor-pointer">
            <input type="checkbox" checked={duo.enabled} onChange={(e) => setDuo({ ...duo, enabled: e.target.checked })} />
            Enable Duo
          </label>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {(
            [
              ['clientId', 'Client ID', 'text', 'DIXXXXXXXXXXXXXXXXXX'],
              ['clientSecret', 'Client secret', 'password', config?.duo.hasClientSecret ? 'Saved. Leave blank to keep it.' : ''],
              ['apiHost', 'API hostname', 'text', 'api-xxxxxxxx.duosecurity.com'],
            ] as const
          ).map(([key, label, type, placeholder]) => (
            <label key={key} className="block text-xs font-medium text-slate-700">
              {label}
              <input
                type={type}
                autoComplete={type === 'password' ? 'new-password' : 'off'}
                value={duo[key]}
                onChange={(e) => setDuo({ ...duo, [key]: e.target.value })}
                placeholder={placeholder}
                className="mt-1.5 w-full h-10 px-3 text-xs font-mono bg-white border border-slate-300 rounded-md focus:outline-none focus:border-slate-500"
              />
            </label>
          ))}
          <label className="block text-xs font-medium text-slate-700">
            Require Duo for
            <select
              value={duo.applyTo}
              onChange={(e) => setDuo({ ...duo, applyTo: e.target.value as CustomTwoFactorScope })}
              className="mt-1.5 w-full h-10 px-3 text-xs bg-white border border-slate-300 rounded-md"
            >
              <option value="all">Everyone</option>
              <option value="admins">Administrators only</option>
              <option value="users">Standard users only</option>
            </select>
          </label>
        </div>
      </section>

      {/* ── Section 3: Custom 2FA via URL ── */}
      <section className="bg-white border border-slate-200 rounded-lg divide-y divide-slate-200">
        <div className="p-5 flex flex-wrap items-center justify-between gap-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-slate-700" />
              <h2 className="text-base font-semibold text-slate-900">
                Custom 2FA (URL-based)
              </h2>
            </div>
            <p className="text-xs text-slate-600">
              Require a second verification step against your own verification endpoint or external 2FA portal URL after login.
            </p>
          </div>

          <label className="inline-flex items-center gap-2.5 cursor-pointer select-none">
            <input
              type="checkbox"
              checked={tfEnabled}
              onChange={(e) => setTfEnabled(e.target.checked)}
              className="sr-only peer"
            />
            <span className="relative w-10 h-5 bg-slate-300 rounded-full transition-colors peer-checked:bg-emerald-600 after:content-[''] after:absolute after:top-0.5 after:left-0.5 after:w-4 after:h-4 after:bg-white after:rounded-full after:transition-transform peer-checked:after:translate-x-5" />
            <span className="text-xs font-medium text-slate-800">
              {tfEnabled ? 'Enabled' : 'Disabled'}
            </span>
          </label>
        </div>

        <div className="p-5 space-y-5">
          {config?.twoFactor.envDisabled && (
            <div className="text-xs font-medium text-amber-900 bg-amber-50 border border-amber-200 rounded-md px-3.5 py-2.5">
              Notice: GATEWAY_DISABLE_2FA=true is set on the server, so custom 2FA prompts are currently bypassed at login.
            </div>
          )}

          {/* Mode Selector */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <button
              type="button"
              onClick={() => setTfMode('webhook')}
              className={`p-3.5 text-left rounded-md border transition-colors cursor-pointer ${
                tfMode === 'webhook'
                  ? 'border-slate-900 bg-slate-50'
                  : 'border-slate-200 bg-white hover:border-slate-300'
              }`}
            >
              <div className="text-xs font-semibold text-slate-900">
                Verification API URL + Code entry
              </div>
              <div className="text-xs text-slate-500 mt-1">
                Users enter a 2FA code on login; the server validates it via HTTPS POST to your custom URL.
              </div>
            </button>

            <button
              type="button"
              onClick={() => setTfMode('popup')}
              className={`p-3.5 text-left rounded-md border transition-colors cursor-pointer ${
                tfMode === 'popup'
                  ? 'border-slate-900 bg-slate-50'
                  : 'border-slate-200 bg-white hover:border-slate-300'
              }`}
            >
              <div className="text-xs font-semibold text-slate-900">
                External 2FA Approval Popup URL
              </div>
              <div className="text-xs text-slate-500 mt-1">
                Opens your custom 2FA URL in a popup window and completes sign-in when redirected back with a signed callback.
              </div>
            </button>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label htmlFor="tfa-label" className="block text-xs font-medium text-slate-700 mb-1.5">
                Verification prompt title
              </label>
              <input
                id="tfa-label"
                type="text"
                value={tfLabel}
                onChange={(e) => setTfLabel(e.target.value)}
                placeholder="Two-factor verification"
                className="w-full h-10 px-3 text-sm bg-white border border-slate-300 rounded-md focus:outline-none focus:border-slate-500"
              />
            </div>

            <div>
              <label htmlFor="tfa-scope" className="block text-xs font-medium text-slate-700 mb-1.5">
                Require custom 2FA for
              </label>
              <select
                id="tfa-scope"
                value={tfApplyTo}
                onChange={(e) => setTfApplyTo(e.target.value as CustomTwoFactorScope)}
                className="w-full h-10 px-3 text-sm bg-white border border-slate-300 rounded-md focus:outline-none focus:border-slate-500"
              >
                <option value="all">All accounts (admins and standard users)</option>
                <option value="users">Standard users only</option>
                <option value="admins">Administrators only</option>
              </select>
            </div>

            <div className="md:col-span-2">
              <label htmlFor="tfa-portal-url" className="block text-xs font-medium text-slate-700 mb-1.5">
                {tfMode === 'popup'
                  ? 'Custom 2FA Approval URL (required)'
                  : 'Custom 2FA Portal URL (optional helper link shown on login)'}
              </label>
              <input
                id="tfa-portal-url"
                type="url"
                value={tfPortalUrl}
                onChange={(e) => setTfPortalUrl(e.target.value)}
                placeholder="https://2fa.example.com/verify?user={username}&state={state}&callback={callback}"
                className="w-full h-10 px-3 text-xs font-mono bg-white border border-slate-300 rounded-md focus:outline-none focus:border-slate-500"
              />
              {tfMode === 'popup' && (
                <p className="text-[11px] text-slate-500 mt-1">
                  Supports optional <span className="font-mono">{'{username}'}</span>,{' '}
                  <span className="font-mono">{'{state}'}</span>, and{' '}
                  <span className="font-mono">{'{callback}'}</span> placeholders; missing parameters are appended automatically.
                </p>
              )}
            </div>

            <div className="md:col-span-2">
              <label htmlFor="tfa-verify-url" className="block text-xs font-medium text-slate-700 mb-1.5">
                {tfMode === 'webhook'
                  ? 'Custom 2FA Verification API URL (required)'
                  : 'Backend Verification API URL (optional if callbacks use HMAC signature)'}
              </label>
              <input
                id="tfa-verify-url"
                type="url"
                value={tfVerifyUrl}
                onChange={(e) => setTfVerifyUrl(e.target.value)}
                placeholder="https://api.example.com/keytime/verify-2fa"
                className="w-full h-10 px-3 text-xs font-mono bg-white border border-slate-300 rounded-md focus:outline-none focus:border-slate-500"
              />
              <p className="text-[11px] text-slate-500 mt-1">
                Receives JSON POST <span className="font-mono">{'{ username, code, event, timestamp }'}</span> and expects HTTP 200 with{' '}
                <span className="font-mono">{'{ "verified": true }'}</span>.
              </p>
            </div>

            <div className="md:col-span-2">
              <div className="flex items-center justify-between mb-1.5">
                <label htmlFor="tfa-secret" className="text-xs font-medium text-slate-700">
                  Shared signing secret (Bearer token &amp; HMAC-SHA256)
                </label>
                <div className="flex items-center gap-3">
                  <button
                    type="button"
                    onClick={generateSharedSecret}
                    className="text-[11px] font-medium text-slate-700 hover:text-slate-900 inline-flex items-center gap-1 cursor-pointer"
                  >
                    <Sparkles className="w-3 h-3" />
                    <span>Generate secret</span>
                  </button>
                  {config?.twoFactor.hasSharedSecret && !clearSharedSecret && (
                    <button
                      type="button"
                      onClick={() => {
                        setClearSharedSecret(true);
                        setTfSharedSecret('');
                      }}
                      className="text-[11px] text-red-700 hover:underline cursor-pointer"
                    >
                      Clear saved secret
                    </button>
                  )}
                </div>
              </div>
              <div className="relative">
                <input
                  id="tfa-secret"
                  type={showSharedSecret ? 'text' : 'password'}
                  value={tfSharedSecret}
                  onChange={(e) => {
                    setTfSharedSecret(e.target.value);
                    if (e.target.value) setClearSharedSecret(false);
                  }}
                  placeholder={
                    clearSharedSecret
                      ? 'Secret will be cleared on save'
                      : config?.twoFactor.hasSharedSecret
                        ? 'Encrypted secret saved (enter new value to replace)'
                        : 'Sent as X-Keytime-Signature & Authorization Bearer, or used for popup callback sig'
                  }
                  className="w-full h-10 pl-3 pr-9 text-xs font-mono bg-white border border-slate-300 rounded-md focus:outline-none focus:border-slate-500"
                />
                <button
                  type="button"
                  onClick={() => setShowSharedSecret((v) => !v)}
                  aria-label={showSharedSecret ? 'Hide shared secret' : 'Show shared secret'}
                  className="absolute right-2 top-1/2 -translate-y-1/2 p-1 text-slate-400 hover:text-slate-700"
                >
                  {showSharedSecret ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                </button>
              </div>
            </div>
          </div>

          {tfMode === 'popup' && (
            <div className="bg-slate-50 border border-slate-200 rounded-md p-3.5 space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="min-w-0 flex-1">
                  <div className="text-xs font-medium text-slate-700">
                    2FA Popup Return Callback URL
                  </div>
                  <div className="text-xs font-mono text-slate-900 truncate mt-1">
                    {mfaCallbackUrl}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => copyText('mfa-cb', mfaCallbackUrl)}
                  className="h-8 px-3 rounded text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-100 inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap shrink-0"
                >
                  {copiedField === 'mfa-cb' ? (
                    <>
                      <Check className="w-3.5 h-3.5 text-emerald-600" />
                      <span>Copied</span>
                    </>
                  ) : (
                    <>
                      <Copy className="w-3.5 h-3.5" />
                      <span>Copy URL</span>
                    </>
                  )}
                </button>
              </div>
              <p className="text-[11px] text-slate-600 leading-relaxed">
                Redirect the popup back with <span className="font-mono">?state=...&amp;sig=HMAC_SHA256(secret, state)</span>{' '}
                (or pass <span className="font-mono">&amp;code=...</span> when using a Verification API URL).
              </p>
            </div>
          )}

          {/* Live Test Panel */}
          <div className="pt-4 border-t border-slate-200 space-y-3">
            <div className="text-xs font-semibold text-slate-800">
              Test Verification API URL
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <input
                type="text"
                value={testCode}
                onChange={(e) => setTestCode(e.target.value)}
                placeholder="Test code (e.g. 123456)"
                className="h-9 w-48 px-3 text-xs font-mono bg-white border border-slate-300 rounded-md focus:outline-none focus:border-slate-500"
              />
              <button
                type="button"
                disabled={testing2fa || !tfVerifyUrl.trim()}
                onClick={handleTest2fa}
                className="h-9 px-3.5 rounded-md text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50 whitespace-nowrap shrink-0"
              >
                <FlaskConical className="w-3.5 h-3.5" />
                <span>{testing2fa ? 'Testing...' : 'Test 2FA URL'}</span>
              </button>
              {testResult && (
                <span
                  className={`text-xs font-medium ${
                    testResult.ok ? 'text-emerald-700' : 'text-amber-700'
                  }`}
                >
                  {testResult.httpStatus > 0 ? `HTTP ${testResult.httpStatus}: ` : ''}
                  {testResult.message}
                </span>
              )}
            </div>
          </div>
        </div>
      </section>

      {/* ── Section 3: Erase All Portal Data ── */}
      <section className="bg-white border border-red-200 rounded-lg p-5 space-y-3">
        <div className="flex items-center gap-2 text-red-800">
          <Trash2 className="w-4 h-4 shrink-0" />
          <h2 className="text-base font-semibold">Erase all portal data</h2>
        </div>
        <p className="text-xs text-slate-600 leading-relaxed">
          Remove all saved servers, user accounts, credentials, audit entries, hosting domain, SSO settings, and custom 2FA settings from this gateway. Active sessions will be disconnected.
        </p>
        <div className="flex flex-wrap items-center gap-2 pt-1">
          <input
            type="text"
            value={eraseConfirmText}
            onChange={(e) => setEraseConfirmText(e.target.value)}
            placeholder="Type ERASE to confirm"
            aria-label="Type ERASE to confirm deleting all gateway data"
            className="h-9 w-52 px-3 text-xs font-mono bg-white border border-slate-300 rounded-md focus:outline-none focus:border-red-500"
          />
          <button
            type="button"
            disabled={eraseConfirmText.trim().toUpperCase() !== 'ERASE' || erasingAll}
            onClick={handleEraseAllData}
            className="h-9 px-3.5 rounded-md text-xs font-semibold text-white bg-red-600 hover:bg-red-700 inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-45 whitespace-nowrap shrink-0"
          >
            <Trash2 className="w-3.5 h-3.5" />
            <span>{erasingAll ? 'Erasing...' : 'Erase all data'}</span>
          </button>
        </div>
      </section>
    </form>
  );
}
