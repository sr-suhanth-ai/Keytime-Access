import { useEffect, useRef, useState, type FormEvent } from 'react';
import {
  ArrowLeft,
  ArrowRight,
  Check,
  ChevronDown,
  ExternalLink,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  ShieldCheck,
} from 'lucide-react';
import type {
  AuthStatus,
  AuthUser,
  BrandingConfig,
  LoginResult,
  MfaChallengeInfo,
} from '../types';
import { api, ApiError } from '../lib/api';
import { ASSETS, darkenHex } from '../lib/brandTheme';
import { BrandLogo } from './BrandLogo';

interface LoginScreenProps {
  branding: BrandingConfig;
  authStatus: AuthStatus;
  onAuthenticated: (token: string, user: AuthUser) => void;
  previewMode?: boolean;
}

function isSafeHttpUrl(raw: string | null | undefined): raw is string {
  if (!raw) return false;
  try {
    const parsed = new URL(raw);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

export function LoginScreen({
  branding,
  authStatus,
  onAuthenticated,
  previewMode = false,
}: LoginScreenProps) {
  const [username, setUsername] = useState(authStatus.needsSetup ? 'admin' : '');
  const [hostingDomain, setHostingDomain] = useState(authStatus.hostingDomain ?? '');
  const [domain, setDomain] = useState(branding.defaultDomain ?? '');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [ssoSubmitting, setSsoSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [bannerFailed, setBannerFailed] = useState(false);

  const [mfaChallenge, setMfaChallenge] = useState<MfaChallengeInfo | null>(null);
  const [mfaCode, setMfaCode] = useState('');
  const [mfaPopupPending, setMfaPopupPending] = useState(false);
  const [domainDropdownOpen, setDomainDropdownOpen] = useState(false);

  const popupRef = useRef<Window | null>(null);
  const cleanupFlowRef = useRef<(() => void) | null>(null);
  const domainDropdownRef = useRef<HTMLDivElement | null>(null);

  const isSetup = !previewMode && authStatus.needsSetup;
  const loginDomains = authStatus.loginDomains ?? [];
  const ssoConfig = !previewMode && !isSetup && authStatus.sso?.enabled ? authStatus.sso : null;
  const ldapConfig = !previewMode && !isSetup && authStatus.ldap?.enabled ? authStatus.ldap : null;
  const accent = branding.accentColor || '#0D7377';
  const accentHover = darkenHex(accent, 0.16);

  const isLdapDomain = (dom: string) =>
    Boolean(
      ldapConfig &&
        ldapConfig.domains.some((d) => d.toLowerCase() === dom.trim().toLowerCase()),
    );
  const formatDomainDisplay = (dom: string) => (isLdapDomain(dom) ? `LDAP:${dom}` : dom);
  const isLdapActive = isLdapDomain(domain);

  useEffect(() => {
    if (!isSetup && loginDomains.length === 1) {
      setDomain(loginDomains[0]);
      setDomainDropdownOpen(false);
      return;
    }
    if (!isSetup && loginDomains.length > 1) {
      const def = (branding.defaultDomain || '').trim().toLowerCase();
      const matched = loginDomains.find((d) => d.toLowerCase() === def);
      setDomain(matched ?? loginDomains[0]);
      return;
    }
    setDomain(branding.defaultDomain ?? '');
  }, [isSetup, loginDomains, branding.defaultDomain]);

  useEffect(() => {
    setHostingDomain(authStatus.hostingDomain ?? '');
  }, [authStatus.hostingDomain]);

  useEffect(() => {
    if (!domainDropdownOpen) return;
    function handleOutside(event: MouseEvent) {
      if (domainDropdownRef.current && !domainDropdownRef.current.contains(event.target as Node)) {
        setDomainDropdownOpen(false);
      }
    }
    function handleKey(event: KeyboardEvent) {
      if (event.key === 'Escape') {
        setDomainDropdownOpen(false);
      }
    }
    document.addEventListener('mousedown', handleOutside);
    document.addEventListener('keydown', handleKey);
    return () => {
      document.removeEventListener('mousedown', handleOutside);
      document.removeEventListener('keydown', handleKey);
    };
  }, [domainDropdownOpen]);

  useEffect(() => {
    return () => {
      cleanupFlowRef.current?.();
      cleanupFlowRef.current = null;
    };
  }, []);

  function handleLoginResult(result: LoginResult) {
    if ('mfaRequired' in result) {
      setMfaChallenge(result);
      setMfaCode('');
      setError(null);
      return;
    }
    onAuthenticated(result.token, result.user);
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (previewMode) return;
    setError(null);

    if (!username.trim()) {
      setError('Enter your username to continue.');
      return;
    }
    if (isSetup) {
      if (!/^[a-zA-Z0-9._-]{3,32}$/.test(username.trim())) {
        setError('Username must be 3–32 characters (letters, numbers, ., _, -).');
        return;
      }
      const hasMix = /[a-z]/.test(password) && /[A-Z]/.test(password) && /\d/.test(password);
      if (password.length < 10 || (password.length < 14 && !hasMix)) {
        setError('Use 10+ characters with uppercase, lowercase, and a number (or 14+ characters).');
        return;
      }
      if (password !== confirmPassword) {
        setError('Passwords do not match.');
        return;
      }
    } else if (!password) {
      setError('Enter your password.');
      return;
    }

    setSubmitting(true);
    try {
      if (isSetup) {
        const res = await api.setupAdmin({
          username: username.trim(),
          domain: domain.trim(),
          password,
          hostingDomain: hostingDomain.trim(),
        });
        onAuthenticated(res.token, res.user);
      } else {
        const res = await api.login({
          username: username.trim(),
          domain: loginDomains.length > 0 || branding.showDomainField ? domain.trim() : '',
          password,
        });
        handleLoginResult(res);
      }
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.message);
      } else {
        setError('Unable to reach the gateway server.');
      }
    } finally {
      setSubmitting(false);
    }
  }

  async function handleSsoSignIn() {
    if (previewMode || !ssoConfig || ssoSubmitting) return;
    setError(null);
    setSsoSubmitting(true);
    cleanupFlowRef.current?.();

    try {
      const { url } = await api.getSsoUrl();
      if (!isSafeHttpUrl(url)) {
        throw new Error('Invalid SSO authorization URL.');
      }

      const popup = window.open(
        url,
        'keytime_sso_auth',
        'width=540,height=680,menubar=no,toolbar=no,status=no',
      );
      if (!popup) {
        setSsoSubmitting(false);
        setError('Popup window was blocked. Allow popups for this site and try again.');
        return;
      }
      popupRef.current = popup;

      let settled = false;
      let closedGraceTimer: number | null = null;

      const teardown = () => {
        window.removeEventListener('message', onMessage);
        window.clearInterval(pollTimer);
        if (closedGraceTimer !== null) window.clearTimeout(closedGraceTimer);
        cleanupFlowRef.current = null;
      };

      const onMessage = async (event: MessageEvent) => {
        if (event.origin !== window.location.origin) return;
        if (popupRef.current && event.source !== popupRef.current) return;
        const msg = event.data as { type?: string; error?: string } | null;
        if (!msg || typeof msg.type !== 'string') return;

        if (msg.type === 'OAUTH_AUTH_SUCCESS') {
          settled = true;
          teardown();
          try {
            popupRef.current?.close();
          } catch {
            // ignore
          }
          try {
            const result = await api.completeSsoSession();
            handleLoginResult(result);
          } catch (err) {
            setError(
              err instanceof Error ? err.message : 'Unable to complete SSO sign-in.',
            );
          } finally {
            setSsoSubmitting(false);
          }
        } else if (msg.type === 'OAUTH_AUTH_ERROR') {
          settled = true;
          teardown();
          try {
            popupRef.current?.close();
          } catch {
            // ignore
          }
          setSsoSubmitting(false);
          setError(msg.error || 'SSO authentication did not succeed.');
        }
      };

      const pollTimer = window.setInterval(() => {
        if (popupRef.current && popupRef.current.closed && !settled && closedGraceTimer === null) {
          closedGraceTimer = window.setTimeout(() => {
            if (settled) return;
            settled = true;
            teardown();
            setSsoSubmitting(false);
            setError('SSO sign-in window was closed before completion.');
          }, 350);
        }
      }, 400);

      cleanupFlowRef.current = teardown;
      window.addEventListener('message', onMessage);
    } catch (err) {
      setSsoSubmitting(false);
      setError(err instanceof Error ? err.message : 'Unable to start SSO sign-in.');
    }
  }

  async function handleVerify2faCode(e: FormEvent) {
    e.preventDefault();
    if (!mfaChallenge || submitting) return;
    setError(null);
    if (!mfaCode.trim()) {
      setError('Enter your verification code.');
      return;
    }

    setSubmitting(true);
    try {
      const done = await api.verify2fa({
        challengeToken: mfaChallenge.challengeToken,
        code: mfaCode.trim(),
      });
      onAuthenticated(done.token, done.user);
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.message);
      } else {
        setError('Unable to reach 2FA verification server.');
      }
    } finally {
      setSubmitting(false);
    }
  }

  // Full-page redirect: no popup blockers, and Duo's page need not talk back to an opener.
  async function handleStartDuo(challengeToken: string) {
    setError(null);
    try {
      const { url } = await api.startDuo(challengeToken);
      window.location.assign(url);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to start Duo.');
    }
  }

  useEffect(() => {
    if (mfaChallenge?.mode === 'duo') void handleStartDuo(mfaChallenge.challengeToken);
  }, [mfaChallenge]);

  useEffect(() => {
    const duo = new URLSearchParams(window.location.search).get('duo');
    if (!duo) return;
    window.history.replaceState(null, '', window.location.pathname);
    if (duo !== 'done') {
      setError('Duo sign-in failed or was denied. Please sign in again.');
      return;
    }
    api
      .completeDuo()
      .then((done) => onAuthenticated(done.token, done.user))
      .catch((err) => setError(err instanceof Error ? err.message : 'Unable to complete Duo sign-in.'));
  }, []);

  async function handleOpen2faPopup() {
    if (!mfaChallenge || mfaPopupPending) return;
    setError(null);
    setMfaPopupPending(true);
    cleanupFlowRef.current?.();

    try {
      const { url } = await api.get2faPopupUrl(mfaChallenge.challengeToken);
      if (!isSafeHttpUrl(url)) {
        throw new Error('Invalid custom 2FA URL.');
      }

      const popup = window.open(
        url,
        'keytime_custom_2fa',
        'width=540,height=680,menubar=no,toolbar=no,status=no',
      );
      if (!popup) {
        setMfaPopupPending(false);
        setError('Popup window was blocked. Allow popups for this site and try again.');
        return;
      }
      popupRef.current = popup;

      let settled = false;
      let closedGraceTimer: number | null = null;

      const teardown = () => {
        window.removeEventListener('message', onMessage);
        window.clearInterval(pollTimer);
        if (closedGraceTimer !== null) window.clearTimeout(closedGraceTimer);
        cleanupFlowRef.current = null;
      };

      const onMessage = async (event: MessageEvent) => {
        if (event.origin !== window.location.origin) return;
        if (popupRef.current && event.source !== popupRef.current) return;
        const msg = event.data as { type?: string; error?: string } | null;
        if (!msg || typeof msg.type !== 'string') return;

        if (msg.type === 'MFA_AUTH_SUCCESS') {
          settled = true;
          teardown();
          try {
            popupRef.current?.close();
          } catch {
            // ignore
          }
          try {
            const done = await api.complete2faPopup(mfaChallenge.challengeToken);
            onAuthenticated(done.token, done.user);
          } catch (err) {
            setError(
              err instanceof Error ? err.message : 'Unable to complete 2FA verification.',
            );
          } finally {
            setMfaPopupPending(false);
          }
        } else if (msg.type === 'MFA_AUTH_ERROR') {
          settled = true;
          teardown();
          try {
            popupRef.current?.close();
          } catch {
            // ignore
          }
          setMfaPopupPending(false);
          setError(msg.error || '2FA verification did not complete.');
        }
      };

      const pollTimer = window.setInterval(() => {
        if (popupRef.current && popupRef.current.closed && !settled && closedGraceTimer === null) {
          closedGraceTimer = window.setTimeout(() => {
            if (settled) return;
            settled = true;
            teardown();
            setMfaPopupPending(false);
            setError('2FA window was closed before approval.');
          }, 350);
        }
      }, 400);

      cleanupFlowRef.current = teardown;
      window.addEventListener('message', onMessage);
    } catch (err) {
      setMfaPopupPending(false);
      setError(err instanceof Error ? err.message : 'Unable to open custom 2FA URL.');
    }
  }

  function handleResetMfa() {
    cleanupFlowRef.current?.();
    try {
      popupRef.current?.close();
    } catch {
      // ignore
    }
    setMfaChallenge(null);
    setMfaCode('');
    setMfaPopupPending(false);
    setError(null);
  }

  const SideBrandPanel = (
    <div
      className="relative flex flex-col justify-between overflow-hidden text-white p-8 lg:p-12"
      style={{ backgroundColor: '#0F172A' }}
    >
      {branding.showBackdropPhoto && !bannerFailed && (
        <img
          src={ASSETS.loginSideBanner}
          alt="Enterprise gateway architecture"
          referrerPolicy="no-referrer"
          onError={() => setBannerFailed(true)}
          className="absolute inset-0 w-full h-full object-cover"
        />
      )}
      <div
        className="absolute inset-0"
        style={{
          background:
            branding.showBackdropPhoto && !bannerFailed
              ? `linear-gradient(160deg, rgba(15,23,42,0.78) 0%, rgba(15,23,42,0.88) 55%, ${darkenHex(accent, 0.42)}EE 100%)`
              : `linear-gradient(145deg, #0F172A 0%, ${darkenHex(accent, 0.35)} 100%)`,
        }}
      />

      {/* Top Logo & Organization Mark */}
      <div className="relative z-10 flex items-center gap-3.5">
        <BrandLogo
          mark={branding.logoMark}
          logoDataUrl={branding.logoDataUrl}
          accentColor={accent}
          size={previewMode ? 32 : 42}
          inverted
          alt={`${branding.brandName} logo`}
        />
        <div className="min-w-0">
          <div
            className={`${previewMode ? 'text-base' : 'text-xl'} font-semibold tracking-tight leading-tight truncate`}
          >
            {branding.brandName}
          </div>
          {branding.organizationName && (
            <div className={`${previewMode ? 'text-[11px]' : 'text-xs'} text-slate-300 truncate`}>
              {branding.organizationName}
            </div>
          )}
        </div>
      </div>

      {/* Main Side Headline */}
      <div className={`relative z-10 ${previewMode ? 'my-6' : 'my-12 lg:my-0'} max-w-md`}>
        <h1
          className={`${previewMode ? 'text-xl' : 'text-3xl lg:text-4xl'} font-semibold tracking-tight leading-tight text-white`}
          style={{ textWrap: 'balance' }}
        >
          {branding.loginHeadline}
        </h1>
        <p
          className={`${previewMode ? 'text-xs mt-2.5' : 'text-sm lg:text-[15px] mt-4'} text-slate-200 leading-relaxed`}
        >
          {branding.loginSubtitle}
        </p>
      </div>

      {/* Side Footer Notice */}
      <div className="relative z-10 pt-6 border-t border-white/15 flex flex-wrap items-center justify-between gap-3 text-xs text-slate-300">
        {branding.showSecurityNote && (
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 shrink-0 text-slate-200" />
            <span>{branding.footerNotice}</span>
          </div>
        )}
        {branding.supportLabel &&
          (isSafeHttpUrl(branding.supportUrl) ? (
            <a
              href={branding.supportUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 text-white/90 hover:text-white underline underline-offset-4 whitespace-nowrap shrink-0"
            >
              <span>{branding.supportLabel}</span>
              <ExternalLink className="w-3 h-3" />
            </a>
          ) : (
            <span className="text-slate-300 whitespace-nowrap shrink-0">{branding.supportLabel}</span>
          ))}
      </div>
    </div>
  );

  const FormCard = (
    <div className={`flex flex-col justify-center bg-white ${previewMode ? 'p-6' : 'p-8 sm:p-12 lg:p-16'}`}>
      <div className="w-full max-w-sm mx-auto">
        {branding.loginLayout === 'centered' && (
          <div className="flex items-center gap-3 mb-7">
            <BrandLogo
              mark={branding.logoMark}
              logoDataUrl={branding.logoDataUrl}
              accentColor={accent}
              size={previewMode ? 32 : 40}
              alt={`${branding.brandName} logo`}
            />
            <div className="min-w-0">
              <div className={`${previewMode ? 'text-base' : 'text-lg'} font-semibold text-slate-900 truncate`}>
                {branding.brandName}
              </div>
              <div className="text-xs text-slate-500 truncate">{branding.portalTagline}</div>
            </div>
          </div>
        )}

        {mfaChallenge ? (
          <div key="mfa-step" className="space-y-5 animate-smooth-in">
            <div>
              <div className="text-xs font-medium text-slate-500 mb-1.5">
                {branding.portalTagline}
              </div>
              <h2 className="text-2xl font-semibold tracking-tight text-slate-900">
                {mfaChallenge.label}
              </h2>
              <p className="text-sm text-slate-600 mt-1.5">
                Verify your identity for <span className="font-semibold text-slate-900">{mfaChallenge.username}</span> to finish signing in.
              </p>
            </div>

            {mfaChallenge.mode === 'duo' ? (
              <div className="space-y-4">
                {error && (
                  <div role="alert" className="text-xs font-medium text-red-700 bg-red-50 border border-red-200 rounded-md px-3 py-2.5">
                    {error}
                  </div>
                )}
                <button
                  type="button"
                  onClick={() => handleStartDuo(mfaChallenge.challengeToken)}
                  className="w-full h-11 px-5 rounded-md text-sm font-semibold text-white cursor-pointer"
                  style={{ backgroundColor: accent }}
                >
                  Continue to Duo
                </button>
              </div>
            ) : mfaChallenge.mode === 'webhook' ? (
              <form onSubmit={handleVerify2faCode} className="space-y-4">
                <div>
                  <label htmlFor="mfa-code" className="block text-xs font-medium text-slate-700 mb-1.5">
                    Verification code
                  </label>
                  <input
                    id="mfa-code"
                    type="text"
                    autoComplete="one-time-code"
                    autoFocus
                    value={mfaCode}
                    onChange={(e) => setMfaCode(e.target.value)}
                    placeholder="Enter 2FA code"
                    className="w-full h-11 px-3.5 text-sm font-mono tracking-wider text-slate-900 bg-white border border-slate-300 rounded-md focus:outline-none focus-visible:ring-2 transition-colors"
                    style={{ ['--tw-ring-color' as string]: accent }}
                  />
                </div>

                {isSafeHttpUrl(mfaChallenge.portalUrl) && (
                  <a
                    href={mfaChallenge.portalUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-700 hover:text-slate-900 underline underline-offset-4"
                  >
                    <span>Open 2FA portal</span>
                    <ExternalLink className="w-3.5 h-3.5" />
                  </a>
                )}

                {error && (
                  <div role="alert" className="text-xs font-medium text-red-700 bg-red-50 border border-red-200 rounded-md px-3 py-2.5">
                    {error}
                  </div>
                )}

                <button
                  type="submit"
                  disabled={submitting}
                  className="w-full h-11 px-5 rounded-md text-sm font-semibold text-white inline-flex items-center justify-center gap-2 transition-colors cursor-pointer disabled:opacity-65 whitespace-nowrap"
                  style={{ backgroundColor: accent }}
                >
                  <span>{submitting ? 'Verifying code...' : 'Verify & sign in'}</span>
                  <ArrowRight className="w-4 h-4" />
                </button>
              </form>
            ) : (
              <div className="space-y-4">
                <p className="text-xs text-slate-600 leading-relaxed bg-slate-50 border border-slate-200 rounded-md p-3.5">
                  Continue to your organization&apos;s external 2FA page to approve this gateway session.
                </p>

                {error && (
                  <div role="alert" className="text-xs font-medium text-red-700 bg-red-50 border border-red-200 rounded-md px-3 py-2.5">
                    {error}
                  </div>
                )}

                <button
                  type="button"
                  onClick={handleOpen2faPopup}
                  disabled={mfaPopupPending}
                  className="w-full h-11 px-5 rounded-md text-sm font-semibold text-white inline-flex items-center justify-center gap-2 transition-colors cursor-pointer disabled:opacity-65 whitespace-nowrap"
                  style={{ backgroundColor: accent }}
                >
                  <ExternalLink className="w-4 h-4" />
                  <span>{mfaPopupPending ? 'Waiting for 2FA approval...' : 'Open 2FA verification window'}</span>
                </button>
              </div>
            )}

            <button
              type="button"
              onClick={handleResetMfa}
              className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 hover:text-slate-900 cursor-pointer"
            >
              <ArrowLeft className="w-3.5 h-3.5" />
              <span>Back to sign in</span>
            </button>
          </div>
        ) : (
          <div key={isSetup ? 'setup-form' : 'login-form'} className="animate-smooth-in">
            <div className="mb-7">
              <div className="text-xs font-medium text-slate-500 mb-1.5">
                {branding.portalTagline}
              </div>
              <h2 className={`${previewMode ? 'text-lg' : 'text-2xl'} font-semibold tracking-tight text-slate-900`}>
                {isSetup ? 'Set up gateway administrator' : 'Sign in'}
              </h2>
              {isSetup && (
                <p className="text-sm text-slate-600 mt-2 leading-relaxed">
                  Create the initial administrator credentials to lock this gateway and manage remote servers.
                </p>
              )}
            </div>

            <form onSubmit={handleSubmit} className="space-y-4">
              {isSetup && (
                <div>
                  <label htmlFor="login-hosting-domain" className="block text-xs font-medium text-slate-700 mb-1.5">
                    What domain are you hosting this on?
                  </label>
                  <input
                    id="login-hosting-domain"
                    type="text"
                    value={hostingDomain}
                    onChange={(e) => setHostingDomain(e.target.value)}
                    placeholder="example.com"
                    className="w-full h-11 px-3.5 text-sm font-mono text-slate-900 bg-white border border-slate-300 rounded-md focus:outline-none focus-visible:ring-2 transition-colors"
                    style={{ ['--tw-ring-color' as string]: accent }}
                  />
                  <p className="text-[11px] text-slate-500 mt-1">
                    All portal, SSO, 2FA, and WebSocket URLs will use this domain.
                  </p>
                </div>
              )}

              <div>
                <label
                  htmlFor={previewMode ? 'prev-user' : 'login-user'}
                  className="block text-xs font-medium text-slate-700 mb-1.5"
                >
                  {isLdapActive ? 'Directory username (LDAP)' : 'User name'}
                </label>
                <input
                  id={previewMode ? 'prev-user' : 'login-user'}
                  type="text"
                  autoComplete="username"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder={
                    isLdapActive
                      ? 'Directory username (e.g. j.smith)'
                      : branding.showDomainField
                        ? 'j.smith'
                        : 'DOMAIN\\username'
                  }
                  readOnly={previewMode}
                  className={`w-full h-11 px-3.5 text-sm text-slate-900 rounded-md focus:outline-none focus-visible:ring-2 transition-colors ${
                    isLdapActive
                      ? 'bg-slate-50/70 border border-slate-400 font-mono'
                      : 'bg-white border border-slate-300'
                  }`}
                  style={{ ['--tw-ring-color' as string]: accent }}
                />
                {isLdapActive && (
                  <p className="text-[11px] text-slate-500 mt-1">
                    Verified directly against your LDAP directory for{' '}
                    <span className="font-mono text-slate-700">{domain}</span>.
                  </p>
                )}
              </div>

              {(isSetup || loginDomains.length > 0 || branding.showDomainField) && (
                <div>
                  <label
                    htmlFor={previewMode ? 'prev-domain' : 'login-domain'}
                    className="block text-xs font-medium text-slate-700 mb-1.5"
                  >
                    Domain
                  </label>

                  {!isSetup && loginDomains.length === 1 ? (
                    <div className="relative">
                      <input
                        id={previewMode ? 'prev-domain' : 'login-domain'}
                        type="text"
                        value={formatDomainDisplay(loginDomains[0])}
                        readOnly
                        aria-readonly="true"
                        className="w-full h-11 pl-3.5 pr-10 text-sm font-mono text-slate-700 bg-slate-50 border border-slate-300 rounded-md focus:outline-none cursor-default select-all"
                      />
                      <Lock
                        className="w-3.5 h-3.5 text-slate-400 absolute right-3.5 top-1/2 -translate-y-1/2 pointer-events-none"
                        aria-hidden="true"
                      />
                    </div>
                  ) : !isSetup && loginDomains.length > 1 ? (
                    <div ref={domainDropdownRef} className="relative">
                      <button
                        id={previewMode ? 'prev-domain' : 'login-domain'}
                        type="button"
                        disabled={previewMode}
                        onClick={() => setDomainDropdownOpen((prev) => !prev)}
                        aria-haspopup="listbox"
                        aria-expanded={domainDropdownOpen}
                        className="w-full h-11 px-3.5 text-sm font-mono text-slate-900 bg-white border border-slate-300 rounded-md focus:outline-none focus-visible:ring-2 transition-all duration-150 flex items-center justify-between gap-2 cursor-pointer"
                        style={{ ['--tw-ring-color' as string]: accent }}
                      >
                        <span className="truncate">
                          {formatDomainDisplay(domain || loginDomains[0])}
                        </span>
                        <ChevronDown
                          className={`w-4 h-4 text-slate-400 shrink-0 transition-transform duration-150 ${
                            domainDropdownOpen ? 'rotate-180' : ''
                          }`}
                        />
                      </button>

                      {domainDropdownOpen && (
                        <ul
                          role="listbox"
                          aria-label="Select sign-in domain"
                          className="absolute left-0 right-0 mt-1.5 z-30 bg-white border border-slate-200 rounded-md shadow-lg py-1 max-h-56 overflow-y-auto animate-smooth-in"
                        >
                          {loginDomains.map((item) => {
                            const selected = item.toLowerCase() === domain.toLowerCase();
                            return (
                              <li key={item}>
                                <button
                                  type="button"
                                  role="option"
                                  aria-selected={selected}
                                  onClick={() => {
                                    setDomain(item);
                                    setDomainDropdownOpen(false);
                                  }}
                                  className={`w-full px-3.5 py-2.5 text-left text-sm font-mono flex items-center justify-between gap-2 transition-colors duration-100 cursor-pointer ${
                                    selected
                                      ? 'bg-slate-100 text-slate-900 font-medium'
                                      : 'text-slate-700 hover:bg-slate-50'
                                  }`}
                                >
                                  <span className="truncate">{formatDomainDisplay(item)}</span>
                                  {selected && (
                                    <Check
                                      className="w-4 h-4 shrink-0"
                                      style={{ color: accent }}
                                    />
                                  )}
                                </button>
                              </li>
                            );
                          })}
                        </ul>
                      )}
                    </div>
                  ) : (
                    <>
                      <input
                        id={previewMode ? 'prev-domain' : 'login-domain'}
                        type="text"
                        autoComplete="organization"
                        value={domain}
                        onChange={(e) => setDomain(e.target.value)}
                        placeholder={isSetup ? 'e.g. CORP (optional)' : 'Optional'}
                        readOnly={previewMode}
                        className="w-full h-11 px-3.5 text-sm font-mono text-slate-900 bg-white border border-slate-300 rounded-md focus:outline-none focus-visible:ring-2 transition-colors"
                        style={{ ['--tw-ring-color' as string]: accent }}
                      />
                      {isSetup && (
                        <p className="text-[11px] text-slate-500 mt-1">
                          Optional — added as your first sign-in domain.
                        </p>
                      )}
                    </>
                  )}
                </div>
              )}

              <div>
                <label
                  htmlFor={previewMode ? 'prev-pass' : 'login-pass'}
                  className="block text-xs font-medium text-slate-700 mb-1.5"
                >
                  {isLdapActive ? 'Directory password (LDAP)' : 'Password'}
                </label>
                <div className="relative">
                  <input
                    id={previewMode ? 'prev-pass' : 'login-pass'}
                    type={showPassword ? 'text' : 'password'}
                    autoComplete={isSetup ? 'new-password' : 'current-password'}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder={
                      isSetup
                        ? 'Minimum 10 characters'
                        : isLdapActive
                          ? 'Enter directory password'
                          : 'Enter password'
                    }
                    readOnly={previewMode}
                    className={`w-full h-11 pl-3.5 pr-10 text-sm text-slate-900 rounded-md focus:outline-none focus-visible:ring-2 transition-colors ${
                      isLdapActive
                        ? 'bg-slate-50/70 border border-slate-400'
                        : 'bg-white border border-slate-300'
                    }`}
                    style={{ ['--tw-ring-color' as string]: accent }}
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((v) => !v)}
                    aria-label={showPassword ? 'Hide password' : 'Show password'}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 text-slate-400 hover:text-slate-700 transition-colors"
                  >
                    {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
              </div>

              {isSetup && (
                <div>
                  <label htmlFor="login-confirm" className="block text-xs font-medium text-slate-700 mb-1.5">
                    Confirm password
                  </label>
                  <input
                    id="login-confirm"
                    type={showPassword ? 'text' : 'password'}
                    autoComplete="new-password"
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    placeholder="Re-enter password"
                    className="w-full h-11 px-3.5 text-sm text-slate-900 bg-white border border-slate-300 rounded-md focus:outline-none focus-visible:ring-2 transition-colors"
                    style={{ ['--tw-ring-color' as string]: accent }}
                  />
                </div>
              )}

              {error && (
                <div role="alert" className="text-xs font-medium text-red-700 bg-red-50 border border-red-200 rounded-md px-3 py-2.5">
                  {error}
                </div>
              )}

              <button
                type="submit"
                disabled={submitting || ssoSubmitting || previewMode}
                className="w-full h-11 px-5 rounded-md text-sm font-semibold text-white inline-flex items-center justify-center gap-2 transition-colors cursor-pointer disabled:opacity-65 whitespace-nowrap"
                style={{ backgroundColor: accent }}
                onMouseEnter={(e) => {
                  if (!submitting && !previewMode) {
                    e.currentTarget.style.backgroundColor = accentHover;
                  }
                }}
                onMouseLeave={(e) => {
                  e.currentTarget.style.backgroundColor = accent;
                }}
              >
                <span>
                  {submitting
                    ? isSetup
                      ? 'Configuring gateway...'
                      : 'Verifying...'
                    : isSetup
                      ? 'Create admin account'
                      : 'Log on'}
                </span>
                <ArrowRight className="w-4 h-4" />
              </button>
            </form>

            {ssoConfig && (
              <div className="mt-5 space-y-4">
                <div className="relative flex items-center">
                  <div className="flex-1 border-t border-slate-200" />
                  <span className="px-3 text-[11px] font-medium text-slate-400 uppercase tracking-wider">
                    or
                  </span>
                  <div className="flex-1 border-t border-slate-200" />
                </div>

                <button
                  type="button"
                  onClick={handleSsoSignIn}
                  disabled={ssoSubmitting || submitting}
                  className="w-full h-11 px-4 rounded-md text-sm font-medium text-slate-800 bg-white border border-slate-300 hover:bg-slate-50 inline-flex items-center justify-center gap-2 transition-colors cursor-pointer disabled:opacity-60 whitespace-nowrap"
                >
                  <KeyRound className="w-4 h-4 text-slate-600 shrink-0" />
                  <span className="truncate">
                    {ssoSubmitting ? 'Waiting for SSO sign-in...' : ssoConfig.buttonLabel}
                  </span>
                </button>
              </div>
            )}
          </div>
        )}

        <div className="mt-7 pt-5 border-t border-slate-200 flex items-center justify-between gap-3 text-xs text-slate-500">
          <div className="inline-flex items-center gap-1.5">
            <Lock className="w-3.5 h-3.5 text-slate-400" />
            <span>Encrypted gateway session</span>
          </div>
        </div>
      </div>
    </div>
  );

  // Centered Layout
  if (branding.loginLayout === 'centered') {
    return (
      <div
        className={`${previewMode ? 'min-h-[420px] rounded-lg overflow-hidden' : 'min-h-screen'} relative flex items-center justify-center p-6`}
        style={{ backgroundColor: '#0F172A' }}
      >
        {branding.showBackdropPhoto && !bannerFailed && (
          <img
            src={ASSETS.loginSideBanner}
            alt="Enterprise gateway architecture"
            referrerPolicy="no-referrer"
            onError={() => setBannerFailed(true)}
            className="absolute inset-0 w-full h-full object-cover"
          />
        )}
        <div
          className="absolute inset-0"
          style={{
            background:
              branding.showBackdropPhoto && !bannerFailed
                ? `linear-gradient(155deg, rgba(15,23,42,0.82) 0%, ${darkenHex(accent, 0.45)}DD 100%)`
                : `linear-gradient(145deg, #0F172A 0%, ${darkenHex(accent, 0.35)} 100%)`,
          }}
        />
        <div className="relative z-10 w-full max-w-md rounded-lg overflow-hidden border border-white/15 shadow-2xl">
          {FormCard}
          {branding.showSecurityNote && (
            <div className="bg-slate-900/95 px-6 py-3 text-[11px] text-slate-300 flex items-center justify-between gap-2">
              <span className="truncate">{branding.footerNotice}</span>
              {branding.supportLabel && (
                <span className="text-slate-200 whitespace-nowrap shrink-0">{branding.supportLabel}</span>
              )}
            </div>
          )}
        </div>
      </div>
    );
  }

  // Split Layout (Left or Right logo side panel)
  const isRight = branding.loginLayout === 'right-split';
  return (
    <div
      className={`${previewMode ? 'min-h-[420px] rounded-lg overflow-hidden border border-slate-200' : 'min-h-screen'} grid grid-cols-1 ${isRight ? 'lg:grid-cols-[1fr_minmax(360px,46%)]' : 'lg:grid-cols-[minmax(360px,46%)_1fr]'} bg-white`}
    >
      {isRight ? (
        <>
          {FormCard}
          {SideBrandPanel}
        </>
      ) : (
        <>
          {SideBrandPanel}
          {FormCard}
        </>
      )}
    </div>
  );
}
