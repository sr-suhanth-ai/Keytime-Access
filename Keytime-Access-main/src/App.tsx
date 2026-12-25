import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  Download,
  FileText,
  KeyRound,
  LayoutGrid,
  List,
  LogOut,
  Monitor,
  Palette,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  Server,
  ShieldCheck,
  Trash2,
  Users,
} from 'lucide-react';
import type {
  ActiveSession,
  AuditEntry,
  AuthStatus,
  AuthUser,
  BrandingConfig,
  RemoteServer,
  ServerGroup,
  ServerSavePayload,
  UserAccount,
} from './types';
import { api, ApiError } from './lib/api';
import { applyBrandCssVars, formatDuration, formatRelativeTime } from './lib/brandTheme';
import { BrandLogo } from './components/BrandLogo';
import { LoginScreen } from './components/LoginScreen';
import { ServerModal } from './components/ServerModal';
import { BrandingStudio } from './components/BrandingStudio';
import { AccountsView } from './components/AccountsView';
import { AuthSecurityView } from './components/AuthSecurityView';
import { ChangePasswordModal } from './components/ChangePasswordModal';
import { RdpClientSession } from './components/RdpClientSession';

type PortalTab = 'servers' | 'sessions' | 'accounts' | 'auth' | 'audit' | 'branding';

const GROUPS: ('All' | ServerGroup)[] = ['All', 'Workstations', 'Production', 'Apps', 'Custom'];

export default function App() {
  const [loadingBoot, setLoadingBoot] = useState(true);
  const [branding, setBranding] = useState<BrandingConfig | null>(null);
  const [authStatus, setAuthStatus] = useState<AuthStatus | null>(null);
  const [token, setToken] = useState<string | null>(null);
  const [user, setUser] = useState<AuthUser | null>(null);

  const [tab, setTab] = useState<PortalTab>('servers');
  const [servers, setServers] = useState<RemoteServer[]>([]);
  const [sessions, setSessions] = useState<ActiveSession[]>([]);
  const [users, setUsers] = useState<UserAccount[]>([]);
  const [auditLog, setAuditLog] = useState<AuditEntry[]>([]);

  const [search, setSearch] = useState('');
  const [groupFilter, setGroupFilter] = useState<'All' | ServerGroup>('All');
  const [viewMode, setViewMode] = useState<'grid' | 'table'>('grid');
  const [probingIds, setProbingIds] = useState<Record<string, boolean>>({});
  const [bannerNotice, setBannerNotice] = useState<{ type: 'ok' | 'err'; text: string } | null>(
    null,
  );

  const [modalOpen, setModalOpen] = useState(false);
  const [showChangePassword, setShowChangePassword] = useState(false);
  const [editingServer, setEditingServer] = useState<RemoteServer | null>(null);
  const [openSessionIds, setOpenSessionIds] = useState<string[]>([]);
  const [activeClientId, setActiveClientId] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    Promise.all([api.getBranding(), api.getAuthStatus()])
      .then(([b, s]) => {
        if (!active) return;
        setBranding(b);
        setAuthStatus(s);
        applyBrandCssVars(b.accentColor);
        document.title = `${b.brandName} — ${b.portalTagline}`;
      })
      .catch((err) => {
        if (!active) return;
        const reason = err instanceof Error ? err.message : '';
        setBannerNotice({ type: 'err', text: `Could not reach the gateway server. ${reason}` });
      })
      .finally(() => {
        if (active) setLoadingBoot(false);
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (!branding) return;
    applyBrandCssVars(branding.accentColor);
    document.title = `${branding.brandName} — ${branding.portalTagline}`;
  }, [branding]);

  const handleAuthError = useCallback((err: unknown): boolean => {
    if (err instanceof ApiError && err.status === 401) {
      setToken(null);
      setUser(null);
      setUsers([]);
      setAuditLog([]);
      setOpenSessionIds([]);
      setActiveClientId(null);
      setShowChangePassword(false);
      setTab('servers');
      setBannerNotice({
        type: 'err',
        text: 'Your session expired or was revoked. Please sign in again.',
      });
      return true;
    }
    return false;
  }, []);

  const loadWorkspaceData = useCallback(async (authToken: string, authUser: AuthUser) => {
    const isAdminUser = authUser.role === 'admin';
    const [srvList, sessList, audList, userList] = await Promise.all([
      api.getServers(authToken),
      api.getSessions(authToken),
      isAdminUser ? api.getAudit(authToken) : Promise.resolve([]),
      isAdminUser ? api.getUsers(authToken) : Promise.resolve([]),
    ]);
    setServers(srvList);
    setSessions(sessList);
    setAuditLog(audList);
    setUsers(userList);
  }, []);

  async function handleAuthenticated(newToken: string, authUser: AuthUser) {
    setToken(newToken);
    setUser(authUser);
    setTab('servers');
    setBannerNotice(null);
    setShowChangePassword(Boolean(authUser.mustChangePassword));
    setAuthStatus((prev) => (prev ? { ...prev, needsSetup: false } : prev));
    api.getAuthStatus().then(setAuthStatus).catch(() => {});
    try {
      await loadWorkspaceData(newToken, authUser);
    } catch (err) {
      if (!handleAuthError(err)) {
        setBannerNotice({
          type: 'err',
          text: err instanceof Error ? err.message : 'Unable to load gateway workspace.',
        });
      }
    }
  }

  async function handleLogout() {
    if (token) {
      try {
        await api.logout(token);
      } catch {
        // Ignore network errors on logout
      }
    }
    setToken(null);
    setUser(null);
    setUsers([]);
    setAuditLog([]);
    setOpenSessionIds([]);
    setActiveClientId(null);
    setShowChangePassword(false);
    setTab('servers');
    setBannerNotice(null);
    try {
      setAuthStatus(await api.getAuthStatus());
    } catch {
      // ignore
    }
  }

  async function refreshCurrentTab() {
    if (!token || !user) return;
    const isAdminUser = user.role === 'admin';
    try {
      if (tab === 'servers') setServers(await api.getServers(token));
      if (tab === 'sessions') setSessions(await api.getSessions(token));
      if (tab === 'accounts' && isAdminUser) {
        const [nextUsers, nextServers] = await Promise.all([
          api.getUsers(token),
          api.getServers(token),
        ]);
        setUsers(nextUsers);
        setServers(nextServers);
      }
      if (tab === 'audit' && isAdminUser) setAuditLog(await api.getAudit(token));
    } catch (err) {
      if (!handleAuthError(err)) {
        setBannerNotice({
          type: 'err',
          text: err instanceof Error ? err.message : 'Failed to refresh data.',
        });
      }
    }
  }

  useEffect(() => {
    if (!token || !user) return;
    const isAdminUser = user.role === 'admin';
    if (tab === 'sessions') {
      api.getSessions(token).then(setSessions).catch((err) => handleAuthError(err));
      const id = setInterval(() => {
        api.getSessions(token).then(setSessions).catch((err) => handleAuthError(err));
      }, 4000);
      return () => clearInterval(id);
    }
    if (tab === 'audit' && isAdminUser) {
      api.getAudit(token).then(setAuditLog).catch((err) => handleAuthError(err));
    }
    if (tab === 'accounts' && isAdminUser) {
      Promise.all([api.getUsers(token), api.getServers(token)])
        .then(([nextUsers, nextServers]) => {
          setUsers(nextUsers);
          setServers(nextServers);
        })
        .catch((err) => handleAuthError(err));
    }
  }, [tab, token, user, handleAuthError]);

  async function handleSaveServer(payload: ServerSavePayload) {
    if (!token) return;
    if (editingServer) {
      const updated = await api.updateServer(token, editingServer.id, payload);
      setServers((prev) => prev.map((s) => (s.id === updated.id ? updated : s)));
      setBannerNotice({ type: 'ok', text: `Updated ${updated.name}.` });
    } else {
      const created = await api.createServer(token, payload);
      setServers((prev) => [created, ...prev]);
      setBannerNotice({ type: 'ok', text: `Added ${created.name}.` });
    }
    if (user?.role === 'admin') {
      api.getAudit(token).then(setAuditLog).catch(() => {});
    }
  }

  async function handleDeleteServer(server: RemoteServer) {
    if (!token) return;
    try {
      await api.deleteServer(token, server.id);
      setServers((prev) => prev.filter((s) => s.id !== server.id));
      setOpenSessionIds((prev) => prev.filter((id) => id !== server.id));
      if (activeClientId === server.id) setActiveClientId(null);
      setBannerNotice({ type: 'ok', text: `Removed ${server.name}.` });
      if (user?.role === 'admin') {
        api.getAudit(token).then(setAuditLog).catch(() => {});
      }
    } catch (err) {
      if (!handleAuthError(err)) {
        setBannerNotice({
          type: 'err',
          text: err instanceof Error ? err.message : 'Unable to delete server.',
        });
      }
    }
  }

  async function handleProbeServer(server: RemoteServer) {
    if (!token) return;
    setProbingIds((prev) => ({ ...prev, [server.id]: true }));
    try {
      const result = await api.probeServer(token, server.id);
      setServers((prev) =>
        prev.map((s) => (s.id === server.id ? { ...s, lastProbe: result } : s)),
      );
      setBannerNotice({
        type: result.reachable ? 'ok' : 'err',
        text: `${server.name}: ${result.message}`,
      });
    } catch (err) {
      if (!handleAuthError(err)) {
        setBannerNotice({
          type: 'err',
          text: err instanceof Error ? err.message : 'Port probe failed.',
        });
      }
    } finally {
      setProbingIds((prev) => ({ ...prev, [server.id]: false }));
    }
  }

  async function handleDownloadRdp(server: RemoteServer) {
    if (!token) return;
    try {
      await api.downloadRdpFile(token, server.id, server.name);
      setBannerNotice({ type: 'ok', text: `Downloaded launcher for ${server.name}.` });
    } catch (err) {
      if (!handleAuthError(err)) {
        setBannerNotice({
          type: 'err',
          text: err instanceof Error ? err.message : 'Failed to export .rdp file.',
        });
      }
    }
  }

  function handleLaunchClient(server: RemoteServer) {
    setOpenSessionIds((prev) => (prev.includes(server.id) ? prev : [...prev, server.id]));
    setActiveClientId(server.id);
  }

  function handleDisconnectClient(serverId: string) {
    setOpenSessionIds((prev) => {
      const remaining = prev.filter((id) => id !== serverId);
      setActiveClientId(remaining[0] ?? null);
      return remaining;
    });
    if (token) {
      api.getSessions(token).then(setSessions).catch((err) => handleAuthError(err));
      if (user?.role === 'admin') {
        api.getAudit(token).then(setAuditLog).catch(() => {});
      }
    }
  }

  async function handleTerminateSession(id: string) {
    if (!token) return;
    try {
      await api.terminateSession(token, id);
      setSessions((prev) => prev.filter((s) => s.id !== id));
      if (user?.role === 'admin') {
        api.getAudit(token).then(setAuditLog).catch(() => {});
      }
      setBannerNotice({ type: 'ok', text: `Terminated session ${id}.` });
    } catch (err) {
      if (!handleAuthError(err)) {
        setBannerNotice({
          type: 'err',
          text: err instanceof Error ? err.message : 'Failed to terminate session.',
        });
      }
    }
  }

  function handleExportAuditCsv() {
    const header = 'Timestamp,Actor,Category,Action,Target,Outcome\n';
    const esc = (v: string) => {
      const safe = /^[=+\-@\t\r]/.test(v) ? `'${v}` : v;
      return `"${safe.replace(/"/g, '""')}"`;
    };
    const body = auditLog
      .map((a) =>
        [a.timestamp, a.actor, a.category, a.action, a.target, a.outcome].map(esc).join(','),
      )
      .join('\n');
    const blob = new Blob([header + body], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'gateway-audit-log.csv';
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }

  const filteredServers = useMemo(() => {
    const q = search.trim().toLowerCase();
    return servers.filter((s) => {
      if (groupFilter !== 'All' && s.group !== groupFilter) return false;
      if (!q) return true;
      return (
        s.name.toLowerCase().includes(q) ||
        s.hostname.toLowerCase().includes(q) ||
        s.group.toLowerCase().includes(q) ||
        s.description.toLowerCase().includes(q)
      );
    });
  }, [servers, search, groupFilter]);

  const openServers = useMemo(
    () => openSessionIds.map((id) => servers.find((s) => s.id === id)).filter(Boolean) as RemoteServer[],
    [openSessionIds, servers],
  );
  const activeClientServer = openServers.find((s) => s.id === activeClientId) || null;

  if (!loadingBoot && (!branding || !authStatus)) {
    return (
      <div role="alert" className="min-h-screen flex items-center justify-center bg-slate-50 p-4 text-sm text-red-700">
        {bannerNotice?.text}
      </div>
    );
  }

  if (loadingBoot || !branding || !authStatus) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-slate-50 text-sm text-slate-600">
        Loading gateway portal...
      </div>
    );
  }

  if (!token || !user) {
    return (
      <LoginScreen
        branding={branding}
        authStatus={authStatus}
        onAuthenticated={handleAuthenticated}
      />
    );
  }

  const accent = branding.accentColor;
  const isAdmin = user.role === 'admin';
  const canChangePassword = user.authSource === 'local';

  const navItems: { id: PortalTab; label: string; icon: typeof Server }[] = [
    { id: 'servers', label: 'Remote servers', icon: Server },
    { id: 'sessions', label: 'Active sessions', icon: Activity },
    ...(isAdmin
      ? [
          { id: 'accounts' as PortalTab, label: 'Accounts', icon: Users },
          { id: 'auth' as PortalTab, label: 'SSO, LDAP & 2FA', icon: ShieldCheck },
          { id: 'audit' as PortalTab, label: 'Audit log', icon: FileText },
          { id: 'branding' as PortalTab, label: 'Branding layout', icon: Palette },
        ]
      : []),
  ];

  return (
    <div className="min-h-screen flex bg-[#F4F6F8] text-slate-900">
      {/* Sidebar */}
      <aside className="hidden md:flex w-60 shrink-0 flex-col bg-[#0F172A] text-slate-300 border-r border-slate-800">
        <div className="h-16 px-5 flex items-center gap-3 border-b border-white/10">
          <BrandLogo
            mark={branding.logoMark}
            logoDataUrl={branding.logoDataUrl}
            accentColor={accent}
            size={32}
            inverted
            alt={`${branding.brandName} logo`}
          />
          <div className="min-w-0">
            <div className="text-sm font-semibold text-white truncate">{branding.brandName}</div>
            <div className="text-[11px] text-slate-400 truncate">
              {branding.organizationName || 'RDP Gateway'}
            </div>
          </div>
        </div>

        <nav className="flex-1 p-3 space-y-1">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setTab(item.id)}
                className={`w-full h-10 px-3 rounded-md text-[13px] font-medium flex items-center gap-2.5 transition-colors cursor-pointer whitespace-nowrap ${
                  active
                    ? 'text-white bg-white/12'
                    : 'text-slate-400 hover:text-white hover:bg-white/6'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span className="truncate">{item.label}</span>
              </button>
            );
          })}
          {canChangePassword && (
            <button
              type="button"
              onClick={() => setShowChangePassword(true)}
              className="w-full h-10 px-3 rounded-md text-[13px] font-medium flex items-center gap-2.5 transition-colors cursor-pointer whitespace-nowrap text-slate-400 hover:text-white hover:bg-white/6"
            >
              <KeyRound className="w-4 h-4 shrink-0" />
              <span className="truncate">Change password</span>
            </button>
          )}
        </nav>

        <div className="p-4 border-t border-white/10 space-y-3">
          {openServers.length > 0 && (
            <button
              type="button"
              onClick={() => setActiveClientId(openServers[0].id)}
              className="w-full h-9 px-3 rounded-md text-xs font-medium text-white flex items-center justify-center gap-2 cursor-pointer whitespace-nowrap"
              style={{ backgroundColor: accent }}
            >
              <Monitor className="w-3.5 h-3.5" />
              <span>Resume session ({openServers.length})</span>
            </button>
          )}
          <div className="flex items-center justify-between gap-2 text-xs">
            <div className="min-w-0">
              <div className="font-medium text-white truncate">
                {user.displayName || user.username}
              </div>
              <div className="text-[11px] text-slate-400 truncate">
                {isAdmin ? 'Administrator' : 'Standard user'}
              </div>
            </div>
            <div className="flex items-center gap-0.5 shrink-0">
              <button
                type="button"
                onClick={handleLogout}
                title="Sign out"
                aria-label="Sign out"
                className="p-2 rounded text-slate-400 hover:text-white hover:bg-white/10 cursor-pointer shrink-0"
              >
                <LogOut className="w-4 h-4" />
              </button>
            </div>
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Bar */}
        <header className="h-16 shrink-0 bg-white border-b border-slate-200 px-5 lg:px-8 flex items-center justify-between gap-4 sticky top-0 z-20">
          <div className="flex items-center gap-3 min-w-0">
            <span className="md:hidden">
              <BrandLogo
                mark={branding.logoMark}
                logoDataUrl={branding.logoDataUrl}
                accentColor={accent}
                size={28}
              />
            </span>
            <div className="text-sm font-medium text-slate-500 truncate whitespace-nowrap">
              <span>{branding.brandName}</span>
              <span className="mx-2 text-slate-300">/</span>
              <span className="text-slate-900 font-semibold">
                {navItems.find((n) => n.id === tab)?.label}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {tab === 'servers' && isAdmin && (
              <button
                type="button"
                onClick={() => {
                  setEditingServer(null);
                  setModalOpen(true);
                }}
                className="h-9 px-4 rounded-md text-xs font-semibold text-white inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap shrink-0"
                style={{ backgroundColor: accent }}
              >
                <Plus className="w-3.5 h-3.5" />
                <span>Add server</span>
              </button>
            )}
            {canChangePassword && (
              <button
                type="button"
                onClick={() => setShowChangePassword(true)}
                title="Change password"
                aria-label="Change password"
                className="md:hidden h-9 w-9 rounded-md text-slate-700 border border-slate-300 inline-flex items-center justify-center cursor-pointer shrink-0"
              >
                <KeyRound className="w-3.5 h-3.5" />
              </button>
            )}
            <button
              type="button"
              onClick={handleLogout}
              className="md:hidden h-9 px-3 rounded-md text-xs font-medium text-slate-700 border border-slate-300 cursor-pointer whitespace-nowrap"
            >
              Sign out
            </button>
          </div>
        </header>

        {/* Mobile Tab Strip */}
        <div className="md:hidden flex items-center gap-1 px-4 py-2 bg-white border-b border-slate-200 overflow-x-auto">
          {navItems.map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => setTab(item.id)}
              className={`h-8 px-3 rounded text-xs font-medium whitespace-nowrap shrink-0 cursor-pointer ${
                tab === item.id ? 'bg-slate-900 text-white' : 'text-slate-600'
              }`}
            >
              {item.label}
            </button>
          ))}
        </div>

        {/* Viewport */}
        <main className="flex-1 p-5 lg:p-8 max-w-[1280px] w-full mx-auto space-y-6">
          {bannerNotice && (
            <div
              className={`text-xs font-medium px-4 py-2.5 rounded-md border flex items-center justify-between gap-3 ${
                bannerNotice.type === 'ok'
                  ? 'bg-emerald-50 text-emerald-900 border-emerald-200'
                  : 'bg-amber-50 text-amber-900 border-amber-200'
              }`}
            >
              <span>{bannerNotice.text}</span>
              <button
                type="button"
                onClick={() => setBannerNotice(null)}
                className="text-xs underline underline-offset-2 cursor-pointer whitespace-nowrap"
              >
                Dismiss
              </button>
            </div>
          )}

          <div key={tab} className="animate-smooth-in">
          {/* ── Servers View ── */}
          {tab === 'servers' && (
            <div className="space-y-6">
              <div className="flex flex-wrap items-end justify-between gap-4">
                <div>
                  <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
                    Remote desktops and servers
                  </h1>
                  <div className="text-sm text-slate-600 mt-1 flex flex-wrap items-center gap-2">
                    <span className="tabular-nums">{servers.length} configured hosts</span>
                    <span aria-hidden="true">·</span>
                    <span className="tabular-nums">{sessions.length} active sessions</span>
                  </div>
                </div>

                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={refreshCurrentTab}
                    aria-label="Refresh servers"
                    className="h-9 w-9 rounded-md border border-slate-300 bg-white text-slate-600 hover:bg-slate-50 inline-flex items-center justify-center cursor-pointer"
                  >
                    <RefreshCw className="w-3.5 h-3.5" />
                  </button>
                  <div className="flex items-center p-0.5 bg-slate-200/70 rounded-md">
                    <button
                      type="button"
                      onClick={() => setViewMode('grid')}
                      aria-label="Grid view"
                      className={`h-8 w-8 rounded inline-flex items-center justify-center cursor-pointer ${
                        viewMode === 'grid' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600'
                      }`}
                    >
                      <LayoutGrid className="w-3.5 h-3.5" />
                    </button>
                    <button
                      type="button"
                      onClick={() => setViewMode('table')}
                      aria-label="Table view"
                      className={`h-8 w-8 rounded inline-flex items-center justify-center cursor-pointer ${
                        viewMode === 'table' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600'
                      }`}
                    >
                      <List className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>
              </div>

              {/* Filter & Search Bar */}
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-1 p-1 bg-slate-200/60 rounded-lg overflow-x-auto">
                  {GROUPS.map((g) => (
                    <button
                      key={g}
                      type="button"
                      onClick={() => setGroupFilter(g)}
                      className={`h-8 px-3 rounded-md text-xs font-medium transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
                        groupFilter === g
                          ? 'bg-white text-slate-900 shadow-xs'
                          : 'text-slate-600 hover:text-slate-900'
                      }`}
                    >
                      {g}
                    </button>
                  ))}
                </div>

                <div className="relative w-full sm:w-72">
                  <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    type="search"
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                    placeholder="Filter by name or hostname"
                    className="w-full h-9 pl-9 pr-3 text-xs bg-white border border-slate-300 rounded-md focus:outline-none"
                  />
                </div>
              </div>

              {/* Empty State */}
              {filteredServers.length === 0 ? (
                <div className="bg-white border border-slate-200 rounded-lg p-12 text-center space-y-3">
                  <Monitor className="w-8 h-8 text-slate-400 mx-auto" />
                  <h2 className="text-base font-semibold text-slate-900">No matching servers</h2>
                  <p className="text-sm text-slate-500 max-w-sm mx-auto">
                    {isAdmin
                      ? 'Add a remote Windows or Linux xRDP host to launch browser sessions and export gateway .rdp profiles.'
                      : 'No remote servers are assigned to your account yet. Ask an administrator to grant access.'}
                  </p>
                  {isAdmin && (
                    <button
                      type="button"
                      onClick={() => {
                        setEditingServer(null);
                        setModalOpen(true);
                      }}
                      className="h-9 px-4 rounded-md text-xs font-semibold text-white cursor-pointer"
                      style={{ backgroundColor: accent }}
                    >
                      Add first server
                    </button>
                  )}
                </div>
              ) : viewMode === 'grid' ? (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  {filteredServers.map((srv) => {
                    const probing = Boolean(probingIds[srv.id]);
                    return (
                      <article
                        key={srv.id}
                        className="bg-white border border-slate-200 rounded-lg p-5 flex flex-col justify-between gap-4 hover:border-slate-300 transition-colors"
                      >
                        <div className="space-y-2.5">
                          <div className="flex items-start justify-between gap-3">
                            <div className="min-w-0">
                              <h2 className="text-base font-semibold text-slate-900 truncate">
                                {srv.name}
                              </h2>
                              <div className="text-xs font-mono text-slate-500 truncate mt-0.5">
                                {srv.hostname}:{srv.port}
                              </div>
                            </div>
                            {isAdmin && (
                              <div className="flex items-center gap-1 shrink-0">
                                <button
                                  type="button"
                                  onClick={() => {
                                    setEditingServer(srv);
                                    setModalOpen(true);
                                  }}
                                  aria-label={`Edit ${srv.name}`}
                                  className="p-1.5 rounded text-slate-400 hover:text-slate-800 hover:bg-slate-100 cursor-pointer"
                                >
                                  <Pencil className="w-3.5 h-3.5" />
                                </button>
                                <button
                                  type="button"
                                  onClick={() => handleDeleteServer(srv)}
                                  aria-label={`Delete ${srv.name}`}
                                  className="p-1.5 rounded text-slate-400 hover:text-red-700 hover:bg-red-50 cursor-pointer"
                                >
                                  <Trash2 className="w-3.5 h-3.5" />
                                </button>
                              </div>
                            )}
                          </div>

                          {srv.description && (
                            <p className="text-xs text-slate-600 leading-relaxed line-clamp-2">
                              {srv.description}
                            </p>
                          )}

                          <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-slate-500">
                            <span>{srv.group}</span>
                            <span aria-hidden="true">·</span>
                            <span>
                              {srv.osProfile === 'linux-desktop'
                                ? 'Linux xRDP'
                                : srv.osProfile === 'windows-server'
                                  ? 'Windows Server'
                                  : 'Windows Desktop'}
                            </span>
                            <span aria-hidden="true">·</span>
                            <span>
                              {srv.securityLevel === 'nla-required'
                                ? 'NLA enforced'
                                : srv.securityLevel === 'tls-encrypted'
                                  ? 'TLS'
                                  : 'Negotiate'}
                            </span>
                            {srv.lastProbe && (
                              <>
                                <span aria-hidden="true">·</span>
                                <span
                                  className={
                                    srv.lastProbe.reachable
                                      ? 'text-emerald-700 font-medium'
                                      : 'text-amber-700 font-medium'
                                  }
                                >
                                  {srv.lastProbe.status.replace('-', ' ')}
                                  {srv.lastProbe.latencyMs !== null
                                    ? ` (${srv.lastProbe.latencyMs}ms)`
                                    : ''}
                                </span>
                              </>
                            )}
                          </div>
                        </div>

                        <div className="pt-3 border-t border-slate-100 flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2">
                            <button
                              type="button"
                              onClick={() => handleLaunchClient(srv)}
                              className="h-9 px-3.5 rounded-md text-xs font-semibold text-white inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
                              style={{ backgroundColor: accent }}
                            >
                              <Monitor className="w-3.5 h-3.5" />
                              <span>Connect</span>
                            </button>
                            <button
                              type="button"
                              onClick={() => handleDownloadRdp(srv)}
                              className="h-9 px-3 rounded-md text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
                            >
                              <Download className="w-3.5 h-3.5" />
                              <span>.rdp file</span>
                            </button>
                          </div>

                          <button
                            type="button"
                            onClick={() => handleProbeServer(srv)}
                            disabled={probing}
                            className="h-9 px-3 rounded-md text-xs font-medium text-slate-600 hover:text-slate-900 hover:bg-slate-100 inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50 whitespace-nowrap"
                          >
                            <Activity className="w-3.5 h-3.5" />
                            <span>{probing ? 'Testing...' : 'Test port'}</span>
                          </button>
                        </div>
                      </article>
                    );
                  })}
                </div>
              ) : (
                <div className="bg-white border border-slate-200 rounded-lg overflow-x-auto">
                  <table className="w-full text-left border-collapse">
                    <thead>
                      <tr className="border-b border-slate-200 text-xs font-medium text-slate-500">
                        <th className="py-3 px-4">Server</th>
                        <th className="py-3 px-4">Endpoint</th>
                        <th className="py-3 px-4">Group</th>
                        <th className="py-3 px-4">Last probe</th>
                        <th className="py-3 px-4">Last connected</th>
                        <th className="py-3 px-4 text-right">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100 text-xs">
                      {filteredServers.map((srv) => (
                        <tr key={srv.id} className="hover:bg-slate-50/70">
                          <td className="py-3 px-4 font-semibold text-slate-900">{srv.name}</td>
                          <td className="py-3 px-4 font-mono text-slate-600">
                            {srv.hostname}:{srv.port}
                          </td>
                          <td className="py-3 px-4 text-slate-600">{srv.group}</td>
                          <td className="py-3 px-4 text-slate-600 capitalize">
                            {srv.lastProbe ? srv.lastProbe.status.replace('-', ' ') : 'Not tested'}
                          </td>
                          <td className="py-3 px-4 text-slate-500 tabular-nums">
                            {formatRelativeTime(srv.lastConnectedAt)}
                          </td>
                          <td className="py-3 px-4 text-right whitespace-nowrap">
                            <button
                              type="button"
                              onClick={() => handleLaunchClient(srv)}
                              className="h-7 px-3 rounded text-xs font-semibold text-white mr-1.5 cursor-pointer"
                              style={{ backgroundColor: accent }}
                            >
                              Connect
                            </button>
                            <button
                              type="button"
                              onClick={() => handleDownloadRdp(srv)}
                              className="h-7 px-2.5 rounded text-xs font-medium text-slate-700 border border-slate-300 bg-white mr-1.5 cursor-pointer"
                            >
                              .rdp
                            </button>
                            {isAdmin && (
                              <button
                                type="button"
                                onClick={() => {
                                  setEditingServer(srv);
                                  setModalOpen(true);
                                }}
                                className="h-7 px-2 rounded text-slate-500 hover:text-slate-900 cursor-pointer"
                              >
                                Edit
                              </button>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          {/* ── Active Sessions View ── */}
          {tab === 'sessions' && (
            <div className="space-y-5">
              <div className="flex items-end justify-between gap-4">
                <div>
                  <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
                    Active gateway sessions
                  </h1>
                  <p className="text-sm text-slate-600 mt-1">
                    Live WebSocket RDP broker channels currently connected to the server.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={refreshCurrentTab}
                  className="h-9 px-3.5 rounded-md text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 inline-flex items-center gap-1.5 cursor-pointer"
                >
                  <RefreshCw className="w-3.5 h-3.5" />
                  <span>Refresh</span>
                </button>
              </div>

              {sessions.length === 0 ? (
                <div className="bg-white border border-slate-200 rounded-lg p-12 text-center space-y-2">
                  <Activity className="w-7 h-7 text-slate-400 mx-auto" />
                  <h2 className="text-base font-semibold text-slate-900">No active sessions</h2>
                  <p className="text-sm text-slate-500">
                    Connect to a remote server from the Remote servers tab to open a live gateway session.
                  </p>
                </div>
              ) : (
                <div className="bg-white border border-slate-200 rounded-lg overflow-x-auto">
                  <table className="w-full text-left border-collapse">
                    <thead>
                      <tr className="border-b border-slate-200 text-xs font-medium text-slate-500">
                        <th className="py-3 px-4">Session</th>
                        <th className="py-3 px-4">Target host</th>
                        <th className="py-3 px-4">User</th>
                        <th className="py-3 px-4">Duration</th>
                        <th className="py-3 px-4 text-right">Events</th>
                        <th className="py-3 px-4 text-right">Action</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100 text-xs">
                      {sessions.map((s) => (
                        <tr key={s.id} className="hover:bg-slate-50/70">
                          <td className="py-3 px-4 font-mono text-slate-800">{s.id}</td>
                          <td className="py-3 px-4">
                            <div className="font-semibold text-slate-900">{s.serverName}</div>
                            <div className="font-mono text-slate-500">
                              {s.hostname}:{s.port}
                            </div>
                          </td>
                          <td className="py-3 px-4 text-slate-700">
                            {s.domain ? `${s.domain}\\` : ''}
                            {s.username}
                          </td>
                          <td className="py-3 px-4 font-mono tabular-nums text-slate-600">
                            {formatDuration(s.startedAt)}
                          </td>
                          <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-600">
                            {s.inputEventsCount + s.clipboardCount}
                          </td>
                          <td className="py-3 px-4 text-right">
                            <button
                              type="button"
                              onClick={() => handleTerminateSession(s.id)}
                              className="h-7 px-3 rounded text-xs font-medium text-red-700 bg-red-50 hover:bg-red-100 border border-red-200 cursor-pointer"
                            >
                              Terminate
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          {/* ── Accounts Management View ── */}
          {tab === 'accounts' && isAdmin && (
            <AccountsView
              token={token}
              currentUser={user}
              users={users}
              servers={servers}
              loginDomains={authStatus.loginDomains ?? []}
              ldapDomains={authStatus.ldap?.enabled ? authStatus.ldap.domains : []}
              defaultDomain={branding.defaultDomain || ''}
              accentColor={accent}
              onRefresh={async () => {
                try {
                  const [nextUsers, nextServers, nextStatus, nextBranding] = await Promise.all([
                    api.getUsers(token),
                    api.getServers(token),
                    api.getAuthStatus(),
                    api.getBranding(),
                  ]);
                  setUsers(nextUsers);
                  setServers(nextServers);
                  setAuthStatus(nextStatus);
                  setBranding(nextBranding);
                  api.getAudit(token).then(setAuditLog).catch(() => {});
                } catch (err) {
                  handleAuthError(err);
                }
              }}
              onNotify={(notice) => setBannerNotice(notice)}
            />
          )}

          {/* ── Audit Log View ── */}
          {tab === 'audit' && isAdmin && (
            <div className="space-y-5">
              <div className="flex flex-wrap items-end justify-between gap-4">
                <div>
                  <h1 className="text-2xl font-semibold tracking-tight text-slate-900">Audit log</h1>
                  <p className="text-sm text-slate-600 mt-1">
                    Recorded gateway sign-ins, server updates, port checks, session events, and branding changes.
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={handleExportAuditCsv}
                    className="h-9 px-3.5 rounded-md text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 inline-flex items-center gap-1.5 cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5" />
                    <span>Export CSV</span>
                  </button>
                  <button
                    type="button"
                    onClick={refreshCurrentTab}
                    className="h-9 px-3.5 rounded-md text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 inline-flex items-center gap-1.5 cursor-pointer"
                  >
                    <RefreshCw className="w-3.5 h-3.5" />
                    <span>Refresh</span>
                  </button>
                </div>
              </div>

              {auditLog.length === 0 ? (
                <div className="bg-white border border-slate-200 rounded-lg p-12 text-center text-sm text-slate-500">
                  No audit events recorded yet.
                </div>
              ) : (
                <div className="bg-white border border-slate-200 rounded-lg overflow-x-auto">
                  <table className="w-full text-left border-collapse">
                    <thead>
                      <tr className="border-b border-slate-200 text-xs font-medium text-slate-500">
                        <th className="py-3 px-4">Time</th>
                        <th className="py-3 px-4">Actor</th>
                        <th className="py-3 px-4">Action</th>
                        <th className="py-3 px-4">Target</th>
                        <th className="py-3 px-4">Outcome</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100 text-xs">
                      {auditLog.map((entry) => (
                        <tr key={entry.id} className="hover:bg-slate-50/70">
                          <td className="py-2.5 px-4 font-mono tabular-nums text-slate-500 whitespace-nowrap">
                            {new Date(entry.timestamp).toLocaleString()}
                          </td>
                          <td className="py-2.5 px-4 font-medium text-slate-900">{entry.actor}</td>
                          <td className="py-2.5 px-4 text-slate-700">{entry.action}</td>
                          <td className="py-2.5 px-4 font-mono text-slate-600">{entry.target}</td>
                          <td
                            className={`py-2.5 px-4 capitalize font-medium ${
                              entry.outcome === 'success'
                                ? 'text-emerald-700'
                                : entry.outcome === 'failure'
                                  ? 'text-red-700'
                                  : 'text-amber-700'
                            }`}
                          >
                            {entry.outcome}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          {/* ── SSO & Custom 2FA Configuration ── */}
          {tab === 'auth' && isAdmin && (
            <AuthSecurityView
              token={token}
              accentColor={accent}
              loginDomains={authStatus.loginDomains ?? []}
              onUpdated={async () => {
                try {
                  const [nextStatus, nextAudit, nextUsers, nextBranding] = await Promise.all([
                    api.getAuthStatus(),
                    api.getAudit(token),
                    api.getUsers(token),
                    api.getBranding(),
                  ]);
                  setAuthStatus(nextStatus);
                  setAuditLog(nextAudit);
                  setUsers(nextUsers);
                  setBranding(nextBranding);
                } catch {
                  // ignore refresh errors
                }
              }}
              onResetAll={async () => {
                setToken(null);
                setUser(null);
                setServers([]);
                setSessions([]);
                setUsers([]);
                setAuditLog([]);
                setOpenSessionIds([]);
                setActiveClientId(null);
                setShowChangePassword(false);
                setTab('servers');
                setBannerNotice(null);
                try {
                  const [nextBrand, nextStatus] = await Promise.all([
                    api.getBranding(),
                    api.getAuthStatus(),
                  ]);
                  setBranding(nextBrand);
                  setAuthStatus(nextStatus);
                } catch {
                  // ignore refresh errors
                }
              }}
              onNotify={(notice) => setBannerNotice(notice)}
              onAuthError={handleAuthError}
            />
          )}

          {/* ── Custom Branding Studio ── */}
          {tab === 'branding' && isAdmin && (
            <BrandingStudio
              branding={branding}
              authStatus={authStatus}
              onSave={async (next) => {
                const saved = await api.updateBranding(token, next);
                setBranding(saved);
                api.getAudit(token).then(setAuditLog).catch(() => {});
              }}
              onReset={async () => {
                const reset = await api.resetBranding(token);
                setBranding(reset);
                api.getAudit(token).then(setAuditLog).catch(() => {});
                return reset;
              }}
            />
          )}
          </div>
        </main>
      </div>

      {/* Add / Edit Server Modal */}
      {modalOpen && isAdmin && (
        <ServerModal
          initial={editingServer}
          accentColor={accent}
          onClose={() => {
            setModalOpen(false);
            setEditingServer(null);
          }}
          onSave={handleSaveServer}
        />
      )}

      {/* Self-service Change Password Modal */}
      {(showChangePassword || user.mustChangePassword) && canChangePassword && (
        <ChangePasswordModal
          token={token}
          accentColor={accent}
          required={Boolean(user.mustChangePassword)}
          onClose={() => setShowChangePassword(false)}
          onChanged={(freshToken) => {
            setToken(freshToken);
            setUser((prev) => (prev ? { ...prev, mustChangePassword: false } : prev));
            setShowChangePassword(false);
            setBannerNotice({ type: 'ok', text: 'Your password has been updated.' });
          }}
        />
      )}

      {/* Interactive Branded Web RDP Client Overlay */}
      {activeClientServer && (
        <RdpClientSession
          server={activeClientServer}
          openServers={openServers}
          branding={branding}
          token={token}
          isAdmin={isAdmin}
          guacdEnabled={authStatus.guacdEnabled}
          onSelectTab={(id) => setActiveClientId(id)}
          onDisconnect={handleDisconnectClient}
          onBackToPortal={() => setActiveClientId(null)}
          onServerUpdated={(updated) =>
            setServers((prev) => prev.map((s) => (s.id === updated.id ? updated : s)))
          }
        />
      )}
    </div>
  );
}
