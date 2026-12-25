import { useState, type FormEvent } from 'react';
import {
  Check,
  Globe,
  KeyRound,
  Pencil,
  Plus,
  Shield,
  Trash2,
  UserCheck,
  UserX,
  Users,
  X,
} from 'lucide-react';
import type { AuthUser, RemoteServer, UserAccount, UserRole } from '../types';
import { api } from '../lib/api';
import { formatRelativeTime } from '../lib/brandTheme';

interface AccountsViewProps {
  token: string;
  currentUser: AuthUser;
  users: UserAccount[];
  servers: RemoteServer[];
  loginDomains: string[];
  ldapDomains?: string[];
  defaultDomain: string;
  accentColor: string;
  onRefresh: () => Promise<void>;
  onNotify: (notice: { type: 'ok' | 'err'; text: string }) => void;
}

const USERNAME_RE = /^[a-zA-Z0-9._-]{3,32}$/;
const DOMAIN_RE = /^[a-zA-Z0-9._-]{1,64}$/;

function checkPasswordClient(password: string): string | null {
  if (password.length < 10) return 'Password must be at least 10 characters.';
  if (password.length > 128) return 'Password must be 128 characters or fewer.';
  const hasMix = /[a-z]/.test(password) && /[A-Z]/.test(password) && /\d/.test(password);
  if (password.length < 14 && !hasMix) {
    return 'Include uppercase, lowercase, and a number (or use 14+ characters).';
  }
  return null;
}

export function AccountsView({
  token,
  currentUser,
  users,
  servers,
  loginDomains,
  ldapDomains = [],
  defaultDomain,
  accentColor,
  onRefresh,
  onNotify,
}: AccountsViewProps) {
  const formatDomainLabel = (d: string) =>
    ldapDomains.some((ld) => ld.toLowerCase() === d.toLowerCase()) ? `LDAP:${d}` : d;
  const [modalMode, setModalMode] = useState<'create' | 'edit' | null>(null);
  const [editing, setEditing] = useState<UserAccount | null>(null);
  const [resetTarget, setResetTarget] = useState<UserAccount | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<UserAccount | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  // Managed sign-in domains state
  const [newDomain, setNewDomain] = useState('');
  const [domainsBusy, setDomainsBusy] = useState(false);

  // Create / Edit form fields
  const [username, setUsername] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [domain, setDomain] = useState(defaultDomain);
  const [password, setPassword] = useState('');
  const [role, setRole] = useState<UserRole>('user');
  const [allServers, setAllServers] = useState(true);
  const [selectedServerIds, setSelectedServerIds] = useState<string[]>([]);
  const [allDomains, setAllDomains] = useState(loginDomains.length === 0);
  const [selectedDomains, setSelectedDomains] = useState<string[]>(
    loginDomains.length > 0 ? [loginDomains[0]] : [],
  );
  const [mustChangePassword, setMustChangePassword] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  // Reset password fields
  const [resetPassword, setResetPassword] = useState('');
  const [resetMustChange, setResetMustChange] = useState(true);
  const [resetError, setResetError] = useState<string | null>(null);

  function openCreate() {
    setEditing(null);
    setUsername('');
    setDisplayName('');
    setDomain(loginDomains[0] || defaultDomain);
    setPassword('');
    setRole('user');
    setAllServers(true);
    setSelectedServerIds([]);
    setAllDomains(loginDomains.length === 0);
    setSelectedDomains(loginDomains.length > 0 ? [loginDomains[0]] : []);
    setMustChangePassword(false);
    setFormError(null);
    setModalMode('create');
  }

  function openEdit(account: UserAccount) {
    setEditing(account);
    setUsername(account.username);
    setDisplayName(account.displayName);
    setDomain(account.domain);
    setPassword('');
    setRole(account.role);
    const hasAllServers = account.role === 'admin' || account.allowedServerIds.includes('*');
    setAllServers(hasAllServers);
    setSelectedServerIds(hasAllServers ? [] : account.allowedServerIds);
    const hasAllDomains = account.role === 'admin' || account.allowedDomains.includes('*');
    setAllDomains(hasAllDomains);
    setSelectedDomains(
      hasAllDomains
        ? []
        : account.allowedDomains.filter(
            (d) =>
              loginDomains.length === 0 ||
              loginDomains.some((ld) => ld.toLowerCase() === d.toLowerCase()),
          ),
    );
    setMustChangePassword(account.mustChangePassword);
    setFormError(null);
    setModalMode('edit');
  }

  function toggleServerId(id: string) {
    setSelectedServerIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
    );
  }

  function toggleAllowedDomain(item: string) {
    setSelectedDomains((prev) =>
      prev.some((d) => d.toLowerCase() === item.toLowerCase())
        ? prev.filter((d) => d.toLowerCase() !== item.toLowerCase())
        : [...prev, item],
    );
  }

  async function handleAddDomain(e: FormEvent) {
    e.preventDefault();
    const trimmed = newDomain.trim();
    if (!DOMAIN_RE.test(trimmed)) {
      onNotify({
        type: 'err',
        text: 'Domain must be 1–64 characters using letters, numbers, dots, underscores, or hyphens.',
      });
      return;
    }
    if (loginDomains.some((d) => d.toLowerCase() === trimmed.toLowerCase())) {
      onNotify({ type: 'err', text: `"${trimmed}" is already in the sign-in domains list.` });
      return;
    }
    setDomainsBusy(true);
    try {
      const next = [...loginDomains, trimmed];
      await api.updateDomains(token, next);
      setNewDomain('');
      await onRefresh();
      onNotify({ type: 'ok', text: `Added sign-in domain "${trimmed}".` });
    } catch (err) {
      onNotify({
        type: 'err',
        text: err instanceof Error ? err.message : 'Unable to add domain.',
      });
    } finally {
      setDomainsBusy(false);
    }
  }

  async function handleRemoveDomain(target: string) {
    setDomainsBusy(true);
    try {
      const next = loginDomains.filter((d) => d.toLowerCase() !== target.toLowerCase());
      await api.updateDomains(token, next);
      await onRefresh();
      onNotify({
        type: 'ok',
        text: `Removed sign-in domain "${target}". Any restricted sessions on that domain were closed.`,
      });
    } catch (err) {
      onNotify({
        type: 'err',
        text: err instanceof Error ? err.message : 'Unable to remove domain.',
      });
    } finally {
      setDomainsBusy(false);
    }
  }

  async function handleSaveAccount(e: FormEvent) {
    e.preventDefault();
    setFormError(null);

    const allowedServerIds = role === 'admin' || allServers ? ['*'] : selectedServerIds;
    if (role !== 'admin' && !allServers && allowedServerIds.length === 0) {
      setFormError('Select at least one remote server, or allow access to all servers.');
      return;
    }

    const allowedDomains = role === 'admin' || allDomains ? ['*'] : selectedDomains;
    if (loginDomains.length > 0 && role !== 'admin' && !allDomains && allowedDomains.length === 0) {
      setFormError('Select at least one allowed sign-in domain for this user.');
      return;
    }

    const primaryDomain =
      loginDomains.length > 0
        ? allowedDomains.includes('*')
          ? loginDomains[0]
          : allowedDomains[0] || ''
        : domain.trim();

    if (modalMode === 'create') {
      const trimmedUser = username.trim();
      if (!USERNAME_RE.test(trimmedUser)) {
        setFormError('Username must be 3–32 characters (letters, numbers, ., _, -).');
        return;
      }
      const pwdErr = checkPasswordClient(password);
      if (pwdErr) {
        setFormError(pwdErr);
        return;
      }
      setSubmitting(true);
      try {
        await api.createUser(token, {
          username: trimmedUser,
          displayName: displayName.trim() || trimmedUser,
          domain: primaryDomain,
          allowedDomains,
          password,
          role,
          allowedServerIds,
          mustChangePassword,
        });
        setModalMode(null);
        setPassword('');
        await onRefresh();
        onNotify({ type: 'ok', text: `Created account "${trimmedUser}".` });
      } catch (err) {
        setFormError(err instanceof Error ? err.message : 'Unable to create account.');
      } finally {
        setSubmitting(false);
      }
      return;
    }

    if (modalMode === 'edit' && editing) {
      setSubmitting(true);
      try {
        await api.updateUser(token, editing.id, {
          displayName: displayName.trim() || editing.username,
          domain: primaryDomain,
          allowedDomains,
          role,
          allowedServerIds,
          mustChangePassword,
        });
        setModalMode(null);
        await onRefresh();
        onNotify({ type: 'ok', text: `Updated account "${editing.username}".` });
      } catch (err) {
        setFormError(err instanceof Error ? err.message : 'Unable to update account.');
      } finally {
        setSubmitting(false);
      }
    }
  }

  async function handleToggleStatus(account: UserAccount) {
    setBusyId(account.id);
    try {
      const nextStatus = account.status === 'active' ? 'disabled' : 'active';
      await api.updateUser(token, account.id, { status: nextStatus });
      await onRefresh();
      onNotify({
        type: 'ok',
        text: `${account.username} is now ${nextStatus === 'active' ? 'active' : 'disabled'}.`,
      });
    } catch (err) {
      onNotify({
        type: 'err',
        text: err instanceof Error ? err.message : 'Unable to update account status.',
      });
    } finally {
      setBusyId(null);
    }
  }

  async function handleResetPassword(e: FormEvent) {
    e.preventDefault();
    if (!resetTarget) return;
    setResetError(null);
    const pwdErr = checkPasswordClient(resetPassword);
    if (pwdErr) {
      setResetError(pwdErr);
      return;
    }
    setSubmitting(true);
    try {
      await api.resetUserPassword(token, resetTarget.id, {
        password: resetPassword,
        mustChangePassword: resetMustChange,
      });
      const name = resetTarget.username;
      setResetTarget(null);
      setResetPassword('');
      await onRefresh();
      onNotify({ type: 'ok', text: `Password reset for "${name}". Active sessions revoked.` });
    } catch (err) {
      setResetError(err instanceof Error ? err.message : 'Unable to reset password.');
    } finally {
      setSubmitting(false);
    }
  }

  async function handleConfirmDelete() {
    if (!deleteTarget) return;
    setBusyId(deleteTarget.id);
    try {
      await api.deleteUser(token, deleteTarget.id);
      const name = deleteTarget.username;
      setDeleteTarget(null);
      await onRefresh();
      onNotify({ type: 'ok', text: `Deleted account "${name}".` });
    } catch (err) {
      onNotify({
        type: 'err',
        text: err instanceof Error ? err.message : 'Unable to delete account.',
      });
    } finally {
      setBusyId(null);
    }
  }

  return (
    <div className="max-w-6xl mx-auto space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-900">Accounts</h1>
          <p className="text-sm text-slate-500">
            Create and manage portal logins, roles, password rules, and server access.
          </p>
        </div>
        <button
          type="button"
          onClick={openCreate}
          className="h-9 px-3.5 rounded-md text-xs font-semibold text-white inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap shrink-0 self-start sm:self-auto"
          style={{ backgroundColor: accentColor }}
        >
          <Plus className="w-3.5 h-3.5" />
          <span>New account</span>
        </button>
      </div>

      <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
          <div className="space-y-1">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
              <Globe className="w-4 h-4 text-slate-500" />
              <span>Managed sign-in domains</span>
              <span className="text-xs font-mono font-normal text-slate-500 tabular-nums">
                ({loginDomains.length})
              </span>
            </div>
            <p className="text-xs text-slate-500 leading-relaxed">
              {loginDomains.length === 0
                ? 'No managed domains configured yet. Add one domain to lock the sign-in Domain field, or add multiple domains to show a selector on sign-in.'
                : loginDomains.length === 1
                  ? 'One domain is configured, so the sign-in page Domain field is hardcoded to it.'
                  : 'Multiple domains are configured. The sign-in page displays a dropdown, and users can only sign in from domains assigned below.'}
            </p>
          </div>
          <form onSubmit={handleAddDomain} className="flex items-center gap-2 shrink-0">
            <input
              type="text"
              value={newDomain}
              onChange={(e) => setNewDomain(e.target.value)}
              placeholder="e.g. CORP or corp.local"
              aria-label="New sign-in domain"
              className="w-48 h-9 px-3 text-xs font-mono text-slate-900 bg-white border border-slate-300 rounded-md focus:outline-none focus-visible:ring-2 transition-colors"
              style={{ ['--tw-ring-color' as string]: accentColor }}
            />
            <button
              type="submit"
              disabled={domainsBusy || !newDomain.trim()}
              className="h-9 px-3.5 rounded-md text-xs font-semibold text-white inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50 whitespace-nowrap shrink-0 transition-opacity duration-150"
              style={{ backgroundColor: accentColor }}
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Add domain</span>
            </button>
          </form>
        </div>

        {loginDomains.length > 0 && (
          <div className="flex flex-wrap gap-2 pt-1">
            {loginDomains.map((d) => (
              <div
                key={d}
                className="inline-flex items-center gap-2 px-3 py-1.5 rounded-md border border-slate-200 bg-slate-50 text-xs font-mono text-slate-800 transition-colors duration-150"
              >
                <span>{formatDomainLabel(d)}</span>
                <button
                  type="button"
                  disabled={domainsBusy}
                  onClick={() => handleRemoveDomain(d)}
                  title={`Remove ${d}`}
                  aria-label={`Remove ${d}`}
                  className="text-slate-400 hover:text-red-600 transition-colors cursor-pointer disabled:opacity-40"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 border-b border-slate-200 text-slate-500 font-medium">
              <tr>
                <th className="px-4 py-3 whitespace-nowrap">Account</th>
                <th className="px-4 py-3 whitespace-nowrap">Allowed domains</th>
                <th className="px-4 py-3 whitespace-nowrap">Role</th>
                <th className="px-4 py-3 whitespace-nowrap">Status</th>
                <th className="px-4 py-3 whitespace-nowrap">Server access</th>
                <th className="px-4 py-3 whitespace-nowrap">Last sign-in</th>
                <th className="px-4 py-3 text-right whitespace-nowrap">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {users.map((account) => {
                const isSelf = account.id === currentUser.id;
                const accessLabel =
                  account.role === 'admin' || account.allowedServerIds.includes('*')
                    ? 'All servers'
                    : `${account.allowedServerIds.length} assigned`;
                return (
                  <tr key={account.id} className="hover:bg-slate-50/70">
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-2.5 min-w-0">
                        <div className="w-7 h-7 rounded-md bg-slate-100 text-slate-600 flex items-center justify-center shrink-0">
                          {account.role === 'admin' ? (
                            <Shield className="w-3.5 h-3.5" />
                          ) : (
                            <Users className="w-3.5 h-3.5" />
                          )}
                        </div>
                        <div className="min-w-0">
                          <div className="font-semibold text-slate-900 truncate">
                            {account.username}
                            {isSelf ? (
                              <span className="ml-1.5 text-[10px] font-medium text-slate-500">
                                (you)
                              </span>
                            ) : null}
                          </div>
                          <div className="text-[11px] text-slate-500 truncate">
                            {account.displayName}
                          </div>
                        </div>
                      </div>
                    </td>
                    <td className="px-4 py-3 text-slate-600">
                      {loginDomains.length === 0 ? (
                        <span className="font-mono">{account.domain || 'Any'}</span>
                      ) : account.role === 'admin' || account.allowedDomains.includes('*') ? (
                        <span>All configured</span>
                      ) : account.allowedDomains.length === 0 ? (
                        <span className="text-red-700 font-medium">None assigned</span>
                      ) : (
                        <span className="font-mono text-slate-700">
                          {account.allowedDomains.map(formatDomainLabel).join(', ')}
                        </span>
                      )}
                    </td>
                    <td className="px-4 py-3">
                      <span className="font-medium text-slate-800 capitalize">
                        {account.role}
                      </span>
                      {account.builtIn ? (
                        <span className="block text-[10px] text-slate-400">
                          {account.authSource === 'env' ? 'Env-managed' : 'Primary setup'}
                        </span>
                      ) : account.authSource === 'sso' ? (
                        <span className="block text-[10px] text-slate-400">SSO</span>
                      ) : account.authSource === 'ldap' ? (
                        <span className="block text-[10px] text-slate-400">LDAP</span>
                      ) : null}
                    </td>
                    <td className="px-4 py-3">
                      <span
                        className={`font-medium ${
                          account.status === 'active' ? 'text-emerald-700' : 'text-slate-400'
                        }`}
                      >
                        {account.status === 'active' ? 'Active' : 'Disabled'}
                      </span>
                      {account.mustChangePassword ? (
                        <span className="block text-[10px] text-amber-700">
                          Password change required
                        </span>
                      ) : null}
                    </td>
                    <td className="px-4 py-3 text-slate-600 whitespace-nowrap">{accessLabel}</td>
                    <td className="px-4 py-3 text-slate-500 whitespace-nowrap tabular-nums">
                      {account.lastLoginAt ? formatRelativeTime(account.lastLoginAt) : 'Never'}
                    </td>
                    <td className="px-4 py-3 text-right whitespace-nowrap">
                      {account.builtIn ? (
                        <span className="text-[11px] text-slate-400">Protected</span>
                      ) : (
                        <div className="inline-flex items-center gap-1">
                          <button
                            type="button"
                            onClick={() => openEdit(account)}
                            title="Edit account"
                            className="h-7 w-7 rounded text-slate-500 hover:text-slate-900 hover:bg-slate-100 inline-flex items-center justify-center cursor-pointer"
                          >
                            <Pencil className="w-3.5 h-3.5" />
                          </button>
                          {account.authSource !== 'sso' && account.authSource !== 'ldap' && (
                            <button
                              type="button"
                              onClick={() => {
                                setResetTarget(account);
                                setResetPassword('');
                                setResetMustChange(true);
                                setResetError(null);
                              }}
                              title="Reset password"
                              className="h-7 w-7 rounded text-slate-500 hover:text-slate-900 hover:bg-slate-100 inline-flex items-center justify-center cursor-pointer"
                            >
                              <KeyRound className="w-3.5 h-3.5" />
                            </button>
                          )}
                          <button
                            type="button"
                            disabled={isSelf || busyId === account.id}
                            onClick={() => handleToggleStatus(account)}
                            title={account.status === 'active' ? 'Disable account' : 'Enable account'}
                            className="h-7 w-7 rounded text-slate-500 hover:text-slate-900 hover:bg-slate-100 disabled:opacity-35 inline-flex items-center justify-center cursor-pointer"
                          >
                            {account.status === 'active' ? (
                              <UserX className="w-3.5 h-3.5" />
                            ) : (
                              <UserCheck className="w-3.5 h-3.5" />
                            )}
                          </button>
                          <button
                            type="button"
                            disabled={isSelf || busyId === account.id}
                            onClick={() => setDeleteTarget(account)}
                            title="Delete account"
                            className="h-7 w-7 rounded text-slate-500 hover:text-red-600 hover:bg-red-50 disabled:opacity-35 inline-flex items-center justify-center cursor-pointer"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Create / Edit Account Modal */}
      {modalMode && (
        <div className="fixed inset-0 z-50 bg-slate-950/60 flex items-center justify-center p-4 overflow-y-auto">
          <form
            onSubmit={handleSaveAccount}
            className="w-full max-w-md bg-white border border-slate-200 rounded-lg shadow-2xl overflow-hidden animate-smooth-in"
          >
            <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-900">
                {modalMode === 'create' ? 'Create new account' : `Edit ${editing?.username}`}
              </h2>
              <button
                type="button"
                onClick={() => setModalMode(null)}
                className="text-slate-400 hover:text-slate-700 cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="p-5 space-y-4">
              {modalMode === 'create' && (
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Username</label>
                  <input
                    type="text"
                    required
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    placeholder="jdoe"
                    autoComplete="off"
                    className="w-full h-9 px-3 text-base sm:text-sm font-mono border border-slate-300 rounded-md focus:outline-none"
                  />
                  <div className="text-[11px] text-slate-500 mt-1">
                    3–32 characters: letters, numbers, dots, underscores, or hyphens.
                  </div>
                </div>
              )}

              <div className={loginDomains.length === 0 ? 'grid grid-cols-1 sm:grid-cols-2 gap-3' : ''}>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">
                    Display name
                  </label>
                  <input
                    type="text"
                    value={displayName}
                    onChange={(e) => setDisplayName(e.target.value)}
                    placeholder="Jane Doe"
                    className="w-full h-9 px-3 text-base sm:text-sm border border-slate-300 rounded-md focus:outline-none"
                  />
                </div>
                {loginDomains.length === 0 && (
                  <div>
                    <label className="block text-xs font-medium text-slate-700 mb-1">
                      Domain (optional)
                    </label>
                    <input
                      type="text"
                      value={domain}
                      onChange={(e) => setDomain(e.target.value)}
                      placeholder="CORP"
                      className="w-full h-9 px-3 text-base sm:text-sm font-mono border border-slate-300 rounded-md focus:outline-none"
                    />
                  </div>
                )}
              </div>

              {modalMode === 'create' && (
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Password</label>
                  <input
                    type="password"
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="At least 10 characters"
                    autoComplete="new-password"
                    className="w-full h-9 px-3 text-base sm:text-sm border border-slate-300 rounded-md focus:outline-none"
                  />
                  <div className="text-[11px] text-slate-500 mt-1">
                    10+ characters with uppercase, lowercase, and a number (or 14+ characters).
                  </div>
                </div>
              )}

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Role</label>
                <select
                  value={role}
                  onChange={(e) => setRole(e.target.value as UserRole)}
                  disabled={editing?.id === currentUser.id}
                  className="w-full h-9 px-3 text-base sm:text-sm border border-slate-300 rounded-md bg-white focus:outline-none disabled:bg-slate-100"
                >
                  <option value="user">User — connect to assigned servers only</option>
                  <option value="admin">Admin — full gateway &amp; account management</option>
                </select>
              </div>

              {loginDomains.length > 0 && (
                <div className="space-y-2">
                  <div className="text-xs font-medium text-slate-700">Allowed sign-in domains</div>
                  {role === 'admin' ? (
                    <p className="text-xs text-slate-500 bg-slate-50 border border-slate-200 rounded-md px-3 py-2">
                      Administrators can sign in from any configured domain.
                    </p>
                  ) : (
                    <>
                      <label className="flex items-center gap-2 text-xs text-slate-700 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={allDomains}
                          onChange={(e) => setAllDomains(e.target.checked)}
                        />
                        <span>Allow sign-in from all configured domains</span>
                      </label>
                      {!allDomains && (
                        <div className="max-h-36 overflow-y-auto border border-slate-200 rounded-md p-2.5 space-y-2 bg-slate-50">
                          {loginDomains.map((item) => (
                            <label
                              key={item}
                              className="flex items-center gap-2 text-xs text-slate-700 cursor-pointer"
                            >
                              <input
                                type="checkbox"
                                checked={selectedDomains.some(
                                  (d) => d.toLowerCase() === item.toLowerCase(),
                                )}
                                onChange={() => toggleAllowedDomain(item)}
                              />
                              <span className="font-mono font-medium">
                                {formatDomainLabel(item)}
                              </span>
                            </label>
                          ))}
                        </div>
                      )}
                    </>
                  )}
                </div>
              )}

              {role === 'user' && (
                <div className="space-y-2">
                  <label className="flex items-center gap-2 text-xs text-slate-700 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={allServers}
                      onChange={(e) => setAllServers(e.target.checked)}
                    />
                    <span>Allow access to all remote servers</span>
                  </label>
                  {!allServers && (
                    <div className="max-h-40 overflow-y-auto border border-slate-200 rounded-md p-2.5 space-y-2 bg-slate-50">
                      {servers.length === 0 ? (
                        <div className="text-xs text-slate-500">No server profiles configured yet.</div>
                      ) : (
                        servers.map((srv) => (
                          <label
                            key={srv.id}
                            className="flex items-center gap-2 text-xs text-slate-700 cursor-pointer"
                          >
                            <input
                              type="checkbox"
                              checked={selectedServerIds.includes(srv.id)}
                              onChange={() => toggleServerId(srv.id)}
                            />
                            <span className="truncate font-medium">{srv.name}</span>
                            <span className="font-mono text-[11px] text-slate-400 truncate">
                              {srv.hostname}
                            </span>
                          </label>
                        ))
                      )}
                    </div>
                  )}
                </div>
              )}

              <label className="flex items-center gap-2 text-xs text-slate-700 cursor-pointer">
                <input
                  type="checkbox"
                  checked={mustChangePassword}
                  onChange={(e) => setMustChangePassword(e.target.checked)}
                />
                <span>Prompt user to change password on sign-in</span>
              </label>

              {formError && (
                <div className="text-xs text-red-700 bg-red-50 border border-red-200 rounded-md px-3 py-2">
                  {formError}
                </div>
              )}
            </div>

            <div className="px-5 py-3.5 bg-slate-50 border-t border-slate-200 flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => setModalMode(null)}
                className="h-8 px-3 rounded-md text-xs font-medium text-slate-700 hover:bg-slate-200/70 cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={submitting}
                className="h-8 px-3.5 rounded-md text-xs font-semibold text-white inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-60"
                style={{ backgroundColor: accentColor }}
              >
                <Check className="w-3.5 h-3.5" />
                <span>
                  {submitting
                    ? 'Saving...'
                    : modalMode === 'create'
                      ? 'Create account'
                      : 'Save changes'}
                </span>
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Reset Password Modal */}
      {resetTarget && (
        <div className="fixed inset-0 z-50 bg-slate-950/60 flex items-center justify-center p-4">
          <form
            onSubmit={handleResetPassword}
            className="w-full max-w-sm bg-white border border-slate-200 rounded-lg shadow-2xl overflow-hidden animate-smooth-in"
          >
            <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-900">
                Reset password for {resetTarget.username}
              </h2>
              <button
                type="button"
                onClick={() => setResetTarget(null)}
                className="text-slate-400 hover:text-slate-700 cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="p-5 space-y-3.5">
              <p className="text-xs text-slate-500">
                Resetting this password immediately signs out any active sessions for this account.
              </p>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">
                  New password
                </label>
                <input
                  type="password"
                  required
                  value={resetPassword}
                  onChange={(e) => setResetPassword(e.target.value)}
                  autoComplete="new-password"
                  className="w-full h-9 px-3 text-base sm:text-sm border border-slate-300 rounded-md focus:outline-none"
                />
              </div>
              <label className="flex items-center gap-2 text-xs text-slate-700 cursor-pointer">
                <input
                  type="checkbox"
                  checked={resetMustChange}
                  onChange={(e) => setResetMustChange(e.target.checked)}
                />
                <span>Prompt user to change password on next sign-in</span>
              </label>
              {resetError && (
                <div className="text-xs text-red-700 bg-red-50 border border-red-200 rounded-md px-3 py-2">
                  {resetError}
                </div>
              )}
            </div>
            <div className="px-5 py-3.5 bg-slate-50 border-t border-slate-200 flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => setResetTarget(null)}
                className="h-8 px-3 rounded-md text-xs font-medium text-slate-700 hover:bg-slate-200/70 cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={submitting}
                className="h-8 px-3.5 rounded-md text-xs font-semibold text-white cursor-pointer disabled:opacity-60"
                style={{ backgroundColor: accentColor }}
              >
                {submitting ? 'Resetting...' : 'Reset password'}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Delete Confirmation Modal */}
      {deleteTarget && (
        <div className="fixed inset-0 z-50 bg-slate-950/60 flex items-center justify-center p-4">
          <div className="w-full max-w-sm bg-white border border-slate-200 rounded-lg shadow-2xl p-5 space-y-4 animate-smooth-in">
            <h2 className="text-sm font-semibold text-slate-900">Delete account?</h2>
            <p className="text-xs text-slate-600 leading-relaxed">
              Delete <span className="font-semibold text-slate-900">{deleteTarget.username}</span>?
              Their active sessions will be disconnected immediately.
            </p>
            <div className="flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => setDeleteTarget(null)}
                className="h-8 px-3 rounded-md text-xs font-medium text-slate-700 hover:bg-slate-100 cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={busyId === deleteTarget.id}
                onClick={handleConfirmDelete}
                className="h-8 px-3.5 rounded-md text-xs font-semibold text-white bg-red-600 hover:bg-red-700 cursor-pointer disabled:opacity-60"
              >
                {busyId === deleteTarget.id ? 'Deleting...' : 'Delete'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
