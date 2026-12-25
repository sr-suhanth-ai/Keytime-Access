import { useState, type FormEvent } from 'react';
import { X } from 'lucide-react';
import type {
  RemoteServer,
  SecurityLevel,
  ServerGroup,
  ServerOsProfile,
  ServerSavePayload,
} from '../types';

interface ServerModalProps {
  initial?: RemoteServer | null;
  accentColor: string;
  onClose: () => void;
  onSave: (payload: ServerSavePayload) => Promise<void>;
}

const RESOLUTIONS = [
  { label: '1280 x 800', w: 1280, h: 800 },
  { label: '1440 x 900', w: 1440, h: 900 },
  { label: '1600 x 900', w: 1600, h: 900 },
  { label: '1920 x 1080', w: 1920, h: 1080 },
  { label: '2560 x 1440', w: 2560, h: 1440 },
];

export function ServerModal({ initial, accentColor, onClose, onSave }: ServerModalProps) {
  const [name, setName] = useState(initial?.name || '');
  const [hostname, setHostname] = useState(initial?.hostname || '');
  const [port, setPort] = useState(String(initial?.port ?? 3389));
  const [username, setUsername] = useState(initial?.username || '');
  const [domain, setDomain] = useState(initial?.domain || '');
  const [group, setGroup] = useState<ServerGroup>(initial?.group || 'Workstations');
  const [osProfile, setOsProfile] = useState<ServerOsProfile>(initial?.osProfile || 'windows-server');
  const [securityLevel, setSecurityLevel] = useState<SecurityLevel>(
    initial?.securityLevel || 'nla-required',
  );
  const [description, setDescription] = useState(initial?.description || '');
  const [resKey, setResKey] = useState(
    `${initial?.defaultWidth ?? 1440}x${initial?.defaultHeight ?? 900}`,
  );
  const [colorDepth, setColorDepth] = useState<16 | 24 | 32>(initial?.colorDepth ?? 32);
  const [clipboardEnabled, setClipboardEnabled] = useState(initial?.clipboardEnabled ?? true);
  const [audioEnabled, setAudioEnabled] = useState(initial?.audioEnabled ?? false);
  const [driveEnabled, setDriveEnabled] = useState(initial?.driveEnabled ?? false);
  const [useGateway, setUseGateway] = useState(initial?.useGateway ?? true);
  const [savedPassword, setSavedPassword] = useState('');
  const [clearSavedPassword, setClearSavedPassword] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    const parsedPort = Number(port);
    if (!name.trim()) {
      setError('Display name is required.');
      return;
    }
    if (!hostname.trim()) {
      setError('Hostname or IP address is required.');
      return;
    }
    if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
      setError('Port must be between 1 and 65535.');
      return;
    }
    const [w, h] = resKey.split('x').map(Number);

    setSaving(true);
    try {
      await onSave({
        name: name.trim(),
        hostname: hostname.trim(),
        port: parsedPort,
        username: username.trim(),
        domain: domain.trim(),
        group,
        osProfile,
        securityLevel,
        description: description.trim(),
        defaultWidth: w || 1440,
        defaultHeight: h || 900,
        colorDepth,
        clipboardEnabled,
        audioEnabled,
        driveEnabled,
        useGateway,
        ...(clearSavedPassword
          ? { clearSavedPassword: true }
          : savedPassword.length > 0
            ? { savedPassword }
            : {}),
      });
      setSavedPassword('');
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to save server profile.');
    } finally {
      setSaving(false);
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/55 p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="server-modal-title"
    >
      <div className="w-full max-w-2xl bg-white rounded-lg border border-slate-200 shadow-2xl overflow-hidden max-h-[90vh] flex flex-col animate-smooth-in">
        <div className="flex items-center justify-between px-6 py-4 border-b border-slate-200">
          <div>
            <h2 id="server-modal-title" className="text-base font-semibold text-slate-900">
              {initial ? 'Edit remote server' : 'Add remote server'}
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Saved usernames and passwords are encrypted on the server and never returned to the browser.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close modal"
            className="p-2 rounded-md text-slate-400 hover:text-slate-700 hover:bg-slate-100 transition-colors cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="overflow-y-auto px-6 py-5 space-y-5">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div className="sm:col-span-2">
              <label className="block text-xs font-medium text-slate-700 mb-1.5">Display name</label>
              <input
                type="text"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Workstation or Server"
                className="w-full h-10 px-3 text-sm border border-slate-300 rounded-md focus:outline-none focus-visible:ring-2"
                style={{ ['--tw-ring-color' as string]: accentColor }}
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1.5">Hostname or IP</label>
              <input
                type="text"
                value={hostname}
                onChange={(e) => setHostname(e.target.value)}
                placeholder="host.yourdomain.com or IP"
                className="w-full h-10 px-3 text-sm font-mono border border-slate-300 rounded-md focus:outline-none focus-visible:ring-2"
                style={{ ['--tw-ring-color' as string]: accentColor }}
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1.5">RDP Port</label>
              <input
                type="number"
                min={1}
                max={65535}
                value={port}
                onChange={(e) => setPort(e.target.value)}
                className="w-full h-10 px-3 text-sm font-mono tabular-nums border border-slate-300 rounded-md focus:outline-none focus-visible:ring-2"
                style={{ ['--tw-ring-color' as string]: accentColor }}
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1.5">Default username</label>
              <input
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="username"
                className="w-full h-10 px-3 text-sm border border-slate-300 rounded-md focus:outline-none focus-visible:ring-2"
                style={{ ['--tw-ring-color' as string]: accentColor }}
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1.5">Domain (optional)</label>
              <input
                type="text"
                value={domain}
                onChange={(e) => setDomain(e.target.value)}
                placeholder="Optional"
                className="w-full h-10 px-3 text-sm font-mono border border-slate-300 rounded-md focus:outline-none focus-visible:ring-2"
                style={{ ['--tw-ring-color' as string]: accentColor }}
              />
            </div>

            <div className="sm:col-span-2">
              <div className="flex items-center justify-between mb-1.5">
                <label className="text-xs font-medium text-slate-700">
                  Saved password (encrypted on server, optional)
                </label>
                {initial?.hasSavedPassword && !clearSavedPassword && (
                  <button
                    type="button"
                    onClick={() => {
                      setClearSavedPassword(true);
                      setSavedPassword('');
                    }}
                    className="text-[11px] font-medium text-red-600 hover:text-red-700 cursor-pointer"
                  >
                    Remove saved password
                  </button>
                )}
              </div>
              <input
                type="password"
                value={savedPassword}
                onChange={(e) => {
                  setSavedPassword(e.target.value);
                  if (e.target.value) setClearSavedPassword(false);
                }}
                autoComplete="new-password"
                placeholder={
                  clearSavedPassword
                    ? 'Saved password will be removed on save'
                    : initial?.hasSavedPassword
                      ? 'Password saved on server — leave blank to keep or type to replace'
                      : 'Enter password to save securely on server'
                }
                className="w-full h-10 px-3 text-sm border border-slate-300 rounded-md focus:outline-none focus-visible:ring-2"
                style={{ ['--tw-ring-color' as string]: accentColor }}
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1.5">Group</label>
              <select
                value={group}
                onChange={(e) => setGroup(e.target.value as ServerGroup)}
                className="w-full h-10 px-3 text-sm bg-white border border-slate-300 rounded-md focus:outline-none"
              >
                <option value="Workstations">Workstations</option>
                <option value="Production">Production</option>
                <option value="Apps">Apps</option>
                <option value="Custom">Custom</option>
              </select>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1.5">Operating system</label>
              <select
                value={osProfile}
                onChange={(e) => setOsProfile(e.target.value as ServerOsProfile)}
                className="w-full h-10 px-3 text-sm bg-white border border-slate-300 rounded-md focus:outline-none"
              >
                <option value="windows-server">Windows Server</option>
                <option value="windows-desktop">Windows Desktop</option>
                <option value="linux-desktop">Linux xRDP Desktop</option>
              </select>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1.5">Security policy</label>
              <select
                value={securityLevel}
                onChange={(e) => setSecurityLevel(e.target.value as SecurityLevel)}
                className="w-full h-10 px-3 text-sm bg-white border border-slate-300 rounded-md focus:outline-none"
              >
                <option value="nla-required">NLA Required (CredSSP)</option>
                <option value="tls-encrypted">TLS Encrypted</option>
                <option value="negotiate">Negotiate</option>
              </select>
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1.5">Display</label>
                <select
                  value={resKey}
                  onChange={(e) => setResKey(e.target.value)}
                  className="w-full h-10 px-2.5 text-sm bg-white border border-slate-300 rounded-md focus:outline-none"
                >
                  {RESOLUTIONS.map((r) => (
                    <option key={r.label} value={`${r.w}x${r.h}`}>
                      {r.label}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1.5">Color depth</label>
                <select
                  value={colorDepth}
                  onChange={(e) => setColorDepth(Number(e.target.value) as 16 | 24 | 32)}
                  className="w-full h-10 px-2.5 text-sm bg-white border border-slate-300 rounded-md focus:outline-none"
                >
                  <option value={32}>32-bit</option>
                  <option value={24}>24-bit</option>
                  <option value={16}>16-bit</option>
                </select>
              </div>
            </div>

            <div className="sm:col-span-2">
              <label className="block text-xs font-medium text-slate-700 mb-1.5">Description</label>
              <textarea
                rows={2}
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="Purpose, installed applications, or access notes"
                className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md focus:outline-none focus-visible:ring-2"
                style={{ ['--tw-ring-color' as string]: accentColor }}
              />
            </div>
          </div>

          <div className="pt-4 border-t border-slate-200 grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs text-slate-700">
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={useGateway}
                onChange={(e) => setUseGateway(e.target.checked)}
                className="rounded border-slate-300"
              />
              <span>Route via gateway</span>
            </label>
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={clipboardEnabled}
                onChange={(e) => setClipboardEnabled(e.target.checked)}
                className="rounded border-slate-300"
              />
              <span>Clipboard sync</span>
            </label>
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={audioEnabled}
                onChange={(e) => setAudioEnabled(e.target.checked)}
                className="rounded border-slate-300"
              />
              <span>Audio redirection</span>
            </label>
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={driveEnabled}
                onChange={(e) => setDriveEnabled(e.target.checked)}
                className="rounded border-slate-300"
              />
              <span>Drive redirection</span>
            </label>
          </div>

          {error && (
            <div role="alert" className="text-xs font-medium text-red-700 bg-red-50 border border-red-200 rounded-md px-3 py-2.5">
              {error}
            </div>
          )}

          <div className="pt-4 border-t border-slate-200 flex items-center justify-end gap-2.5">
            <button
              type="button"
              onClick={onClose}
              className="h-9 px-4 rounded-md text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 transition-colors cursor-pointer whitespace-nowrap"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={saving}
              className="h-9 px-4 rounded-md text-xs font-semibold text-white transition-colors cursor-pointer disabled:opacity-60 whitespace-nowrap"
              style={{ backgroundColor: accentColor }}
            >
              {saving ? 'Saving...' : initial ? 'Save changes' : 'Add server'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
