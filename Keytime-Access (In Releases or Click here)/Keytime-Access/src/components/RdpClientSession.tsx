import { useEffect, useRef, useState, type FormEvent, type KeyboardEvent } from 'react';
import {
  ArrowLeft,
  Clipboard,
  Download,
  Info,
  Keyboard,
  Maximize2,
  Minimize2,
  Monitor,
  Power,
  RefreshCw,
  ShieldCheck,
  Terminal,
  X,
} from 'lucide-react';
import type {
  ActiveSession,
  BrandingConfig,
  ProbeResult,
  RemoteServer,
} from '../types';
import { api } from '../lib/api';
import { BrandLogo } from './BrandLogo';
import { LiveGuacDesktop } from './LiveGuacDesktop';
import { LiveIronRdpDesktop } from './LiveIronRdpDesktop';

interface RdpClientSessionProps {
  server: RemoteServer;
  openServers: RemoteServer[];
  branding: BrandingConfig;
  token: string;
  isAdmin?: boolean;
  guacdEnabled: boolean;
  onSelectTab: (serverId: string) => void;
  onDisconnect: (serverId: string) => void;
  onBackToPortal: () => void;
  onServerUpdated?: (server: RemoteServer) => void;
}

type ConnState = 'connecting' | 'connected' | 'disconnected' | 'terminated' | 'error';

interface ConsoleLine {
  id: number;
  kind: 'cmd' | 'out' | 'sys';
  text: string;
}

interface GatewayPolicySnap {
  enforceNla: boolean;
  minTlsVersion: string;
  allowClipboard: boolean;
  allowAudio: boolean;
  allowDrives: boolean;
}

const ANSI_ESCAPE_RE =
  // eslint-disable-next-line no-control-regex
  /\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~]|\][^\x07\x1B]*(?:\x07|\x1B\\))/g;

function stripAnsi(text: string): string {
  return text.replace(ANSI_ESCAPE_RE, '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');
}

type SshState = 'idle' | 'connecting' | 'connected' | 'error' | 'closed';

export function RdpClientSession({
  server,
  openServers,
  branding,
  token,
  isAdmin = true,
  guacdEnabled,
  onSelectTab,
  onDisconnect,
  onBackToPortal,
  onServerUpdated,
}: RdpClientSessionProps) {
  const [clientMode, setClientMode] = useState<'ironrdp' | 'guac' | 'console'>(
    guacdEnabled ? 'guac' : 'ironrdp',
  );
  const [consoleTab, setConsoleTab] = useState<'ssh' | 'diagnostics'>('ssh');
  const containerRef = useRef<HTMLDivElement>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const sshWsRef = useRef<WebSocket | null>(null);
  const lineIdRef = useRef(1);
  const consoleEndRef = useRef<HTMLDivElement>(null);
  const sshEndRef = useRef<HTMLDivElement>(null);
  const sshInputRef = useRef<HTMLInputElement>(null);

  const [connState, setConnState] = useState<ConnState>('connecting');
  const [statusMessage, setStatusMessage] = useState('Establishing WebSocket gateway tunnel...');
  const [session, setSession] = useState<ActiveSession | null>(null);
  const [policy, setPolicy] = useState<GatewayPolicySnap | null>(null);
  const [probe, setProbe] = useState<ProbeResult | null>(server.lastProbe);
  const [wsRttMs, setWsRttMs] = useState<number | null>(null);
  const [isFullscreen, setIsFullscreen] = useState(false);

  const [showKeysMenu, setShowKeysMenu] = useState(false);
  const [showClipboard, setShowClipboard] = useState(false);
  const [showInfo, setShowInfo] = useState(false);

  const [clipboardText, setClipboardText] = useState('');
  const [clipboardNotice, setClipboardNotice] = useState<string | null>(null);

  const [commandInput, setCommandInput] = useState('');
  const [consoleLines, setConsoleLines] = useState<ConsoleLine[]>([]);
  const [sasBanner, setSasBanner] = useState<string | null>(null);
  const [connectAttempt, setConnectAttempt] = useState(0);

  // Remote CMD (SSH) state — credentials are never persisted
  const [sshState, setSshState] = useState<SshState>('idle');
  const [sshPort, setSshPort] = useState('22');
  const [sshUsername, setSshUsername] = useState(server.username || '');
  const [sshDomain, setSshDomain] = useState(server.domain || '');
  const [sshPassword, setSshPassword] = useState('');
  const [sshSaveOnServer, setSshSaveOnServer] = useState(false);
  const [sshError, setSshError] = useState<string | null>(null);
  const [sshOutput, setSshOutput] = useState('');
  const [sshCmdInput, setSshCmdInput] = useState('');
  const [sshHostLabel, setSshHostLabel] = useState('');
  const [sshHistory, setSshHistory] = useState<string[]>([]);
  const [sshHistoryIdx, setSshHistoryIdx] = useState(-1);

  const isLinux = server.osProfile === 'linux-desktop';

  const appendLines = (kind: ConsoleLine['kind'], lines: string[]) => {
    setConsoleLines((prev) => {
      const additions = lines.map((text) => ({ id: lineIdRef.current++, kind, text }));
      return [...prev, ...additions].slice(-200);
    });
  };

  useEffect(() => {
    setSshUsername(server.username || '');
    setSshDomain(server.domain || '');
    setSshPassword('');
    setSshSaveOnServer(false);
    setSshError(null);
    setSshOutput('');
    setSshState('idle');
    setSshHostLabel('');
    if (sshWsRef.current) {
      sshWsRef.current.close();
      sshWsRef.current = null;
    }
  }, [server.id, server.username, server.domain]);

  useEffect(() => {
    return () => {
      if (sshWsRef.current) {
        sshWsRef.current.close();
        sshWsRef.current = null;
      }
    };
  }, []);

  useEffect(() => {
    sshEndRef.current?.scrollIntoView({ behavior: 'auto' });
  }, [sshOutput]);

  useEffect(() => {
    if (clientMode === 'console' && consoleTab === 'ssh' && sshState === 'connected') {
      sshInputRef.current?.focus();
    }
  }, [clientMode, consoleTab, sshState]);

  useEffect(() => {
    consoleEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [consoleLines]);

  useEffect(() => {
    const onFsChange = () => setIsFullscreen(Boolean(document.fullscreenElement));
    document.addEventListener('fullscreenchange', onFsChange);
    return () => document.removeEventListener('fullscreenchange', onFsChange);
  }, []);

  // Connect real WebSocket session to /ws/rdp
  useEffect(() => {
    let closedByClient = false;
    let pingTimer: ReturnType<typeof setInterval> | null = null;
    setConnState('connecting');
    setStatusMessage('Establishing WebSocket gateway tunnel...');
    setSession(null);
    setConsoleLines([
      { id: lineIdRef.current++, kind: 'sys', text: `${branding.brandName} Web RDP Client` },
      { id: lineIdRef.current++, kind: 'sys', text: `Target endpoint: ${server.hostname}:${server.port}` },
    ]);

    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const ws = new WebSocket(`${protocol}//${window.location.host}/ws/rdp`);
    wsRef.current = ws;

    ws.onopen = () => {
      ws.send(
        JSON.stringify({
          type: 'auth',
          token,
          serverId: server.id,
          width: server.defaultWidth,
          height: server.defaultHeight,
        }),
      );
    };

    ws.onmessage = (event) => {
      try {
        const msg = JSON.parse(String(event.data)) as Record<string, unknown>;
        const type = typeof msg.type === 'string' ? msg.type : '';

        if (type === 'ready') {
          const s = msg.session as ActiveSession;
          setSession(s);
          setPolicy((msg.gateway as GatewayPolicySnap) ?? null);
          if (msg.lastProbe) setProbe(msg.lastProbe as ProbeResult);
          setConnState('connected');
          setStatusMessage('Gateway WebSocket channel connected.');
          appendLines('sys', [
            `Authenticated session ${s.id} as ${s.domain ? `${s.domain}\\` : ''}${s.username}`,
            `Type 'help' for gateway diagnostics or download the native .rdp launcher for full desktop graphics.`,
          ]);
          pingTimer = setInterval(() => {
            if (ws.readyState === WebSocket.OPEN) {
              ws.send(JSON.stringify({ type: 'ping', ts: Date.now() }));
            }
          }, 10_000);
          return;
        }
        if (type === 'pong' && typeof msg.sentTs === 'number') {
          setWsRttMs(Math.max(1, Date.now() - msg.sentTs));
          return;
        }
        if (type === 'probe:result' && msg.probe) {
          const p = msg.probe as ProbeResult;
          setProbe(p);
          appendLines('sys', [
            `TCP check (${server.hostname}:${server.port}): ${p.status}${p.latencyMs !== null ? ` (${p.latencyMs} ms)` : ''} — ${p.message}`,
          ]);
          return;
        }
        if (type === 'clipboard:synced') {
          setClipboardNotice(`Synced ${String(msg.length)} chars to gateway session.`);
          return;
        }
        if (type === 'clipboard:blocked') {
          setClipboardNotice(String(msg.message || 'Clipboard redirection blocked by policy.'));
          return;
        }
        if (type === 'clipboard:data') {
          setClipboardText(String(msg.text || ''));
          setClipboardNotice('Pulled session clipboard.');
          return;
        }
        if (type === 'command:output' && Array.isArray(msg.lines)) {
          appendLines('out', msg.lines.map(String));
          return;
        }
        if (type === 'command:clear') {
          setConsoleLines([]);
          return;
        }
        if (type === 'terminated') {
          setConnState('terminated');
          setStatusMessage(String(msg.reason || 'Session terminated by administrator.'));
          appendLines('sys', [`Session terminated: ${String(msg.reason || 'Admin action')}`]);
          return;
        }
        if (type === 'error') {
          setConnState('error');
          setStatusMessage(String(msg.message || 'Gateway connection error.'));
          appendLines('sys', [`Error: ${String(msg.message || 'Unknown error')}`]);
        }
      } catch {
        // Ignore malformed frame
      }
    };

    ws.onerror = () => {
      if (!closedByClient) {
        setConnState('error');
        setStatusMessage('WebSocket gateway connection failed.');
      }
    };

    ws.onclose = () => {
      if (pingTimer) clearInterval(pingTimer);
      if (!closedByClient) {
        setConnState((prev) =>
          prev === 'terminated' || prev === 'error' ? prev : 'disconnected',
        );
      }
    };

    return () => {
      closedByClient = true;
      if (pingTimer) clearInterval(pingTimer);
      ws.close();
      wsRef.current = null;
    };
  }, [server.id, server.hostname, server.port, server.defaultWidth, server.defaultHeight, token, branding.brandName, connectAttempt]);

  function sendWs(payload: Record<string, unknown>) {
    if (wsRef.current && wsRef.current.readyState === WebSocket.OPEN) {
      wsRef.current.send(JSON.stringify(payload));
    }
  }

  function handleSendShortcut(action: 'ctrl-alt-del' | 'win-r' | 'alt-tab') {
    setShowKeysMenu(false);
    sendWs({ type: 'input:event', action });
    if (action === 'ctrl-alt-del') {
      if (consoleTab === 'ssh' && sshState === 'connected') {
        sendSshCtrlC();
        setSasBanner('Sent interrupt (Ctrl+C) to remote shell.');
      } else {
        setSasBanner('Secure Attention Sequence (Ctrl+Alt+Del) relayed to session.');
      }
      setTimeout(() => setSasBanner(null), 3000);
    } else if (action === 'win-r') {
      setConsoleTab('ssh');
    } else if (action === 'alt-tab') {
      setConsoleTab((prev) => (prev === 'ssh' ? 'diagnostics' : 'ssh'));
    }
  }

  function handlePushClipboard() {
    setClipboardNotice(null);
    sendWs({ type: 'clipboard:push', text: clipboardText });
  }

  function handlePullClipboard() {
    setClipboardNotice(null);
    sendWs({ type: 'clipboard:pull' });
  }

  function handleRunCommand(e: FormEvent) {
    e.preventDefault();
    const cmd = commandInput.trim();
    if (!cmd) return;
    appendLines('cmd', [`> ${cmd}`]);
    sendWs({ type: 'command:exec', command: cmd });
    setCommandInput('');
  }

  function disconnectSsh() {
    if (sshWsRef.current) {
      try {
        if (sshWsRef.current.readyState === WebSocket.OPEN) {
          sshWsRef.current.send(JSON.stringify({ type: 'close' }));
        }
        sshWsRef.current.close();
      } catch {
        // ignore
      }
      sshWsRef.current = null;
    }
    setSshState('closed');
  }

  function sendSshRaw(data: string) {
    if (sshWsRef.current && sshWsRef.current.readyState === WebSocket.OPEN) {
      sshWsRef.current.send(JSON.stringify({ type: 'input', data }));
    }
  }

  function sendSshCtrlC() {
    sendSshRaw('\x03');
  }

  async function handleConnectSsh(e: FormEvent) {
    e.preventDefault();
    const parsedPort = Number(sshPort.trim() || '22');
    if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
      setSshError('Enter a valid SSH port (1–65535).');
      return;
    }
    const user = sshUsername.trim();
    const useSaved = Boolean(server.hasSavedPassword && !sshPassword);
    const pass = sshPassword;
    if (!user) {
      setSshError('Enter the username for the remote machine.');
      return;
    }
    if (!useSaved && !pass) {
      setSshError('Enter a password for the remote machine.');
      return;
    }

    setSshError(null);
    setSshState('connecting');
    setSshOutput('');
    setSshPassword(''); // Clear password from component memory immediately

    if (sshWsRef.current) {
      sshWsRef.current.close();
      sshWsRef.current = null;
    }

    try {
      const approxCols = Math.max(80, Math.min(200, Math.floor((window.innerWidth - 48) / 8)));
      const approxRows = Math.max(24, Math.min(80, Math.floor((window.innerHeight - 160) / 18)));
      const ticketRes = await api.createSshTicket(token, {
        serverId: server.id,
        port: parsedPort,
        username: user,
        domain: sshDomain.trim(),
        password: pass || undefined,
        cols: approxCols,
        rows: approxRows,
        useSavedCredentials: useSaved,
        saveCredentials: isAdmin && !useSaved && sshSaveOnServer && pass.length > 0,
      });
      if (ticketRes.server && onServerUpdated) {
        onServerUpdated(ticketRes.server);
      }
      const { ticket } = ticketRes;

      const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const ws = new WebSocket(
        `${protocol}//${window.location.host}/ws/ssh?ticket=${encodeURIComponent(ticket)}`,
      );
      sshWsRef.current = ws;

      ws.onmessage = (event) => {
        try {
          const msg = JSON.parse(String(event.data)) as Record<string, unknown>;
          const type = typeof msg.type === 'string' ? msg.type : '';

          if (type === 'ssh:ready') {
            setSshState('connected');
            setSshHostLabel(`${String(msg.username || user)}@${String(msg.host || `${server.hostname}:${parsedPort}`)}`);
            setTimeout(() => sshInputRef.current?.focus(), 50);
            return;
          }
          if (type === 'output' && typeof msg.data === 'string') {
            const cleaned = stripAnsi(msg.data);
            setSshOutput((prev) => (prev + cleaned).slice(-120_000));
            return;
          }
          if (type === 'ssh:error') {
            const message = String(msg.message || 'Remote SSH connection failed.');
            setSshError(message);
            setSshState('error');
            return;
          }
          if (type === 'ssh:exit') {
            const reason = String(msg.reason || 'Remote shell closed.');
            setSshOutput((prev) => `${prev}\n[ ${reason} ]\n`);
            setSshState('closed');
          }
        } catch {
          // ignore malformed frame
        }
      };

      ws.onerror = () => {
        setSshError('WebSocket connection to /ws/ssh failed.');
        setSshState('error');
      };

      ws.onclose = () => {
        setSshState((prev) => (prev === 'error' ? prev : 'closed'));
      };
    } catch (err) {
      setSshError(err instanceof Error ? err.message : 'Unable to start remote CMD session.');
      setSshState('error');
    }
  }

  function handleSshCommand(e: FormEvent) {
    e.preventDefault();
    const raw = sshCmdInput;
    if (sshState !== 'connected' || !sshWsRef.current || sshWsRef.current.readyState !== WebSocket.OPEN) {
      return;
    }
    if (raw.trim().toLowerCase() === 'clear') {
      setSshOutput('');
      setSshCmdInput('');
      return;
    }
    sshWsRef.current.send(JSON.stringify({ type: 'input', data: `${raw}\r\n` }));
    if (raw.trim()) {
      setSshHistory((prev) => [raw, ...prev.filter((item) => item !== raw)].slice(0, 50));
    }
    setSshHistoryIdx(-1);
    setSshCmdInput('');
  }

  function handleSshKeyDown(e: KeyboardEvent<HTMLInputElement>) {
    if (e.ctrlKey && e.key.toLowerCase() === 'c' && !window.getSelection()?.toString()) {
      e.preventDefault();
      sendSshCtrlC();
      return;
    }
    if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (!sshHistory.length) return;
      const next = Math.min(sshHistory.length - 1, sshHistoryIdx + 1);
      setSshHistoryIdx(next);
      setSshCmdInput(sshHistory[next] || '');
      return;
    }
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (sshHistoryIdx <= 0) {
        setSshHistoryIdx(-1);
        setSshCmdInput('');
        return;
      }
      const next = sshHistoryIdx - 1;
      setSshHistoryIdx(next);
      setSshCmdInput(sshHistory[next] || '');
    }
  }

  async function toggleFullscreen() {
    try {
      if (!document.fullscreenElement) {
        await containerRef.current?.requestFullscreen();
      } else {
        await document.exitFullscreen();
      }
    } catch {
      // Ignore fullscreen denial in restricted iframe
    }
  }

  async function handleDownloadRdp() {
    try {
      await api.downloadRdpFile(token, server.id, server.name);
      appendLines('sys', [`Exported native launcher: ${server.name}.rdp`]);
    } catch (err) {
      appendLines('sys', [err instanceof Error ? err.message : 'Failed to export .rdp file.']);
    }
  }

  if (clientMode === 'ironrdp') {
    return (
      <LiveIronRdpDesktop
        server={server}
        openServers={openServers}
        branding={branding}
        token={token}
        isAdmin={isAdmin}
        onSelectTab={onSelectTab}
        onDisconnect={onDisconnect}
        onBackToPortal={onBackToPortal}
        onSwitchToConsole={() => {
          setConsoleTab('ssh');
          setClientMode('console');
        }}
        onServerUpdated={onServerUpdated}
      />
    );
  }

  if (clientMode === 'guac' && guacdEnabled) {
    return (
      <LiveGuacDesktop
        server={server}
        openServers={openServers}
        branding={branding}
        token={token}
        isAdmin={isAdmin}
        onSelectTab={onSelectTab}
        onDisconnect={onDisconnect}
        onBackToPortal={onBackToPortal}
        onSwitchToBroker={() => {
          setConsoleTab('ssh');
          setClientMode('console');
        }}
        onServerUpdated={onServerUpdated}
      />
    );
  }

  return (
    <div ref={containerRef} className="fixed inset-0 h-dvh z-40 flex flex-col bg-slate-950 text-white">
      {/* Custom-Branded RDP Session Connection Bar */}
      <div className="safe-top shrink-0 bg-slate-900 border-b border-white/10">
        <div className="h-12 px-2 sm:px-3 flex items-center justify-between gap-2">
          <div className="flex items-center gap-1.5 sm:gap-2.5 min-w-0 shrink">
            <button
              type="button"
              onClick={onBackToPortal}
              aria-label="Back to portal"
              className="h-8 px-2 sm:px-2.5 rounded text-xs font-medium text-slate-300 hover:text-white hover:bg-white/10 inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap shrink-0"
            >
              <ArrowLeft className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">Portal</span>
            </button>

            <div className="hidden sm:block h-5 w-px bg-white/15 shrink-0" />

            <div className="hidden sm:block shrink-0">
              <BrandLogo
                mark={branding.logoMark}
                logoDataUrl={branding.logoDataUrl}
                accentColor={branding.accentColor}
                size={24}
                inverted
                alt={`${branding.brandName} logo`}
              />
            </div>

            {/* Open session tabs */}
            <div className="flex items-center gap-1 overflow-x-auto no-scrollbar min-w-0">
              {openServers.map((s) => {
                const active = s.id === server.id;
                return (
                  <button
                    key={s.id}
                    type="button"
                    onClick={() => onSelectTab(s.id)}
                    className={`h-8 px-2.5 sm:px-3 rounded text-xs font-medium inline-flex items-center gap-1.5 sm:gap-2 transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
                      active
                        ? 'bg-white/15 text-white border border-white/20'
                        : 'text-slate-400 hover:text-white hover:bg-white/5'
                    }`}
                  >
                    <Monitor className="w-3.5 h-3.5 shrink-0" />
                    <span className="max-w-[92px] sm:max-w-[140px] truncate">{s.name}</span>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Right Session Controls */}
          <div className="flex items-center gap-0.5 sm:gap-1 shrink-0 relative">
            <div className="hidden lg:flex items-center gap-2 pr-2 text-[11px] text-slate-300 font-mono whitespace-nowrap">
              <span>
                {connState === 'connected'
                  ? `Connected${wsRttMs !== null ? ` · ${wsRttMs}ms` : ''}`
                  : connState === 'connecting'
                    ? 'Connecting...'
                    : connState === 'terminated'
                      ? 'Terminated'
                      : 'Disconnected'}
              </span>
            </div>

            <button
              type="button"
              onClick={() => setClientMode(guacdEnabled ? 'guac' : 'ironrdp')}
              className="h-8 px-2.5 rounded text-xs font-medium text-white cursor-pointer whitespace-nowrap shrink-0"
              style={{ backgroundColor: branding.accentColor }}
            >
              <span className="hidden sm:inline">Direct RDP</span>
              <span className="sm:hidden">RDP</span>
            </button>

            <button
              type="button"
              onClick={() => {
                setShowKeysMenu((v) => !v);
                setShowClipboard(false);
                setShowInfo(false);
              }}
              title="Send key sequence"
              className="hidden sm:inline-flex h-8 px-2.5 rounded text-xs text-slate-200 hover:bg-white/10 items-center gap-1.5 cursor-pointer whitespace-nowrap shrink-0"
            >
              <Keyboard className="w-3.5 h-3.5" />
              <span className="hidden xl:inline">Keys</span>
            </button>

            <button
              type="button"
              onClick={() => {
                setShowClipboard((v) => !v);
                setShowKeysMenu(false);
                setShowInfo(false);
              }}
              title="Clipboard redirection"
              className="h-8 w-8 sm:w-auto sm:px-2.5 rounded text-xs text-slate-200 hover:bg-white/10 inline-flex items-center justify-center gap-1.5 cursor-pointer whitespace-nowrap shrink-0"
            >
              <Clipboard className="w-3.5 h-3.5" />
              <span className="hidden xl:inline">Clipboard</span>
            </button>

            <button
              type="button"
              onClick={() => {
                setShowInfo((v) => !v);
                setShowClipboard(false);
                setShowKeysMenu(false);
              }}
              title="Connection details"
              className="h-8 w-8 sm:w-auto sm:px-2.5 rounded text-xs text-slate-200 hover:bg-white/10 inline-flex items-center justify-center gap-1.5 cursor-pointer whitespace-nowrap shrink-0"
            >
              <Info className="w-3.5 h-3.5" />
            </button>

            <button
              type="button"
              onClick={handleDownloadRdp}
              title="Download native .rdp launcher"
              className="hidden sm:inline-flex h-8 px-2.5 rounded text-xs text-slate-200 hover:bg-white/10 items-center gap-1.5 cursor-pointer whitespace-nowrap shrink-0"
            >
              <Download className="w-3.5 h-3.5" />
              <span className="hidden md:inline">.rdp</span>
            </button>

            <button
              type="button"
              onClick={toggleFullscreen}
              title="Toggle fullscreen"
              className="hidden sm:inline-flex h-8 w-8 rounded text-slate-200 hover:bg-white/10 items-center justify-center cursor-pointer shrink-0"
            >
              {isFullscreen ? <Minimize2 className="w-3.5 h-3.5" /> : <Maximize2 className="w-3.5 h-3.5" />}
            </button>

            <button
              type="button"
              onClick={() => onDisconnect(server.id)}
              title="Disconnect session"
              className="h-8 px-2.5 sm:px-3 ml-0.5 sm:ml-1 rounded text-xs font-medium text-white bg-red-600 hover:bg-red-700 inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap shrink-0"
            >
              <Power className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">Disconnect</span>
            </button>

          {/* Send Keys Dropdown */}
          {showKeysMenu && (
            <div className="fixed right-3 top-14 w-48 bg-slate-900 border border-white/15 rounded-md shadow-2xl py-1 z-50 text-xs">
              <button
                type="button"
                onClick={() => handleSendShortcut('ctrl-alt-del')}
                className="w-full px-3 py-2 text-left text-slate-200 hover:bg-white/10 cursor-pointer"
              >
                Send Ctrl + Alt + Del
              </button>
              <button
                type="button"
                onClick={() => handleSendShortcut('win-r')}
                className="w-full px-3 py-2 text-left text-slate-200 hover:bg-white/10 cursor-pointer"
              >
                Open Run / Console
              </button>
              <button
                type="button"
                onClick={() => handleSendShortcut('alt-tab')}
                className="w-full px-3 py-2 text-left text-slate-200 hover:bg-white/10 cursor-pointer"
              >
                Switch Window (Alt+Tab)
              </button>
            </div>
          )}

          {/* Clipboard Sync Drawer */}
          {showClipboard && (
            <div className="fixed right-3 left-3 sm:left-auto top-14 sm:w-80 bg-slate-900 border border-white/15 rounded-lg shadow-2xl p-4 z-50 space-y-3">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-white">Session clipboard</span>
                <button
                  type="button"
                  onClick={() => setShowClipboard(false)}
                  className="text-slate-400 hover:text-white cursor-pointer"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              </div>
              <textarea
                rows={4}
                value={clipboardText}
                onChange={(e) => setClipboardText(e.target.value)}
                placeholder="Paste text to push into the remote session..."
                className="w-full p-2.5 text-base sm:text-xs font-mono bg-slate-950 text-slate-100 border border-white/15 rounded focus:outline-none"
              />
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={handlePushClipboard}
                  className="flex-1 h-9 sm:h-8 rounded text-xs font-medium text-white cursor-pointer"
                  style={{ backgroundColor: branding.accentColor }}
                >
                  Push to session
                </button>
                <button
                  type="button"
                  onClick={handlePullClipboard}
                  className="h-9 sm:h-8 px-3 rounded text-xs font-medium text-slate-200 bg-white/10 hover:bg-white/15 cursor-pointer"
                >
                  Pull
                </button>
              </div>
              {clipboardNotice && (
                <div className="text-[11px] text-slate-300">{clipboardNotice}</div>
              )}
            </div>
          )}

          {/* Connection Details Popover */}
          {showInfo && (
            <div className="fixed right-3 left-3 sm:left-auto top-14 sm:w-80 bg-slate-900 border border-white/15 rounded-lg shadow-2xl p-4 z-50 space-y-2.5 text-xs">
              <div className="flex items-center justify-between pb-2 border-b border-white/10">
                <span className="font-semibold text-white">Connection details</span>
                <button
                  type="button"
                  onClick={() => setShowInfo(false)}
                  className="text-slate-400 hover:text-white cursor-pointer"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-slate-400">Host</span>
                <span className="font-mono text-slate-100 truncate">
                  {server.hostname}:{server.port}
                </span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-slate-400">Session ID</span>
                <span className="font-mono text-slate-100">{session?.id || 'pending'}</span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-slate-400">Security</span>
                <span className="text-slate-100">
                  TLS {policy?.minTlsVersion || '1.3'} · {policy?.enforceNla ? 'NLA enforced' : 'Standard'}
                </span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-slate-400">Display</span>
                <span className="font-mono tabular-nums text-slate-100">
                  {server.defaultWidth}x{server.defaultHeight} · {server.colorDepth}-bit
                </span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-slate-400">TCP Probe</span>
                <span className="text-slate-100 capitalize">
                  {probe ? `${probe.status.replace('-', ' ')}${probe.latencyMs !== null ? ` (${probe.latencyMs}ms)` : ''}` : 'Running...'}
                </span>
              </div>
              {probe && (
                <div className="pt-2 border-t border-white/10 text-[11px] text-slate-300 leading-relaxed">
                  {probe.message}
                </div>
              )}
            </div>
          )}
          </div>
        </div>
      </div>

      {/* Full-Screen Console Viewport */}
      <div className="relative flex-1 min-h-0 flex flex-col bg-slate-950 overflow-hidden">
        {/* Console Sub-bar */}
        <div className="h-10 shrink-0 bg-slate-900/90 border-b border-white/10 px-2 sm:px-4 flex items-center justify-between gap-2 overflow-x-auto no-scrollbar">
          <div className="flex items-center gap-1">
            <button
              type="button"
              onClick={() => setConsoleTab('ssh')}
              className={`h-7 px-2.5 sm:px-3 rounded text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap shrink-0 transition-colors ${
                consoleTab === 'ssh'
                  ? 'bg-white/15 text-white'
                  : 'text-slate-400 hover:text-white hover:bg-white/5'
              }`}
            >
              <Terminal className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">Remote CMD (SSH)</span>
              <span className="sm:hidden">CMD (SSH)</span>
            </button>
            <button
              type="button"
              onClick={() => setConsoleTab('diagnostics')}
              className={`h-7 px-2.5 sm:px-3 rounded text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap shrink-0 transition-colors ${
                consoleTab === 'diagnostics'
                  ? 'bg-white/15 text-white'
                  : 'text-slate-400 hover:text-white hover:bg-white/5'
              }`}
            >
              <ShieldCheck className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">Gateway Diagnostics</span>
              <span className="sm:hidden">Diagnostics</span>
            </button>
          </div>

          <div className="flex items-center gap-2 text-xs">
            {consoleTab === 'ssh' ? (
              <>
                <span className="hidden sm:inline font-mono text-slate-400">
                  {sshState === 'connected'
                    ? sshHostLabel
                    : sshState === 'connecting'
                      ? `Connecting to ${server.hostname}:${sshPort}...`
                      : `${server.hostname}:${sshPort}`}
                </span>
                {sshState === 'connected' && (
                  <>
                    <button
                      type="button"
                      onClick={sendSshCtrlC}
                      title="Send Ctrl+C interrupt"
                      className="h-7 px-2.5 rounded text-slate-200 bg-white/10 hover:bg-white/15 font-mono text-[11px] cursor-pointer whitespace-nowrap"
                    >
                      Ctrl+C
                    </button>
                    <button
                      type="button"
                      onClick={() => setSshOutput('')}
                      className="h-7 px-2.5 rounded text-slate-200 bg-white/10 hover:bg-white/15 text-[11px] cursor-pointer whitespace-nowrap"
                    >
                      Clear
                    </button>
                    <button
                      type="button"
                      onClick={disconnectSsh}
                      className="h-7 px-2.5 rounded text-red-200 bg-red-600/30 hover:bg-red-600/50 text-[11px] cursor-pointer whitespace-nowrap"
                    >
                      Close Shell
                    </button>
                  </>
                )}
              </>
            ) : (
              <span className="hidden sm:inline font-mono text-slate-400">
                {isLinux ? 'ssh-broker@' : 'PS '}
                {server.hostname}:{server.port}
              </span>
            )}
          </div>
        </div>

        {/* SAS Banner */}
        {sasBanner && (
          <div className="relative z-30 mx-auto mt-2 px-4 py-1.5 rounded-md bg-slate-800 border border-white/15 text-xs font-medium text-white shadow-lg">
            {sasBanner}
          </div>
        )}

        {/* Tab 1: Full-Screen Remote CMD (SSH) */}
        {consoleTab === 'ssh' && (
          <div className="flex-1 min-h-0 flex flex-col bg-black">
            {sshState !== 'connected' && !sshOutput ? (
              <div className="flex-1 flex items-center justify-center p-6 overflow-y-auto">
                <form
                  onSubmit={handleConnectSsh}
                  className="w-full max-w-md bg-slate-900 border border-white/15 rounded-lg p-6 space-y-4 shadow-2xl"
                >
                  <div className="space-y-1">
                    <h2 className="text-base font-semibold text-white">
                      Connect to Remote Command Prompt
                    </h2>
                    <p className="text-xs text-slate-400 leading-relaxed">
                      Opens an interactive CMD, PowerShell, or bash shell on{' '}
                      <span className="font-mono text-slate-200">{server.hostname}</span> over SSH.{' '}
                      {server.hasSavedPassword
                        ? 'Leave password blank to use saved server credentials, or enter different ones below.'
                        : 'Credentials can optionally be saved encrypted on the server.'}
                    </p>
                  </div>

                  <div className="grid grid-cols-[1fr_96px] gap-3">
                    <div className="space-y-1.5">
                      <label className="text-[11px] font-medium text-slate-300">Username</label>
                      <input
                        type="text"
                        value={sshUsername}
                        onChange={(e) => setSshUsername(e.target.value)}
                        placeholder={isLinux ? 'ubuntu' : 'Administrator'}
                        autoComplete="username"
                        className="w-full h-10 sm:h-9 px-3 rounded bg-slate-950 border border-white/15 text-base sm:text-xs font-mono text-white focus:outline-none focus:border-white/40"
                      />
                    </div>
                    <div className="space-y-1.5">
                      <label className="text-[11px] font-medium text-slate-300">SSH Port</label>
                      <input
                        type="text"
                        inputMode="numeric"
                        value={sshPort}
                        onChange={(e) => setSshPort(e.target.value.replace(/[^\d]/g, ''))}
                        className="w-full h-10 sm:h-9 px-3 rounded bg-slate-950 border border-white/15 text-base sm:text-xs font-mono tabular-nums text-white focus:outline-none focus:border-white/40"
                      />
                    </div>
                  </div>

                  <div className="space-y-1.5">
                    <label className="text-[11px] font-medium text-slate-300">Domain (optional)</label>
                    <input
                      type="text"
                      value={sshDomain}
                      onChange={(e) => setSshDomain(e.target.value)}
                      placeholder="WORKGROUP or CORP"
                      className="w-full h-10 sm:h-9 px-3 rounded bg-slate-950 border border-white/15 text-base sm:text-xs font-mono text-white focus:outline-none focus:border-white/40"
                    />
                  </div>

                  <div className="space-y-1.5">
                    <label className="text-[11px] font-medium text-slate-300">
                      Password{server.hasSavedPassword ? ' (saved on server)' : ''}
                    </label>
                    <input
                      type="password"
                      value={sshPassword}
                      onChange={(e) => setSshPassword(e.target.value)}
                      placeholder={
                        server.hasSavedPassword
                          ? 'Leave blank to use saved password'
                          : 'Enter remote account password'
                      }
                      autoComplete="new-password"
                      className="w-full h-10 sm:h-9 px-3 rounded bg-slate-950 border border-white/15 text-base sm:text-xs font-mono text-white focus:outline-none focus:border-white/40"
                    />
                  </div>

                  {isAdmin && (!server.hasSavedPassword || sshPassword.length > 0) && (
                    <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={sshSaveOnServer}
                        onChange={(e) => setSshSaveOnServer(e.target.checked)}
                      />
                      <span>
                        {server.hasSavedPassword
                          ? 'Update saved credentials on server'
                          : 'Save credentials encrypted on server'}
                      </span>
                    </label>
                  )}

                  {sshError && (
                    <div className="rounded-md bg-red-950/70 border border-red-500/40 px-3 py-2 text-xs text-red-200 leading-relaxed">
                      {sshError}
                    </div>
                  )}

                  <button
                    type="submit"
                    disabled={sshState === 'connecting'}
                    className="w-full h-9 rounded-md text-xs font-semibold text-white cursor-pointer disabled:opacity-60 transition-opacity"
                    style={{ backgroundColor: branding.accentColor }}
                  >
                    {sshState === 'connecting'
                      ? 'Connecting...'
                      : server.hasSavedPassword && !sshPassword
                        ? 'Open Remote CMD (saved)'
                        : 'Open Remote CMD'}
                  </button>

                  {!isLinux && (
                    <div className="pt-2 border-t border-white/10 text-[11px] text-slate-400 leading-relaxed">
                      Windows target setup (Admin PowerShell):{' '}
                      <span className="font-mono text-slate-300 break-all">
                        Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0; Start-Service sshd
                      </span>
                    </div>
                  )}
                </form>
              </div>
            ) : (
              <>
                <div
                  onClick={() => sshInputRef.current?.focus()}
                  className="flex-1 min-h-0 overflow-y-auto px-4 py-3 font-mono text-[13px] leading-relaxed text-slate-100 whitespace-pre-wrap break-words cursor-text select-text"
                >
                  {sshOutput || 'Waiting for remote prompt...\n'}
                  <div ref={sshEndRef} />
                </div>

                {sshError && sshState !== 'connected' && (
                  <div className="px-4 py-2 bg-red-950/80 border-t border-red-500/30 flex items-center justify-between gap-3 text-xs text-red-200">
                    <span className="truncate">{sshError}</span>
                    <button
                      type="button"
                      onClick={() => {
                        setSshOutput('');
                        setSshError(null);
                        setSshState('idle');
                      }}
                      className="h-7 px-3 rounded bg-white/10 hover:bg-white/20 text-white text-xs cursor-pointer shrink-0"
                    >
                      Reconnect
                    </button>
                  </div>
                )}

                {sshState === 'closed' && !sshError && (
                  <div className="px-4 py-2 bg-slate-900 border-t border-white/10 flex items-center justify-between gap-3 text-xs text-slate-300">
                    <span>Remote shell disconnected.</span>
                    <button
                      type="button"
                      onClick={() => {
                        setSshOutput('');
                        setSshState('idle');
                      }}
                      className="h-7 px-3 rounded text-white text-xs font-medium cursor-pointer shrink-0"
                      style={{ backgroundColor: branding.accentColor }}
                    >
                      Reconnect
                    </button>
                  </div>
                )}

                {sshState === 'connected' && (
                  <div className="shrink-0 border-t border-white/10 bg-slate-900/90 px-2.5 py-1.5 flex items-center gap-1.5 overflow-x-auto no-scrollbar sm:hidden">
                    <button
                      type="button"
                      onClick={() => sendSshRaw('\t')}
                      className="h-7 px-2.5 rounded bg-white/10 text-slate-200 font-mono text-[11px] shrink-0 cursor-pointer"
                    >
                      Tab
                    </button>
                    <button
                      type="button"
                      onClick={sendSshCtrlC}
                      className="h-7 px-2.5 rounded bg-white/10 text-slate-200 font-mono text-[11px] shrink-0 cursor-pointer"
                    >
                      Ctrl+C
                    </button>
                    <button
                      type="button"
                      onClick={() => sendSshRaw('\x1b[A')}
                      className="h-7 w-7 rounded bg-white/10 text-slate-200 text-xs shrink-0 cursor-pointer"
                      aria-label="Previous command"
                    >
                      ↑
                    </button>
                    <button
                      type="button"
                      onClick={() => sendSshRaw('\x1b[B')}
                      className="h-7 w-7 rounded bg-white/10 text-slate-200 text-xs shrink-0 cursor-pointer"
                      aria-label="Next command"
                    >
                      ↓
                    </button>
                    <button
                      type="button"
                      onClick={() => sendSshRaw('\x1b')}
                      className="h-7 px-2.5 rounded bg-white/10 text-slate-200 font-mono text-[11px] shrink-0 cursor-pointer"
                    >
                      Esc
                    </button>
                    <button
                      type="button"
                      onClick={() => sendSshRaw(isLinux ? 'clear\r' : 'cls\r')}
                      className="h-7 px-2.5 rounded bg-white/10 text-slate-200 font-mono text-[11px] shrink-0 cursor-pointer"
                    >
                      {isLinux ? 'clear' : 'cls'}
                    </button>
                    <button
                      type="button"
                      onClick={() => setSshOutput('')}
                      className="h-7 px-2.5 rounded bg-white/10 text-slate-200 text-[11px] shrink-0 cursor-pointer"
                    >
                      Clear
                    </button>
                  </div>
                )}

                <form
                  onSubmit={handleSshCommand}
                  className="safe-bottom shrink-0 border-t border-white/15 px-3 sm:px-4 py-2.5 flex items-center gap-2.5 bg-slate-950"
                >
                  <span className="font-mono text-xs text-emerald-400 shrink-0">&gt;</span>
                  <input
                    ref={sshInputRef}
                    type="text"
                    value={sshCmdInput}
                    disabled={sshState !== 'connected'}
                    onChange={(e) => setSshCmdInput(e.target.value)}
                    onKeyDown={handleSshKeyDown}
                    placeholder={
                      sshState === 'connected'
                        ? 'Type a CMD, PowerShell, or shell command...'
                        : 'Shell disconnected'
                    }
                    spellCheck={false}
                    autoCapitalize="none"
                    autoCorrect="off"
                    autoComplete="off"
                    className="flex-1 min-w-0 bg-transparent font-mono text-base sm:text-[13px] text-white focus:outline-none disabled:opacity-50"
                  />
                  <button
                    type="submit"
                    disabled={sshState !== 'connected'}
                    className="sm:hidden h-8 px-3 rounded text-xs font-semibold text-white shrink-0 disabled:opacity-40 cursor-pointer"
                    style={{ backgroundColor: branding.accentColor }}
                  >
                    Run
                  </button>
                </form>
              </>
            )}
          </div>
        )}

        {/* Tab 2: Full-Screen Gateway Diagnostics Console */}
        {consoleTab === 'diagnostics' && (
          <div className="relative flex-1 min-h-0 flex flex-col bg-slate-950">
            {(connState === 'disconnected' || connState === 'terminated' || connState === 'error') && (
              <div className="px-4 py-2.5 bg-slate-900 border-b border-white/10 flex items-center justify-between gap-3 text-xs">
                <span className="text-slate-300">
                  {connState === 'terminated' ? 'Session terminated: ' : 'Connection closed: '}
                  {statusMessage}
                </span>
                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => setConnectAttempt((n) => n + 1)}
                    className="h-7 px-3 rounded text-xs font-medium text-white inline-flex items-center gap-1.5 cursor-pointer"
                    style={{ backgroundColor: branding.accentColor }}
                  >
                    <RefreshCw className="w-3 h-3" />
                    <span>Reconnect</span>
                  </button>
                  <button
                    type="button"
                    onClick={handleDownloadRdp}
                    className="h-7 px-3 rounded text-xs font-medium text-slate-200 bg-white/10 hover:bg-white/15 inline-flex items-center gap-1.5 cursor-pointer"
                  >
                    <Download className="w-3 h-3" />
                    <span>.rdp</span>
                  </button>
                </div>
              </div>
            )}

            <div className="flex-1 min-h-0 overflow-y-auto px-4 py-3 font-mono text-[13px] leading-relaxed space-y-1">
              {consoleLines.map((line) => (
                <div
                  key={line.id}
                  className={
                    line.kind === 'cmd'
                      ? 'text-white font-medium'
                      : line.kind === 'sys'
                        ? 'text-slate-400'
                        : 'text-slate-200 whitespace-pre-wrap'
                  }
                >
                  {line.text}
                </div>
              ))}
              <div ref={consoleEndRef} />
            </div>

            <form
              onSubmit={handleRunCommand}
              className="safe-bottom shrink-0 border-t border-white/15 px-3 sm:px-4 py-2.5 flex items-center gap-2.5 bg-slate-900/90"
            >
              <span className="font-mono text-xs text-slate-400">&gt;</span>
              <input
                type="text"
                value={commandInput}
                onChange={(e) => setCommandInput(e.target.value)}
                placeholder="Type help, probe, session, server, policy, or whoami"
                spellCheck={false}
                autoCapitalize="none"
                autoCorrect="off"
                className="flex-1 min-w-0 bg-transparent font-mono text-base sm:text-[13px] text-white focus:outline-none"
              />
              <button
                type="button"
                onClick={() => sendWs({ type: 'command:exec', command: 'probe' })}
                className="h-8 sm:h-7 px-2.5 rounded text-xs text-slate-200 bg-white/10 hover:bg-white/15 cursor-pointer whitespace-nowrap shrink-0"
              >
                TCP Probe
              </button>
            </form>
          </div>
        )}
      </div>
    </div>
  );
}
