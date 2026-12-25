import { useEffect, useRef, useState, type FormEvent } from 'react';
import initWasm, {
  ClipboardData,
  DesktopSize,
  DeviceEvent,
  InputTransaction,
  IronError,
  IronErrorKind,
  RotationUnit,
  SessionBuilder,
  type Session,
} from 'ironrdp-wasm';
import {
  ArrowLeft,
  Clipboard,
  Download,
  Eye,
  EyeOff,
  Keyboard,
  Lock,
  Maximize2,
  Minimize2,
  Monitor,
  Power,
  RefreshCw,
  Terminal,
  X,
} from 'lucide-react';
import type { BrandingConfig, RemoteServer } from '../types';
import { api, ApiError } from '../lib/api';
import { CODE_TO_SCANCODE } from '../lib/scancodes';
import { BrandLogo } from './BrandLogo';

interface LiveIronRdpDesktopProps {
  server: RemoteServer;
  openServers: RemoteServer[];
  branding: BrandingConfig;
  token: string;
  isAdmin?: boolean;
  onSelectTab: (serverId: string) => void;
  onDisconnect: (serverId: string) => void;
  onBackToPortal: () => void;
  onSwitchToConsole: () => void;
  onServerUpdated?: (server: RemoteServer) => void;
}

type StreamState = 'prompt' | 'connecting' | 'connected' | 'error' | 'disconnected';

let wasmReadyPromise: Promise<unknown> | null = null;
function ensureIronRdpWasm(): Promise<unknown> {
  if (!wasmReadyPromise) {
    wasmReadyPromise = initWasm({ module_or_path: '/wasm/rdp_client_bg.wasm' }).catch((err) => {
      wasmReadyPromise = null;
      throw err;
    });
  }
  return wasmReadyPromise;
}

function describeIronError(err: unknown): string {
  if (err instanceof IronError) {
    const kind = err.kind();
    const details = err.rdcleanpathDetails();
    if (kind === IronErrorKind.WrongPassword) return 'Incorrect username or password for this remote machine.';
    if (kind === IronErrorKind.LogonFailure) return 'Remote logon failed. Verify credentials and RDP permissions.';
    if (kind === IronErrorKind.AccessDenied) return 'Access denied by the target server.';
    if (details) {
      if (details.httpStatusCode === 403) {
        return 'Connection blocked by gateway egress policy. Configure ALLOW_LOCALHOST_RDP_TARGETS or ALLOW_PRIVATE_RDP_TARGETS (or use a Cloudflare Tunnel relay).';
      }
      if (details.httpStatusCode === 401) {
        return 'Connection ticket expired or was rejected. Please try connecting again.';
      }
      if (details.wsaErrorCode === 10060) return 'Connection timed out reaching the remote RDP port.';
      if (details.wsaErrorCode === 10061) return 'Connection refused on the target RDP port. Confirm Remote Desktop is enabled.';
      if (details.wsaErrorCode === 10065) return 'Could not resolve or route to the target hostname.';
      if (details.errorCode === 105) return 'TLS handshake with the remote RDP server failed.';
    }
    const bt = err.backtrace();
    return bt ? bt.split('\n')[0].slice(0, 220) : 'RDP connection failed.';
  }
  if (err instanceof ApiError) return err.message;
  if (err instanceof Error) return err.message;
  return 'Unable to establish direct RDP connection.';
}

export function LiveIronRdpDesktop({
  server,
  openServers,
  branding,
  token,
  isAdmin = true,
  onSelectTab,
  onDisconnect,
  onBackToPortal,
  onSwitchToConsole,
  onServerUpdated,
}: LiveIronRdpDesktopProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const stageRef = useRef<HTMLDivElement>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const sessionRef = useRef<Session | null>(null);

  const softInputRef = useRef<HTMLInputElement>(null);
  const touchStateRef = useRef<{
    startX: number;
    startY: number;
    moved: boolean;
    longPressed: boolean;
    timer: number | null;
  } | null>(null);

  const [username, setUsername] = useState(server.username || '');
  const [domain, setDomain] = useState(server.domain || '');
  const [password, setPassword] = useState('');
  const [saveOnServer, setSaveOnServer] = useState(false);
  const [showPassword, setShowPassword] = useState(false);

  const [streamState, setStreamState] = useState<StreamState>('prompt');
  const [statusMsg, setStatusMsg] = useState('');
  const [scaleMode, setScaleMode] = useState<'fit' | 'actual'>('fit');
  const [isFullscreen, setIsFullscreen] = useState(false);
  const [showKeysMenu, setShowKeysMenu] = useState(false);
  const [showMobileBar, setShowMobileBar] = useState(() =>
    typeof window !== 'undefined' ? window.innerWidth < 768 : false,
  );
  const [ctrlHeld, setCtrlHeld] = useState(false);
  const [altHeld, setAltHeld] = useState(false);
  const [dragMode, setDragMode] = useState(false);
  const [showClipboard, setShowClipboard] = useState(false);
  const [clipboardText, setClipboardText] = useState('');
  const [clipboardNote, setClipboardNote] = useState<string | null>(null);
  const [canvasDims, setCanvasDims] = useState<{ w: number; h: number }>({
    w: server.defaultWidth,
    h: server.defaultHeight,
  });

  useEffect(() => {
    setUsername(server.username || '');
    setDomain(server.domain || '');
    setPassword('');
    setSaveOnServer(false);
  }, [server.id, server.username, server.domain]);

  useEffect(() => {
    const onFsChange = () => setIsFullscreen(Boolean(document.fullscreenElement));
    document.addEventListener('fullscreenchange', onFsChange);
    return () => document.removeEventListener('fullscreenchange', onFsChange);
  }, []);

  useEffect(() => {
    const updateCanvasCssSize = () => {
      const stage = stageRef.current;
      const canvas = canvasRef.current;
      if (!stage || !canvas) return;
      if (scaleMode === 'actual') {
        canvas.style.width = `${canvasDims.w}px`;
        canvas.style.height = `${canvasDims.h}px`;
        return;
      }
      const sw = stage.clientWidth;
      const sh = stage.clientHeight;
      if (!sw || !sh || !canvasDims.w || !canvasDims.h) return;
      const ratio = Math.min(sw / canvasDims.w, sh / canvasDims.h);
      canvas.style.width = `${Math.floor(canvasDims.w * ratio)}px`;
      canvas.style.height = `${Math.floor(canvasDims.h * ratio)}px`;
    };

    updateCanvasCssSize();
    const stage = stageRef.current;
    window.addEventListener('resize', updateCanvasCssSize);
    const observer =
      stage && typeof ResizeObserver !== 'undefined'
        ? new ResizeObserver(updateCanvasCssSize)
        : null;
    if (stage && observer) observer.observe(stage);
    return () => {
      window.removeEventListener('resize', updateCanvasCssSize);
      observer?.disconnect();
    };
  }, [scaleMode, canvasDims.w, canvasDims.h]);

  useEffect(() => {
    return () => {
      try {
        sessionRef.current?.shutdown();
        sessionRef.current?.free();
      } catch {
        // ignore
      }
      sessionRef.current = null;
    };
  }, []);

  // Keyboard listener active when connected
  useEffect(() => {
    if (streamState !== 'connected') return;

    const sendKey = (e: KeyboardEvent, pressed: boolean) => {
      const active = document.activeElement;
      if (active && (active.tagName === 'INPUT' || active.tagName === 'TEXTAREA')) return;
      const scancode = CODE_TO_SCANCODE[e.code];
      const session = sessionRef.current;
      if (!session || scancode === undefined) return;
      e.preventDefault();
      try {
        const tx = new InputTransaction();
        tx.addEvent(
          pressed ? DeviceEvent.keyPressed(scancode) : DeviceEvent.keyReleased(scancode),
        );
        session.applyInputs(tx);
        tx.free();
      } catch {
        // ignore closed session
      }
    };

    const onDown = (e: KeyboardEvent) => sendKey(e, true);
    const onUp = (e: KeyboardEvent) => sendKey(e, false);
    const onBlur = () => {
      try {
        sessionRef.current?.releaseAllInputs();
      } catch {
        // ignore
      }
    };

    window.addEventListener('keydown', onDown);
    window.addEventListener('keyup', onUp);
    window.addEventListener('blur', onBlur);
    return () => {
      window.removeEventListener('keydown', onDown);
      window.removeEventListener('keyup', onUp);
      window.removeEventListener('blur', onBlur);
    };
  }, [streamState]);

  function getScaledCoords(clientX: number, clientY: number): { x: number; y: number } | null {
    const canvas = canvasRef.current;
    if (!canvas) return null;
    const rect = canvas.getBoundingClientRect();
    if (!rect.width || !rect.height) return null;
    const x = Math.round(((clientX - rect.left) / rect.width) * canvas.width);
    const y = Math.round(((clientY - rect.top) / rect.height) * canvas.height);
    return {
      x: Math.max(0, Math.min(canvas.width, x)),
      y: Math.max(0, Math.min(canvas.height, y)),
    };
  }

  function applyMouseEvent(ev: DeviceEvent) {
    const session = sessionRef.current;
    if (!session || streamState !== 'connected') return;
    try {
      const tx = new InputTransaction();
      tx.addEvent(ev);
      session.applyInputs(tx);
      tx.free();
    } catch {
      // ignore
    }
  }

  function clearTouchTimer() {
    if (touchStateRef.current?.timer) {
      window.clearTimeout(touchStateRef.current.timer);
      touchStateRef.current.timer = null;
    }
  }

  function tapScancodeWithMods(scancode: number, forceShift = false) {
    const session = sessionRef.current;
    if (!session || streamState !== 'connected') return;
    const mods: number[] = [];
    if (ctrlHeld) mods.push(0x1d);
    if (altHeld) mods.push(0x38);
    if (forceShift) mods.push(0x2a);
    try {
      const tx = new InputTransaction();
      for (const m of mods) tx.addEvent(DeviceEvent.keyPressed(m));
      tx.addEvent(DeviceEvent.keyPressed(scancode));
      tx.addEvent(DeviceEvent.keyReleased(scancode));
      for (let i = mods.length - 1; i >= 0; i--) tx.addEvent(DeviceEvent.keyReleased(mods[i]));
      session.applyInputs(tx);
      tx.free();
    } catch {
      // ignore
    }
    if (ctrlHeld) setCtrlHeld(false);
    if (altHeld) setAltHeld(false);
  }

  function sendSoftText(text: string) {
    const session = sessionRef.current;
    if (!session || streamState !== 'connected' || !text) return;
    const shiftSymbols: Record<string, string> = {
      '!': 'Digit1', '@': 'Digit2', '#': 'Digit3', '$': 'Digit4', '%': 'Digit5',
      '^': 'Digit6', '&': 'Digit7', '*': 'Digit8', '(': 'Digit9', ')': 'Digit0',
      '_': 'Minus', '+': 'Equal', '{': 'BracketLeft', '}': 'BracketRight', '|': 'Backslash',
      ':': 'Semicolon', '"': 'Quote', '~': 'Backquote', '<': 'Comma', '>': 'Period', '?': 'Slash',
    };
    const plainSymbols: Record<string, string> = {
      ' ': 'Space', '-': 'Minus', '=': 'Equal', '[': 'BracketLeft', ']': 'BracketRight',
      '\\': 'Backslash', ';': 'Semicolon', "'": 'Quote', '`': 'Backquote',
      ',': 'Comma', '.': 'Period', '/': 'Slash', '\n': 'Enter', '\t': 'Tab',
    };
    for (const ch of text) {
      let code: string | undefined;
      let shift = false;
      if (ch >= 'a' && ch <= 'z') {
        code = `Key${ch.toUpperCase()}`;
      } else if (ch >= 'A' && ch <= 'Z') {
        code = `Key${ch}`;
        shift = true;
      } else if (ch >= '0' && ch <= '9') {
        code = `Digit${ch}`;
      } else if (shiftSymbols[ch]) {
        code = shiftSymbols[ch];
        shift = true;
      } else if (plainSymbols[ch]) {
        code = plainSymbols[ch];
      }
      if (code && CODE_TO_SCANCODE[code] !== undefined) {
        tapScancodeWithMods(CODE_TO_SCANCODE[code], shift);
      }
    }
  }

  function sendRightClickAtCenterOrLast() {
    applyMouseEvent(DeviceEvent.mouseButtonPressed(2));
    applyMouseEvent(DeviceEvent.mouseButtonReleased(2));
  }

  async function handleConnect(e: FormEvent) {
    e.preventDefault();
    if (!username.trim()) {
      setStatusMsg('Enter your Windows or Linux username.');
      return;
    }

    const canvas = canvasRef.current;
    if (!canvas) return;

    setStreamState('connecting');
    setStatusMsg('Initializing IronRDP WebAssembly engine...');

    try {
      await ensureIronRdpWasm();

      const useSaved = Boolean(server.hasSavedPassword && !password);
      const enteredPassword = password;
      setPassword(''); // Wipe password from React state immediately

      setStatusMsg('Requesting secure session ticket...');
      const ticketRes = await api.createRdpTicket(token, server.id, {
        useSavedCredentials: useSaved,
        saveCredentials: isAdmin && !useSaved && saveOnServer && enteredPassword.length > 0,
        username: username.trim(),
        domain: domain.trim(),
        password: enteredPassword || undefined,
      });
      if (ticketRes.server && onServerUpdated) {
        onServerUpdated(ticketRes.server);
      }
      const { ticket, destination, savedCredential } = ticketRes;

      const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const proxyUrl = `${protocol}//${window.location.host}/ws/ironrdp`;

      const stage = stageRef.current;
      const width = Math.max(
        800,
        Math.min(3840, Math.round(stage?.clientWidth || server.defaultWidth || 1440)),
      );
      const height = Math.max(
        600,
        Math.min(2160, Math.round(stage?.clientHeight || server.defaultHeight || 900)),
      );
      canvas.width = width;
      canvas.height = height;
      setCanvasDims({ w: width, h: height });

      setStatusMsg(`Negotiating RDP protocol with ${destination}...`);

      const effectiveUser = (savedCredential?.username ?? username.trim()) || server.username;
      const effectiveDomain = savedCredential?.domain ?? domain.trim();
      const effectivePassword = savedCredential?.password ?? enteredPassword;

      const builder = new SessionBuilder()
        .username(effectiveUser)
        .password(effectivePassword)
        .destination(destination)
        .proxyAddress(proxyUrl)
        .authToken(ticket)
        .desktopSize(new DesktopSize(width, height))
        .renderCanvas(canvas)
        .canvasResizedCallback((w: number, h: number) => {
          setCanvasDims({ w, h });
        })
        .remoteClipboardChangedCallback((data: ClipboardData) => {
          try {
            const items = data.items();
            for (const item of items) {
              if (item.mimeType().startsWith('text/')) {
                const val = item.value();
                if (typeof val === 'string') {
                  setClipboardText(val);
                  setClipboardNote('Updated from remote desktop clipboard.');
                }
              }
            }
          } catch {
            // ignore clipboard parse issues
          }
        })
        .setCursorStyleCallbackContext(canvas)
        .setCursorStyleCallback(
          (
            cursorKind: string,
            cursorData?: string,
            hotspotX?: number,
            hotspotY?: number,
          ) => {
            const el = canvasRef.current;
            if (!el) return;
            if (cursorKind === 'hidden') {
              el.style.cursor = 'none';
            } else if (
              cursorKind === 'url' &&
              typeof cursorData === 'string' &&
              /^data:image\/(png|jpeg|webp|x-icon);base64,[A-Za-z0-9+/=]+$/.test(cursorData)
            ) {
              const hx = typeof hotspotX === 'number' ? Math.max(0, Math.round(hotspotX)) : 0;
              const hy = typeof hotspotY === 'number' ? Math.max(0, Math.round(hotspotY)) : 0;
              el.style.cursor = `url("${cursorData}") ${hx} ${hy}, default`;
            } else if (cursorKind === 'default') {
              el.style.cursor = 'default';
            } else if (typeof cursorKind === 'string' && cursorKind) {
              el.style.cursor = cursorKind;
            }
          },
        );

      if (effectiveDomain) {
        builder.serverDomain(effectiveDomain);
      }

      const session = await builder.connect();
      sessionRef.current = session;
      setStreamState('connected');
      setStatusMsg('');

      // Run main RDP frame loop until disconnected
      session
        .run()
        .then((info) => {
          setStreamState('disconnected');
          setStatusMsg(info.reason() || 'Remote desktop session ended.');
        })
        .catch((err) => {
          setStreamState('error');
          setStatusMsg(describeIronError(err));
        });
    } catch (err) {
      setStreamState('error');
      setStatusMsg(describeIronError(err));
    }
  }

  function sendCombo(scancodes: number[]) {
    setShowKeysMenu(false);
    const session = sessionRef.current;
    if (!session) return;
    try {
      const tx = new InputTransaction();
      for (const sc of scancodes) tx.addEvent(DeviceEvent.keyPressed(sc));
      for (let i = scancodes.length - 1; i >= 0; i--) tx.addEvent(DeviceEvent.keyReleased(scancodes[i]));
      session.applyInputs(tx);
      tx.free();
    } catch {
      // ignore
    }
  }

  async function handlePushClipboard() {
    const session = sessionRef.current;
    if (!session) return;
    try {
      const data = new ClipboardData();
      data.addText('text/plain', clipboardText);
      await session.onClipboardPaste(data);
      setClipboardNote('Sent text to remote desktop.');
    } catch {
      setClipboardNote('Could not send clipboard to remote desktop.');
    }
  }

  function handleDisconnectClick() {
    try {
      sessionRef.current?.shutdown();
      sessionRef.current?.free();
    } catch {
      // ignore
    }
    sessionRef.current = null;
    onDisconnect(server.id);
  }

  async function toggleFullscreen() {
    try {
      if (!document.fullscreenElement) {
        await containerRef.current?.requestFullscreen();
      } else {
        await document.exitFullscreen();
      }
    } catch {
      // ignore
    }
  }

  async function handleDownloadRdp() {
    await api.downloadRdpFile(token, server.id, server.name).catch(() => {});
  }

  return (
    <div ref={containerRef} className="fixed inset-0 h-dvh z-40 flex flex-col bg-slate-950 text-white">
      {/* Custom-Branded Connection Toolbar */}
      <div className="safe-top shrink-0 bg-slate-900 border-b border-white/10">
        <div className="h-12 px-2 sm:px-3 flex items-center justify-between gap-2">
          <div className="flex items-center gap-1.5 sm:gap-2.5 min-w-0 shrink">
            <button
              type="button"
              onClick={onBackToPortal}
              className="h-8 px-2 sm:px-2.5 rounded text-xs font-medium text-slate-300 hover:text-white hover:bg-white/10 inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap shrink-0"
              aria-label="Back to portal"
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

            <div className="flex items-center gap-1 overflow-x-auto no-scrollbar min-w-0">
              {openServers.map((s) => (
                <button
                  key={s.id}
                  type="button"
                  onClick={() => onSelectTab(s.id)}
                  className={`h-8 px-2.5 sm:px-3 rounded text-xs font-medium inline-flex items-center gap-1.5 sm:gap-2 cursor-pointer whitespace-nowrap shrink-0 ${
                    s.id === server.id
                      ? 'bg-white/15 text-white border border-white/20'
                      : 'text-slate-400 hover:text-white hover:bg-white/5'
                  }`}
                >
                  <Monitor className="w-3.5 h-3.5 shrink-0" />
                  <span className="max-w-[92px] sm:max-w-[140px] truncate">{s.name}</span>
                </button>
              ))}
            </div>
          </div>

          <div className="flex items-center gap-0.5 sm:gap-1 shrink-0 relative">
            <span className="hidden lg:inline text-[11px] font-mono text-slate-300 pr-2">
              {streamState === 'connected'
                ? `Direct RDP · ${canvasDims.w}x${canvasDims.h}`
                : streamState === 'connecting'
                  ? 'Connecting...'
                  : 'IronRDP WASM'}
            </span>

            <button
              type="button"
              onClick={onSwitchToConsole}
              title="Switch to Remote CMD console"
              className="h-8 px-2 sm:px-2.5 rounded text-xs text-slate-300 hover:bg-white/10 inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap shrink-0"
            >
              <Terminal className="w-3.5 h-3.5" />
              <span className="hidden md:inline">Console</span>
            </button>

            <button
              type="button"
              onClick={() => {
                setShowMobileBar((v) => !v);
                setShowKeysMenu(false);
                setShowClipboard(false);
              }}
              disabled={streamState !== 'connected'}
              title="Toggle touch keyboard and special keys"
              className={`h-8 px-2 sm:px-2.5 rounded text-xs hover:bg-white/10 disabled:opacity-40 inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap shrink-0 ${
                showMobileBar ? 'bg-white/15 text-white' : 'text-slate-200'
              }`}
            >
              <Keyboard className="w-3.5 h-3.5" />
              <span className="hidden xl:inline">Keys</span>
            </button>

            <button
              type="button"
              onClick={() => setScaleMode((m) => (m === 'fit' ? 'actual' : 'fit'))}
              className="h-8 px-2 sm:px-2.5 rounded text-xs text-slate-200 hover:bg-white/10 cursor-pointer whitespace-nowrap shrink-0"
            >
              {scaleMode === 'fit' ? 'Fit' : '100%'}
            </button>

            <button
              type="button"
              onClick={() => {
                setShowClipboard((v) => !v);
                setShowKeysMenu(false);
              }}
              disabled={streamState !== 'connected'}
              title="Remote clipboard"
              className="h-8 w-8 sm:w-auto sm:px-2.5 rounded text-xs text-slate-200 hover:bg-white/10 disabled:opacity-40 inline-flex items-center justify-center gap-1.5 cursor-pointer whitespace-nowrap shrink-0"
            >
              <Clipboard className="w-3.5 h-3.5" />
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
              onClick={handleDisconnectClick}
              title="Disconnect"
              className="h-8 px-2.5 sm:px-3 ml-0.5 sm:ml-1 rounded text-xs font-medium text-white bg-red-600 hover:bg-red-700 inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap shrink-0"
            >
              <Power className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">Disconnect</span>
            </button>

            {showKeysMenu && (
              <div className="fixed right-3 top-14 w-48 bg-slate-900 border border-white/15 rounded-md shadow-2xl py-1 z-50 text-xs">
                <button
                  type="button"
                  onClick={() => sendCombo([0x1d, 0x38, 0xe053])}
                  className="w-full px-3 py-2 text-left text-slate-200 hover:bg-white/10 cursor-pointer"
                >
                  Send Ctrl + Alt + Del
                </button>
                <button
                  type="button"
                  onClick={() => sendCombo([0xe05b])}
                  className="w-full px-3 py-2 text-left text-slate-200 hover:bg-white/10 cursor-pointer"
                >
                  Send Windows Key
                </button>
                <button
                  type="button"
                  onClick={() => sendCombo([0xe05b, 0x13])}
                  className="w-full px-3 py-2 text-left text-slate-200 hover:bg-white/10 cursor-pointer"
                >
                  Send Win + R
                </button>
              </div>
            )}

            {showClipboard && (
              <div className="fixed right-3 left-3 sm:left-auto top-14 sm:w-80 bg-slate-900 border border-white/15 rounded-lg shadow-2xl p-4 z-50 space-y-3">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold text-white">Remote clipboard</span>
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
                  className="w-full p-2.5 text-base sm:text-xs font-mono bg-slate-950 text-slate-100 border border-white/15 rounded focus:outline-none"
                />
                <button
                  type="button"
                  onClick={handlePushClipboard}
                  className="w-full h-9 sm:h-8 rounded text-xs font-medium text-white cursor-pointer"
                  style={{ backgroundColor: branding.accentColor }}
                >
                  Send to remote machine
                </button>
                {clipboardNote && <div className="text-[11px] text-slate-300">{clipboardNote}</div>}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Live IronRDP Canvas Stage */}
      <div
        ref={stageRef}
        className={`relative flex-1 min-h-0 bg-black flex items-center justify-center ${
          scaleMode === 'fit' ? 'overflow-hidden touch-none' : 'overflow-auto'
        }`}
      >
        {/* Hidden soft-keyboard input bridge for mobile phones */}
        <input
          ref={softInputRef}
          type="text"
          autoCapitalize="none"
          autoCorrect="off"
          autoComplete="off"
          spellCheck={false}
          aria-label="Mobile remote keyboard input"
          className="fixed -left-[9999px] top-0 w-px h-px opacity-0 text-base"
          onInput={(e) => {
            const el = e.currentTarget;
            if (el.value) {
              sendSoftText(el.value);
              el.value = '';
            }
          }}
          onKeyDown={(e) => {
            if (e.key === 'Backspace') {
              e.preventDefault();
              tapScancodeWithMods(0x0e);
            } else if (e.key === 'Enter') {
              e.preventDefault();
              tapScancodeWithMods(0x1c);
            } else if (e.key === 'Tab') {
              e.preventDefault();
              tapScancodeWithMods(0x0f);
            } else if (e.key === 'Escape') {
              e.preventDefault();
              tapScancodeWithMods(0x01);
            }
          }}
        />

        <canvas
          ref={canvasRef}
          tabIndex={0}
          onContextMenu={(e) => e.preventDefault()}
          onMouseMove={(e) => {
            const p = getScaledCoords(e.clientX, e.clientY);
            if (p) applyMouseEvent(DeviceEvent.mouseMove(p.x, p.y));
          }}
          onMouseDown={(e) => {
            e.currentTarget.focus();
            const p = getScaledCoords(e.clientX, e.clientY);
            if (p) applyMouseEvent(DeviceEvent.mouseMove(p.x, p.y));
            applyMouseEvent(DeviceEvent.mouseButtonPressed(e.button));
          }}
          onMouseUp={(e) => {
            applyMouseEvent(DeviceEvent.mouseButtonReleased(e.button));
          }}
          onWheel={(e) => {
            e.preventDefault();
            const amount = -Math.sign(e.deltaY) * 3;
            if (amount !== 0) {
              applyMouseEvent(DeviceEvent.wheelRotations(true, amount, RotationUnit.Line));
            }
          }}
          onTouchStart={(e) => {
            if (streamState !== 'connected' || e.touches.length !== 1) return;
            const touch = e.touches[0];
            const p = getScaledCoords(touch.clientX, touch.clientY);
            if (!p) return;
            applyMouseEvent(DeviceEvent.mouseMove(p.x, p.y));
            if (dragMode) {
              applyMouseEvent(DeviceEvent.mouseButtonPressed(0));
            }
            clearTouchTimer();
            const timer = window.setTimeout(() => {
              if (touchStateRef.current && !touchStateRef.current.moved && !dragMode) {
                touchStateRef.current.longPressed = true;
                applyMouseEvent(DeviceEvent.mouseButtonPressed(2));
                applyMouseEvent(DeviceEvent.mouseButtonReleased(2));
              }
            }, 460);
            touchStateRef.current = {
              startX: touch.clientX,
              startY: touch.clientY,
              moved: false,
              longPressed: false,
              timer,
            };
          }}
          onTouchMove={(e) => {
            if (streamState !== 'connected' || e.touches.length !== 1) return;
            if (scaleMode === 'fit') e.preventDefault();
            const touch = e.touches[0];
            const p = getScaledCoords(touch.clientX, touch.clientY);
            if (!p) return;
            if (touchStateRef.current) {
              const dx = touch.clientX - touchStateRef.current.startX;
              const dy = touch.clientY - touchStateRef.current.startY;
              if (Math.hypot(dx, dy) > 10) {
                touchStateRef.current.moved = true;
                clearTouchTimer();
              }
            }
            applyMouseEvent(DeviceEvent.mouseMove(p.x, p.y));
          }}
          onTouchEnd={() => {
            if (streamState !== 'connected') return;
            clearTouchTimer();
            const state = touchStateRef.current;
            touchStateRef.current = null;
            if (dragMode) {
              applyMouseEvent(DeviceEvent.mouseButtonReleased(0));
              return;
            }
            if (state && !state.moved && !state.longPressed) {
              applyMouseEvent(DeviceEvent.mouseButtonPressed(0));
              applyMouseEvent(DeviceEvent.mouseButtonReleased(0));
            }
          }}
          onTouchCancel={() => {
            clearTouchTimer();
            if (dragMode) applyMouseEvent(DeviceEvent.mouseButtonReleased(0));
            touchStateRef.current = null;
          }}
          className={`bg-black outline-none block ${scaleMode === 'fit' ? 'touch-none' : ''}`}
        />

        {/* Remote Credential Prompt */}
        {streamState === 'prompt' && (
          <div className="absolute inset-0 bg-slate-950/90 flex items-center justify-center p-4 overflow-y-auto">
            <form
              onSubmit={handleConnect}
              className="w-full max-w-sm bg-white text-slate-900 rounded-lg border border-slate-200 shadow-2xl p-6 space-y-4"
            >
              <div className="flex items-center gap-3">
                <BrandLogo
                  mark={branding.logoMark}
                  logoDataUrl={branding.logoDataUrl}
                  accentColor={branding.accentColor}
                  size={34}
                />
                <div className="min-w-0">
                  <h2 className="text-base font-semibold text-slate-900 truncate">{server.name}</h2>
                  <div className="text-xs font-mono text-slate-500 truncate">
                    {server.hostname}:{server.port}
                  </div>
                </div>
              </div>

              <p className="text-xs text-slate-600 leading-relaxed">
                {server.hasSavedPassword
                  ? 'Credentials are stored encrypted on the server. Leave password blank to use them, or enter different credentials below.'
                  : 'Connect directly via RDP (IronRDP WebAssembly). You can optionally save these credentials encrypted on the server.'}
              </p>

              <div className="space-y-3">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Username</label>
                  <input
                    type="text"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    placeholder="Administrator"
                    autoComplete="username"
                    className="w-full h-10 px-3 text-base sm:text-sm border border-slate-300 rounded-md focus:outline-none"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">
                    Domain (optional)
                  </label>
                  <input
                    type="text"
                    value={domain}
                    onChange={(e) => setDomain(e.target.value)}
                    placeholder="CORP"
                    className="w-full h-10 px-3 text-base sm:text-sm font-mono border border-slate-300 rounded-md focus:outline-none"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">
                    Password{server.hasSavedPassword ? ' (saved on server)' : ''}
                  </label>
                  <div className="relative">
                    <input
                      type={showPassword ? 'text' : 'password'}
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      autoFocus={!server.hasSavedPassword}
                      autoComplete="new-password"
                      placeholder={
                        server.hasSavedPassword
                          ? 'Leave blank to use saved password'
                          : 'Enter remote password'
                      }
                      className="w-full h-10 pl-3 pr-9 text-base sm:text-sm border border-slate-300 rounded-md focus:outline-none"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((v) => !v)}
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-700 cursor-pointer"
                    >
                      {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                    </button>
                  </div>
                </div>
                {isAdmin && (!server.hasSavedPassword || password.length > 0) && (
                  <label className="flex items-center gap-2 text-xs text-slate-600 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={saveOnServer}
                      onChange={(e) => setSaveOnServer(e.target.checked)}
                    />
                    <span>
                      {server.hasSavedPassword
                        ? 'Update saved credentials on server'
                        : 'Save credentials encrypted on server'}
                    </span>
                  </label>
                )}
              </div>

              {statusMsg && (
                <div className="text-xs text-red-700 bg-red-50 border border-red-200 rounded px-3 py-2">
                  {statusMsg}
                </div>
              )}

              <button
                type="submit"
                className="w-full h-10 rounded-md text-sm font-semibold text-white inline-flex items-center justify-center gap-2 cursor-pointer"
                style={{ backgroundColor: branding.accentColor }}
              >
                <Lock className="w-3.5 h-3.5" />
                <span>
                  {server.hasSavedPassword && !password
                    ? 'Connect with saved credentials'
                    : 'Connect via RDP'}
                </span>
              </button>
            </form>
          </div>
        )}

        {/* Connecting Overlay */}
        {streamState === 'connecting' && (
          <div className="absolute inset-0 bg-slate-950/80 flex items-center justify-center p-4">
            <div className="text-center space-y-2 max-w-sm">
              <div className="text-sm font-medium text-white">{statusMsg || 'Connecting...'}</div>
              <div className="text-xs text-slate-400 font-mono">
                {server.hostname}:{server.port}
              </div>
            </div>
          </div>
        )}

        {/* Error / Disconnected Overlay */}
        {(streamState === 'error' || streamState === 'disconnected') && (
          <div className="absolute inset-0 bg-slate-950/85 flex items-center justify-center p-4">
            <div className="w-full max-w-md bg-slate-900 border border-white/15 rounded-lg p-6 text-center space-y-4 shadow-2xl">
              <h2 className="text-base font-semibold text-white">
                {streamState === 'error' ? 'RDP connection failed' : 'Session disconnected'}
              </h2>
              <p className="text-xs text-slate-300 leading-relaxed">{statusMsg}</p>
              <div className="flex flex-wrap items-center justify-center gap-2.5">
                <button
                  type="button"
                  onClick={() => {
                    setStatusMsg('');
                    setStreamState('prompt');
                  }}
                  className="h-9 px-4 rounded-md text-xs font-semibold text-white inline-flex items-center gap-1.5 cursor-pointer"
                  style={{ backgroundColor: branding.accentColor }}
                >
                  <RefreshCw className="w-3.5 h-3.5" />
                  <span>Try again</span>
                </button>
                <button
                  type="button"
                  onClick={onSwitchToConsole}
                  className="h-9 px-4 rounded-md text-xs font-medium text-slate-200 bg-white/10 hover:bg-white/15 cursor-pointer"
                >
                  Console mode
                </button>
                <button
                  type="button"
                  onClick={handleDownloadRdp}
                  className="h-9 px-4 rounded-md text-xs font-medium text-slate-200 bg-white/10 hover:bg-white/15 inline-flex items-center gap-1.5 cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Download .rdp</span>
                </button>
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Mobile Touch Keyboard & Special Keys Bar */}
      {streamState === 'connected' && showMobileBar && (
        <div className="safe-bottom shrink-0 bg-slate-900 border-t border-white/15 px-2 py-2 flex items-center gap-1.5 overflow-x-auto no-scrollbar">
          <button
            type="button"
            onClick={() => softInputRef.current?.focus()}
            className="h-8 px-2.5 rounded text-xs font-semibold text-white whitespace-nowrap shrink-0 cursor-pointer"
            style={{ backgroundColor: branding.accentColor }}
          >
            Type
          </button>
          <button
            type="button"
            onClick={() => setDragMode((v) => !v)}
            className={`h-8 px-2.5 rounded text-xs font-medium whitespace-nowrap shrink-0 cursor-pointer ${
              dragMode ? 'bg-amber-500 text-slate-950' : 'bg-white/10 text-slate-200 hover:bg-white/15'
            }`}
          >
            {dragMode ? 'Drag ON' : 'Drag'}
          </button>
          <button
            type="button"
            onClick={sendRightClickAtCenterOrLast}
            className="h-8 px-2.5 rounded text-xs font-medium bg-white/10 text-slate-200 hover:bg-white/15 whitespace-nowrap shrink-0 cursor-pointer"
          >
            R-Click
          </button>
          <button
            type="button"
            onClick={() => tapScancodeWithMods(0x01)}
            className="h-8 px-2.5 rounded text-xs font-mono bg-white/10 text-slate-200 hover:bg-white/15 whitespace-nowrap shrink-0 cursor-pointer"
          >
            Esc
          </button>
          <button
            type="button"
            onClick={() => tapScancodeWithMods(0x0f)}
            className="h-8 px-2.5 rounded text-xs font-mono bg-white/10 text-slate-200 hover:bg-white/15 whitespace-nowrap shrink-0 cursor-pointer"
          >
            Tab
          </button>
          <button
            type="button"
            onClick={() => setCtrlHeld((v) => !v)}
            className={`h-8 px-2.5 rounded text-xs font-mono whitespace-nowrap shrink-0 cursor-pointer ${
              ctrlHeld ? 'bg-sky-500 text-slate-950 font-semibold' : 'bg-white/10 text-slate-200 hover:bg-white/15'
            }`}
          >
            Ctrl
          </button>
          <button
            type="button"
            onClick={() => setAltHeld((v) => !v)}
            className={`h-8 px-2.5 rounded text-xs font-mono whitespace-nowrap shrink-0 cursor-pointer ${
              altHeld ? 'bg-sky-500 text-slate-950 font-semibold' : 'bg-white/10 text-slate-200 hover:bg-white/15'
            }`}
          >
            Alt
          </button>
          <button
            type="button"
            onClick={() => sendCombo([0xe05b])}
            className="h-8 px-2.5 rounded text-xs font-mono bg-white/10 text-slate-200 hover:bg-white/15 whitespace-nowrap shrink-0 cursor-pointer"
          >
            Win
          </button>
          <button
            type="button"
            onClick={() => tapScancodeWithMods(0xe04b)}
            className="h-8 w-8 rounded text-xs bg-white/10 text-slate-200 hover:bg-white/15 shrink-0 cursor-pointer"
            aria-label="Left arrow"
          >
            ←
          </button>
          <button
            type="button"
            onClick={() => tapScancodeWithMods(0xe048)}
            className="h-8 w-8 rounded text-xs bg-white/10 text-slate-200 hover:bg-white/15 shrink-0 cursor-pointer"
            aria-label="Up arrow"
          >
            ↑
          </button>
          <button
            type="button"
            onClick={() => tapScancodeWithMods(0xe050)}
            className="h-8 w-8 rounded text-xs bg-white/10 text-slate-200 hover:bg-white/15 shrink-0 cursor-pointer"
            aria-label="Down arrow"
          >
            ↓
          </button>
          <button
            type="button"
            onClick={() => tapScancodeWithMods(0xe04d)}
            className="h-8 w-8 rounded text-xs bg-white/10 text-slate-200 hover:bg-white/15 shrink-0 cursor-pointer"
            aria-label="Right arrow"
          >
            →
          </button>
          <button
            type="button"
            onClick={() => tapScancodeWithMods(0x0e)}
            className="h-8 px-2.5 rounded text-xs font-mono bg-white/10 text-slate-200 hover:bg-white/15 whitespace-nowrap shrink-0 cursor-pointer"
          >
            Bksp
          </button>
          <button
            type="button"
            onClick={() => tapScancodeWithMods(0x1c)}
            className="h-8 px-2.5 rounded text-xs font-mono bg-white/10 text-slate-200 hover:bg-white/15 whitespace-nowrap shrink-0 cursor-pointer"
          >
            Enter
          </button>
          <button
            type="button"
            onClick={() => sendCombo([0xe05b, 0x13])}
            className="h-8 px-2.5 rounded text-xs font-mono bg-white/10 text-slate-200 hover:bg-white/15 whitespace-nowrap shrink-0 cursor-pointer"
          >
            Win+R
          </button>
          <button
            type="button"
            onClick={() => sendCombo([0x1d, 0x38, 0xe053])}
            className="h-8 px-2.5 rounded text-xs font-mono bg-white/10 text-slate-200 hover:bg-white/15 whitespace-nowrap shrink-0 cursor-pointer"
          >
            Ctrl+Alt+Del
          </button>
        </div>
      )}
    </div>
  );
}
