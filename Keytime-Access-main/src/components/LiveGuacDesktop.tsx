import { useEffect, useRef, useState, type FormEvent } from 'react';
import Guacamole, { type Client as GuacClient } from 'guacamole-common-js';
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
import { BrandLogo } from './BrandLogo';

interface LiveGuacDesktopProps {
  server: RemoteServer;
  openServers: RemoteServer[];
  branding: BrandingConfig;
  token: string;
  isAdmin?: boolean;
  onSelectTab: (serverId: string) => void;
  onDisconnect: (serverId: string) => void;
  onBackToPortal: () => void;
  onSwitchToBroker: () => void;
  onServerUpdated?: (server: RemoteServer) => void;
}

type StreamState = 'prompt' | 'connecting' | 'connected' | 'error' | 'disconnected';

export function LiveGuacDesktop({
  server,
  openServers,
  branding,
  token,
  isAdmin = true,
  onSelectTab,
  onDisconnect,
  onBackToPortal,
  onSwitchToBroker,
  onServerUpdated,
}: LiveGuacDesktopProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const stageRef = useRef<HTMLDivElement>(null);
  const displayMountRef = useRef<HTMLDivElement>(null);
  const clientRef = useRef<GuacClient | null>(null);

  const softInputRef = useRef<HTMLInputElement>(null);
  const lastMouseRef = useRef<{ x: number; y: number }>({ x: 0, y: 0 });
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
  const [ignoreCert, setIgnoreCert] = useState(true);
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

  const applyScale = () => {
    const client = clientRef.current;
    const stage = stageRef.current;
    if (!client || !stage) return;
    const display = client.getDisplay();
    const dw = display.getWidth();
    const dh = display.getHeight();
    if (!dw || !dh) return;
    if (scaleMode === 'actual') {
      display.scale(1);
      return;
    }
    const scale = Math.min(stage.clientWidth / dw, stage.clientHeight / dh);
    display.scale(Math.max(0.25, scale));
  };

  useEffect(() => {
    applyScale();
    const stage = stageRef.current;
    const onResize = () => applyScale();
    window.addEventListener('resize', onResize);
    const observer =
      stage && typeof ResizeObserver !== 'undefined' ? new ResizeObserver(onResize) : null;
    if (stage && observer) observer.observe(stage);
    return () => {
      window.removeEventListener('resize', onResize);
      observer?.disconnect();
    };
  }, [scaleMode]);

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
    return () => {
      try {
        clientRef.current?.disconnect();
      } catch {
        // ignore
      }
      clientRef.current = null;
    };
  }, []);

  async function handleConnect(e: FormEvent) {
    e.preventDefault();
    if (!username.trim()) {
      setStatusMsg('Enter the username for this remote machine.');
      return;
    }

    setStreamState('connecting');
    setStatusMsg(`Connecting to ${server.hostname}:${server.port}...`);

    const stage = stageRef.current;
    const reqWidth = Math.max(800, Math.min(3840, Math.round(stage?.clientWidth || server.defaultWidth)));
    const reqHeight = Math.max(600, Math.min(2160, Math.round(stage?.clientHeight || server.defaultHeight)));

    const useSaved = Boolean(server.hasSavedPassword && !password);
    const enteredPassword = password;
    setPassword('');

    let ticket = '';
    try {
      const res = await api.createGuacTicket(token, {
        serverId: server.id,
        username: username.trim(),
        domain: domain.trim(),
        password: enteredPassword,
        width: reqWidth,
        height: reqHeight,
        ignoreCert,
        useSavedCredentials: useSaved,
        saveCredentials: isAdmin && !useSaved && saveOnServer && enteredPassword.length > 0,
      });
      if (res.server && onServerUpdated) {
        onServerUpdated(res.server);
      }
      ticket = res.ticket;
    } catch (err) {
      setStreamState('error');
      setStatusMsg(err instanceof ApiError ? err.message : 'Unable to start live RDP stream.');
      return;
    }

    const mount = displayMountRef.current;
    if (!mount) return;
    mount.innerHTML = '';

    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const tunnelUrl = `${protocol}//${window.location.host}/ws/guac?ticket=${encodeURIComponent(ticket)}`;
    const tunnel = new Guacamole.WebSocketTunnel(tunnelUrl);
    const client = new Guacamole.Client(tunnel);
    clientRef.current = client;

    const display = client.getDisplay();
    const displayEl = display.getElement();
    displayEl.style.cursor = 'default';
    mount.appendChild(displayEl);

    display.onresize = () => {
      applyScale();
    };

    client.onstatechange = (state) => {
      if (state === Guacamole.Client.State.CONNECTING || state === Guacamole.Client.State.WAITING) {
        setStreamState('connecting');
      } else if (state === Guacamole.Client.State.CONNECTED) {
        setStreamState('connected');
        setStatusMsg('');
        applyScale();
      } else if (state === Guacamole.Client.State.DISCONNECTED) {
        setStreamState((prev) => (prev === 'error' ? 'error' : 'disconnected'));
        setStatusMsg((prev) => prev || 'Remote desktop session ended.');
      }
    };

    client.onerror = (status) => {
      setStreamState('error');
      setStatusMsg(status.message || `Remote desktop error (code ${status.code}).`);
    };

    tunnel.onerror = (status) => {
      setStreamState('error');
      setStatusMsg(status.message || `Connection tunnel failed (code ${status.code}).`);
    };

    client.onclipboard = (stream, mimetype) => {
      if (!mimetype.startsWith('text/')) return;
      const reader = new Guacamole.StringReader(stream);
      let acc = '';
      reader.ontext = (text) => {
        acc += text;
      };
      reader.onend = () => {
        setClipboardText(acc);
        setClipboardNote('Received text from remote desktop clipboard.');
      };
    };

    const mouse = new Guacamole.Mouse(displayEl);
    const sendMouse = (state: { x: number; y: number; left: boolean; middle: boolean; right: boolean; up: boolean; down: boolean }) => {
      client.sendMouseState(state);
    };
    mouse.onmousedown = sendMouse;
    mouse.onmouseup = sendMouse;
    mouse.onmousemove = sendMouse;

    const keyboard = new Guacamole.Keyboard(document);
    keyboard.onkeydown = (keysym) => {
      const target = document.activeElement;
      if (target && (target.tagName === 'INPUT' || target.tagName === 'TEXTAREA')) {
        return true;
      }
      client.sendKeyEvent(1, keysym);
      return false;
    };
    keyboard.onkeyup = (keysym) => {
      const target = document.activeElement;
      if (target && (target.tagName === 'INPUT' || target.tagName === 'TEXTAREA')) {
        return;
      }
      client.sendKeyEvent(0, keysym);
    };

    client.connect();
  }

  function sendCtrlAltDel() {
    setShowKeysMenu(false);
    const client = clientRef.current;
    if (!client) return;
    // X11 keysyms: Control_L, Alt_L, Delete
    client.sendKeyEvent(1, 0xffe3);
    client.sendKeyEvent(1, 0xffe9);
    client.sendKeyEvent(1, 0xffff);
    client.sendKeyEvent(0, 0xffff);
    client.sendKeyEvent(0, 0xffe9);
    client.sendKeyEvent(0, 0xffe3);
  }

  function sendWinKey() {
    setShowKeysMenu(false);
    const client = clientRef.current;
    if (!client) return;
    client.sendKeyEvent(1, 0xffeb);
    client.sendKeyEvent(0, 0xffeb);
  }

  function clearTouchTimer() {
    if (touchStateRef.current?.timer) {
      window.clearTimeout(touchStateRef.current.timer);
      touchStateRef.current.timer = null;
    }
  }

  function sendKeysymWithMods(keysym: number) {
    const client = clientRef.current;
    if (!client || streamState !== 'connected') return;
    if (ctrlHeld) client.sendKeyEvent(1, 0xffe3);
    if (altHeld) client.sendKeyEvent(1, 0xffe9);
    client.sendKeyEvent(1, keysym);
    client.sendKeyEvent(0, keysym);
    if (altHeld) client.sendKeyEvent(0, 0xffe9);
    if (ctrlHeld) client.sendKeyEvent(0, 0xffe3);
    if (ctrlHeld) setCtrlHeld(false);
    if (altHeld) setAltHeld(false);
  }

  function sendSoftText(text: string) {
    const client = clientRef.current;
    if (!client || streamState !== 'connected' || !text) return;
    for (const ch of text) {
      const cp = ch.codePointAt(0);
      if (cp === undefined) continue;
      const keysym =
        ch === '\n'
          ? 0xff0d
          : ch === '\t'
            ? 0xff09
            : cp >= 0x20 && cp <= 0xff
              ? cp
              : 0x01000000 | cp;
      sendKeysymWithMods(keysym);
    }
  }

  function getGuacCoords(clientX: number, clientY: number): { x: number; y: number } | null {
    const client = clientRef.current;
    const mount = displayMountRef.current;
    if (!client || !mount) return null;
    const display = client.getDisplay();
    const displayEl = display.getElement();
    const rect = displayEl.getBoundingClientRect();
    if (!rect.width || !rect.height) return null;
    const x = Math.round(((clientX - rect.left) / rect.width) * display.getWidth());
    const y = Math.round(((clientY - rect.top) / rect.height) * display.getHeight());
    return {
      x: Math.max(0, Math.min(display.getWidth(), x)),
      y: Math.max(0, Math.min(display.getHeight(), y)),
    };
  }

  function sendGuacMouse(x: number, y: number, left = false, right = false) {
    const client = clientRef.current;
    if (!client) return;
    lastMouseRef.current = { x, y };
    client.sendMouseState({ x, y, left, middle: false, right, up: false, down: false });
  }

  function pushClipboard() {
    const client = clientRef.current;
    if (!client) return;
    const stream = client.createClipboardStream('text/plain');
    const writer = new Guacamole.StringWriter(stream);
    writer.sendText(clipboardText);
    writer.sendEnd();
    setClipboardNote('Sent clipboard text to remote desktop.');
  }

  function handleDisconnectClick() {
    try {
      clientRef.current?.disconnect();
    } catch {
      // ignore
    }
    clientRef.current = null;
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
                ? 'Live RDP'
                : streamState === 'connecting'
                  ? 'Connecting...'
                  : 'Ready'}
            </span>

            <button
              type="button"
              onClick={onSwitchToBroker}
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
                  onClick={sendCtrlAltDel}
                  className="w-full px-3 py-2 text-left text-slate-200 hover:bg-white/10 cursor-pointer"
                >
                  Send Ctrl + Alt + Del
                </button>
                <button
                  type="button"
                  onClick={sendWinKey}
                  className="w-full px-3 py-2 text-left text-slate-200 hover:bg-white/10 cursor-pointer"
                >
                  Send Windows Key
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
                  onClick={pushClipboard}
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

      {/* Live Remote Desktop Canvas Stage */}
      <div
        ref={stageRef}
        onTouchStart={(e) => {
          if (streamState !== 'connected' || e.touches.length !== 1) return;
          const touch = e.touches[0];
          const p = getGuacCoords(touch.clientX, touch.clientY);
          if (!p) return;
          sendGuacMouse(p.x, p.y, dragMode, false);
          clearTouchTimer();
          const timer = window.setTimeout(() => {
            if (touchStateRef.current && !touchStateRef.current.moved && !dragMode) {
              touchStateRef.current.longPressed = true;
              sendGuacMouse(p.x, p.y, false, true);
              sendGuacMouse(p.x, p.y, false, false);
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
          const p = getGuacCoords(touch.clientX, touch.clientY);
          if (!p) return;
          if (touchStateRef.current) {
            const dx = touch.clientX - touchStateRef.current.startX;
            const dy = touch.clientY - touchStateRef.current.startY;
            if (Math.hypot(dx, dy) > 10) {
              touchStateRef.current.moved = true;
              clearTouchTimer();
            }
          }
          sendGuacMouse(p.x, p.y, dragMode, false);
        }}
        onTouchEnd={() => {
          if (streamState !== 'connected') return;
          clearTouchTimer();
          const state = touchStateRef.current;
          touchStateRef.current = null;
          const { x, y } = lastMouseRef.current;
          if (dragMode) {
            sendGuacMouse(x, y, false, false);
            return;
          }
          if (state && !state.moved && !state.longPressed) {
            sendGuacMouse(x, y, true, false);
            sendGuacMouse(x, y, false, false);
          }
        }}
        onTouchCancel={() => {
          clearTouchTimer();
          const { x, y } = lastMouseRef.current;
          if (dragMode) sendGuacMouse(x, y, false, false);
          touchStateRef.current = null;
        }}
        className={`relative flex-1 min-h-0 bg-black flex items-center justify-center ${
          scaleMode === 'fit' ? 'overflow-hidden touch-none' : 'overflow-auto'
        }`}
      >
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
              sendKeysymWithMods(0xff08);
            } else if (e.key === 'Enter') {
              e.preventDefault();
              sendKeysymWithMods(0xff0d);
            } else if (e.key === 'Tab') {
              e.preventDefault();
              sendKeysymWithMods(0xff09);
            } else if (e.key === 'Escape') {
              e.preventDefault();
              sendKeysymWithMods(0xff1b);
            }
          }}
        />
        <div ref={displayMountRef} />

        {/* Credential Prompt Overlay */}
        {streamState === 'prompt' && (
          <div className="absolute inset-0 bg-slate-950/88 flex items-center justify-center p-4 overflow-y-auto">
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
                Enter your Windows or Linux login to stream the live desktop directly inside {branding.brandName}. Password is never stored.
              </p>

              <div className="space-y-3">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Username</label>
                  <input
                    type="text"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    placeholder="Administrator"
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
                <label className="flex items-center gap-2 text-xs text-slate-600 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={ignoreCert}
                    onChange={(e) => setIgnoreCert(e.target.checked)}
                  />
                  <span>Trust self-signed RDP certificate</span>
                </label>
              </div>

              <button
                type="submit"
                className="w-full h-10 rounded-md text-sm font-semibold text-white inline-flex items-center justify-center gap-2 cursor-pointer"
                style={{ backgroundColor: branding.accentColor }}
              >
                <Lock className="w-3.5 h-3.5" />
                <span>
                  {server.hasSavedPassword && !password
                    ? 'Connect with saved credentials'
                    : 'Connect live desktop'}
                </span>
              </button>
            </form>
          </div>
        )}

        {/* Connecting / Error / Disconnected Overlays */}
        {streamState === 'connecting' && (
          <div className="absolute inset-0 bg-slate-950/75 flex items-center justify-center p-4">
            <div className="text-center space-y-2">
              <div className="text-sm font-medium text-white">Starting live RDP stream...</div>
              <div className="text-xs text-slate-300 font-mono">
                {server.hostname}:{server.port}
              </div>
            </div>
          </div>
        )}

        {(streamState === 'error' || streamState === 'disconnected') && (
          <div className="absolute inset-0 bg-slate-950/82 flex items-center justify-center p-4">
            <div className="w-full max-w-md bg-slate-900 border border-white/15 rounded-lg p-6 text-center space-y-4 shadow-2xl">
              <h2 className="text-base font-semibold text-white">
                {streamState === 'error' ? 'Live desktop failed to connect' : 'Session disconnected'}
              </h2>
              <p className="text-xs text-slate-300 leading-relaxed">{statusMsg}</p>
              <div className="flex items-center justify-center gap-2.5">
                <button
                  type="button"
                  onClick={() => setStreamState('prompt')}
                  className="h-9 px-4 rounded-md text-xs font-semibold text-white inline-flex items-center gap-1.5 cursor-pointer"
                  style={{ backgroundColor: branding.accentColor }}
                >
                  <RefreshCw className="w-3.5 h-3.5" />
                  <span>Try again</span>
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
            onClick={() => {
              const { x, y } = lastMouseRef.current;
              sendGuacMouse(x, y, false, true);
              sendGuacMouse(x, y, false, false);
            }}
            className="h-8 px-2.5 rounded text-xs font-medium bg-white/10 text-slate-200 hover:bg-white/15 whitespace-nowrap shrink-0 cursor-pointer"
          >
            R-Click
          </button>
          <button
            type="button"
            onClick={() => sendKeysymWithMods(0xff1b)}
            className="h-8 px-2.5 rounded text-xs font-mono bg-white/10 text-slate-200 hover:bg-white/15 whitespace-nowrap shrink-0 cursor-pointer"
          >
            Esc
          </button>
          <button
            type="button"
            onClick={() => sendKeysymWithMods(0xff09)}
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
            onClick={sendWinKey}
            className="h-8 px-2.5 rounded text-xs font-mono bg-white/10 text-slate-200 hover:bg-white/15 whitespace-nowrap shrink-0 cursor-pointer"
          >
            Win
          </button>
          <button
            type="button"
            onClick={() => sendKeysymWithMods(0xff51)}
            className="h-8 w-8 rounded text-xs bg-white/10 text-slate-200 hover:bg-white/15 shrink-0 cursor-pointer"
            aria-label="Left arrow"
          >
            ←
          </button>
          <button
            type="button"
            onClick={() => sendKeysymWithMods(0xff52)}
            className="h-8 w-8 rounded text-xs bg-white/10 text-slate-200 hover:bg-white/15 shrink-0 cursor-pointer"
            aria-label="Up arrow"
          >
            ↑
          </button>
          <button
            type="button"
            onClick={() => sendKeysymWithMods(0xff54)}
            className="h-8 w-8 rounded text-xs bg-white/10 text-slate-200 hover:bg-white/15 shrink-0 cursor-pointer"
            aria-label="Down arrow"
          >
            ↓
          </button>
          <button
            type="button"
            onClick={() => sendKeysymWithMods(0xff53)}
            className="h-8 w-8 rounded text-xs bg-white/10 text-slate-200 hover:bg-white/15 shrink-0 cursor-pointer"
            aria-label="Right arrow"
          >
            →
          </button>
          <button
            type="button"
            onClick={() => sendKeysymWithMods(0xff08)}
            className="h-8 px-2.5 rounded text-xs font-mono bg-white/10 text-slate-200 hover:bg-white/15 whitespace-nowrap shrink-0 cursor-pointer"
          >
            Bksp
          </button>
          <button
            type="button"
            onClick={() => sendKeysymWithMods(0xff0d)}
            className="h-8 px-2.5 rounded text-xs font-mono bg-white/10 text-slate-200 hover:bg-white/15 whitespace-nowrap shrink-0 cursor-pointer"
          >
            Enter
          </button>
          <button
            type="button"
            onClick={sendCtrlAltDel}
            className="h-8 px-2.5 rounded text-xs font-mono bg-white/10 text-slate-200 hover:bg-white/15 whitespace-nowrap shrink-0 cursor-pointer"
          >
            Ctrl+Alt+Del
          </button>
        </div>
      )}
    </div>
  );
}
