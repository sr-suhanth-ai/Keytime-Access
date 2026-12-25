declare module 'guacamole-common-js' {
  export interface GuacMouseState {
    x: number;
    y: number;
    left: boolean;
    middle: boolean;
    right: boolean;
    up: boolean;
    down: boolean;
  }

  export interface GuacDisplay {
    getElement(): HTMLElement;
    getWidth(): number;
    getHeight(): number;
    scale(scale: number): void;
    onresize: ((width: number, height: number) => void) | null;
  }

  export interface GuacOutputStream {
    sendBlob(data: string): void;
    sendEnd(): void;
  }

  export interface GuacInputStream {
    onblob: ((data: string) => void) | null;
    onend: (() => void) | null;
  }

  export class WebSocketTunnel {
    constructor(tunnelURL: string);
    onerror: ((status: { code: number; message?: string }) => void) | null;
    onstatechange: ((state: number) => void) | null;
  }

  export class Client {
    constructor(tunnel: WebSocketTunnel);
    static State: {
      IDLE: number;
      CONNECTING: number;
      WAITING: number;
      CONNECTED: number;
      DISCONNECTING: number;
      DISCONNECTED: number;
    };
    connect(data?: string): void;
    disconnect(): void;
    getDisplay(): GuacDisplay;
    sendSize(width: number, height: number): void;
    sendMouseState(state: GuacMouseState): void;
    sendKeyEvent(pressed: boolean | number, keysym: number): void;
    createClipboardStream(mimetype: string): GuacOutputStream;
    onstatechange: ((state: number) => void) | null;
    onerror: ((status: { code: number; message?: string }) => void) | null;
    onclipboard: ((stream: GuacInputStream, mimetype: string) => void) | null;
  }

  export class Mouse {
    constructor(element: HTMLElement);
    onmousedown: ((state: GuacMouseState) => void) | null;
    onmouseup: ((state: GuacMouseState) => void) | null;
    onmousemove: ((state: GuacMouseState) => void) | null;
  }

  export class Keyboard {
    constructor(element: HTMLElement | Document);
    onkeydown: ((keysym: number) => boolean) | null;
    onkeyup: ((keysym: number) => void) | null;
  }

  export class StringWriter {
    constructor(stream: GuacOutputStream);
    sendText(text: string): void;
    sendEnd(): void;
  }

  export class StringReader {
    constructor(stream: GuacInputStream);
    ontext: ((text: string) => void) | null;
    onend: (() => void) | null;
  }

  const Guacamole: {
    WebSocketTunnel: typeof WebSocketTunnel;
    Client: typeof Client;
    Mouse: typeof Mouse;
    Keyboard: typeof Keyboard;
    StringWriter: typeof StringWriter;
    StringReader: typeof StringReader;
  };
  export default Guacamole;
}
