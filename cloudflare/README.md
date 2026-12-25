# Keytime Access by Keytime Systems — Direct RDP (IronRDP WASM) + Cloudflare Workers

Keytime Access now includes **IronRDP WebAssembly (`ironrdp-wasm`)** built right in — so it speaks the **real Microsoft RDP protocol directly inside your browser tab**. You do **NOT** need `guacd`, Apache Guacamole, or Docker just to decode RDP.

## Architecture

```
Browser (Keytime Access + IronRDP WASM)
   │  Real RDP (TLS + NLA/CredSSP + RemoteFX + mouse/keyboard/clipboard)
   ▼  over /ws/ironrdp (RDCleanPath WebSocket)
Cloudflare Worker (edge proxy)  ──▶  Cloudflare Tunnel (cloudflared)
                                            │
                                            ▼
                                 Keytime Access Node.js server (:3000)
                                            │  Raw TCP port 3389
                                            ▼
                                 Real Windows / Linux PC
```

## Run directly on Windows (NO Docker / NO `guacd`!)

1. Install **Node.js 22+** on your PC.
2. In this project folder, run:
```powershell
$env:ALLOW_PRIVATE_RDP_TARGETS="true"
npm install
npm run dev
```
3. Open **`http://localhost:3000`**, create your admin login, add your real Windows/Linux PC's IP (e.g. `192.168.1.50`), and click **Connect**!
   Keytime Access streams the **real Windows/Linux desktop directly in the browser using IronRDP WASM**.

## Expose securely over Cloudflare Workers (no open port 3389)

1. Point a **Cloudflare Tunnel** (`cloudflared`) public hostname (e.g. `https://rdp.yourdomain.com`) at `http://localhost:3000`.
2. Deploy `cloudflare/worker.js`:
```powershell
cd cloudflare
npx wrangler login
npx wrangler secret put GATEWAY_ORIGIN
# Paste: https://rdp.yourdomain.com
npx wrangler deploy
```
3. Open your `*.workers.dev` URL (or custom domain) from anywhere to stream your real PC screen right inside Keytime Access!
