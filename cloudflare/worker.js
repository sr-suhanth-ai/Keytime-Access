// Cloudflare Worker edge proxy for Keytime Access by Keytime Systems.
// Routes HTTPS API requests and /ws/rdp WebSocket traffic to your
// private Cloudflare Tunnel origin (zero open router ports).
//
// Configure secrets with:
//   wrangler secret put GATEWAY_ORIGIN
// Optional (for public TCP port probes via Cloudflare Sockets):
//   wrangler secret put EDGE_PROBE_TOKEN

const PRIVATE_HOST_PATTERNS = [
  /^localhost$/i,
  /\.localhost$/i,
  /^127\./,
  /^10\./,
  /^169\.254\./,
  /^192\.168\./,
  /^0\./,
  /^172\.(1[6-9]|2\d|3[0-1])\./,
  /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./,
  /^::1$/,
  /^::$/,
  /^fe[89ab]/i,
  /^f[cd]/i,
  /^ff/i,
];

function isValidPublicHost(hostname) {
  if (!hostname || hostname.length > 253) return false;
  if (/[\s/\\?#@]/.test(hostname)) return false;
  if (PRIVATE_HOST_PATTERNS.some((re) => re.test(hostname))) return false;
  return true;
}

function getCorsHeaders(request, allowedOrigin) {
  const origin = request.headers.get('Origin') || '';
  if (!allowedOrigin || !origin || origin !== allowedOrigin) {
    return {};
  }
  return {
    'Access-Control-Allow-Origin': allowedOrigin,
    'Access-Control-Allow-Credentials': 'true',
    'Access-Control-Allow-Headers': 'Authorization, Content-Type',
    'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
    Vary: 'Origin',
  };
}

function jsonResponse(body, status, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
      ...extraHeaders,
    },
  });
}

function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const cors = getCorsHeaders(request, env.ALLOWED_ORIGIN || '');

    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: cors });
    }

    // Optional Cloudflare Sockets TCP check for PUBLIC RDP endpoints
    if (url.pathname === '/edge/probe' && request.method === 'POST') {
      const configuredToken = env.EDGE_PROBE_TOKEN || '';
      const authHeader = request.headers.get('Authorization') || '';
      const suppliedToken = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
      if (!configuredToken || !safeEqual(suppliedToken, configuredToken)) {
        return jsonResponse({ error: 'Unauthorized edge probe request.' }, 401, cors);
      }

      let payload;
      try {
        payload = await request.json();
      } catch {
        return jsonResponse({ error: 'Invalid JSON body.' }, 400, cors);
      }

      const hostname = typeof payload?.hostname === 'string' ? payload.hostname.trim() : '';
      const port = Number(payload?.port ?? 3389);
      if (!isValidPublicHost(hostname) || !Number.isInteger(port) || port < 1 || port > 65535) {
        return jsonResponse(
          {
            reachable: false,
            status: 'policy-blocked',
            message: 'Cloudflare Workers TCP probes only allow public hostnames and valid ports.',
          },
          400,
          cors,
        );
      }

      const start = Date.now();
      let socket;
      try {
        const { connect } = await import('cloudflare:sockets');
        socket = connect({ hostname, port }, { secureTransport: 'off', allowHalfOpen: false });
        await Promise.race([
          socket.opened,
          new Promise((_, reject) => setTimeout(() => reject(new Error('timeout')), 3200)),
        ]);
        const latencyMs = Date.now() - start;
        await socket.close();
        return jsonResponse(
          {
            reachable: true,
            status: 'reachable',
            latencyMs,
            message: `TCP port ${port} accepted connection in ${latencyMs} ms via Cloudflare edge.`,
          },
          200,
          cors,
        );
      } catch (err) {
        try {
          await socket?.close();
        } catch {
          // ignore close error
        }
        const isTimeout = err instanceof Error && err.message === 'timeout';
        return jsonResponse(
          {
            reachable: false,
            status: isTimeout ? 'timeout' : 'unreachable',
            latencyMs: Date.now() - start,
            message: isTimeout
              ? `Connection to ${hostname}:${port} timed out.`
              : `Could not reach ${hostname}:${port} from Cloudflare edge.`,
          },
          200,
          cors,
        );
      }
    }

    // Reverse proxy API + WebSocket (/ws/rdp) to your Cloudflare Tunnel origin
    if (!env.GATEWAY_ORIGIN) {
      return jsonResponse(
        { error: 'Set GATEWAY_ORIGIN (your Cloudflare Tunnel HTTPS URL) in wrangler secrets.' },
        503,
        cors,
      );
    }

    let originUrl;
    try {
      originUrl = new URL(env.GATEWAY_ORIGIN);
      if (originUrl.protocol !== 'https:') {
        throw new Error('Must be HTTPS');
      }
    } catch {
      return jsonResponse({ error: 'GATEWAY_ORIGIN must be a valid https:// URL.' }, 500, cors);
    }

    // Optionally require Cloudflare Access JWT assertion header when enabled
    if (env.REQUIRE_CF_ACCESS === 'true' && !request.headers.get('Cf-Access-Jwt-Assertion')) {
      return jsonResponse({ error: 'Cloudflare Access authentication required.' }, 401, cors);
    }

    const upstreamUrl = new URL(url.pathname + url.search, originUrl);
    const upstreamHeaders = new Headers(request.headers);
    upstreamHeaders.set('Host', originUrl.host);
    upstreamHeaders.set('X-Forwarded-Host', url.host);
    upstreamHeaders.set('X-Forwarded-Proto', 'https');

    // WebSocket upgrade pass-through for /ws/rdp
    if (request.headers.get('Upgrade')?.toLowerCase() === 'websocket') {
      return fetch(upstreamUrl.toString(), {
        method: 'GET',
        headers: upstreamHeaders,
      });
    }

    const upstreamRes = await fetch(upstreamUrl.toString(), {
      method: request.method,
      headers: upstreamHeaders,
      body: request.method === 'GET' || request.method === 'HEAD' ? undefined : request.body,
      redirect: 'manual',
    });

    const responseHeaders = new Headers(upstreamRes.headers);
    responseHeaders.set('X-Content-Type-Options', 'nosniff');
    responseHeaders.set('Referrer-Policy', 'no-referrer');
    for (const [k, v] of Object.entries(cors)) {
      responseHeaders.set(k, v);
    }

    return new Response(upstreamRes.body, {
      status: upstreamRes.status,
      statusText: upstreamRes.statusText,
      headers: responseHeaders,
    });
  },
};
