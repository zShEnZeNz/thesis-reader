import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import dns from 'node:dns/promises';
import net from 'node:net';
import { Readable } from 'node:stream';
import { fileURLToPath } from 'node:url';
import { WebSocketServer, WebSocket } from 'ws';

const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || (process.env.RENDER ? '0.0.0.0' : '127.0.0.1');
const PUBLIC_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), 'public');
const API_PATH = '/api/v3';
const ROUTE_PREFIX = '/~/view/';
const MAX_BARE_HEADER = 3072;
const MAX_PAYLOAD = 64 * 1024 * 1024;
const NULL_BODY_STATUS = new Set([101, 204, 205, 304]);
const DEFAULT_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.map': 'application/json; charset=utf-8',
  '.wasm': 'application/wasm',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.txt': 'text/plain; charset=utf-8',
  '.xml': 'application/xml; charset=utf-8'
};

const FORBIDDEN_SEND = new Set([
  'connection',
  'content-length',
  'transfer-encoding',
  'host',
  'keep-alive',
  'te',
  'trailer',
  'upgrade',
  'accept-encoding'
]);

/* ---------- address checks ---------- */

function stripBrackets(hostname) {
  return String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
}

function parseIPv4(host) {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!match) return null;
  const parts = match.slice(1).map(Number);
  if (parts.some((n) => n > 255)) return null;
  return parts;
}

function ipv4Blocked(parts) {
  const [a, b, c] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
  if (a === 192 && b === 168) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  if (a >= 224) return true;
  return false;
}

function parseIPv6(hostText) {
  let text = String(hostText || '').toLowerCase();
  if (!text || text.includes('%')) return null;
  if (text.includes('.')) {
    const lastColon = text.lastIndexOf(':');
    if (lastColon < 0) return null;
    const v4 = parseIPv4(text.slice(lastColon + 1));
    if (!v4) return null;
    text = text.slice(0, lastColon + 1) + (((v4[0] << 8) | v4[1]).toString(16)) + ':' + (((v4[2] << 8) | v4[3]).toString(16));
  }
  if (text.indexOf(':::') >= 0) return null;
  if (text.split('::').length - 1 > 1) return null;
  const parts = text.split('::');
  const parseGroups = (part) => {
    if (part === '') return [];
    const out = [];
    for (const group of part.split(':')) {
      if (!/^[0-9a-f]{1,4}$/.test(group)) return null;
      out.push(parseInt(group, 16));
    }
    return out;
  };
  const head = parseGroups(parts[0]);
  const tail = parts.length === 2 ? parseGroups(parts[1]) : null;
  if (head === null || (parts.length === 2 && tail === null)) return null;
  let words;
  if (parts.length === 2) {
    const zeros = 8 - head.length - tail.length;
    if (zeros < 1) return null;
    words = head.concat(new Array(zeros).fill(0), tail);
  } else {
    if (head.length !== 8) return null;
    words = head;
  }
  return words;
}

function ipv6Blocked(words) {
  if (words.every((w) => w === 0)) return true;
  if (words[0] === 0 && words[1] === 0 && words[2] === 0 && words[3] === 0 && words[4] === 0) return true;
  if (words[0] === 0 && words[1] === 0 && words[2] === 0 && words[3] === 0 && words[4] === 0xffff) return true;
  if (words[0] === 0x64 && words[1] === 0xff9b) {
    const v4 = [(words[6] >> 8) & 255, words[6] & 255, (words[7] >> 8) & 255, words[7] & 255];
    if (ipv4Blocked(v4)) return true;
  }
  if (words[0] === 0x2002) {
    const v4 = [(words[1] >> 8) & 255, words[1] & 255, (words[2] >> 8) & 255, words[2] & 255];
    if (ipv4Blocked(v4)) return true;
  }
  if ((words[0] & 0xffc0) === 0xfe80) return true;
  if ((words[0] & 0xffc0) === 0xfec0) return true;
  if ((words[0] & 0xfe00) === 0xfc00) return true;
  if ((words[0] & 0xff00) === 0xff00) return true;
  if (words[0] === 0x2001 && words[1] === 0x0db8) return true;
  return false;
}

function blockedHost(hostname) {
  const host = stripBrackets(hostname);
  if (!host) return true;
  if (net.isIPv6(host)) {
    const words = parseIPv6(host);
    if (!words) return true;
    return ipv6Blocked(words);
  }
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host)) {
    const parts = parseIPv4(host);
    if (!parts) return true;
    return ipv4Blocked(parts);
  }
  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal')) return true;
  if (host === 'metadata.google.internal') return true;
  if (!host.includes('.')) return true;
  return false;
}

const dnsCache = new Map();

async function validateRemoteHost(hostname) {
  if (blockedHost(hostname)) throw new Error('This host is not allowed');
  const host = stripBrackets(hostname);
  if (net.isIP(host)) return;
  const now = Date.now();
  const cached = dnsCache.get(host);
  if (cached && cached.until > now) return;
  let addresses;
  try {
    addresses = await dns.lookup(host, { all: true });
  } catch (err) {
    throw new Error('Could not resolve host');
  }
  if (!addresses.length) throw new Error('Could not resolve host');
  for (const entry of addresses) {
    if (blockedHost(entry.address)) throw new Error('This host is not allowed');
  }
  if (dnsCache.size > 500) dnsCache.clear();
  dnsCache.set(host, { until: now + 60000 });
}

/* ---------- bare v3 relay (HTTP) ---------- */

function baseHeaders() {
  return {
    'cache-control': 'no-store',
    'x-robots-tag': 'noindex, nofollow',
    'access-control-allow-origin': '*',
    'access-control-allow-headers': '*',
    'access-control-allow-methods': '*',
    'access-control-expose-headers': '*',
    'access-control-max-age': '7200'
  };
}

function sendJson(res, status, value) {
  const body = JSON.stringify(value);
  res.writeHead(status, {
    ...baseHeaders(),
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body)
  });
  res.end(body);
}

function readBareHeaderChunks(headers) {
  const chunks = [];
  for (const [name, value] of Object.entries(headers)) {
    const lower = name.toLowerCase();
    if (!lower.startsWith('x-bare-headers-')) continue;
    const index = parseInt(lower.slice('x-bare-headers-'.length), 10);
    if (!Number.isFinite(index)) continue;
    const text = Array.isArray(value) ? value.join('') : String(value);
    chunks[index] = text.startsWith(';') ? text.slice(1) : text;
  }
  if (chunks.length) return chunks.join('');
  return headers['x-bare-headers'];
}

function encodeBareJson(value) {
  return JSON.stringify(value).replace(/[\u007f-\uffff]/g, (ch) => '\\u' + ch.charCodeAt(0).toString(16).padStart(4, '0'));
}

function setBareHeaders(headers, value) {
  if (value.length <= MAX_BARE_HEADER) {
    headers['x-bare-headers'] = value;
    return;
  }
  let index = 0;
  for (let i = 0; i < value.length; i += MAX_BARE_HEADER) {
    headers['x-bare-headers-' + index] = ';' + value.slice(i, i + MAX_BARE_HEADER);
    index += 1;
  }
}

function readBare(req) {
  const rawUrl = req.headers['x-bare-url'];
  if (!rawUrl) throw new Error('Missing X-Bare-URL header');
  let remote;
  try {
    remote = new URL(String(rawUrl));
  } catch (err) {
    throw new Error('Invalid X-Bare-URL header');
  }
  if (remote.protocol !== 'http:' && remote.protocol !== 'https:') throw new Error('Only http and https URLs are supported');
  if (blockedHost(remote.hostname)) throw new Error('This host is not allowed');

  const rawHeaders = readBareHeaderChunks(req.headers);
  let parsed = {};
  if (typeof rawHeaders === 'string' && rawHeaders) {
    try {
      const value = JSON.parse(rawHeaders);
      if (value && typeof value === 'object' && !Array.isArray(value)) parsed = value;
    } catch (err) {
      parsed = {};
    }
  }
  const headers = new Headers();
  for (const [name, value] of Object.entries(parsed)) {
    const lower = name.toLowerCase();
    if (FORBIDDEN_SEND.has(lower) || lower.startsWith('x-bare-')) continue;
    try {
      if (typeof value === 'string') headers.set(name, value);
      else if (Array.isArray(value)) {
        for (const entry of value) if (typeof entry === 'string') headers.append(name, entry);
      }
    } catch (err) { /* skip invalid header */ }
  }
  headers.set('accept-encoding', 'gzip, deflate, br');
  if (!headers.has('user-agent')) headers.set('user-agent', DEFAULT_UA);
  if (!headers.has('accept-language')) headers.set('accept-language', 'en-US,en;q=0.9');
  return { remote, headers };
}

async function handleBare(req, res) {
  if (req.method === 'OPTIONS') {
    res.writeHead(200, baseHeaders());
    res.end();
    return;
  }

  let info;
  try {
    info = readBare(req);
    await validateRemoteHost(info.remote.hostname);
  } catch (err) {
    sendJson(res, 400, { code: 'BAD_REQUEST', message: String((err && err.message) || 'Bad request') });
    return;
  }

  const hasBody = req.method !== 'GET' && req.method !== 'HEAD';
  const init = { method: req.method, headers: info.headers, redirect: 'manual' };
  if (hasBody) {
    init.body = Readable.toWeb(req);
    init.duplex = 'half';
  }

  let upstream;
  try {
    upstream = await fetch(info.remote.href, init);
  } catch (err) {
    if (!res.headersSent) sendJson(res, 502, { code: 'BAD_GATEWAY', message: String((err && err.message) || 'Upstream request failed') });
    return;
  }

  const headerObj = {};
  upstream.headers.forEach((value, key) => { headerObj[key] = value; });
  const setCookies = typeof upstream.headers.getSetCookie === 'function' ? upstream.headers.getSetCookie() : [];
  if (setCookies.length === 1) headerObj['set-cookie'] = setCookies[0];
  else if (setCookies.length > 1) headerObj['set-cookie'] = setCookies;

  const cacheMode = new URL(req.url || '/', 'http://local').searchParams.has('cache');
  const upstreamStatus = upstream.status;
  const status = cacheMode && upstreamStatus === 304 ? 304 : 200;
  const out = baseHeaders();
  if (status !== 304) {
    out['x-bare-status'] = String(upstreamStatus);
    out['x-bare-status-text'] = String(upstream.statusText || '').replace(/[^\x20-\x7e]/g, '').slice(0, 100);
    setBareHeaders(out, encodeBareJson(headerObj));
  }

  const noBody = req.method === 'HEAD' || NULL_BODY_STATUS.has(upstreamStatus);
  res.writeHead(status, out);
  if (noBody || !upstream.body) {
    res.end();
    if (upstream.body) {
      try {
        const p = upstream.body.cancel();
        if (p && p.catch) p.catch(() => {});
      } catch (err) { /* ignore */ }
    }
    return;
  }

  const stream = Readable.fromWeb(upstream.body);
  stream.on('error', () => { try { res.destroy(); } catch (err) { /* ignore */ } });
  res.on('close', () => {
    try { stream.destroy(); } catch (err) { /* ignore */ }
    try {
      const p = upstream.body.cancel();
      if (p && p.catch) p.catch(() => {});
    } catch (err) { /* ignore */ }
  });
  stream.pipe(res);
}

/* ---------- bare v3 relay (WebSocket) ---------- */

const wss = new WebSocketServer({ noServer: true, maxPayload: MAX_PAYLOAD });

function closeSafe(socket, code, reason) {
  try {
    if (!socket || socket.readyState !== WebSocket.OPEN) return;
    let c = Number(code) || 1000;
    if (c < 1000 || c === 1004 || c === 1005 || c === 1006 || c === 1015 || c > 4999) c = 1000;
    socket.close(c, String(reason || '').slice(0, 100));
  } catch (err) { /* ignore */ }
}

function tunnelSocket(client, req) {
  let connected = false;
  const timer = setTimeout(function () {
    if (!connected) closeSafe(client, 1011, 'Timed out');
  }, 10000);
  client.on('error', function () { /* handled by close */ });

  client.once('message', async function (data) {
    clearTimeout(timer);
    try {
      const text = typeof data === 'string' ? data : Buffer.from(data).toString('utf8');
      const packet = JSON.parse(text);
      if (!packet || packet.type !== 'connect' || typeof packet.remote !== 'string') throw new Error('Invalid connect message');
      const protocols = Array.isArray(packet.protocols) ? packet.protocols.filter(function (p) { return typeof p === 'string'; }) : [];
      const target = new URL(packet.remote);
      if (target.protocol !== 'ws:' && target.protocol !== 'wss:') throw new Error('Only ws and wss URLs are supported');
      await validateRemoteHost(target.hostname);

      const headers = {};
      const rawHeaders = packet.headers && typeof packet.headers === 'object' && !Array.isArray(packet.headers) ? packet.headers : {};
      for (const [name, value] of Object.entries(rawHeaders)) {
        const lower = name.toLowerCase();
        if (FORBIDDEN_SEND.has(lower) || lower.startsWith('x-bare-') || lower.startsWith('sec-websocket-')) continue;
        if (typeof value === 'string') headers[name] = value;
        else if (Array.isArray(value)) headers[name] = value.filter(function (v) { return typeof v === 'string'; }).join(', ');
      }
      if (Array.isArray(packet.forwardHeaders)) {
        for (const name of packet.forwardHeaders) {
          if (typeof name !== 'string') continue;
          const lower = name.toLowerCase();
          if (lower.startsWith('x-bare-') || FORBIDDEN_SEND.has(lower)) continue;
          if (req.headers[lower] !== undefined && headers[lower] === undefined) headers[lower] = req.headers[lower];
        }
      }
      for (const name of ['host', 'connection', 'content-length', 'transfer-encoding', 'upgrade', 'origin', 'referer', 'sec-websocket-key', 'sec-websocket-version', 'sec-websocket-extensions', 'sec-websocket-protocol']) delete headers[name];
      if (!headers['user-agent'] && !headers['User-Agent']) headers['user-agent'] = DEFAULT_UA;

      let cookies = [];
      const upstream = new WebSocket(target.href, protocols, { headers: headers, handshakeTimeout: 15000, maxPayload: MAX_PAYLOAD });
      upstream.on('upgrade', function (res) {
        const sc = res.headers['set-cookie'];
        if (sc) cookies = Array.isArray(sc) ? sc : [sc];
      });
      upstream.on('open', function () {
        connected = true;
        try {
          client.send(JSON.stringify({ type: 'open', protocol: upstream.protocol || '', setCookies: cookies }));
        } catch (err) {
          try { upstream.close(); } catch (e) { /* ignore */ }
          return;
        }
        client.on('message', function (msg, isBinary) {
          try { if (upstream.readyState === WebSocket.OPEN) upstream.send(msg, { binary: isBinary }); } catch (err) { /* ignore */ }
        });
        upstream.on('message', function (msg, isBinary) {
          try { if (client.readyState === WebSocket.OPEN) client.send(msg, { binary: isBinary }); } catch (err) { /* ignore */ }
        });
        client.on('close', function (code, reason) {
          closeSafe(upstream, code, reason ? reason.toString() : '');
        });
        upstream.on('close', function (code, reason) {
          closeSafe(client, code, reason ? reason.toString() : '');
        });
      });
      upstream.on('error', function () {
        if (!connected) closeSafe(client, 1011, 'Could not connect');
        else closeSafe(client, 1011, 'Connection error');
      });
      client.on('close', function () {
        if (!connected) { try { upstream.terminate(); } catch (err) { /* ignore */ } }
      });
    } catch (err) {
      closeSafe(client, 1011, String((err && err.message) || 'Connection failed'));
    }
  });
}

/* ---------- static files ---------- */

function serveFile(req, res, pathname) {
  let relative = pathname;
  if (relative === '/') relative = '/index.html';
  let decoded;
  try {
    decoded = decodeURIComponent(relative);
  } catch (err) {
    res.writeHead(400, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' });
    res.end('Bad path');
    return;
  }
  const file = path.normalize(path.join(PUBLIC_DIR, decoded));
  if (file !== PUBLIC_DIR && !file.startsWith(PUBLIC_DIR + path.sep)) {
    res.writeHead(403, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' });
    res.end('Forbidden');
    return;
  }
  fs.stat(file, function (err, stat) {
    if (err || !stat.isFile()) {
      res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store', 'x-robots-tag': 'noindex, nofollow' });
      res.end('Not found');
      return;
    }
    const ext = path.extname(file).toLowerCase();
    const type = path.basename(file) === 'LICENSE' ? 'text/plain; charset=utf-8' : (MIME[ext] || 'application/octet-stream');
    const cacheable = ext === '.wasm' || ext === '.svg' || ext === '.png' || ext === '.ico' || file.endsWith('engine.wasm.js');
    res.writeHead(200, {
      'content-type': type,
      'content-length': stat.size,
      'cache-control': cacheable ? 'public, max-age=3600' : 'no-cache',
      'x-content-type-options': 'nosniff',
      'x-robots-tag': 'noindex, nofollow'
    });
    if (req.method === 'HEAD') {
      res.end();
      return;
    }
    fs.createReadStream(file).on('error', function () { try { res.destroy(); } catch (e) { /* ignore */ } }).pipe(res);
  });
}

/* ---------- server ---------- */

const server = http.createServer({ maxHeaderSize: 65536 }, async function (req, res) {
  try {
    const hostHeader = req.headers.host || '127.0.0.1';
    let parsed;
    try {
      parsed = new URL(req.url || '/', 'http://' + hostHeader);
    } catch (err) {
      res.writeHead(400, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' });
      res.end('Bad request');
      return;
    }
    const pathname = parsed.pathname;
    if (pathname === '/healthz') {
      res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' });
      res.end('ok');
      return;
    }
    if (pathname === API_PATH || pathname === API_PATH + '/') {
      await handleBare(req, res);
      return;
    }
    if (pathname.startsWith(ROUTE_PREFIX) && pathname.endsWith('/engine.wasm.js')) {
      serveFile(req, res, '/engine/engine.wasm.js');
      return;
    }
    serveFile(req, res, pathname);
  } catch (err) {
    try {
      if (!res.headersSent) res.writeHead(502, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' });
      res.end('Bad gateway');
    } catch (e) { /* ignore */ }
  }
});

server.on('upgrade', function (req, socket, head) {
  let pathname = '';
  try {
    pathname = new URL(req.url || '/', 'http://local').pathname;
  } catch (err) {
    pathname = '';
  }
  if (pathname !== API_PATH && pathname !== API_PATH + '/') {
    socket.destroy();
    return;
  }
  wss.handleUpgrade(req, socket, head, function (client) {
    tunnelSocket(client, req);
  });
});

server.on('clientError', function (err, socket) {
  try {
    if (!socket.writable || (err && err.code === 'ECONNRESET')) {
      socket.destroy();
      return;
    }
    const status = err && err.code === 'HPE_HEADER_OVERFLOW' ? '431 Request Header Fields Too Large' : '400 Bad Request';
    socket.end('HTTP/1.1 ' + status + '\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
  } catch (e) {
    try { socket.destroy(); } catch (e2) { /* ignore */ }
  }
});

server.listen(PORT, HOST, function () {
  console.log('Thesis ready on http://' + HOST + ':' + PORT);
});
