import http from 'node:http';
import fs from 'node:fs';
import { Readable } from 'node:stream';
import { handleView, handleAsset } from './lib/reader.js';

const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || (process.env.RENDER ? '0.0.0.0' : '127.0.0.1');
const INDEX = fs.readFileSync(new URL('./index.html', import.meta.url));

async function toRequest(req, url) {
  const headers = new Headers();
  for (const [key, value] of Object.entries(req.headers)) {
    if (value === undefined) continue;
    if (Array.isArray(value)) {
      for (const item of value) headers.append(key, item);
    } else {
      headers.append(key, value);
    }
  }
  const init = { method: req.method, headers };
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    init.body = Buffer.concat(chunks);
  }
  return new Request(url.href, init);
}

function sendWeb(res, webRes) {
  const out = {};
  webRes.headers.forEach((value, key) => { out[key] = value; });
  res.writeHead(webRes.status, out);
  if (!webRes.body) {
    res.end();
    return;
  }
  Readable.fromWeb(webRes.body).on('error', () => res.destroy()).pipe(res);
}

const server = http.createServer(async (req, res) => {
  try {
    const host = req.headers.host || '127.0.0.1';
    const url = new URL(req.url || '/', 'http://' + host);
    const path = url.pathname;

    if (path === '/healthz') {
      res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
      res.end('ok');
      return;
    }
    if (path === '/' || path === '/index.html') {
      const headers = {
        'content-type': 'text/html; charset=utf-8',
        'cache-control': 'no-store',
        'x-robots-tag': 'noindex, nofollow',
        'referrer-policy': 'no-referrer'
      };
      res.writeHead(200, headers);
      res.end(INDEX);
      return;
    }
    if (path === '/read') {
      sendWeb(res, await handleView(await toRequest(req, url)));
      return;
    }
    if (path === '/raw') {
      sendWeb(res, await handleAsset(await toRequest(req, url)));
      return;
    }
    res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' });
    res.end('Not found');
  } catch (err) {
    if (!res.headersSent) res.writeHead(502, { 'content-type': 'text/plain; charset=utf-8' });
    res.end('The page did not load');
  }
});

server.listen(PORT, HOST, () => {
  console.log('Reader ready on http://' + HOST + ':' + PORT);
});
