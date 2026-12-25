import http from 'node:http';
import fs from 'node:fs';
import { Readable } from 'node:stream';
import { handleView, handleAsset } from './lib/reader.js';

const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || '127.0.0.1';
const INDEX = fs.readFileSync(new URL('./index.html', import.meta.url));

function toRequest(req, url) {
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
  if (req.method === 'GET' || req.method === 'HEAD') {
    return Promise.resolve(new Request(url.href, init));
  }
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => {
      init.body = Buffer.concat(chunks);
      resolve(new Request(url.href, init));
    });
    req.on('error', reject);
  });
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
    if (path === '/') {
      const headers = {
        'content-type': 'text/html; charset=utf-8',
        'cache-control': 'no-store',
        'x-robots-tag': 'noindex, nofollow',
        'referrer-policy': 'no-referrer'
      };
      res.writeHead(200, headers);
      res.end(req.method === 'HEAD' ? undefined : INDEX);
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
