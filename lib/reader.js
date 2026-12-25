function b64urlEncode(str) {
  const bytes = new TextEncoder().encode(String(str));
  let bin = '';
  for (let i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function b64urlDecode(str) {
  let s = String(str || '').replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  const bin = atob(s);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}

function blockedHost(hostname) {
  let host = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (!host) return true;
  if (host.startsWith('::ffff:')) {
    const tail = host.slice(7);
    if (/^\d+\.\d+\.\d+\.\d+$/.test(tail)) {
      host = tail;
    } else if (/^[0-9a-f]{1,4}:[0-9a-f]{1,4}$/.test(tail)) {
      const parts = tail.split(':').map(function (h) { return parseInt(h, 16); });
      host = ((parts[0] >> 8) & 255) + '.' + (parts[0] & 255) + '.' + ((parts[1] >> 8) & 255) + '.' + (parts[1] & 255);
    }
  }
  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal')) return true;
  if (host === 'metadata.google.internal') return true;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host)) {
    const p = host.split('.').map(Number);
    if (p.some((n) => n < 0 || n > 255)) return true;
    if (p[0] === 0 || p[0] === 10 || p[0] === 127) return true;
    if (p[0] === 169 && p[1] === 254) return true;
    if (p[0] === 192 && p[1] === 168) return true;
    if (p[0] === 172 && p[1] >= 16 && p[1] <= 31) return true;
    if (p[0] === 100 && p[1] >= 64 && p[1] <= 127) return true;
  }
  if (host === '::1' || host === '::' || host.startsWith('fc') || host.startsWith('fd') || host.startsWith('fe80:')) return true;
  return false;
}

function safeUrl(value, base) {
  try {
    const u = new URL(String(value).trim(), base);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    if (blockedHost(u.hostname)) return null;
    return u;
  } catch (err) {
    return null;
  }
}

const SKIP = /^(#|data:|mailto:|tel:|javascript:|about:|blob:)/i;

function isSkippable(value) {
  return !value || SKIP.test(String(value).trim());
}

function decodeAmp(value) {
  return String(value).replace(/&amp;/gi, '&').replace(/&#0*38;|&#x0*26;/gi, '&');
}

function proxied(u, kind, ref) {
  const hash = u.hash || '';
  const clean = new URL(u.href);
  clean.hash = '';
  let out = (kind === 'raw' ? '/raw?u=' : '/read?u=') + b64urlEncode(clean.href);
  if (kind === 'raw') {
    if (ref) out += '&r=' + b64urlEncode(ref);
    out += hash;
  }
  return out;
}

function rewriteCss(css, base) {
  return String(css)
    .replace(/url\(\s*(["']?)([^"')]+)\1\s*\)/gi, function (m, q, raw) {
      const v = raw.trim();
      if (isSkippable(v)) return m;
      const u = safeUrl(v, base);
      if (!u) return m;
      return 'url("' + proxied(u, 'raw', base) + '")';
    })
    .replace(/@import\s+(["'])([^"']+)\1/gi, function (m, q, raw) {
      if (isSkippable(raw)) return m;
      const u = safeUrl(raw, base);
      if (!u) return m;
      return '@import "' + proxied(u, 'raw', base) + '"';
    });
}





const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const BAR = '<div style="position:sticky;top:0;z-index:2147483647;background:#f4f2ee;border-bottom:1px solid #d9d4c8;font:13px system-ui,-apple-system,\'Segoe UI\',sans-serif;padding:6px 12px"><a href="/" style="color:#1c1b19;text-decoration:none;font-weight:600;letter-spacing:.08em">NOTES</a></div>';

const FETCH_TIMEOUT_MS = 15000;
const ASSET_CACHE = new Map();
const ASSET_CACHE_TTL_MS = 10 * 60 * 1000;
const ASSET_CACHE_MAX_BYTES = 32 * 1024 * 1024;
const ASSET_CACHE_MAX_ITEM = 2 * 1024 * 1024;
let assetCacheBytes = 0;
const BROWSER_CACHEABLE = /^(image\/|font\/|text\/css|text\/javascript|application\/javascript|application\/x-javascript|application\/x-font|application\/font|application\/vnd\.ms-fontobject)/;

function isCacheableType(ct) {
  return BROWSER_CACHEABLE.test(String(ct || '').toLowerCase());
}

function blockedReason(html, status) {
  const s = String(html || '');
  const m = s.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const title = m ? m[1].replace(/\s+/g, ' ').trim().toLowerCase() : '';
  const badStatus = status === 401 || status === 402 || status === 403 || status === 406 || status === 429 || status === 451 || status >= 500;
  if (/^(just a moment|client challenge|attention required|checking your browser|ddos-guard)/.test(title)) return 'blocked';
  if (badStatus && /(captcha|security verification|access restricted|access denied|your access has been blocked|simple page|human verification|are you a robot)/.test(title)) return 'blocked';
  if (/cf-chl-|_Incapsula_Resource|captcha-delivery\.com|px-captcha|geo\.captcha/i.test(s)) return 'blocked';
  if ((badStatus || s.length <= 60000) && /incapsula incident|request unsuccessful|pardon our interruption|access to this page has been denied|blocked by network security|whoa there, pardner|your access has been blocked/i.test(s)) return 'blocked';
  if (s.length > 60000) return '';
  if (badStatus && /challenge-platform|datadome/i.test(s)) return 'blocked';
  const visible = s.replace(/<noscript\b[\s\S]*?<\/noscript\s*>/gi, ' ').replace(/<script[\s\S]*?<\/script>/gi, ' ').replace(/<style[\s\S]*?<\/style>/gi, ' ').replace(/<[^>]+>/g, ' ').replace(/&[a-z#0-9]+;/gi, ' ').replace(/\s+/g, ' ').trim();
  if (visible.length < 400 && /javascript is disabled|requires javascript|javascript is required|javascript to run|javascript to continue/i.test(visible)) return 'js';
  if (visible.length < 400 && /verify (that )?you are (a )?human|please verify you are a human|verify that you're not a robot|complete the security check/i.test(visible)) return 'blocked';
  if (visible.length < 400 && /enable javascript/i.test(visible)) return 'js';
  if (badStatus) return '';
  const hasScript = /<script\b/i.test(s);
  let hasMedia = /<(?:picture|video|iframe|frameset|object|embed|canvas)\b/i.test(s);
  if (!hasMedia) {
    const imgRe = /<img\b[^>]*>/gi;
    let im;
    while ((im = imgRe.exec(s))) {
      const tag = im[0];
      if (/aria-hidden\s*=\s*["']?true/i.test(tag)) continue;
      if (/\shidden\b/i.test(tag)) continue;
      if (/\b(?:width|height)\s*=\s*["']?(?:0|1|2|99999)\b/i.test(tag)) continue;
      hasMedia = true;
      break;
    }
  }
  if (hasScript && !hasMedia && visible.length < 20) return 'js';
  return '';
}

function originProblem(status) {
  if (status === 401 || status === 402 || status === 403 || status === 406 || status === 451) {
    return '<h1>This site did not allow the page.</h1><p>The site may need a login or a subscription, or it blocked the reader (code ' + status + ').</p><p><a href="/">Open another page</a></p>';
  }
  if (status === 404 || status === 410) {
    return '<h1>The site says this page is not there.</h1><p>It may have moved or been removed (code ' + status + ').</p><p><a href="/">Open another page</a></p>';
  }
  if (status === 429) {
    return '<h1>The site is busy.</h1><p>It is limiting how many pages the reader can open. Try again in a minute (code 429).</p><p><a href="/">Open another page</a></p>';
  }
  return '<h1>This site returned an error.</h1><p>The site did not work right now (code ' + status + '). Try again later.</p><p><a href="/">Open another page</a></p>';
}

async function readText(res) {
  const buf = Buffer.from(await res.arrayBuffer());
  const ct = res.headers.get('content-type') || '';
  const m = /charset\s*=\s*["']?([\w-]+)/i.exec(ct);
  let label = m ? m[1] : '';
  let text;
  try {
    text = new TextDecoder(label || 'utf-8').decode(buf);
  } catch (err) {
    label = '';
    text = new TextDecoder('utf-8').decode(buf);
  }
  if (!label) {
    const mm = /<meta[^>]+charset\s*=\s*["']?\s*([\w-]+)/i.exec(text.slice(0, 4096));
    if (mm && !/^utf-?8$/i.test(mm[1])) {
      try {
        text = new TextDecoder(mm[1]).decode(buf);
      } catch (err) { /* keep utf-8 */ }
    }
  }
  return text;
}

function cacheGetAsset(key) {
  const hit = ASSET_CACHE.get(key);
  if (!hit) return null;
  if (Date.now() - hit.at > ASSET_CACHE_TTL_MS) {
    ASSET_CACHE.delete(key);
    assetCacheBytes -= hit.body.length;
    return null;
  }
  ASSET_CACHE.delete(key);
  ASSET_CACHE.set(key, hit);
  return hit;
}

function cachePutAsset(key, body, ct) {
  if (body.length > ASSET_CACHE_MAX_ITEM) return;
  const old = ASSET_CACHE.get(key);
  if (old) {
    assetCacheBytes -= old.body.length;
    ASSET_CACHE.delete(key);
  }
  ASSET_CACHE.set(key, { body: body, ct: ct, at: Date.now() });
  assetCacheBytes += body.length;
  while (assetCacheBytes > ASSET_CACHE_MAX_BYTES && ASSET_CACHE.size > 0) {
    const oldest = ASSET_CACHE.keys().next().value;
    const item = ASSET_CACHE.get(oldest);
    ASSET_CACHE.delete(oldest);
    assetCacheBytes -= item.body.length;
  }
}

function pageHeaders() {
  return {
    'content-type': 'text/html; charset=utf-8',
    'cache-control': 'no-store',
    'x-robots-tag': 'noindex, nofollow',
    'referrer-policy': 'no-referrer'
  };
}

function htmlPage(inner, status) {
  const body = '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex, nofollow"><title>Notes</title><style>body{margin:0;font-family:system-ui,-apple-system,"Segoe UI",sans-serif;background:#f4f2ee;color:#1c1b19}.wrap{max-width:560px;margin:14vh auto 0;padding:0 18px}.brand{font-size:13px;letter-spacing:.12em;text-transform:uppercase;color:#6b665c;margin:0 0 10px}h1{font-size:26px;margin:0 0 12px;line-height:1.25}a{color:#1c1b19}</style></head><body><main class="wrap"><p class="brand">Notes</p>' + inner + '</main></body></html>';
  return new Response(body, { status: status || 200, headers: pageHeaders() });
}

function esc(v) {
  return String(v).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function addTagAttr(tagHtml, attr) {
  return String(tagHtml).replace(/\s*\/?>$/, ' ' + attr + '>');
}

const ATTR_RE = /([a-zA-Z_:][-a-zA-Z0-9_:.]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;

function readAttr(attrs, name) {
  const re = new RegExp('(?:^|\\s)' + name + '\\s*=\\s*(?:"([^"]*)"|\'([^\']*)\'|([^\\s"\'=<>`]+))', 'i');
  const m = re.exec(attrs);
  return m ? (m[1] || m[2] || m[3] || '') : '';
}

function readLink(u, base, suffix) {
  const clean = new URL(u.href);
  clean.hash = '';
  const hash = u.hash || '';
  return '/read?u=' + b64urlEncode(clean.href) + (suffix || '') + hash;
}

function rewriteSrcset(value, base) {
  const s = String(value || '');
  const parts = [];
  let i = 0;
  while (i < s.length) {
    while (i < s.length && /[\s,]/.test(s[i])) i += 1;
    if (i >= s.length) break;
    let j = i;
    while (j < s.length && !/\s/.test(s[j])) j += 1;
    let url = s.slice(i, j);
    let hadComma = false;
    const mEnd = url.match(/,+$/);
    if (mEnd) {
      url = url.slice(0, url.length - mEnd[0].length);
      hadComma = true;
    }
    let desc = '';
    let next = j;
    if (!hadComma) {
      let k = j;
      while (k < s.length && s[k] !== ',') k += 1;
      desc = s.slice(j, k).trim();
      next = k + 1;
    }
    i = next;
    if (!url) continue;
    if (!isSkippable(url)) {
      const u = safeUrl(url, base);
      if (u) url = proxied(u, 'raw', base);
    }
    parts.push(desc ? url + ' ' + desc : url);
  }
  return parts.join(', ');
}

function rewriteAttrs(tagName, attrs, base) {
  const tag = tagName.toLowerCase();
  const rel = readAttr(attrs, 'rel').toLowerCase();
  let out = attrs.replace(ATTR_RE, function (m, name, dq, sq, uq) {
    const lower = name.toLowerCase();
    const hasValue = dq !== undefined || sq !== undefined || uq !== undefined;
    const value = decodeAmp(dq !== undefined ? dq : (sq !== undefined ? sq : (uq !== undefined ? uq : '')));
    if (/^on/i.test(lower)) return '';
    if (lower === 'integrity' || lower === 'crossorigin' || lower === 'ping' || lower === 'nonce') return '';
    if (lower === 'target' && tag === 'a') return 'target="_self"';
    if (!hasValue) return name;
    let next = value;
    if (lower === 'style') {
      next = rewriteCss(value, base);
    } else if (lower === 'srcset' || lower === 'data-srcset' || lower === 'imagesrcset') {
      next = rewriteSrcset(value, base);
    } else if ((tag === 'a' || tag === 'area') && lower === 'href') {
      if (value && !isSkippable(value)) {
        const u = safeUrl(value, base);
        next = u ? readLink(u, base) : '#';
      } else if (/^javascript:/i.test(value)) {
        next = '#';
      }
    } else if (tag === 'link' && lower === 'href') {
      if (/stylesheet|icon|apple-touch/.test(rel)) {
        const u = safeUrl(value, base);
        if (u) next = proxied(u, 'raw', base);
      }
    } else if ((lower === 'href' || lower === 'xlink:href') && tag !== 'a' && tag !== 'area' && tag !== 'link' && tag !== 'base') {
      if (value && !isSkippable(value)) {
        const u = safeUrl(value, base);
        if (u) next = proxied(u, 'raw', base);
      }
    } else if ((tag === 'iframe' || tag === 'frame') && lower === 'src') {
      if (value && !isSkippable(value)) {
        const u = safeUrl(value, base);
        next = u ? readLink(u, base, '&embed=1&r=' + b64urlEncode(base)) : 'about:blank';
      }
    } else if (tag === 'form' && lower === 'action') {
      if (value && !isSkippable(value)) {
        const u = safeUrl(value, base);
        if (u) next = readLink(u, base);
      }
    } else if ((lower === 'src' || lower === 'poster' || lower === 'data' || lower === 'data-src' || lower === 'data-original' || lower === 'data-lazy-src' || lower === 'background') && tag !== 'iframe' && tag !== 'frame') {
      if (value && !isSkippable(value)) {
        const u = safeUrl(value, base);
        if (u) next = proxied(u, 'raw', base);
      }
    }
    return name + '="' + esc(next) + '"';
  });
  if (tag === 'form' && !/\baction\s*=/i.test(attrs)) {
    out += ' action="/read?u=' + b64urlEncode(new URL(base).href) + '"';
  }
  return out;
}

function rewriteHtml(html, pageUrl, embed) {
  let out = String(html || '');
  out = out.replace(/<!--[\s\S]*?-->/g, '');
  out = out.replace(/<script\b[^>]*>[\s\S]*?<\/script\s*>/gi, '');
  out = out.replace(/<script\b[^>]*\/>/gi, '');
  out = out.replace(/<noscript\b[^>]*>([\s\S]*?)<\/noscript\s*>/gi, function (m, inner) {
    return /<(?:img|picture|source|iframe|link|style)\b/i.test(inner) ? inner : '';
  });

  let base = pageUrl.href;
  const bm = out.match(/<base\b[^>]*href\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i);
  if (bm) {
    const bu = safeUrl(decodeAmp(bm[1] || bm[2] || bm[3] || ''), pageUrl.href);
    if (bu) base = bu.href;
  }
  out = out.replace(/<base\b[^>]*>/gi, '');

  out = out.replace(/<style\b([^>]*)>([\s\S]*?)<\/style\s*>/gi, function (m, attrs, css) {
    return '<style' + attrs + '>' + rewriteCss(css, base) + '</style>';
  });

  out = out.replace(/<([a-zA-Z][a-zA-Z0-9:-]*)((?:"[^"]*"|'[^']*'|[^<>"'])*?)(\/?)>/g, function (m, tagName, attrs, slash) {
    const lower = tagName.toLowerCase();
    if (lower === 'meta') {
      const he = readAttr(attrs, 'http-equiv').toLowerCase();
      if (he === 'content-security-policy') return '';
      if (he === 'refresh') {
        const content = decodeAmp(readAttr(attrs, 'content'));
        const um = /url\s*=\s*['"]?([^'";]+)/i.exec(content);
        const mu = um ? safeUrl(um[1], base) : null;
        return mu ? '<meta http-equiv="refresh" content="0; url=' + esc(readLink(mu, base)) + '">' : '';
      }
    }
    if (lower === 'script') return '';
    if (lower === 'link') {
      const rel = readAttr(attrs, 'rel').toLowerCase().trim();
      if (rel && rel.split(/\s+/).every(function (tok) { return /^(preconnect|dns-prefetch|prefetch|prerender|preload|modulepreload|manifest)$/.test(tok); })) return '';
    }
    let rewritten = '<' + tagName + rewriteAttrs(tagName, attrs, base) + (slash || '') + '>';
    if (lower === 'img' || lower === 'source') {
      const curSrc = readAttr(attrs, 'src');
      const placeholderSrc = !curSrc || isSkippable(curSrc) || /(placeholder|spacer|blank|pixel|transparent|lazy|loading|dummy|1x1|default|grey\.|gray\.)/i.test(curSrc);
      if (lower === 'img') {
        const lazySrc = readAttr(attrs, 'data-src') || readAttr(attrs, 'data-original') || readAttr(attrs, 'data-lazy-src');
        if (lazySrc && !isSkippable(lazySrc) && placeholderSrc) {
          const lazyUrl = safeUrl(decodeAmp(lazySrc), base);
          if (lazyUrl) {
            rewritten = addTagAttr(rewritten.replace(/\ssrc="[^"]*"/i, ''), 'src="' + esc(proxied(lazyUrl, 'raw', base)) + '"');
          }
        }
        if (!/\bloading\s*=/i.test(attrs)) {
          rewritten = addTagAttr(rewritten, 'loading="lazy"');
        }
      }
      const lazySet = readAttr(attrs, 'data-srcset') || readAttr(attrs, 'data-lazy-srcset');
      if (lazySet && (!/\ssrcset\s*=/i.test(attrs) || placeholderSrc)) {
        rewritten = rewritten.replace(/\ssrcset="[^"]*"/i, '').replace(/\sdata-(?:lazy-)?srcset=/i, ' srcset=');
      }
    }
    return rewritten;
  });

  if (!embed) {
    if (/<body\b[^>]*>/i.test(out)) out = out.replace(/<body\b([^>]*)>/i, function (m, a) { return '<body' + a + '>' + BAR; });
    else if (/<html\b[^>]*>/i.test(out)) out = out.replace(/<html\b[^>]*>/i, function (m) { return m + BAR; });
    else out = BAR + out;
  }
  return out;
}

function sleep(ms, signal) {
  return new Promise(function (resolve, reject) {
    if (signal && signal.aborted) {
      const e = new Error('aborted');
      e.name = 'AbortError';
      reject(e);
      return;
    }
    function onAbort() {
      clearTimeout(t);
      const e = new Error('aborted');
      e.name = 'AbortError';
      reject(e);
    }
    const t = setTimeout(function () {
      if (signal) signal.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    if (signal) signal.addEventListener('abort', onAbort, { once: true });
  });
}

async function fetchOrigin(url, init, retry) {
  let res = await fetch(url, init);
  let tries = 0;
  while (retry && (res.status === 429 || res.status === 503) && tries < 2) {
    tries += 1;
    try { await res.arrayBuffer(); } catch (err) { /* ignore */ }
    let wait = 600 * tries;
    const ra = Number(res.headers.get('retry-after') || '');
    if (ra > 0 && ra <= 3) wait = ra * 1000;
    await sleep(wait, init.signal);
    res = await fetch(url, init);
  }
  return res;
}

async function handleView(request) {
  const reqUrl = new URL(request.url);
  const u = reqUrl.searchParams.get('u');
  if (!u) return htmlPage('<h1>Open a page.</h1><p><a href="/">Go to the start page</a></p>');

  let target;
  try {
    target = new URL(b64urlDecode(u));
  } catch (err) {
    return htmlPage('<h1>That address is not valid.</h1><p><a href="/">Open another page</a></p>', 400);
  }
  if (target.protocol !== 'http:' && target.protocol !== 'https:') {
    return htmlPage('<h1>Only web pages can be opened.</h1><p><a href="/">Open another page</a></p>', 400);
  }
  if (blockedHost(target.hostname)) {
    return htmlPage('<h1>This address cannot be opened.</h1><p><a href="/">Open another page</a></p>', 403);
  }

  const embed = reqUrl.searchParams.get('embed') === '1';
  const method = request.method === 'POST' ? 'POST' : 'GET';
  if (method === 'GET') {
    for (const pair of reqUrl.searchParams) {
      const k = pair[0];
      const v = pair[1];
      if (k !== 'u' && k !== 'embed' && k !== 'r') target.searchParams.append(k, v);
    }
  }

  const fwdHeaders = new Headers();
  fwdHeaders.set('user-agent', request.headers.get('user-agent') || UA);
  fwdHeaders.set('accept', request.headers.get('accept') || 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8');
  fwdHeaders.set('accept-language', request.headers.get('accept-language') || 'en-US,en;q=0.9');
  for (const h of ['sec-ch-ua', 'sec-ch-ua-mobile', 'sec-ch-ua-platform', 'upgrade-insecure-requests', 'sec-fetch-dest', 'sec-fetch-mode', 'sec-fetch-site', 'sec-fetch-user']) {
    const v = request.headers.get(h);
    if (v) fwdHeaders.set(h, v);
  }
  const rp = reqUrl.searchParams.get('r');
  if (rp) {
    try {
      const ru = new URL(b64urlDecode(rp));
      if ((ru.protocol === 'http:' || ru.protocol === 'https:') && !blockedHost(ru.hostname)) fwdHeaders.set('referer', ru.href);
    } catch (err) { /* ignore */ }
  }
  const init = { method: method, headers: fwdHeaders, redirect: 'follow' };
  if (method === 'POST') {
    const ct = request.headers.get('content-type');
    if (ct) fwdHeaders.set('content-type', ct);
    init.body = await request.arrayBuffer();
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
  let res;
  try {
    res = await fetchOrigin(target.href, { ...init, signal: controller.signal }, method === 'GET');
  } catch (err) {
    clearTimeout(timer);
    if (controller.signal.aborted) {
      return htmlPage('<h1>The page took too long to load.</h1><p><a href="/">Try another page</a></p>', 504);
    }
    return htmlPage('<h1>The page did not load.</h1><p><a href="/">Try another page</a></p>', 502);
  }

  let finalUrl = target;
  try { finalUrl = new URL(res.url || target.href); } catch (err) { finalUrl = target; }
  const ct = (res.headers.get('content-type') || '').toLowerCase();

  if (ct.includes('text/html') || ct.includes('application/xhtml')) {
    let html = '';
    try {
      html = await readText(res);
    } catch (err) {
      clearTimeout(timer);
      if (controller.signal.aborted) {
        return htmlPage('<h1>The page took too long to load.</h1><p><a href="/">Try another page</a></p>', 504);
      }
      return htmlPage('<h1>The page did not load.</h1><p><a href="/">Try another page</a></p>', 502);
    }
    clearTimeout(timer);
    const status = res.status || 200;
    const reason = blockedReason(html, status);
    if (reason === 'blocked') return htmlPage('<h1>This site blocked the reader.</h1><p>The site wants a browser check or scripts. The reader does not run scripts. Try again later.</p><p><a href="/">Open another page</a></p>');
    if (reason === 'js') return htmlPage('<h1>This site needs scripts.</h1><p>The reader does not run scripts, so this page stays empty.</p><p><a href="/">Open another page</a></p>');
    if (status >= 400) return htmlPage(originProblem(status));
    const body = rewriteHtml(html, finalUrl, embed);
    return new Response(body, { status: 200, headers: pageHeaders() });
  }

  const outHeaders = new Headers();
  outHeaders.set('cache-control', 'no-store');
  outHeaders.set('x-robots-tag', 'noindex, nofollow');
  if (ct.startsWith('text/css')) {
    let css = '';
    try {
      css = await readText(res);
    } catch (err) {
      clearTimeout(timer);
      if (controller.signal.aborted) {
        return new Response('The file took too long to load', { status: 504, headers: { 'content-type': 'text/plain; charset=utf-8' } });
      }
      return new Response('The file did not load', { status: 502, headers: { 'content-type': 'text/plain; charset=utf-8' } });
    }
    clearTimeout(timer);
    outHeaders.set('content-type', 'text/css; charset=utf-8');
    return new Response(rewriteCss(css, finalUrl.href), { status: res.status || 200, headers: outHeaders });
  }
  clearTimeout(timer);
  for (const h of ['content-type', 'content-range', 'accept-ranges', 'last-modified', 'etag']) {
    const v = res.headers.get(h);
    if (v) outHeaders.set(h, v);
  }
  if (!outHeaders.get('content-type')) outHeaders.set('content-type', 'text/plain; charset=utf-8');
  if ((res.status || 200) >= 400) {
    try { await res.arrayBuffer(); } catch (err) { /* ignore */ }
    return htmlPage(originProblem(res.status));
  }
  const nullBody = request.method === 'HEAD' || res.status === 204 || res.status === 205 || res.status === 304;
  return new Response(nullBody ? null : res.body, { status: res.status || 200, headers: outHeaders });
}







async function handleAsset(request) {
  const reqUrl = new URL(request.url);
  const u = reqUrl.searchParams.get('u');
  if (!u) return new Response('Not found', { status: 404, headers: { 'content-type': 'text/plain' } });

  let target;
  try {
    target = new URL(b64urlDecode(u));
  } catch (err) {
    return new Response('Bad address', { status: 400, headers: { 'content-type': 'text/plain' } });
  }
  if ((target.protocol !== 'http:' && target.protocol !== 'https:') || blockedHost(target.hostname)) {
    return new Response('Not allowed', { status: 403, headers: { 'content-type': 'text/plain' } });
  }

  const isHead = request.method === 'HEAD';
  const range = request.headers.get('range');
  let referer = '';
  const rp = reqUrl.searchParams.get('r');
  if (rp) {
    try {
      const ru = new URL(b64urlDecode(rp));
      if ((ru.protocol === 'http:' || ru.protocol === 'https:') && !blockedHost(ru.hostname)) referer = ru.href;
    } catch (err) {
      referer = '';
    }
  }
  const cacheKey = referer ? target.href + '|' + referer : target.href;
  if (!isHead && !range) {
    const hit = cacheGetAsset(cacheKey);
    if (hit) {
      const hitHeaders = new Headers();
      hitHeaders.set('content-type', hit.ct);
      hitHeaders.set('cache-control', 'private, max-age=3600');
      hitHeaders.set('x-robots-tag', 'noindex, nofollow');
      return new Response(hit.body, { status: 200, headers: hitHeaders });
    }
  }

  const fwdHeaders = new Headers();
  fwdHeaders.set('user-agent', request.headers.get('user-agent') || UA);
  fwdHeaders.set('accept', request.headers.get('accept') || '*/*');
  fwdHeaders.set('accept-language', request.headers.get('accept-language') || 'en-US,en;q=0.9');
  for (const h of ['sec-ch-ua', 'sec-ch-ua-mobile', 'sec-ch-ua-platform', 'sec-fetch-dest', 'sec-fetch-mode', 'sec-fetch-site']) {
    const v = request.headers.get(h);
    if (v) fwdHeaders.set(h, v);
  }
  if (referer) fwdHeaders.set('referer', referer);
  if (range) fwdHeaders.set('range', range);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
  let res;
  try {
    res = await fetchOrigin(target.href, { method: isHead ? 'HEAD' : 'GET', headers: fwdHeaders, redirect: 'follow', signal: controller.signal }, !isHead && !range);
  } catch (err) {
    clearTimeout(timer);
    if (controller.signal.aborted) return new Response('The file took too long to load', { status: 504, headers: { 'content-type': 'text/plain; charset=utf-8' } });
    return new Response('The file did not load', { status: 502, headers: { 'content-type': 'text/plain' } });
  }

  let finalUrl = target;
  try { finalUrl = new URL(res.url || target.href); } catch (err) { finalUrl = target; }
  const ct = (res.headers.get('content-type') || '').toLowerCase();
  const status = res.status || 200;
  const outHeaders = new Headers();
  outHeaders.set('cache-control', 'no-store');
  outHeaders.set('x-robots-tag', 'noindex, nofollow');

  if (ct.startsWith('text/css')) {
    let css = '';
    try {
      css = await readText(res);
    } catch (err) {
      clearTimeout(timer);
      if (controller.signal.aborted) return new Response('The file took too long to load', { status: 504, headers: { 'content-type': 'text/plain; charset=utf-8' } });
      return new Response('The file did not load', { status: 502, headers: { 'content-type': 'text/plain' } });
    }
    clearTimeout(timer);
    const body = rewriteCss(css, finalUrl.href);
    outHeaders.set('content-type', 'text/css; charset=utf-8');
    if (status === 200 && !isHead && !range) {
      outHeaders.set('cache-control', 'private, max-age=3600');
      cachePutAsset(cacheKey, Buffer.from(body), 'text/css; charset=utf-8');
    }
    return new Response(isHead ? null : body, { status: status, headers: outHeaders });
  }

  for (const h of ['content-type', 'content-range', 'accept-ranges', 'last-modified', 'etag']) {
    const v = res.headers.get(h);
    if (v) outHeaders.set(h, v);
  }
  if (!outHeaders.get('content-type')) outHeaders.set('content-type', 'application/octet-stream');

  if (status === 200 && !isHead && !range && isCacheableType(ct)) {
    const declared = Number(res.headers.get('content-length') || '0');
    if (declared > 0 && declared <= ASSET_CACHE_MAX_ITEM) {
      let body;
      try {
        body = Buffer.from(await res.arrayBuffer());
      } catch (err) {
        clearTimeout(timer);
        if (controller.signal.aborted) return new Response('The file took too long to load', { status: 504, headers: { 'content-type': 'text/plain; charset=utf-8' } });
        return new Response('The file did not load', { status: 502, headers: { 'content-type': 'text/plain' } });
      }
      clearTimeout(timer);
      if (body.length <= ASSET_CACHE_MAX_ITEM) {
        cachePutAsset(cacheKey, body, outHeaders.get('content-type'));
        outHeaders.set('cache-control', 'private, max-age=3600');
      }
      return new Response(body, { status: status, headers: outHeaders });
    }
  }

  clearTimeout(timer);
  if (status === 200 && !range && isCacheableType(ct)) outHeaders.set('cache-control', 'private, max-age=3600');
  const nullBody = isHead || status === 204 || status === 205 || status === 304;
  return new Response(nullBody ? null : res.body, { status: status, headers: outHeaders });
}

export { handleView, handleAsset, rewriteHtml };
