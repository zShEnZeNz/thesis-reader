const TARGET = 'https://thesis-reader.onrender.com/healthz';

async function ping() {
  try {
    const res = await fetch(TARGET, { signal: AbortSignal.timeout(90000) });
    console.log('ping', res.status);
  } catch (err) {
    console.log('ping failed', err && err.message);
  }
}

export default {
  async scheduled(event, env, ctx) {
    ctx.waitUntil(ping());
  },
  async fetch() {
    return new Response('reader ping worker', { headers: { 'content-type': 'text/plain; charset=utf-8' } });
  },
};
