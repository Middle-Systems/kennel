// Run in the browser container: which launch flags give WebGL pixels, what Host the app sees through
// the relay, and what the container can resolve and reach. One RESULT line per fact.
import './relay.mjs';
import { chromium } from 'playwright-core';
import dns from 'node:dns/promises';
import net from 'node:net';
import fs from 'node:fs';

const say = (...a) => console.log(a.join(' '));
const sets = {
  none: [],
  'angle-swiftshader': ['--use-angle=swiftshader', '--enable-unsafe-swiftshader'],
  'gl-angle-swiftshader-webgl': ['--use-gl=angle', '--use-angle=swiftshader-webgl', '--enable-unsafe-swiftshader'],
  'unsafe-swiftshader-only': ['--enable-unsafe-swiftshader'],
};
for (const [name, args] of Object.entries(sets)) {
  let b;
  try {
    b = await chromium.launch({ headless: true, chromiumSandbox: false, args: ['--disable-dev-shm-usage', ...args] });
    const p = await b.newPage();
    await p.goto('http://localhost:5173/webgl.html', { timeout: 15000 });
    await p.waitForFunction(() => document.title.startsWith('{'), null, { timeout: 15000 });
    const r = JSON.parse(await p.title());
    say('WEBGL', name, `ctx=${r.ctx}`, `center=${r.center || '-'}`, `renderer=${JSON.stringify(r.renderer || '')}`);
  } catch (e) {
    say('WEBGL', name, 'error=' + JSON.stringify(String(e).split('\n')[0].slice(0, 200)));
  } finally {
    if (b) await b.close().catch(() => {});
  }
}
try {
  const b = await chromium.launch({ headless: true, chromiumSandbox: false });
  const p = await b.newPage();
  await p.goto('http://localhost:5173/host', { timeout: 15000 });
  say('HOST', (await p.textContent('body')).trim());
  say('BROWSER', b.version());
  await b.close();
} catch (e) {
  say('HOST', 'error=' + JSON.stringify(String(e).slice(0, 200)));
}
for (const n of ['agent', 'gateway', 'host.docker.internal', 'example.com']) {
  let ok = false;
  try { await dns.lookup(n); ok = true; } catch {}
  say('RESOLVES', n, ok);
}
const reach = (host, port) => new Promise((r) => {
  const s = net.connect({ host, port, timeout: 3000 });
  s.on('connect', () => { s.destroy(); r(true); });
  s.on('timeout', () => { s.destroy(); r(false); });
  s.on('error', () => r(false));
});
for (const t of (process.env.TARGETS || '').split(',').filter(Boolean)) {
  const i = t.lastIndexOf(':');
  say('REACH', t, await reach(t.slice(0, i), Number(t.slice(i + 1))));
}
const route = fs.readFileSync('/proc/net/route', 'utf8').split('\n').slice(1).some((l) => l.split('\t')[1] === '00000000');
say('DEFAULTROUTE', route);
process.exit(0);
