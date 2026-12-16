// Written by kennel (decisions/0015). The browser opens http://localhost:<port>; this relays each
// port to the forwarder name kennel pinned to agent:<port>, so a dev server sees Host: localhost.
import net from 'node:net';

for (const pair of (process.env.KENNEL_BROWSER_FORWARDS || '').split(',').filter(Boolean)) {
  const [port, name] = pair.split('=');
  net.createServer((c) => {
    const u = net.connect(Number(port), name);
    const end = () => { c.destroy(); u.destroy(); };
    c.pipe(u); u.pipe(c);
    for (const s of [c, u]) { s.on('error', end); s.on('close', end); }
  }).listen(Number(port), '127.0.0.1');
}
