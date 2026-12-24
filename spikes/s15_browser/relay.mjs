// The relay inside the browser container: 127.0.0.1:<port> -> browserfwd:<port>, so the browser
// opens http://localhost:<port> and the dev server sees Host: localhost.
import net from 'node:net';
const target = process.env.FWD || 'browserfwd';
for (const port of (process.env.PORTS || '5173').split(',').map(Number)) {
  net.createServer((c) => {
    const u = net.connect(port, target);
    const end = () => { c.destroy(); u.destroy(); };
    c.pipe(u); u.pipe(c);
    for (const s of [c, u]) { s.on('error', end); s.on('close', end); }
  }).listen(port, '127.0.0.1');
}
