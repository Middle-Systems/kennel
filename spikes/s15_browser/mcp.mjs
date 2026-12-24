// An MCP client on the browser's network, as kennel's proxy would be: connect by service name (so
// the server sees a non-localhost Host), navigate, screenshot, read the WebGL result, and try a
// navigation outside the allowed origins.
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';

const say = (...a) => console.log(a.join(' '));
const text = (r) => (r && r.error) ? 'ERROR ' + r.error : ((r && r.content) || []).filter((c) => c.type === 'text').map((c) => c.text).join(' ').replace(/\s+/g, ' ').slice(0, 300);
try {
  const client = new Client({ name: 's15', version: '1.0.0' });
  await client.connect(new StreamableHTTPClientTransport(new URL(process.env.MCP_URL)));
  const tools = (await client.listTools()).tools.map((t) => t.name);
  say('TOOLS', tools.length, tools.join(','));
  const call = async (name, args) => { try { return await client.callTool({ name, arguments: args }); } catch (e) { return { error: String(e).slice(0, 300) }; } };
  say('NAVIGATE', JSON.stringify(text(await call('browser_navigate', { url: 'http://localhost:5173/webgl.html' }))));
  const shot = await call('browser_take_screenshot', {});
  say('SCREENSHOT', ((shot && shot.content) || []).some((c) => c.type === 'image' && (c.data || '').length > 1000));
  say('TITLE', JSON.stringify(text(await call('browser_evaluate', { function: '() => document.title' }))));
  say('OUTSIDE', JSON.stringify(text(await call('browser_navigate', { url: 'http://example.com/' }))));
  await client.close();
} catch (e) {
  say('MCPERROR', JSON.stringify(String(e).slice(0, 400)));
}
process.exit(0);
