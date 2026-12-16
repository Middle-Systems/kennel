// The stand-in for the agent's dev server (partsmith's viewer on 5173): a WebGL page that draws a
// full-screen green triangle over a red clear and reports the centre pixel, and /host, which echoes
// the Host header the server received (Vite refuses anything but localhost or an IP).
import http from 'node:http';
const page = `<!doctype html><canvas id=c width=64 height=64></canvas><script>
const c = document.getElementById('c');
let gl = c.getContext('webgl2'), kind = 'webgl2';
if (!gl) { gl = c.getContext('webgl'); kind = 'webgl'; }
const r = { ctx: gl ? kind : null };
if (gl) {
  const d = gl.getExtension('WEBGL_debug_renderer_info');
  r.renderer = d ? gl.getParameter(d.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER);
  gl.clearColor(1, 0, 0, 1); gl.clear(gl.COLOR_BUFFER_BIT);
  const sh = (t, s) => { const x = gl.createShader(t); gl.shaderSource(x, s); gl.compileShader(x); return x; };
  const p = gl.createProgram();
  gl.attachShader(p, sh(gl.VERTEX_SHADER, 'attribute vec2 p;void main(){gl_Position=vec4(p,0.,1.);}'));
  gl.attachShader(p, sh(gl.FRAGMENT_SHADER, 'precision mediump float;void main(){gl_FragColor=vec4(0.,1.,0.,1.);}'));
  gl.linkProgram(p); gl.useProgram(p);
  gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer());
  gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW);
  const l = gl.getAttribLocation(p, 'p'); gl.enableVertexAttribArray(l);
  gl.vertexAttribPointer(l, 2, gl.FLOAT, false, 0, 0); gl.drawArrays(gl.TRIANGLES, 0, 3);
  const px = new Uint8Array(4); gl.readPixels(32, 32, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, px);
  r.center = Array.from(px).join(',');
}
document.title = JSON.stringify(r);
</script>`;
http.createServer((req, res) => {
  if (req.url === '/host') { res.end(String(req.headers.host)); return; }
  res.setHeader('content-type', 'text/html'); res.end(page);
}).listen(Number(process.env.PORT || 5173), '0.0.0.0');
