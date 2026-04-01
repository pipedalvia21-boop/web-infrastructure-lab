const http = require('http');

const BACKENDS = [
  { id: 'backend-python-1', host: 'localhost', port: 5001, healthy: true, requests: 0 },
  { id: 'backend-node-2',   host: 'localhost', port: 5002, healthy: true, requests: 0 },
];

let current = 0;
const stats = { total: 0, start: Date.now() };

function getNext() {
  const healthy = BACKENDS.filter(b => b.healthy);
  if (!healthy.length) return null;
  const b = healthy[current % healthy.length];
  current = (current + 1) % healthy.length;
  return b;
}

// Health checks cada 10 segundos
setInterval(() => {
  BACKENDS.forEach(b => {
    const req = http.request({ host: b.host, port: b.port, path: '/', timeout: 3000 }, res => {
      const wasDown = !b.healthy;
      b.healthy = res.statusCode < 500;
      if (wasDown && b.healthy) console.log(`[HEALTH] ✅ ${b.id} recovered`);
    });
    req.on('error', () => {
      if (b.healthy) console.log(`[HEALTH] ❌ ${b.id} is DOWN`);
      b.healthy = false;
    });
    req.end();
  });
}, 10000);

const server = http.createServer((req, res) => {
  // CORS preflight
  if (req.method === 'OPTIONS') {
    res.writeHead(204, {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET,POST,DELETE,OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type',
      'Access-Control-Allow-Credentials': 'true',
    });
    return res.end();
  }

  // Status endpoint
  if (req.url === '/lb-status') {
    res.writeHead(200, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' });
    return res.end(JSON.stringify({
      uptime: Math.floor((Date.now() - stats.start) / 1000) + 's',
      algorithm: 'round-robin',
      backends: BACKENDS.map(b => ({ id: b.id, port: b.port, healthy: b.healthy, requests: b.requests })),
      stats: { total: stats.total, healthy: BACKENDS.filter(b => b.healthy).length }
    }));
  }

  const backend = getNext();
  if (!backend) {
    res.writeHead(503, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ error: 'All backends down' }));
  }

  stats.total++;
  backend.requests++;
  console.log(`[LB] ${req.method} ${req.url} → ${backend.id}`);

  const proxy = http.request(
    { host: backend.host, port: backend.port, path: req.url, method: req.method,
      headers: { ...req.headers, host: `${backend.host}:${backend.port}` } },
    (proxyRes) => {
      res.writeHead(proxyRes.statusCode, {
        ...proxyRes.headers,
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Credentials': 'true',
        'X-Served-By': backend.id,
      });
      proxyRes.pipe(res);
    }
  );

  proxy.on('error', () => {
    backend.healthy = false;
    res.writeHead(502, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Backend unavailable' }));
  });

  req.pipe(proxy);
});

server.listen(8080, () => {
  console.log('\n🔀 Load Balancer on port 8080');
  console.log('   → backend-python-1 :5001');
  console.log('   → backend-node-2   :5002\n');
});
