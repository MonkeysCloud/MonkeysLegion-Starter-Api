const http = require('node:http');
const https = require('node:https');
const { readFileSync } = require('node:fs');

const [port, upstream, key, cert, frontend] = process.argv.slice(2);
const tls = { key: readFileSync(key), cert: readFileSync(cert) };
https.createServer(tls, (req, res) => {
    const forward = http.request({ hostname: '127.0.0.1', port: upstream, method: req.method,
        path: req.url, headers: req.headers }, result => {
        res.writeHead(result.statusCode, result.headers);
        result.pipe(res);
    });
    forward.on('error', () => { res.writeHead(502); res.end(); });
    req.pipe(forward);
}).listen(Number(port), '127.0.0.1');

https.createServer(tls, (_req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end('<!doctype html><title>API passkey fixture</title>');
}).listen(Number(frontend), '127.0.0.1');
