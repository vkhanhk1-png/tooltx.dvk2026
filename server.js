'use strict';

const express = require('express');
const path = require('path');
const fs = require('fs');
const http = require('http');
const https = require('https');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;

app.disable('x-powered-by');
app.use(express.text({ type: '*/*', limit: '64kb' }));

function _0xDec(arr, k) {
    const buf = Buffer.alloc(arr.length);
    for (let i = 0; i < arr.length; i++) {
        buf[i] = arr[i] ^ ((k + (i * 17)) & 0xff);
    }
    return buf.toString('utf8');
}

const _MK = _0xDec([11,31,63,42,196,206,240,132,135,169,192,52,36,22,104,30,18,34,58,194,213,241,134,233,217,195,92,71,96,117,18,10,44,37,204,221,249,251,144,182,195,93,70,104,97,20,22], 73);
const _EP = {
    d0: _0xDec([65,78,63,44,30,68,160,143,195,171,165,129,155,126,97,67,81,43,53,4,83,225,241,194,164,188,135,145,119,56,68,87,36,117,10,12,228,177,204,168,180,129,152,41,113,67,65,33,58,15], 41),
    v1: _0xDec([83,56,41,30,12,170,142,157,177,189,147,147,105,96,95,81,35,61,3,22,161,207,223,176,182,138,145,99,101,6,90,37,54,67,28,254,246,159,183,183,145,157,99,111], 59),
    t2: _0xDec([37,42,27,240,226,152,156,235,177,144,156,112,120,90,82,56,60,7,7,249,212,156,172,186,151,147,105,124,76,72,101,63,2,19,160,193,193,171,252,134,144,114,97,65,73,101,47,20], 77),
    m3: _0xDec([55,4,245,226,208,142,234,249,131,142,98,98,74,76,36,42,14,233,233,203,198,234,186,136,133,109,119,78,94,62,115,13,16,253,142,211,179,189,202,148,98,108,95,83,59,115,0,26,186], 95)
};

function _fnv32(buf, seed) {
    let h = seed >>> 0;
    for (let i = 0; i < buf.length; i++) {
        h ^= buf[i];
        h = Math.imul(h, 0x01000193);
    }
    return h >>> 0;
}

function _deriveKeyBytes(seedStr, length) {
    const sb = Buffer.from(seedStr, 'utf8');
    const out = Buffer.alloc(length);
    let s0 = _fnv32(Buffer.concat([sb, Buffer.from('|0')]), 0x811c9dc5);
    let s1 = _fnv32(Buffer.concat([sb, Buffer.from('|1')]), 0x9e3779b9);
    let s2 = _fnv32(Buffer.concat([sb, Buffer.from('|2')]), 0x85ebca6b);
    let s3 = _fnv32(Buffer.concat([sb, Buffer.from('|3')]), 0xc2b2ae35);
    for (let i = 0; i < length; i++) {
        s0 >>>= 0; s1 >>>= 0; s2 >>>= 0; s3 >>>= 0;
        let t = (s0 + s1) | 0;
        s0 = s1 ^ (s1 >>> 9);
        s1 = (s2 + (s2 << 3)) | 0;
        s2 = (s2 << 21) | (s2 >>> 11);
        s3 = (s3 + 1 + i) | 0;
        t = (t + s3) | 0;
        s2 = (s2 + t) | 0;
        out[i] = (t >>> 0) & 0xff;
    }
    return out;
}

function _cipherEncrypt(plainBuf, seedStr) {
    const key = _deriveKeyBytes(seedStr, 32);
    const S = new Uint8Array(256);
    for (let i = 0; i < 256; i++) S[i] = i;
    let j = 0;
    for (let i = 0; i < 256; i++) {
        j = (j + S[i] + key[i & 31]) & 0xff;
        const tmp = S[i]; S[i] = S[j]; S[j] = tmp;
    }
    let i = 0; j = 0;
    for (let w = 0; w < 1024; w++) {
        i = (i + 1) & 0xff;
        j = (j + S[i]) & 0xff;
        const tmp = S[i]; S[i] = S[j]; S[j] = tmp;
    }
    const out = Buffer.alloc(plainBuf.length);
    let prev = (key[0] ^ key[15] ^ key[31]) & 0xff;
    for (let idx = 0; idx < plainBuf.length; idx++) {
        i = (i + 1) & 0xff;
        j = (j + S[i]) & 0xff;
        const tmp = S[i]; S[i] = S[j]; S[j] = tmp;
        const ks = S[(S[i] + S[j]) & 0xff];
        const cb = ((plainBuf[idx] ^ ks) + (prev ^ ((idx * 73 + 19) & 0xff))) & 0xff;
        out[idx] = cb;
        prev = cb;
    }
    return out;
}

function _cipherDecrypt(cipherBuf, seedStr) {
    const key = _deriveKeyBytes(seedStr, 32);
    const S = new Uint8Array(256);
    for (let i = 0; i < 256; i++) S[i] = i;
    let j = 0;
    for (let i = 0; i < 256; i++) {
        j = (j + S[i] + key[i & 31]) & 0xff;
        const tmp = S[i]; S[i] = S[j]; S[j] = tmp;
    }
    let i = 0; j = 0;
    for (let w = 0; w < 1024; w++) {
        i = (i + 1) & 0xff;
        j = (j + S[i]) & 0xff;
        const tmp = S[i]; S[i] = S[j]; S[j] = tmp;
    }
    const out = Buffer.alloc(cipherBuf.length);
    let prev = (key[0] ^ key[15] ^ key[31]) & 0xff;
    for (let idx = 0; idx < cipherBuf.length; idx++) {
        i = (i + 1) & 0xff;
        j = (j + S[i]) & 0xff;
        const tmp = S[i]; S[i] = S[j]; S[j] = tmp;
        const ks = S[(S[i] + S[j]) & 0xff];
        const cb = cipherBuf[idx];
        const pb = (((cb - (prev ^ ((idx * 73 + 19) & 0xff))) & 0xff) ^ ks) & 0xff;
        out[idx] = pb;
        prev = cb;
    }
    return out;
}

function _signMac(routeTag, saltHex, ts, nonce, cipherB64) {
    const msg = Buffer.from(`${_MK}|${routeTag}|${saltHex}|${ts}|${nonce}|${cipherB64}`, 'utf8');
    const rev = Buffer.alloc(msg.length);
    for (let i = 0; i < msg.length; i++) rev[i] = msg[msg.length - 1 - i];
    const h1 = _fnv32(msg, 0x811c9dc5).toString(16).padStart(8, '0');
    const h2 = _fnv32(rev, 0x9e3779b9).toString(16).padStart(8, '0');
    const h3 = _fnv32(Buffer.concat([msg, Buffer.from('#3')]), 0x85ebca6b).toString(16).padStart(8, '0');
    const h4 = _fnv32(Buffer.concat([rev, Buffer.from('#4')]), 0xc2b2ae35).toString(16).padStart(8, '0');
    return h1 + h2 + h3 + h4;
}

function _packPacket(obj, routeTag) {
    const raw = Buffer.from(JSON.stringify(obj || {}), 'utf8');
    const header = Buffer.alloc(4);
    header.writeUInt32BE(raw.length, 0);
    const totalUnpadded = 4 + raw.length;
    const rem = totalUnpadded % 64;
    const padLen = rem !== 0 ? (64 - rem) : 64;
    const pad = crypto.randomBytes(padLen);
    const framed = Buffer.concat([header, raw, pad]);
    const saltHex = crypto.randomBytes(12).toString('hex');
    const ts = Date.now();
    const nonce = crypto.randomBytes(6).toString('hex');
    const seed = `${_MK}:${routeTag}:${saltHex}:${ts}:${nonce}`;
    const enc = _cipherEncrypt(framed, seed);
    const p = enc.toString('base64');
    const m = _signMac(routeTag, saltHex, ts, nonce, p);
    return JSON.stringify({ v: 2, k: saltHex, t: ts, n: nonce, p, m });
}

function _unpackPacket(rawBody, routeTag) {
    const pkt = typeof rawBody === 'string' ? JSON.parse(rawBody) : rawBody;
    if (!pkt || pkt.v !== 2 || !pkt.k || !pkt.t || !pkt.n || !pkt.p || !pkt.m) {
        throw new Error('BAD_FRAME');
    }
    const saltHex = String(pkt.k);
    const ts = Number(pkt.t);
    const nonce = String(pkt.n);
    const pB64 = String(pkt.p);
    const mac = String(pkt.m);
    if (_signMac(routeTag, saltHex, ts, nonce, pB64) !== mac) {
        throw new Error('MAC_FAIL');
    }
    const enc = Buffer.from(pB64, 'base64');
    const seed = `${_MK}:${routeTag}:${saltHex}:${ts}:${nonce}`;
    const framed = _cipherDecrypt(enc, seed);
    if (framed.length < 4) throw new Error('SHORT_FRAME');
    const rawLen = framed.readUInt32BE(0);
    if (4 + rawLen > framed.length) throw new Error('LEN_MISMATCH');
    const raw = framed.subarray(4, 4 + rawLen);
    return JSON.parse(raw.toString('utf8'));
}

function _httpRequestJson(targetUrl, method = 'GET', bodyObj = null, timeoutMs = 18000) {
    return new Promise((resolve, reject) => {
        const parsedUrl = new URL(targetUrl);
        const mod = parsedUrl.protocol === 'https:' ? https : http;
        const bodyStr = bodyObj ? JSON.stringify(bodyObj) : null;

        const headers = {
            'Accept': 'application/json, text/plain, */*',
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/128.0.0.0 Safari/537.36',
            'Cache-Control': 'no-cache'
        };
        if (bodyStr) {
            headers['Content-Type'] = 'application/json';
            headers['Content-Length'] = Buffer.byteLength(bodyStr);
        }

        const req = mod.request({
            hostname: parsedUrl.hostname,
            port: parsedUrl.port || (parsedUrl.protocol === 'https:' ? 443 : 80),
            path: parsedUrl.pathname + parsedUrl.search,
            method,
            headers,
            timeout: timeoutMs
        }, (res) => {
            const chunks = [];
            res.on('data', (c) => chunks.push(c));
            res.on('end', () => {
                const text = Buffer.concat(chunks).toString('utf8');
                let json = {};
                try {
                    json = JSON.parse(text);
                } catch {
                    json = { raw: text };
                }
                resolve({
                    ok: res.statusCode >= 200 && res.statusCode < 300,
                    status: res.statusCode,
                    data: json
                });
            });
        });

        req.on('timeout', () => req.destroy(new Error('UPSTREAM_TIMEOUT')));
        req.on('error', (err) => reject(err));

        if (bodyStr) req.write(bodyStr);
        req.end();
    });
}

async function _httpRequestWithRetry(targetUrl, method = 'GET', bodyObj = null, retries = 2, timeoutMs = 18000) {
    let lastErr = null;
    for (let attempt = 0; attempt <= retries; attempt++) {
        try {
            const result = await _httpRequestJson(targetUrl, method, bodyObj, timeoutMs);
            if (result.status === 502 || result.status === 503 || result.status === 504) {
                lastErr = new Error('UPSTREAM_COLD_START_' + result.status);
                await new Promise(r => setTimeout(r, 1200 * (attempt + 1)));
                continue;
            }
            return result;
        } catch (err) {
            lastErr = err;
            if (attempt < retries) {
                await new Promise(r => setTimeout(r, 1200 * (attempt + 1)));
            }
        }
    }
    throw lastErr || new Error('UPSTREAM_FAILED');
}

app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    if (!req.path.endsWith('.mp3')) {
        res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
        res.setHeader('Pragma', 'no-cache');
        res.setHeader('Expires', '0');
    }
    next();
});

app.get('/nhac.mp3', (_req, res) => {
    const musicPath = path.join(__dirname, 'nhac.mp3');
    if (fs.existsSync(musicPath)) {
        res.setHeader('Content-Type', 'audio/mpeg');
        return res.sendFile(musicPath);
    }
    return res.status(404).end();
});

app.post('/_x9f/d0', async (req, res) => {
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    try {
        const payload = _unpackPacket(req.body, 'd0');
        const upstream = await _httpRequestWithRetry(
            _EP.d0,
            'POST',
            { device_id: String(payload.device_id || '') },
            2,
            18000
        );
        return res.status(200).send(_packPacket(upstream, 'd0'));
    } catch {
        return res.status(502).send(_packPacket({ ok: false, status: 502, data: { error: 'CONNECT_ERROR' } }, 'd0'));
    }
});

app.post('/_x9f/v1', async (req, res) => {
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    try {
        const payload = _unpackPacket(req.body, 'v1');
        const upstream = await _httpRequestWithRetry(
            _EP.v1,
            'POST',
            { key: String(payload.key || ''), hwid: String(payload.hwid || '') },
            2,
            20000
        );
        return res.status(200).send(_packPacket(upstream, 'v1'));
    } catch {
        return res.status(502).send(_packPacket({ ok: false, status: 502, data: { error: 'CONNECT_ERROR' } }, 'v1'));
    }
});

app.post('/_x9f/t2', async (req, res) => {
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    try {
        _unpackPacket(req.body, 't2');
        const upstream = await _httpRequestWithRetry(_EP.t2, 'GET', null, 1, 12000);
        return res.status(200).send(_packPacket(upstream, 't2'));
    } catch {
        return res.status(502).send(_packPacket({ ok: false, status: 502, data: null }, 't2'));
    }
});

app.post('/_x9f/m3', async (req, res) => {
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    try {
        _unpackPacket(req.body, 'm3');
        const upstream = await _httpRequestWithRetry(_EP.m3, 'GET', null, 1, 12000);
        return res.status(200).send(_packPacket(upstream, 'm3'));
    } catch {
        return res.status(502).send(_packPacket({ ok: false, status: 502, data: null }, 'm3'));
    }
});

app.get('/health', (_req, res) => {
    res.status(200).json({ status: 'ok' });
});

const indexPath = path.join(__dirname, 'index.html');

app.get('*', (_req, res) => {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.sendFile(indexPath);
});

app.listen(PORT, '0.0.0.0', () => {
    console.log(`[BETVIP-ROBOT] Server running on port ${PORT}`);
});
