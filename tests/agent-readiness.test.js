import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createServer } from '../server.js';

test('Dockerfile copies every local JS module imported by server.js', () => {
  const serverSrc = fs.readFileSync(new URL('../server.js', import.meta.url), 'utf8');
  const dockerfile = fs.readFileSync(new URL('../Dockerfile', import.meta.url), 'utf8');
  const imports = [...serverSrc.matchAll(/from '\.\/([^']+\.js)'/g)].map((m) => m[1]);
  assert.ok(imports.length >= 4);
  for (const mod of imports) {
    assert.ok(dockerfile.includes(mod), `Dockerfile must COPY ${mod}`);
  }
});

async function withServer(fn) {
  const srv = createServer();
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${srv.address().port}`;
  try {
    await fn(base);
  } finally {
    await new Promise((resolve) => srv.close(resolve));
  }
}

test('GET / supports Markdown for Agents headers, /index.md, /download, and /changelog redirects', async () => {
  await withServer(async (base) => {
    const htmlRes = await fetch(`${base}/`);
    assert.equal(htmlRes.status, 200);
    assert.match(htmlRes.headers.get('content-signal') || '', /search=yes/);
    assert.match(htmlRes.headers.get('link') || '', /\/\.well-known\/mcp\.json/);
    assert.match(htmlRes.headers.get('vary') || '', /Accept/i);

    const mdRes = await fetch(`${base}/`, { headers: { Accept: 'text/markdown' } });
    assert.equal(mdRes.status, 200);
    assert.match(mdRes.headers.get('content-type') || '', /^text\/markdown/);
    assert.ok(Number(mdRes.headers.get('x-markdown-tokens')) > 20);
    const md = await mdRes.text();
    assert.match(md, /# Wristcrew Beta/);

    const idxMd = await fetch(`${base}/index.md`);
    assert.equal(idxMd.status, 200);
    assert.match(idxMd.headers.get('content-type') || '', /^text\/markdown/);

    const dl = await fetch(`${base}/download`, { redirect: 'manual' });
    assert.equal(dl.status, 302);
    assert.equal(dl.headers.get('location'), '/#waitlist');

    const cl = await fetch(`${base}/changelog`, { redirect: 'manual' });
    assert.equal(cl.status, 302);
    assert.equal(cl.headers.get('location'), '/whats-new');
  });
});

test('GET /.well-known/mcp.json and POST /mcp expose public read-only Site MCP tools', async () => {
  await withServer(async (base) => {
    const cardRes = await fetch(`${base}/.well-known/mcp.json`);
    assert.equal(cardRes.status, 200);
    const card = await cardRes.json();
    assert.equal(card.endpoint, 'https://wristcrew.app/mcp');
    assert.equal(card.authentication.type, 'none');

    const rpc = async (payload) => {
      const r = await fetch(`${base}/mcp`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify(payload),
      });
      return { status: r.status, body: r.status === 202 ? null : await r.json() };
    };

    const init = await rpc({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2026-07-28' } });
    assert.equal(init.status, 200);
    assert.equal(init.body.result.protocolVersion, '2026-07-28');

    const list = await rpc({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} });
    assert.equal(list.status, 200);
    const names = list.body.result.tools.map((t) => t.name);
    assert.deepEqual(names, ['get_wristcrew_beta_overview', 'get_wristcrew_whats_new', 'get_wristcrew_waitlist_info']);

    const call = await rpc({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'get_wristcrew_beta_overview', arguments: {} } });
    assert.equal(call.status, 200);
    assert.equal(call.body.result.isError, false);
    assert.equal(call.body.result.structuredContent.product, 'Wristcrew Beta');

    const getRes = await fetch(`${base}/mcp`);
    assert.equal(getRes.status, 405);
  });
});
