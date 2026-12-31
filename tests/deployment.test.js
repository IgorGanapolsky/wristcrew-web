import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createServer } from '../server.js';

test('Railway checks the public health route before serving the new site', async t => {
  const { deploy } = JSON.parse(fs.readFileSync(new URL('../railway.json', import.meta.url), 'utf8'));
  assert.equal(deploy.healthcheckPath, '/health');
  const server = createServer();
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const res = await fetch('http://127.0.0.1:' + server.address().port + deploy.healthcheckPath, {
    headers: { host: 'healthcheck.railway.app' }, redirect: 'manual',
  });
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.service, 'wristcrew-web');
  assert.equal(data.ok, true);
});
