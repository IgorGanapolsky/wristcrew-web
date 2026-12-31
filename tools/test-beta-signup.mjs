// Run on loopback with Playwright. No credentials, live storage, analytics or messages.
import { chromium } from 'playwright';
import { createServer } from '../server.js';
import assert from 'node:assert/strict';

const records = [];
let offline = false;
const server = createServer({
  posthogKey: '', clarityId: '', allowSignup: () => true,
  saveSignup: async record => {
    if (offline) throw new Error('offline fixture');
    records.push(record);
  },
});
await new Promise(r => server.listen(0, '127.0.0.1', r));
const base = 'http://127.0.0.1:' + server.address().port;
let browser;
try {
  browser = await chromium.launch();
  for (const width of [1280, 390, 320]) {
    const page = await browser.newPage({ viewport: { width, height: 820 } });
    page.setDefaultTimeout(4000);
    const outside = [];
    await page.route('**/*', route => {
      if (new URL(route.request().url()).origin === base) return route.continue();
      outside.push(new URL(route.request().url()).origin);
      return route.abort();
    });
    await page.goto(base + '/?email=fixture%40example.invalid');
    await page.locator('#mac [data-pick="mac"]').click();
    const choices = () => page.locator('input[name=app]:checked').evaluateAll(list => list.map(x => x.value));
    assert.deepEqual(await choices(), ['mac'], 'Mac waitlist link must request Mac only');
    const join = page.locator('#signup button');
    const email = page.locator('#email');
    await email.fill('tester@example.invalid');
    await join.click();
    assert.equal(await page.locator('input[name=adult]:invalid').count(), 1);
    await page.locator('input[name=adult]').check();
    const received = page.waitForRequest(r => r.method() === 'POST' && r.url().startsWith(base + '/waitlist'));
    await join.click();
    assert.equal((await received).url(), base + '/waitlist');
    await page.waitForFunction(() => document.getElementById('signup-note').innerText.includes('on the list'));
    assert.deepEqual(records.at(-1).apps, ['mac']);
    await page.locator('[data-pick="iphone"]').first().click();
    assert.deepEqual(await choices(), ['iphone']);
    await page.locator('input[name=app][value=mac]').check();
    await email.fill('both@example.invalid');
    await page.locator('input[name=adult]').check();
    const prior = records.length;
    offline = true;
    await join.click();
    await page.waitForFunction(() => document.getElementById('signup-note').innerText.includes('could not save'));
    assert.equal(records.length, prior);
    assert.equal(await email.inputValue(), 'both@example.invalid');
    offline = false;
    await join.click();
    await page.waitForFunction(() => document.getElementById('signup-note').innerText.includes('on the list'));
    assert.deepEqual(records.at(-1).apps, ['iphone', 'mac']);
    assert.equal(records.length, prior + 1);
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false);
    assert.deepEqual(outside, []);
    await page.close();
    console.log('Beta flow passed at ' + width + 'px');
  }
} finally {
  if (browser) await browser.close();
  server.close();
}
