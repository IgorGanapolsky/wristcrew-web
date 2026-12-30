// Screenshots of the pages as a pull request would ship them. Fails if a page scrolls sideways on a phone.
import { mkdirSync } from 'node:fs';
import { chromium, devices } from 'playwright';
import { createServer } from '../server.js';

const server = createServer();
await new Promise((r) => server.listen(0, '127.0.0.1', r));
const base = `http://127.0.0.1:${server.address().port}`;
mkdirSync('preview', { recursive: true });
const browser = await chromium.launch();
let wide = 0;
for (const [name, options] of [['phone', devices['iPhone 14 Pro']], ['desktop', { viewport: { width: 1280, height: 800 } }]]) {
  const page = await (await browser.newContext(options)).newPage();
  for (const path of ['/', '/whats-new', '/terms', '/privacy']) {
    const res = await page.goto(base + path);
    if (!res.ok()) throw new Error(`${path} answered ${res.status()}`);
    if (name === 'phone' && await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth)) {
      console.error(`${path} scrolls sideways on a phone`);
      wide++;
    }
    await page.screenshot({ path: `preview/${name}${path === '/' ? '-home' : path.replace('/', '-')}.png`, fullPage: true });
  }
}
await browser.close();
server.close();
process.exit(wide ? 1 : 0);
