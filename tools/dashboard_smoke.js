// Smoke test: load the dashboard in headless Chromium and fail on any page error.
// Usage: meme-node dashboard --port 6530 & node tools/dashboard_smoke.js [port]
const { chromium } = require('playwright');
(async () => {
  const port = process.argv[2] || '6530';
  const b = await chromium.launch();
  const p = await b.newPage();
  const errs = [];
  p.on('pageerror', e => errs.push(e.message));
  await p.goto(`http://127.0.0.1:${port}/`);
  await p.waitForSelector('.grid', { timeout: 15000 });
  await p.waitForTimeout(500);
  await b.close();
  if (errs.length) { console.error('page errors:', errs); process.exit(1); }
  console.log('dashboard ok');
})();
