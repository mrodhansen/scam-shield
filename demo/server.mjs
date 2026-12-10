#!/usr/bin/env node
import fsp from 'node:fs/promises';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import postcss from 'postcss';
import tailwindcss from 'tailwindcss';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.DEMO_PORT ?? 47900);
const HOST = '127.0.0.1';

const PAGES = new Set([
  'index.html',
  'safe-news.html',
  'fake-paypal-login.html',
  'fake-virus-popup.html',
  'fake-webmail-inbox.html',
  'hidden-code-scam.html',
]);

async function buildDemoTailwindCss() {
  const htmlFiles = Array.from(PAGES).map((f) => path.join(__dirname, f));
  const result = await postcss([
    tailwindcss({
      content: htmlFiles,
      theme: { extend: {} },
      plugins: [],
    }),
  ]).process('@tailwind base;\n@tailwind components;\n@tailwind utilities;\n', {
    from: undefined,
  });
  return result.css;
}

async function main() {
  const tailwindCss = await buildDemoTailwindCss();

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url ?? '/', `http://${HOST}:${PORT}`);
    if (url.pathname === '/tailwind.css') {
      res.writeHead(200, { 'Content-Type': 'text/css; charset=utf-8' });
      res.end(tailwindCss);
      return;
    }

    const fileName = url.pathname === '/' ? 'index.html' : url.pathname.replace(/^\/+/, '');
    if (!PAGES.has(fileName)) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Not found');
      return;
    }

    const html = await fsp.readFile(path.join(__dirname, fileName), 'utf8');
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(html);
  });

  server.listen(PORT, HOST, () => {
    console.log(`Scam Shield offline demo pages running at http://${HOST}:${PORT}/`);
    console.log('Open that URL in Chrome with the Scam Shield extension loaded to test:');
    console.log(`  - Safe news page + 1 sneaky ad & 1 bad link: http://${HOST}:${PORT}/safe-news.html`);
    console.log(`  - Fake PayPal login (full-tab lock):         http://${HOST}:${PORT}/fake-paypal-login.html`);
    console.log(`  - Fake virus alert (full-tab lock):          http://${HOST}:${PORT}/fake-virus-popup.html`);
    console.log(`  - Hidden-code scam (looks clean visually!):  http://${HOST}:${PORT}/hidden-code-scam.html`);
    console.log(`  - Webmail inbox (per-email lock):            http://${HOST}:${PORT}/fake-webmail-inbox.html`);
  });
}

main().catch((err) => {
  console.error('Demo server failed:', err);
  process.exit(1);
});
