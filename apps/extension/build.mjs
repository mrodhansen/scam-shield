import { execFileSync } from 'node:child_process';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import esbuild from 'esbuild';
import postcss from 'postcss';
import tailwindcss from 'tailwindcss';
import autoprefixer from 'autoprefixer';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..', '..');
const distDir = path.join(__dirname, 'dist');
const releaseDir = path.join(__dirname, 'release');
const iconsSrcDir = path.join(__dirname, 'assets', 'icons');
const isStoreRelease = process.argv.includes('--store');

const CWS_MAX_NAME_LENGTH = 75;
const CWS_MAX_DESCRIPTION_LENGTH = 132;

async function compileTailwind(inputContentFiles) {
  const directiveInput = '@tailwind base;\n@tailwind components;\n@tailwind utilities;\n';
  const result = await postcss([
    tailwindcss({
      config: path.join(__dirname, 'tailwind.config.ts'),
      content: inputContentFiles,
    }),
    autoprefixer(),
  ]).process(directiveInput, { from: undefined });
  return result.css;
}

async function copyFileRequired(src, dest) {
  await fsp.mkdir(path.dirname(dest), { recursive: true });
  await fsp.copyFile(src, dest);
}

async function listFilesRecursive(dir, baseDir = dir) {
  const entries = await fsp.readdir(dir, { withFileTypes: true });
  const files = [];
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...(await listFilesRecursive(full, baseDir)));
    } else if (entry.isFile()) {
      files.push({
        full,
        relative: path.relative(baseDir, full).split(path.sep).join('/'),
      });
    }
  }
  return files;
}

async function readAndValidateManifest() {
  const manifestPath = path.join(__dirname, 'manifest.json');
  const raw = await fsp.readFile(manifestPath, 'utf8');
  const manifest = JSON.parse(raw);

  if (manifest.manifest_version !== 3) {
    throw new Error(`Expected manifest_version 3, got ${String(manifest.manifest_version)}`);
  }
  if (typeof manifest.name !== 'string' || manifest.name.trim().length === 0) {
    throw new Error('manifest.json is missing a valid name.');
  }
  if (manifest.name.length > CWS_MAX_NAME_LENGTH) {
    throw new Error(
      `manifest.json name is ${manifest.name.length} characters (Chrome Web Store limit is ${CWS_MAX_NAME_LENGTH}).`,
    );
  }
  if (typeof manifest.description !== 'string' || manifest.description.trim().length === 0) {
    throw new Error('manifest.json is missing a valid description.');
  }
  if (manifest.description.length > CWS_MAX_DESCRIPTION_LENGTH) {
    throw new Error(
      `manifest.json description is ${manifest.description.length} characters (Chrome Web Store limit is ${CWS_MAX_DESCRIPTION_LENGTH}).`,
    );
  }
  if (typeof manifest.version !== 'string' || !/^\d+(\.\d+){0,3}$/.test(manifest.version)) {
    throw new Error(`manifest.json version "${String(manifest.version)}" is not valid for Chrome Web Store.`);
  }
  const permissions = Array.isArray(manifest.permissions) ? manifest.permissions : [];
  const hostPermissions = Array.isArray(manifest.host_permissions) ? manifest.host_permissions : [];
  if (hostPermissions.includes('<all_urls>') && permissions.includes('activeTab')) {
    throw new Error('manifest.json includes redundant "activeTab" alongside "<all_urls>".');
  }
  return manifest;
}

async function verifyBuiltManifestAssets(manifest) {
  const requiredPaths = new Set();
  if (typeof manifest.options_page === 'string') requiredPaths.add(manifest.options_page);
  if (typeof manifest.action?.default_popup === 'string') {
    requiredPaths.add(manifest.action.default_popup);
  }
  if (typeof manifest.background?.service_worker === 'string') {
    requiredPaths.add(manifest.background.service_worker);
  }
  for (const iconPath of Object.values(manifest.icons ?? {})) {
    if (typeof iconPath === 'string') requiredPaths.add(iconPath);
  }
  for (const iconPath of Object.values(manifest.action?.default_icon ?? {})) {
    if (typeof iconPath === 'string') requiredPaths.add(iconPath);
  }
  for (const cs of manifest.content_scripts ?? []) {
    for (const jsPath of cs.js ?? []) requiredPaths.add(jsPath);
  }

  for (const relPath of requiredPaths) {
    await fsp.access(path.join(distDir, relPath));
  }
}

async function createStoreZip(manifest) {
  const distFiles = await listFilesRecursive(distDir);
  const disallowed = distFiles.filter(
    (f) => f.relative.endsWith('.map') || path.basename(f.relative) === '.DS_Store',
  );
  if (disallowed.length > 0) {
    throw new Error(
      `Store build contains disallowed files: ${disallowed.map((f) => f.relative).join(', ')}`,
    );
  }

  let unpackedBytes = 0;
  for (const f of distFiles) {
    const stat = await fsp.stat(f.full);
    unpackedBytes += stat.size;
  }

  await fsp.mkdir(releaseDir, { recursive: true });
  const zipPath = path.join(releaseDir, `scam-shield-v${manifest.version}.zip`);
  await fsp.rm(zipPath, { force: true });

  execFileSync('zip', ['-r', '-q', '-9', zipPath, '.'], {
    cwd: distDir,
    stdio: 'inherit',
  });

  const zipListing = execFileSync('unzip', ['-Z1', zipPath], {
    encoding: 'utf8',
  })
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean);

  if (!zipListing.includes('manifest.json')) {
    throw new Error('Store archive verification failed: manifest.json is not at the zip root.');
  }
  const badZipEntries = zipListing.filter(
    (entry) => entry.endsWith('.map') || entry.endsWith('.DS_Store'),
  );
  if (badZipEntries.length > 0) {
    throw new Error(`Store archive contains disallowed entries: ${badZipEntries.join(', ')}`);
  }

  const zipStat = await fsp.stat(zipPath);
  const unpackedMb = (unpackedBytes / (1024 * 1024)).toFixed(1);
  const zipMb = (zipStat.size / (1024 * 1024)).toFixed(1);
  console.log(
    `Packaged Chrome Web Store zip: ${zipPath} (${zipListing.length} entries, ${unpackedMb} MB unpacked -> ${zipMb} MB zipped)`,
  );
}

async function main() {
  const manifest = await readAndValidateManifest();
  const enableSourcemap = !isStoreRelease;

  await fsp.rm(distDir, { recursive: true, force: true });
  await fsp.mkdir(path.join(distDir, 'icons'), { recursive: true });
  await fsp.mkdir(path.join(distDir, 'ort'), { recursive: true });

  // 1. Compile pure Tailwind utility sheets (no handwritten CSS rules)
  const [shadowTailwindCss, popupTailwindCss, dashboardTailwindCss] = await Promise.all([
    compileTailwind([
      path.join(__dirname, 'src/content.ts'),
      path.join(__dirname, 'src/ui.ts'),
    ]),
    compileTailwind([
      path.join(__dirname, 'src/popup/popup.html'),
      path.join(__dirname, 'src/popup/popup.ts'),
    ]),
    compileTailwind([
      path.join(__dirname, 'src/dashboard/dashboard.html'),
      path.join(__dirname, 'src/dashboard/**/*.{ts,tsx}'),
    ]),
  ]);

  await Promise.all([
    fsp.writeFile(path.join(distDir, 'popup.css'), popupTailwindCss, 'utf8'),
    fsp.writeFile(path.join(distDir, 'dashboard.css'), dashboardTailwindCss, 'utf8'),
  ]);

  // 2. Bundle background service worker, content script, offscreen ONNX engine, popup, and dashboard
  await Promise.all([
    esbuild.build({
      entryPoints: [path.join(__dirname, 'src/background.ts')],
      outfile: path.join(distDir, 'background.js'),
      bundle: true,
      format: 'esm',
      target: 'chrome120',
      platform: 'browser',
      minify: false,
      sourcemap: enableSourcemap,
    }),
    esbuild.build({
      entryPoints: [path.join(__dirname, 'src/content.ts')],
      outfile: path.join(distDir, 'content.js'),
      bundle: true,
      format: 'iife',
      target: 'chrome120',
      platform: 'browser',
      minify: false,
      sourcemap: enableSourcemap,
      define: {
        __SHADOW_TAILWIND_CSS__: JSON.stringify(shadowTailwindCss),
      },
    }),
    esbuild.build({
      entryPoints: [path.join(__dirname, 'src/offscreen/offscreen.ts')],
      outfile: path.join(distDir, 'offscreen.js'),
      bundle: true,
      format: 'esm',
      target: 'chrome120',
      platform: 'browser',
      conditions: ['browser', 'module', 'import', 'default'],
      minify: false,
      sourcemap: enableSourcemap,
    }),
    esbuild.build({
      entryPoints: [path.join(__dirname, 'src/popup/popup.ts')],
      outfile: path.join(distDir, 'popup.js'),
      bundle: true,
      format: 'esm',
      target: 'chrome120',
      platform: 'browser',
      minify: false,
      sourcemap: enableSourcemap,
    }),
    esbuild.build({
      entryPoints: [path.join(__dirname, 'src/dashboard/main.tsx')],
      outfile: path.join(distDir, 'dashboard.js'),
      bundle: true,
      format: 'esm',
      target: 'chrome120',
      platform: 'browser',
      jsx: 'automatic',
      define: {
        'process.env.NODE_ENV': '"production"',
      },
      minify: true,
      sourcemap: enableSourcemap,
    }),
  ]);

  // 3. Copy static HTML, manifest, precomputed SigLIP 2 prototypes, and local ONNX WASM runtime
  const transformersDist = path.join(repoRoot, 'node_modules', '@huggingface', 'transformers', 'dist');
  const prototypesSrc = path.join(repoRoot, 'packages', 'core', 'src', 'data', 'vision-prototypes.json');

  await Promise.all([
    copyFileRequired(path.join(__dirname, 'manifest.json'), path.join(distDir, 'manifest.json')),
    copyFileRequired(path.join(__dirname, 'src/popup/popup.html'), path.join(distDir, 'popup.html')),
    copyFileRequired(
      path.join(__dirname, 'src/offscreen/offscreen.html'),
      path.join(distDir, 'offscreen.html'),
    ),
    copyFileRequired(
      path.join(__dirname, 'src/dashboard/dashboard.html'),
      path.join(distDir, 'dashboard.html'),
    ),
    copyFileRequired(prototypesSrc, path.join(distDir, 'vision-prototypes.json')),
    copyFileRequired(
      path.join(transformersDist, 'ort-wasm-simd-threaded.jsep.mjs'),
      path.join(distDir, 'ort', 'ort-wasm-simd-threaded.jsep.mjs'),
    ),
    copyFileRequired(
      path.join(transformersDist, 'ort-wasm-simd-threaded.jsep.wasm'),
      path.join(distDir, 'ort', 'ort-wasm-simd-threaded.jsep.wasm'),
    ),
    copyFileRequired(
      path.join(iconsSrcDir, 'icon16.png'),
      path.join(distDir, 'icons', 'icon16.png'),
    ),
    copyFileRequired(
      path.join(iconsSrcDir, 'icon48.png'),
      path.join(distDir, 'icons', 'icon48.png'),
    ),
    copyFileRequired(
      path.join(iconsSrcDir, 'icon128.png'),
      path.join(distDir, 'icons', 'icon128.png'),
    ),
  ]);

  await verifyBuiltManifestAssets(manifest);
  console.log(`Built standalone Chrome extension into ${distDir}${isStoreRelease ? ' (store mode, no sourcemaps)' : ''}`);

  if (isStoreRelease) {
    await createStoreZip(manifest);
  }
}

main().catch((err) => {
  console.error('Extension build failed:', err);
  process.exit(1);
});
