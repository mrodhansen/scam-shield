import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { EMPTY_CODE_INSPECTION } from '@scam-shield/protocol';
import { BrowserScanEngine } from '../browser-engine.js';
import {
  BROWSER_TEXT_MODEL_SPEC,
  BROWSER_VISION_MODEL_SPEC,
  type BrowserModelSpec,
} from '../model-specs.js';
import { locateModelFilesInSource, type DirectoryFileLookup } from '../model-storage.js';
import { createExtensionStore, type KeyValueStorageAdapter } from '../store.js';

function makeMemoryStorage(initial: Record<string, unknown> = {}): KeyValueStorageAdapter {
  const map = new Map<string, unknown>(Object.entries(initial));
  return {
    async get(keys) {
      const out: Record<string, unknown> = {};
      for (const k of keys) {
        if (map.has(k)) out[k] = structuredClone(map.get(k));
      }
      return out;
    },
    async set(items) {
      for (const [k, v] of Object.entries(items)) {
        map.set(k, structuredClone(v));
      }
    },
  };
}

function makeMockLookup(
  spec: BrowserModelSpec,
  prefix: readonly string[],
  overrides: Record<string, number | null> = {},
): DirectoryFileLookup {
  const entries = new Map<string, Blob>();
  for (const f of spec.files) {
    const size = f.relativePath in overrides ? overrides[f.relativePath] : f.expectedBytes;
    if (size === null || size === undefined) continue;
    const key = [...prefix, ...f.relativePath.split('/')].join('/');
    // Create a lightweight Blob reporting exact expected byte length without allocating 94 MB in RAM.
    const fakeBlob = { size } as Blob;
    entries.set(key, fakeBlob);
  }
  return {
    async getFile(segments) {
      return entries.get(segments.join('/')) ?? null;
    },
  };
}

describe('Model folder discovery (locateModelFilesInSource)', () => {
  it('finds models in standard ~/.scam-shield/models layout (onnx-community/<repo>/...)', async () => {
    const textLookup = makeMockLookup(BROWSER_TEXT_MODEL_SPEC, [
      'onnx-community',
      'bert-small-phishing-ONNX',
    ]);
    const res = await locateModelFilesInSource(BROWSER_TEXT_MODEL_SPEC, textLookup);
    expect(res.found).toBe(true);
    if (res.found) {
      expect(res.files).toHaveLength(BROWSER_TEXT_MODEL_SPEC.files.length);
    }
  });

  it('finds models when user picks the onnx-community subfolder or direct model folder', async () => {
    const repoFolderLookup = makeMockLookup(BROWSER_VISION_MODEL_SPEC, [
      'siglip2-base-patch16-224-ONNX',
    ]);
    const directFolderLookup = makeMockLookup(BROWSER_VISION_MODEL_SPEC, []);

    expect((await locateModelFilesInSource(BROWSER_VISION_MODEL_SPEC, repoFolderLookup)).found).toBe(
      true,
    );
    expect(
      (await locateModelFilesInSource(BROWSER_VISION_MODEL_SPEC, directFolderLookup)).found,
    ).toBe(true);
  });

  it('fails hard when an ONNX weight file is missing or truncated', async () => {
    const truncatedLookup = makeMockLookup(
      BROWSER_TEXT_MODEL_SPEC,
      ['onnx-community', 'bert-small-phishing-ONNX'],
      { 'onnx/model_uint8.onnx': 1024 },
    );
    const res = await locateModelFilesInSource(BROWSER_TEXT_MODEL_SPEC, truncatedLookup);
    expect(res.found).toBe(false);
    if (!res.found) {
      expect(res.missingFiles.some((m) => m.includes('onnx/model_uint8.onnx'))).toBe(true);
    }
  });
});

describe('Extension settings & sanitized history store', () => {
  it('manages allowlist/blocklist mutually exclusively and rejects malformed domains', async () => {
    const store = createExtensionStore(makeMemoryStorage());
    await store.addAllowlist('MyBank.com');
    let data = await store.getData();
    expect(data.settings.allowlist).toEqual(['mybank.com']);

    await store.addBlocklist('mybank.com');
    data = await store.getData();
    expect(data.settings.allowlist).toEqual([]);
    expect(data.settings.blocklist).toEqual(['mybank.com']);

    await expect(store.addBlocklist('not a domain!!')).rejects.toThrow();
  });

  it('rejects warnThreshold >= blockThreshold and fails hard on corrupt persisted settings', async () => {
    const store = createExtensionStore(makeMemoryStorage());
    await expect(
      store.updateSettings({ warnThreshold: 70, blockThreshold: 60 }),
    ).rejects.toThrow();

    const corruptStore = createExtensionStore(
      makeMemoryStorage({ scamShieldSettings: { blockThreshold: 'broken' } }),
    );
    await expect(corruptStore.getData()).rejects.toThrow();
  });

  it('strips query strings and fragments before saving scan history', async () => {
    const store = createExtensionStore(makeMemoryStorage());
    await store.recordVerdict({
      id: 'scan-1',
      targetKind: 'page',
      itemId: null,
      url: 'https://paypa1-verify.xyz/signin?token=secret123#frag',
      hostname: 'paypa1-verify.xyz',
      score: 92,
      level: 'scam',
      action: 'block_tab',
      allowlisted: false,
      blocklisted: false,
      degraded: false,
      degradedReasons: [],
      signals: [],
      topReasons: ['Brand impersonation'],
      ruleScore: 92,
      textModel: { state: 'ran', score: 90, latencyMs: 5, label: 'phishing', error: null },
      visionModel: { state: 'skipped_no_input', score: null, latencyMs: null, label: null, error: null },
      totalLatencyMs: 6.2,
      scannedAt: new Date().toISOString(),
    });

    const data = await store.getData();
    expect(data.stats.scansCompleted).toBe(1);
    expect(data.stats.threatsBlocked).toBe(1);
    expect(data.history[0]?.urlDisplay).toBe('https://paypa1-verify.xyz/signin');
    expect(data.history[0]?.urlDisplay).not.toContain('secret123');
  });
});

describe('BrowserScanEngine offline rules + fusion', () => {
  it('blocks phishing pages and marks degraded explicitly when ONNX models are not loaded', async () => {
    const engine = new BrowserScanEngine();
    const verdict = await engine.scanPage({
      url: 'https://paypal-security-verify.xyz/signin',
      title: 'Log in to your PayPal account',
      textExcerpt: 'Your PayPal account will be suspended within 24 hours unless you verify now.',
      forms: {
        hasPasswordInput: true,
        hasCreditCardInput: false,
        hasSsnOrIdInput: false,
        hasSeedPhraseInput: false,
        formActions: [],
      },
      behavior: {
        isPopupWindow: false,
        hasBeforeUnloadTrap: false,
        hasFullscreenOverlayPrompt: false,
        hasAutoPlayingAudio: false,
        hasRightClickDisabled: false,
      },
      code: EMPTY_CODE_INSPECTION,
      screenshotDataUrl: null,
      includeVision: false,
    });

    expect(verdict.action).toBe('block_tab');
    expect(verdict.level).toBe('scam');
    expect(verdict.degraded).toBe(true);
    expect(verdict.textModel.state).toBe('skipped_not_loaded');
  });

  it('honors allowlist and blocklist overrides', async () => {
    const engine = new BrowserScanEngine();
    const baseReq = {
      url: 'https://example-test-site.org/',
      title: 'Example',
      textExcerpt: 'Welcome to our page.',
      forms: {
        hasPasswordInput: false,
        hasCreditCardInput: false,
        hasSsnOrIdInput: false,
        hasSeedPhraseInput: false,
        formActions: [],
      },
      behavior: {
        isPopupWindow: false,
        hasBeforeUnloadTrap: false,
        hasFullscreenOverlayPrompt: false,
        hasAutoPlayingAudio: false,
        hasRightClickDisabled: false,
      },
      code: EMPTY_CODE_INSPECTION,
      screenshotDataUrl: null,
      includeVision: false,
    };

    const blocked = await engine.scanPage(baseReq, {
      thresholds: { blockThreshold: 65, warnThreshold: 40 },
      enableTextModel: false,
      enableVisionModel: false,
      allowlist: [],
      blocklist: ['example-test-site.org'],
    });
    expect(blocked.action).toBe('block_tab');
    expect(blocked.blocklisted).toBe(true);

    const allowed = await engine.scanPage(baseReq, {
      thresholds: { blockThreshold: 65, warnThreshold: 40 },
      enableTextModel: false,
      enableVisionModel: false,
      allowlist: ['example-test-site.org'],
      blocklist: [],
    });
    expect(allowed.action).toBe('allow');
    expect(allowed.allowlisted).toBe(true);
  });
});

describe('Chrome Web Store manifest compliance', () => {
  it('enforces manifest v3 limits and avoids redundant permissions', () => {
    const manifestPath = path.resolve(
      path.dirname(fileURLToPath(import.meta.url)),
      '..',
      '..',
      'manifest.json',
    );
    const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8')) as {
      manifest_version: number;
      name: string;
      description: string;
      version: string;
      permissions: string[];
      host_permissions: string[];
    };

    expect(manifest.manifest_version).toBe(3);
    expect(manifest.name.length).toBeGreaterThan(0);
    expect(manifest.name.length).toBeLessThanOrEqual(75);
    expect(manifest.description.length).toBeGreaterThan(0);
    expect(manifest.description.length).toBeLessThanOrEqual(132);
    expect(manifest.version).toMatch(/^\d+(\.\d+){0,3}$/);
    expect(manifest.permissions).not.toContain('activeTab');
    expect(manifest.host_permissions).toContain('<all_urls>');
  });
});
