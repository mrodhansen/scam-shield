import {
  AutoProcessor,
  RawImage,
  SiglipVisionModel,
  env,
  pipeline,
  type Processor,
  type TextClassificationPipeline,
  type TextClassificationSingle,
} from '@huggingface/transformers';
import { z } from 'zod';
import {
  DEFAULT_BLOCK_THRESHOLD,
  DEFAULT_WARN_THRESHOLD,
  hostMatchesRuleList,
  type DetectionSignal,
  type EngineModelsStatus,
  type ModelExecutionSummary,
  type ScanAdOrImageRequest,
  type ScanButtonRequest,
  type ScanEmailRequest,
  type ScanLinkRequest,
  type ScanPageRequest,
  type ScanVerdict,
  type SingleModelStatus,
} from '@scam-shield/protocol';
import {
  analyzeButton,
  analyzeEmail,
  analyzeLink,
  analyzePage,
  analyzeText,
  analyzeUrl,
  extractTargetUrlFromHandler,
  findBrandById,
  isHighTrustWebHost,
  isOfficialBrandHost,
  safeParseUrl,
} from '@scam-shield/core/rules';
import {
  fuseVerdict,
  makeErrorModelSummary,
  makeSkippedModelSummary,
  type FusionThresholds,
} from '@scam-shield/core/fusion';
import {
  BROWSER_TEXT_MODEL_SPEC,
  BROWSER_VISION_MODEL_SPEC,
  type BrowserModelSpec,
} from './model-specs.js';
import {
  DEFAULT_MODEL_META,
  clearAllStoredModels,
  downloadAllModelsToOpfs,
  getStoredModelMeta,
  inspectAllStoredModels,
  inspectStoredModel,
  readStoredModelFile,
  type ModelTransferProgress,
  type StoredModelMeta,
} from './model-storage.js';

export interface BrowserScanOptions {
  thresholds: FusionThresholds;
  enableTextModel: boolean;
  enableVisionModel: boolean;
  allowlist: readonly string[];
  blocklist: readonly string[];
}

export const DEFAULT_BROWSER_SCAN_OPTIONS: BrowserScanOptions = {
  thresholds: {
    blockThreshold: DEFAULT_BLOCK_THRESHOLD,
    warnThreshold: DEFAULT_WARN_THRESHOLD,
  },
  enableTextModel: true,
  enableVisionModel: true,
  allowlist: [],
  blocklist: [],
};

const PHISHING_LABEL_IDS = new Set<string>(['phishing', 'LABEL_1', 'fraud']);
const HUMAN_LABEL_NAMES: Record<string, string> = {
  LABEL_0: 'safe',
  LABEL_1: 'phishing',
  safe: 'safe',
  phishing: 'phishing',
};

const PrototypeEntrySchema = z.object({
  id: z.string().min(1),
  category: z.enum(['scam_ui', 'scam_ad', 'brand_login', 'benign']),
  brandId: z.string().nullable(),
  label: z.string().min(1),
  embedding: z.array(z.number()).min(64),
});

const VisionPrototypesFileSchema = z.object({
  version: z.literal(1),
  repoId: z.string().min(1),
  dim: z.number().int().positive(),
  generatedAt: z.string().datetime(),
  prototypes: z.array(PrototypeEntrySchema).min(4),
});

interface LoadedPrototype {
  id: string;
  category: 'scam_ui' | 'scam_ad' | 'brand_login' | 'benign';
  brandId: string | null;
  label: string;
  vector: Float32Array;
}

interface CacheEntry {
  verdict: ScanVerdict;
  expiresAt: number;
}

const CACHE_MAX_ENTRIES = 256;
const CACHE_TTL_MS = 3 * 60 * 1000;

function makeUuid(): string {
  return typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
    ? crypto.randomUUID()
    : `ext-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
}

function fastStringHash(input: string): string {
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  for (let i = 0; i < input.length; i += 1) {
    const ch = input.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 0x01000193);
    h2 = Math.imul(h2 ^ ch, 0x85ebca6b);
  }
  return `${(h1 >>> 0).toString(16)}-${(h2 >>> 0).toString(16)}-${input.length}`;
}

function l2Normalize(values: ArrayLike<number>): Float32Array {
  const out = new Float32Array(values.length);
  let sumSq = 0;
  for (let i = 0; i < values.length; i += 1) {
    const v = values[i] ?? 0;
    sumSq += v * v;
  }
  const norm = Math.sqrt(sumSq);
  if (norm === 0) {
    throw new Error('Zero-norm embedding produced by vision encoder.');
  }
  for (let i = 0; i < values.length; i += 1) {
    out[i] = (values[i] ?? 0) / norm;
  }
  return out;
}

function dotProduct(a: Float32Array, b: Float32Array): number {
  const len = Math.min(a.length, b.length);
  let sum = 0;
  for (let i = 0; i < len; i += 1) {
    sum += (a[i] ?? 0) * (b[i] ?? 0);
  }
  return sum;
}

function sigmoid(x: number): number {
  return 1 / (1 + Math.exp(-x));
}

function decodeImageDataUrlToBlob(dataUrl: string): Blob {
  const match = dataUrl.match(/^data:(image\/(?:png|jpeg|webp));base64,([A-Za-z0-9+/=]+)$/);
  if (!match) {
    throw new Error('Invalid image data URL: expected base64 PNG, JPEG, or WebP.');
  }
  const mime = match[1]!;
  const binary = atob(match[2]!);
  if (binary.length === 0) {
    throw new Error('Decoded image data URL is empty.');
  }
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return new Blob([bytes], { type: mime });
}

function configureStrictOfflineTransformers(): void {
  const opfsCache = {
    async match(request: RequestInfo | URL): Promise<Response | undefined> {
      const key =
        typeof request === 'string'
          ? request
          : request instanceof URL
            ? request.href
            : request.url;
      const clean = key.replace(/^\/+/, '');
      if (!clean.startsWith('models/')) return undefined;
      const rest = clean.slice('models/'.length);
      const parts = rest.split('/');
      if (parts.length < 3) return undefined;
      const repoId = `${parts[0]}/${parts[1]}`;
      const relativePath = parts.slice(2).join('/');
      const file = await readStoredModelFile(repoId, relativePath);
      if (!file) return undefined;

      const contentType = relativePath.endsWith('.json')
        ? 'application/json'
        : relativePath.endsWith('.txt')
          ? 'text/plain; charset=utf-8'
          : 'application/octet-stream';
      return new Response(file, {
        status: 200,
        headers: {
          'Content-Type': contentType,
          'Content-Length': String(file.size),
        },
      });
    },
    async put(): Promise<void> {
      // Read-only during inference; writes happen only through explicit download or local folder import.
    },
  };

  env.allowRemoteModels = false;
  env.allowLocalModels = true;
  env.localModelPath = '/models/';
  env.useBrowserCache = false;
  env.useCustomCache = true;
  env.customCache = opfsCache;

  const wasmBackend = env.backends.onnx.wasm;
  if (wasmBackend) {
    wasmBackend.wasmPaths =
      typeof chrome !== 'undefined' && chrome.runtime?.getURL
        ? chrome.runtime.getURL('ort/')
        : '/ort/';
    wasmBackend.numThreads = 1;
    wasmBackend.proxy = false;
  }
}

function makeInitialStatus(spec: BrowserModelSpec): SingleModelStatus {
  return {
    id: spec.id,
    label: spec.label,
    repoId: spec.repoId,
    fileName: spec.primaryOnnxFile,
    expectedBytes: spec.totalExpectedBytes,
    downloadedBytes: 0,
    state: 'not_downloaded',
    error: null,
  };
}

function formatModelsLocation(meta: StoredModelMeta, readyAny: boolean): string {
  if (meta.source === 'local_folder') {
    return `Local folder: ${meta.sourceLabel}`;
  }
  if (meta.source === 'download' || readyAny) {
    return 'Extension storage';
  }
  return 'Not installed';
}

export interface BrowserModelsStatus extends EngineModelsStatus {
  source: StoredModelMeta;
}

export class BrowserScanEngine {
  private textPipe: TextClassificationPipeline | null = null;
  private visionProcessor: Processor | null = null;
  private visionModel: Awaited<ReturnType<typeof SiglipVisionModel.from_pretrained>> | null = null;
  private prototypes: LoadedPrototype[] = [];
  private readonly cache = new Map<string, CacheEntry>();

  private textStatus: SingleModelStatus = makeInitialStatus(BROWSER_TEXT_MODEL_SPEC);
  private visionStatus: SingleModelStatus = makeInitialStatus(BROWSER_VISION_MODEL_SPEC);
  private modelMeta: StoredModelMeta = { ...DEFAULT_MODEL_META };

  private activeDownloadPromise: Promise<void> | null = null;
  private downloadAbortController: AbortController | null = null;
  private readonly statusListeners = new Set<(status: BrowserModelsStatus) => void>();

  public onStatusChange(listener: (status: BrowserModelsStatus) => void): () => void {
    this.statusListeners.add(listener);
    return () => {
      this.statusListeners.delete(listener);
    };
  }

  private emitStatus(): void {
    const snap = this.getModelsStatus();
    for (const listener of this.statusListeners) {
      listener(snap);
    }
  }

  public getModelsStatus(): BrowserModelsStatus {
    const readyAny =
      this.textStatus.state === 'ready' ||
      this.visionStatus.state === 'ready' ||
      this.textStatus.downloadedBytes > 0 ||
      this.visionStatus.downloadedBytes > 0;
    return {
      offlineOnlyEnforced: this.activeDownloadPromise === null,
      modelsDir: formatModelsLocation(this.modelMeta, readyAny),
      text: { ...this.textStatus },
      vision: { ...this.visionStatus },
      source: { ...this.modelMeta },
    };
  }

  public clearCache(): void {
    this.cache.clear();
  }

  public async initFromStorage(): Promise<BrowserModelsStatus> {
    this.modelMeta = await getStoredModelMeta().catch(() => ({ ...DEFAULT_MODEL_META }));
    const { text, vision } = await inspectAllStoredModels();

    this.textStatus = {
      ...this.textStatus,
      downloadedBytes: text.downloadedBytes,
      state: text.complete ? (this.textPipe ? 'ready' : 'loading') : 'not_downloaded',
      error:
        text.mismatchedFiles.length > 0
          ? `Incomplete files: ${text.mismatchedFiles.join('; ')}`
          : null,
    };
    this.visionStatus = {
      ...this.visionStatus,
      downloadedBytes: vision.downloadedBytes,
      state: vision.complete ? (this.visionModel ? 'ready' : 'loading') : 'not_downloaded',
      error:
        vision.mismatchedFiles.length > 0
          ? `Incomplete files: ${vision.mismatchedFiles.join('; ')}`
          : null,
    };
    this.emitStatus();

    const loaders: Promise<void>[] = [];
    if (text.complete && !this.textPipe) {
      loaders.push(this.loadTextModel());
    }
    if (vision.complete && !this.visionModel) {
      loaders.push(this.loadVisionModel());
    }
    await Promise.all(loaders);
    return this.getModelsStatus();
  }

  public async reloadModels(): Promise<BrowserModelsStatus> {
    await this.disposeModels();
    return this.initFromStorage();
  }

  public async deleteStoredModels(): Promise<BrowserModelsStatus> {
    this.cancelDownload();
    await this.disposeModels();
    await clearAllStoredModels();
    this.modelMeta = { ...DEFAULT_MODEL_META };
    this.textStatus = makeInitialStatus(BROWSER_TEXT_MODEL_SPEC);
    this.visionStatus = makeInitialStatus(BROWSER_VISION_MODEL_SPEC);
    this.clearCache();
    this.emitStatus();
    return this.getModelsStatus();
  }

  private async loadTextModel(): Promise<void> {
    this.textStatus = { ...this.textStatus, state: 'loading', error: null };
    this.emitStatus();
    try {
      const check = await inspectStoredModel(BROWSER_TEXT_MODEL_SPEC);
      if (!check.complete) {
        const details = [...check.missingFiles, ...check.mismatchedFiles].join(', ');
        throw new Error(`Text model files incomplete: ${details}`);
      }

      if (this.textPipe) {
        await this.textPipe.dispose();
        this.textPipe = null;
      }

      configureStrictOfflineTransformers();
      const loaded = await pipeline('text-classification', BROWSER_TEXT_MODEL_SPEC.repoId, {
        dtype: BROWSER_TEXT_MODEL_SPEC.dtype,
        local_files_only: true,
        device: 'wasm',
      });
      if (loaded.tokenizer) {
        loaded.tokenizer.model_max_length = 512;
      }
      this.textPipe = loaded;
      this.textStatus = {
        ...this.textStatus,
        downloadedBytes: BROWSER_TEXT_MODEL_SPEC.totalExpectedBytes,
        state: 'ready',
        error: null,
      };
      this.clearCache();
    } catch (err) {
      this.textStatus = {
        ...this.textStatus,
        state: 'error',
        error: err instanceof Error ? err.message : String(err),
      };
    }
    this.emitStatus();
  }

  private async loadPrototypes(): Promise<LoadedPrototype[]> {
    const protoUrl =
      typeof chrome !== 'undefined' && chrome.runtime?.getURL
        ? chrome.runtime.getURL('vision-prototypes.json')
        : '/vision-prototypes.json';
    const res = await fetch(protoUrl);
    if (!res.ok) {
      throw new Error(`Failed to load bundled vision prototypes (HTTP ${res.status}).`);
    }
    const parsed = VisionPrototypesFileSchema.parse(await res.json());
    if (parsed.repoId !== BROWSER_VISION_MODEL_SPEC.repoId) {
      throw new Error(
        `Vision prototypes repo mismatch: expected ${BROWSER_VISION_MODEL_SPEC.repoId}, got ${parsed.repoId}`,
      );
    }
    return parsed.prototypes.map((entry) => {
      if (entry.embedding.length !== parsed.dim) {
        throw new Error(`Prototype "${entry.id}" dimension mismatch.`);
      }
      return {
        id: entry.id,
        category: entry.category,
        brandId: entry.brandId,
        label: entry.label,
        vector: l2Normalize(entry.embedding),
      };
    });
  }

  private async loadVisionModel(): Promise<void> {
    this.visionStatus = { ...this.visionStatus, state: 'loading', error: null };
    this.emitStatus();
    try {
      const check = await inspectStoredModel(BROWSER_VISION_MODEL_SPEC);
      if (!check.complete) {
        const details = [...check.missingFiles, ...check.mismatchedFiles].join(', ');
        throw new Error(`Vision model files incomplete: ${details}`);
      }

      if (this.visionModel) {
        await this.visionModel.dispose();
        this.visionModel = null;
      }
      this.visionProcessor = null;

      const prototypes = await this.loadPrototypes();
      configureStrictOfflineTransformers();

      const [processor, model] = await Promise.all([
        AutoProcessor.from_pretrained(BROWSER_VISION_MODEL_SPEC.repoId, {
          local_files_only: true,
        }),
        SiglipVisionModel.from_pretrained(BROWSER_VISION_MODEL_SPEC.repoId, {
          dtype: BROWSER_VISION_MODEL_SPEC.dtype,
          model_file_name: 'vision_model',
          local_files_only: true,
          device: 'wasm',
        }),
      ]);

      this.prototypes = prototypes;
      this.visionProcessor = processor;
      this.visionModel = model;
      this.visionStatus = {
        ...this.visionStatus,
        downloadedBytes: BROWSER_VISION_MODEL_SPEC.totalExpectedBytes,
        state: 'ready',
        error: null,
      };
      this.clearCache();
    } catch (err) {
      this.visionStatus = {
        ...this.visionStatus,
        state: 'error',
        error: err instanceof Error ? err.message : String(err),
      };
    }
    this.emitStatus();
  }

  public async downloadAndLoadModels(
    onProgress?: (event: ModelTransferProgress) => void,
  ): Promise<BrowserModelsStatus> {
    if (this.activeDownloadPromise) {
      await this.activeDownloadPromise;
      return this.getModelsStatus();
    }

    const controller = new AbortController();
    this.downloadAbortController = controller;

    this.activeDownloadPromise = (async () => {
      try {
        this.textStatus = { ...this.textStatus, state: 'downloading', error: null };
        this.visionStatus = { ...this.visionStatus, state: 'downloading', error: null };
        this.emitStatus();

        await downloadAllModelsToOpfs((ev) => {
          if (ev.modelId === 'text') {
            this.textStatus = {
              ...this.textStatus,
              state: 'downloading',
              downloadedBytes: ev.downloadedBytes,
            };
          } else {
            this.visionStatus = {
              ...this.visionStatus,
              state: 'downloading',
              downloadedBytes: ev.downloadedBytes,
            };
          }
          this.emitStatus();
          onProgress?.(ev);
        }, controller.signal);

        this.modelMeta = await getStoredModelMeta().catch(() => ({ ...DEFAULT_MODEL_META }));
        await this.loadTextModel();
        await this.loadVisionModel();
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        if (this.textStatus.state === 'downloading') {
          this.textStatus = { ...this.textStatus, state: 'error', error: message };
        }
        if (this.visionStatus.state === 'downloading') {
          this.visionStatus = { ...this.visionStatus, state: 'error', error: message };
        }
        this.emitStatus();
        throw err;
      } finally {
        this.activeDownloadPromise = null;
        this.downloadAbortController = null;
        this.emitStatus();
      }
    })();

    await this.activeDownloadPromise;
    return this.getModelsStatus();
  }

  public cancelDownload(): void {
    this.downloadAbortController?.abort(new Error('Model download canceled.'));
  }

  private async runTextModel(
    inputText: string,
    enabled: boolean,
  ): Promise<{ summary: ModelExecutionSummary; signals: DetectionSignal[] }> {
    if (!enabled) {
      return { summary: makeSkippedModelSummary('skipped_disabled'), signals: [] };
    }
    if (inputText.trim().length < 12) {
      return { summary: makeSkippedModelSummary('skipped_no_input'), signals: [] };
    }
    if (!this.textPipe) {
      return { summary: makeSkippedModelSummary('skipped_not_loaded'), signals: [] };
    }

    const start = performance.now();
    try {
      const trimmed = inputText.trim().slice(0, 1400);
      const rawResult = await this.textPipe(trimmed, { top_k: 2 });
      const latencyMs = Math.round((performance.now() - start) * 10) / 10;

      const entries: TextClassificationSingle[] = Array.isArray(rawResult)
        ? rawResult.flatMap((item) => (Array.isArray(item) ? item : [item]))
        : [rawResult];

      let phishingProb = 0;
      let topEntry: TextClassificationSingle | null = null;
      for (const entry of entries) {
        if (PHISHING_LABEL_IDS.has(entry.label)) {
          phishingProb += entry.score;
        }
        if (!topEntry || entry.score > topEntry.score) {
          topEntry = entry;
        }
      }

      const score = Math.round(Math.max(0, Math.min(100, phishingProb * 100)));
      const topLabel = topEntry ? (HUMAN_LABEL_NAMES[topEntry.label] ?? topEntry.label) : 'unknown';

      const signals: DetectionSignal[] = [];
      if (score >= 70) {
        signals.push({
          id: 'text_model_phishing',
          source: 'text_model',
          severity: score >= 92 ? 'high' : 'medium',
          weight: score,
          summary: `Offline text model flagged this wording as likely scam (${score}%)`,
          detail: `Single-pass BERT-Small classifier predicted "${topLabel}" with ${score}% phishing probability in ${latencyMs} ms.`,
        });
      }

      return {
        summary: {
          state: 'ran',
          score,
          latencyMs,
          label: topLabel,
          error: null,
        },
        signals,
      };
    } catch (err) {
      return { summary: makeErrorModelSummary(err, performance.now() - start), signals: [] };
    }
  }

  private async runVisionModel(
    imageDataUrl: string | null,
    hostname: string,
    mode: 'page' | 'ad_or_image',
    enabled: boolean,
  ): Promise<{ summary: ModelExecutionSummary; signals: DetectionSignal[] }> {
    if (!enabled) {
      return { summary: makeSkippedModelSummary('skipped_disabled'), signals: [] };
    }
    if (!imageDataUrl) {
      return { summary: makeSkippedModelSummary('skipped_no_input'), signals: [] };
    }
    if (!this.visionProcessor || !this.visionModel || this.prototypes.length === 0) {
      return { summary: makeSkippedModelSummary('skipped_not_loaded'), signals: [] };
    }

    const start = performance.now();
    try {
      const blob = decodeImageDataUrlToBlob(imageDataUrl);
      const image = await RawImage.fromBlob(blob);
      const inputs = await this.visionProcessor(image);
      const outputs = (await this.visionModel(inputs)) as { pooler_output?: { data: Float32Array } };
      if (!outputs.pooler_output) {
        throw new Error('SigLIP 2 vision encoder did not return pooler_output.');
      }

      const imageVec = l2Normalize(outputs.pooler_output.data);
      const matches = this.prototypes.map((proto) => ({
        id: proto.id,
        category: proto.category,
        brandId: proto.brandId,
        label: proto.label,
        similarity: Math.round(dotProduct(imageVec, proto.vector) * 10000) / 10000,
      }));
      const latencyMs = Math.round((performance.now() - start) * 10) / 10;

      const topBenign = matches
        .filter((m) => m.category === 'benign')
        .sort((a, b) => b.similarity - a.similarity)[0];
      const scamCategories =
        mode === 'ad_or_image' ? ['scam_ad', 'scam_ui'] : ['scam_ui', 'scam_ad'];
      const topScam = matches
        .filter((m) => scamCategories.includes(m.category))
        .sort((a, b) => b.similarity - a.similarity)[0];
      const topBrand = matches
        .filter((m) => m.category === 'brand_login')
        .sort((a, b) => b.similarity - a.similarity)[0];

      const benignSim = topBenign?.similarity ?? 0;
      const scamMargin = topScam ? topScam.similarity - benignSim : -0.1;
      let scamUiScore = Math.round(sigmoid((scamMargin - 0.009) * 55) * 100);
      if (topScam && topScam.similarity < 0.06) {
        scamUiScore = Math.min(scamUiScore, 25);
      }

      let brandSpoofScore = 0;
      let spoofedBrandLabel: string | null = null;
      let spoofedBrandId: string | null = null;
      let spoofedOfficialDomain: string | null = null;

      if (mode === 'page' && topBrand && topBrand.brandId) {
        const brand = findBrandById(topBrand.brandId);
        const isOfficial = brand && hostname ? isOfficialBrandHost(hostname, brand) : false;
        if (brand && !isOfficial) {
          const brandMargin = topBrand.similarity - benignSim;
          if (topBrand.similarity >= 0.09 && brandMargin > 0.004) {
            brandSpoofScore = Math.round(sigmoid((brandMargin - 0.014) * 60) * 100);
            spoofedBrandLabel = brand.displayName;
            spoofedBrandId = brand.id;
            spoofedOfficialDomain = brand.officialDomains[0] ?? '';
          }
        }
      }

      const score = Math.max(0, Math.min(100, Math.max(scamUiScore, brandSpoofScore)));
      const signals: DetectionSignal[] = [];

      if (brandSpoofScore >= 55 && spoofedBrandLabel && spoofedBrandId) {
        signals.push({
          id: `vision_brand_spoof_${spoofedBrandId}`,
          source: 'vision_model',
          severity: brandSpoofScore >= 80 ? 'critical' : 'high',
          weight: brandSpoofScore,
          summary: `Screen visually resembles a ${spoofedBrandLabel} login page on an unofficial site (${brandSpoofScore}%)`,
          detail: `Offline SigLIP 2 matched "${topBrand?.label}" (sim ${topBrand?.similarity.toFixed(3)} vs benign ${benignSim.toFixed(3)}), but host "${hostname}" is not ${spoofedOfficialDomain}.`,
        });
      }

      if (scamUiScore >= 55 && topScam) {
        signals.push({
          id: `vision_${topScam.id}`,
          source: 'vision_model',
          severity: scamUiScore >= 80 ? 'high' : 'medium',
          weight: scamUiScore,
          summary: `Screen visually matches "${topScam.label}" (${scamUiScore}%)`,
          detail: `Offline SigLIP 2 visual similarity ${topScam.similarity.toFixed(3)} vs benign baseline ${benignSim.toFixed(3)} in ${latencyMs} ms.`,
        });
      }

      const topLabel =
        brandSpoofScore >= scamUiScore && spoofedBrandLabel
          ? `spoofed_${spoofedBrandId}_login`
          : topScam && scamUiScore >= 45
            ? topScam.id
            : (topBenign?.id ?? 'benign');

      return {
        summary: {
          state: 'ran',
          score,
          latencyMs,
          label: topLabel,
          error: null,
        },
        signals,
      };
    } catch (err) {
      return { summary: makeErrorModelSummary(err, performance.now() - start), signals: [] };
    }
  }

  private cacheGet(key: string): ScanVerdict | null {
    const entry = this.cache.get(key);
    if (!entry) return null;
    if (Date.now() > entry.expiresAt) {
      this.cache.delete(key);
      return null;
    }
    this.cache.delete(key);
    this.cache.set(key, entry);
    return entry.verdict;
  }

  private cacheSet(key: string, verdict: ScanVerdict): void {
    if (this.cache.size >= CACHE_MAX_ENTRIES) {
      const oldestKey = this.cache.keys().next().value;
      if (oldestKey !== undefined) {
        this.cache.delete(oldestKey);
      }
    }
    this.cache.set(key, {
      verdict,
      expiresAt: Date.now() + CACHE_TTL_MS,
    });
  }

  private buildCacheKey(prefix: string, payload: string, options: BrowserScanOptions): string {
    return fastStringHash(
      `${prefix}\0${payload}\0${JSON.stringify({
        b: options.thresholds.blockThreshold,
        w: options.thresholds.warnThreshold,
        t: options.enableTextModel && this.textPipe !== null,
        v: options.enableVisionModel && this.visionModel !== null,
        a: options.allowlist,
        k: options.blocklist,
      })}`,
    );
  }

  public async scanPage(
    request: ScanPageRequest,
    options: BrowserScanOptions = DEFAULT_BROWSER_SCAN_OPTIONS,
  ): Promise<ScanVerdict> {
    const start = performance.now();
    const parsed = safeParseUrl(request.url);
    const hostname = parsed.hostname;
    const targetKind = request.behavior.isPopupWindow ? 'popup' : 'page';

    const blocklisted = hostname ? hostMatchesRuleList(hostname, options.blocklist) : false;
    const allowlisted =
      !blocklisted && hostname ? hostMatchesRuleList(hostname, options.allowlist) : false;

    if (blocklisted || allowlisted) {
      return fuseVerdict({
        id: makeUuid(),
        targetKind,
        itemId: null,
        url: request.url,
        hostname,
        allowlisted,
        blocklisted,
        isOfficialTrustedBrandHost: hostname ? isHighTrustWebHost(hostname) : false,
        ruleSignals: [],
        modelSignals: [],
        textModel: makeSkippedModelSummary('skipped_disabled'),
        visionModel: makeSkippedModelSummary('skipped_disabled'),
        thresholds: options.thresholds,
        totalLatencyMs: performance.now() - start,
      });
    }

    const imageHash = request.screenshotDataUrl ? fastStringHash(request.screenshotDataUrl) : 'none';
    const codeHash = fastStringHash(JSON.stringify(request.code));
    const cacheKey = this.buildCacheKey(
      targetKind,
      `${request.url}|${request.title}|${request.textExcerpt.slice(0, 800)}|${JSON.stringify(request.forms)}|${JSON.stringify(request.behavior)}|${codeHash}|${request.includeVision}|${imageHash}`,
      options,
    );
    const cached = this.cacheGet(cacheKey);
    if (cached) {
      return { ...cached, id: makeUuid(), scannedAt: new Date().toISOString() };
    }

    const ruleSignals = analyzePage(request);
    const textInput = `${request.url}\n${request.title}\n${request.textExcerpt.slice(0, 1400)}`.trim();

    const [textOut, visionOut] = await Promise.all([
      this.runTextModel(textInput, options.enableTextModel),
      this.runVisionModel(
        request.includeVision ? request.screenshotDataUrl : null,
        hostname,
        'page',
        options.enableVisionModel && request.includeVision,
      ),
    ]);

    const verdict = fuseVerdict({
      id: makeUuid(),
      targetKind,
      itemId: null,
      url: request.url,
      hostname,
      allowlisted: false,
      blocklisted: false,
      isOfficialTrustedBrandHost: hostname ? isHighTrustWebHost(hostname) : false,
      ruleSignals,
      modelSignals: [...textOut.signals, ...visionOut.signals],
      textModel: textOut.summary,
      visionModel: visionOut.summary,
      thresholds: options.thresholds,
      totalLatencyMs: performance.now() - start,
    });

    this.cacheSet(cacheKey, verdict);
    return verdict;
  }

  public async scanLink(
    request: ScanLinkRequest,
    options: BrowserScanOptions = DEFAULT_BROWSER_SCAN_OPTIONS,
  ): Promise<ScanVerdict> {
    const start = performance.now();
    const parsed = safeParseUrl(request.link.href);
    const hostname = parsed.hostname;
    const blocklisted = hostname ? hostMatchesRuleList(hostname, options.blocklist) : false;
    const allowlisted =
      !blocklisted && hostname ? hostMatchesRuleList(hostname, options.allowlist) : false;

    if (blocklisted || allowlisted) {
      return fuseVerdict({
        id: makeUuid(),
        targetKind: 'link',
        itemId: request.link.id,
        url: request.link.href,
        hostname,
        allowlisted,
        blocklisted,
        isOfficialTrustedBrandHost: hostname ? isHighTrustWebHost(hostname) : false,
        ruleSignals: [],
        modelSignals: [],
        textModel: makeSkippedModelSummary('skipped_disabled'),
        visionModel: makeSkippedModelSummary('skipped_no_input'),
        thresholds: options.thresholds,
        totalLatencyMs: performance.now() - start,
      });
    }

    const cacheKey = this.buildCacheKey(
      'link',
      `${request.pageUrl}|${request.link.href}|${request.link.anchorText}|${request.link.insideAdContainer}|${request.link.looksLikeDownloadButton}`,
      options,
    );
    const cached = this.cacheGet(cacheKey);
    if (cached) {
      return {
        ...cached,
        id: makeUuid(),
        itemId: request.link.id,
        scannedAt: new Date().toISOString(),
      };
    }

    const pageParsed = safeParseUrl(request.pageUrl);
    const isSameSiteItem =
      Boolean(parsed.registrableDomain) &&
      parsed.registrableDomain === pageParsed.registrableDomain &&
      !parsed.isLoopback;

    const ruleSignals = analyzeLink(request.pageUrl, request.link);
    const textForModel = request.link.href.startsWith('http') ? request.link.href : '';
    const textOut = await this.runTextModel(textForModel, options.enableTextModel);

    const verdict = fuseVerdict({
      id: makeUuid(),
      targetKind: 'link',
      itemId: request.link.id,
      url: request.link.href,
      hostname,
      allowlisted: false,
      blocklisted: false,
      isOfficialTrustedBrandHost: hostname ? isHighTrustWebHost(hostname) : false,
      isSameSiteItem,
      ruleSignals,
      modelSignals: textOut.signals,
      textModel: textOut.summary,
      visionModel: makeSkippedModelSummary('skipped_no_input'),
      thresholds: options.thresholds,
      totalLatencyMs: performance.now() - start,
    });

    this.cacheSet(cacheKey, verdict);
    return verdict;
  }

  public async scanButton(
    request: ScanButtonRequest,
    options: BrowserScanOptions = DEFAULT_BROWSER_SCAN_OPTIONS,
  ): Promise<ScanVerdict> {
    const start = performance.now();
    const effectiveUrl =
      request.button.targetUrl ??
      extractTargetUrlFromHandler(request.button.inlineHandlerCode, request.pageUrl) ??
      request.pageUrl;
    const parsed = safeParseUrl(effectiveUrl);
    const hostname = parsed.hostname;
    const blocklisted = hostname ? hostMatchesRuleList(hostname, options.blocklist) : false;
    const allowlisted =
      !blocklisted && hostname ? hostMatchesRuleList(hostname, options.allowlist) : false;

    if (blocklisted || allowlisted) {
      return fuseVerdict({
        id: makeUuid(),
        targetKind: 'button',
        itemId: request.button.id,
        url: effectiveUrl,
        hostname,
        allowlisted,
        blocklisted,
        isOfficialTrustedBrandHost: hostname ? isHighTrustWebHost(hostname) : false,
        ruleSignals: [],
        modelSignals: [],
        textModel: makeSkippedModelSummary('skipped_disabled'),
        visionModel: makeSkippedModelSummary('skipped_no_input'),
        thresholds: options.thresholds,
        totalLatencyMs: performance.now() - start,
      });
    }

    const cacheKey = this.buildCacheKey(
      'button',
      `${request.pageUrl}|${request.button.label}|${effectiveUrl}|${request.button.opensNewWindow}|${request.button.insideAdContainer}|${request.button.inlineHandlerCode ?? ''}`,
      options,
    );
    const cached = this.cacheGet(cacheKey);
    if (cached) {
      return {
        ...cached,
        id: makeUuid(),
        itemId: request.button.id,
        scannedAt: new Date().toISOString(),
      };
    }

    const pageParsed = safeParseUrl(request.pageUrl);
    const isSameSiteItem =
      Boolean(parsed.registrableDomain) &&
      parsed.registrableDomain === pageParsed.registrableDomain &&
      !parsed.isLoopback;

    const ruleSignals = analyzeButton(request.pageUrl, request.button);
    const textForModel =
      effectiveUrl.startsWith('http') && effectiveUrl !== request.pageUrl
        ? `${request.button.label}\n${effectiveUrl}`
        : '';
    const textOut = await this.runTextModel(textForModel, options.enableTextModel);

    const verdict = fuseVerdict({
      id: makeUuid(),
      targetKind: 'button',
      itemId: request.button.id,
      url: effectiveUrl,
      hostname,
      allowlisted: false,
      blocklisted: false,
      isOfficialTrustedBrandHost: hostname ? isHighTrustWebHost(hostname) : false,
      isSameSiteItem,
      ruleSignals,
      modelSignals: textOut.signals,
      textModel: textOut.summary,
      visionModel: makeSkippedModelSummary('skipped_no_input'),
      thresholds: options.thresholds,
      totalLatencyMs: performance.now() - start,
    });

    this.cacheSet(cacheKey, verdict);
    return verdict;
  }

  public async scanEmail(
    request: ScanEmailRequest,
    options: BrowserScanOptions = DEFAULT_BROWSER_SCAN_OPTIONS,
  ): Promise<ScanVerdict> {
    const start = performance.now();
    const senderMatch = request.senderEmail.trim().toLowerCase().match(/@([a-z0-9.-]+)$/);
    const senderHost = senderMatch?.[1] ?? safeParseUrl(request.pageUrl).hostname;

    const blocklisted = senderHost ? hostMatchesRuleList(senderHost, options.blocklist) : false;
    const allowlisted =
      !blocklisted && senderHost ? hostMatchesRuleList(senderHost, options.allowlist) : false;

    if (blocklisted || allowlisted) {
      return fuseVerdict({
        id: makeUuid(),
        targetKind: 'email',
        itemId: request.itemId,
        url: request.pageUrl,
        hostname: senderHost,
        allowlisted,
        blocklisted,
        isOfficialTrustedBrandHost: false,
        ruleSignals: [],
        modelSignals: [],
        textModel: makeSkippedModelSummary('skipped_disabled'),
        visionModel: makeSkippedModelSummary('skipped_no_input'),
        thresholds: options.thresholds,
        totalLatencyMs: performance.now() - start,
      });
    }

    const ruleSignals = analyzeEmail(request);
    const emailText = [
      `From: ${request.senderName} <${request.senderEmail}>`,
      `Subject: ${request.subject}`,
      request.bodyExcerpt.slice(0, 1500),
    ].join('\n');

    const textOut = await this.runTextModel(emailText, options.enableTextModel);

    return fuseVerdict({
      id: makeUuid(),
      targetKind: 'email',
      itemId: request.itemId,
      url: request.pageUrl,
      hostname: senderHost,
      allowlisted: false,
      blocklisted: false,
      isOfficialTrustedBrandHost: false,
      ruleSignals,
      modelSignals: textOut.signals,
      textModel: textOut.summary,
      visionModel: makeSkippedModelSummary('skipped_no_input'),
      thresholds: options.thresholds,
      totalLatencyMs: performance.now() - start,
    });
  }

  public async scanAdOrImage(
    request: ScanAdOrImageRequest,
    options: BrowserScanOptions = DEFAULT_BROWSER_SCAN_OPTIONS,
  ): Promise<ScanVerdict> {
    const start = performance.now();
    const effectiveUrl = request.destinationUrl ?? request.pageUrl;
    const parsed = safeParseUrl(effectiveUrl);
    const hostname = parsed.hostname;

    const blocklisted = hostname ? hostMatchesRuleList(hostname, options.blocklist) : false;
    const allowlisted =
      !blocklisted && hostname ? hostMatchesRuleList(hostname, options.allowlist) : false;

    if (blocklisted || allowlisted) {
      return fuseVerdict({
        id: makeUuid(),
        targetKind: request.targetKind,
        itemId: request.itemId,
        url: effectiveUrl,
        hostname,
        allowlisted,
        blocklisted,
        isOfficialTrustedBrandHost: hostname ? isHighTrustWebHost(hostname) : false,
        ruleSignals: [],
        modelSignals: [],
        textModel: makeSkippedModelSummary('skipped_disabled'),
        visionModel: makeSkippedModelSummary('skipped_disabled'),
        thresholds: options.thresholds,
        totalLatencyMs: performance.now() - start,
      });
    }

    const ruleSignals: DetectionSignal[] = [];
    if (request.destinationUrl) {
      ruleSignals.push(...analyzeUrl(request.destinationUrl).signals);
      ruleSignals.push(
        ...analyzeLink(request.pageUrl, {
          id: request.itemId,
          href: request.destinationUrl,
          anchorText: request.textExcerpt.slice(0, 200),
          title: null,
          looksLikeDownloadButton: /\b(download|install|update|get\s+now|clean\s+now)\b/i.test(
            request.textExcerpt,
          ),
          insideAdContainer: request.targetKind === 'ad',
        }).filter((sig) => !ruleSignals.some((existing) => existing.id === sig.id)),
      );
    }
    if (request.textExcerpt.trim().length > 0) {
      ruleSignals.push(...analyzeText(request.textExcerpt));
    }

    const textInput = [request.destinationUrl ?? '', request.textExcerpt].filter(Boolean).join('\n');
    const [textOut, visionOut] = await Promise.all([
      this.runTextModel(textInput, options.enableTextModel),
      this.runVisionModel(request.imageDataUrl, hostname, 'ad_or_image', options.enableVisionModel),
    ]);

    return fuseVerdict({
      id: makeUuid(),
      targetKind: request.targetKind,
      itemId: request.itemId,
      url: effectiveUrl,
      hostname,
      allowlisted: false,
      blocklisted: false,
      isOfficialTrustedBrandHost: hostname ? isHighTrustWebHost(hostname) : false,
      ruleSignals,
      modelSignals: [...textOut.signals, ...visionOut.signals],
      textModel: textOut.summary,
      visionModel: visionOut.summary,
      thresholds: options.thresholds,
      totalLatencyMs: performance.now() - start,
    });
  }

  private async disposeModels(): Promise<void> {
    if (this.textPipe) {
      await this.textPipe.dispose();
      this.textPipe = null;
    }
    if (this.visionModel) {
      await this.visionModel.dispose();
      this.visionModel = null;
    }
    this.visionProcessor = null;
    this.prototypes = [];
  }

  public async dispose(): Promise<void> {
    this.cancelDownload();
    await this.disposeModels();
  }
}
