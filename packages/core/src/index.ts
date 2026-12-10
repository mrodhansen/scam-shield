export * from './rules/index.js';
export * from './fusion.js';
export {
  ALL_MODEL_SPECS,
  TEXT_MODEL_SPEC,
  VISION_MODEL_SPEC,
  getDefaultModelsDir,
  getHuggingFaceResolveUrl,
  getModelFileLocalPath,
  type ModelFileEntry,
  type ModelSpec,
} from './models/config.js';
export {
  downloadModelFiles,
  inspectModelFiles,
  type DownloadProgressEvent,
  type ModelInspection,
} from './models/downloader.js';
export { OfflineTextClassifier, type TextInferenceOutput } from './models/text-model.js';
export {
  OfflineVisionClassifier,
  VisionPrototypesFileSchema,
  getDefaultPrototypesPath,
  type VisionInferenceOutput,
  type VisionMatchScore,
  type VisionPrototypesFile,
} from './models/vision-model.js';
export {
  VISION_PROMPT_SPECS,
  type VisionPromptSpec,
  type VisionPrototypeCategory,
} from './models/vision-prompts.js';
export {
  DEFAULT_SCAN_OPTIONS,
  LocalScanEngine,
  type ScanOptions,
} from './models/engine.js';
