export interface BrowserModelFileEntry {
  readonly relativePath: string;
  readonly expectedBytes: number;
}

export interface BrowserModelSpec {
  readonly id: 'text' | 'vision';
  readonly label: string;
  readonly shortName: string;
  readonly repoId: string;
  readonly repoName: string;
  readonly primaryOnnxFile: string;
  readonly dtype: 'uint8';
  readonly files: readonly BrowserModelFileEntry[];
  readonly totalExpectedBytes: number;
}

const TEXT_FILES: readonly BrowserModelFileEntry[] = [
  { relativePath: 'config.json', expectedBytes: 756 },
  { relativePath: 'special_tokens_map.json', expectedBytes: 695 },
  { relativePath: 'tokenizer.json', expectedBytes: 711_396 },
  { relativePath: 'tokenizer_config.json', expectedBytes: 1_300 },
  { relativePath: 'vocab.txt', expectedBytes: 231_508 },
  { relativePath: 'onnx/model_uint8.onnx', expectedBytes: 28_990_241 },
];

const VISION_FILES: readonly BrowserModelFileEntry[] = [
  { relativePath: 'config.json', expectedBytes: 435 },
  { relativePath: 'preprocessor_config.json', expectedBytes: 394 },
  { relativePath: 'onnx/vision_model_uint8.onnx', expectedBytes: 94_553_333 },
];

function sumBytes(files: readonly BrowserModelFileEntry[]): number {
  return files.reduce((acc, f) => acc + f.expectedBytes, 0);
}

export const BROWSER_TEXT_MODEL_SPEC: BrowserModelSpec = {
  id: 'text',
  label: 'BERT-Small Phishing & URL Classifier (8-bit)',
  shortName: 'BERT-Small · Text',
  repoId: 'onnx-community/bert-small-phishing-ONNX',
  repoName: 'bert-small-phishing-ONNX',
  primaryOnnxFile: 'onnx/model_uint8.onnx',
  dtype: 'uint8',
  files: TEXT_FILES,
  totalExpectedBytes: sumBytes(TEXT_FILES),
};

export const BROWSER_VISION_MODEL_SPEC: BrowserModelSpec = {
  id: 'vision',
  label: 'SigLIP 2 Visual Scam & Brand-Spoof Encoder (8-bit)',
  shortName: 'SigLIP 2 · Vision',
  repoId: 'onnx-community/siglip2-base-patch16-224-ONNX',
  repoName: 'siglip2-base-patch16-224-ONNX',
  primaryOnnxFile: 'onnx/vision_model_uint8.onnx',
  dtype: 'uint8',
  files: VISION_FILES,
  totalExpectedBytes: sumBytes(VISION_FILES),
};

export const ALL_BROWSER_MODEL_SPECS: readonly BrowserModelSpec[] = [
  BROWSER_TEXT_MODEL_SPEC,
  BROWSER_VISION_MODEL_SPEC,
];

export function getHuggingFaceResolveUrl(repoId: string, relativePath: string): string {
  const encodedPath = relativePath
    .split('/')
    .map((segment) => encodeURIComponent(segment))
    .join('/');
  return `https://huggingface.co/${repoId}/resolve/main/${encodedPath}`;
}

export function getModelCandidatePrefixes(spec: BrowserModelSpec): readonly (readonly string[])[] {
  const repoSegments = spec.repoId.split('/');
  return [
    repoSegments, // <picked>/onnx-community/<repoName>/<file> (e.g. ~/.scam-shield/models)
    [spec.repoName], // <picked>/<repoName>/<file>
    [], // <picked>/<file> (direct model directory)
  ];
}
