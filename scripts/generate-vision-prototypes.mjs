#!/usr/bin/env node
/**
 * One-time developer script that encodes `VISION_PROMPT_SPECS` through the
 * SigLIP 2 text encoder and writes L2-normalized vectors to
 * `packages/core/src/data/vision-prototypes.json`.
 *
 * End users do NOT run this script — they only download the 90 MB vision
 * encoder (`vision_model_uint8.onnx`) and compare screenshots against the
 * precomputed JSON file checked into the repo.
 */
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { AutoTokenizer, SiglipTextModel, env } from '@huggingface/transformers';
import { VISION_MODEL_SPEC, VISION_PROMPT_SPECS } from '../packages/core/dist/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');
const outPath = path.join(repoRoot, 'packages', 'core', 'src', 'data', 'vision-prototypes.json');
const distOutPath = path.join(repoRoot, 'packages', 'core', 'dist', 'data', 'vision-prototypes.json');

function l2NormalizeRounded(slice) {
  let sumSq = 0;
  for (let i = 0; i < slice.length; i += 1) {
    sumSq += slice[i] * slice[i];
  }
  const norm = Math.sqrt(sumSq);
  if (norm === 0) throw new Error('Zero-norm text embedding');
  const out = new Array(slice.length);
  for (let i = 0; i < slice.length; i += 1) {
    // 5 decimal places keeps file size ~250 KB with <1e-5 cosine error
    out[i] = Math.round((slice[i] / norm) * 100000) / 100000;
  }
  return out;
}

async function main() {
  const devCacheDir = path.join(os.homedir(), '.scam-shield', 'dev-text-encoder-cache');
  await fsp.mkdir(devCacheDir, { recursive: true });
  env.cacheDir = devCacheDir;
  env.allowRemoteModels = true;

  console.log(`Loading tokenizer & text encoder for ${VISION_MODEL_SPEC.repoId} (uint8)...`);
  console.log(`Dev cache directory: ${devCacheDir}`);

  const [tokenizer, textModel] = await Promise.all([
    AutoTokenizer.from_pretrained(VISION_MODEL_SPEC.repoId),
    SiglipTextModel.from_pretrained(VISION_MODEL_SPEC.repoId, {
      dtype: 'uint8',
      model_file_name: 'text_model',
    }),
  ]);

  const prompts = VISION_PROMPT_SPECS.map((p) => p.prompt);
  console.log(`Encoding ${prompts.length} visual prototype prompts (max_length=64)...`);
  try {
    const inputs = tokenizer(prompts, {
      padding: 'max_length',
      max_length: 64,
      truncation: true,
    });
    const { pooler_output } = await textModel(inputs);

    const [count, dim] = pooler_output.dims;
    if (count !== VISION_PROMPT_SPECS.length) {
      throw new Error(`Expected ${VISION_PROMPT_SPECS.length} embeddings, got ${count}`);
    }

    const prototypes = VISION_PROMPT_SPECS.map((spec, index) => {
      const start = index * dim;
      const slice = pooler_output.data.subarray(start, start + dim);
      return {
        id: spec.id,
        category: spec.category,
        brandId: spec.brandId,
        label: spec.label,
        embedding: l2NormalizeRounded(slice),
      };
    });

    const payload = {
      version: 1,
      repoId: VISION_MODEL_SPEC.repoId,
      dim,
      generatedAt: new Date().toISOString(),
      prototypes,
    };

    await fsp.mkdir(path.dirname(outPath), { recursive: true });
    const serialized = JSON.stringify(payload);
    await fsp.writeFile(outPath, serialized, 'utf8');
    await fsp.mkdir(path.dirname(distOutPath), { recursive: true });
    await fsp.writeFile(distOutPath, serialized, 'utf8');

    console.log(
      `Wrote ${prototypes.length} prototypes (dim=${dim}, ${(serialized.length / 1024).toFixed(1)} KB) to ${outPath}`,
    );
  } finally {
    await textModel.dispose();
  }
}

main().catch((err) => {
  console.error('Prototype generation failed:', err);
  process.exit(1);
});
