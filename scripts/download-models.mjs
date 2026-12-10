#!/usr/bin/env node
import {
  ALL_MODEL_SPECS,
  downloadModelFiles,
  getDefaultModelsDir,
  inspectModelFiles,
} from '../packages/core/dist/index.js';

function formatMb(bytes) {
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

async function main() {
  const modelsDir = getDefaultModelsDir();
  console.log(`Downloading offline System 1 ONNX models into: ${modelsDir}`);

  for (const spec of ALL_MODEL_SPECS) {
    const before = await inspectModelFiles(spec, modelsDir);
    if (before.complete) {
      console.log(`[ok] ${spec.label} already verified (${formatMb(spec.totalExpectedBytes)})`);
      continue;
    }
    console.log(`\n[downloading] ${spec.label} (${formatMb(spec.totalExpectedBytes)})`);
    let lastPct = -1;
    await downloadModelFiles(spec, modelsDir, (ev) => {
      const pct = Math.floor((ev.downloadedBytes / ev.totalBytes) * 100);
      if (pct !== lastPct && (pct % 5 === 0 || pct === 100)) {
        lastPct = pct;
        process.stdout.write(
          `\r  ${ev.file}: ${pct}% (${formatMb(ev.downloadedBytes)} / ${formatMb(ev.totalBytes)})   `,
        );
      }
    });
    process.stdout.write('\n');
    console.log(`[verified] ${spec.label}`);
  }

  console.log('\nAll offline models verified. Scam Shield will now scan strictly offline.');
}

main().catch((err) => {
  console.error('\nModel download failed:', err instanceof Error ? err.message : err);
  process.exit(1);
});
