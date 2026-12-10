import {
  DEFAULT_BLOCK_THRESHOLD,
  DEFAULT_WARN_THRESHOLD,
  type BlockingAction,
  type DetectionSignal,
  type ModelExecutionSummary,
  type ScanTargetKind,
  type ScanVerdict,
  type VerdictLevel,
} from '@scam-shield/protocol';

export interface FusionThresholds {
  blockThreshold: number;
  warnThreshold: number;
}

export interface FuseVerdictInput {
  id: string;
  targetKind: ScanTargetKind;
  itemId: string | null;
  url: string;
  hostname: string;
  allowlisted: boolean;
  blocklisted: boolean;
  isOfficialTrustedBrandHost: boolean;
  isSameSiteItem?: boolean;
  ruleSignals: DetectionSignal[];
  modelSignals: DetectionSignal[];
  textModel: ModelExecutionSummary;
  visionModel: ModelExecutionSummary;
  thresholds?: FusionThresholds;
  totalLatencyMs: number;
  scannedAt?: string;
}

/**
 * Diminishing-returns probabilistic combination of deterministic rule weights
 * so one mild rule (e.g. a ".xyz" domain = 16) stays low, while multiple
 * independent warning signs combine smoothly toward 100 without saturating from
 * trivial noise.
 */
export function computeRuleScore(signals: readonly DetectionSignal[]): number {
  if (signals.length === 0) return 0;
  let remainingSafe = 1;
  let maxSingle = 0;
  for (const sig of signals) {
    const p = Math.max(0, Math.min(0.98, sig.weight / 100));
    remainingSafe *= 1 - p;
    if (sig.weight > maxSingle) maxSingle = sig.weight;
  }
  const noisyOr = (1 - remainingSafe) * 100;
  return Math.round(Math.min(100, Math.max(maxSingle, noisyOr)));
}

export function resolveAction(
  targetKind: ScanTargetKind,
  score: number,
  thresholds: FusionThresholds,
): { level: VerdictLevel; action: BlockingAction } {
  if (score >= thresholds.blockThreshold) {
    return {
      level: 'scam',
      action: targetKind === 'page' || targetKind === 'popup' ? 'block_tab' : 'block_item',
    };
  }
  if (score >= thresholds.warnThreshold) {
    return {
      level: 'suspicious',
      action: 'warn_item',
    };
  }
  return {
    level: 'safe',
    action: 'allow',
  };
}

export function fuseVerdict(input: FuseVerdictInput): ScanVerdict {
  const thresholds: FusionThresholds = input.thresholds ?? {
    blockThreshold: DEFAULT_BLOCK_THRESHOLD,
    warnThreshold: DEFAULT_WARN_THRESHOLD,
  };
  const scannedAt = input.scannedAt ?? new Date().toISOString();

  if (input.blocklisted) {
    const manualSignal: DetectionSignal = {
      id: 'user_blocklist',
      source: 'rule',
      severity: 'critical',
      weight: 100,
      summary: `Blocked because "${input.hostname}" is on your blocklist`,
      detail: 'You manually added this domain to your personal blocklist in Scam Shield settings.',
    };
    const action: BlockingAction =
      input.targetKind === 'page' || input.targetKind === 'popup' ? 'block_tab' : 'block_item';
    return {
      id: input.id,
      targetKind: input.targetKind,
      itemId: input.itemId,
      url: input.url,
      hostname: input.hostname,
      score: 100,
      level: 'scam',
      action,
      allowlisted: false,
      blocklisted: true,
      degraded: false,
      degradedReasons: [],
      signals: [manualSignal],
      topReasons: [manualSignal.summary],
      ruleScore: 100,
      textModel: input.textModel,
      visionModel: input.visionModel,
      totalLatencyMs: input.totalLatencyMs,
      scannedAt,
    };
  }

  if (input.allowlisted) {
    return {
      id: input.id,
      targetKind: input.targetKind,
      itemId: input.itemId,
      url: input.url,
      hostname: input.hostname,
      score: 0,
      level: 'safe',
      action: 'allow',
      allowlisted: true,
      blocklisted: false,
      degraded: false,
      degradedReasons: [],
      signals: [],
      topReasons: [`Trusted domain (${input.hostname})`],
      ruleScore: 0,
      textModel: input.textModel,
      visionModel: input.visionModel,
      totalLatencyMs: input.totalLatencyMs,
      scannedAt,
    };
  }

  const ruleScore = computeRuleScore(input.ruleSignals);
  const textScore = input.textModel.state === 'ran' ? input.textModel.score : null;
  const visionScore = input.visionModel.state === 'ran' ? input.visionModel.score : null;

  const degradedReasons: string[] = [];
  if (input.textModel.state === 'skipped_not_loaded') {
    degradedReasons.push('Offline text model is not downloaded or loaded (using fast rule checks).');
  } else if (input.textModel.state === 'error') {
    degradedReasons.push(`Offline text model error: ${input.textModel.error ?? 'unknown failure'}.`);
  }
  if (input.visionModel.state === 'skipped_not_loaded') {
    degradedReasons.push('Offline vision model is not downloaded or loaded.');
  } else if (input.visionModel.state === 'error') {
    degradedReasons.push(`Offline vision model error: ${input.visionModel.error ?? 'unknown failure'}.`);
  }

  let fused = ruleScore;

  // Weighted fusion when System 1 models ran.
  // Hard invariant: strong deterministic rules (e.g. lookalike domain or credential theft on fake brand)
  // can NEVER be pulled down below their rule score by a hesitant model.
  const ranScores: number[] = [];
  if (textScore !== null) ranScores.push(textScore);
  if (visionScore !== null) ranScores.push(visionScore);

  if (ranScores.length > 0) {
    // On official/high-trust domains OR internal same-site navigation links/buttons,
    // require deterministic rule corroboration before text-only noise can block.
    const dampenTrustedTarget =
      input.isOfficialTrustedBrandHost &&
      (input.targetKind === 'page' ||
        input.targetKind === 'popup' ||
        input.targetKind === 'link' ||
        input.targetKind === 'button');
    const dampenSameSiteControl =
      Boolean(input.isSameSiteItem) &&
      (input.targetKind === 'link' || input.targetKind === 'button');

    const textDampener = dampenTrustedTarget || dampenSameSiteControl ? 0.35 : 1;
    const visionDampener = dampenTrustedTarget ? 0.40 : 1;

    const effectiveText = textScore !== null ? textScore * textDampener : null;
    const effectiveVision = visionScore !== null ? visionScore * visionDampener : null;

    const isPageLike = input.targetKind === 'page' || input.targetKind === 'popup';
    const isEmail = input.targetKind === 'email';

    if (effectiveText !== null && effectiveVision !== null) {
      const blended = ruleScore * 0.45 + effectiveText * 0.25 + effectiveVision * 0.30;
      // On full webpages, do not let a lone text-only classifier spike lock an entire
      // benign article/recipe when both rules (0) and SigLIP 2 vision (<35%) say safe.
      const strongText =
        isPageLike && ruleScore < 15 && effectiveVision < 35
          ? Math.min(39, effectiveText * 0.40)
          : effectiveText >= 90
            ? effectiveText * 0.78
            : effectiveText * 0.55;
      const strongVision = effectiveVision >= 78 ? effectiveVision * 0.90 : effectiveVision * 0.65;
      const agreementCount =
        (ruleScore >= 30 ? 1 : 0) +
        (effectiveText >= 70 ? 1 : 0) +
        (effectiveVision >= 55 ? 1 : 0);
      const boost = agreementCount >= 3 ? 16 : agreementCount === 2 ? 12 : 0;
      fused = Math.max(
        ruleScore,
        blended + boost,
        strongText + (ruleScore >= 20 ? 12 : 0),
        strongVision + (ruleScore >= 20 ? 12 : 0),
      );
    } else if (effectiveText !== null) {
      const blended = ruleScore * 0.55 + effectiveText * 0.45;
      // Emails with very high phishing text confidence (>=95%) can escalate even without
      // keyword rules. Raw URLs/buttons on unknown sites without ANY rule signal stay
      // capped at warning (<=54%) so random query strings on normal sites never false-block;
      // as soon as even one mild URL rule triggers (ruleScore >= 16), corroboration pushes
      // it smoothly over blockThreshold!
      let strongText: number;
      if (isEmail) {
        strongText =
          effectiveText >= 95
            ? Math.round(effectiveText * 0.74)
            : effectiveText >= 85
              ? Math.round(effectiveText * 0.62)
              : Math.round(effectiveText * 0.45);
      } else if (isPageLike) {
        strongText =
          ruleScore < 15
            ? Math.min(48, Math.round(effectiveText * 0.48))
            : Math.round(effectiveText * 0.75);
      } else {
        // link, button, ad, image
        strongText =
          ruleScore < 15
            ? Math.min(54, Math.round(effectiveText * 0.54))
            : Math.round(effectiveText * 0.76);
      }
      const boost = ruleScore >= 16 && effectiveText >= 72 ? 16 : 0;
      fused = Math.max(ruleScore, blended + boost, strongText);
    } else if (effectiveVision !== null) {
      const blended = ruleScore * 0.50 + effectiveVision * 0.50;
      const strongVision = effectiveVision >= 78 ? effectiveVision * 0.90 : effectiveVision * 0.68;
      const boost = ruleScore >= 25 && effectiveVision >= 55 ? 12 : 0;
      fused = Math.max(ruleScore, blended + boost, strongVision);
    }
  }

  const score = Math.round(Math.max(0, Math.min(100, fused)));
  const { level, action } = resolveAction(input.targetKind, score, thresholds);

  const allSignals = [...input.ruleSignals, ...input.modelSignals].sort(
    (a, b) => b.weight - a.weight,
  );
  const topReasons = allSignals.slice(0, 4).map((s) => s.summary);
  if (topReasons.length === 0) {
    topReasons.push('No scam warning signs detected.');
  }

  return {
    id: input.id,
    targetKind: input.targetKind,
    itemId: input.itemId,
    url: input.url,
    hostname: input.hostname,
    score,
    level,
    action,
    allowlisted: false,
    blocklisted: false,
    degraded: degradedReasons.length > 0,
    degradedReasons,
    signals: allSignals,
    topReasons,
    ruleScore,
    textModel: input.textModel,
    visionModel: input.visionModel,
    totalLatencyMs: Math.round(input.totalLatencyMs * 10) / 10,
    scannedAt,
  };
}

export function makeSkippedModelSummary(
  state: 'skipped_not_loaded' | 'skipped_no_input' | 'skipped_disabled',
): ModelExecutionSummary {
  return {
    state,
    score: null,
    latencyMs: null,
    label: null,
    error: null,
  };
}

export function makeErrorModelSummary(error: unknown, latencyMs: number): ModelExecutionSummary {
  const message = error instanceof Error ? error.message : String(error);
  return {
    state: 'error',
    score: null,
    latencyMs: Math.round(latencyMs * 10) / 10,
    label: null,
    error: message.slice(0, 240),
  };
}
