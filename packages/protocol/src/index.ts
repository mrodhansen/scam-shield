import { z } from 'zod';

export const DEFAULT_BRIDGE_HOST = '127.0.0.1' as const;
export const DEFAULT_BRIDGE_PORT = 47821 as const;
export const BRIDGE_TOKEN_HEADER = 'x-scam-shield-token' as const;
export const MAX_BRIDGE_BODY_BYTES = 5 * 1024 * 1024;
export const MAX_TEXT_LENGTH = 8000;
export const MAX_URL_LENGTH = 2048;
export const MAX_IMAGE_DATA_URL_LENGTH = 4 * 1024 * 1024;
export const DEFAULT_BLOCK_THRESHOLD = 65;
export const DEFAULT_WARN_THRESHOLD = 40;

export const ScanTargetKindSchema = z.enum([
  'page',
  'link',
  'button',
  'ad',
  'email',
  'popup',
  'image',
]);
export type ScanTargetKind = z.infer<typeof ScanTargetKindSchema>;

export const VerdictLevelSchema = z.enum(['safe', 'suspicious', 'scam']);
export type VerdictLevel = z.infer<typeof VerdictLevelSchema>;

export const BlockingActionSchema = z.enum([
  'allow',
  'warn_item',
  'block_item',
  'block_tab',
]);
export type BlockingAction = z.infer<typeof BlockingActionSchema>;

export const SignalSourceSchema = z.enum(['rule', 'text_model', 'vision_model']);
export type SignalSource = z.infer<typeof SignalSourceSchema>;

export const SignalSeveritySchema = z.enum(['low', 'medium', 'high', 'critical']);
export type SignalSeverity = z.infer<typeof SignalSeveritySchema>;

export const DetectionSignalSchema = z.object({
  id: z.string().min(1),
  source: SignalSourceSchema,
  severity: SignalSeveritySchema,
  weight: z.number().min(0).max(100),
  summary: z.string().min(1),
  detail: z.string().min(1),
});
export type DetectionSignal = z.infer<typeof DetectionSignalSchema>;

export const ModelLoadStateSchema = z.enum([
  'not_downloaded',
  'downloading',
  'loading',
  'ready',
  'error',
]);
export type ModelLoadState = z.infer<typeof ModelLoadStateSchema>;

export const SingleModelStatusSchema = z.object({
  id: z.string().min(1),
  label: z.string().min(1),
  repoId: z.string().min(1),
  fileName: z.string().min(1),
  expectedBytes: z.number().int().positive(),
  downloadedBytes: z.number().int().min(0),
  state: ModelLoadStateSchema,
  error: z.string().nullable(),
});
export type SingleModelStatus = z.infer<typeof SingleModelStatusSchema>;

export const EngineModelsStatusSchema = z.object({
  offlineOnlyEnforced: z.boolean(),
  modelsDir: z.string().min(1),
  text: SingleModelStatusSchema,
  vision: SingleModelStatusSchema,
});
export type EngineModelsStatus = z.infer<typeof EngineModelsStatusSchema>;

export const ModelExecutionSummarySchema = z.object({
  state: z.enum(['ran', 'skipped_not_loaded', 'skipped_no_input', 'skipped_disabled', 'error']),
  score: z.number().min(0).max(100).nullable(),
  latencyMs: z.number().min(0).nullable(),
  label: z.string().nullable(),
  error: z.string().nullable(),
});
export type ModelExecutionSummary = z.infer<typeof ModelExecutionSummarySchema>;

export const FormSignalsInputSchema = z.object({
  hasPasswordInput: z.boolean(),
  hasCreditCardInput: z.boolean(),
  hasSsnOrIdInput: z.boolean(),
  hasSeedPhraseInput: z.boolean(),
  formActions: z.array(z.string().max(MAX_URL_LENGTH)).max(20),
});
export type FormSignalsInput = z.infer<typeof FormSignalsInputSchema>;

export const PageBehaviorInputSchema = z.object({
  isPopupWindow: z.boolean(),
  hasBeforeUnloadTrap: z.boolean(),
  hasFullscreenOverlayPrompt: z.boolean(),
  hasAutoPlayingAudio: z.boolean(),
  hasRightClickDisabled: z.boolean(),
});
export type PageBehaviorInput = z.infer<typeof PageBehaviorInputSchema>;

export const LinkSampleSchema = z.object({
  id: z.string().min(1).max(128),
  href: z.string().min(1).max(MAX_URL_LENGTH),
  anchorText: z.string().max(500),
  title: z.string().max(300).nullable(),
  looksLikeDownloadButton: z.boolean(),
  insideAdContainer: z.boolean(),
});
export type LinkSample = z.infer<typeof LinkSampleSchema>;

export const ActionButtonSampleSchema = z.object({
  id: z.string().min(1).max(128),
  label: z.string().max(400),
  actionKind: z.enum(['button', 'form_submit', 'role_button']),
  targetUrl: z.string().max(MAX_URL_LENGTH).nullable(),
  opensNewWindow: z.boolean(),
  insideAdContainer: z.boolean(),
  inlineHandlerCode: z.string().max(2000).nullable(),
});
export type ActionButtonSample = z.infer<typeof ActionButtonSampleSchema>;

export const InlineHandlerSampleSchema = z.object({
  tag: z.string().max(40),
  event: z.string().max(40),
  label: z.string().max(200),
  code: z.string().max(2000),
});
export type InlineHandlerSample = z.infer<typeof InlineHandlerSampleSchema>;

export const CodeInspectionInputSchema = z.object({
  inlineScriptExcerpts: z.array(z.string().max(6000)).max(20),
  externalScriptUrls: z.array(z.string().max(MAX_URL_LENGTH)).max(40),
  inlineEventHandlers: z.array(InlineHandlerSampleSchema).max(40),
  metaRefreshUrls: z.array(z.string().max(MAX_URL_LENGTH)).max(5),
  hiddenIframeUrls: z.array(z.string().max(MAX_URL_LENGTH)).max(20),
  hiddenSensitiveInputsCount: z.number().int().min(0).max(500),
  invisibleClickOverlayCount: z.number().int().min(0).max(100),
  buttons: z.array(ActionButtonSampleSchema).max(40),
});
export type CodeInspectionInput = z.infer<typeof CodeInspectionInputSchema>;

export const EMPTY_CODE_INSPECTION: CodeInspectionInput = {
  inlineScriptExcerpts: [],
  externalScriptUrls: [],
  inlineEventHandlers: [],
  metaRefreshUrls: [],
  hiddenIframeUrls: [],
  hiddenSensitiveInputsCount: 0,
  invisibleClickOverlayCount: 0,
  buttons: [],
};

export const ImageDataUrlSchema = z
  .string()
  .max(MAX_IMAGE_DATA_URL_LENGTH)
  .refine(
    (value) => /^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+$/.test(value),
    'Screenshot must be a base64 PNG, JPEG, or WebP data URL',
  );

export const ScanPageRequestSchema = z.object({
  url: z.string().min(1).max(MAX_URL_LENGTH),
  title: z.string().max(500),
  textExcerpt: z.string().max(MAX_TEXT_LENGTH),
  forms: FormSignalsInputSchema,
  behavior: PageBehaviorInputSchema,
  code: CodeInspectionInputSchema,
  screenshotDataUrl: ImageDataUrlSchema.nullable(),
  includeVision: z.boolean(),
});
export type ScanPageRequest = z.infer<typeof ScanPageRequestSchema>;

export const ScanLinkRequestSchema = z.object({
  pageUrl: z.string().min(1).max(MAX_URL_LENGTH),
  link: LinkSampleSchema,
});
export type ScanLinkRequest = z.infer<typeof ScanLinkRequestSchema>;

export const ScanButtonRequestSchema = z.object({
  pageUrl: z.string().min(1).max(MAX_URL_LENGTH),
  button: ActionButtonSampleSchema,
});
export type ScanButtonRequest = z.infer<typeof ScanButtonRequestSchema>;

export const ScanButtonBatchRequestSchema = z.object({
  buttons: z.array(ScanButtonRequestSchema).max(40),
});
export type ScanButtonBatchRequest = z.infer<typeof ScanButtonBatchRequestSchema>;

export const ScanEmailRequestSchema = z.object({
  pageUrl: z.string().min(1).max(MAX_URL_LENGTH),
  provider: z.enum(['gmail', 'outlook', 'generic']),
  itemId: z.string().min(1).max(128),
  senderName: z.string().max(300),
  senderEmail: z.string().max(320),
  replyToEmail: z.string().max(320).nullable(),
  subject: z.string().max(500),
  bodyExcerpt: z.string().max(MAX_TEXT_LENGTH),
  links: z.array(LinkSampleSchema).max(40),
});
export type ScanEmailRequest = z.infer<typeof ScanEmailRequestSchema>;

export const ScanAdOrImageRequestSchema = z.object({
  pageUrl: z.string().min(1).max(MAX_URL_LENGTH),
  itemId: z.string().min(1).max(128),
  targetKind: z.enum(['ad', 'image']),
  destinationUrl: z.string().max(MAX_URL_LENGTH).nullable(),
  textExcerpt: z.string().max(2000),
  imageDataUrl: ImageDataUrlSchema.nullable(),
});
export type ScanAdOrImageRequest = z.infer<typeof ScanAdOrImageRequestSchema>;

export const ScanBatchRequestSchema = z.object({
  links: z.array(ScanLinkRequestSchema).max(60),
});
export type ScanBatchRequest = z.infer<typeof ScanBatchRequestSchema>;

export const ScanVerdictSchema = z.object({
  id: z.string().min(1),
  targetKind: ScanTargetKindSchema,
  itemId: z.string().nullable(),
  url: z.string(),
  hostname: z.string(),
  score: z.number().int().min(0).max(100),
  level: VerdictLevelSchema,
  action: BlockingActionSchema,
  allowlisted: z.boolean(),
  blocklisted: z.boolean(),
  degraded: z.boolean(),
  degradedReasons: z.array(z.string()),
  signals: z.array(DetectionSignalSchema),
  topReasons: z.array(z.string()),
  ruleScore: z.number().int().min(0).max(100),
  textModel: ModelExecutionSummarySchema,
  visionModel: ModelExecutionSummarySchema,
  totalLatencyMs: z.number().min(0),
  scannedAt: z.string().datetime(),
});
export type ScanVerdict = z.infer<typeof ScanVerdictSchema>;

export const ScanBatchResponseSchema = z.object({
  verdicts: z.array(ScanVerdictSchema),
});
export type ScanBatchResponse = z.infer<typeof ScanBatchResponseSchema>;

export const AppSettingsSchema = z.object({
  protectionEnabled: z.boolean(),
  blockThreshold: z.number().int().min(20).max(95),
  warnThreshold: z.number().int().min(10).max(85),
  enableTextModel: z.boolean(),
  enableVisionModel: z.boolean(),
  allowlist: z.array(z.string().min(1).max(255)),
  blocklist: z.array(z.string().min(1).max(255)),
  bridgePort: z.number().int().min(1024).max(65535),
}).refine(
  (settings) => settings.warnThreshold < settings.blockThreshold,
  'warnThreshold must be lower than blockThreshold',
);
export type AppSettings = z.infer<typeof AppSettingsSchema>;

export const AppSettingsPatchSchema = z.object({
  protectionEnabled: z.boolean().optional(),
  blockThreshold: z.number().int().min(20).max(95).optional(),
  warnThreshold: z.number().int().min(10).max(85).optional(),
  enableTextModel: z.boolean().optional(),
  enableVisionModel: z.boolean().optional(),
  allowlist: z.array(z.string().min(1).max(255)).optional(),
  blocklist: z.array(z.string().min(1).max(255)).optional(),
});
export type AppSettingsPatch = z.infer<typeof AppSettingsPatchSchema>;

export const DomainMutationSchema = z.object({
  domain: z
    .string()
    .trim()
    .toLowerCase()
    .min(1)
    .max(255)
    .refine(
      (value) => /^[a-z0-9.-]+$/.test(value) && !value.startsWith('.') && !value.endsWith('.'),
      'Domain must contain only letters, numbers, dots, and hyphens',
    ),
});
export type DomainMutation = z.infer<typeof DomainMutationSchema>;

export const ScanHistoryEntrySchema = z.object({
  id: z.string().min(1),
  scannedAt: z.string().datetime(),
  targetKind: ScanTargetKindSchema,
  hostname: z.string(),
  urlDisplay: z.string(),
  score: z.number().int().min(0).max(100),
  level: VerdictLevelSchema,
  action: BlockingActionSchema,
  topReason: z.string(),
  degraded: z.boolean(),
  totalLatencyMs: z.number().min(0),
});
export type ScanHistoryEntry = z.infer<typeof ScanHistoryEntrySchema>;

export const BridgeStatusResponseSchema = z.object({
  service: z.literal('scam-shield-desktop'),
  version: z.string().min(1),
  protectionEnabled: z.boolean(),
  blockThreshold: z.number().int().min(20).max(95),
  warnThreshold: z.number().int().min(10).max(85),
  enableTextModel: z.boolean(),
  enableVisionModel: z.boolean(),
  models: EngineModelsStatusSchema,
  scansCompleted: z.number().int().min(0),
  threatsBlocked: z.number().int().min(0),
});
export type BridgeStatusResponse = z.infer<typeof BridgeStatusResponseSchema>;

export const BridgeErrorResponseSchema = z.object({
  error: z.string().min(1),
  code: z.enum([
    'UNAUTHORIZED',
    'FORBIDDEN_ORIGIN',
    'INVALID_REQUEST',
    'PAYLOAD_TOO_LARGE',
    'NOT_FOUND',
    'ENGINE_ERROR',
    'METHOD_NOT_ALLOWED',
  ]),
});
export type BridgeErrorResponse = z.infer<typeof BridgeErrorResponseSchema>;

export function normalizeDomain(input: string): string | null {
  const trimmed = input.trim().toLowerCase();
  if (!trimmed) return null;
  try {
    const parsed = trimmed.includes('://') ? new URL(trimmed) : new URL(`https://${trimmed}`);
    const host = parsed.hostname.replace(/\.$/, '').toLowerCase();
    if (!host || !/^[a-z0-9.-]+$/.test(host)) return null;
    return host;
  } catch {
    return null;
  }
}

export function hostMatchesRuleList(hostname: string, list: readonly string[]): boolean {
  const normalizedHost = hostname.trim().toLowerCase().replace(/\.$/, '');
  if (!normalizedHost) return false;
  for (const rawEntry of list) {
    const entry = rawEntry.trim().toLowerCase().replace(/\.$/, '');
    if (!entry) continue;
    if (normalizedHost === entry || normalizedHost.endsWith(`.${entry}`)) {
      return true;
    }
  }
  return false;
}

export function sanitizeUrlForHistory(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    return `${parsed.origin}${parsed.pathname}`.slice(0, 240);
  } catch {
    return rawUrl.slice(0, 240);
  }
}
