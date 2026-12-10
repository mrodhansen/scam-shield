import { z } from 'zod';
import {
  AppSettingsPatchSchema,
  DEFAULT_BLOCK_THRESHOLD,
  DEFAULT_WARN_THRESHOLD,
  DomainMutationSchema,
  ScanHistoryEntrySchema,
  normalizeDomain,
  sanitizeUrlForHistory,
  type AppSettingsPatch,
  type ScanHistoryEntry,
  type ScanVerdict,
} from '@scam-shield/protocol';

export const ExtensionSettingsSchema = z
  .object({
    protectionEnabled: z.boolean(),
    blockThreshold: z.number().int().min(20).max(95),
    warnThreshold: z.number().int().min(10).max(85),
    enableTextModel: z.boolean(),
    enableVisionModel: z.boolean(),
    allowlist: z.array(z.string().min(1).max(255)),
    blocklist: z.array(z.string().min(1).max(255)),
  })
  .refine(
    (s) => s.warnThreshold < s.blockThreshold,
    'warnThreshold must be lower than blockThreshold',
  );

export type ExtensionSettings = z.infer<typeof ExtensionSettingsSchema>;

export const ExtensionStatsSchema = z.object({
  scansCompleted: z.number().int().min(0),
  threatsBlocked: z.number().int().min(0),
});
export type ExtensionStats = z.infer<typeof ExtensionStatsSchema>;

export interface ExtensionStoreData {
  settings: ExtensionSettings;
  stats: ExtensionStats;
  history: ScanHistoryEntry[];
}

export interface KeyValueStorageAdapter {
  get(keys: string[]): Promise<Record<string, unknown>>;
  set(items: Record<string, unknown>): Promise<void>;
}

const KEY_SETTINGS = 'scamShieldSettings';
const KEY_STATS = 'scamShieldStats';
const KEY_HISTORY = 'scamShieldHistory';
const MAX_HISTORY_ENTRIES = 200;

export const DEFAULT_EXTENSION_SETTINGS: ExtensionSettings = {
  protectionEnabled: true,
  blockThreshold: DEFAULT_BLOCK_THRESHOLD,
  warnThreshold: DEFAULT_WARN_THRESHOLD,
  enableTextModel: true,
  enableVisionModel: true,
  allowlist: [],
  blocklist: [],
};

export const DEFAULT_EXTENSION_STATS: ExtensionStats = {
  scansCompleted: 0,
  threatsBlocked: 0,
};

function dedupeSortedDomains(domains: readonly string[]): string[] {
  const out = new Set<string>();
  for (const raw of domains) {
    const clean = normalizeDomain(raw);
    if (clean) out.add(clean);
  }
  return Array.from(out).sort();
}

export function createExtensionStore(storage: KeyValueStorageAdapter) {
  let cached: ExtensionStoreData | null = null;
  let writeQueue: Promise<void> = Promise.resolve();

  async function load(): Promise<ExtensionStoreData> {
    if (cached) return cached;
    const raw = await storage.get([KEY_SETTINGS, KEY_STATS, KEY_HISTORY]);

    const parsedSettings = raw[KEY_SETTINGS]
      ? ExtensionSettingsSchema.parse(raw[KEY_SETTINGS])
      : { ...DEFAULT_EXTENSION_SETTINGS };

    const parsedStats = raw[KEY_STATS]
      ? ExtensionStatsSchema.parse(raw[KEY_STATS])
      : { ...DEFAULT_EXTENSION_STATS };

    const parsedHistory = raw[KEY_HISTORY]
      ? z.array(ScanHistoryEntrySchema).parse(raw[KEY_HISTORY]).slice(0, MAX_HISTORY_ENTRIES)
      : [];

    cached = {
      settings: parsedSettings,
      stats: parsedStats,
      history: parsedHistory,
    };
    return cached;
  }

  function persist(data: ExtensionStoreData): Promise<void> {
    writeQueue = writeQueue.then(() =>
      storage.set({
        [KEY_SETTINGS]: data.settings,
        [KEY_STATS]: data.stats,
        [KEY_HISTORY]: data.history,
      }),
    );
    return writeQueue;
  }

  return {
    async getData(): Promise<ExtensionStoreData> {
      const data = await load();
      return {
        settings: {
          ...data.settings,
          allowlist: [...data.settings.allowlist],
          blocklist: [...data.settings.blocklist],
        },
        stats: { ...data.stats },
        history: [...data.history],
      };
    },

    async updateSettings(patchInput: AppSettingsPatch): Promise<ExtensionSettings> {
      const patch = AppSettingsPatchSchema.parse(patchInput);
      const data = await load();
      const next: ExtensionSettings = ExtensionSettingsSchema.parse({
        ...data.settings,
        ...patch,
        allowlist:
          patch.allowlist !== undefined
            ? dedupeSortedDomains(patch.allowlist)
            : data.settings.allowlist,
        blocklist:
          patch.blocklist !== undefined
            ? dedupeSortedDomains(patch.blocklist)
            : data.settings.blocklist,
      });
      data.settings = next;
      await persist(data);
      return { ...next, allowlist: [...next.allowlist], blocklist: [...next.blocklist] };
    },

    async addAllowlist(rawDomain: string): Promise<ExtensionSettings> {
      const { domain } = DomainMutationSchema.parse({ domain: rawDomain });
      const data = await load();
      data.settings = {
        ...data.settings,
        allowlist: dedupeSortedDomains([...data.settings.allowlist, domain]),
        blocklist: data.settings.blocklist.filter((d) => d !== domain),
      };
      await persist(data);
      return {
        ...data.settings,
        allowlist: [...data.settings.allowlist],
        blocklist: [...data.settings.blocklist],
      };
    },

    async removeAllowlist(rawDomain: string): Promise<ExtensionSettings> {
      const { domain } = DomainMutationSchema.parse({ domain: rawDomain });
      const data = await load();
      data.settings = {
        ...data.settings,
        allowlist: data.settings.allowlist.filter((d) => d !== domain),
      };
      await persist(data);
      return {
        ...data.settings,
        allowlist: [...data.settings.allowlist],
        blocklist: [...data.settings.blocklist],
      };
    },

    async addBlocklist(rawDomain: string): Promise<ExtensionSettings> {
      const { domain } = DomainMutationSchema.parse({ domain: rawDomain });
      const data = await load();
      data.settings = {
        ...data.settings,
        blocklist: dedupeSortedDomains([...data.settings.blocklist, domain]),
        allowlist: data.settings.allowlist.filter((d) => d !== domain),
      };
      await persist(data);
      return {
        ...data.settings,
        allowlist: [...data.settings.allowlist],
        blocklist: [...data.settings.blocklist],
      };
    },

    async removeBlocklist(rawDomain: string): Promise<ExtensionSettings> {
      const { domain } = DomainMutationSchema.parse({ domain: rawDomain });
      const data = await load();
      data.settings = {
        ...data.settings,
        blocklist: data.settings.blocklist.filter((d) => d !== domain),
      };
      await persist(data);
      return {
        ...data.settings,
        allowlist: [...data.settings.allowlist],
        blocklist: [...data.settings.blocklist],
      };
    },

    async recordVerdict(verdict: ScanVerdict, addToHistory = true): Promise<void> {
      const data = await load();
      data.stats.scansCompleted += 1;
      if (verdict.action === 'block_tab' || verdict.action === 'block_item') {
        data.stats.threatsBlocked += 1;
      }

      if (addToHistory) {
        const entry: ScanHistoryEntry = {
          id: verdict.id,
          scannedAt: verdict.scannedAt,
          targetKind: verdict.targetKind,
          hostname: verdict.hostname || 'unknown',
          urlDisplay: sanitizeUrlForHistory(verdict.url),
          score: verdict.score,
          level: verdict.level,
          action: verdict.action,
          topReason: verdict.topReasons[0] ?? 'Scanned locally',
          totalLatencyMs: Math.round(verdict.totalLatencyMs * 10) / 10,
          degraded: verdict.degraded,
        };
        data.history = [entry, ...data.history].slice(0, MAX_HISTORY_ENTRIES);
      }

      await persist(data);
    },

    async clearHistory(): Promise<void> {
      const data = await load();
      data.history = [];
      await persist(data);
    },
  };
}

export function createChromeLocalStorageAdapter(): KeyValueStorageAdapter {
  return {
    get: (keys) => chrome.storage.local.get(keys),
    set: (items) => chrome.storage.local.set(items),
  };
}
