import type { DetectionSignal, LinkSample } from '@scam-shield/protocol';
import { analyzeUrl, extractRegistrableDomain, safeParseUrl } from './domain.js';
import { isAnyOfficialBrandHost } from './brands.js';
import { analyzeLabelDestinationMismatch } from './code.js';

const DANGEROUS_EXTENSIONS = [
  '.exe',
  '.msi',
  '.scr',
  '.bat',
  '.cmd',
  '.vbs',
  '.vbe',
  '.js',
  '.jse',
  '.ps1',
  '.hta',
  '.lnk',
  '.iso',
  '.img',
  '.apk',
  '.dmg',
  '.pkg',
  '.jar',
  '.com',
  '.pif',
];

const DECOY_DOC_EXTENSIONS = [
  '.pdf',
  '.doc',
  '.docx',
  '.xls',
  '.xlsx',
  '.ppt',
  '.pptx',
  '.jpg',
  '.jpeg',
  '.png',
  '.txt',
  '.mp4',
  '.zip',
];

const VISIBLE_URL_REGEX = /(?:https?:\/\/)?(?:www\.)?([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]{2,})+)/i;

const KNOWN_TEXT_TLDS = new Set([
  'com',
  'org',
  'net',
  'gov',
  'edu',
  'io',
  'co',
  'app',
  'me',
  'us',
  'uk',
  'ca',
  'de',
  'bank',
  'xyz',
  'top',
  'info',
  'biz',
  'ai',
]);

function extractVisibleDomainFromAnchor(anchorText: string): string | null {
  const trimmed = anchorText.trim();
  if (!trimmed || trimmed.length > 200) return null;
  // Avoid matching normal email addresses inside anchor text when href is mailto:
  if (trimmed.includes('@') && !/^https?:\/\//i.test(trimmed)) return null;
  const match = trimmed.match(VISIBLE_URL_REGEX);
  const rawHost = match?.[1]?.toLowerCase();
  if (!rawHost) return null;
  const tld = rawHost.split('.').pop() ?? '';
  if (!KNOWN_TEXT_TLDS.has(tld)) return null;
  return extractRegistrableDomain(rawHost);
}

export function analyzeLink(pageUrl: string, link: LinkSample): DetectionSignal[] {
  const pageInfo = safeParseUrl(pageUrl);
  const { parsedInfo, signals } = analyzeUrl(link.href, pageInfo.registrableDomain);

  // Deceptive anchor text displaying a different domain than the actual href.
  // Skip same-site filter/search links (e.g. Hacker News "from?site=example.ai").
  if (
    parsedInfo.parsed &&
    parsedInfo.registrableDomain &&
    parsedInfo.registrableDomain !== pageInfo.registrableDomain
  ) {
    const visibleDomain = extractVisibleDomainFromAnchor(link.anchorText);
    if (visibleDomain && visibleDomain !== parsedInfo.registrableDomain) {
      signals.push({
        id: 'anchor_domain_mismatch',
        source: 'rule',
        severity: 'critical',
        weight: 76,
        summary: `Link says "${visibleDomain}" but actually opens "${parsedInfo.registrableDomain}"`,
        detail: `The visible label disguises a completely different destination website.`,
      });
    }
  }

  // Executable / installer download traps
  if (parsedInfo.parsed) {
    const pathnameLower = parsedInfo.parsed.pathname.toLowerCase();
    const matchedExec = DANGEROUS_EXTENSIONS.find((ext) => pathnameLower.endsWith(ext));
    if (matchedExec) {
      const beforeExec = pathnameLower.slice(0, pathnameLower.length - matchedExec.length);
      const hasDecoyDoc = DECOY_DOC_EXTENSIONS.some((docExt) => beforeExec.endsWith(docExt));
      if (hasDecoyDoc) {
        signals.push({
          id: 'double_extension_executable',
          source: 'rule',
          severity: 'critical',
          weight: 85,
          summary: `File pretends to be a document but is actually a program (${matchedExec})`,
          detail: `Download path "${parsedInfo.parsed.pathname}" hides an executable file behind a document extension.`,
        });
      } else if (link.insideAdContainer || link.looksLikeDownloadButton) {
        signals.push({
          id: 'ad_executable_download',
          source: 'rule',
          severity: 'high',
          weight: 66,
          summary: `Ad or download button drops an executable program (${matchedExec})`,
          detail: `Clicking downloads "${parsedInfo.parsed.pathname}" from ${parsedInfo.registrableDomain || parsedInfo.hostname}.`,
        });
      } else if (!isAnyOfficialBrandHost(parsedInfo.hostname)) {
        signals.push({
          id: 'untrusted_executable_download',
          source: 'rule',
          severity: 'medium',
          weight: 34,
          summary: `Directly downloads an installable program (${matchedExec})`,
          detail: `Verify you trust "${parsedInfo.registrableDomain || parsedInfo.hostname}" before opening this file.`,
        });
      }
    }
  }

  // Fake download / update button inside an ad pointing off-site
  if (
    link.insideAdContainer &&
    link.looksLikeDownloadButton &&
    parsedInfo.parsed &&
    pageInfo.registrableDomain &&
    parsedInfo.registrableDomain !== pageInfo.registrableDomain &&
    !isAnyOfficialBrandHost(parsedInfo.hostname)
  ) {
    signals.push({
      id: 'deceptive_ad_download_button',
      source: 'rule',
      severity: 'high',
      weight: 56,
      summary: 'Ad disguised as a "Download" or "Update" button pointing off-site',
      detail: `Takes you to "${parsedInfo.registrableDomain}" instead of "${pageInfo.registrableDomain}".`,
    });
  }

  // Urgent fake-update or virus-cleaner text right inside link label
  const label = `${link.anchorText} ${link.title ?? ''}`.trim();
  if (
    /\b(critical\s+(chrome|browser|system|flash)\s+update|remove\s+virus\s+now|fix\s+\d+\s+threats|claim\s+your\s+(free|prize|iphone|reward))\b/i.test(
      label,
    )
  ) {
    signals.push({
      id: 'bait_link_label',
      source: 'rule',
      severity: 'high',
      weight: 48,
      summary: 'Button uses classic bait wording (fake update, virus fix, or free prize)',
      detail: `Link reads: "${link.anchorText.slice(0, 120)}".`,
    });
  }

  // Intent vs destination mismatch (e.g., "Cancel" or "Sign in with PayPal" pointing off-site)
  for (const mismatchSig of analyzeLabelDestinationMismatch(
    link.anchorText,
    link.href,
    pageUrl,
    false,
    'Link',
  )) {
    if (!signals.some((s) => s.id === mismatchSig.id)) {
      signals.push(mismatchSig);
    }
  }

  return signals;
}
