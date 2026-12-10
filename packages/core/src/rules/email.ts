import type { DetectionSignal, ScanEmailRequest } from '@scam-shield/protocol';
import {
  FREEMAIL_DOMAINS,
  detectBrandsInText,
  isOfficialBrandHost,
} from './brands.js';
import { extractRegistrableDomain } from './domain.js';
import { analyzeLink } from './link.js';
import { analyzeText } from './text.js';

function extractEmailDomain(address: string): string | null {
  const match = address.trim().toLowerCase().match(/@([a-z0-9.-]+\.[a-z]{2,})>?$/);
  const host = match?.[1];
  if (!host) return null;
  return extractRegistrableDomain(host);
}

function extractEmbeddedEmail(displayName: string): string | null {
  const match = displayName.toLowerCase().match(/[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/);
  return match?.[0] ?? null;
}

export function analyzeEmail(request: ScanEmailRequest): DetectionSignal[] {
  const signals: DetectionSignal[] = [];
  const senderDomain = extractEmailDomain(request.senderEmail);
  const senderClean = request.senderEmail.trim().toLowerCase();

  // Display name includes a DIFFERENT email address than the actual sender address
  const embeddedEmail = extractEmbeddedEmail(request.senderName);
  if (embeddedEmail && senderClean && embeddedEmail !== senderClean) {
    signals.push({
      id: 'email_display_spoof_address',
      source: 'rule',
      severity: 'critical',
      weight: 72,
      summary: `Sender name displays "${embeddedEmail}" but really came from "${senderClean}"`,
      detail: 'Attackers put a trusted email address inside the display name field to disguise who sent it.',
    });
  }

  // Display name or subject impersonates a protected brand from a non-official domain
  if (senderDomain) {
    const claimedBrands = detectBrandsInText(`${request.senderName} ${request.subject}`);
    for (const brand of claimedBrands) {
      if (isOfficialBrandHost(senderDomain, brand)) continue;
      const fromFreemail = FREEMAIL_DOMAINS.has(senderDomain);
      const senderMentionsBrand = brand.textPatterns.some((p) => p.test(request.senderName));
      if (senderMentionsBrand) {
        signals.push({
          id: `email_brand_sender_mismatch_${brand.id}`,
          source: 'rule',
          severity: 'critical',
          weight: fromFreemail ? 68 : 60,
          summary: `Claims to be from ${brand.displayName}, sent from ${senderDomain}`,
          detail: fromFreemail
            ? `${brand.displayName} does not send official account notices from free email addresses (${senderDomain}).`
            : `Official ${brand.displayName} mail comes from ${brand.officialDomains[0]}, not ${senderDomain}.`,
        });
        break;
      }
      if (fromFreemail) {
        signals.push({
          id: `email_brand_subject_freemail_${brand.id}`,
          source: 'rule',
          severity: 'high',
          weight: 42,
          summary: `Mentions ${brand.displayName} in subject, sent from free email (${senderDomain})`,
          detail: `Double-check before clicking any link or calling any phone number in this message.`,
        });
        break;
      }
    }

    // Reply-To points to a different domain than the sender
    if (request.replyToEmail) {
      const replyDomain = extractEmailDomain(request.replyToEmail);
      if (replyDomain && replyDomain !== senderDomain) {
        const replyIsFreemail = FREEMAIL_DOMAINS.has(replyDomain);
        signals.push({
          id: 'email_reply_to_mismatch',
          source: 'rule',
          severity: replyIsFreemail ? 'high' : 'medium',
          weight: replyIsFreemail ? 46 : 26,
          summary: `Replies go to a different domain (${replyDomain}) than the sender (${senderDomain})`,
          detail: 'Spoofed messages often redirect your reply to an attacker-controlled mailbox.',
        });
      }
    }
  }

  // Text & social engineering patterns
  const combinedText = `${request.subject}\n${request.bodyExcerpt}`;
  signals.push(...analyzeText(combinedText));

  // Highest-severity link signals inside the email (deduplicated by signal ID)
  const seenLinkIds = new Set<string>();
  const linkSignals: DetectionSignal[] = [];
  for (const link of request.links) {
    const perLink = analyzeLink(request.pageUrl, link);
    for (const sig of perLink) {
      if (seenLinkIds.has(sig.id)) continue;
      seenLinkIds.add(sig.id);
      linkSignals.push({
        ...sig,
        id: `email_link_${sig.id}`,
        summary: `Email link: ${sig.summary}`,
      });
    }
  }
  linkSignals.sort((a, b) => b.weight - a.weight);
  signals.push(...linkSignals.slice(0, 3));

  return signals;
}
