import type { DetectionSignal, ScanPageRequest } from '@scam-shield/protocol';
import {
  detectBrandsInText,
  detectConfusableBrandInTitle,
  isAnyOfficialBrandHost,
  isHighTrustWebHost,
  isOfficialBrandHost,
} from './brands.js';
import { analyzeUrl, findAbusedFreeHostSuffix, safeParseUrl } from './domain.js';
import { analyzeText } from './text.js';
import { analyzePageCode } from './code.js';

export function analyzePage(request: ScanPageRequest): DetectionSignal[] {
  const { parsedInfo, signals } = analyzeUrl(request.url);
  const { hostname, registrableDomain, isLoopback, protocol } = parsedInfo;
  const officialBrand = hostname ? isAnyOfficialBrandHost(hostname) : null;

  // Skip noisy content signals on browser-internal pages
  if (
    protocol === 'chrome:' ||
    protocol === 'chrome-extension:' ||
    protocol === 'edge:' ||
    protocol === 'about:'
  ) {
    return signals;
  }

  // Never falsely label an official major brand's own domain for ordinary brand text
  const textSignals = analyzeText(`${request.title}\n${request.textExcerpt}`);
  if (officialBrand) {
    // Still keep only extreme scam signals if someone visits user-generated content on a major domain
    for (const sig of textSignals) {
      if (sig.severity === 'critical' && (sig.id === 'seed_phrase_request' || sig.id === 'crypto_doubling_giveaway')) {
        signals.push({ ...sig, weight: Math.round(sig.weight * 0.65) });
      }
    }
  } else {
    signals.push(...textSignals);
  }

  const { forms, behavior } = request;
  const hasSensitiveForm =
    forms.hasPasswordInput ||
    forms.hasCreditCardInput ||
    forms.hasSsnOrIdInput ||
    forms.hasSeedPhraseInput;

  // Crypto seed phrase input field on a webpage
  if (forms.hasSeedPhraseInput) {
    signals.push({
      id: 'form_seed_phrase_input',
      source: 'rule',
      severity: 'critical',
      weight: 85,
      summary: 'Webpage form asks for a wallet recovery seed phrase',
      detail: 'Legitimate sites do not ask you to type your secret recovery words into a web form.',
    });
  }

  // Brand login / payment impersonation (including confusable titles like "Gooqle Drive")
  const highTrust = hostname ? isHighTrustWebHost(hostname) : false;
  const freeHostSuffix = hostname ? findAbusedFreeHostSuffix(hostname) : null;

  if (hasSensitiveForm && !officialBrand && !highTrust) {
    const titleAndLead = `${request.title}\n${request.textExcerpt.slice(0, 600)}`;
    const confusableTitleBrand = detectConfusableBrandInTitle(request.title);
    const claimedBrands = confusableTitleBrand
      ? [confusableTitleBrand, ...detectBrandsInText(titleAndLead)]
      : detectBrandsInText(titleAndLead);
    for (const brand of claimedBrands) {
      if (hostname && isOfficialBrandHost(hostname, brand)) continue;
      signals.push({
        id: `brand_impersonation_login_${brand.id}`,
        source: 'rule',
        severity: 'critical',
        weight: 84,
        summary: `Asks for sensitive info while claiming to be ${brand.displayName} on ${registrableDomain || hostname || 'an unknown site'}`,
        detail: `Official ${brand.displayName} logins only happen on ${brand.officialDomains[0]}.`,
      });
      break;
    }

    // Password / card form on a free static hosting service (pages.dev, vercel.app, blogspot, etc.)
    if (freeHostSuffix) {
      signals.push({
        id: 'sensitive_form_on_free_host',
        source: 'rule',
        severity: 'high',
        weight: 66,
        summary: `Asks for a password or payment details on a free static host (${freeHostSuffix})`,
        detail: `Legitimate account portals rarely collect passwords directly on throwaway ${freeHostSuffix} pages.`,
      });
    }

    // Blank / script-cloaked password shell (empty visible text + password input on unknown host)
    if (request.textExcerpt.trim().length < 25 && request.title.trim().length < 5 && !isLoopback) {
      signals.push({
        id: 'blank_cloaked_password_shell',
        source: 'rule',
        severity: 'high',
        weight: 68,
        summary: 'Blank or script-cloaked page hides a password input on an unverified site',
        detail: `Empty HTML shells with hidden login inputs are commonly used by phishing kits to evade visual scanners.`,
      });
    }

    // Insecure HTTP password or card form on non-loopback host
    if (protocol === 'http:' && !isLoopback) {
      signals.push({
        id: 'insecure_http_sensitive_form',
        source: 'rule',
        severity: 'high',
        weight: 50,
        summary: 'Password or payment form on an unencrypted "http://" site',
        detail: 'Modern legitimate sites encrypt login and checkout pages with https://.',
      });
    }

    // SSN / Government ID form on non-.gov domain
    if (forms.hasSsnOrIdInput && !hostname.endsWith('.gov') && !officialBrand) {
      signals.push({
        id: 'ssn_form_non_gov',
        source: 'rule',
        severity: 'high',
        weight: 44,
        summary: 'Requests a Social Security or government ID number on an unverified site',
        detail: `Confirm you trust "${registrableDomain || hostname}" before entering identification numbers.`,
      });
    }

    // Cross-domain form submission target
    for (const actionUrl of forms.formActions) {
      const actionInfo = safeParseUrl(actionUrl);
      if (
        actionInfo.parsed &&
        actionInfo.registrableDomain &&
        registrableDomain &&
        actionInfo.registrableDomain !== registrableDomain &&
        !actionInfo.isLoopback &&
        !isAnyOfficialBrandHost(actionInfo.hostname)
      ) {
        signals.push({
          id: 'cross_domain_form_action',
          source: 'rule',
          severity: 'high',
          weight: 52,
          summary: `Form sends your input to a different website (${actionInfo.registrableDomain})`,
          detail: `This page is on ${registrableDomain} but submits form data to ${actionInfo.registrableDomain}.`,
        });
        break;
      }
    }
  }

  // Behavioral scareware / pop-up traps
  let trapCount = 0;
  const trapLabels: string[] = [];
  if (behavior.hasFullscreenOverlayPrompt) {
    trapCount += 1;
    trapLabels.push('fullscreen lock prompt');
  }
  if (behavior.hasBeforeUnloadTrap) {
    trapCount += 1;
    trapLabels.push('blocks closing the tab');
  }
  if (behavior.hasAutoPlayingAudio) {
    trapCount += 1;
    trapLabels.push('auto-playing alarm/audio');
  }
  if (behavior.hasRightClickDisabled) {
    trapCount += 1;
    trapLabels.push('disables right-click');
  }

  if (trapCount >= 2 && !officialBrand) {
    signals.push({
      id: 'scareware_browser_traps',
      source: 'rule',
      severity: trapCount >= 3 ? 'critical' : 'high',
      weight: trapCount >= 3 ? 62 : 36,
      summary: `Page tries to trap your browser (${trapLabels.join(', ')})`,
      detail: 'Combining lock prompts, exit traps, and audio alarms is a classic tech-support scam tactic.',
    });
  } else if (behavior.isPopupWindow && !officialBrand && signals.length > 0) {
    signals.push({
      id: 'suspicious_popup_window',
      source: 'rule',
      severity: 'medium',
      weight: 20,
      summary: 'Opened as a pop-up window alongside other warning signs',
      detail: 'Pop-up windows with warnings or login forms are frequently malicious ads or scams.',
    });
  }

  // Exact or confusable brand title impersonation EVEN without a password input
  // (catches fake Binance withdrawal dashboards, fake Correos tracking pages, "Gooqle Drive", etc.)
  if (!officialBrand && !highTrust && request.title.trim().length >= 3) {
    const titleBrand = detectConfusableBrandInTitle(request.title);
    if (titleBrand && (!hostname || !isOfficialBrandHost(hostname, titleBrand))) {
      const titleClean = request.title.trim().toLowerCase();
      const brandLower = titleBrand.displayName.toLowerCase();
      const titleIsBrandPortal =
        titleClean === brandLower ||
        titleClean.startsWith(`${brandLower} `) ||
        titleClean.startsWith(`${brandLower} -`) ||
        titleClean.endsWith(`| ${brandLower}`) ||
        titleClean.includes('correos.es') ||
        /\b(dashboard|withdrawal|affiliate|tracking|login|sign\s*in|verify|recent|env[ií]os)\b/i.test(
          `${request.title} ${request.textExcerpt.slice(0, 260)}`,
        );
      if (titleIsBrandPortal && !signals.some((s) => s.id.startsWith('brand_impersonation_'))) {
        signals.push({
          id: `brand_title_spoof_${titleBrand.id}`,
          source: 'rule',
          severity: 'high',
          weight: signals.length > 0 || freeHostSuffix ? 76 : 68,
          summary: `Page title poses as ${titleBrand.displayName} on unofficial site "${registrableDomain || hostname}"`,
          detail: `Title "${request.title.slice(0, 70)}" impersonates ${titleBrand.displayName} (official: ${titleBrand.officialDomains[0]}).`,
        });
      }
    }
  }

  // Deep code, hidden element, and deceptive button inspection
  for (const codeSig of analyzePageCode(request.url, request.code)) {
    if (!signals.some((existing) => existing.id === codeSig.id)) {
      signals.push(codeSig);
    }
  }

  return signals;
}
