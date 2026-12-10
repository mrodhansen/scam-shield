import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { EMPTY_CODE_INSPECTION } from '@scam-shield/protocol';
import {
  DEFAULT_SCAN_OPTIONS,
  LocalScanEngine,
  analyzeEmail,
  analyzeLink,
  analyzePage,
  analyzeUrl,
  computeRuleScore,
  fuseVerdict,
  makeErrorModelSummary,
  makeSkippedModelSummary,
} from '../index.js';

describe('@scam-shield/core rules', () => {
  it('flags lookalike and deceptive domains with high scores', () => {
    const cases = [
      'https://paypa1.com/signin',
      'https://arnazon.com/account',
      'https://paypal.com.account-verify.xyz/login',
      'https://paypal.com@evil-login.example/signin',
      'https://p\u0430ypal.com/login', // Cyrillic small a
      'https://xn--pypal-4ve.com/login',
      'http://198.51.100.42/bank/login',
      'javascript:alert(document.cookie)',
    ];
    for (const url of cases) {
      const { signals } = analyzeUrl(url);
      expect(computeRuleScore(signals), `expected high score for ${url}`).toBeGreaterThanOrEqual(42);
    }
  });

  it('keeps official brand and ordinary benign domains at score 0', () => {
    const safeUrls = [
      'https://www.paypal.com/signin',
      'https://mail.google.com/mail/u/0/#inbox',
      'https://accounts.google.com/v3/signin',
      'https://www.apple.com/mac/',
      'https://en.wikipedia.org/wiki/Phishing',
      'http://127.0.0.1:47900/safe-news.html',
      'http://localhost:3000/dashboard',
    ];
    for (const url of safeUrls) {
      const { signals } = analyzeUrl(url);
      expect(computeRuleScore(signals), `expected 0 score for ${url}`).toBe(0);
    }
  });

  it('flags mismatched link text, double extensions, and fake ad download buttons', () => {
    const mismatch = analyzeLink('https://news.example/article', {
      id: 'l1',
      href: 'https://verify-billing.xyz/login',
      anchorText: 'https://www.paypal.com/security',
      title: null,
      looksLikeDownloadButton: false,
      insideAdContainer: false,
    });
    expect(mismatch.some((s) => s.id === 'anchor_domain_mismatch')).toBe(true);
    expect(computeRuleScore(mismatch)).toBeGreaterThanOrEqual(75);

    const doubleExt = analyzeLink('https://mail.google.com', {
      id: 'l2',
      href: 'https://files-share.top/invoice-2026.pdf.exe',
      anchorText: 'Download invoice.pdf',
      title: null,
      looksLikeDownloadButton: true,
      insideAdContainer: false,
    });
    expect(doubleExt.some((s) => s.id === 'double_extension_executable')).toBe(true);
    expect(computeRuleScore(doubleExt)).toBeGreaterThanOrEqual(85);

    const fakeAdBtn = analyzeLink('https://software-guide.example/notes', {
      id: 'l3',
      href: 'https://fast-mirror.xyz/setup.dmg',
      anchorText: 'DOWNLOAD NOW',
      title: null,
      looksLikeDownloadButton: true,
      insideAdContainer: true,
    });
    expect(computeRuleScore(fakeAdBtn)).toBeGreaterThanOrEqual(70);
  });

  it('flags spoofed brand emails and gift-card urgency while allowing normal emails', () => {
    const spoof = analyzeEmail({
      pageUrl: 'https://mail.google.com/mail/u/0/#inbox',
      provider: 'gmail',
      itemId: 'm1',
      senderName: 'PayPal Security Team',
      senderEmail: 'alerts.paypal992@gmail.com',
      replyToEmail: 'collector@fast-claim.xyz',
      subject: 'Final Warning: Your account will be permanently suspended within 24 hours',
      bodyExcerpt: 'Verify your identity immediately or your PayPal account will be closed.',
      links: [
        {
          id: 'el1',
          href: 'https://paypal-restore.xyz/verify',
          anchorText: 'https://www.paypal.com/restore',
          title: null,
          looksLikeDownloadButton: false,
          insideAdContainer: false,
        },
      ],
    });
    expect(computeRuleScore(spoof)).toBeGreaterThanOrEqual(85);

    const normal = analyzeEmail({
      pageUrl: 'https://mail.google.com/mail/u/0/#inbox',
      provider: 'gmail',
      itemId: 'm2',
      senderName: 'Alex Rivera',
      senderEmail: 'alex.rivera@gmail.com',
      replyToEmail: null,
      subject: 'Dinner on Friday?',
      bodyExcerpt: 'Hey, are you free around 6:30pm for tacos downtown?',
      links: [],
    });
    expect(computeRuleScore(normal)).toBe(0);
  });

  it('flags brand login impersonation and scareware pages on unofficial hosts', () => {
    const fakeLogin = analyzePage({
      url: 'http://127.0.0.1:47900/fake-paypal-login.html',
      title: 'Log in to your PayPal account',
      textExcerpt: 'PayPal account limited. Enter your email and password to restore access.',
      forms: {
        hasPasswordInput: true,
        hasCreditCardInput: false,
        hasSsnOrIdInput: false,
        hasSeedPhraseInput: false,
        formActions: ['http://127.0.0.1:47900/submit'],
      },
      behavior: {
        isPopupWindow: false,
        hasBeforeUnloadTrap: false,
        hasFullscreenOverlayPrompt: false,
        hasAutoPlayingAudio: false,
        hasRightClickDisabled: false,
      },
      code: EMPTY_CODE_INSPECTION,
      screenshotDataUrl: null,
      includeVision: false,
    });
    expect(fakeLogin.some((s) => s.id === 'brand_impersonation_login_paypal')).toBe(true);
    expect(computeRuleScore(fakeLogin)).toBeGreaterThanOrEqual(80);

    const realPaypal = analyzePage({
      url: 'https://www.paypal.com/signin',
      title: 'Log in to your PayPal account',
      textExcerpt: 'PayPal. Email or mobile number. Password. Log In.',
      forms: {
        hasPasswordInput: true,
        hasCreditCardInput: false,
        hasSsnOrIdInput: false,
        hasSeedPhraseInput: false,
        formActions: ['https://www.paypal.com/signin'],
      },
      behavior: {
        isPopupWindow: false,
        hasBeforeUnloadTrap: false,
        hasFullscreenOverlayPrompt: false,
        hasAutoPlayingAudio: false,
        hasRightClickDisabled: false,
      },
      code: EMPTY_CODE_INSPECTION,
      screenshotDataUrl: null,
      includeVision: false,
    });
    expect(computeRuleScore(realPaypal)).toBe(0);
  });
});

describe('@scam-shield/core fusion & fail-honest engine', () => {
  it('never lets a low model score dilute a critical deterministic rule', () => {
    const verdict = fuseVerdict({
      id: 'v1',
      targetKind: 'page',
      itemId: null,
      url: 'https://paypa1.com/login',
      hostname: 'paypa1.com',
      allowlisted: false,
      blocklisted: false,
      isOfficialTrustedBrandHost: false,
      ruleSignals: [
        {
          id: 'brand_impersonation_login_paypal',
          source: 'rule',
          severity: 'critical',
          weight: 84,
          summary: 'Fake PayPal login',
          detail: 'Mismatch',
        },
      ],
      modelSignals: [],
      textModel: { state: 'ran', score: 5, latencyMs: 12, label: 'legitimate_email', error: null },
      visionModel: { state: 'ran', score: 10, latencyMs: 40, label: 'benign', error: null },
      totalLatencyMs: 52,
    });
    expect(verdict.score).toBeGreaterThanOrEqual(84);
    expect(verdict.action).toBe('block_tab');
    expect(verdict.level).toBe('scam');
    expect(verdict.degraded).toBe(false);
  });

  it('uses block_item for links/emails/ads and block_tab for pages/popups', () => {
    const base = {
      id: 'v2',
      itemId: 'item-1',
      url: 'https://evil.xyz',
      hostname: 'evil.xyz',
      allowlisted: false,
      blocklisted: false,
      isOfficialTrustedBrandHost: false,
      ruleSignals: [
        {
          id: 'r',
          source: 'rule' as const,
          severity: 'critical' as const,
          weight: 80,
          summary: 'Scam',
          detail: 'Scam',
        },
      ],
      modelSignals: [],
      textModel: makeSkippedModelSummary('skipped_disabled'),
      visionModel: makeSkippedModelSummary('skipped_disabled'),
      totalLatencyMs: 1,
    };

    expect(fuseVerdict({ ...base, targetKind: 'page' }).action).toBe('block_tab');
    expect(fuseVerdict({ ...base, targetKind: 'popup' }).action).toBe('block_tab');
    expect(fuseVerdict({ ...base, targetKind: 'link' }).action).toBe('block_item');
    expect(fuseVerdict({ ...base, targetKind: 'ad' }).action).toBe('block_item');
    expect(fuseVerdict({ ...base, targetKind: 'email' }).action).toBe('block_item');
  });

  it('marks verdicts degraded when enabled models error or are missing (never soft-succeeds)', async () => {
    const errorVerdict = fuseVerdict({
      id: 'v3',
      targetKind: 'email',
      itemId: 'm1',
      url: 'https://mail.google.com',
      hostname: 'gmail.com',
      allowlisted: false,
      blocklisted: false,
      isOfficialTrustedBrandHost: false,
      ruleSignals: [],
      modelSignals: [],
      textModel: makeErrorModelSummary(new Error('ONNX session crashed'), 2),
      visionModel: makeSkippedModelSummary('skipped_no_input'),
      totalLatencyMs: 2,
    });
    expect(errorVerdict.degraded).toBe(true);
    expect(errorVerdict.degradedReasons[0]).toContain('ONNX session crashed');

    const emptyDir = path.join(os.tmpdir(), `scam-shield-empty-${Date.now()}`);
    const engine = new LocalScanEngine(emptyDir);
    const status = await engine.initFromDisk();
    expect(status.text.state).toBe('not_downloaded');
    expect(status.vision.state).toBe('not_downloaded');

    const pageVerdict = await engine.scanPage(
      {
        url: 'https://example.com',
        title: 'Example',
        textExcerpt: 'A completely normal informational page with nothing strange going on.',
        forms: {
          hasPasswordInput: false,
          hasCreditCardInput: false,
          hasSsnOrIdInput: false,
          hasSeedPhraseInput: false,
          formActions: [],
        },
        behavior: {
          isPopupWindow: false,
          hasBeforeUnloadTrap: false,
          hasFullscreenOverlayPrompt: false,
          hasAutoPlayingAudio: false,
          hasRightClickDisabled: false,
        },
        code: EMPTY_CODE_INSPECTION,
        screenshotDataUrl: 'data:image/png;base64,iVBORw0KGgo=',
        includeVision: true,
      },
      DEFAULT_SCAN_OPTIONS,
    );
    expect(pageVerdict.degraded).toBe(true);
    expect(pageVerdict.textModel.state).toBe('skipped_not_loaded');
    expect(pageVerdict.visionModel.state).toBe('skipped_not_loaded');
  });

  it('honors allowlist and blocklist overrides', () => {
    const allowed = fuseVerdict({
      id: 'v4',
      targetKind: 'page',
      itemId: null,
      url: 'https://trusted.example',
      hostname: 'trusted.example',
      allowlisted: true,
      blocklisted: false,
      isOfficialTrustedBrandHost: false,
      ruleSignals: [],
      modelSignals: [],
      textModel: makeSkippedModelSummary('skipped_disabled'),
      visionModel: makeSkippedModelSummary('skipped_disabled'),
      totalLatencyMs: 0.2,
    });
    expect(allowed.allowlisted).toBe(true);
    expect(allowed.action).toBe('allow');

    const blocked = fuseVerdict({
      id: 'v5',
      targetKind: 'page',
      itemId: null,
      url: 'https://manual-block.example',
      hostname: 'manual-block.example',
      allowlisted: false,
      blocklisted: true,
      isOfficialTrustedBrandHost: false,
      ruleSignals: [],
      modelSignals: [],
      textModel: makeSkippedModelSummary('skipped_disabled'),
      visionModel: makeSkippedModelSummary('skipped_disabled'),
      totalLatencyMs: 0.2,
    });
    expect(blocked.blocklisted).toBe(true);
    expect(blocked.score).toBe(100);
    expect(blocked.action).toBe('block_tab');
  });
});
