import type {
  ActionButtonSample,
  CodeInspectionInput,
  DetectionSignal,
} from '@scam-shield/protocol';
import {
  detectBrandsInText,
  isAnyOfficialBrandHost,
  isHighTrustWebHost,
  isOfficialBrandHost,
} from './brands.js';
import {
  analyzeUrl,
  extractRegistrableDomain,
  safeParseUrl,
} from './domain.js';

const TRUSTED_INFRA_IFRAME_DOMAINS = new Set([
  'google.com',
  'gstatic.com',
  'googleapis.com',
  'googletagmanager.com',
  'doubleclick.net',
  'youtube.com',
  'youtube-nocookie.com',
  'vimeo.com',
  'stripe.com',
  'stripe.network',
  'paypal.com',
  'apple.com',
  'cloudflare.com',
  'hcaptcha.com',
  'recaptcha.net',
  'arkoselabs.com',
  'intercom.io',
  'zendesk.com',
  'hubspot.com',
  'datadoghq.com',
  'sentry.io',
]);

const DISMISSAL_LABEL_REGEX =
  /\b(cancel(\s+\w+)?|close(\s+\w+)?|dismiss|no\s+thanks?|decline|reject(\s+all)?|opt[\s-]?out|unsubscribe|go\s+back|return\s+(home|to\s+safety)|stay\s+safe|keep\s+my\s+account|skip|not\s+now|exit)\b/i;

const VIEWER_OR_HUMAN_LABEL_REGEX =
  /\b(view\s+(pdf|doc|document|invoice|receipt|file)|open\s+(pdf|document)|read\s+(more|article)|play\s+video|i\s+am\s+not\s+a\s+robot|verify\s+(you\s+are\s+)?human)\b/i;

const DANGEROUS_EXEC_EXTENSIONS = [
  '.exe',
  '.msi',
  '.scr',
  '.bat',
  '.cmd',
  '.vbs',
  '.ps1',
  '.hta',
  '.lnk',
  '.iso',
  '.apk',
  '.dmg',
  '.pkg',
  '.jar',
];

const SHELL_COMMAND_REGEX =
  /\b(powershell(?:\.exe)?|pwsh|cmd(?:\.exe)?\s+\/[ck]|mshta(?:\.exe)?|rundll32(?:\.exe)?|certutil(?:\.exe)?|wscript(?:\.exe)?|cscript(?:\.exe)?|bitsadmin|regsvr32|bash\s+-c|sh\s+-c|curl\s+[^\n]{0,120}\|\s*(?:sh|bash)|wget\s+[^\n]{0,120}\|\s*(?:sh|bash)|-enc(?:odedcommand)?\s+[a-z0-9+/=]{12,}|iex\s*\(|invoke-expression|invoke-webrequest|downloadstring)\b/i;

const CLIPBOARD_WRITE_REGEX =
  /\b(navigator\.clipboard\.writeText|navigator\.clipboard\.write|document\.execCommand\s*\(\s*['"]copy['"]\s*\))/i;

const EXFIL_WEBHOOK_REGEX =
  /(?:api\.telegram\.org\/bot[0-9a-zA-Z:_-]+|discord(?:app)?\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_-]+)/i;

const OBFUSCATED_EVAL_REGEX =
  /\b(?:eval|Function)\s*\(\s*(?:atob|unescape|decodeURIComponent)\s*\(|document\.write\s*\(\s*(?:atob|unescape)\s*\(/i;

const FROM_CHAR_CODE_LONG_REGEX = /String\.fromCharCode\s*\((?:\s*\d+\s*,){11,}/i;
const HEX_ESCAPE_BLOB_REGEX = /(?:\\x[0-9a-f]{2}){16,}/i;
const UNICODE_ESCAPE_BLOB_REGEX = /(?:\\u00[0-9a-f]{2}){16,}/i;
const DYNAMIC_SINK_REGEX = /\b(eval|Function|document\.write|location\.href|location\.replace|window\.open|fetch|sendBeacon|createElement\s*\(\s*['"]script['"]\s*\))\b/i;

const KEYLOG_OR_CRED_REGEX =
  /\b(addEventListener\s*\(\s*['"](?:keydown|keypress|keyup|input|submit)['"]|type\s*=\s*['"]password['"]|querySelector(?:All)?\s*\([^)]*(?:password|card|cvv|ssn))/i;
const NETWORK_SEND_REGEX =
  /\b(fetch\s*\(|navigator\.sendBeacon\s*\(|XMLHttpRequest|new\s+Image\s*\(\s*\)\.src\s*=)/i;

const WALLET_DRAINER_REGEX =
  /\b(window\.ethereum|ethereum\.request)[\s\S]{0,400}\b(eth_sign|setApprovalForAll|increaseAllowance|eth_sendTransaction|seaport|permit2?|transferFrom)\b/i;

const BACK_BUTTON_TRAP_REGEX =
  /\b(onpopstate|addEventListener\s*\(\s*['"]popstate['"])[\s\S]{0,200}\b(history\.pushState|history\.go\s*\(\s*1\s*\)|history\.forward)/i;

const KEYBOARD_LOCK_REGEX = /\bnavigator\.keyboard\.lock\s*\(/i;
const POPUP_STORM_REGEX = /\b(setInterval|for\s*\(|while\s*\()[\s\S]{0,160}\bwindow\.open\s*\(/i;

const HANDLER_NAV_URL_REGEX =
  /(?:window\.location(?:\.href)?|location\.href|location\.assign|location\.replace|window\.open|open)\s*(?:=|\()\s*['"]([^'"\s]{3,2000})['"]/i;

const RAW_HTTP_URL_REGEX = /https?:\/\/[^\s'"`<>)]{4,1000}/gi;

export function extractTargetUrlFromHandler(
  handlerCode: string | null | undefined,
  baseUrl: string,
): string | null {
  if (!handlerCode) return null;
  const navMatch = handlerCode.match(HANDLER_NAV_URL_REGEX);
  const candidate = navMatch?.[1]?.trim();
  if (!candidate) return null;
  if (/^(javascript|vbscript|data):/i.test(candidate)) {
    return candidate;
  }
  try {
    return new URL(candidate, baseUrl).href;
  } catch {
    return candidate;
  }
}

function extractExternalUrlsInCode(code: string, pageRegistrableDomain: string): string[] {
  const matches = code.match(RAW_HTTP_URL_REGEX) ?? [];
  const external: string[] = [];
  for (const raw of matches) {
    const info = safeParseUrl(raw);
    if (!info.parsed || info.isLoopback) continue;
    if (
      info.registrableDomain &&
      info.registrableDomain !== pageRegistrableDomain &&
      !isAnyOfficialBrandHost(info.hostname)
    ) {
      external.push(raw);
    }
  }
  return external;
}

export function analyzeCodeSnippet(
  code: string,
  pageUrl: string,
  sourceTag = 'page script',
): DetectionSignal[] {
  const trimmed = code.trim();
  if (trimmed.length < 10) return [];

  const signals: DetectionSignal[] = [];
  const pageInfo = safeParseUrl(pageUrl);

  // 1. ClickFix / clipboard shell-command injection
  if (CLIPBOARD_WRITE_REGEX.test(trimmed) && SHELL_COMMAND_REGEX.test(trimmed)) {
    signals.push({
      id: 'code_clickfix_clipboard_shell',
      source: 'rule',
      severity: 'critical',
      weight: 92,
      summary: 'Hidden code copies a system shell command to your clipboard ("ClickFix" attack)',
      detail: `Detected clipboard write paired with a PowerShell/terminal command inside ${sourceTag}.`,
    });
  }

  // 2. Client-side exfiltration directly to Telegram bot or Discord webhook
  if (EXFIL_WEBHOOK_REGEX.test(trimmed)) {
    signals.push({
      id: 'code_telegram_discord_exfil',
      source: 'rule',
      severity: 'critical',
      weight: 90,
      summary: 'Page code sends captured data directly to a Telegram bot or Discord webhook',
      detail: `Legitimate websites do not ship hardcoded Telegram bot or Discord webhook URLs in browser code (${sourceTag}).`,
    });
  }

  // 3. Obfuscated dynamic execution (eval(atob(...)), document.write(unescape(...)))
  if (OBFUSCATED_EVAL_REGEX.test(trimmed)) {
    signals.push({
      id: 'code_obfuscated_eval',
      source: 'rule',
      severity: 'critical',
      weight: 82,
      summary: 'Page runs hidden, encoded JavaScript to disguise what it actually does',
      detail: `Found eval/Function/document.write decoding obfuscated payloads inside ${sourceTag}.`,
    });
  } else if (
    (FROM_CHAR_CODE_LONG_REGEX.test(trimmed) ||
      HEX_ESCAPE_BLOB_REGEX.test(trimmed) ||
      UNICODE_ESCAPE_BLOB_REGEX.test(trimmed)) &&
    DYNAMIC_SINK_REGEX.test(trimmed)
  ) {
    signals.push({
      id: 'code_encoded_payload_sink',
      source: 'rule',
      severity: 'high',
      weight: 72,
      summary: 'Script hides URLs or executable logic using character-code obfuscation',
      detail: `Found encoded character/hex strings feeding a dynamic script or navigation sink in ${sourceTag}.`,
    });
  }

  // 4. Keylogger / credential harvester posting to a different untrusted external domain
  if (KEYLOG_OR_CRED_REGEX.test(trimmed) && NETWORK_SEND_REGEX.test(trimmed)) {
    const externalTargets = extractExternalUrlsInCode(trimmed, pageInfo.registrableDomain);
    const firstExternal = externalTargets[0];
    if (firstExternal) {
      const targetHost = safeParseUrl(firstExternal).registrableDomain || firstExternal;
      signals.push({
        id: 'code_external_credential_exfil',
        source: 'rule',
        severity: 'critical',
        weight: 84,
        summary: `Page script captures typing or password inputs and sends them to ${targetHost}`,
        detail: `Detected keyboard/form listeners transmitting data to an external server (${targetHost}) inside ${sourceTag}.`,
      });
    }
  }

  // 5. Crypto wallet drainer calls on untrusted domains
  if (WALLET_DRAINER_REGEX.test(trimmed) && !isAnyOfficialBrandHost(pageInfo.hostname)) {
    signals.push({
      id: 'code_crypto_wallet_drainer',
      source: 'rule',
      severity: 'critical',
      weight: 84,
      summary: 'Script requests high-risk cryptocurrency wallet signing or token approval',
      detail: `Detected wallet approval/signing calls (eth_sign, setApprovalForAll, or permit) inside ${sourceTag}.`,
    });
  }

  // 6. Browser back-button trap, keyboard lock, or pop-up storm
  if (
    BACK_BUTTON_TRAP_REGEX.test(trimmed) ||
    KEYBOARD_LOCK_REGEX.test(trimmed) ||
    POPUP_STORM_REGEX.test(trimmed)
  ) {
    signals.push({
      id: 'code_browser_hijack_trap',
      source: 'rule',
      severity: 'high',
      weight: 68,
      summary: 'Code tries to hijack your browser controls (back-button trap, keyboard lock, or pop-up loop)',
      detail: `Found browser-locking script behavior inside ${sourceTag}.`,
    });
  }

  // 7. Inline script redirecting the user away to a suspicious external URL
  const redirectTarget = extractTargetUrlFromHandler(trimmed, pageUrl);
  if (redirectTarget) {
    const redirCheck = analyzeUrl(redirectTarget, pageInfo.registrableDomain);
    const worst = redirCheck.signals
      .filter((s) => s.severity === 'critical')
      .sort((a, b) => b.weight - a.weight)[0];
    if (worst && redirCheck.parsedInfo.registrableDomain !== pageInfo.registrableDomain) {
      signals.push({
        ...worst,
        id: `code_redirect_${worst.id}`,
        summary: `Hidden script redirects to suspicious site: ${worst.summary}`,
      });
    }
  }

  return signals;
}

export function analyzeLabelDestinationMismatch(
  label: string,
  targetUrl: string,
  pageUrl: string,
  opensNewWindow: boolean,
  noun: 'Button' | 'Link',
): DetectionSignal[] {
  const cleanLabel = label.trim();
  if (!cleanLabel || !targetUrl) return [];

  const signals: DetectionSignal[] = [];
  const targetInfo = safeParseUrl(targetUrl);
  const pageInfo = safeParseUrl(pageUrl);

  if (targetInfo.isDangerousProtocol) {
    signals.push({
      id: `${noun.toLowerCase()}_dangerous_scheme`,
      source: 'rule',
      severity: 'critical',
      weight: 78,
      summary: `${noun} "${cleanLabel.slice(0, 48)}" triggers hidden script code instead of a safe page`,
      detail: `Uses "${targetInfo.protocol}" instead of a normal web address.`,
    });
    return signals;
  }

  if (!targetInfo.parsed) return signals;

  const targetReg = targetInfo.registrableDomain;
  const pageReg = pageInfo.registrableDomain;
  const leavesSite =
    Boolean(targetReg) &&
    targetReg !== pageReg &&
    !targetInfo.isLoopback &&
    !isAnyOfficialBrandHost(targetInfo.hostname);

  const pathLower = targetInfo.parsed.pathname.toLowerCase();
  const matchedExec = DANGEROUS_EXEC_EXTENSIONS.find((ext) => pathLower.endsWith(ext));

  // 1. Safe / dismissal / cancel button secretly sending user off-site or downloading a program
  if (DISMISSAL_LABEL_REGEX.test(cleanLabel)) {
    if (matchedExec) {
      signals.push({
        id: 'button_dismissal_downloads_exec',
        source: 'rule',
        severity: 'critical',
        weight: 90,
        summary: `${noun} says "${cleanLabel.slice(0, 48)}" but actually downloads a program (${matchedExec})`,
        detail: `Clicking a cancel/close button should never download "${targetInfo.parsed.pathname}" from ${targetReg || targetInfo.hostname}.`,
      });
    } else if (leavesSite) {
      signals.push({
        id: 'button_dismissal_leaves_site',
        source: 'rule',
        severity: 'critical',
        weight: opensNewWindow ? 84 : 78,
        summary: `${noun} says "${cleanLabel.slice(0, 48)}" but actually takes you off-site to ${targetReg}`,
        detail: `Deceptive bait controls disguise external redirects or pop-ups as Cancel, Close, or Back buttons.`,
      });
    }
  }

  // 2. "View PDF" / "Play Video" / "Verify Human" actually downloading an executable
  if (VIEWER_OR_HUMAN_LABEL_REGEX.test(cleanLabel) && matchedExec) {
    signals.push({
      id: 'button_viewer_downloads_exec',
      source: 'rule',
      severity: 'critical',
      weight: 88,
      summary: `${noun} claims "${cleanLabel.slice(0, 48)}" but actually downloads an installable program (${matchedExec})`,
      detail: `Viewing a document, playing a video, or passing a human check should never download "${matchedExec}".`,
    });
  }

  // 3. Brand-named button/link going to a non-official domain (e.g. "Sign in with PayPal" -> evil.xyz)
  const claimedBrands = detectBrandsInText(cleanLabel);
  for (const brand of claimedBrands) {
    if (targetInfo.hostname && isOfficialBrandHost(targetInfo.hostname, brand)) continue;
    // Allow internal same-site informational articles (e.g. a blog link "Read about Apple" staying on the same site)
    // unless the button explicitly promises login, account, support, tracking, billing, or download.
    const actionImpliesBrandService =
      /\b(sign\s*in|log\s*in|login|continue\s+(with|to)|verify|account|billing|pay\s+with|restore|unlock|track|support|update|download|claim|confirm)\b/i.test(
        cleanLabel,
      );
    const wordCount = cleanLabel.split(/\s+/).filter(Boolean).length;
    const isShortBrandControl = noun === 'Button' || wordCount <= 3;
    if (actionImpliesBrandService || (leavesSite && isShortBrandControl)) {
      signals.push({
        id: `button_brand_destination_mismatch_${brand.id}`,
        source: 'rule',
        severity: 'critical',
        weight: 82,
        summary: `${noun} says "${cleanLabel.slice(0, 48)}" (${brand.displayName}) but actually opens ${targetReg || targetInfo.hostname}`,
        detail: `Official ${brand.displayName} actions go to ${brand.officialDomains[0]}, not ${targetReg || targetInfo.hostname}.`,
      });
      break;
    }
  }

  return signals;
}

export function analyzeButton(
  pageUrl: string,
  button: ActionButtonSample,
): DetectionSignal[] {
  const signals: DetectionSignal[] = [];

  if (button.inlineHandlerCode) {
    signals.push(
      ...analyzeCodeSnippet(
        button.inlineHandlerCode,
        pageUrl,
        `button "${button.label.slice(0, 40) || button.id}"`,
      ),
    );
  }

  const effectiveTarget =
    button.targetUrl ?? extractTargetUrlFromHandler(button.inlineHandlerCode, pageUrl);

  if (effectiveTarget) {
    const { parsedInfo, signals: urlSignals } = analyzeUrl(effectiveTarget);
    signals.push(...urlSignals);
    signals.push(
      ...analyzeLabelDestinationMismatch(
        button.label,
        effectiveTarget,
        pageUrl,
        button.opensNewWindow,
        'Button',
      ),
    );

    // Executable download from a button (including double-extension traps like invoice.pdf.exe)
    if (parsedInfo.parsed) {
      const pathLower = parsedInfo.parsed.pathname.toLowerCase();
      const matchedExec = DANGEROUS_EXEC_EXTENSIONS.find((ext) => pathLower.endsWith(ext));
      if (matchedExec) {
        const beforeExec = pathLower.slice(0, pathLower.length - matchedExec.length);
        const hasDecoyDoc = ['.pdf', '.doc', '.docx', '.xls', '.xlsx', '.jpg', '.png', '.zip'].some(
          (ext) => beforeExec.endsWith(ext),
        );
        if (hasDecoyDoc) {
          signals.push({
            id: 'button_double_extension_executable',
            source: 'rule',
            severity: 'critical',
            weight: 88,
            summary: `Button hides a program (${matchedExec}) behind a document filename`,
            detail: `Clicking downloads "${parsedInfo.parsed.pathname}" from ${parsedInfo.registrableDomain || parsedInfo.hostname}.`,
          });
        } else if (button.insideAdContainer || !isAnyOfficialBrandHost(parsedInfo.hostname)) {
          signals.push({
            id: 'button_untrusted_executable',
            source: 'rule',
            severity: button.insideAdContainer ? 'critical' : 'high',
            weight: button.insideAdContainer ? 76 : 56,
            summary: `Button downloads an installable program (${matchedExec}) from ${parsedInfo.registrableDomain || parsedInfo.hostname}`,
            detail: `Confirm you expected a program download before clicking.`,
          });
        }
      }
    }
  }

  // Deduplicate by signal ID keeping highest weight
  const byId = new Map<string, DetectionSignal>();
  for (const sig of signals) {
    const prev = byId.get(sig.id);
    if (!prev || sig.weight > prev.weight) {
      byId.set(sig.id, sig);
    }
  }
  return Array.from(byId.values());
}

export function analyzePageCode(
  pageUrl: string,
  code: CodeInspectionInput,
): DetectionSignal[] {
  const byId = new Map<string, DetectionSignal>();
  const addSignal = (sig: DetectionSignal) => {
    const prev = byId.get(sig.id);
    if (!prev || sig.weight > prev.weight) {
      byId.set(sig.id, sig);
    }
  };

  const pageInfo = safeParseUrl(pageUrl);
  const officialBrand = pageInfo.hostname ? isAnyOfficialBrandHost(pageInfo.hostname) : null;

  // 1. Inspect inline <script> blocks
  for (const script of code.inlineScriptExcerpts) {
    for (const sig of analyzeCodeSnippet(script, pageUrl, 'inline <script>')) {
      addSignal(sig);
    }
  }

  // 2. Inspect inline on* event handler attributes (onclick, onload, onsubmit, etc.)
  for (const handler of code.inlineEventHandlers) {
    const sourceLabel = `<${handler.tag.toLowerCase()} ${handler.event}>`;
    for (const sig of analyzeCodeSnippet(handler.code, pageUrl, sourceLabel)) {
      addSignal(sig);
    }
  }

  // 3. Hidden autofill password / card / SSN inputs (steals browser autofill silently)
  if (code.hiddenSensitiveInputsCount > 0 && !officialBrand) {
    addSignal({
      id: 'hidden_sensitive_autofill_trap',
      source: 'rule',
      severity: 'critical',
      weight: 82,
      summary: `Page hides ${code.hiddenSensitiveInputsCount} invisible password or payment input${code.hiddenSensitiveInputsCount === 1 ? '' : 's'}`,
      detail: 'Scam pages hide off-screen or transparent login/card inputs so your browser autofill leaks credentials silently.',
    });
  }

  // 4. Invisible full-viewport clickjacking trap overlay
  if (code.invisibleClickOverlayCount > 0 && !officialBrand) {
    addSignal({
      id: 'invisible_clickjack_overlay',
      source: 'rule',
      severity: 'high',
      weight: 74,
      summary: 'Page places an invisible clickable layer over the screen to hijack clicks',
      detail: 'Found a transparent full-screen overlay that intercepts normal mouse clicks.',
    });
  }

  // 5. Hidden cross-origin iframes: normal sites use hidden analytics/consent/ad-verification iframes
  // constantly, so only flag hidden iframes whose destination URL itself is suspicious or dangerous.
  for (const iframeUrl of code.hiddenIframeUrls) {
    const info = safeParseUrl(iframeUrl);
    if (info.isDangerousProtocol) {
      addSignal({
        id: 'hidden_iframe_dangerous_scheme',
        source: 'rule',
        severity: 'critical',
        weight: 76,
        summary: 'Page embeds a hidden frame running raw script/HTML code',
        detail: `Hidden iframe uses "${info.protocol}".`,
      });
      break;
    }
    if (
      info.parsed &&
      !info.isLoopback &&
      info.registrableDomain &&
      info.registrableDomain !== pageInfo.registrableDomain &&
      !TRUSTED_INFRA_IFRAME_DOMAINS.has(info.registrableDomain) &&
      !isHighTrustWebHost(info.hostname)
    ) {
      const iframeCheck = analyzeUrl(iframeUrl, pageInfo.registrableDomain);
      const hasSuspiciousTarget = iframeCheck.signals.some((s) => s.weight >= 18);
      if (hasSuspiciousTarget) {
        addSignal({
          id: 'hidden_untrusted_iframe',
          source: 'rule',
          severity: 'high',
          weight: 68,
          summary: `Page hides an invisible frame loading suspicious external site "${info.registrableDomain}"`,
          detail: `Hidden cross-origin iframe points to a suspicious domain (${iframeCheck.signals[0]?.summary ?? info.registrableDomain}).`,
        });
        break;
      }
    }
  }

  // 6. <meta http-equiv="refresh"> auto-forwarding to an untrusted external site
  for (const refreshUrl of code.metaRefreshUrls) {
    const { parsedInfo, signals: urlSignals } = analyzeUrl(refreshUrl, pageInfo.registrableDomain);
    if (
      parsedInfo.parsed &&
      !parsedInfo.isLoopback &&
      parsedInfo.registrableDomain &&
      parsedInfo.registrableDomain !== pageInfo.registrableDomain &&
      !isHighTrustWebHost(parsedInfo.hostname)
    ) {
      addSignal({
        id: 'meta_refresh_external_redirect',
        source: 'rule',
        severity: 'high',
        weight: urlSignals.length > 0 ? 74 : 56,
        summary: `Page code silently auto-redirects you to ${parsedInfo.registrableDomain}`,
        detail: `Found a hidden <meta http-equiv="refresh"> forwarding away from ${pageInfo.registrableDomain || pageInfo.hostname}.`,
      });
      for (const sig of urlSignals) addSignal(sig);
      break;
    }
  }

  // 7. Suspicious external <script src> hosts (raw IP, data: script on untrusted host, or lookalike brand domains).
  // Legitimate SPAs/frameworks (Reddit, Webpack, etc.) commonly create same-origin blob:https:// worker/chunk URLs.
  const pageIsHighTrust = isHighTrustWebHost(pageInfo.hostname);
  for (const scriptUrl of code.externalScriptUrls) {
    const trimmed = scriptUrl.trim();
    if (/^data:/i.test(trimmed)) {
      if (!pageIsHighTrust) {
        addSignal({
          id: 'external_script_data_blob',
          source: 'rule',
          severity: 'high',
          weight: 66,
          summary: 'Page loads executable script from a hidden inline data URL',
          detail: `Found <script src="${trimmed.slice(0, 60)}..."> attempting to conceal script code.`,
        });
      }
      continue;
    }
    if (/^blob:/i.test(trimmed)) {
      continue;
    }
    const { parsedInfo, signals: urlSignals } = analyzeUrl(trimmed, pageInfo.registrableDomain);
    if (isHighTrustWebHost(parsedInfo.hostname)) {
      continue;
    }
    if (parsedInfo.isRawIp && !parsedInfo.isLoopback) {
      addSignal({
        id: 'external_script_raw_ip',
        source: 'rule',
        severity: 'critical',
        weight: 76,
        summary: `Page loads code from a raw numeric server address (${parsedInfo.hostname})`,
        detail: `Legitimate websites do not load JavaScript from raw IP servers.`,
      });
    } else if (!pageIsHighTrust && urlSignals.some((s) => s.severity === 'critical')) {
      const worst = urlSignals.sort((a, b) => b.weight - a.weight)[0]!;
      addSignal({
        ...worst,
        id: `script_host_${worst.id}`,
        summary: `External script loaded from suspicious host: ${worst.summary}`,
      });
    }
  }

  // 8. Deceptive non-ad buttons on the page itself
  // (Buttons inside ad containers are individually blocked per-item so normal sites stay usable.)
  let deceptiveNonAdButtons = 0;
  for (const btn of code.buttons) {
    if (btn.insideAdContainer) continue;
    const btnSignals = analyzeButton(pageUrl, btn);
    if (btnSignals.length === 0) continue;
    const hasCriticalCodeInButton = btnSignals.some(
      (s) =>
        s.id === 'code_clickfix_clipboard_shell' ||
        s.id === 'code_telegram_discord_exfil' ||
        s.id === 'code_obfuscated_eval' ||
        s.id === 'code_crypto_wallet_drainer',
    );
    if (hasCriticalCodeInButton) {
      for (const sig of btnSignals) addSignal(sig);
    } else if (btnSignals.some((s) => s.severity === 'critical')) {
      deceptiveNonAdButtons += 1;
      if (deceptiveNonAdButtons >= 3) {
        // When a page stacks 3+ deceptive non-ad controls, escalate at the full-tab level;
        // 1-2 bad buttons on an otherwise normal article are blocked individually per button.
        for (const sig of btnSignals) addSignal(sig);
      }
    }
  }

  // Guard: ignore harmless official-brand signals if any leaked
  if (officialBrand) {
    for (const [id, sig] of byId.entries()) {
      if (sig.severity !== 'critical') {
        byId.delete(id);
      }
    }
  }

  return Array.from(byId.values());
}

export function extractRegistrableForTest(hostname: string): string {
  return extractRegistrableDomain(hostname);
}
