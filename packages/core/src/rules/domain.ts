import type { DetectionSignal } from '@scam-shield/protocol';
import {
  PROTECTED_BRANDS,
  isAnyOfficialBrandHost,
  isHighTrustWebHost,
  isOfficialBrandHost,
} from './brands.js';

const TWO_PART_SUFFIXES = new Set([
  'co.uk',
  'org.uk',
  'gov.uk',
  'ac.uk',
  'com.au',
  'net.au',
  'org.au',
  'gov.au',
  'co.nz',
  'co.jp',
  'ne.jp',
  'or.jp',
  'com.br',
  'com.mx',
  'co.in',
  'com.sg',
  'com.hk',
  'co.za',
  'co.kr',
  'com.pt',
  'com.gr',
  'com.ss',
  'com.tr',
  'com.tw',
  'com.ar',
  'com.co',
  'com.ua',
  'com.vn',
  'com.my',
  'com.ph',
  'co.id',
  'co.th',
]);

/**
 * Multi-tenant free static/serverless hosting suffixes heavily abused for
 * throwaway phishing campaigns. Legitimate developer apps also live here, so
 * hosting on one of these is NOT blocked by itself — it becomes a strong
 * signal when paired with gibberish/random subdomains, unencrypted http://,
 * brand spoofing, pre-filled victim emails, or credential forms.
 */
export const ABUSED_FREE_HOST_SUFFIXES = new Set([
  'pages.dev',
  'workers.dev',
  'r2.dev',
  'vercel.app',
  'netlify.app',
  'gitbook.io',
  'blogspot.com',
  'weebly.com',
  'godaddysites.com',
  'wixsite.com',
  'craftum.io',
  'wasmer.app',
  'framer.app',
  'framer.website',
  'web.app',
  'firebaseapp.com',
  '000webhostapp.com',
  'webflow.io',
  'carrd.co',
  'glitch.me',
  'replit.app',
  'trycloudflare.com',
  'ngrok-free.app',
  'azurewebsites.net',
  'github.io',
  'sites.google.com',
  'amazonaws.com',
  'square.site',
  'webnode.page',
  'myshopify.com',
]);

const HIGH_ABUSE_TLDS = new Set([
  'xyz',
  'top',
  'click',
  'loan',
  'zip',
  'mov',
  'gq',
  'tk',
  'ml',
  'cf',
  'ga',
  'buzz',
  'work',
  'support',
  'cam',
  'icu',
  'rest',
  'cfd',
  'sbs',
  'quest',
  'pw',
  'monster',
  'beauty',
  'help',
  'bz',
  'beer',
  'ink',
  'club',
  'world',
  'bet',
  'cc',
]);

const URL_SHORTENERS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'rb.gy',
  'cutt.ly',
  'is.gd',
  'rebrand.ly',
  'ow.ly',
  'shorturl.at',
  'tiny.cc',
  'buff.ly',
  'bl.ink',
  'soo.gd',
  's.id',
]);

const SOCIAL_SHARE_ENDPOINTS: readonly { domain: string; pathPrefix: string }[] = [
  { domain: 'facebook.com', pathPrefix: '/sharer' },
  { domain: 'linkedin.com', pathPrefix: '/sharearticle' },
  { domain: 'linkedin.com', pathPrefix: '/sharing' },
  { domain: 'twitter.com', pathPrefix: '/intent/' },
  { domain: 'x.com', pathPrefix: '/intent/' },
  { domain: 'reddit.com', pathPrefix: '/submit' },
  { domain: 'pinterest.com', pathPrefix: '/pin/create' },
];

const AUTH_LURE_TOKENS = [
  'login',
  'logon',
  'loigen',
  'logiin',
  'signin',
  'sign-in',
  'verify',
  'secure',
  'security',
  'account',
  'update',
  'billing',
  'pay',
  'payment',
  'support',
  'recover',
  'recovery',
  'unlock',
  'confirm',
  'auth',
  'oauth',
  'oauthe',
  'wallet',
  'restore',
  'suspend',
  'alert',
  'claim',
  'refund',
  'parcel',
  'customs',
  'redelivery',
  'invoice',
  'webscr',
  'cobrand',
  'clientes',
  'trk',
  'track',
  'kyc',
  'airdrop',
];

const REDIRECT_PARAM_NAMES = new Set([
  'url',
  'u',
  'redirect',
  'redirect_uri',
  'redirect_url',
  'next',
  'target',
  'dest',
  'destination',
  'goto',
  'return',
  'return_to',
  'r',
  'continue',
  'link',
]);

const HOMOGLYPH_MAP: Record<string, string> = {
  '\u0430': 'a',
  '\u0435': 'e',
  '\u043e': 'o',
  '\u0440': 'p',
  '\u0441': 'c',
  '\u0443': 'y',
  '\u0445': 'x',
  '\u0456': 'i',
  '\u0455': 's',
  '\u0458': 'j',
  '\u03b1': 'a',
  '\u03bf': 'o',
  '\u03c1': 'p',
  '\u03b5': 'e',
  '\u03b9': 'i',
  '\u0131': 'i',
};

const TYPOSQUAT_ALLOWLIST_WORDS = new Set([
  'chase',
  'chased',
  'chases',
  'phase',
  'share',
  'shape',
  'apples',
  'apply',
  'ample',
  'stripe',
  'stripes',
  'strip',
  'strife',
  'steam',
  'stream',
  'steams',
  'adobes',
  'prime',
  'amazonia',
  'metabolic',
  'shopper',
  'shopped',
  'shops',
]);

const SUSPICIOUS_JS_URL_REGEX =
  /\b(eval|Function|atob|unescape|fromCharCode|document\.cookie|fetch|XMLHttpRequest|sendBeacon|location|window\.open|clipboard|powershell|http:\/\/|https:\/\/)\b/i;

const EMAIL_IN_URL_REGEX = /[a-z0-9._%+-]{2,}@[a-z0-9.-]{3,}\.[a-z]{2,}/i;

export interface ParsedUrlResult {
  parsed: URL | null;
  protocol: string;
  hostname: string;
  registrableDomain: string;
  isLoopback: boolean;
  isRawIp: boolean;
  isDangerousProtocol: boolean;
  isBenignJavascriptPlaceholder: boolean;
}

export function isLoopbackHost(hostname: string): boolean {
  const h = hostname.toLowerCase();
  return (
    h === 'localhost' ||
    h === '127.0.0.1' ||
    h === '::1' ||
    h === '[::1]' ||
    h.startsWith('127.') ||
    h.endsWith('.localhost')
  );
}

export function isIpAddressHost(hostname: string): boolean {
  const h = hostname.replace(/^\[|\]$/g, '');
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) {
    return h.split('.').every((part) => Number(part) <= 255);
  }
  if (/^[0-9a-f:]+$/i.test(h) && h.includes(':')) {
    return true;
  }
  if (/^0x[0-9a-f]+$/i.test(h) || /^\d{8,10}$/.test(h)) {
    return true;
  }
  return false;
}

export function extractRegistrableDomain(hostname: string): string {
  const clean = hostname.toLowerCase().replace(/\.$/, '');
  if (!clean || isIpAddressHost(clean) || !clean.includes('.')) {
    return clean;
  }
  const parts = clean.split('.');
  if (parts.length <= 2) return clean;
  const lastTwo = parts.slice(-2).join('.');
  if (TWO_PART_SUFFIXES.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return lastTwo;
}

export function findAbusedFreeHostSuffix(hostname: string): string | null {
  const clean = hostname.toLowerCase().replace(/\.$/, '');
  for (const suffix of ABUSED_FREE_HOST_SUFFIXES) {
    if (clean.endsWith(`.${suffix}`)) {
      return suffix;
    }
  }
  return null;
}

const RARE_UNENGLISH_BIGRAMS =
  /(?:vz|zv|zm|mz|kv|vk|vl|lv|mk|km|zl|lz|mv|vm|bx|xb|xz|zx|qz|zq|jq|qj|vj|jv|kx|xk|vq|qv|zf|fz|zk|kz|zr|rz|zp|pz|zb|bz|zd|dz|zg|gz|zh|hz|zw|wz|kj|jk|fv|vf|gv|vg|bv|vb|pv|vp|wv|vw|mx|xm|px|xp|fx|xf|gx|xg|dx|xd|cx|xc|lx|xl|qx|xq|qk|kq|ql|lq|qm|mq|qn|nq|qp|pq|qr|rq|qs|sq|qt|tq|qw|wq|qy|yq|jy|yj|jf|jg|jh|jl|jm|jn|jp|jr|jt|jw|jx|jz|vn|vr|vs|vt|qe|qi|qo|yl|yv|yw|yx|yz|fk|gk|pk|bk|dk|ckq|wwp|ctz|hhn|ln-)/;

const DEV_SAFE_SUFFIX_TOKENS = new Set([
  'nextjs',
  'reactjs',
  'vuejs',
  'nuxtjs',
  'nestjs',
  'nodejs',
  'expressjs',
  'sveltekit',
  'typescript',
  'javascript',
  'graphql',
  'postgres',
  'tailwindcss',
  'storybook',
  'wordpress',
  'dashboard',
  'portfolio',
  'docs',
  'blog',
  'demo',
  'staging',
  'preview',
]);

/**
 * Scores how random / machine-generated (DGA-like) a subdomain slug looks.
 * Legitimate slugs like "my-portfolio", "nextjs-blog-demo", "calm-coffee-shop" score 0..15.
 * Bulk phishing slugs like "iz7lz-mi3-2an3-nfcbq-12-10-2026-aa",
 * "kavzari-dazmuko-zermelo-cu", "yurbex-biz-skomvane-flintaro", "site-sq34arzh8" score 50..100.
 */
export function scoreSubdomainRandomness(subdomain: string): number {
  const clean = subdomain.toLowerCase().replace(/^www\./, '').replace(/\.$/, '');
  if (!clean || clean.length < 6) return 0;

  let points = 0;

  // Date stamp baked into throwaway phishing campaign subdomain (e.g. -09122026-aa, -12-10-2026)
  if (/(?:^|[-.])(?:0?[1-9]|[12]\d|3[01])[-]?(?:0?[1-9]|1[0-2])[-]?202\d(?:[-.]|$)/.test(clean)) {
    points += 42;
  }

  // Pure hex prefix label (e.g. "f74aa9e8.gdrivebcfd" or "142cee2")
  const dotParts = clean.split('.');
  if (
    dotParts.some(
      (p) => p.length >= 7 && /^[0-9a-f]+$/.test(p) && /[0-9]/.test(p) && /[a-f]/.test(p),
    )
  ) {
    points += 34;
  }

  // Analyze hyphen/dot tokens
  const tokens = clean.split(/[-.]+/).filter((t) => t.length >= 2);
  let gibberishTokens = 0;
  let syntheticDgaWords = 0;
  let mixedAlphaDigitTokens = 0;
  let trailingRandomCodeTokens = 0;

  for (const tok of tokens) {
    if (DEV_SAFE_SUFFIX_TOKENS.has(tok)) continue;
    const hasLetter = /[a-z]/.test(tok);
    const hasDigit = /\d/.test(tok);

    if (hasLetter && hasDigit) {
      let transitions = 0;
      for (let i = 1; i < tok.length; i += 1) {
        const prevD = /\d/.test(tok[i - 1]!);
        const curD = /\d/.test(tok[i]!);
        if (prevD !== curD) transitions += 1;
      }
      if (
        transitions >= 2 ||
        (tok.length >= 5 &&
          transitions >= 1 &&
          !/^(v|web|app|dev|api|stage|prod|test|site)\d{1,3}$/.test(tok))
      ) {
        mixedAlphaDigitTokens += 1;
      }
    }

    // Random hex/numeric deploy suffix (e.g. Netlify "-270340" or Workers "-28ae", "s3421", "f2413")
    if (/^[0-9a-f]{4,8}$/.test(tok) && hasDigit) {
      trailingRandomCodeTokens += 1;
    } else if (/^\d{5,}$/.test(tok)) {
      trailingRandomCodeTokens += 1;
    }

    const lettersOnly = tok.replace(/[^a-z]/g, '');
    if (lettersOnly.length >= 4) {
      const vowels = (lettersOnly.match(/[aeiouy]/g) ?? []).length;
      const vowelRatio = vowels / lettersOnly.length;
      // Strip common natural English/dev consonant digraphs before checking long consonant runs
      const reduced = lettersOnly.replace(/(?:ch|sh|th|ph|gh|ck|ng|st|nd|nt|rt|rd|js|ts)/g, 't');
      const hasConsonantRun5 = /[bcdfghjklmnpqrstvwxz]{5,}/.test(lettersOnly);
      const hasConsonantRun4Reduced = /[bcdfghjklmnpqrstvwxz]{4,}/.test(reduced);
      const hasRareLetters =
        (lettersOnly.match(/[qxzjvk]/g) ?? []).length >= 2 && lettersOnly.length <= 12;
      const hasUnenglishBigram = RARE_UNENGLISH_BIGRAMS.test(lettersOnly);

      if (vowelRatio < 0.16 || hasConsonantRun5 || hasConsonantRun4Reduced) {
        gibberishTokens += 1;
      } else if (hasUnenglishBigram || hasRareLetters) {
        syntheticDgaWords += 1;
      }
    }
  }

  if (mixedAlphaDigitTokens >= 2) points += 42;
  else if (mixedAlphaDigitTokens === 1) points += 26;

  if (gibberishTokens >= 2) points += 46;
  else if (gibberishTokens === 1) points += 26;

  if (syntheticDgaWords >= 2) points += 54;
  else if (syntheticDgaWords === 1 && (tokens.length >= 3 || tokens.length === 1)) points += 34;

  if (trailingRandomCodeTokens >= 1 && tokens.length >= 2) points += 24;
  if (tokens.length >= 4 && clean.length >= 24 && (gibberishTokens >= 1 || syntheticDgaWords >= 1 || mixedAlphaDigitTokens >= 1)) {
    points += 20;
  }
  if (clean.length >= 36 && (mixedAlphaDigitTokens >= 1 || gibberishTokens >= 1 || syntheticDgaWords >= 1)) {
    points += 20;
  }

  return Math.min(100, points);
}

export function safeParseUrl(rawUrl: string): ParsedUrlResult {
  const trimmed = rawUrl.trim();
  const lower = trimmed.toLowerCase();

  if (lower.startsWith('javascript:')) {
    const body = trimmed.slice('javascript:'.length).trim();
    const isHarmlessPlaceholder =
      body === '' ||
      body === ';' ||
      /^void\s*\(\s*0?\s*\)\s*;?$/i.test(body) ||
      /^return\s+false\s*;?$/i.test(body) ||
      (/^[a-z_$][a-z0-9_$.]{0,40}\s*\([^)]{0,60}\)\s*;?$/i.test(body) &&
        !SUSPICIOUS_JS_URL_REGEX.test(body));

    return {
      parsed: null,
      protocol: 'javascript:',
      hostname: '',
      registrableDomain: '',
      isLoopback: false,
      isRawIp: false,
      isDangerousProtocol: !isHarmlessPlaceholder,
      isBenignJavascriptPlaceholder: isHarmlessPlaceholder,
    };
  }

  if (
    lower.startsWith('vbscript:') ||
    lower.startsWith('data:text/html') ||
    lower.startsWith('data:application/')
  ) {
    const proto = lower.split(':')[0] ?? 'unknown';
    return {
      parsed: null,
      protocol: `${proto}:`,
      hostname: '',
      registrableDomain: '',
      isLoopback: false,
      isRawIp: false,
      isDangerousProtocol: true,
      isBenignJavascriptPlaceholder: false,
    };
  }

  try {
    const parsed = new URL(trimmed);
    const hostname = parsed.hostname.toLowerCase().replace(/\.$/, '');
    return {
      parsed,
      protocol: parsed.protocol.toLowerCase(),
      hostname,
      registrableDomain: extractRegistrableDomain(hostname),
      isLoopback: isLoopbackHost(hostname),
      isRawIp: isIpAddressHost(hostname),
      isDangerousProtocol: false,
      isBenignJavascriptPlaceholder: false,
    };
  } catch {
    return {
      parsed: null,
      protocol: '',
      hostname: '',
      registrableDomain: '',
      isLoopback: false,
      isRawIp: false,
      isDangerousProtocol: false,
      isBenignJavascriptPlaceholder: false,
    };
  }
}

export function normalizeConfusables(input: string): string {
  let out = '';
  for (const ch of input.toLowerCase()) {
    out += HOMOGLYPH_MAP[ch] ?? ch;
  }
  return out
    .replaceAll('0', 'o')
    .replaceAll('1', 'l')
    .replaceAll('3', 'e')
    .replaceAll('5', 's')
    .replaceAll('4', 'a')
    .replaceAll('7', 't')
    .replaceAll('rn', 'm')
    .replaceAll('vv', 'w');
}

function normalizeConfusablesWithI(input: string): string {
  return normalizeConfusables(input).replaceAll('l', 'i');
}

export function levenshtein(a: string, b: string): number {
  if (a === b) return 0;
  if (a.length === 0) return b.length;
  if (b.length === 0) return a.length;

  const prev = new Array<number>(b.length + 1);
  const curr = new Array<number>(b.length + 1);
  for (let j = 0; j <= b.length; j += 1) prev[j] = j;

  for (let i = 1; i <= a.length; i += 1) {
    curr[0] = i;
    for (let j = 1; j <= b.length; j += 1) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      const del = (prev[j] ?? 0) + 1;
      const ins = (curr[j - 1] ?? 0) + 1;
      const sub = (prev[j - 1] ?? 0) + cost;
      curr[j] = Math.min(del, ins, sub);
    }
    for (let j = 0; j <= b.length; j += 1) prev[j] = curr[j] ?? 0;
  }
  return prev[b.length] ?? 0;
}

function isSocialShareUrl(registrableDomain: string, pathname: string): boolean {
  const pathLower = pathname.toLowerCase();
  return SOCIAL_SHARE_ENDPOINTS.some(
    (ep) => registrableDomain === ep.domain && pathLower.startsWith(ep.pathPrefix),
  );
}

export function analyzeUrl(
  rawUrl: string,
  contextPageRegistrableDomain?: string,
): {
  parsedInfo: ParsedUrlResult;
  signals: DetectionSignal[];
} {
  const signals: DetectionSignal[] = [];
  const parsedInfo = safeParseUrl(rawUrl);

  if (parsedInfo.isDangerousProtocol) {
    signals.push({
      id: 'dangerous_url_protocol',
      source: 'rule',
      severity: 'critical',
      weight: 70,
      summary: 'Runs hidden script or embedded webpage instead of a normal link',
      detail: `Uses dangerous link scheme "${parsedInfo.protocol}" instead of https://.`,
    });
    return { parsedInfo, signals };
  }

  const parsed = parsedInfo.parsed;
  if (!parsed) {
    return { parsedInfo, signals };
  }

  if (
    parsedInfo.protocol === 'chrome:' ||
    parsedInfo.protocol === 'chrome-extension:' ||
    parsedInfo.protocol === 'edge:' ||
    parsedInfo.protocol === 'about:' ||
    parsedInfo.protocol === 'file:'
  ) {
    return { parsedInfo, signals };
  }

  const { hostname, registrableDomain, isLoopback, isRawIp } = parsedInfo;
  const officialBrand = isAnyOfficialBrandHost(hostname);
  const highTrust = isHighTrustWebHost(hostname);
  const freeHostSuffix = findAbusedFreeHostSuffix(hostname);

  // Userinfo '@' deception: https://paypal.com@evil.xyz/
  if (parsed.username || parsed.password) {
    signals.push({
      id: 'url_userinfo_at_trick',
      source: 'rule',
      severity: 'critical',
      weight: 68,
      summary: 'Website address uses an "@" trick to hide the real site',
      detail: `Displays "${parsed.username}@" before the actual server "${hostname}".`,
    });
  }

  // Raw public IP address
  if (isRawIp && !isLoopback) {
    signals.push({
      id: 'raw_ip_url',
      source: 'rule',
      severity: 'high',
      weight: 54,
      summary: 'Uses a raw numeric address instead of a real website name',
      detail: `Legitimate banks, shops, and services do not ask users to visit "${hostname}".`,
    });
  }

  // Punycode / IDN homoglyph attack
  const labels = hostname.split('.');
  if (labels.some((label) => label.startsWith('xn--'))) {
    signals.push({
      id: 'punycode_idn_domain',
      source: 'rule',
      severity: 'high',
      weight: 46,
      summary: 'Website address uses hidden international lookalike characters',
      detail: `Domain "${hostname}" contains Punycode ("xn--"), often used to mimic trusted letters.`,
    });
  }

  // Non-ASCII mixed-script characters inside raw URL host
  const rawHostMatch = rawUrl.match(/^[a-z]+:\/\/([^/?#]+)/i);
  const rawHost = rawHostMatch?.[1] ?? '';
  if (/[^\x00-\x7F]/.test(rawHost) && /[a-z]/i.test(rawHost)) {
    signals.push({
      id: 'mixed_script_homoglyph',
      source: 'rule',
      severity: 'critical',
      weight: 68,
      summary: 'Website address mixes alphabets to impersonate another site',
      detail: `The host "${rawHost}" combines Latin letters with lookalike characters from another alphabet.`,
    });
  }

  // High-abuse top-level domain
  const tld = labels[labels.length - 1] ?? '';
  const hasHighAbuseTld = HIGH_ABUSE_TLDS.has(tld);
  if (hasHighAbuseTld && !officialBrand && !highTrust) {
    signals.push({
      id: 'high_abuse_tld',
      source: 'rule',
      severity: 'low',
      weight: 18,
      summary: `Uses a ".${tld}" ending commonly linked with throwaway scam sites`,
      detail: `The domain "${registrableDomain}" ends in ".${tld}".`,
    });
  }

  // URL shortener
  if (URL_SHORTENERS.has(registrableDomain)) {
    signals.push({
      id: 'url_shortener',
      source: 'rule',
      severity: 'low',
      weight: 18,
      summary: 'Shortened link hides the true destination website',
      detail: `"${registrableDomain}" forwards to another address that cannot be seen until opened.`,
    });
  }

  // Excessive subdomains
  if (!isRawIp && !officialBrand && !highTrust && !freeHostSuffix && labels.length >= 5) {
    signals.push({
      id: 'excessive_subdomains',
      source: 'rule',
      severity: 'medium',
      weight: 28,
      summary: 'Website address is unusually nested to bury the real domain',
      detail: `The actual domain is "${registrableDomain}", hidden behind ${labels.length - 2} subdomain levels.`,
    });
  }

  // --- Abused free static/serverless hosting checks (pages.dev, workers.dev, vercel.app, netlify.app, blogspot, gitbook, s3...) ---
  if (freeHostSuffix && !isLoopback) {
    const tenantPart = hostname.slice(0, hostname.length - freeHostSuffix.length - 1);
    const randomness = scoreSubdomainRandomness(tenantPart);
    const hasLure = AUTH_LURE_TOKENS.some(
      (tok) => tenantPart.includes(tok) || parsed.pathname.toLowerCase().includes(tok),
    );
    const isPlainHttp = parsedInfo.protocol === 'http:';

    if (randomness >= 50) {
      signals.push({
        id: 'free_host_random_subdomain',
        source: 'rule',
        severity: 'critical',
        weight: isPlainHttp ? 82 : 74,
        summary: `Throwaway random address on free host (${freeHostSuffix})`,
        detail: `Randomly generated subdomain "${tenantPart}" on ${freeHostSuffix} matches active bulk phishing campaigns.`,
      });
    } else if (randomness >= 22) {
      signals.push({
        id: 'free_host_generated_subdomain',
        source: 'rule',
        severity: isPlainHttp || hasLure ? 'high' : 'medium',
        weight: isPlainHttp || hasLure ? 70 : 54,
        summary: `Auto-generated address on free host (${freeHostSuffix})`,
        detail: `Subdomain "${tenantPart}.${freeHostSuffix}" uses random tokens commonly created for temporary scam links.`,
      });
    } else if (isPlainHttp) {
      signals.push({
        id: 'free_host_insecure_http',
        source: 'rule',
        severity: 'high',
        weight: hasLure ? 72 : 66,
        summary: `Uses unencrypted "http://" on free host (${freeHostSuffix})`,
        detail: `${freeHostSuffix} supports HTTPS by default; plain http:// links to it are heavily used by phishing kits.`,
      });
    } else if (hasLure) {
      signals.push({
        id: 'free_host_auth_lure',
        source: 'rule',
        severity: 'high',
        weight: 60,
        summary: `Free hosting address (${freeHostSuffix}) mimics a login or account page`,
        detail: `"${hostname}" combines a free site builder with account/verification wording.`,
      });
    }
  }

  // Pre-filled victim email address embedded in URL query/hash on untrusted/free host
  // (e.g., https://f74aa9e8.gdrivebcfd.pages.dev/?e=victim@company.com or s3...html#user@domain.com)
  const queryAndHash = `${parsed.search}${parsed.hash}`;
  if (!officialBrand && !highTrust && !isLoopback && EMAIL_IN_URL_REGEX.test(queryAndHash)) {
    const weight = freeHostSuffix || hasHighAbuseTld ? 68 : 34;
    signals.push({
      id: 'prefilled_email_in_url',
      source: 'rule',
      severity: weight >= 65 ? 'critical' : 'medium',
      weight,
      summary: 'Link pre-fills an email address directly in the web address',
      detail: 'Phishing links embed your email address in the URL so a fake login form opens pre-filled.',
    });
  }

  // Foreign domain name embedded inside the URL path on a free host or unknown site
  // (e.g., https://agbolumo.pages.dev/acc/membercenter.made-in-china.com/)
  if (!officialBrand && !highTrust && !isLoopback && parsed.pathname.length > 8) {
    const pathDomainMatch = parsed.pathname
      .toLowerCase()
      .match(/\/([a-z0-9-]+(?:\.[a-z0-9-]+)+\.(?:com|net|org|gov|edu|co\.uk|de|fr|es|it|ch|pt|gr|ca|au|jp))(?:\/|$)/);
    const embeddedHost = pathDomainMatch?.[1];
    if (embeddedHost && extractRegistrableDomain(embeddedHost) !== registrableDomain) {
      signals.push({
        id: 'foreign_domain_in_path',
        source: 'rule',
        severity: 'high',
        weight: freeHostSuffix || hasHighAbuseTld ? 72 : 52,
        summary: `Web address embeds another site's name ("${embeddedHost}") inside its path`,
        detail: `Phishing pages mirror a target website's address inside the path of an unrelated host (${registrableDomain}).`,
      });
    }
  }

  // Random/hex subdomain or `.php` phishing kit path on non-trusted domains
  if (!isRawIp && !isLoopback && !officialBrand && !highTrust && !freeHostSuffix) {
    const subOnly = hostname.slice(0, Math.max(0, hostname.length - registrableDomain.length)).replace(/\.$/, '');
    const subRandom = scoreSubdomainRandomness(subOnly);
    const hasPhpPath = /\.php(?:$|\/|\?)/i.test(parsed.pathname);
    if (subRandom >= 30 && (hasPhpPath || parsedInfo.protocol === 'http:' || hasHighAbuseTld)) {
      signals.push({
        id: 'random_subdomain_kit',
        source: 'rule',
        severity: 'high',
        weight: 66,
        summary: `Random subdomain "${subOnly}" on unverified site (${registrableDomain})`,
        detail: 'Combines a machine-generated subdomain with a script/unencrypted path typical of phishing kits.',
      });
    } else if (parsedInfo.protocol === 'http:' && hasPhpPath) {
      signals.push({
        id: 'insecure_http_php_path',
        source: 'rule',
        severity: 'medium',
        weight: 44,
        summary: `Unencrypted "http://" PHP endpoint on ${registrableDomain}`,
        detail: `Plain HTTP PHP URLs (${parsed.pathname.slice(0, 60)}) are frequently compromised or fake billing forms.`,
      });
    }
  }

  // Brand impersonation in domain / subdomain / typosquatting
  if (!isRawIp && !isLoopback) {
    const regLabel = registrableDomain.split('.')[0] ?? '';
    const hostLower = hostname.toLowerCase();
    const subdomainPart = hostname.slice(0, Math.max(0, hostname.length - registrableDomain.length));
    const subdomainLabels = subdomainPart
      .replace(/\.$/, '')
      .split('.')
      .filter(Boolean);
    const fullTokens = hostLower
      .split(/[.-]+/)
      .filter((t) => t.length >= 3);
    const hasAuthLureInUrl = AUTH_LURE_TOKENS.some(
      (tok) => hostLower.includes(tok) || parsed.pathname.toLowerCase().includes(tok),
    );

    let brandDomainFlagged = false;
    for (const brand of PROTECTED_BRANDS) {
      if (isOfficialBrandHost(hostname, brand)) continue;
      // Never flag high-trust web infrastructure domains (e.g. qualtrics.com, github.com) for short 3-letter brand tokens
      if (highTrust) continue;

      for (const token of brand.domainTokens) {
        // Short 3-letter tokens (irs, dpd, ups) must match an exact label, not an arbitrary substring
        const subdomainMatches =
          token.length <= 3
            ? subdomainLabels.some((lbl) => lbl === token || lbl.startsWith(`${token}-`) || lbl.endsWith(`-${token}`))
            : subdomainPart.includes(token);

        if (subdomainMatches) {
          signals.push({
            id: `brand_in_subdomain_${brand.id}`,
            source: 'rule',
            severity: 'critical',
            weight: 68,
            summary: `Pretends to be ${brand.displayName}, but the real site is ${registrableDomain}`,
            detail: `"${brand.displayName}" appears in the subdomain of "${hostname}", not the real official domain (${brand.officialDomains[0]}).`,
          });
          brandDomainFlagged = true;
          break;
        }

        // Exact brand name embedded inside a different registrable domain (e.g., paypal-verify.xyz, pay-swisspost.com, icicicobrand.anchoredgetechno.com)
        if (token.length >= 4 && regLabel.includes(token) && regLabel !== token) {
          const weight = hasAuthLureInUrl || hasHighAbuseTld || freeHostSuffix ? 72 : 58;
          signals.push({
            id: `brand_combo_domain_${brand.id}`,
            source: 'rule',
            severity: weight >= 65 ? 'critical' : 'high',
            weight,
            summary: `Website name mimics ${brand.displayName} (${registrableDomain})`,
            detail: `Not an official ${brand.displayName} address. Official site: ${brand.officialDomains[0]}.`,
          });
          brandDomainFlagged = true;
          break;
        }

        // Exact brand token on wrong TLD (e.g., roblox.com.pt, roblox.com.gr, paypal.xyz)
        if (token.length >= 4 && regLabel === token) {
          signals.push({
            id: `brand_wrong_tld_${brand.id}`,
            source: 'rule',
            severity: 'critical',
            weight: 76,
            summary: `Uses "${brand.displayName}" name with the wrong ending (${registrableDomain})`,
            detail: `The official ${brand.displayName} site is ${brand.officialDomains[0]}, not ${registrableDomain}.`,
          });
          brandDomainFlagged = true;
          break;
        }

        // Confusable lookalike & typosquat check (paypa1, arnazon, whatssep, bitmrrt, g00gle, rnicrosoft, Cyrillic a)
        if (token.length >= 5) {
          const normToken = normalizeConfusables(token);
          const normTokenI = normalizeConfusablesWithI(token);
          for (const candidate of fullTokens) {
            if (candidate === token) continue;
            if (TYPOSQUAT_ALLOWLIST_WORDS.has(candidate)) continue;
            const normCand = normalizeConfusables(candidate);
            const normCandI = normalizeConfusablesWithI(candidate);
            if (normCand === normToken || normCandI === normTokenI) {
              signals.push({
                id: `brand_confusable_${brand.id}`,
                source: 'rule',
                severity: 'critical',
                weight: 78,
                summary: `Lookalike spelling impersonating ${brand.displayName} ("${candidate}")`,
                detail: `Substitutes similar-looking letters or digits in "${hostname}" to imitate ${brand.officialDomains[0]}.`,
              });
              brandDomainFlagged = true;
              break;
            }
            const maxDist = token.length >= 7 ? 2 : 1;
            const dist = levenshtein(candidate, token);
            const prefixMatch =
              (freeHostSuffix !== null || hasAuthLureInUrl) &&
              token.length >= 6 &&
              candidate.length > token.length + 1 &&
              levenshtein(candidate.slice(0, token.length), token) === 1;
            if (
              prefixMatch ||
              (Math.abs(candidate.length - token.length) <= 1 &&
                token.length >= 6 &&
                dist <= maxDist &&
                (dist === 1 || freeHostSuffix !== null || hasAuthLureInUrl))
            ) {
              signals.push({
                id: `brand_typosquat_${brand.id}`,
                source: 'rule',
                severity: 'high',
                weight: freeHostSuffix || hasAuthLureInUrl ? 72 : 62,
                summary: `Near-miss spelling of ${brand.displayName} ("${candidate}")`,
                detail: `"${hostname}" closely imitates ${brand.displayName} (${brand.officialDomains[0]}).`,
              });
              brandDomainFlagged = true;
              break;
            }
          }
          if (brandDomainFlagged) break;
        }
      }
      if (brandDomainFlagged) break;
    }

    // Multiple security/account lure tokens stuffed into a hyphenated unknown domain
    if (!officialBrand && !highTrust && !brandDomainFlagged) {
      const lureMatches = AUTH_LURE_TOKENS.filter((tok) => regLabel.includes(tok));
      const hyphenCount = (regLabel.match(/-/g) ?? []).length;
      if (lureMatches.length >= 2 && hyphenCount >= 1) {
        signals.push({
          id: 'multi_lure_domain',
          source: 'rule',
          severity: 'medium',
          weight: hasHighAbuseTld ? 48 : 32,
          summary: 'Domain piles up urgency or login words',
          detail: `"${registrableDomain}" combines multiple account/verification terms (${lureMatches.slice(0, 3).join(', ')}).`,
        });
      }
    }
  }

  // Open redirect forwarding to a different external domain
  // Exempt social-share buttons (Facebook/LinkedIn/X share) and links forwarding back to the current page.
  if (!isSocialShareUrl(registrableDomain, parsed.pathname)) {
    for (const [key, value] of parsed.searchParams.entries()) {
      if (!REDIRECT_PARAM_NAMES.has(key.toLowerCase())) continue;
      const trimmedVal = value.trim();
      if (!/^https?:\/\//i.test(trimmedVal)) continue;
      const forwarded = safeParseUrl(trimmedVal);
      if (
        forwarded.parsed &&
        forwarded.registrableDomain &&
        forwarded.registrableDomain !== registrableDomain &&
        forwarded.registrableDomain !== contextPageRegistrableDomain &&
        !forwarded.isLoopback &&
        !isHighTrustWebHost(forwarded.hostname)
      ) {
        signals.push({
          id: 'external_open_redirect',
          source: 'rule',
          severity: 'medium',
          weight: 28,
          summary: `Forwards you away to a different website (${forwarded.registrableDomain})`,
          detail: `Parameter "${key}" redirects from ${registrableDomain} to ${forwarded.registrableDomain}.`,
        });
        break;
      }
    }
  }

  return { parsedInfo, signals };
}
