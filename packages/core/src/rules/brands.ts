export interface ProtectedBrand {
  readonly id: string;
  readonly displayName: string;
  readonly officialDomains: readonly string[];
  readonly domainTokens: readonly string[];
  readonly textPatterns: readonly RegExp[];
  readonly category: 'finance' | 'tech' | 'shipping' | 'government' | 'commerce' | 'crypto' | 'social';
}

export const PROTECTED_BRANDS: readonly ProtectedBrand[] = [
  {
    id: 'paypal',
    displayName: 'PayPal',
    officialDomains: ['paypal.com', 'paypalobjects.com', 'paypal.me'],
    domainTokens: ['paypal'],
    textPatterns: [/\bpaypal\b/i],
    category: 'finance',
  },
  {
    id: 'microsoft',
    displayName: 'Microsoft',
    officialDomains: [
      'microsoft.com',
      'live.com',
      'outlook.com',
      'office.com',
      'microsoftonline.com',
      'msn.com',
      'azure.com',
      'windows.com',
      'sharepoint.com',
      'msftauth.net',
      'msauth.net',
      'msecnd.net',
      'microsoft.net',
      'bing.com',
    ],
    domainTokens: ['microsoft', 'office365', 'outlook', 'onedrive'],
    textPatterns: [/\bmicrosoft\b/i, /\boffice\s*365\b/i, /\bwindows\s+defender\b/i, /\bonedrive\b/i],
    category: 'tech',
  },
  {
    id: 'apple',
    displayName: 'Apple',
    officialDomains: [
      'apple.com',
      'icloud.com',
      'mzstatic.com',
      'me.com',
      'cdn-apple.com',
      'apple-cloudkit.com',
    ],
    domainTokens: ['appleid', 'icloud', 'apple'],
    textPatterns: [/\bapple\s+id\b/i, /\bicloud\b/i, /\bapple\s+support\b/i, /\bapple\s+pay\b/i],
    category: 'tech',
  },
  {
    id: 'google',
    displayName: 'Google',
    officialDomains: [
      'google.com',
      'gmail.com',
      'googleapis.com',
      'gstatic.com',
      'googleusercontent.com',
      'youtube.com',
      'youtu.be',
      'accounts.google.com',
      'withgoogle.com',
      'adtrafficquality.google',
    ],
    domainTokens: ['google', 'gmail', 'gdrive', 'googledrive'],
    textPatterns: [
      /\bgoogle\s+(account|drive|security|workspace|docs)\b/i,
      /\bsign\s+in\s+with\s+google\b/i,
      /\bgmail\s+team\b/i,
    ],
    category: 'tech',
  },
  {
    id: 'amazon',
    displayName: 'Amazon',
    officialDomains: [
      'amazon.com',
      'amazon.co.uk',
      'amazon.ca',
      'amazon.de',
      'amazon.fr',
      'amazon.co.jp',
      'aws.amazon.com',
      'ssl-images-amazon.com',
      'media-amazon.com',
      'amazon-adsystem.com',
      'a2z.com',
    ],
    domainTokens: ['amazon'],
    textPatterns: [/\bamazon\b/i, /\bamazon\s+prime\b/i],
    category: 'commerce',
  },
  {
    id: 'chase',
    displayName: 'Chase',
    officialDomains: ['chase.com', 'jpmorganchase.com', 'jpmorgan.com'],
    domainTokens: ['chasebank', 'jpmorgan', 'chase'],
    textPatterns: [/\bchase\s+bank\b/i, /\bjpmorgan\s+chase\b/i, /\bchase\s+online\b/i, /\bchase\s+card\b/i],
    category: 'finance',
  },
  {
    id: 'bankofamerica',
    displayName: 'Bank of America',
    officialDomains: ['bankofamerica.com', 'bofa.com', 'ml.com'],
    domainTokens: ['bankofamerica', 'bofa'],
    textPatterns: [/\bbank\s+of\s+america\b/i],
    category: 'finance',
  },
  {
    id: 'wellsfargo',
    displayName: 'Wells Fargo',
    officialDomains: ['wellsfargo.com', 'wf.com'],
    domainTokens: ['wellsfargo'],
    textPatterns: [/\bwells\s+fargo\b/i],
    category: 'finance',
  },
  {
    id: 'citibank',
    displayName: 'Citibank',
    officialDomains: ['citi.com', 'citibank.com', 'citicards.com'],
    domainTokens: ['citibank', 'citicards'],
    textPatterns: [/\bcitibank\b/i, /\bciti\s+card\b/i],
    category: 'finance',
  },
  {
    id: 'icici',
    displayName: 'ICICI Bank',
    officialDomains: ['icicibank.com', 'icici.com'],
    domainTokens: ['icicibank', 'icici'],
    textPatterns: [/\bicici\s*(bank|cobrand|card)?\b/i],
    category: 'finance',
  },
  {
    id: 'netflix',
    displayName: 'Netflix',
    officialDomains: ['netflix.com', 'nflxext.com', 'nflxso.net'],
    domainTokens: ['netflix'],
    textPatterns: [/\bnetflix\b/i],
    category: 'commerce',
  },
  {
    id: 'roblox',
    displayName: 'Roblox',
    officialDomains: ['roblox.com', 'rbxcdn.com'],
    domainTokens: ['roblox'],
    textPatterns: [/\broblox\b/i],
    category: 'commerce',
  },
  {
    id: 'shopee',
    displayName: 'Shopee',
    officialDomains: [
      'shopee.com',
      'shopee.sg',
      'shopee.com.my',
      'shopee.co.id',
      'shopee.ph',
      'shopee.vn',
      'shopee.co.th',
      'shopee.com.br',
      'shopee.tw',
    ],
    domainTokens: ['shopee'],
    textPatterns: [/\bshopee\b/i],
    category: 'commerce',
  },
  {
    id: 'usps',
    displayName: 'USPS',
    officialDomains: ['usps.com', 'usps.gov'],
    domainTokens: ['usps'],
    textPatterns: [/\busps\b/i, /\bu\.s\.\s+postal\s+service\b/i],
    category: 'shipping',
  },
  {
    id: 'fedex',
    displayName: 'FedEx',
    officialDomains: ['fedex.com'],
    domainTokens: ['fedex'],
    textPatterns: [/\bfedex\b/i],
    category: 'shipping',
  },
  {
    id: 'ups',
    displayName: 'UPS',
    officialDomains: ['ups.com'],
    domainTokens: ['upsparcel', 'upsdelivery'],
    textPatterns: [/\bups\s+(delivery|package|shipment|tracking)\b/i],
    category: 'shipping',
  },
  {
    id: 'dhl',
    displayName: 'DHL',
    officialDomains: ['dhl.com', 'dhl.de'],
    domainTokens: ['dhlexpress', 'dhlparcel'],
    textPatterns: [/\bdhl\s+(express|delivery|parcel|customs|package)\b/i],
    category: 'shipping',
  },
  {
    id: 'swisspost',
    displayName: 'Swiss Post',
    officialDomains: ['post.ch', 'swisspost.ch'],
    domainTokens: ['swisspost'],
    textPatterns: [/\bswiss\s*post\b/i],
    category: 'shipping',
  },
  {
    id: 'dpd',
    displayName: 'DPD',
    officialDomains: ['dpd.com', 'dpd.co.uk', 'dpd.de', 'dpd.ch', 'dpd.fr', 'dpdgroup.com'],
    domainTokens: ['mydpd', 'dpdparcel', 'dpdtrack'],
    textPatterns: [/\bdpd\s+(delivery|parcel|tracking|express)\b/i, /\bmydpd\b/i],
    category: 'shipping',
  },
  {
    id: 'correos',
    displayName: 'Correos',
    officialDomains: ['correos.es', 'correos.com'],
    domainTokens: ['correos'],
    textPatterns: [/\bcorreos\.es\b/i, /\bcorreos\s+(express|env[ií]o|paquete)\b/i],
    category: 'shipping',
  },
  {
    id: 'docusign',
    displayName: 'DocuSign',
    officialDomains: ['docusign.com', 'docusign.net'],
    domainTokens: ['docusign'],
    textPatterns: [/\bdocusign\b/i],
    category: 'tech',
  },
  {
    id: 'coinbase',
    displayName: 'Coinbase',
    officialDomains: ['coinbase.com'],
    domainTokens: ['coinbase'],
    textPatterns: [/\bcoinbase\b/i],
    category: 'crypto',
  },
  {
    id: 'metamask',
    displayName: 'MetaMask',
    officialDomains: ['metamask.io', 'consensys.io'],
    domainTokens: ['metamask'],
    textPatterns: [/\bmetamask\b/i],
    category: 'crypto',
  },
  {
    id: 'binance',
    displayName: 'Binance',
    officialDomains: ['binance.com', 'binance.us', 'bnbstatic.com'],
    domainTokens: ['binance'],
    textPatterns: [/\bbinance\b/i],
    category: 'crypto',
  },
  {
    id: 'trezor',
    displayName: 'Trezor',
    officialDomains: ['trezor.io', 'satoshilabs.com'],
    domainTokens: ['trezor'],
    textPatterns: [/\btrezor\b/i],
    category: 'crypto',
  },
  {
    id: 'ledger',
    displayName: 'Ledger',
    officialDomains: ['ledger.com'],
    domainTokens: ['ledgerlive', 'ledgerwallet', 'ledger'],
    textPatterns: [/\bledger\s+(live|wallet|recovery|device)\b/i],
    category: 'crypto',
  },
  {
    id: 'kucoin',
    displayName: 'KuCoin',
    officialDomains: ['kucoin.com'],
    domainTokens: ['kucoin'],
    textPatterns: [/\bkucoin\b/i],
    category: 'crypto',
  },
  {
    id: 'bet365',
    displayName: 'bet365',
    officialDomains: ['bet365.com', 'bet365.es', 'bet365.it'],
    domainTokens: ['bet365'],
    textPatterns: [/\bbet365\b/i],
    category: 'commerce',
  },
  {
    id: 'blockchain',
    displayName: 'Blockchain.com',
    officialDomains: ['blockchain.com', 'blockchain.info'],
    domainTokens: ['blockchain'],
    textPatterns: [/\bblockchain\.com\b/i, /\bblockchain\s+(wallet|login|exchange)\b/i],
    category: 'crypto',
  },
  {
    id: 'bitmart',
    displayName: 'BitMart',
    officialDomains: ['bitmart.com'],
    domainTokens: ['bitmart'],
    textPatterns: [/\bbitmart\b/i],
    category: 'crypto',
  },
  {
    id: 'xfinity',
    displayName: 'Xfinity',
    officialDomains: ['xfinity.com', 'comcast.net', 'comcast.com'],
    domainTokens: ['xfinity', 'comcast'],
    textPatterns: [/\bxfinity\b/i, /\bcomcast\b/i],
    category: 'tech',
  },
  {
    id: 'irs',
    displayName: 'IRS',
    officialDomains: ['irs.gov'],
    domainTokens: ['irs'],
    textPatterns: [/\binternal\s+revenue\s+service\b/i, /\birs\s+(refund|notice|audit|tax|department)\b/i],
    category: 'government',
  },
  {
    id: 'geeksquad',
    displayName: 'Geek Squad',
    officialDomains: ['bestbuy.com', 'geeksquad.com'],
    domainTokens: ['geeksquad'],
    textPatterns: [/\bgeek\s+squad\b/i],
    category: 'tech',
  },
  {
    id: 'norton',
    displayName: 'Norton',
    officialDomains: ['norton.com', 'nortonlifelock.com', 'gendigital.com'],
    domainTokens: ['norton'],
    textPatterns: [/\bnorton\s+(lifelock|antivirus|security|360|renewal|subscription)\b/i],
    category: 'tech',
  },
  {
    id: 'mcafee',
    displayName: 'McAfee',
    officialDomains: ['mcafee.com'],
    domainTokens: ['mcafee'],
    textPatterns: [/\bmcafee\b/i],
    category: 'tech',
  },
  {
    id: 'facebook',
    displayName: 'Facebook / Meta',
    officialDomains: ['facebook.com', 'meta.com', 'fb.com', 'fbcdn.net', 'instagram.com', 'whatsapp.com', 'whatsapp.net'],
    domainTokens: ['facebook', 'instagram', 'whatsapp'],
    textPatterns: [/\bfacebook\b/i, /\bmeta\s+(security|business|support|verified)\b/i, /\binstagram\b/i, /\bwhatsapp\b/i],
    category: 'social',
  },
  {
    id: 'steam',
    displayName: 'Steam',
    officialDomains: ['steampowered.com', 'steamcommunity.com', 'valvesoftware.com', 'steamstatic.com'],
    domainTokens: ['steampowered', 'steamcommunity'],
    textPatterns: [/\bsteam\s+(community|guard|trade|support|account)\b/i],
    category: 'commerce',
  },
  {
    id: 'discord',
    displayName: 'Discord',
    officialDomains: ['discord.com', 'discord.gg', 'discordapp.com'],
    domainTokens: ['discord', 'discordapp'],
    textPatterns: [/\bdiscord\s+(nitro|security|support|staff)\b/i],
    category: 'social',
  },
  {
    id: 'venmo',
    displayName: 'Venmo',
    officialDomains: ['venmo.com'],
    domainTokens: ['venmo'],
    textPatterns: [/\bvenmo\b/i],
    category: 'finance',
  },
  {
    id: 'cashapp',
    displayName: 'Cash App',
    officialDomains: ['cash.app', 'squareup.com', 'block.xyz'],
    domainTokens: ['cashapp'],
    textPatterns: [/\bcash\s*app\b/i],
    category: 'finance',
  },
  {
    id: 'stripe',
    displayName: 'Stripe',
    officialDomains: ['stripe.com', 'stripe.network', 'stripesessions.com'],
    domainTokens: ['stripe'],
    textPatterns: [/\bstripe\s+(account|payout|billing|verification)\b/i],
    category: 'finance',
  },
  {
    id: 'dropbox',
    displayName: 'Dropbox',
    officialDomains: ['dropbox.com', 'dropboxstatic.com'],
    domainTokens: ['dropbox'],
    textPatterns: [/\bdropbox\b/i],
    category: 'tech',
  },
  {
    id: 'adobe',
    displayName: 'Adobe',
    officialDomains: ['adobe.com', 'acrobat.com'],
    domainTokens: ['adobe'],
    textPatterns: [/\badobe\s+(acrobat|sign|document\s+cloud|id)\b/i],
    category: 'tech',
  },
  {
    id: 'linkedin',
    displayName: 'LinkedIn',
    officialDomains: ['linkedin.com', 'licdn.com'],
    domainTokens: ['linkedin'],
    textPatterns: [/\blinkedin\b/i],
    category: 'social',
  },
];

/**
 * High-trust infrastructure, media, government, and developer platforms used
 * ONLY to dampen single-model noise (NEVER disables deterministic rules!).
 */
export const HIGH_TRUST_WEB_DOMAINS = new Set<string>([
  'wikipedia.org',
  'wikimedia.org',
  'wikimediafoundation.org',
  'github.com',
  'githubusercontent.com',
  'githubassets.com',
  'stackoverflow.com',
  'stackexchange.com',
  'reddit.com',
  'redd.it',
  'redditstatic.com',
  'news.ycombinator.com',
  'ycombinator.com',
  'bbc.com',
  'bbc.co.uk',
  'nytimes.com',
  'reuters.com',
  'apnews.com',
  'mozilla.org',
  'w3.org',
  'cloudflare.com',
  'qualtrics.com',
  'sourceforge.net',
  'speedtest.net',
  'archive.org',
  'npmjs.com',
  'pypi.org',
  'python.org',
  'espn.com',
  'weather.com',
  'imdb.com',
  'ebay.com',
  'etsy.com',
  'fandom.com',
  'vercel.com',
  'netlify.com',
  'cnn.com',
  'forbes.com',
]);

export const FREEMAIL_DOMAINS = new Set<string>([
  'gmail.com',
  'googlemail.com',
  'yahoo.com',
  'ymail.com',
  'outlook.com',
  'hotmail.com',
  'live.com',
  'msn.com',
  'icloud.com',
  'me.com',
  'aol.com',
  'proton.me',
  'protonmail.com',
  'mail.com',
  'gmx.com',
  'zoho.com',
  'yandex.com',
  'tutanota.com',
]);

export function findBrandById(brandId: string): ProtectedBrand | undefined {
  return PROTECTED_BRANDS.find((b) => b.id === brandId);
}

export function isOfficialBrandHost(hostname: string, brand: ProtectedBrand): boolean {
  const host = hostname.toLowerCase().replace(/\.$/, '');
  return brand.officialDomains.some(
    (domain) => host === domain || host.endsWith(`.${domain}`),
  );
}

export function isAnyOfficialBrandHost(hostname: string): ProtectedBrand | null {
  for (const brand of PROTECTED_BRANDS) {
    if (isOfficialBrandHost(hostname, brand)) {
      return brand;
    }
  }
  return null;
}

export function isHighTrustWebHost(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/\.$/, '');
  if (!host) return false;
  if (isAnyOfficialBrandHost(host) !== null) return true;
  if (host.endsWith('.gov') || host.endsWith('.edu') || host.endsWith('.mil')) return true;
  for (const domain of HIGH_TRUST_WEB_DOMAINS) {
    if (host === domain || host.endsWith(`.${domain}`)) return true;
  }
  return false;
}

export function detectBrandsInText(text: string): ProtectedBrand[] {
  const matched: ProtectedBrand[] = [];
  for (const brand of PROTECTED_BRANDS) {
    if (brand.textPatterns.some((pattern) => pattern.test(text))) {
      matched.push(brand);
    }
  }
  return matched;
}

/**
 * Detects confusable / lookalike brand spellings inside a page title (such as
 * "Gooqle Drive", "PayPa1", "Arnazon", "Micros0ft", "Faceb00k").
 */
export function detectConfusableBrandInTitle(title: string): ProtectedBrand | null {
  const direct = detectBrandsInText(title);
  if (direct.length > 0) return direct[0] ?? null;

  const normalized = title
    .toLowerCase()
    .replaceAll('0', 'o')
    .replaceAll('1', 'l')
    .replaceAll('3', 'e')
    .replaceAll('5', 's')
    .replaceAll('q', 'g')
    .replaceAll('rn', 'm')
    .replaceAll('vv', 'w');

  if (normalized === title.toLowerCase()) return null;

  for (const brand of PROTECTED_BRANDS) {
    if (brand.displayName.length < 5) continue;
    if (brand.textPatterns.some((p) => p.test(normalized))) {
      return brand;
    }
  }
  return null;
}
