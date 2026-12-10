export {
  PROTECTED_BRANDS,
  FREEMAIL_DOMAINS,
  HIGH_TRUST_WEB_DOMAINS,
  detectBrandsInText,
  detectConfusableBrandInTitle,
  findBrandById,
  isAnyOfficialBrandHost,
  isHighTrustWebHost,
  isOfficialBrandHost,
  type ProtectedBrand,
} from './brands.js';
export {
  ABUSED_FREE_HOST_SUFFIXES,
  analyzeUrl,
  extractRegistrableDomain,
  findAbusedFreeHostSuffix,
  isIpAddressHost,
  isLoopbackHost,
  levenshtein,
  normalizeConfusables,
  safeParseUrl,
  scoreSubdomainRandomness,
  type ParsedUrlResult,
} from './domain.js';
export { analyzeLink } from './link.js';
export { analyzeText } from './text.js';
export { analyzeEmail } from './email.js';
export { analyzePage } from './page.js';
export {
  analyzeButton,
  analyzeCodeSnippet,
  analyzeLabelDestinationMismatch,
  analyzePageCode,
  extractTargetUrlFromHandler,
} from './code.js';
