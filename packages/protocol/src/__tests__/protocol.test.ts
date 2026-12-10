import { describe, expect, it } from 'vitest';
import {
  AppSettingsSchema,
  DomainMutationSchema,
  ImageDataUrlSchema,
  hostMatchesRuleList,
  normalizeDomain,
  sanitizeUrlForHistory,
} from '../index.js';

describe('@scam-shield/protocol', () => {
  it('rejects warnThreshold >= blockThreshold', () => {
    const result = AppSettingsSchema.safeParse({
      protectionEnabled: true,
      blockThreshold: 60,
      warnThreshold: 60,
      enableTextModel: true,
      enableVisionModel: true,
      allowlist: [],
      blocklist: [],
      bridgePort: 47821,
    });
    expect(result.success).toBe(false);
  });

  it('rejects invalid image data URLs (such as SVG or script payloads)', () => {
    expect(ImageDataUrlSchema.safeParse('data:image/svg+xml;base64,PHN2Zz4=').success).toBe(false);
    expect(ImageDataUrlSchema.safeParse('javascript:alert(1)').success).toBe(false);
    expect(ImageDataUrlSchema.safeParse('data:image/png;base64,iVBORw0KGgo=').success).toBe(true);
  });

  it('normalizes and matches domains including subdomains only on dot boundary', () => {
    expect(normalizeDomain('https://Mail.Google.com/mail/u/0/#inbox')).toBe('mail.google.com');
    expect(normalizeDomain('not a valid host!!')).toBeNull();
    expect(hostMatchesRuleList('mail.google.com', ['google.com'])).toBe(true);
    expect(hostMatchesRuleList('google.com', ['google.com'])).toBe(true);
    expect(hostMatchesRuleList('evilgoogle.com', ['google.com'])).toBe(false);
  });

  it('rejects malformed domain mutations', () => {
    expect(DomainMutationSchema.safeParse({ domain: '.evil.com' }).success).toBe(false);
    expect(DomainMutationSchema.safeParse({ domain: 'evil.com/path' }).success).toBe(false);
    expect(DomainMutationSchema.safeParse({ domain: 'Example.COM' }).success).toBe(true);
  });

  it('strips query strings and fragments when sanitizing URLs for history', () => {
    expect(sanitizeUrlForHistory('https://bank.example/reset?token=secret123#frag')).toBe(
      'https://bank.example/reset',
    );
  });
});
