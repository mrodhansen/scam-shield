import type { DetectionSignal } from '@scam-shield/protocol';

interface TextRule {
  readonly id: string;
  readonly severity: DetectionSignal['severity'];
  readonly weight: number;
  readonly summary: string;
  readonly detail: string;
  readonly pattern: RegExp;
}

const TEXT_RULES: readonly TextRule[] = [
  {
    id: 'scareware_virus_alert',
    severity: 'critical',
    weight: 60,
    summary: 'Claims your computer is infected or locked (classic tech-support scare)',
    detail: 'Real antivirus programs do not lock your browser tab or tell you to call a phone number.',
    pattern:
      /\b(your\s+(computer|device|pc|mac|system)\s+(has\s+been\s+(infected|locked|blocked|compromised)|is\s+infected)|trojan\s+spyware\s+(alert|detected)|critical\s+(system|security|virus)\s+alert|windows\s+defender\s+security\s+(center|warning)|error\s+code\s*[:#]?\s*[a-z0-9-]{4,}.*?(call|support)|access\s+to\s+this\s+(pc|computer|mac)\s+has\s+been\s+blocked)\b/i,
  },
  {
    id: 'scareware_dont_close',
    severity: 'high',
    weight: 38,
    summary: 'Pressures you not to close the window or restart your computer',
    detail: 'Scareware pages try to keep you panicked on the screen so you call a fake support line.',
    pattern:
      /\b(do\s+not\s+(restart|close|shut\s*down|turn\s+off)\s+(your\s+)?(computer|pc|mac|browser|this\s+window)|prevent\s+data\s+loss\s+by\s+calling)\b/i,
  },
  {
    id: 'seed_phrase_request',
    severity: 'critical',
    weight: 78,
    summary: 'Asks for a crypto wallet recovery phrase ("seed phrase")',
    detail: 'No legitimate support team or website ever needs your 12-word or 24-word recovery phrase.',
    pattern:
      /\b((enter|verify|confirm|import|type|provide|sync)\s+(your\s+)?(12|24)[-\s]?word|secret\s+recovery\s+phrase|seed\s+phrase|mnemonic\s+phrase)\b/i,
  },
  {
    id: 'gift_card_payment_demand',
    severity: 'critical',
    weight: 66,
    summary: 'Asks for payment using gift cards',
    detail: 'Requests to buy Apple, Google Play, Steam, Target, or Amazon gift cards and share the codes are overwhelmingly scams.',
    pattern:
      /\b(buy|purchase|send|pay\s+(with|via|using)|scratch\s+off)\b[\s\S]{0,80}\b(apple|itunes|google\s+play|steam|target|amazon|sephora|walmart|ebay|visa|vanilla)\s+gift\s*cards?\b/i,
  },
  {
    id: 'crypto_doubling_giveaway',
    severity: 'critical',
    weight: 72,
    summary: 'Promises to double or multiply cryptocurrency you send',
    detail: 'Every "send crypto, get double back" offer is fraudulent.',
    pattern:
      /\b(send\s+[\d.]+\s*(btc|eth|sol|usdt|xrp|bitcoin|ethereum)[\s\S]{0,60}(receive|get\s+back|double)|guaranteed\s+(crypto|bitcoin)\s+(returns?|doubling|profit)|2x\s+(btc|eth|crypto)\s+giveaway)\b/i,
  },
  {
    id: 'account_suspension_threat',
    severity: 'high',
    weight: 34,
    summary: 'Threatens immediate account lock unless you act quickly',
    detail: 'Phishing pages use countdowns and suspension threats to push you into logging in without checking the URL.',
    pattern:
      /\b(account\s+(has\s+been\s+)?(temporarily\s+)?(suspended|locked|limited|restricted|frozen|disabled)|will\s+be\s+(permanently\s+)?(suspended|closed|terminated|deleted|deactivated)\s+(within|in)\s+\d+\s*(hours?|minutes?|days?)|unusual\s+(sign[-\s]?in|login|account)\s+activity[\s\S]{0,60}(verify|confirm|restore))\b/i,
  },
  {
    id: 'urgent_verification_cta',
    severity: 'medium',
    weight: 22,
    summary: 'Pressures you to verify credentials or billing right away',
    detail: 'Combines high urgency with an account or payment confirmation prompt.',
    pattern:
      /\b(verify\s+your\s+(identity|account|billing|payment|credentials|password)\s+(immediately|now|today|within\s+\d+)|immediate\s+action\s+required|urgent\s+security\s+(alert|notice|update)|final\s+(warning|notice)\s*[:-]\s*(verify|pay|update|account)|failure\s+to\s+verify\s+will\s+result)\b/i,
  },
  {
    id: 'delivery_customs_fee_lure',
    severity: 'high',
    weight: 42,
    summary: 'Claims a package or unpaid toll requires an urgent small fee',
    detail: 'Fake USPS, FedEx, DHL, and toll texts/emails collect credit card numbers using small fee lures.',
    pattern:
      /\b((package|parcel|shipment|delivery)\s+(is\s+)?(held|suspended|paused|returned|on\s+hold)[\s\S]{0,80}(fee|address|confirm|customs|redelivery|incomplete)|unpaid\s+toll\s+(balance|notice|invoice|fee)|customs\s+(clearance|handling)\s+fee|redelivery\s+fee)\b/i,
  },
  {
    id: 'tax_government_lure',
    severity: 'high',
    weight: 44,
    summary: 'Uses an urgent tax refund, audit, or arrest threat',
    detail: 'Government agencies do not collect instant payments or distribute refunds through random links.',
    pattern:
      /\b(irs\s+(tax\s+)?refund\s+(pending|approved|ready|claim)|unclaimed\s+tax\s+refund|warrant\s+for\s+your\s+arrest|social\s+security\s+number\s+(has\s+been\s+)?suspended|legal\s+action\s+will\s+be\s+taken\s+within\s+\d+)\b/i,
  },
  {
    id: 'prize_winner_bait',
    severity: 'high',
    weight: 42,
    summary: 'Claims you won an unexpected prize, gift card, or lottery',
    detail: 'Fake giveaway pages collect personal details, card numbers, or push adware downloads.',
    pattern:
      /\b(congratulations[!,.\s]+you\s+(have\s+been\s+(selected|chosen)|are\s+(today'?s|our)\s+(lucky\s+)?winner|won\s+a)|claim\s+your\s+(free\s+)?(iphone|macbook|ipad|\$\d{3,4}\s*(gift\s*card|reward|cash|voucher))|you\s+have\s+won\s+\$[\d,]+)\b/i,
  },
  {
    id: 'fake_software_update',
    severity: 'high',
    weight: 46,
    summary: 'Claims your browser or system needs an urgent manual download',
    detail: 'Chrome, Safari, Edge, and Firefox update automatically and never ask you to run a downloaded file from a webpage.',
    pattern:
      /\b(your\s+(chrome|browser|safari|edge|firefox|adobe\s+flash)\s+(version\s+)?is\s+(severely\s+)?out\s*of\s*date|download\s+(the\s+)?critical\s+(chrome|browser|security)\s+update|install\s+update\s+to\s+continue\s+viewing)\b/i,
  },
  {
    id: 'bec_secrecy_pressure',
    severity: 'high',
    weight: 40,
    summary: 'Asks for an urgent wire, invoice change, or secret task ("do not call me")',
    detail: 'Common in boss/CEO impersonation emails targeting quick gift card or bank transfers.',
    pattern:
      /\b(i\s+am\s+in\s+a\s+meeting[\s\S]{0,80}(gift\s*card|urgent\s+favor|wire|reply\s+by\s+email\s+only|keep\s+this\s+confidential)|are\s+you\s+available\s+for\s+a\s+quick\s+favor[\s\S]{0,60}(meeting|email\s+only)|updated\s+wire\s+instructions[\s\S]{0,60}(urgent|today|immediately))\b/i,
  },
  {
    id: 'fake_invoice_callback',
    severity: 'high',
    weight: 44,
    summary: 'Shows an unexpected auto-renewal charge with a phone number to cancel',
    detail: 'Refund scams mail fake Geek Squad, Norton, McAfee, or PayPal invoices hoping you call to install remote-access software.',
    pattern:
      /\b(auto[-\s]?renew(al|ed)|charged|debited)\s+[\s\S]{0,60}\$\s*[2-9]\d{2}(?:\.\d{2})?[\s\S]{0,120}\b(if\s+you\s+did\s+not\s+authorize|to\s+cancel|dispute\s+this\s+charge)[\s\S]{0,60}(call|\+?\d[\d\s().-]{8,}\d)\b/i,
  },
  {
    id: 'remote_access_lure',
    severity: 'high',
    weight: 44,
    summary: 'Instructs you to install remote-control software for support',
    detail: 'Scammers abuse AnyDesk, TeamViewer, UltraViewer, or Quick Assist to take over victims’ computers.',
    pattern:
      /\b(download|install|open|run)\s+(anydesk|teamviewer|ultraviewer|supremo|screenconnect|connectwise|rustdesk)\b/i,
  },
];

const TOLL_FREE_PHONE_REGEX = /\b(?:\+?1[-.\s]?)?\(?(?:800|833|844|855|866|877|888)\)?[-.\s]?\d{3}[-.\s]?\d{4}\b/;

export function analyzeText(rawText: string): DetectionSignal[] {
  const text = rawText.trim();
  if (text.length < 8) return [];

  const signals: DetectionSignal[] = [];
  for (const rule of TEXT_RULES) {
    if (rule.pattern.test(text)) {
      signals.push({
        id: rule.id,
        source: 'rule',
        severity: rule.severity,
        weight: rule.weight,
        summary: rule.summary,
        detail: rule.detail,
      });
    }
  }

  // Toll-free phone number paired with alert/scare/support language
  const hasScareOrBillingSignal = signals.some(
    (s) =>
      s.id === 'scareware_virus_alert' ||
      s.id === 'scareware_dont_close' ||
      s.id === 'account_suspension_threat' ||
      s.id === 'fake_invoice_callback',
  );
  if (hasScareOrBillingSignal && TOLL_FREE_PHONE_REGEX.test(text)) {
    signals.push({
      id: 'suspicious_support_phone',
      source: 'rule',
      severity: 'high',
      weight: 30,
      summary: 'Includes a toll-free support number alongside an urgent warning',
      detail: 'Never call a phone number printed inside a warning pop-up or unexpected invoice email.',
    });
  }

  return signals;
}
