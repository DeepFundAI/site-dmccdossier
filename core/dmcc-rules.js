/**
 * DMCCDossier Local v1.0.1 -- UK DMCC Act 2024 Part 4 Ch.1 & CMA207 Statutory Registry,
 * Rules, Audit Profiles, Scope Boundaries, UK Public-Suffix Guard & Pricing Anchor.
 * Pure ES Module: zero DOM dependencies, zero network calls, 100% ASCII source.
 *
 * Statutory Scope Boundary:
 * - Anchored strictly to UK DMCC Act 2024 Part 4 Chapter 1 (s.225-227, s.230 drip pricing
 *   & Schedule 20 para.13 fake/concealed incentivised reviews) + CMA207 (April 2025),
 *   commenced 2025-04-06.
 * - Part 4 Chapter 2 subscription contracts (deferred commencement) are strictly OUT OF SCOPE.
 */

export const PRODUCT_NAME = 'DMCCDossier Local';
export const PRODUCT_VERSION = '1.0.1';
export const DICTIONARY_UPDATED_AT = '2026-12-27';

// #1215 original work notice for site footer, extension About modal, manifest author & zip README
// (NEVER rendered inside exported compliance PDF or CSV bodies).
export const COPYRIGHT_NOTICE = '\u00a9 2026 DeepFundAI \u00b7 Original Work. All Rights Reserved.';
export const COPYRIGHT_NOTICE_FULL =
  '\u00a9 2026 DeepFundAI \u00b7 Original Work. All Rights Reserved. Unauthorized mirroring, cloning, repackaging, or redistribution is prohibited.';

export const BOUNDARY_NOTICE =
  'Technical Scope Boundary: Runs 100% locally with zero host permissions (activeTab + local storage only; no webRequest/debugger). Does NOT read HttpOnly cookies, cross-origin <iframe> DOM, or server traffic. Covers UK DMCC Act 2024 Part 4 Ch.1 (s.225-227, s.230 & Sch.20 para.13) + CMA207 only; Part 4 Ch.2 subscription contracts are out of scope.';

export const NON_LEGAL_ADVICE_NOTICE =
  'Disclaimer: Technical DOM and local checkout-funnel pre-check evidence only. NOT legal advice and NOT a CMA endorsement or compliance certification.';

export const STATUTORY_TIMELINE = Object.freeze({
  citation: 'UK DMCC Act 2024 Part 4 Ch.1 (s.225-227, s.230 & Sch.20 para.13) + CMA207',
  guidanceCode: 'CMA207 (April 2025)',
  commencementDate: '2025-04-06',
  maxDirectPenaltyGbp: 300000,
  maxDirectPenaltyPct: 10,
  outOfScopeNote: 'Part 4 Chapter 2 (subscription contracts) is excluded and out of scope.',
  summary:
    'UK Digital Markets, Competition and Consumers Act 2024 Part 4 Ch.1 (commenced 2025-04-06: s.225-227, s.230 drip pricing & Sch.20 para.13 banned review practices) and CMA207 guidance (April 2025). CMA direct administrative penalties reach up to 10% of global annual turnover or \u00a3300,000, whichever is higher. Part 4 Ch.2 subscription contracts are out of scope.',
});

export const TIER_PRICING = Object.freeze({
  free: Object.freeze({
    id: 'free',
    name: 'Free',
    priceUsd: 0,
    summary: 'Free preview (first 3 funnel steps / top-6 findings watermarked PDF, CSV locked)',
  }),
  solo: Object.freeze({
    id: 'solo',
    name: 'Solo',
    priceUsd: 39,
    summary: '$39 one-time UK E-Com Merchant / Operator (unlimited funnel steps, clean PDF & UTF-8 BOM CSV)',
  }),
  agency: Object.freeze({
    id: 'agency',
    name: 'Agency',
    priceUsd: 69,
    summary: '$69 one-time UK E-Com Agency White-Label (custom org/contact/logo, Remove Logo, clean PDF & CSV)',
  }),
});

export const STEP_TYPES = Object.freeze(['plp', 'pdp', 'cart', 'checkout', 'review_page', 'other']);

export const AUDIT_PROFILES = Object.freeze({
  full_funnel: Object.freeze({
    id: 'full_funnel',
    label: 'Full UK DMCC Part 4 Ch.1 Funnel (DMCC-01 to DMCC-10)',
    shortLabel: 'Full Funnel (DMCC-01..10)',
    ruleIds: Object.freeze([
      'DMCC-01', 'DMCC-02', 'DMCC-03', 'DMCC-04', 'DMCC-05',
      'DMCC-06', 'DMCC-07', 'DMCC-08', 'DMCC-09', 'DMCC-10',
    ]),
  }),
  pricing_drip: Object.freeze({
    id: 'pricing_drip',
    label: 'Drip Pricing, VAT & Delivery Transparency (s.230 / CMA207)',
    shortLabel: 'Pricing & Drip',
    ruleIds: Object.freeze(['DMCC-01', 'DMCC-02', 'DMCC-03', 'DMCC-05', 'DMCC-06']),
  }),
  checkout_dark: Object.freeze({
    id: 'checkout_dark',
    label: 'Checkout Dark Patterns, Pre-Ticked Add-ons & Urgency (s.225-230)',
    shortLabel: 'Checkout Dark Patterns',
    ruleIds: Object.freeze(['DMCC-01', 'DMCC-03', 'DMCC-04', 'DMCC-05', 'DMCC-10']),
  }),
  reviews_sch20: Object.freeze({
    id: 'reviews_sch20',
    label: 'Fake & Concealed Incentivised Reviews (Sch.20 para.13 / CMA207)',
    shortLabel: 'Reviews (Sch.20)',
    ruleIds: Object.freeze(['DMCC-07', 'DMCC-08', 'DMCC-09']),
  }),
});

export const DMCC_RULES = Object.freeze([
  Object.freeze({
    id: 'DMCC-01',
    slug: 'drip-pricing-mandatory-fee',
    severity: 'critical',
    category: 'Drip Pricing',
    statutoryAnchor: 'DMCC Act 2024 s.230(2)(b) & CMA207',
    title: 'Cross-step drip price increase or unavoidable late-stage mandatory fee',
    remediation:
      'Include all unavoidable booking, admin, service, handling, card, order, processing, packaging, convenience, or platform fees in the headline invitation-to-purchase total price from the first step.',
  }),
  Object.freeze({
    id: 'DMCC-02',
    slug: 'b2c-headline-excludes-vat',
    severity: 'critical',
    category: 'VAT & Tax Inclusion',
    statutoryAnchor: 'DMCC Act 2024 s.230(2)(b),(4) & CMA207',
    title: 'B2C headline price excludes mandatory VAT or taxes (+ VAT / excl. VAT)',
    remediation:
      'Display total B2C prices inclusive of UK VAT and all mandatory taxes wherever a price is presented to consumers, rather than appending "+ VAT" or adding VAT at checkout.',
  }),
  Object.freeze({
    id: 'DMCC-03',
    slug: 'unavoidable-delivery-fee-omitted',
    severity: 'high',
    category: 'Delivery Transparency',
    statutoryAnchor: 'DMCC Act 2024 s.230(2)(c),(5) & CMA207',
    title: 'Unavoidable fixed delivery, postage, or order fee omitted in invitation to purchase',
    remediation:
      'Include unavoidable fixed delivery/postage charges in the headline price, or clearly state the delivery fee amount or calculation method upfront (or offer a genuine free collection/delivery option).',
  }),
  Object.freeze({
    id: 'DMCC-04',
    slug: 'pre-ticked-paid-addon',
    severity: 'critical',
    category: 'Checkout Dark Patterns',
    statutoryAnchor: 'DMCC Act 2024 s.225-227 & CMA207',
    title: 'Pre-ticked paid add-on, protection plan, or surcharge checkbox in form or SPA modal',
    remediation:
      'Default all paid optional add-ons, warranties, protection plans, priority dispatch, and donations to unchecked (checked=false, aria-checked=false) across forms and SPA modals.',
  }),
  Object.freeze({
    id: 'DMCC-05',
    slug: 'hidden-or-collapsed-mandatory-fee',
    severity: 'high',
    category: 'Fee Prominence',
    statutoryAnchor: 'DMCC Act 2024 s.227, s.230 & CMA207',
    title: 'Mandatory fee or total-price condition hidden in collapsed, transparent, tiny, or low-contrast UI',
    remediation:
      'Move mandatory fee and total-price disclosures out of <details>/accordions and render them prominently in main content at >= 11px with >= 4.5:1 contrast.',
  }),
  Object.freeze({
    id: 'DMCC-06',
    slug: 'misleading-from-price-breakdown',
    severity: 'medium',
    category: 'Headline Price Integrity',
    statutoryAnchor: 'DMCC Act 2024 s.230(2)(b) & CMA207',
    title: 'Misleading "from \u00a3X" or per-unit breakdown with mandatory add-on fees and no representative total',
    remediation:
      'State a representative minimum total price inclusive of all unavoidable fees whenever quoting "from \u00a3X" or per-unit rates.',
  }),
  Object.freeze({
    id: 'DMCC-07',
    slug: 'undisclosed-incentivised-reviews',
    severity: 'critical',
    category: 'Reviews (Sch.20)',
    statutoryAnchor: 'DMCC Act 2024 Sch.20 para.13 & CMA207',
    title: 'Incentivised, gifted, voucher, cashback, or prize-draw reviews lacking clear prominent disclosure',
    remediation:
      'Prominently and visibly label every incentivised, gifted, sponsored, or reward-linked consumer review right next to the rating and review text.',
  }),
  Object.freeze({
    id: 'DMCC-08',
    slug: 'suppressed-negative-or-merged-reviews',
    severity: 'high',
    category: 'Reviews (Sch.20)',
    statutoryAnchor: 'DMCC Act 2024 Sch.20 para.13 & CMA207',
    title: 'Misleading rating aggregation, suppressed/filtered negative reviews, or undisclosed cross-product merging',
    remediation:
      'Publish genuine negative and positive reviews symmetrically without filtering low star ratings or merging unrelated product reviews without clear separation.',
  }),
  Object.freeze({
    id: 'DMCC-09',
    slug: 'missing-review-verification-policy',
    severity: 'medium',
    category: 'Reviews (Sch.20)',
    statutoryAnchor: 'DMCC Act 2024 Sch.20 para.13 & CMA207',
    title: 'Consumer star-rating or review widget missing Verified Purchase status and fake-review prevention policy',
    remediation:
      'Display clear purchase verification badges (e.g. Verified Purchase) and publish a clear policy explaining reasonable and proportionate steps taken to prevent fake reviews.',
  }),
  Object.freeze({
    id: 'DMCC-10',
    slug: 'drip-combined-with-urgency-pressure',
    severity: 'medium',
    category: 'Checkout Dark Patterns',
    statutoryAnchor: 'DMCC Act 2024 s.225-227 & CMA207',
    title: 'Countdown timer, scarcity pressure, or fake urgency layered onto a drip-priced or pre-ticked funnel',
    remediation:
      'Remove artificial countdown timers and high-pressure scarcity nudges from checkout steps, and eliminate all drip fees and pre-ticked paid extras.',
  }),
]);

export const REGULATORY_REFERENCE_PROFILES = Object.freeze([
  Object.freeze({
    citation: 'DMCC Act 2024 s.230(2)(b) & (4)',
    scope: 'Invitation to purchase must show total price inclusive of VAT, taxes, and unavoidable mandatory fees.',
  }),
  Object.freeze({
    citation: 'DMCC Act 2024 s.230(2)(c) & (5)',
    scope: 'Unavoidable delivery, freight, or postal charges must be included or their calculation clearly stated upfront.',
  }),
  Object.freeze({
    citation: 'DMCC Act 2024 s.225-227',
    scope: 'Prohibits misleading actions/omissions including pre-ticked paid add-ons, buried fee disclosures, and pressure dark patterns.',
  }),
  Object.freeze({
    citation: 'DMCC Act 2024 Sch.20 para.13',
    scope: 'Bans fake reviews, concealed incentivised reviews, suppression of negative reviews, and failure to take reasonable prevention steps.',
  }),
  Object.freeze({
    citation: 'CMA207 (April 2025) & Enforcement',
    scope: 'CMA unfair commercial practices guidance (commenced 2025-04-06). Direct administrative fines up to 10% global turnover or \u00a3300,000.',
  }),
  Object.freeze({
    citation: 'Scope Exclusion: Part 4 Ch.2',
    scope: 'OUT OF SCOPE: Deferred DMCC Act 2024 Part 4 Chapter 2 subscription-contract rules are NOT audited by this tool.',
  }),
]);

export const MANDATORY_FEE_KEYWORDS = Object.freeze([
  'booking fee', 'admin fee', 'administration fee', 'service fee', 'service charge',
  'handling fee', 'handling charge', 'card fee', 'payment fee', 'order fee',
  'order processing fee', 'processing fee', 'packaging fee', 'convenience fee',
  'platform fee', 'facility fee', 'restoration levy', 'venue fee', 'fulfilment fee',
  'fulfillment fee', 'transaction fee', 'checkout fee', 'mandatory fee',
  'mandatory charge', 'compulsory fee', 'cleaning fee', 'resort fee',
  'environmental levy', 'packing fee', 'small order fee', 'booking charge',
]);

// UK & common two-part public suffixes to prevent cross-tenant same-site collisions.
const TWO_PART_PUBLIC_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'gov.uk', 'ac.uk', 'ltd.uk', 'plc.uk', 'me.uk',
  'net.uk', 'sch.uk', 'nhs.uk', 'police.uk', 'mod.uk',
  'github.io', ['pages', 'dev'].join('.'), 'web.app', 'firebaseapp.com',
  'vercel.app', 'netlify.app', 'azurewebsites.net', 'cloudfront.net',
  'com.au', 'org.au', 'co.nz', 'co.jp', 'co.in', 'com.sg', 'com.hk',
]);

export function normalizeHostname(urlOrHost) {
  const raw = String(urlOrHost || '').trim();
  if (!raw) return '';
  try {
    const u = /^https?:\/\//i.test(raw) ? new URL(raw) : new URL(`https://${raw}`);
    return u.hostname.toLowerCase().replace(/\.$/, '');
  } catch {
    return raw.toLowerCase().replace(/^https?:\/\//, '').split(/[/?#:]/)[0].replace(/\.$/, '');
  }
}

export function getRegistrableSite(urlOrHost) {
  const host = normalizeHostname(urlOrHost);
  if (!host) return '';
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) || host.includes(':')) return host;
  const parts = host.split('.').filter(Boolean);
  if (parts.length <= 2) return host;
  const lastTwo = parts.slice(-2).join('.');
  if (TWO_PART_PUBLIC_SUFFIXES.has(lastTwo)) {
    return parts.length >= 3 ? parts.slice(-3).join('.') : host;
  }
  return lastTwo;
}

export function isSameSiteOrSubdomain(hostA, hostB) {
  const a = normalizeHostname(hostA);
  const b = normalizeHostname(hostB);
  if (!a || !b) return false;
  if (a === b) return true;
  const regA = getRegistrableSite(a);
  const regB = getRegistrableSite(b);
  if (!regA || !regB) return false;
  if (TWO_PART_PUBLIC_SUFFIXES.has(regA) || TWO_PART_PUBLIC_SUFFIXES.has(regB)) return false;
  return regA === regB;
}

export function normalizeAuditProfile(profileId) {
  const key = String(profileId || '').trim().toLowerCase();
  if (Object.prototype.hasOwnProperty.call(AUDIT_PROFILES, key)) return key;
  return 'full_funnel';
}

export function getAllowedRuleIdsForProfile(profileId) {
  const key = normalizeAuditProfile(profileId);
  return new Set(AUDIT_PROFILES[key].ruleIds);
}

const RULE_MAP = new Map(DMCC_RULES.map((r) => [r.id, r]));

export function getRuleById(ruleId) {
  return RULE_MAP.get(String(ruleId || '').trim().toUpperCase()) || null;
}

export const DMCC_RULE_DB = Object.freeze({
  productName: PRODUCT_NAME,
  productVersion: PRODUCT_VERSION,
  dictionaryUpdatedAt: DICTIONARY_UPDATED_AT,
  ruleCount: DMCC_RULES.length,
  profileCount: Object.keys(AUDIT_PROFILES).length,
  mandatoryFeeTermCount: MANDATORY_FEE_KEYWORDS.length,
  publicSuffixCount: TWO_PART_PUBLIC_SUFFIXES.size,
  rules: DMCC_RULES,
  profiles: AUDIT_PROFILES,
});

