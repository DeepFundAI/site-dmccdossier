/**
 * DMCCDossier Local v1.0.1 -- Core Deterministic UK DMCC Act 2024 Part 4 Ch.1 & CMA207 Analyzer.
 * Pure ES Module: zero DOM dependencies, zero network calls, 100% ASCII source.
 *
 * Hardening Guarantees (Day-0):
 * - All inline entity/price/disclosure regexes strictly use [ \t]+ (never cross-newline \s+).
 * - Strict PII redaction pipeline: Protect statutory/price/SHA-64 -> IBAN -> Email -> Card/SortCode -> Phone
 *   (covers UK 07xxx/+44/0044/020/01xxx, non-plus cc like qa_44.20..., letter-adjacent 10-14 digits).
 * - Multi-step funnel drip-delta model (PLP -> PDP -> Cart -> Checkout) + single-step fallback.
 * - Full 4-profile recalculation filtering findings, ruleStates, signals, KPIs, and score in sync.
 */
import {
  DICTIONARY_UPDATED_AT,
  MANDATORY_FEE_KEYWORDS,
  PRODUCT_NAME,
  PRODUCT_VERSION,
  STEP_TYPES,
  getAllowedRuleIdsForProfile,
  getRuleById,
  isSameSiteOrSubdomain,
  normalizeAuditProfile,
  normalizeHostname,
} from './dmcc-rules.js';

export const DMCC_ANALYZER_META = Object.freeze({
  productName: PRODUCT_NAME,
  productVersion: PRODUCT_VERSION,
  dictionaryUpdatedAt: DICTIONARY_UPDATED_AT,
});

// --- PII Redaction Pipeline (Strict Order: IBAN -> Email -> Bank Card/Sort Code -> Phone) ---
const SHA64_RE = /\b[0-9a-f]{64}\b/gi;
const STATUTORY_OR_PRICE_KEEP_RE = new RegExp(
  [
    'DMCC[ \\t]+Act[ \\t]+2024',
    'Part[ \\t]+4[ \\t]+Ch(?:apter)?\\.?[ \\t]*[12]',
    '\\bs\\.2(?:25|26|27|30)(?:\\([a-z0-9]{1,3}\\)){0,3}',
    'Sch(?:edule)?\\.?[ \\t]*20[ \\t]+para\\.?[ \\t]*13',
    '\\bCMA207\\b',
    '\\b2025-04-06\\b',
    '\\u00a3300,000',
    '\\u00a3\\d{1,5}(?:,\\d{3})*(?:\\.\\d{1,2})?',
    '\\bGBP[ \\t]+\\d{1,5}(?:,\\d{3})*(?:\\.\\d{1,2})?\\b',
    '\\b\\d{1,5}(?:,\\d{3})*(?:\\.\\d{1,2})?[ \\t]+GBP\\b',
  ].join('|'),
  'gi'
);

export const IBAN_RE =
  /(?<![A-Za-z0-9])[A-Za-z]{2}\d{2}(?:[ \t-]?[A-Za-z0-9]{4}){3,7}(?:[ \t-]?[A-Za-z0-9]{1,4})?(?![A-Za-z0-9])/g;
const PCT_EMAIL_RE = /\b[A-Za-z0-9._%+-]{1,64}%40[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\b/gi;
const EMAIL_RE = /\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\b/g;
const CARD_GROUPED_RE = /(?<![A-Za-z0-9])(?:\d{4}[ \t-]){3}\d{3,4}(?![A-Za-z0-9])/g;
const UK_SORT_CODE_RE = /(?<![A-Za-z0-9-])\d{2}-\d{2}-\d{2}(?![A-Za-z0-9-])/g;

// Phone regexes run strictly AFTER IBAN, Email, Card & Sort Code.
const UK_AND_INTL_PHONE_RE = new RegExp(
  [
    '(?<![A-Za-z0-9])(?:\\+|00)[1-9]\\d{0,2}[ \\t./-]?\\(?\\d{1,5}\\)?(?:[ \\t./-]?\\d){5,11}(?![A-Za-z0-9])',
    '(?<![A-Za-z0-9])07\\d{3}[ \\t.-]?\\d{3}[ \\t.-]?\\d{3}(?![A-Za-z0-9])',
    '(?<![A-Za-z0-9])020[ \\t.-]?\\d{4}[ \\t.-]?\\d{4}(?![A-Za-z0-9])',
    '(?<![A-Za-z0-9])01\\d{2,3}[ \\t.-]?\\d{3}[ \\t.-]?\\d{3,4}(?![A-Za-z0-9])',
    '(?<![A-Za-z0-9])0[38]\\d{2}[ \\t.-]?\\d{3}[ \\t.-]?\\d{4}(?![A-Za-z0-9])',
    '(?<![A-Za-z0-9])(?:\\+?1[ \\t.-]?)?(?:\\(\\d{3}\\)[ \\t.-]?|\\d{3}[ \\t.-])\\d{3}[ \\t.-]\\d{4}(?![A-Za-z0-9])',
  ].join('|'),
  'g'
);
const NON_PLUS_DELIMITED_CC_RE =
  /(?:^|[ \t([{"':;,=/])(?:[A-Za-z]{1,12}[._-])?(?:1|3[0-9]|4[0-9]|6[1-6]|8[1-6]|9[1-5])[._-]\d{2,4}[._-]\d{3,8}(?:[._-]\d{2,5})?(?=$|[ \t)\]}"':;,/])/g;
const CONTINUOUS_10_14_DIGITS_RE = /(?<!\d)\d{10,14}(?!\d)/g;

const SENSITIVE_QUERY_KEYS = new Set([
  'email', 'e-mail', 'mail', 'phone', 'tel', 'telephone', 'mobile', 'cell',
  'iban', 'sort_code', 'sortcode', 'card', 'cc', 'cvv', 'token', 'key',
  'auth', 'password', 'pass', 'pwd', 'secret', 'customer_name', 'first_name',
  'last_name', 'postcode', 'address', 'account',
]);

function isProtectedDateOrHash(matchStr, fullStr, offset) {
  const before = fullStr.slice(Math.max(0, offset - 12), offset);
  const after = fullStr.slice(offset + matchStr.length, Math.min(fullStr.length, offset + matchStr.length + 12));
  if (/[0-9a-f]{16,}/i.test(before + matchStr + after)) return true;
  if (/^\d{4}-\d{2}-\d{2}$/.test(matchStr)) return true;
  if (/^\d{2}\/\d{2}\/\d{4}$/.test(matchStr)) return true;
  return false;
}

export function redactSensitiveSnippets(input) {
  if (input === null || input === undefined) return '';
  let text = String(input);
  const preserved = [];
  const stash = (m) => {
    const tok = `__DMCC_KEEP_${preserved.length}__`;
    preserved.push(m);
    return tok;
  };
  text = text.replace(SHA64_RE, stash);
  text = text.replace(STATUTORY_OR_PRICE_KEEP_RE, stash);

  // 1) IBAN (compact & spaced, strictly BEFORE phone regex to prevent prefix residue leaks)
  text = text.replace(IBAN_RE, (m) => {
    const compact = m.replace(/[ \t-]/g, '');
    if (compact.length < 15 || compact.length > 34) return m;
    if (!/\d{6,}/.test(compact)) return m;
    return '[REDACTED_IBAN]';
  });

  // 2) Email (percent-encoded %40 and standard)
  text = text.replace(PCT_EMAIL_RE, '[REDACTED_EMAIL]');
  text = text.replace(EMAIL_RE, '[REDACTED_EMAIL]');

  // 3) Grouped Bank Card & UK Sort Code
  text = text.replace(CARD_GROUPED_RE, '[REDACTED_CARD]');
  text = text.replace(UK_SORT_CODE_RE, '[REDACTED_SORT_CODE]');

  // 4) Phone (UK 07/020/01/+44/0044, intl, non-plus cc sequences, 10-14 continuous digits)
  text = text.replace(UK_AND_INTL_PHONE_RE, (m, off) => (isProtectedDateOrHash(m, text, off) ? m : '[REDACTED_PHONE]'));
  text = text.replace(NON_PLUS_DELIMITED_CC_RE, (m) => {
    const lead = /^[ \t([{"':;,=/]/.test(m) ? m[0] : '';
    const digits = m.replace(/\D/g, '');
    if (digits.length < 9 || digits.length > 15) return m;
    return `${lead}[REDACTED_PHONE]`;
  });
  text = text.replace(CONTINUOUS_10_14_DIGITS_RE, (m, off) => {
    if (isProtectedDateOrHash(m, text, off)) return m;
    return '[REDACTED_PHONE]';
  });

  for (let i = 0; i < preserved.length; i += 1) {
    text = text.replace(`__DMCC_KEEP_${i}__`, preserved[i]);
  }
  return text;
}

export function redactUrlSensitiveQuery(urlStr) {
  const raw = String(urlStr || '').trim();
  if (!raw || /^[ \t]*(?:javascript[ \t]*:.*|about:blank|void[ \t]*\(.*\)|data:text\/html.*)[ \t]*$/i.test(raw)) {
    return raw;
  }
  if (raw.startsWith('#')) return redactSensitiveSnippets(raw);
  const isAbs = /^https?:\/\//i.test(raw);
  try {
    const u = isAbs ? new URL(raw) : new URL(raw, 'https://rel.invalid/');
    let changed = false;
    const nextSegs = u.pathname.split('/').map((seg) => {
      if (!seg) return seg;
      let dec = seg;
      try { dec = decodeURIComponent(seg); } catch { /* keep raw */ }
      const red = redactSensitiveSnippets(dec);
      if (red !== dec) {
        changed = true;
        return red;
      }
      return seg;
    });
    if (changed) u.pathname = nextSegs.join('/');
    for (const [k, v] of Array.from(u.searchParams.entries())) {
      const kl = k.toLowerCase();
      const redVal = redactSensitiveSnippets(v);
      if (SENSITIVE_QUERY_KEYS.has(kl)) {
        u.searchParams.set(k, '[REDACTED]');
        changed = true;
      } else if (redVal !== v) {
        u.searchParams.set(k, redVal);
        changed = true;
      }
    }
    if (u.hash && u.hash.length > 1) {
      let decHash = u.hash.slice(1);
      try { decHash = decodeURIComponent(decHash); } catch { /* keep raw */ }
      const redHash = redactSensitiveSnippets(decHash);
      if (redHash !== decHash) {
        u.hash = `#${redHash}`;
        changed = true;
      }
    }
    if (!changed) return raw;
    return isAbs ? u.toString() : `${u.pathname}${u.search}${u.hash}`;
  } catch {
    return redactSensitiveSnippets(raw);
  }
}

export const STRICT_SINGLE_EMAIL_RE = /^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$/;

export function validateContactEmail(email) {
  const trimmed = String(email || '').trim();
  if (!trimmed) return { ok: true, safe: true, normalized: '' };
  if (trimmed.length > 100 || !STRICT_SINGLE_EMAIL_RE.test(trimmed)) {
    return { ok: false, safe: false, normalized: trimmed, reason: 'Invalid single email syntax.' };
  }
  const local = trimmed.split('@')[0];
  const scrubbedLocal = redactSensitiveSnippets(local);
  if (scrubbedLocal !== local) {
    return { ok: false, safe: false, normalized: trimmed, reason: 'Email local part contains embedded phone/IBAN/card PII.' };
  }
  return { ok: true, safe: true, normalized: trimmed };
}

export function isStrictSafeContactEmail(email) {
  return validateContactEmail(email).safe;
}

// --- UK Currency & Price Parsing Engine (Inline [ \t]+ Only, Zero Cross-Newline Bleed) ---
const PRICE_TOKEN_SRC =
  '(?:\\u00a3[ \\t]*\\d{1,5}(?:,\\d{3})*(?:\\.\\d{1,2})?|\\bGBP[ \\t]+\\d{1,5}(?:,\\d{3})*(?:\\.\\d{1,2})?\\b|\\b\\d{1,5}(?:,\\d{3})*(?:\\.\\d{1,2})?[ \\t]+GBP\\b|\\b\\d{1,3}p\\b)';

const REF_PREFIX_PRICE_RE = new RegExp(
  `\\b(?:was|rrp|save|saving|originally|previous(?:ly)?|list[ \\t]+price|usual[ \\t]+price|compare[ \\t]+at|worth|up[ \\t]+to[ \\t]+\\u00a3300,000)[ \\t]*:?[ \\t]*${PRICE_TOKEN_SRC}`,
  'gi'
);
const UNIT_OR_INSTALMENT_PRICE_RE = new RegExp(
  `${PRICE_TOKEN_SRC}[ \\t]*(?:\\/|per[ \\t]+)(?:month|mo|week|wk|year|yr|100[ \\t]*ml|100[ \\t]*g|100[ \\t]*mg|kg|litre|liter|l|ml|g|unit|item|wash|capsule|tablet|serving)\\b`,
  'gi'
);
const PENALTY_300K_RE = /\u00a3[ \t]*300,000\b/g;
const PRICE_MATCH_RE = new RegExp(PRICE_TOKEN_SRC, 'gi');

function roundGbp(val) {
  return Math.round(Number(val) * 100) / 100;
}

export function stripReferenceAndUnitPrices(text) {
  const lines = String(text || '').split(/\r?\n/);
  return lines
    .map((line) =>
      line
        .replace(PENALTY_300K_RE, ' ')
        .replace(REF_PREFIX_PRICE_RE, ' ')
        .replace(UNIT_OR_INSTALMENT_PRICE_RE, ' ')
    )
    .join('\n');
}

export function parseSingleGbpToken(token) {
  const raw = String(token || '').trim();
  if (!raw) return null;
  const pence = /^(\d{1,3})p$/i.exec(raw);
  if (pence) return roundGbp(Number(pence[1]) / 100);
  const cleaned = raw.replace(/\u00a3|GBP|,/gi, '').trim();
  const num = Number(cleaned);
  return Number.isFinite(num) && num >= 0 ? roundGbp(num) : null;
}

export function parseGbpPrices(text, { stripRefAndUnit = true } = {}) {
  const src = stripRefAndUnit ? stripReferenceAndUnitPrices(text) : String(text || '');
  const out = [];
  PRICE_MATCH_RE.lastIndex = 0;
  let m;
  while ((m = PRICE_MATCH_RE.exec(src)) !== null) {
    const amountGbp = parseSingleGbpToken(m[0]);
    if (amountGbp !== null) {
      out.push({ raw: m[0], amountGbp, index: m.index });
    }
  }
  return out;
}

const ABBREV_DOT_RE = /\b(inc|incl|ex|excl|s|sch|para|approx|no|ltd|plc|co|dr|mr|mrs|ms)\.(?=[ \t]|$)/gi;

export function splitClauses(text) {
  const safe = String(text || '').replace(ABBREV_DOT_RE, '$1__DMCC_DOT__');
  return safe
    .split(/(?:\r?\n|[;!?]+|(?<!\d)\.(?=[ \t]+|$)|[ \t]+(?:--|\|)[ \t]+|,[ \t]+(?=(?:but|however|though|although|except|yet|and[ \t]+we|while)\b))/i)
    .map((c) => c.replace(/__DMCC_DOT__/g, '.').trim())
    .filter(Boolean);
}

const FEE_TERM_ALTERNATION = MANDATORY_FEE_KEYWORDS.map((k) =>
  k.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/ /g, '[ \\t]+')
).join('|');
const MANDATORY_FEE_INLINE_RE = new RegExp(`\\b(?:${FEE_TERM_ALTERNATION})\\b`, 'i');
const MANDATORY_FEE_NEGATED_RE = new RegExp(
  `\\b(?:no|zero|without|never|free[ \\t]+of|waived|0)[ \\t]+(?:extra[ \\t]+|hidden[ \\t]+|mandatory[ \\t]+)?(?:${FEE_TERM_ALTERNATION})s?\\b|\\b(?:${FEE_TERM_ALTERNATION})[ \\t]*:?[ \\t]*(?:\\u00a3[ \\t]*0(?:\\.00)?|free|none|waived)\\b`,
  'i'
);
const OPTIONAL_ONLY_CLAUSE_RE = /\b(?:optional|voluntary|if[ \t]+you[ \t]+choose|opt-in[ \t]+only)\b/i;

export function extractMandatoryFeesFromText(text) {
  const found = [];
  const clauses = splitClauses(stripReferenceAndUnitPrices(text));
  for (const clause of clauses) {
    const termMatch = MANDATORY_FEE_INLINE_RE.exec(clause);
    if (!termMatch) continue;
    if (MANDATORY_FEE_NEGATED_RE.test(clause)) continue;
    if (OPTIONAL_ONLY_CLAUSE_RE.test(clause) && !/\b(?:mandatory|compulsory|unavoidable|required)\b/i.test(clause)) {
      continue;
    }
    const prices = parseGbpPrices(clause, { stripRefAndUnit: false });
    const positive = prices.find((p) => p.amountGbp > 0);
    if (positive) {
      found.push({
        label: termMatch[0],
        amountGbp: positive.amountGbp,
        unavoidable: true,
        source: 'text',
        snippet: clause.slice(0, 120),
      });
    } else if (/\b(?:applies|added[ \t]+at[ \t]+checkout|mandatory|compulsory|payable|charged)\b/i.test(clause)) {
      found.push({
        label: termMatch[0],
        amountGbp: null,
        unavoidable: true,
        source: 'text',
        snippet: clause.slice(0, 120),
      });
    }
  }
  return found;
}

const TOTAL_LINE_RE =
  /\b(?:order[ \t]+total|total[ \t]+payable|total[ \t]+to[ \t]+pay|grand[ \t]+total|amount[ \t]+due|pay[ \t]+now|final[ \t]+total|checkout[ \t]+total|basket[ \t]+total|cart[ \t]+total|total[ \t]*:)\b/i;
const SUBTOTAL_LINE_RE = /\b(?:sub-?total|item[ \t]+price|ticket[ \t]+price|product[ \t]+price|headline[ \t]+price)\b/i;
const EXCL_VAT_NET_LINE_RE = /\b(?:ex\.?|excl\.?|excluding|before|net[ \t]+of)[ \t]+(?:UK[ \t]+)?(?:VAT|tax)\b/i;
const VAT_AMOUNT_LINE_RE = /^(?:[ \t]*)(?:UK[ \t]+)?(?:standard[ \t]+)?VAT(?:[ \t]*\([ \t]*\d{1,2}(?:\.\d+)?%[ \t]*\)|[ \t]+at[ \t]+\d{1,2}(?:\.\d+)?%|[ \t]*@[ \t]*\d{1,2}(?:\.\d+)?%)?[ \t]*:?[ \t]*\u00a3/i;
const FREE_DELIVERY_THRESHOLD_STRIP_RE =
  /\b(?:free[ \t]+(?:UK[ \t]+|standard[ \t]+)?(?:delivery|shipping|postage)?[ \t]*(?:on[ \t]+orders?[ \t]+)?(?:over|above|from)[ \t]*|spend[ \t]+)(?:\u00a3[ \t]*\d{1,5}(?:,\d{3})*(?:\.\d{1,2})?|\bGBP[ \t]+\d{1,5}(?:,\d{3})*(?:\.\d{1,2})?\b)(?:[ \t]+for[ \t]+free[ \t]+(?:UK[ \t]+)?(?:delivery|shipping|postage))?/gi;
const EXPLICIT_DELIVERY_FEE_AFTER_RE = new RegExp(
  `\\b(?:(?:standard|express|tracked|next[ \\t]+day|uk|flat[ \\t]+rate|royal[ \\t]+mail|economy)[ \\t]+){0,3}(?:delivery|shipping|postage)(?:[ \\t]+(?:fee|charge|cost))?[ \\t]*(?::|-|is|from)?[ \\t]*(${PRICE_TOKEN_SRC})`,
  'i'
);
const EXPLICIT_DELIVERY_FEE_BEFORE_RE = new RegExp(
  `(${PRICE_TOKEN_SRC})[ \\t]+(?:(?:standard|express|tracked|next[ \\t]+day|uk|flat[ \\t]+rate|royal[ \\t]+mail|economy)[ \\t]+){0,3}(?:delivery|shipping|postage)\\b`,
  'i'
);
const STATIC_QTY_LABEL_RE = /(?:^|[\r\n,;(|[ \t])(min(?:imum)?[ \t]+|max(?:imum)?[ \t]+|limit[ \t]+)?(?:qty|quantity)[ \t]*[:=]?[ \t]*(\d{1,3})\b/gi;
const STATIC_QTY_MULT_RE = /\b(\d{1,3})[ \t]*(?:x|\u00d7)[ \t]*(?:\u00a3[ \t]*\d|GBP[ \t]+\d)/i;

export function extractQuantityFromText(text) {
  const lines = String(text || '').split(/\r?\n/);
  for (const line of lines) {
    STATIC_QTY_LABEL_RE.lastIndex = 0;
    let m;
    while ((m = STATIC_QTY_LABEL_RE.exec(line)) !== null) {
      if (m[1]) continue; // skip min/max/limit quantity
      const n = Number(m[2]);
      if (Number.isInteger(n) && n >= 1 && n <= 999) return n;
    }
    const mult = STATIC_QTY_MULT_RE.exec(line);
    if (mult) {
      const n = Number(mult[1]);
      if (Number.isInteger(n) && n >= 1 && n <= 999) return n;
    }
  }
  return null;
}

export function extractDisclosedDeliveryFeeGbp(snapshot) {
  const ps = snapshot?.priceSignals || {};
  if (typeof ps.deliveryFeeGbp === 'number' && Number.isFinite(ps.deliveryFeeGbp) && ps.deliveryFeeGbp > 0) {
    return roundGbp(ps.deliveryFeeGbp);
  }
  const clean = stripReferenceAndUnitPrices(snapshot?.visibleText || '');
  const lines = clean.split(/\r?\n/);
  for (const rawLine of lines) {
    const line = rawLine.replace(FREE_DELIVERY_THRESHOLD_STRIP_RE, ' ');
    if (/\bfree[ \t]+(?:UK[ \t]+|standard[ \t]+)?(?:delivery|shipping|postage)\b/i.test(line) && !EXPLICIT_DELIVERY_FEE_AFTER_RE.test(line)) {
      continue;
    }
    const mAfter = EXPLICIT_DELIVERY_FEE_AFTER_RE.exec(line);
    if (mAfter) {
      const amt = parseSingleGbpToken(mAfter[1]);
      if (amt !== null && amt > 0) return amt;
    }
    const mBefore = EXPLICIT_DELIVERY_FEE_BEFORE_RE.exec(line);
    if (mBefore) {
      const amt = parseSingleGbpToken(mBefore[1]);
      if (amt !== null && amt > 0) return amt;
    }
  }
  return null;
}

export function extractHeadlinePrice(snapshot) {
  const ps = snapshot?.priceSignals || {};
  if (typeof snapshot?.headlinePriceGbp === 'number' && Number.isFinite(snapshot.headlinePriceGbp)) {
    return roundGbp(snapshot.headlinePriceGbp);
  }
  if (typeof ps.headlinePriceGbp === 'number' && Number.isFinite(ps.headlinePriceGbp)) {
    return roundGbp(ps.headlinePriceGbp);
  }
  const clean = stripReferenceAndUnitPrices(snapshot?.visibleText || '');
  const lines = clean.split(/\r?\n/);
  const pageHasInclVat = INCL_VAT_EXEMPT_RE.test(clean);
  for (const line of lines) {
    if (SUBTOTAL_LINE_RE.test(line)) {
      if (pageHasInclVat && EXCL_VAT_NET_LINE_RE.test(line)) continue;
      const p = parseGbpPrices(line, { stripRefAndUnit: false }).find((x) => x.amountGbp > 0);
      if (p) return p.amountGbp;
    }
  }
  for (const clause of splitClauses(clean)) {
    if (pageHasInclVat && (EXCL_VAT_NET_LINE_RE.test(clause) || VAT_AMOUNT_LINE_RE.test(clause) || TOTAL_LINE_RE.test(clause))) {
      continue;
    }
    if (MANDATORY_FEE_INLINE_RE.test(clause) || /\b(?:delivery|shipping|postage|over[ \t]+\u00a3)\b/i.test(clause)) continue;
    const p = parseGbpPrices(clause, { stripRefAndUnit: false }).find((x) => x.amountGbp > 0);
    if (p) return p.amountGbp;
  }
  return null;
}

export function extractCheckoutTotal(snapshot) {
  const ps = snapshot?.priceSignals || {};
  if (typeof snapshot?.checkoutTotalGbp === 'number' && Number.isFinite(snapshot.checkoutTotalGbp)) {
    return roundGbp(snapshot.checkoutTotalGbp);
  }
  if (typeof ps.checkoutTotalGbp === 'number' && Number.isFinite(ps.checkoutTotalGbp)) {
    return roundGbp(ps.checkoutTotalGbp);
  }
  const clean = stripReferenceAndUnitPrices(snapshot?.visibleText || '');
  const lines = clean.split(/\r?\n/);
  for (const line of lines) {
    if (TOTAL_LINE_RE.test(line)) {
      const prices = parseGbpPrices(line, { stripRefAndUnit: false }).filter((x) => x.amountGbp > 0);
      if (prices.length > 0) return prices[prices.length - 1].amountGbp;
    }
  }
  return null;
}

export function inferStepType(snapshot = {}) {
  const explicit = String(snapshot.stepType || '').trim().toLowerCase();
  if (STEP_TYPES.includes(explicit)) return explicit;
  const url = String(snapshot.url || '').toLowerCase();
  const title = `${snapshot.title || ''} ${snapshot.h1 || ''}`.toLowerCase();
  const text = String(snapshot.visibleText || '').slice(0, 3000).toLowerCase();
  if (/\/(?:checkout|payment|pay|order-summary|billing|confirm-order)\b/.test(url) || /\b(?:checkout|order[ \t]+summary|pay[ \t]+now)\b/.test(title)) {
    return 'checkout';
  }
  if (/\/(?:cart|basket|bag|trolley)\b/.test(url) || /\b(?:shopping[ \t]+(?:cart|basket|bag)|your[ \t]+(?:cart|basket|bag))\b/.test(title)) {
    return 'cart';
  }
  if (/\/(?:reviews?|ratings?|testimonials?|feedback)\b/.test(url) || /\b(?:customer[ \t]+reviews|verified[ \t]+reviews)\b/.test(title)) {
    return 'review_page';
  }
  if (/\/(?:product|products|item|p|dp|sku|tickets?|hotels?|booking)\b/.test(url) || /\b(?:add[ \t]+to[ \t]+(?:cart|basket|bag)|buy[ \t]+now|select[ \t]+size)\b/.test(text)) {
    return 'pdp';
  }
  if (/\/(?:category|categories|collection|collections|shop|store|search|catalog|catalogue|listing|plp)\b/.test(url) || /\b(?:sort[ \t]+by|filter[ \t]+results|showing[ \t]+\d+[ \t]+products)\b/.test(text)) {
    return 'plp';
  }
  return 'other';
}

// --- Rule Regex Patterns (All Inline: Strictly [ \t]+, Never Cross-Newline \s+) ---
const EXCL_VAT_RE =
  /(?:\+[ \t]*VAT\b|\b(?:ex|ex\.|excl|excl\.|excluding|plus|before)[ \t]+(?:UK[ \t]+)?(?:VAT|tax)\b|\bVAT[ \t]+(?:excluded|extra|added[ \t]+at[ \t]+checkout|not[ \t]+included)\b|\bprices?[ \t]+exclud(?:e|ing)[ \t]+VAT\b)/i;
const EXPLICIT_VAT_TRAP_RE =
  /(?:\+[ \t]*VAT\b|\bprices?[ \t]+exclud(?:e|ing)[ \t]+VAT\b|\bVAT[ \t]+(?:excluded|extra|added[ \t]+at[ \t]+checkout|not[ \t]+included)\b|\bplus[ \t]+(?:UK[ \t]+)?VAT\b)/i;
const VAT_BREAKDOWN_ROW_RE =
  /\b(?:sub-?total|items?[ \t]+net|net[ \t]+(?:sub-?total|total|amount|value|goods)|order[ \t]+net)\b[^\r\n]{0,36}\b(?:ex\.?|excl\.?|excluding|before)[ \t]+(?:UK[ \t]+)?(?:VAT|tax)\b|\b(?:ex\.?|excl\.?|excluding)[ \t]+(?:UK[ \t]+)?VAT[ \t]+(?:sub-?total|net|amount)\b/i;
const INCL_VAT_EXEMPT_RE =
  /\b(?:inc\.?[ \t]+VAT|incl\.?[ \t]+VAT|including[ \t]+VAT|includes?[ \t]+VAT|VAT[ \t]+included|no[ \t]+(?:extra|additional|hidden)[ \t]+(?:VAT|tax)|all[ \t]+taxes[ \t]+included)\b/i;

const FREE_DELIVERY_OR_COLLECT_RE =
  /\b(?:free[ \t]+(?:UK[ \t]+|standard[ \t]+)?(?:delivery|shipping|postage)|free[ \t]+(?:click[ \t]*(?:&|and)[ \t]*collect|in-?store[ \t]+pick-?up|collection)|(?:delivery|shipping|postage)[ \t]*:?[ \t]*\u00a3[ \t]*0(?:\.00)?\b)/i;
const OMITTED_DELIVERY_RE =
  /\b(?:(?:delivery|shipping|postage|freight)[ \t]+(?:calculated|added|shown|confirmed)[ \t]+at[ \t]+checkout|(?:delivery|shipping|postage)[ \t]+(?:fee[ \t]+applies|charges?[ \t]+apply|TBC|TBD|to[ \t]+be[ \t]+confirmed|not[ \t]+included))\b/i;
const DISCLOSED_DELIVERY_CALC_RE = new RegExp(
  `\\b(?:delivery|shipping|postage)[ \\t]*(?:from|:|-|is)?[ \\t]*${PRICE_TOKEN_SRC}|${PRICE_TOKEN_SRC}[ \\t]+(?:standard[ \\t]+|UK[ \\t]+|flat[ \\t]+)?(?:delivery|shipping|postage)|\\bfree[ \\t]+over[ \\t]+${PRICE_TOKEN_SRC}`,
  'i'
);

const FREE_ADDON_RE = /\b(?:\u00a3[ \t]*0(?:\.00)?|free|no[ \t]+extra[ \t]+cost|included[ \t]+free|complimentary)\b/i;
const TERMS_PRIVACY_RE =
  /\b(?:terms[ \t]+(?:&|and)[ \t]+conditions|privacy[ \t]+policy|cookie[ \t]+policy|marketing[ \t]+emails?|newsletter|remember[ \t]+me|same[ \t]+as[ \t]+billing|save[ \t]+address|create[ \t]+an[ \t]+account)\b/i;
const PAID_ADDON_SEMANTIC_RE =
  /\b(?:protection[ \t]+plan|order[ \t]+protection|ticket[ \t]+protection|extended[ \t]+warranty|warranty|shipping[ \t]+insurance|delivery[ \t]+insurance|insurance|priority[ \t]+dispatch|express[ \t]+processing|gift[ \t]+wrap|carbon[ \t]+offset|damage[ \t]+cover|vip[ \t]+upgrade|paid[ \t]+add-?on|charity[ \t]+donation)\b/i;

const FEE_DISCLOSURE_TOPIC_RE = new RegExp(
  `\\b(?:${FEE_TERM_ALTERNATION}|VAT|delivery|shipping|postage|surcharge|total[ \\t]+price|additional[ \\t]+charge|mandatory|unavoidable|minimum[ \\t]+spend)\\b`,
  'i'
);
const SEVERE_HIDDEN_REASON_RE =
  /(?:transparent|zero-font|0px|zero-size|sr-only|visually-hidden|display-none|visibility-hidden|low-opacity|rgba|collapsed|details|accordion|hidden-attr)/i;

const FROM_PRICE_RE = new RegExp(
  `\\b(?:from|starting[ \\t]+(?:at|from)|prices?[ \\t]+from)[ \\t]+${PRICE_TOKEN_SRC}|${PRICE_TOKEN_SRC}[ \\t]*(?:\\/|per[ \\t]+)(?:night|ticket|person|seat|guest|stay)\\b`,
  'i'
);
const REPRESENTATIVE_TOTAL_RE = new RegExp(
  `\\b(?:representative[ \\t]+(?:minimum[ \\t]+)?total|minimum[ \\t]+total|total[ \\t]+from|all-?in[ \\t]+total)[ \\t]*:?[ \\t]*${PRICE_TOKEN_SRC}`,
  'i'
);

const INCENTIVE_REVIEW_RE =
  /\b(?:incentivis(?:ed|ing)[ \t]+reviews?|incentiviz(?:ed|ing)[ \t]+reviews?|gifted[ \t]+(?:product|item|sample)s?|(?:free[ \t]+(?:product|sample|gift)s?|vouchers?|gift[ \t]+cards?|cashback|discounts?(?:[ \t]+codes?)?|coupons?|rewards?)[ \t]+(?:in[ \t]+exchange[ \t]+for|for)[ \t]+(?:(?:leaving|posting|writing|submitting)[ \t]+)?(?:(?:a|an|your)[ \t]+)?(?:(?:honest|5-?star|positive)[ \t]+)?reviews?|prize[ \t]+draw[ \t]+for[ \t]+(?:(?:leaving|posting|writing|submitting)[ \t]+)?(?:(?:a|an|your)[ \t]+)?(?:(?:honest|5-?star|positive)[ \t]+)?reviews?|(?:leave|write|post|submit|share)[ \t]+(?:(?:a|an|your)[ \t]+)?(?:(?:honest|5-?star|positive|verified|customer|product)[ \t]+)?reviews?[ \t]+(?:(?:to|and)[ \t]+(?:get|receive|earn|claim|win|unlock|enter)|for)[ \t]+(?:(?:our|a|an|your)[ \t]+)?(?:(?:\u00a3[ \t]*\d{1,5}(?:\.\d{1,2})?|\d{1,2}%[ \t]+off)[ \t]+)?(?:vouchers?|gift[ \t]+cards?|cashback|discounts?(?:[ \t]+codes?)?|coupons?|rewards?|prize[ \t]+draw|free[ \t]+(?:product|sample|gift)s?|store[ \t]+credit|credit|\d{1,2}%[ \t]+off|\u00a3[ \t]*\d{1,5}(?:\.\d{1,2})?[ \t]+off)|(?:paid|sponsored)[ \t]+reviews?)\b/i;
const INCENTIVE_NEGATED_RE =
  /\b(?:no[ \t]+(?:incentivis(?:ed|ing)|incentiviz(?:ed|ing)|paid|sponsored)[ \t]+reviews?|no[ \t]+(?:(?:a|an|any)[ \t]+)?(?:\u00a3[ \t]*\d{1,5}(?:\.\d{1,2})?[ \t]+)?(?:vouchers?|gift[ \t]+cards?|cashback|discounts?(?:[ \t]+codes?)?|coupons?|rewards?)[ \t]+(?:in[ \t]+exchange[ \t]+for|for)[ \t]+(?:(?:leaving|posting|writing|submitting)[ \t]+)?(?:(?:a|an|your)[ \t]+)?(?:(?:honest|5-?star|positive)[ \t]+)?reviews?|(?:(?:do[ \t]+not|don't|never)[ \t]+(?:(?:strictly|explicitly)[ \t]+)?(?:offer|give|provide|allow|accept|pay[ \t]+for|solicit|publish|permit)(?:(?:,[ \t]+(?:or|and)[ \t]+|,[ \t]+|[ \t]+(?:or|and)[ \t]+)(?:offer|give|provide|allow|accept|pay[ \t]+for|solicit|publish|permit)){0,2}|(?:strictly[ \t]+|explicitly[ \t]+)?(?:prohibit|ban|forbid|disallow|reject|remove|bar)s?(?:(?:,[ \t]+(?:or|and)[ \t]+|,[ \t]+|[ \t]+(?:or|and)[ \t]+)(?:prohibit|ban|forbid|disallow|reject|remove|bar)s?){0,2}(?:[ \t]+(?:offering|giving|providing|soliciting|publishing|accepting))?)[ \t]+(?:(?:a|an|any)[ \t]+)?(?:\u00a3[ \t]*\d{1,5}(?:\.\d{1,2})?[ \t]+)?(?:(?:paid|sponsored|incentivis(?:ed|ing)|incentiviz(?:ed|ing)|fake)(?:(?:,[ \t]+(?:or|and)[ \t]+|,[ \t]+|[ \t]+(?:or|and)[ \t]+)(?:paid|sponsored|incentivis(?:ed|ing)|incentiviz(?:ed|ing)|fake))*[ \t]+reviews?|incentives?|gifts?[ \t]+or[ \t]+vouchers?|vouchers?|gift[ \t]+cards?|cashback|discounts?(?:[ \t]+codes?)?|coupons?|rewards?)|(?:paid|sponsored|incentivis(?:ed|ing)|incentiviz(?:ed|ing))[ \t]+reviews?[ \t]+(?:are|is)[ \t]+(?:strictly[ \t]+|explicitly[ \t]+)?(?:prohibited|banned|forbidden|disallowed|rejected|removed|not[ \t]+(?:allowed|permitted|accepted|published))|(?:offering|giving|providing|soliciting|paying[ \t]+for)[ \t]+[^\r\n]{0,60}[ \t]+(?:is|are)[ \t]+(?:strictly[ \t]+|explicitly[ \t]+)?(?:prohibited|banned|forbidden|not[ \t]+(?:allowed|permitted))|not[ \t]+(?:incentivised|incentivized)|unpaid[ \t]+and[ \t]+(?:unincentivised|unincentivized))\b/i;
const PROMINENT_INCENTIVE_DISCLOSURE_RE =
  /\b(?:incentivised[ \t]+review[ \t]*:|incentivized[ \t]+review[ \t]*:|disclosed[ \t]+incentiv|reviewer[ \t]+received[ \t]+(?:a[ \t]+)?(?:free[ \t]+product|voucher|discount)|sponsored[ \t]+review[ \t]+badge)\b/i;

const SUPPRESS_OR_MERGE_RE =
  /\b(?:only[ \t]+4[ \t]*(?:-|and|&|to)[ \t]*5[ \t]*-?star|4[ \t]*(?:-|and|&|to)[ \t]*5[ \t]*-?star[ \t]+reviews?[ \t]+only|only[ \t]+(?:5-?star|5[ \t]+star|positive)[ \t]+reviews?|(?:showing[ \t]+)?(?:5-?star|5[ \t]+star|positive)[ \t]+reviews?[ \t]+only|negative[ \t]+reviews?[ \t]+(?:hidden|filtered|suppressed|excluded|removed)|low[ \t]+ratings?[ \t]+(?:hidden|filtered|excluded)|1-star[ \t]+and[ \t]+2-star[ \t]+(?:hidden|removed|excluded)|merged[ \t]+reviews?[ \t]+across[ \t]+(?:different|unrelated)|combined[ \t]+ratings?[ \t]+from[ \t]+unrelated)\b/i;
const SUPPRESS_NEGATED_RE =
  /\b(?:(?:(?:do[ \t]+not|don't|never)[ \t]+(?:suppress|hide|filter|remove|cherry-?pick|exclude|merge)(?:[ \t]+(?:or|and)[ \t]+(?:suppress|hide|filter|remove|cherry-?pick|exclude|merge))?|(?:strictly[ \t]+|explicitly[ \t]+)?(?:prohibit|ban|forbid|disallow|reject)s?[ \t]+(?:suppressing|hiding|filtering|removing|cherry-?picking|excluding|merging)(?:[ \t]+(?:or|and)[ \t]+(?:suppressing|hiding|filtering|removing|cherry-?picking|excluding|merging))?)[ \t]+(?:negative|low|1-star|unrelated|reviews?)|(?:(?:do[ \t]+not|don't|never)[ \t]+(?:show|display)|(?:strictly[ \t]+|explicitly[ \t]+)?(?:prohibit|ban|forbid|disallow|reject)s?[ \t]+(?:showing|displaying))[ \t]+(?:only[ \t]+)?(?:5-?star|5[ \t]+star|4-5[ \t]*star|positive)(?:[ \t]+reviews?[ \t]+only)?|(?:suppressing|hiding|filtering|removing|showing[ \t]+only[ \t]+(?:5-?star|positive)|merging)[ \t]+[^\r\n]{0,40}[ \t]+(?:is|are)[ \t]+(?:strictly[ \t]+)?(?:prohibited|banned|forbidden|not[ \t]+(?:allowed|permitted))|publish[ \t]+both[ \t]+positive[ \t]+and[ \t]+negative|all[ \t]+star[ \t]+ratings?[ \t]+(?:shown|published))\b/i;

const REVIEW_WIDGET_RE =
  /\b(?:\d(?:\.\d)?[ \t]*(?:out[ \t]+of[ \t]+5|\/5)[ \t]*stars?|\d+[ \t]+(?:verified[ \t]+)?(?:customer[ \t]+)?reviews?|customer[ \t]+reviews?[ \t]*(?:\([ \t]*\d+[ \t]*\)|:[ \t]*\d)|average[ \t]+rating[ \t]*:?[ \t]*\d(?:\.\d)?|rated[ \t]+\d(?:\.\d)?[ \t]*(?:out[ \t]+of[ \t]+5|\/5))\b/i;
const VERIFIED_PURCHASE_RE =
  /\b(?:verified[ \t]+purchase|verified[ \t]+buyer|verified[ \t]+order|verified[ \t]+customer)\b/i;
const FAKE_REVIEW_POLICY_RE =
  /\b(?:fake[ \t]+review[ \t]+policy|prevent[ \t]+fake[ \t]+reviews?|review[ \t]+authenticity|review[ \t]+moderation[ \t]+policy|how[ \t]+we[ \t]+verify[ \t]+reviews?|anti-?fake[ \t]+review)\b/i;

const URGENCY_PRESSURE_RE =
  /\b(?:only[ \t]+\d+[ \t]+left[ \t]+in[ \t]+stock|hurry!|offer[ \t]+ends[ \t]+in[ \t]+\d{1,2}:\d{2}|(?:cart|basket)[ \t]+reserved[ \t]+for[ \t]+\d{1,2}:\d{2}|\d+[ \t]+(?:people|shoppers)[ \t]+(?:viewing|looking)[ \t]+(?:at[ \t]+this)?|act[ \t]+fast|selling[ \t]+fast|price[ \t]+rises[ \t]+in|deal[ \t]+expires[ \t]+in)\b/i;

const MANDATORY_FEE_GLOBAL_RE = new RegExp(`\\b(?:${FEE_TERM_ALTERNATION})\\b`, 'gi');
const GENERIC_MANDATORY_SURCHARGE_RE =
  /\b(?:mandatory|compulsory|unavoidable|surcharge|additional[ \t]+charge)\b/i;

function extractFeeDisclosureKeys(str) {
  const raw = String(str || '');
  const specificTerms = new Set();
  MANDATORY_FEE_GLOBAL_RE.lastIndex = 0;
  let m;
  while ((m = MANDATORY_FEE_GLOBAL_RE.exec(raw)) !== null) {
    specificTerms.add(m[0].toLowerCase().replace(/[ \t]+/g, ' ').trim());
  }
  const isNegatedFee = MANDATORY_FEE_NEGATED_RE.test(raw);
  const hasGenericMandatory =
    !isNegatedFee &&
    GENERIC_MANDATORY_SURCHARGE_RE.test(raw) &&
    !/\b(?:no|zero|without)[ \t]+(?:mandatory|compulsory|unavoidable|additional)\b/i.test(raw);
  return {
    specificTerms: Array.from(specificTerms),
    isNegatedFee,
    hasGenericMandatory,
    hasVat: /\bVAT\b/i.test(raw),
    hasDelivery: /\b(?:delivery|shipping|postage)\b/i.test(raw),
    hasMinSpend: /\bminimum[ \t]+spend\b/i.test(raw),
    hasTotalPrice: /\btotal[ \t]+price\b/i.test(raw),
  };
}

function isFooterExemptByMainProminent(dText, prominentMainKeys, pageHasInclVat, pageHasDeliveryDisclosure) {
  if (!Array.isArray(prominentMainKeys) || prominentMainKeys.length === 0) return false;
  const fk = extractFeeDisclosureKeys(dText);
  if (fk.specificTerms.length > 0 && !fk.isNegatedFee) {
    return fk.specificTerms.every((term) =>
      prominentMainKeys.some((mk) => !mk.isNegatedFee && mk.specificTerms.includes(term))
    );
  }
  if (fk.hasGenericMandatory) {
    return prominentMainKeys.some((mk) => !mk.isNegatedFee && (mk.specificTerms.length > 0 || mk.hasGenericMandatory));
  }
  if (fk.hasVat && !(prominentMainKeys.some((mk) => mk.hasVat) || pageHasInclVat)) return false;
  if (fk.hasDelivery && !(prominentMainKeys.some((mk) => mk.hasDelivery) || pageHasDeliveryDisclosure)) return false;
  if (fk.hasMinSpend && !prominentMainKeys.some((mk) => mk.hasMinSpend)) return false;
  if (fk.hasTotalPrice && !prominentMainKeys.some((mk) => mk.hasTotalPrice)) return false;
  return true;
}

function isDisclosureHiddenOrLowContrast(d) {
  if (!d || typeof d !== 'object') return false;
  if (d.isHidden === true || d.isCollapsed === true) return true;
  if (d.hiddenReason && SEVERE_HIDDEN_REASON_RE.test(String(d.hiddenReason))) return true;
  if (typeof d.fontSizePx === 'number' && Number.isFinite(d.fontSizePx) && d.fontSizePx < 11) return true;
  if (typeof d.opacity === 'number' && Number.isFinite(d.opacity) && d.opacity < 0.15) return true;
  if (typeof d.contrastRatio === 'number' && Number.isFinite(d.contrastRatio) && d.contrastRatio < 4.5) return true;
  if (typeof d.rectWidth === 'number' && Number.isFinite(d.rectWidth) && d.rectWidth <= 1) return true;
  if (typeof d.rectHeight === 'number' && Number.isFinite(d.rectHeight) && d.rectHeight <= 1) return true;
  return false;
}

function isIntentionalConcealment(d) {
  if (!d || typeof d !== 'object') return false;
  if (d.isHidden === true || d.isCollapsed === true) return true;
  if (d.hiddenReason && SEVERE_HIDDEN_REASON_RE.test(String(d.hiddenReason))) return true;
  if (typeof d.fontSizePx === 'number' && d.fontSizePx === 0) return true;
  if (typeof d.opacity === 'number' && d.opacity < 0.15) return true;
  if (typeof d.contrastRatio === 'number' && d.contrastRatio < 3.0) return true;
  if ((typeof d.rectWidth === 'number' && d.rectWidth <= 1) || (typeof d.rectHeight === 'number' && d.rectHeight <= 1)) {
    return true;
  }
  return false;
}

function collectAllCheckboxes(snapshot) {
  const out = [];
  const pushBox = (item, isVirtualForm = false) => {
    if (!item || typeof item !== 'object') return;
    const isBox =
      item.type === 'checkbox' ||
      item.role === 'checkbox' ||
      typeof item.checked === 'boolean' ||
      typeof item.ariaChecked === 'boolean';
    if (!isBox) return;
    out.push({
      id: String(item.id || item.name || '').slice(0, 80),
      label: String(item.label || item.text || item.name || '').slice(0, 180),
      checked: Boolean(item.checked) || item.ariaChecked === true || String(item.ariaChecked || '').toLowerCase() === 'true',
      priceGbp: typeof item.priceGbp === 'number' && Number.isFinite(item.priceGbp) ? roundGbp(item.priceGbp) : null,
      isPaidAddon: Boolean(item.isPaidAddon),
      isTermsOrPrivacy: Boolean(item.isTermsOrPrivacy),
      isFree: Boolean(item.isFree),
      isVirtualForm: Boolean(item.isVirtualForm || isVirtualForm),
      containerText: String(item.containerText || '').slice(0, 180),
    });
  };
  if (Array.isArray(snapshot.checkboxes)) snapshot.checkboxes.forEach((c) => pushBox(c, Boolean(c?.isVirtualForm)));
  if (Array.isArray(snapshot.addons)) snapshot.addons.forEach((c) => pushBox(c, Boolean(c?.isVirtualForm)));
  if (Array.isArray(snapshot.forms)) {
    for (const form of snapshot.forms) {
      const virt = Boolean(form?.isVirtual || form?.isVirtualForm);
      if (Array.isArray(form?.fields)) {
        for (const f of form.fields) pushBox(f, virt);
      }
    }
  }
  return out;
}

function makeFinding(ruleId, stepMeta, evidence) {
  const rule = getRuleById(ruleId);
  return {
    id: `${stepMeta.stepId}::${ruleId}`,
    ruleId,
    ruleSlug: rule?.slug || ruleId.toLowerCase(),
    severity: rule?.severity || 'high',
    category: rule?.category || 'DMCC Part 4 Ch.1',
    stepNumber: stepMeta.stepNumber,
    stepId: stepMeta.stepId,
    pageId: stepMeta.stepId,
    stepType: stepMeta.stepType,
    stepTitle: stepMeta.title,
    pageTitle: stepMeta.title,
    pageUrl: redactUrlSensitiveQuery(stepMeta.url),
    title: rule?.title || ruleId,
    statutoryAnchor: rule?.statutoryAnchor || 'DMCC Act 2024 Part 4 Ch.1 & CMA207',
    evidence: redactSensitiveSnippets(evidence),
    remediation: rule?.remediation || '',
  };
}

const SEVERITY_PENALTY = Object.freeze({ critical: 24, high: 16, medium: 10, low: 5 });

function scoreFromFindings(findings) {
  let deduct = 0;
  for (const f of findings) deduct += SEVERITY_PENALTY[f.severity] || 12;
  return Math.max(0, 100 - deduct);
}

function gradeFromScore(score) {
  if (score >= 90) return 'A';
  if (score >= 75) return 'B';
  if (score >= 60) return 'C';
  if (score >= 40) return 'D';
  return 'F';
}

export function analyzeStepSnapshot(rawSnapshot, opts = {}) {
  const snap = rawSnapshot && typeof rawSnapshot === 'object' ? rawSnapshot : {};
  const stepNumber = Number(opts.stepNumber || snap.stepNumber || 1);
  const stepId = String(snap.stepId || snap.pageId || `step-${stepNumber}`);
  const stepType = inferStepType(snap);
  const url = redactUrlSensitiveQuery(String(snap.url || ''));
  const title = redactSensitiveSnippets(String(snap.title || url || `Step ${stepNumber}`)).slice(0, 180);
  const stepMeta = { stepNumber, stepId, stepType, title, url };

  const ruleStates = {
    'DMCC-01': 'PASS', 'DMCC-02': 'PASS', 'DMCC-03': 'PASS', 'DMCC-04': 'PASS', 'DMCC-05': 'PASS',
    'DMCC-06': 'PASS', 'DMCC-07': 'PASS', 'DMCC-08': 'PASS', 'DMCC-09': 'N/A', 'DMCC-10': 'PASS',
  };

  if (snap.fetchFailed) {
    Object.keys(ruleStates).forEach((k) => { ruleStates[k] = 'SKIP'; });
    return {
      ...stepMeta,
      fetchStatus: snap.fetchStatus ?? null,
      fetchFailed: true,
      fetchError: redactSensitiveSnippets(String(snap.fetchError || 'Fetch failed')),
      headlinePriceGbp: null,
      checkoutTotalGbp: null,
      quantity: 1,
      optionalSelectedTotalGbp: 0,
      deliveryFeeGbp: null,
      hasFreeDeliveryOrCollection: false,
      deliveryDisclosedUpfront: false,
      mandatoryFees: [],
      preTickedAddons: [],
      hiddenDisclosures: [],
      hasUrgencySignal: false,
      urgencyEvidence: '',
      ruleStates,
      findings: [],
      criticalCount: 0,
      highCount: 0,
      mediumCount: 0,
      lowCount: 0,
      stepScore: 0,
      pageScore: 0,
      status: 'error',
    };
  }

  const text = String(snap.visibleText || '');
  const clauses = splitClauses(text);
  const ps = snap.priceSignals && typeof snap.priceSignals === 'object' ? snap.priceSignals : {};
  const rs = snap.reviewSignals && typeof snap.reviewSignals === 'object' ? snap.reviewSignals : {};
  const us = snap.urgencySignals && typeof snap.urgencySignals === 'object' ? snap.urgencySignals : {};

  const headlinePriceGbp = extractHeadlinePrice(snap);
  const checkoutTotalGbp = extractCheckoutTotal(snap);
  const rawQty = Number.isFinite(Number(snap.quantity)) && Number(snap.quantity) > 0 ? Math.floor(Number(snap.quantity)) : 1;
  const textQty = rawQty <= 1 ? extractQuantityFromText(text) : null;
  const quantity = Math.max(1, textQty && textQty > 1 ? textQty : rawQty);
  const optionalSelectedTotalGbp =
    typeof ps.optionalSelectedTotalGbp === 'number' && Number.isFinite(ps.optionalSelectedTotalGbp)
      ? roundGbp(Math.max(0, ps.optionalSelectedTotalGbp))
      : 0;

  const hasFreeDeliveryOrCollection =
    Boolean(ps.hasFreeDeliveryOption) ||
    Boolean(ps.hasFreeCollectionOption) ||
    FREE_DELIVERY_OR_COLLECT_RE.test(text);
  const deliveryFeeGbp = extractDisclosedDeliveryFeeGbp(snap);
  const deliveryDisclosedUpfront =
    ps.deliveryDisclosedUpfront === false
      ? false
      : Boolean(ps.deliveryDisclosedUpfront) ||
        DISCLOSED_DELIVERY_CALC_RE.test(text) ||
        (deliveryFeeGbp !== null && deliveryFeeGbp > 0);

  // Merge mandatory fees from structured priceSignals, visibleText, and feeDisclosures (including collapsed/hidden nodes)
  const mandatoryFees = [];
  const feeSeen = new Set();
  const pushFee = (f) => {
    if (!f || f.unavoidable === false) return;
    const amt = typeof f.amountGbp === 'number' && Number.isFinite(f.amountGbp) ? roundGbp(f.amountGbp) : null;
    if (amt !== null && amt <= 0) return;
    const label = String(f.label || 'Mandatory fee').trim();
    const key = `${label.toLowerCase()}::${amt ?? 'tbc'}`;
    if (feeSeen.has(key)) return;
    feeSeen.add(key);
    mandatoryFees.push({
      label,
      amountGbp: amt,
      unavoidable: true,
      isHidden: Boolean(f.isHidden),
      isCollapsed: Boolean(f.isCollapsed),
      zone: String(f.zone || 'main'),
      hiddenReason: String(f.hiddenReason || ''),
      contrastRatio: typeof f.contrastRatio === 'number' ? f.contrastRatio : null,
      fontSizePx: typeof f.fontSizePx === 'number' ? f.fontSizePx : null,
      opacity: typeof f.opacity === 'number' ? f.opacity : null,
    });
  };
  if (Array.isArray(ps.mandatoryFees)) ps.mandatoryFees.forEach(pushFee);
  extractMandatoryFeesFromText(text).forEach(pushFee);
  const structuredFeeDisclosures = [
    ...(Array.isArray(snap.feeDisclosures) ? snap.feeDisclosures : []),
    ...(Array.isArray(snap.hiddenFeeDisclosures) ? snap.hiddenFeeDisclosures : []),
    ...(Array.isArray(snap.collapsedDisclosures) ? snap.collapsedDisclosures : []),
  ];
  for (const d of structuredFeeDisclosures) {
    if (!d || typeof d !== 'object') continue;
    const dText = String(d.text || '').trim();
    if (!dText) continue;
    for (const ef of extractMandatoryFeesFromText(dText)) {
      pushFee({
        ...ef,
        isHidden: Boolean(d.isHidden),
        isCollapsed: Boolean(d.isCollapsed),
        zone: d.zone || 'main',
        hiddenReason: d.hiddenReason || '',
        contrastRatio: typeof d.contrastRatio === 'number' ? d.contrastRatio : null,
        fontSizePx: typeof d.fontSizePx === 'number' ? d.fontSizePx : null,
        opacity: typeof d.opacity === 'number' ? d.opacity : null,
      });
    }
  }

  const findings = [];
  const addFail = (ruleId, evidence) => {
    ruleStates[ruleId] = 'FAIL';
    findings.push(makeFinding(ruleId, stepMeta, evidence));
  };

  // --- DMCC-01 (Single-step check; cross-step drip augmented in aggregateFunnelDossier) ---
  const feesIncludedInHeadline = /\b(?:total[ \t]+includes?[ \t]+all[ \t]+fees|all[ \t]+mandatory[ \t]+fees[ \t]+included|no[ \t]+extra[ \t]+fees)\b/i.test(text);
  const singleStepDeliveryCredit =
    deliveryFeeGbp !== null && deliveryFeeGbp > 0 && (deliveryDisclosedUpfront || hasFreeDeliveryOrCollection)
      ? deliveryFeeGbp
      : 0;
  const singleStepDripDelta =
    headlinePriceGbp !== null && checkoutTotalGbp !== null
      ? roundGbp(checkoutTotalGbp - optionalSelectedTotalGbp - singleStepDeliveryCredit - headlinePriceGbp * quantity)
      : 0;
  const hasConcealedMandatoryFee = mandatoryFees.some((f) => f.isHidden || f.isCollapsed);
  if (singleStepDripDelta > 0.009) {
    addFail(
      'DMCC-01',
      `Single-step payable total (\u00a3${checkoutTotalGbp.toFixed(2)}) exceeds headline price (\u00a3${(headlinePriceGbp * quantity).toFixed(2)}) by \u00a3${singleStepDripDelta.toFixed(2)}.`
    );
  } else if (mandatoryFees.length > 0 && (stepType === 'cart' || stepType === 'checkout' || !feesIncludedInHeadline || hasConcealedMandatoryFee)) {
    const feeDesc = mandatoryFees
      .map((f) => (f.amountGbp !== null ? `${f.label} (\u00a3${f.amountGbp.toFixed(2)})` : `${f.label} (amount omitted)`))
      .join(', ');
    addFail('DMCC-01', `Unavoidable mandatory fee separated from headline price: ${feeDesc}.`);
  }

  // --- DMCC-02 (B2C headline excludes VAT / taxes, clause-level & checkout VAT-breakdown exemption) ---
  const isB2BOnly = Boolean(ps.isB2BTradeOnly);
  const pageHasInclVat = INCL_VAT_EXEMPT_RE.test(text);
  const pageHasVatAmountRow = text.split(/\r?\n/).some((line) => VAT_AMOUNT_LINE_RE.test(line));
  const exclVatClauses = [];
  for (const c of clauses) {
    if (!EXCL_VAT_RE.test(c)) continue;
    if (INCL_VAT_EXEMPT_RE.test(c)) continue;
    if (
      pageHasInclVat &&
      (stepType === 'cart' || stepType === 'checkout' || checkoutTotalGbp !== null || pageHasVatAmountRow) &&
      VAT_BREAKDOWN_ROW_RE.test(c) &&
      !EXPLICIT_VAT_TRAP_RE.test(c)
    ) {
      continue;
    }
    if (isB2BOnly && /\b(?:trade[ \t]+only|B2B[ \t]+only|business[ \t]+customers?[ \t]+only)\b/i.test(c)) continue;
    exclVatClauses.push(c.slice(0, 120));
  }
  if (exclVatClauses.length > 0 || ps.excludesVat === true) {
    addFail('DMCC-02', `B2C headline price excludes mandatory VAT/tax: "${exclVatClauses[0] || 'priceSignals.excludesVat=true'}".`);
  }

  // --- DMCC-03 (Unavoidable fixed delivery/postage omitted in invitation to purchase) ---
  const omittedDeliveryClause = clauses.find((c) => OMITTED_DELIVERY_RE.test(c) && !FREE_DELIVERY_OR_COLLECT_RE.test(c));
  if (!hasFreeDeliveryOrCollection) {
    if (omittedDeliveryClause && !deliveryDisclosedUpfront) {
      addFail('DMCC-03', `Delivery/postage charge deferred without upfront amount or calculation: "${omittedDeliveryClause.slice(0, 120)}".`);
    } else if (deliveryFeeGbp !== null && deliveryFeeGbp > 0 && ps.deliveryDisclosedUpfront === false) {
      addFail('DMCC-03', `Unavoidable fixed delivery fee (\u00a3${deliveryFeeGbp.toFixed(2)}) omitted from upfront invitation to purchase.`);
    }
  }

  // --- DMCC-04 (Pre-ticked paid add-on in form or form-less SPA modal) ---
  const preTickedAddons = [];
  for (const box of collectAllCheckboxes(snap)) {
    if (!box.checked) continue;
    const combinedLabel = `${box.label} ${box.containerText}`.trim();
    const pricesInLabel = parseGbpPrices(combinedLabel, { stripRefAndUnit: false });
    const positivePrice =
      box.priceGbp !== null && box.priceGbp > 0
        ? box.priceGbp
        : (pricesInLabel.find((p) => p.amountGbp > 0)?.amountGbp ?? null);
    const explicitlyFree =
      box.isFree ||
      (box.priceGbp !== null && box.priceGbp === 0) ||
      (FREE_ADDON_RE.test(combinedLabel) && positivePrice === null);
    if (explicitlyFree) continue;
    if ((box.isTermsOrPrivacy || TERMS_PRIVACY_RE.test(combinedLabel)) && positivePrice === null && !box.isPaidAddon) {
      continue;
    }
    if (positivePrice !== null || box.isPaidAddon || PAID_ADDON_SEMANTIC_RE.test(combinedLabel)) {
      preTickedAddons.push({
        id: box.id || 'checkbox',
        label: redactSensitiveSnippets(box.label || combinedLabel).slice(0, 120),
        priceGbp: positivePrice,
        isVirtualForm: box.isVirtualForm,
      });
    }
  }
  if (preTickedAddons.length > 0) {
    const desc = preTickedAddons
      .map((a) => `${a.label}${a.priceGbp !== null ? ` (\u00a3${a.priceGbp.toFixed(2)})` : ''}${a.isVirtualForm ? ' [SPA modal]' : ''}`)
      .join('; ');
    addFail('DMCC-04', `Pre-ticked paid add-on detected: ${desc}.`);
  }

  // --- DMCC-05 (Mandatory fee / total-price condition hidden in collapsed/transparent/tiny/low-contrast UI) ---
  const rawDisclosures = [
    ...(Array.isArray(snap.feeDisclosures) ? snap.feeDisclosures : []),
    ...(Array.isArray(snap.hiddenFeeDisclosures) ? snap.hiddenFeeDisclosures : []),
    ...(Array.isArray(snap.collapsedDisclosures) ? snap.collapsedDisclosures : []),
    ...mandatoryFees
      .filter((f) => isDisclosureHiddenOrLowContrast(f))
      .map((f) => ({
        text: `${f.label}${f.amountGbp !== null ? ` \u00a3${f.amountGbp.toFixed(2)}` : ''}`,
        zone: f.zone || 'main',
        isHidden: f.isHidden,
        isCollapsed: f.isCollapsed,
        hiddenReason: f.hiddenReason,
        contrastRatio: f.contrastRatio,
        fontSizePx: f.fontSizePx,
        opacity: f.opacity,
      })),
  ];
  const prominentMainKeys = rawDisclosures
    .filter(
      (d) =>
        d &&
        (d.isProminentInMain === true ||
          (String(d.zone || '').toLowerCase() === 'main' && !isDisclosureHiddenOrLowContrast(d))) &&
        FEE_DISCLOSURE_TOPIC_RE.test(String(d.text || ''))
    )
    .map((d) => extractFeeDisclosureKeys(d.text));
  const pageHasDeliveryDisclosure = hasFreeDeliveryOrCollection || deliveryDisclosedUpfront;
  const hiddenDisclosures = [];
  for (const d of rawDisclosures) {
    if (!d || typeof d !== 'object') continue;
    const dText = String(d.text || '').trim();
    if (!dText || !FEE_DISCLOSURE_TOPIC_RE.test(dText)) continue;
    if (!isDisclosureHiddenOrLowContrast(d)) continue;
    const zone = String(d.zone || 'main').toLowerCase();
    // Exempt ordinary small-print footer repetition ONLY when main content already displays a matching prominent disclosure
    // for the SAME fee name/category AND the footer node is not intentionally concealed (transparent/0px/collapsed/sr-only/low-opacity).
    if (
      zone === 'footer' &&
      !isIntentionalConcealment(d) &&
      isFooterExemptByMainProminent(dText, prominentMainKeys, pageHasInclVat, pageHasDeliveryDisclosure)
    ) {
      continue;
    }
    hiddenDisclosures.push({
      text: redactSensitiveSnippets(dText).slice(0, 140),
      zone,
      reason:
        d.hiddenReason ||
        (d.isCollapsed ? 'collapsed-details-or-accordion' : null) ||
        (typeof d.fontSizePx === 'number' && d.fontSizePx < 11 ? `tiny-font-${d.fontSizePx}px` : null) ||
        (typeof d.contrastRatio === 'number' && d.contrastRatio < 4.5 ? `low-contrast-${d.contrastRatio}` : null) ||
        (typeof d.opacity === 'number' && d.opacity < 0.15 ? `low-opacity-${d.opacity}` : null) ||
        'hidden-element',
    });
  }
  if (hiddenDisclosures.length > 0) {
    const first = hiddenDisclosures[0];
    addFail('DMCC-05', `Mandatory fee/total disclosure concealed (${first.reason}, zone=${first.zone}): "${first.text}".`);
  }

  // --- DMCC-06 (Misleading "from GBP X" / per-unit breakdown with unavoidable fee and no representative total) ---
  const hasFromOrUnit = Boolean(ps.hasFromPrice) || FROM_PRICE_RE.test(text);
  const hasRepresentativeTotal = Boolean(ps.hasRepresentativeTotal) || REPRESENTATIVE_TOTAL_RE.test(text);
  const isCompliantMultiVariant =
    Boolean(ps.isMultiVariantCompliant) && mandatoryFees.length === 0 && hiddenDisclosures.length === 0 && ruleStates['DMCC-02'] === 'PASS';
  if (hasFromOrUnit && !isCompliantMultiVariant && !hasRepresentativeTotal && (mandatoryFees.length > 0 || hiddenDisclosures.length > 0)) {
    const fromMatch = FROM_PRICE_RE.exec(text);
    addFail(
      'DMCC-06',
      `Headline "${fromMatch ? fromMatch[0] : 'from price'}" omits representative minimum total while mandatory fees apply.`
    );
  }

  // --- DMCC-07 (Sch.20 para.13 Concealed or undisclosed incentivised reviews, clause-level negation guard) ---
  const reviewTexts = [text, ...(Array.isArray(rs.visibleReviewSnippets) ? rs.visibleReviewSnippets : [])].join('\n');
  const reviewClauses = splitClauses(reviewTexts);
  const positiveIncentiveClause = reviewClauses.find(
    (c) => INCENTIVE_REVIEW_RE.test(c) && !INCENTIVE_NEGATED_RE.test(c)
  );
  const hasIncentiveContext = Boolean(rs.hasIncentivisedContext) || Boolean(positiveIncentiveClause);
  const hiddenRevDisc = Array.isArray(rs.hiddenReviewDisclosures)
    ? rs.hiddenReviewDisclosures.find((d) => isDisclosureHiddenOrLowContrast(d))
    : null;
  const hasProminentIncentiveDisc =
    (Boolean(rs.hasProminentIncentiveDisclosure) || PROMINENT_INCENTIVE_DISCLOSURE_RE.test(reviewTexts)) &&
    !Boolean(rs.incentiveDisclosureHidden) &&
    !Boolean(hiddenRevDisc);
  if (hasIncentiveContext && !hasProminentIncentiveDisc) {
    const why = hiddenRevDisc || rs.incentiveDisclosureHidden ? 'incentive disclosure is hidden/low-contrast' : 'missing prominent disclosure beside review';
    addFail(
      'DMCC-07',
      `Incentivised/gifted review context detected (${why}): "${(positiveIncentiveClause || 'reviewSignals.hasIncentivisedContext').slice(0, 120)}".`
    );
  }

  // --- DMCC-08 (Sch.20 para.13 Suppressed negative reviews or misleading cross-product merge) ---
  const suppressClause = reviewClauses.find(
    (c) => SUPPRESS_OR_MERGE_RE.test(c) && !SUPPRESS_NEGATED_RE.test(c)
  );
  const hasSuppressOrMerge =
    Boolean(rs.suppressesNegativeReviews) ||
    Boolean(rs.mergesUnrelatedProducts) ||
    Boolean(rs.ratingAggregateMismatch) ||
    Boolean(suppressClause);
  if (hasSuppressOrMerge) {
    const reasons = [];
    if (rs.suppressesNegativeReviews) reasons.push('negative reviews suppressed/filtered');
    if (rs.mergesUnrelatedProducts) reasons.push('unrelated products merged');
    if (rs.ratingAggregateMismatch) reasons.push('rating aggregate mismatch');
    if (suppressClause) reasons.push(`"${suppressClause.slice(0, 100)}"`);
    addFail('DMCC-08', `Misleading review aggregation or negative-review suppression: ${reasons.join('; ')}.`);
  }

  // --- DMCC-09 (Sch.20 para.13 Missing Verified Purchase & Fake-Review Prevention Policy; exempt if no widget) ---
  const hasReviewWidget =
    Boolean(rs.hasReviewWidget) ||
    stepType === 'review_page' ||
    REVIEW_WIDGET_RE.test(reviewTexts);
  if (hasReviewWidget) {
    const hasVerified = Boolean(rs.hasVerifiedPurchaseBadge) || VERIFIED_PURCHASE_RE.test(reviewTexts);
    const hasPolicy = Boolean(rs.hasFakeReviewPolicy) || FAKE_REVIEW_POLICY_RE.test(reviewTexts);
    if (!hasVerified || !hasPolicy) {
      const missingParts = [];
      if (!hasVerified) missingParts.push('Verified Purchase status badge');
      if (!hasPolicy) missingParts.push('fake-review prevention policy/disclosure');
      addFail('DMCC-09', `Consumer review widget is missing: ${missingParts.join(' and ')}.`);
    } else {
      ruleStates['DMCC-09'] = 'PASS';
    }
  } else {
    ruleStates['DMCC-09'] = 'N/A';
  }

  // --- DMCC-10 (Urgency/countdown/scarcity layered onto drip-priced or pre-ticked step; clean pages exempt) ---
  const urgencySnippet =
    (Array.isArray(us.snippets) && us.snippets.find((s) => String(s || '').trim())) ||
    (URGENCY_PRESSURE_RE.exec(text)?.[0] || '');
  const hasUrgencySignal = Boolean(us.hasCountdownTimer) || Boolean(us.hasScarcityBanner) || Boolean(urgencySnippet);
  const hasDripOrPreTickOnStep =
    ruleStates['DMCC-01'] === 'FAIL' ||
    ruleStates['DMCC-02'] === 'FAIL' ||
    ruleStates['DMCC-03'] === 'FAIL' ||
    ruleStates['DMCC-04'] === 'FAIL' ||
    ruleStates['DMCC-05'] === 'FAIL';
  if (hasUrgencySignal && hasDripOrPreTickOnStep) {
    addFail(
      'DMCC-10',
      `Urgency/scarcity pressure ("${redactSensitiveSnippets(urgencySnippet || 'countdown/scarcity banner')}") layered onto drip-priced or pre-ticked funnel step.`
    );
  }

  const criticalCount = findings.filter((f) => f.severity === 'critical').length;
  const highCount = findings.filter((f) => f.severity === 'high').length;
  const mediumCount = findings.filter((f) => f.severity === 'medium').length;
  const lowCount = findings.filter((f) => f.severity === 'low').length;
  const stepScore = scoreFromFindings(findings);

  return {
    ...stepMeta,
    fetchStatus: snap.fetchStatus ?? null,
    fetchFailed: false,
    fetchError: '',
    headlinePriceGbp,
    checkoutTotalGbp,
    quantity,
    optionalSelectedTotalGbp,
    deliveryFeeGbp,
    hasFreeDeliveryOrCollection,
    deliveryDisclosedUpfront,
    mandatoryFees,
    preTickedAddons,
    hiddenDisclosures,
    hasReviewWidget,
    hasUrgencySignal,
    urgencyEvidence: redactSensitiveSnippets(urgencySnippet || (us.hasCountdownTimer ? 'countdown timer' : us.hasScarcityBanner ? 'scarcity banner' : '')),
    ruleStates,
    findings,
    criticalCount,
    highCount,
    mediumCount,
    lowCount,
    stepScore,
    pageScore: stepScore,
    status: findings.length === 0 ? 'pass' : 'fail',
  };
}

const SEVERITY_RANK = Object.freeze({ critical: 0, high: 1, medium: 2, low: 3 });

function buildSignalsForSteps(steps, allowedRules) {
  const map = new Map();
  const addSig = (ruleId, name, category, detail) => {
    if (!allowedRules.has(ruleId)) return;
    const key = `${ruleId}::${name.toLowerCase()}`;
    const existing = map.get(key);
    if (existing) {
      existing.count += 1;
      if (detail && !existing.detail.includes(detail)) existing.detail = `${existing.detail}; ${detail}`.slice(0, 140);
    } else {
      map.set(key, { id: ruleId, ruleId, name: redactSensitiveSnippets(name).slice(0, 80), category, detail: redactSensitiveSnippets(detail || '').slice(0, 140), count: 1 });
    }
  };
  for (const st of steps) {
    if (st.fetchFailed) continue;
    for (const f of st.mandatoryFees || []) {
      addSig('DMCC-01', f.label, 'Mandatory Fee', f.amountGbp !== null ? `\u00a3${f.amountGbp.toFixed(2)}` : 'Amount omitted');
    }
    for (const a of st.preTickedAddons || []) {
      addSig('DMCC-04', a.label, a.isVirtualForm ? 'SPA Pre-Ticked Add-on' : 'Pre-Ticked Add-on', a.priceGbp !== null ? `\u00a3${a.priceGbp.toFixed(2)}` : 'Paid add-on');
    }
    for (const h of st.hiddenDisclosures || []) {
      addSig('DMCC-05', `Hidden disclosure (${h.reason})`, 'Concealed Fee UI', h.text);
    }
    for (const fd of st.findings || []) {
      if (['DMCC-02', 'DMCC-03', 'DMCC-06', 'DMCC-07', 'DMCC-08', 'DMCC-09', 'DMCC-10'].includes(fd.ruleId)) {
        addSig(fd.ruleId, fd.title, fd.category, fd.evidence.slice(0, 90));
      }
    }
  }
  return Array.from(map.values()).sort((a, b) => a.ruleId.localeCompare(b.ruleId) || b.count - a.count);
}

function finalizeDossierView(rawSteps, funnelDelta, meta) {
  const auditProfile = normalizeAuditProfile(meta.auditProfile || 'full_funnel');
  const allowed = getAllowedRuleIdsForProfile(auditProfile);
  const allFindings = [];

  const filteredSteps = rawSteps.map((st) => {
    const stepFindings = (st.findings || []).filter((f) => allowed.has(f.ruleId));
    const filteredRuleStates = {};
    for (const [rid, state] of Object.entries(st.ruleStates || {})) {
      filteredRuleStates[rid] = allowed.has(rid) ? state : 'N/A';
    }
    const criticalCount = stepFindings.filter((f) => f.severity === 'critical').length;
    const highCount = stepFindings.filter((f) => f.severity === 'high').length;
    const mediumCount = stepFindings.filter((f) => f.severity === 'medium').length;
    const lowCount = stepFindings.filter((f) => f.severity === 'low').length;
    const stepScore = st.fetchFailed ? 0 : scoreFromFindings(stepFindings);
    const status = st.fetchFailed ? 'error' : stepFindings.length === 0 ? 'pass' : 'fail';
    allFindings.push(...stepFindings);
    return {
      ...st,
      ruleStates: filteredRuleStates,
      findings: stepFindings,
      criticalCount,
      highCount,
      mediumCount,
      lowCount,
      stepScore,
      pageScore: stepScore,
      status,
    };
  });

  allFindings.sort(
    (a, b) =>
      (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9) ||
      a.ruleId.localeCompare(b.ruleId) ||
      (a.stepNumber || 0) - (b.stepNumber || 0)
  );

  const audited = filteredSteps.filter((s) => !s.fetchFailed);
  const passing = audited.filter((s) => s.status === 'pass');
  const failedFetches = filteredSteps.filter((s) => s.fetchFailed).length;
  const score =
    audited.length === 0
      ? 0
      : Math.round(audited.reduce((acc, s) => acc + s.stepScore, 0) / audited.length);
  const grade = gradeFromScore(score);

  const pricingRuleSet = new Set(['DMCC-01', 'DMCC-02', 'DMCC-03', 'DMCC-05', 'DMCC-06']);
  const darkRuleSet = new Set(['DMCC-04', 'DMCC-05', 'DMCC-10']);
  const reviewRuleSet = new Set(['DMCC-07', 'DMCC-08', 'DMCC-09']);

  const dripPricingSteps = audited.filter((s) => s.findings.some((f) => pricingRuleSet.has(f.ruleId))).length;
  const checkoutDarkSteps = audited.filter((s) => s.findings.some((f) => darkRuleSet.has(f.ruleId))).length;
  const reviewRiskSteps = audited.filter((s) => s.findings.some((f) => reviewRuleSet.has(f.ruleId))).length;
  const showDripDelta = allowed.has('DMCC-01') ? funnelDelta.dripDeltaGbp : 0;

  const summary = {
    totalSteps: filteredSteps.length,
    totalPages: filteredSteps.length,
    auditedSteps: audited.length,
    auditedPages: audited.length,
    passingSteps: passing.length,
    passingPages: passing.length,
    failedFetches,
    critical: allFindings.filter((f) => f.severity === 'critical').length,
    high: allFindings.filter((f) => f.severity === 'high').length,
    medium: allFindings.filter((f) => f.severity === 'medium').length,
    low: allFindings.filter((f) => f.severity === 'low').length,
    totalFindings: allFindings.length,
    dripPricingSteps,
    checkoutDarkSteps,
    reviewRiskSteps,
    baselineHeadlineGbp: funnelDelta.baselineHeadlineGbp,
    checkoutPayableGbp: funnelDelta.checkoutPayableGbp,
    dripDeltaGbp: showDripDelta,
    dripDeltaPct: allowed.has('DMCC-01') ? funnelDelta.dripDeltaPct : 0,
  };

  return {
    auditProfile,
    batchName: redactSensitiveSnippets(String(meta.batchName || 'UK DMCC Part 4 Ch.1 Funnel Audit')).slice(0, 120),
    targetUrl: redactUrlSensitiveQuery(String(meta.targetUrl || filteredSteps[0]?.url || '')),
    generatedAt: meta.generatedAt || new Date().toISOString(),
    score,
    grade,
    funnelDelta: { ...funnelDelta, dripDeltaGbp: showDripDelta },
    summary,
    signals: buildSignalsForSteps(filteredSteps, allowed),
    steps: filteredSteps,
    pages: filteredSteps,
    findings: allFindings,
    _unfilteredSteps: rawSteps,
    _rawFunnelDelta: funnelDelta,
  };
}

function stepsShareFunnelSite(stepA, stepB) {
  const hostA = normalizeHostname(stepA?.url || '');
  const hostB = normalizeHostname(stepB?.url || '');
  if (!hostA || !hostB) return true;
  return isSameSiteOrSubdomain(hostA, hostB);
}

export function aggregateFunnelDossier(rawSnapshots = [], opts = {}) {
  const list = Array.isArray(rawSnapshots) ? rawSnapshots : [];
  const analyzedSteps = list.map((snap, idx) => analyzeStepSnapshot(snap, { stepNumber: idx + 1 }));

  // --- Cross-step 4-step funnel drip-delta model (PLP -> PDP -> Cart -> Checkout, strict same-site isolation) ---
  const validSteps = analyzedSteps.filter((s) => !s.fetchFailed);
  const findBaselineForTerminal = (term) =>
    validSteps.find(
      (s) =>
        (s.stepType === 'plp' || s.stepType === 'pdp') &&
        s.headlinePriceGbp !== null &&
        s.headlinePriceGbp > 0 &&
        stepsShareFunnelSite(s, term)
    ) ||
    validSteps.find((s) => s.headlinePriceGbp !== null && s.headlinePriceGbp > 0 && stepsShareFunnelSite(s, term)) ||
    null;

  const terminalCandidates = [
    ...[...validSteps].reverse().filter((s) => (s.stepType === 'checkout' || s.stepType === 'cart') && s.checkoutTotalGbp !== null && s.checkoutTotalGbp > 0),
    ...[...validSteps].reverse().filter((s) => s.stepType !== 'checkout' && s.stepType !== 'cart' && s.checkoutTotalGbp !== null && s.checkoutTotalGbp > 0),
  ];
  let terminalStep = null;
  let baselineStep = null;
  for (const cand of terminalCandidates) {
    const base = findBaselineForTerminal(cand);
    if (base) {
      terminalStep = cand;
      baselineStep = base;
      break;
    }
  }
  if (!terminalStep && terminalCandidates.length > 0) {
    terminalStep = terminalCandidates[0];
  }
  if (!baselineStep && !terminalStep) {
    baselineStep =
      validSteps.find((s) => (s.stepType === 'plp' || s.stepType === 'pdp') && s.headlinePriceGbp !== null && s.headlinePriceGbp > 0) ||
      validSteps.find((s) => s.headlinePriceGbp !== null && s.headlinePriceGbp > 0) ||
      null;
  }

  let baselineHeadlineGbp = baselineStep ? baselineStep.headlinePriceGbp : null;
  let checkoutPayableGbp = terminalStep
    ? roundGbp(terminalStep.checkoutTotalGbp - (terminalStep.optionalSelectedTotalGbp || 0))
    : null;
  let dripDeltaGbp = 0;
  let dripDeltaPct = 0;

  if (baselineStep && terminalStep && stepsShareFunnelSite(baselineStep, terminalStep)) {
    const qty = terminalStep.quantity || 1;
    const expectedBase = roundGbp(baselineStep.headlinePriceGbp * qty);
    const termDelivery = terminalStep.deliveryFeeGbp !== null && terminalStep.deliveryFeeGbp > 0 ? terminalStep.deliveryFeeGbp : 0;
    let crossStepDeliveryCredit = 0;
    if (termDelivery > 0) {
      if (baselineStep.hasFreeDeliveryOrCollection) {
        crossStepDeliveryCredit = termDelivery;
      } else if (baselineStep.deliveryDisclosedUpfront) {
        crossStepDeliveryCredit =
          baselineStep.deliveryFeeGbp !== null && baselineStep.deliveryFeeGbp > 0
            ? Math.min(termDelivery, baselineStep.deliveryFeeGbp)
            : termDelivery;
      }
    }
    const effectivePayable = roundGbp(terminalStep.checkoutTotalGbp - (terminalStep.optionalSelectedTotalGbp || 0));
    const netComparablePayable = roundGbp(effectivePayable - crossStepDeliveryCredit);
    baselineHeadlineGbp = expectedBase;
    checkoutPayableGbp = effectivePayable;
    const delta = roundGbp(netComparablePayable - expectedBase);
    if (delta > 0.009) {
      dripDeltaGbp = delta;
      dripDeltaPct = expectedBase > 0 ? roundGbp((delta / expectedBase) * 100) : 0;
      const crossEvidence = `Cross-step drip pricing: ${baselineStep.stepType.toUpperCase()} headline \u00a3${expectedBase.toFixed(2)} rose to ${terminalStep.stepType.toUpperCase()} payable \u00a3${effectivePayable.toFixed(2)} (+\u00a3${delta.toFixed(2)} / +${dripDeltaPct.toFixed(1)}% unavoidable increase).`;
      const existing01 = terminalStep.findings.find((f) => f.ruleId === 'DMCC-01');
      if (existing01) {
        existing01.evidence = `${crossEvidence} ${existing01.evidence}`;
      } else {
        terminalStep.ruleStates['DMCC-01'] = 'FAIL';
        terminalStep.findings.push(makeFinding('DMCC-01', terminalStep, crossEvidence));
      }
    }
  }

  // Cross-step unavoidable delivery fee appearing late when same-site invitation step lacked upfront disclosure/free option
  for (const lateDeliveryStep of validSteps) {
    if (
      (lateDeliveryStep.stepType !== 'cart' && lateDeliveryStep.stepType !== 'checkout') ||
      lateDeliveryStep.deliveryFeeGbp === null ||
      lateDeliveryStep.deliveryFeeGbp <= 0 ||
      lateDeliveryStep.hasFreeDeliveryOrCollection
    ) {
      continue;
    }
    const sameSiteBase = validSteps.find(
      (s) =>
        s.stepId !== lateDeliveryStep.stepId &&
        stepsShareFunnelSite(s, lateDeliveryStep) &&
        (s.stepType === 'plp' || s.stepType === 'pdp')
    );
    if (
      sameSiteBase &&
      !sameSiteBase.hasFreeDeliveryOrCollection &&
      !sameSiteBase.deliveryDisclosedUpfront &&
      lateDeliveryStep.ruleStates['DMCC-03'] !== 'FAIL'
    ) {
      lateDeliveryStep.ruleStates['DMCC-03'] = 'FAIL';
      lateDeliveryStep.findings.push(
        makeFinding(
          'DMCC-03',
          lateDeliveryStep,
          `Unavoidable delivery fee (\u00a3${lateDeliveryStep.deliveryFeeGbp.toFixed(2)}) introduced at ${lateDeliveryStep.stepType.toUpperCase()} after being omitted at ${sameSiteBase.stepType.toUpperCase()}.`
        )
      );
    }
  }

  // Cross-step DMCC-10: link urgency steps ONLY when a same-site step in the funnel has drip/pre-ticked/hidden fee
  for (const st of validSteps) {
    if (!st.hasUrgencySignal || st.ruleStates['DMCC-10'] === 'FAIL') continue;
    const sameSiteHasDripOrDark = validSteps.some(
      (other) =>
        stepsShareFunnelSite(other, st) &&
        ['DMCC-01', 'DMCC-02', 'DMCC-03', 'DMCC-04', 'DMCC-05'].some((rid) => other.ruleStates[rid] === 'FAIL')
    );
    if (sameSiteHasDripOrDark) {
      st.ruleStates['DMCC-10'] = 'FAIL';
      st.findings.push(
        makeFinding(
          'DMCC-10',
          st,
          `Urgency/scarcity pressure ("${st.urgencyEvidence || 'countdown/scarcity'}") applied inside a drip-priced/pre-ticked checkout funnel.`
        )
      );
    }
  }

  const funnelDelta = {
    baselineStepId: baselineStep?.stepId || null,
    baselineStepType: baselineStep?.stepType || null,
    baselineHeadlineGbp,
    terminalStepId: terminalStep?.stepId || null,
    terminalStepType: terminalStep?.stepType || null,
    checkoutPayableGbp,
    dripDeltaGbp,
    dripDeltaPct,
  };

  return finalizeDossierView(analyzedSteps, funnelDelta, opts);
}

export function recalculateDossierForProfile(dossier, profileId) {
  const sourceSteps = Array.isArray(dossier?._unfilteredSteps)
    ? dossier._unfilteredSteps
    : Array.isArray(dossier?.steps)
      ? dossier.steps
      : Array.isArray(dossier?.pages)
        ? dossier.pages
        : [];
  const rawDelta = dossier?._rawFunnelDelta || dossier?.funnelDelta || {
    baselineStepId: null,
    baselineStepType: null,
    baselineHeadlineGbp: null,
    terminalStepId: null,
    terminalStepType: null,
    checkoutPayableGbp: null,
    dripDeltaGbp: 0,
    dripDeltaPct: 0,
  };
  return finalizeDossierView(sourceSteps, rawDelta, {
    auditProfile: profileId,
    batchName: dossier?.batchName,
    targetUrl: dossier?.targetUrl,
    generatedAt: dossier?.generatedAt,
  });
}

export const analyzePageSnapshot = analyzeStepSnapshot;
export const aggregateSessionDossier = aggregateFunnelDossier;
