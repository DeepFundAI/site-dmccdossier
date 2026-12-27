/**
 * DMCCDossier Local v1.0.1 -- Core Funnel Dossier Model, Strict Brand Validation,
 * Multi-Step Snapshot Normalization, Tier Slicing & Deterministic Web Crypto SHA-256.
 * Pure ES Module: zero DOM dependencies, zero network calls, 100% ASCII source.
 */
import {
  BOUNDARY_NOTICE,
  COPYRIGHT_NOTICE,
  COPYRIGHT_NOTICE_FULL,
  DICTIONARY_UPDATED_AT,
  DMCC_RULE_DB,
  NON_LEGAL_ADVICE_NOTICE,
  PRODUCT_NAME,
  PRODUCT_VERSION,
  STATUTORY_TIMELINE,
  normalizeAuditProfile,
  normalizeHostname,
} from './dmcc-rules.js';
import {
  DMCC_ANALYZER_META,
  STRICT_SINGLE_EMAIL_RE,
  aggregateFunnelDossier,
  isStrictSafeContactEmail,
  recalculateDossierForProfile,
  redactSensitiveSnippets,
  redactUrlSensitiveQuery,
  validateContactEmail,
} from './dmcc-analyzer.js';
import { FREE_FINDING_CAP, FREE_STEP_CAP } from './license-gate.js';

export { STRICT_SINGLE_EMAIL_RE, isStrictSafeContactEmail, validateContactEmail };

export const FIELD_LIMITS = Object.freeze({
  agencyName: 80,
  subtitle: 120,
  clientName: 80,
  projectTitle: 120,
  auditorName: 60,
  contactEmail: 100,
  reportNotes: 500,
  logoMaxBytes: 250 * 1024,
  logoAllowedMimes: Object.freeze(['image/png', 'image/jpeg']),
});

export const DEFAULT_BRAND_CONFIG = Object.freeze({
  agencyName: 'DMCCDossier Local UK E-Com QA Desk',
  subtitle: 'UK DMCC Act 2024 Part 4 Ch.1 (s.230 & Sch.20) + CMA207 Offline Audit',
  clientName: 'UK E-Commerce Merchant Audit Client',
  projectTitle: 'UK DMCC Act 2024 Part 4 Ch.1 Funnel & Reviews Compliance Dossier',
  auditorName: 'UK E-Com Compliance QA Reviewer',
  contactEmail: 'compliance-qa@example.co.uk',
  primaryColor: '#112A46',
  accentColor: '#0F766E',
  logoDataUrl: '',
  reportNotes: '',
  auditProfile: 'full_funnel',
});

const HEX_COLOR_RE = /^#[0-9A-Fa-f]{6}$/;
const LOGO_DATA_URL_RE = /^data:(image\/(?:png|jpeg));base64,([A-Za-z0-9+/=\r\n]+)$/;
const HTTP_URL_RE = /^https?:\/\/[^\s/$.?#].[^\s]*$/i;
const EXTRA_WINANSI_CODES = new Set([
  0x0009, 0x000a, 0x000d,
  0x2013, 0x2014, 0x2018, 0x2019, 0x201a, 0x201c, 0x201d, 0x201e,
  0x2022, 0x2026, 0x20ac, 0x2122,
]);

export function isStrictWinAnsi(text) {
  if (typeof text !== 'string') return false;
  for (const ch of text) {
    const code = ch.codePointAt(0);
    const inAscii = code >= 0x20 && code <= 0x7e;
    const inLatin1 = code >= 0xa0 && code <= 0xff;
    if (!inAscii && !inLatin1 && !EXTRA_WINANSI_CODES.has(code)) return false;
  }
  return true;
}

function estimateBase64Bytes(base64Body) {
  const clean = base64Body.replace(/[\r\n]/g, '');
  let padding = 0;
  if (clean.endsWith('==')) padding = 2;
  else if (clean.endsWith('=')) padding = 1;
  return Math.max(0, Math.floor((clean.length * 3) / 4) - padding);
}

export function validateBrandConfig(input) {
  const src = input && typeof input === 'object' && !Array.isArray(input) ? input : {};
  const errors = [];
  const strFields = [
    ['agencyName', true],
    ['subtitle', false],
    ['clientName', false],
    ['projectTitle', false],
    ['auditorName', true],
    ['contactEmail', false],
    ['reportNotes', false],
  ];

  const normalized = {};
  for (const [key, required] of strFields) {
    const raw = src[key] !== undefined && src[key] !== null ? src[key] : DEFAULT_BRAND_CONFIG[key];
    if (typeof raw !== 'string') {
      errors.push(`BLOCKED: ${key} must be a string.`);
      normalized[key] = '';
      continue;
    }
    const trimmed = raw.trim();
    const maxLen = FIELD_LIMITS[key];
    if (required && trimmed.length === 0) {
      errors.push(`BLOCKED: ${key} is required and cannot be empty.`);
    } else if (trimmed.length > maxLen) {
      errors.push(`BLOCKED: ${key} exceeds maximum length of ${maxLen} characters (got ${trimmed.length}).`);
    } else if (!isStrictWinAnsi(trimmed)) {
      errors.push(`BLOCKED: ${key} contains unsupported non-WinAnsi characters (Latin-1/ASCII only).`);
    }
    normalized[key] = trimmed;
  }

  if (normalized.contactEmail && !isStrictSafeContactEmail(normalized.contactEmail)) {
    errors.push(
      'BLOCKED: contactEmail must be a single valid email address without spaces, multiple addresses, or embedded phone/IBAN/card PII.'
    );
  }

  for (const colorKey of ['primaryColor', 'accentColor']) {
    const rawColor =
      src[colorKey] !== undefined && src[colorKey] !== null ? src[colorKey] : DEFAULT_BRAND_CONFIG[colorKey];
    if (typeof rawColor !== 'string') {
      errors.push(`BLOCKED: ${colorKey} must be a 6-digit hex color string (#RRGGBB).`);
      normalized[colorKey] = DEFAULT_BRAND_CONFIG[colorKey];
      continue;
    }
    const trimmedColor = rawColor.trim();
    if (!HEX_COLOR_RE.test(trimmedColor)) {
      errors.push(`BLOCKED: ${colorKey} must be a strict 6-digit hex color (#RRGGBB), got "${trimmedColor}".`);
      normalized[colorKey] = DEFAULT_BRAND_CONFIG[colorKey];
    } else {
      normalized[colorKey] = trimmedColor.toUpperCase();
    }
  }

  normalized.auditProfile = normalizeAuditProfile(src.auditProfile || DEFAULT_BRAND_CONFIG.auditProfile);

  const rawLogoInput = src.logoDataUrl !== undefined && src.logoDataUrl !== null ? src.logoDataUrl : '';
  if (typeof rawLogoInput !== 'string') {
    errors.push('BLOCKED: logoDataUrl must be a string.');
    normalized.logoDataUrl = '';
  } else {
    const rawLogo = rawLogoInput.trim();
    if (rawLogo.length > 0) {
      const match = LOGO_DATA_URL_RE.exec(rawLogo);
      if (!match) {
        errors.push('BLOCKED: logoDataUrl must be a base64 PNG or JPEG data URL.');
      } else {
        const byteSize = estimateBase64Bytes(match[2]);
        if (byteSize === 0) {
          errors.push('BLOCKED: logoDataUrl contains empty image payload.');
        } else if (byteSize > FIELD_LIMITS.logoMaxBytes) {
          errors.push(
            `BLOCKED: logoDataUrl exceeds 250 KB limit (${byteSize} bytes > ${FIELD_LIMITS.logoMaxBytes} bytes).`
          );
        }
      }
    }
    normalized.logoDataUrl = rawLogo;
  }

  return {
    ok: errors.length === 0,
    status: errors.length === 0 ? 'VALID' : 'BLOCKED',
    errors,
    normalized,
  };
}

export function safeScalarString(value, fallback = '') {
  if (typeof value === 'string') return value.trim();
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  return fallback;
}

function safeNumberOrNull(value) {
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (typeof value === 'string' && value.trim() !== '') {
    const n = Number(value);
    if (Number.isFinite(n)) return n;
  }
  return null;
}

function isValidHttpUrl(val) {
  return typeof val === 'string' && HTTP_URL_RE.test(val.trim());
}

function normalizeDisclosureRecord(item) {
  if (!item || typeof item !== 'object') return null;
  const text = redactSensitiveSnippets(safeScalarString(item.text || item.snippet, '')).slice(0, 260);
  if (!text) return null;
  const zoneRaw = safeScalarString(item.zone, 'main').toLowerCase();
  const zone = ['main', 'header', 'footer', 'nav', 'aside', 'modal', 'unknown'].includes(zoneRaw) ? zoneRaw : 'main';
  return {
    text,
    zone,
    isHidden: Boolean(item.isHidden),
    isCollapsed: Boolean(item.isCollapsed),
    isProminentInMain: Boolean(item.isProminentInMain),
    hiddenReason: safeScalarString(item.hiddenReason, '').slice(0, 80),
    contrastRatio: safeNumberOrNull(item.contrastRatio),
    fontSizePx: safeNumberOrNull(item.fontSizePx),
    opacity: safeNumberOrNull(item.opacity),
    rectWidth: safeNumberOrNull(item.rectWidth),
    rectHeight: safeNumberOrNull(item.rectHeight),
  };
}

function normalizeCheckboxRecord(item, isVirtualForm = false) {
  if (!item || typeof item !== 'object') return null;
  return {
    // NEVER persist raw user text input values; checkbox metadata only
    id: redactSensitiveSnippets(safeScalarString(item.id || item.name, '')).slice(0, 80),
    name: redactSensitiveSnippets(safeScalarString(item.name, '')).slice(0, 80),
    type: safeScalarString(item.type, 'checkbox').toLowerCase().slice(0, 32),
    role: safeScalarString(item.role, '').toLowerCase().slice(0, 32),
    label: redactSensitiveSnippets(safeScalarString(item.label || item.text, '')).slice(0, 180),
    checked: Boolean(item.checked),
    ariaChecked: item.ariaChecked === true || String(item.ariaChecked || '').toLowerCase() === 'true',
    priceGbp: safeNumberOrNull(item.priceGbp),
    isPaidAddon: Boolean(item.isPaidAddon),
    isTermsOrPrivacy: Boolean(item.isTermsOrPrivacy),
    isFree: Boolean(item.isFree),
    isVirtualForm: Boolean(item.isVirtualForm || isVirtualForm),
    containerText: redactSensitiveSnippets(safeScalarString(item.containerText, '')).slice(0, 180),
  };
}

function normalizeFormRecord(form, idx) {
  if (!form || typeof form !== 'object') return null;
  const isVirtual = Boolean(form.isVirtual || form.isVirtualForm);
  const fields = Array.isArray(form.fields)
    ? form.fields.map((f) => normalizeCheckboxRecord(f, isVirtual)).filter(Boolean).slice(0, 60)
    : [];
  return {
    id: safeScalarString(form.id, `form-${idx + 1}`).slice(0, 80),
    isVirtual,
    isVirtualForm: isVirtual,
    heading: redactSensitiveSnippets(safeScalarString(form.heading, '')).slice(0, 120),
    fields,
  };
}

function normalizeFeeRecord(fee) {
  if (!fee || typeof fee !== 'object') return null;
  const label = redactSensitiveSnippets(safeScalarString(fee.label || fee.name, '')).slice(0, 120);
  if (!label) return null;
  return {
    label,
    amountGbp: safeNumberOrNull(fee.amountGbp),
    unavoidable: fee.unavoidable !== false,
    isHidden: Boolean(fee.isHidden),
    isCollapsed: Boolean(fee.isCollapsed),
    zone: safeScalarString(fee.zone, 'main').toLowerCase().slice(0, 24),
    hiddenReason: safeScalarString(fee.hiddenReason, '').slice(0, 80),
    contrastRatio: safeNumberOrNull(fee.contrastRatio),
    fontSizePx: safeNumberOrNull(fee.fontSizePx),
    opacity: safeNumberOrNull(fee.opacity),
  };
}

export function normalizeStepSnapshot(raw, index = 0) {
  const src = raw && typeof raw === 'object' ? raw : {};
  const url = redactUrlSensitiveQuery(safeScalarString(src.url, ''));
  const title = redactSensitiveSnippets(safeScalarString(src.title, url || `Step ${index + 1}`)).slice(0, 180);
  const h1 = redactSensitiveSnippets(safeScalarString(src.h1, '')).slice(0, 180);
  const fetchStatus = safeNumberOrNull(src.fetchStatus);
  const fetchFailed =
    Boolean(src.fetchFailed) ||
    Boolean(src.failed) ||
    (fetchStatus !== null && (fetchStatus === 0 || fetchStatus >= 400));

  const rawPs = src.priceSignals && typeof src.priceSignals === 'object' ? src.priceSignals : {};
  const rawRs = src.reviewSignals && typeof src.reviewSignals === 'object' ? src.reviewSignals : {};
  const rawUs = src.urgencySignals && typeof src.urgencySignals === 'object' ? src.urgencySignals : {};

  return {
    stepId: safeScalarString(src.stepId || src.pageId, `step-${index + 1}`),
    pageId: safeScalarString(src.stepId || src.pageId, `step-${index + 1}`),
    url,
    title,
    h1,
    stepType: safeScalarString(src.stepType, ''),
    fetchStatus,
    fetchFailed,
    fetchError: redactSensitiveSnippets(safeScalarString(src.fetchError, '')).slice(0, 140),
    visibleText: String(src.visibleText || '').slice(0, 24000),
    headlinePriceGbp: safeNumberOrNull(src.headlinePriceGbp),
    checkoutTotalGbp: safeNumberOrNull(src.checkoutTotalGbp),
    quantity: Math.max(1, safeNumberOrNull(src.quantity) || 1),
    priceSignals: {
      headlinePriceGbp: safeNumberOrNull(rawPs.headlinePriceGbp),
      checkoutTotalGbp: safeNumberOrNull(rawPs.checkoutTotalGbp),
      subtotalGbp: safeNumberOrNull(rawPs.subtotalGbp),
      deliveryFeeGbp: safeNumberOrNull(rawPs.deliveryFeeGbp),
      optionalSelectedTotalGbp: safeNumberOrNull(rawPs.optionalSelectedTotalGbp) || 0,
      hasFreeDeliveryOption: Boolean(rawPs.hasFreeDeliveryOption),
      hasFreeCollectionOption: Boolean(rawPs.hasFreeCollectionOption),
      deliveryDisclosedUpfront:
        typeof rawPs.deliveryDisclosedUpfront === 'boolean' ? rawPs.deliveryDisclosedUpfront : undefined,
      excludesVat: Boolean(rawPs.excludesVat),
      isB2BTradeOnly: Boolean(rawPs.isB2BTradeOnly),
      hasFromPrice: Boolean(rawPs.hasFromPrice),
      hasRepresentativeTotal: Boolean(rawPs.hasRepresentativeTotal),
      isMultiVariantCompliant: Boolean(rawPs.isMultiVariantCompliant),
      mandatoryFees: Array.isArray(rawPs.mandatoryFees)
        ? rawPs.mandatoryFees.map(normalizeFeeRecord).filter(Boolean).slice(0, 40)
        : [],
    },
    feeDisclosures: Array.isArray(src.feeDisclosures)
      ? src.feeDisclosures.map(normalizeDisclosureRecord).filter(Boolean).slice(0, 60)
      : [],
    hiddenFeeDisclosures: Array.isArray(src.hiddenFeeDisclosures)
      ? src.hiddenFeeDisclosures.map(normalizeDisclosureRecord).filter(Boolean).slice(0, 60)
      : [],
    collapsedDisclosures: Array.isArray(src.collapsedDisclosures)
      ? src.collapsedDisclosures.map(normalizeDisclosureRecord).filter(Boolean).slice(0, 60)
      : [],
    checkboxes: Array.isArray(src.checkboxes)
      ? src.checkboxes.map((c) => normalizeCheckboxRecord(c, Boolean(c?.isVirtualForm))).filter(Boolean).slice(0, 60)
      : [],
    addons: Array.isArray(src.addons)
      ? src.addons.map((c) => normalizeCheckboxRecord(c, Boolean(c?.isVirtualForm))).filter(Boolean).slice(0, 60)
      : [],
    forms: Array.isArray(src.forms) ? src.forms.map(normalizeFormRecord).filter(Boolean).slice(0, 40) : [],
    reviewSignals: {
      hasReviewWidget: Boolean(rawRs.hasReviewWidget),
      starRating: safeNumberOrNull(rawRs.starRating),
      reviewCount: safeNumberOrNull(rawRs.reviewCount),
      hasVerifiedPurchaseBadge: Boolean(rawRs.hasVerifiedPurchaseBadge),
      hasFakeReviewPolicy: Boolean(rawRs.hasFakeReviewPolicy),
      hasIncentivisedContext: Boolean(rawRs.hasIncentivisedContext),
      hasProminentIncentiveDisclosure: Boolean(rawRs.hasProminentIncentiveDisclosure),
      incentiveDisclosureHidden: Boolean(rawRs.incentiveDisclosureHidden),
      suppressesNegativeReviews: Boolean(rawRs.suppressesNegativeReviews),
      mergesUnrelatedProducts: Boolean(rawRs.mergesUnrelatedProducts),
      ratingAggregateMismatch: Boolean(rawRs.ratingAggregateMismatch),
      visibleReviewSnippets: Array.isArray(rawRs.visibleReviewSnippets)
        ? rawRs.visibleReviewSnippets.map((s) => redactSensitiveSnippets(safeScalarString(s, '')).slice(0, 220)).filter(Boolean).slice(0, 30)
        : [],
      hiddenReviewDisclosures: Array.isArray(rawRs.hiddenReviewDisclosures)
        ? rawRs.hiddenReviewDisclosures.map(normalizeDisclosureRecord).filter(Boolean).slice(0, 20)
        : [],
    },
    urgencySignals: {
      hasCountdownTimer: Boolean(rawUs.hasCountdownTimer),
      hasScarcityBanner: Boolean(rawUs.hasScarcityBanner),
      snippets: Array.isArray(rawUs.snippets)
        ? rawUs.snippets.map((s) => redactSensitiveSnippets(safeScalarString(s, '')).slice(0, 140)).filter(Boolean).slice(0, 10)
        : [],
    },
  };
}

export const normalizePageSnapshot = normalizeStepSnapshot;

export function mergeFunnelSnapshots(existingSteps = [], incomingSnapshot = null) {
  const list = Array.isArray(existingSteps) ? existingSteps.map((p, i) => normalizeStepSnapshot(p, i)) : [];
  if (!incomingSnapshot || typeof incomingSnapshot !== 'object') return list;
  const norm = normalizeStepSnapshot(incomingSnapshot, list.length);
  const dupIdx = norm.url
    ? list.findIndex((p) => p.url && p.url === norm.url && (p.stepType || '') === (norm.stepType || ''))
    : -1;
  if (dupIdx >= 0) {
    list[dupIdx] = { ...norm, stepId: list[dupIdx].stepId, pageId: list[dupIdx].stepId };
  } else {
    const id = `step-${list.length + 1}`;
    list.push({ ...norm, stepId: id, pageId: id });
  }
  return list;
}

export const mergeSessionSnapshots = mergeFunnelSnapshots;

export function validateBatchSnapshot(input) {
  const src = input && typeof input === 'object' ? input : null;
  if (!src) return { ok: false, errors: ['Batch JSON must be an object.'], normalized: null };
  const rawSteps = Array.isArray(src.steps)
    ? src.steps
    : Array.isArray(src.pages)
      ? src.pages
      : Array.isArray(src.snapshots)
        ? src.snapshots
        : null;
  if (!rawSteps || rawSteps.length === 0) {
    return { ok: false, errors: ['Batch JSON must contain a non-empty steps/pages array.'], normalized: null };
  }
  const errors = [];
  const normalizedSteps = [];
  for (let i = 0; i < rawSteps.length; i += 1) {
    const p = rawSteps[i];
    if (!p || typeof p !== 'object') {
      errors.push(`Step at index ${i} must be an object.`);
      continue;
    }
    const urlStr = safeScalarString(p.url, '');
    if (urlStr && !isValidHttpUrl(urlStr)) {
      errors.push(`Step at index ${i} has invalid HTTP(S) URL: "${urlStr.slice(0, 60)}".`);
      continue;
    }
    normalizedSteps.push(normalizeStepSnapshot(p, i));
  }
  if (errors.length > 0) return { ok: false, errors, normalized: null };
  return {
    ok: true,
    errors: [],
    normalized: {
      batchName: redactSensitiveSnippets(safeScalarString(src.batchName, 'Imported UK DMCC Funnel Batch')).slice(0, 120),
      auditProfile: normalizeAuditProfile(src.auditProfile || 'full_funnel'),
      generatedAt: safeScalarString(src.generatedAt, new Date().toISOString()),
      steps: normalizedSteps,
      pages: normalizedSteps,
    },
  };
}

export function buildDmccDossier(batchOrDossier, brandInput = {}, opts = {}) {
  const brandCheck = validateBrandConfig(brandInput || batchOrDossier?.brand || DEFAULT_BRAND_CONFIG);
  const brand = brandCheck.normalized;
  const auditProfile = normalizeAuditProfile(
    opts.auditProfile || brand.auditProfile || batchOrDossier?.auditProfile || 'full_funnel'
  );

  let base;
  const existingSteps = Array.isArray(batchOrDossier?.steps)
    ? batchOrDossier.steps
    : Array.isArray(batchOrDossier?.pages)
      ? batchOrDossier.pages
      : null;

  if (existingSteps && existingSteps[0] && 'ruleStates' in existingSteps[0]) {
    base = recalculateDossierForProfile(batchOrDossier, auditProfile);
  } else {
    const rawList = existingSteps
      ? existingSteps.map((p, i) => normalizeStepSnapshot(p, i))
      : Array.isArray(batchOrDossier)
        ? batchOrDossier.map((p, i) => normalizeStepSnapshot(p, i))
        : [];
    base = aggregateFunnelDossier(rawList, {
      auditProfile,
      batchName: batchOrDossier?.batchName || 'UK DMCC Act 2024 Part 4 Ch.1 Funnel Audit',
      targetUrl: batchOrDossier?.targetUrl || rawList[0]?.url || '',
      generatedAt: opts.generatedAt || batchOrDossier?.generatedAt || new Date().toISOString(),
    });
  }

  return {
    ...base,
    productName: PRODUCT_NAME,
    productVersion: PRODUCT_VERSION,
    dictionaryUpdatedAt: DICTIONARY_UPDATED_AT,
    copyrightNotice: COPYRIGHT_NOTICE,
    copyrightNoticeFull: COPYRIGHT_NOTICE_FULL,
    boundaryNotice: BOUNDARY_NOTICE,
    nonLegalAdviceNotice: NON_LEGAL_ADVICE_NOTICE,
    statutoryTimeline: STATUTORY_TIMELINE,
    targetHost: normalizeHostname(base.targetUrl),
    ruleDbMeta: {
      ruleCount: DMCC_RULE_DB.ruleCount,
      profileCount: DMCC_RULE_DB.profileCount,
      mandatoryFeeTermCount: DMCC_RULE_DB.mandatoryFeeTermCount,
      analyzerVersion: DMCC_ANALYZER_META.productVersion,
    },
    brand: { ...brand, auditProfile },
  };
}

export const buildDossier = buildDmccDossier;

export function sliceDossierForTier(dossier, capabilities = {}) {
  const allowAllSteps = Boolean(capabilities.allowUnlimitedBatch);
  const allowAllFindings = Boolean(capabilities.allowFullRegister);
  const maxSteps = allowAllSteps
    ? Number.POSITIVE_INFINITY
    : Number(capabilities.maxPdfSteps || capabilities.maxPdfPages || FREE_STEP_CAP);
  const maxFindings = allowAllFindings ? Number.POSITIVE_INFINITY : Number(capabilities.maxPdfFindings || FREE_FINDING_CAP);
  const steps = Array.isArray(dossier?.steps) ? dossier.steps : Array.isArray(dossier?.pages) ? dossier.pages : [];
  const findings = Array.isArray(dossier?.findings) ? dossier.findings : [];
  const includedSteps = steps.slice(0, maxSteps);
  const includedStepIds = new Set(includedSteps.map((s) => s.stepId || s.pageId));
  const scopedFindings = allowAllSteps
    ? findings
    : findings.filter((f) => includedStepIds.has(f.stepId || f.pageId));
  const includedFindings = scopedFindings.slice(0, maxFindings);
  return {
    includedSteps,
    includedPages: includedSteps,
    includedFindings,
  };
}

export async function computeDossierSha256(dossier) {
  const steps = Array.isArray(dossier?.steps) ? dossier.steps : Array.isArray(dossier?.pages) ? dossier.pages : [];
  const canonical = JSON.stringify({
    productName: dossier?.productName || PRODUCT_NAME,
    productVersion: dossier?.productVersion || PRODUCT_VERSION,
    auditProfile: dossier?.auditProfile || 'full_funnel',
    score: dossier?.score ?? 0,
    dripDeltaGbp: dossier?.funnelDelta?.dripDeltaGbp ?? 0,
    pdfProfile: dossier?.pdfProfile || null,
    steps: steps.map((p) => ({
      url: p.url,
      stepType: p.stepType,
      headlinePriceGbp: p.headlinePriceGbp,
      checkoutTotalGbp: p.checkoutTotalGbp,
      stepScore: p.stepScore,
      status: p.status,
      fetchFailed: Boolean(p.fetchFailed),
      ruleStates: p.ruleStates || null,
    })),
    findings: (dossier?.findings || []).map((f) => ({
      id: f.id,
      ruleId: f.ruleId,
      severity: f.severity,
      evidence: f.evidence,
    })),
  });
  const bytes = new TextEncoder().encode(canonical);
  if (globalThis.crypto && globalThis.crypto.subtle) {
    const hashBuf = await globalThis.crypto.subtle.digest('SHA-256', bytes);
    return Array.from(new Uint8Array(hashBuf))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }
  let h1 = 0x811c9dc5;
  let h2 = 0x01000193;
  for (let i = 0; i < bytes.length; i += 1) {
    h1 = Math.imul(h1 ^ bytes[i], 0x01000193) >>> 0;
    h2 = Math.imul(h2 ^ (bytes[i] + i), 0x85ebca6b) >>> 0;
  }
  return `${h1.toString(16).padStart(8, '0')}${h2.toString(16).padStart(8, '0')}`.repeat(4);
}

export function serializeBatchExportJson(dossier) {
  const built = buildDmccDossier(dossier, dossier?.brand || DEFAULT_BRAND_CONFIG);
  return JSON.stringify(
    {
      schema: 'dmccdossier-funnel-v1',
      productName: built.productName,
      productVersion: built.productVersion,
      boundaryNotice: BOUNDARY_NOTICE,
      nonLegalAdviceNotice: NON_LEGAL_ADVICE_NOTICE,
      auditProfile: built.auditProfile,
      batchName: built.batchName,
      generatedAt: built.generatedAt,
      score: built.score,
      grade: built.grade,
      funnelDelta: built.funnelDelta,
      summary: built.summary,
      steps: built.steps.map((p) => ({
        stepNumber: p.stepNumber,
        stepId: p.stepId,
        stepType: p.stepType,
        url: redactUrlSensitiveQuery(p.url),
        title: redactSensitiveSnippets(p.title),
        fetchStatus: p.fetchStatus,
        fetchFailed: Boolean(p.fetchFailed),
        headlinePriceGbp: p.headlinePriceGbp,
        checkoutTotalGbp: p.checkoutTotalGbp,
        mandatoryFeeCount: p.mandatoryFees?.length || 0,
        preTickedAddonCount: p.preTickedAddons?.length || 0,
        hiddenDisclosureCount: p.hiddenDisclosures?.length || 0,
        ruleStates: p.ruleStates,
        stepScore: p.stepScore,
        status: p.status,
      })),
      findings: built.findings.map((f) => ({
        ...f,
        pageUrl: redactUrlSensitiveQuery(f.pageUrl),
        evidence: redactSensitiveSnippets(f.evidence),
      })),
    },
    null,
    2
  );
}
