/**
 * Pure offline license gate & capability resolver for DMCCDossier Local v1.0.1.
 * Zero network calls, zero DOM dependencies, 100% ASCII source.
 * Tiers:
 * - Free ($0):    first 3 funnel steps / top-6 findings watermarked PDF, CSV locked
 * - Solo ($39):   DMCC-SOLO-XXXX-XXXX-CCCC (unlimited steps, clean PDF ZERO Preview wording, CSV unlocked)
 * - Agency ($69): DMCC-AGCY-XXXX-XXXX-CCCC (UK E-Com Agency White-Label custom org/contact/logo + Remove Logo)
 */

export const TIERS = Object.freeze({
  FREE: 'free',
  SOLO: 'solo',
  AGENCY: 'agency',
});

export const FREE_STEP_CAP = 3;
export const FREE_PAGE_CAP = FREE_STEP_CAP;
export const FREE_FINDING_CAP = 6;

export const COMMERCIAL_FLAGS = Object.freeze({
  salesEnabled: false,
  checkoutEnabled: false,
  storeSubmitted: false,
});

const ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const KEY_SALT = 'DMCCDOSSIER-LOCAL-V1-UKDMCC2024-P4C1-S230-SCH20-CMA207-2026';
const KEY_PATTERN = /^DMCC-(SOLO|AGCY)-([A-Z0-9]{4})-([A-Z0-9]{4})-([A-Z0-9]{4})$/;

function fnv1a32(str) {
  let hash = 0x811c9dc5;
  for (let i = 0; i < str.length; i += 1) {
    hash ^= str.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash >>> 0;
}

export function computeLicenseChecksum(planCode, seg1, seg2) {
  const p = String(planCode || 'AGCY').toUpperCase();
  const payload = `${KEY_SALT}::DMCC-${p}-${String(seg1).toUpperCase()}-${String(seg2).toUpperCase()}`;
  const h1 = fnv1a32(payload);
  const h2 = fnv1a32(`${payload}::${h1.toString(16)}`);
  return [
    ALPHABET[(h1 >>> 0) & 31],
    ALPHABET[(h1 >>> 10) & 31],
    ALPHABET[(h2 >>> 5) & 31],
    ALPHABET[(h2 >>> 15) & 31],
  ].join('');
}

export function generateDemoSoloKey(seg1 = 'UKEC', seg2 = '2026') {
  const s1 = String(seg1).toUpperCase();
  const s2 = String(seg2).toUpperCase();
  if (!/^[A-Z0-9]{4}$/.test(s1) || !/^[A-Z0-9]{4}$/.test(s2)) {
    throw new Error('License key segments must each be 4 uppercase alphanumeric characters.');
  }
  return `DMCC-SOLO-${s1}-${s2}-${computeLicenseChecksum('SOLO', s1, s2)}`;
}

export function generateDemoAgencyKey(seg1 = 'AGCY', seg2 = '2026') {
  const s1 = String(seg1).toUpperCase();
  const s2 = String(seg2).toUpperCase();
  if (!/^[A-Z0-9]{4}$/.test(s1) || !/^[A-Z0-9]{4}$/.test(s2)) {
    throw new Error('License key segments must each be 4 uppercase alphanumeric characters.');
  }
  return `DMCC-AGCY-${s1}-${s2}-${computeLicenseChecksum('AGCY', s1, s2)}`;
}

export const SAMPLE_SOLO_EVAL_KEY = generateDemoSoloKey('UKEC', '2026');
export const SAMPLE_AGENCY_EVAL_KEY = generateDemoAgencyKey('AGCY', '2026');
export const SAMPLE_OFFLINE_EVAL_KEY = SAMPLE_AGENCY_EVAL_KEY;

export function validateLicenseKey(key) {
  const normalizedKey = String(key || '').trim().toUpperCase();
  if (!normalizedKey) {
    return { valid: false, normalizedKey: '', tier: TIERS.FREE, reason: 'Empty license key.' };
  }
  const match = KEY_PATTERN.exec(normalizedKey);
  if (!match) {
    return {
      valid: false,
      normalizedKey,
      tier: TIERS.FREE,
      reason: 'Invalid format. Expected DMCC-SOLO-XXXX-XXXX-CCCC or DMCC-AGCY-XXXX-XXXX-CCCC.',
    };
  }
  const [, planCode, seg1, seg2, provided] = match;
  if (provided !== computeLicenseChecksum(planCode, seg1, seg2)) {
    return { valid: false, normalizedKey, tier: TIERS.FREE, reason: 'Checksum mismatch. Offline verification failed.' };
  }
  const tier = planCode === 'AGCY' ? TIERS.AGENCY : TIERS.SOLO;
  return {
    valid: true,
    normalizedKey,
    tier,
    reason:
      tier === TIERS.AGENCY
        ? 'Valid offline UK E-Com Agency White-Label ($69) license key.'
        : 'Valid offline UK E-Com Merchant Solo ($39) license key.',
  };
}

export function getTierCapabilities(state = {}) {
  const src = state && typeof state === 'object' ? state : {};
  const explicitTier = String(src.tier || '').trim().toLowerCase();
  const keyCheck = src.licenseKey ? validateLicenseKey(src.licenseKey) : { valid: false, tier: TIERS.FREE };

  const evalAgency =
    explicitTier === TIERS.AGENCY ||
    explicitTier === 'agency_preview' ||
    Boolean(src.offlineAgencyPreview);
  const evalSolo = explicitTier === TIERS.SOLO || Boolean(src.offlineSoloPreview);

  if ((keyCheck.valid && keyCheck.tier === TIERS.AGENCY) || (evalAgency && !Boolean(src.checkoutEnabled))) {
    return Object.freeze({
      tier: TIERS.AGENCY,
      watermarkPdf: false,
      maxPdfSteps: Number.POSITIVE_INFINITY,
      maxPdfPages: Number.POSITIVE_INFINITY,
      maxPdfFindings: Number.POSITIVE_INFINITY,
      allowUnlimitedBatch: true,
      allowFullRegister: true,
      allowWhiteLabel: true,
      allowCsvExport: true,
      unlockedBy: keyCheck.valid ? 'offline_agency_key' : 'offline_agency_profile',
    });
  }
  if ((keyCheck.valid && keyCheck.tier === TIERS.SOLO) || (evalSolo && !Boolean(src.checkoutEnabled))) {
    return Object.freeze({
      tier: TIERS.SOLO,
      watermarkPdf: false,
      maxPdfSteps: Number.POSITIVE_INFINITY,
      maxPdfPages: Number.POSITIVE_INFINITY,
      maxPdfFindings: Number.POSITIVE_INFINITY,
      allowUnlimitedBatch: true,
      allowFullRegister: true,
      allowWhiteLabel: false,
      allowCsvExport: true,
      unlockedBy: keyCheck.valid ? 'offline_solo_key' : 'offline_solo_profile',
    });
  }
  return Object.freeze({
    tier: TIERS.FREE,
    watermarkPdf: true,
    maxPdfSteps: FREE_STEP_CAP,
    maxPdfPages: FREE_PAGE_CAP,
    maxPdfFindings: FREE_FINDING_CAP,
    allowUnlimitedBatch: false,
    allowFullRegister: false,
    allowWhiteLabel: false,
    allowCsvExport: false,
    unlockedBy: 'free_default',
  });
}

export const validateOfflineLicenseKey = validateLicenseKey;
export const getEffectiveCapabilities = getTierCapabilities;
