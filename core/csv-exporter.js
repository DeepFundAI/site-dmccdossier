/**
 * RFC-4180 compliant CSV Exporters for DMCCDossier Local v1.0.1.
 * Enforces leading UTF-8 BOM (\uFEFF), leading-whitespace formula neutralization
 * (/^\s*[=+\-@\t\r]/ prefixed with '), and full PII snippet redaction.
 * Pure ES Module: zero DOM dependencies, zero network calls, 100% ASCII source.
 * NEVER renders #1215 marketing copyright inside compliance CSV rows.
 */
import { redactSensitiveSnippets, redactUrlSensitiveQuery } from './dmcc-analyzer.js';
import { BOUNDARY_NOTICE, NON_LEGAL_ADVICE_NOTICE, getRuleById } from './dmcc-rules.js';

const UTF8_BOM = '\uFEFF';
const FORMULA_TRIGGER_RE = /^\s*[=+\-@\t\r]/;

export function neutralizeCsvFormula(value) {
  const raw = value === null || value === undefined ? '' : String(value);
  const scrubbed = redactSensitiveSnippets(raw);
  if (scrubbed.length > 0 && FORMULA_TRIGGER_RE.test(scrubbed)) {
    return `'${scrubbed}`;
  }
  return scrubbed;
}

export function escapeCsvCell(value) {
  const safe = neutralizeCsvFormula(value);
  if (/[",\r\n]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

function toCsvRow(cells) {
  return cells.map(escapeCsvCell).join(',');
}

function fmtGbp(val) {
  return typeof val === 'number' && Number.isFinite(val) ? `GBP ${val.toFixed(2)}` : 'n/a';
}

export function exportFunnelStepMatrixCsv(dossier) {
  const headers = [
    'Step Index',
    'Step ID',
    'Step Type',
    'Page Title',
    'Audit Profile',
    'Page URL',
    'Fetch Status',
    'Headline Price (GBP)',
    'Checkout Payable (GBP)',
    'Funnel Drip Delta (GBP)',
    'Mandatory Fees Detected',
    'Pre-Ticked Add-ons (DMCC-04)',
    'Hidden Fee Disclosures (DMCC-05)',
    'Rule States (DMCC-01..10)',
    'Critical',
    'High',
    'Medium',
    'Low',
    'Step Score',
    'Status',
    'Scope Boundary & Non-Legal Disclaimer',
  ];

  const rows = [toCsvRow(headers)];
  const steps = Array.isArray(dossier?.steps) ? dossier.steps : Array.isArray(dossier?.pages) ? dossier.pages : [];
  const profile = dossier?.auditProfile || 'full_funnel';
  const dripDeltaGbp = dossier?.summary?.dripDeltaGbp ?? dossier?.funnelDelta?.dripDeltaGbp ?? 0;
  const note = `${BOUNDARY_NOTICE} | ${NON_LEGAL_ADVICE_NOTICE}`;

  for (const st of steps) {
    const rs = st.ruleStates || {};
    const fetchLabel = st.fetchFailed
      ? `FAILED (${st.fetchStatus ?? 'ERR'})`
      : st.fetchStatus !== null && st.fetchStatus !== undefined
        ? String(st.fetchStatus)
        : 'LIVE_DOM';
    const feeLabel = st.fetchFailed
      ? 'Skipped'
      : st.mandatoryFees && st.mandatoryFees.length > 0
        ? st.mandatoryFees.map((f) => `${f.label} (${f.amountGbp !== null ? fmtGbp(f.amountGbp) : 'TBC'})`).join('; ')
        : 'None';
    const addonLabel = st.fetchFailed
      ? 'Skipped'
      : st.preTickedAddons && st.preTickedAddons.length > 0
        ? st.preTickedAddons.map((a) => `${a.label}${a.priceGbp !== null ? ` (${fmtGbp(a.priceGbp)})` : ''}`).join('; ')
        : 'None';
    const hiddenLabel = st.fetchFailed
      ? 'Skipped'
      : st.hiddenDisclosures && st.hiddenDisclosures.length > 0
        ? st.hiddenDisclosures.map((h) => `[${h.reason}] ${h.text}`).join('; ')
        : 'None';
    const statesStr = st.fetchFailed
      ? 'Skipped'
      : ['DMCC-01', 'DMCC-02', 'DMCC-03', 'DMCC-04', 'DMCC-05', 'DMCC-06', 'DMCC-07', 'DMCC-08', 'DMCC-09', 'DMCC-10']
          .map((id) => `${id}:${rs[id] || 'N/A'}`)
          .join(' | ');

    rows.push(
      toCsvRow([
        st.stepNumber ?? '',
        st.stepId || st.pageId || '',
        st.stepType || 'other',
        st.title || '',
        profile,
        redactUrlSensitiveQuery(st.url || ''),
        fetchLabel,
        fmtGbp(st.headlinePriceGbp),
        fmtGbp(st.checkoutTotalGbp),
        st.stepType === 'checkout' || st.stepType === 'cart' ? fmtGbp(dripDeltaGbp) : 'n/a',
        feeLabel,
        addonLabel,
        hiddenLabel,
        statesStr,
        st.criticalCount ?? 0,
        st.highCount ?? 0,
        st.mediumCount ?? 0,
        st.lowCount ?? 0,
        st.stepScore ?? 0,
        String(st.status || 'fail').toUpperCase(),
        note,
      ])
    );
  }
  return `${UTF8_BOM}${rows.join('\r\n')}\r\n`;
}

export function exportRemediationRegisterCsv(dossier) {
  const headers = [
    'Finding ID',
    'Rule ID',
    'Rule Slug',
    'Severity',
    'Category',
    'Audit Profile',
    'Step ID',
    'Step Type',
    'Page Title',
    'Page URL',
    'Title',
    'Statutory Anchor (UK DMCC Act 2024 Part 4 Ch.1 / CMA207)',
    'Observed Evidence (PII-Redacted)',
    'Recommended Technical Remediation (Not Legal Advice)',
  ];

  const rows = [toCsvRow(headers)];
  const findings = Array.isArray(dossier?.findings) ? dossier.findings : [];
  const profile = dossier?.auditProfile || 'full_funnel';

  for (const f of findings) {
    const rule = getRuleById(f.ruleId || f.code);
    rows.push(
      toCsvRow([
        f.id || '',
        f.ruleId || f.code || '',
        f.ruleSlug || rule?.slug || '',
        String(f.severity || 'high').toUpperCase(),
        f.category || rule?.category || '',
        profile,
        f.stepId || f.pageId || '',
        f.stepType || '',
        f.stepTitle || f.pageTitle || '',
        redactUrlSensitiveQuery(f.pageUrl || ''),
        f.title || rule?.title || '',
        f.statutoryAnchor || rule?.statutoryAnchor || 'DMCC Act 2024 Part 4 Ch.1 & CMA207',
        f.evidence || '',
        f.remediation || rule?.remediation || '',
      ])
    );
  }
  return `${UTF8_BOM}${rows.join('\r\n')}\r\n`;
}

export const exportDmccStepMatrixCsv = exportFunnelStepMatrixCsv;
export const exportDossierCsv = exportRemediationRegisterCsv;
