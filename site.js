import { DMCC_RULES, MANDATORY_FEE_KEYWORDS } from './core/dmcc-rules.js';
import {
  DEFAULT_BRAND_CONFIG,
  FIELD_LIMITS,
  buildDmccDossier,
  mergeFunnelSnapshots,
  validateBatchSnapshot,
  validateBrandConfig,
} from './core/dossier-model.js';
import { getRawSamplePack } from './core/sample-dossier.js';
import { TIERS, getTierCapabilities } from './core/license-gate.js';
import { exportFunnelStepMatrixCsv, exportRemediationRegisterCsv } from './core/csv-exporter.js';
import { generateDmccDossierPdf } from './core/pdf-generator.js';
import { parsePastedHtmlOffline } from './site-paste-parser.js';

const SAMPLE_ALIAS = Object.freeze({
  non_compliant_uk_drip_funnel: 'uk_drip_funnel_non_compliant',
  compliant_uk_transparent_store: 'uk_compliant_all_in_funnel',
  uk_drip_funnel_non_compliant: 'uk_drip_funnel_non_compliant',
  uk_reviews_sch20_risk: 'uk_reviews_sch20_risk',
  uk_compliant_all_in_funnel: 'uk_compliant_all_in_funnel',
});

const state = {
  snapshot: getRawSamplePack('uk_drip_funnel_non_compliant'),
  dossier: null,
  auditProfile: 'full_funnel',
  tierMode: TIERS.FREE,
  logoDataUrl: '',
};

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const fmtGbp = (v) => (typeof v === 'number' && Number.isFinite(v) ? `\u00a3${v.toFixed(2)}` : 'n/a');

function setStatus(msg, isError = false) {
  const el = $('wbStatus');
  el.textContent = msg;
  el.classList.toggle('err', Boolean(isError));
}

function triggerDownload(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1500);
}

function readBrand() {
  return {
    ...DEFAULT_BRAND_CONFIG,
    agencyName: $('wbAgencyName').value,
    subtitle: $('wbSubtitle').value,
    clientName: $('wbClientName').value,
    auditorName: $('wbAuditorName').value,
    contactEmail: $('wbContactEmail').value,
    primaryColor: $('wbPrimaryHex').value,
    logoDataUrl: state.logoDataUrl || '',
    auditProfile: state.auditProfile,
  };
}

function validateBrandUi() {
  const check = validateBrandConfig(readBrand());
  const errEl = $('wbBrandErrors');
  errEl.textContent = check.ok ? '' : check.errors.join(' ');
  errEl.classList.toggle('hidden', check.ok);
  return check;
}

function getCaps() {
  return getTierCapabilities({ tier: state.tierMode, checkoutEnabled: false });
}

function renderWorkbench() {
  const caps = getCaps();
  state.dossier = buildDmccDossier(
    { ...state.snapshot, auditProfile: state.auditProfile },
    readBrand(),
    { auditProfile: state.auditProfile }
  );
  const d = state.dossier;
  const s = d.summary;
  const delta = typeof s.dripDeltaGbp === 'number' && Number.isFinite(s.dripDeltaGbp) ? s.dripDeltaGbp : 0;
  $('wbPages').textContent = String(s.totalSteps);
  $('wbDelta').textContent = delta > 0.009 ? `+\u00a3${delta.toFixed(2)}` : '\u00a30.00';
  $('wbScore').textContent = `${d.score} (${d.grade})`;
  $('wbFindings').textContent = String(s.totalFindings);
  const includedSteps = caps.allowUnlimitedBatch ? s.totalSteps : Math.min(s.totalSteps, caps.maxPdfSteps || 3);
  $('wbTierCap').textContent = `${includedSteps} / ${s.totalSteps}`;

  $('wbPagesTable').innerHTML = d.steps.length
    ? `<table><thead><tr><th>#</th><th>Step</th><th>Headline / Payable</th><th>Fees / Add-ons / Hidden</th><th>Score</th><th>Status</th></tr></thead><tbody>${d.steps
        .map(
          (st) => `<tr><td>${st.stepNumber}</td><td><strong>${esc(st.title)}</strong><br><span class="sub">${esc(String(st.stepType).toUpperCase())} &middot; ${esc(st.url)}</span></td><td>Head: ${esc(fmtGbp(st.headlinePriceGbp))}<br>Pay: ${esc(fmtGbp(st.checkoutTotalGbp))}</td><td>Fees: ${(st.mandatoryFees || []).length} / Add-ons: ${(st.preTickedAddons || []).length} / Hidden: ${(st.hiddenDisclosures || []).length}</td><td>${st.stepScore}/100</td><td><span class="pill-tag pill-${st.status === 'pass' ? 'ok' : st.status === 'warn' ? 'medium' : 'critical'}">${esc(String(st.status).toUpperCase())}</span></td></tr>`
        )
        .join('')}</tbody></table>`
    : '<p class="sub">No funnel steps loaded. Append pasted HTML steps or reset to a sample funnel.</p>';

  $('wbFindingsMeta').textContent = `(${d.findings.length} active under ${state.auditProfile})`;
  $('wbFindingsTable').innerHTML = d.findings.length
    ? `<table><thead><tr><th>Rule</th><th>Severity</th><th>Step</th><th>Statutory Anchor</th><th>Evidence (PII-Redacted) &amp; Remediation</th></tr></thead><tbody>${d.findings
        .map(
          (f) => `<tr><td><strong>${esc(f.ruleId)}</strong><br><span class="sub">${esc(f.id)}</span></td><td><span class="pill-tag pill-${esc(f.severity)}">${esc(String(f.severity).toUpperCase())}</span></td><td>${esc(f.stepTitle)}<br><span class="sub">${esc(f.stepType)}</span></td><td>${esc(f.statutoryAnchor)}</td><td><strong>${esc(f.title)}</strong><br>${esc(f.evidence)}<br><span class="sub">Fix: ${esc(f.remediation)}</span></td></tr>`
        )
        .join('')}</tbody></table>`
    : '<p class="sub">Zero active UK DMCC Part 4 Ch.1 findings under the current profile.</p>';
  validateBrandUi();
}

function runLookup(query) {
  const q = String(query || '').trim().toLowerCase();
  if (!q) {
    $('wbLookupOutput').textContent = 'Type a rule code (DMCC-01..DMCC-10), statutory anchor (s.230 / Sch.20 / CMA207), or fee keyword to search offline.';
    return;
  }
  const matchedRules = DMCC_RULES.filter((r) => `${r.id} ${r.slug} ${r.category} ${r.statutoryAnchor} ${r.title} ${r.remediation}`.toLowerCase().includes(q));
  const matchedFees = MANDATORY_FEE_KEYWORDS.filter((kw) => kw.toLowerCase().includes(q));
  const parts = [];
  if (matchedFees.length) parts.push(`Mandatory Fee Terms (${matchedFees.length}): ${matchedFees.join(', ')}.`);
  if (matchedRules.length) parts.push(`Matched Rules (${matchedRules.length}): ${matchedRules.map((r) => `${r.id} [${r.statutoryAnchor}] -- ${r.title}`).join(' | ')}`);
  $('wbLookupOutput').textContent = parts.length ? parts.join(' ') : `No local DMCC Part 4 Ch.1 rule or fee term matched "${query}".`;
}

function bindEvents() {
  $('wbSamplePack').addEventListener('change', (e) => {
    const key = SAMPLE_ALIAS[e.target.value] || 'uk_drip_funnel_non_compliant';
    state.snapshot = getRawSamplePack(key);
    renderWorkbench();
    setStatus(`Loaded sample dataset: ${state.dossier.batchName}.`);
  });

  $('wbAuditProfile').addEventListener('change', (e) => {
    state.auditProfile = e.target.value;
    renderWorkbench();
  });

  $('wbTierMode').addEventListener('change', (e) => {
    state.tierMode = e.target.value;
    renderWorkbench();
  });

  $('wbAnalyzeHtmlBtn').addEventListener('click', () => {
    const html = $('wbPasteHtml').value;
    if (!html.trim()) { setStatus('Paste an HTML snippet first.', true); return; }
    const stepType = $('wbPasteStepType').value || 'auto';
    const snap = parsePastedHtmlOffline(html, { stepType, index: 0, url: `https://pasted-uk-store.example.co.uk/${stepType === 'auto' ? 'page' : stepType}-1` });
    state.snapshot = { batchName: 'Pasted Single-Page UK HTML Audit', auditProfile: state.auditProfile, steps: [snap], pages: [snap], generatedAt: new Date().toISOString() };
    renderWorkbench();
    setStatus(`Analyzed pasted HTML locally (${state.dossier.findings.length} finding(s), score ${state.dossier.score}/100).`);
  });

  $('wbAddStepHtmlBtn').addEventListener('click', () => {
    const html = $('wbPasteHtml').value;
    if (!html.trim()) { setStatus('Paste an HTML snippet to append.', true); return; }
    const stepType = $('wbPasteStepType').value || 'auto';
    const nextIdx = (state.snapshot.steps || []).length + 1;
    const snap = parsePastedHtmlOffline(html, { stepType, index: nextIdx - 1, url: `https://pasted-uk-store.example.co.uk/${stepType === 'auto' ? 'step' : stepType}-${nextIdx}` });
    const merged = mergeFunnelSnapshots(state.snapshot.steps || [], snap);
    state.snapshot = { batchName: 'Custom Multi-Step UK Paste-HTML Funnel', auditProfile: state.auditProfile, steps: merged, pages: merged, generatedAt: new Date().toISOString() };
    renderWorkbench();
    setStatus(`Appended step #${merged.length} locally. Funnel drip delta: ${$('wbDelta').textContent}.`);
  });

  $('wbClearFunnelBtn').addEventListener('click', () => {
    state.snapshot = { batchName: 'Custom Multi-Step UK Paste-HTML Funnel', auditProfile: state.auditProfile, steps: [], pages: [] };
    renderWorkbench();
    setStatus('Cleared custom funnel. Paste PLP -> PDP -> Cart -> Checkout HTML steps above.');
  });

  $('wbResetSampleBtn').addEventListener('click', () => {
    const key = SAMPLE_ALIAS[$('wbSamplePack').value] || 'uk_drip_funnel_non_compliant';
    state.snapshot = getRawSamplePack(key);
    renderWorkbench();
    setStatus('Reset workbench to selected UK sample dataset.');
  });

  $('wbImportJson').addEventListener('change', (e) => {
    const file = e.target.files && e.target.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      try {
        const check = validateBatchSnapshot(JSON.parse(String(reader.result || '{}')));
        if (!check.ok) throw new Error(check.errors.join(' '));
        state.snapshot = check.normalized;
        renderWorkbench();
        setStatus(`Imported ${check.normalized.steps.length} funnel step(s) locally.`);
      } catch (err) {
        setStatus(`BLOCKED: ${err?.message || err}`, true);
      } finally { e.target.value = ''; }
    };
    reader.readAsText(file);
  });

  ['wbAgencyName', 'wbSubtitle', 'wbClientName', 'wbAuditorName', 'wbContactEmail', 'wbPrimaryHex'].forEach((id) => {
    $(id).addEventListener('input', validateBrandUi);
  });

  $('wbLogoFile').addEventListener('change', (e) => {
    const file = e.target.files && e.target.files[0];
    if (!file) return;
    const mime = String(file.type || '').toLowerCase();
    if (!FIELD_LIMITS.logoAllowedMimes.includes(mime) || /\.svg$/i.test(file.name || '') || file.size === 0 || file.size > FIELD_LIMITS.logoMaxBytes) {
      state.logoDataUrl = ''; e.target.value = ''; $('wbLogoName').textContent = ''; $('wbRemoveLogo').classList.add('hidden');
      setStatus('BLOCKED: Logo must be PNG or JPEG (1 B..250 KB).', true);
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      state.logoDataUrl = String(reader.result || '');
      $('wbLogoName').textContent = `${file.name} (${Math.round(file.size / 1024)} KB)`;
      $('wbRemoveLogo').classList.remove('hidden');
      validateBrandUi();
      setStatus(`Logo loaded locally: ${file.name}.`);
    };
    reader.readAsDataURL(file);
  });

  $('wbRemoveLogo').addEventListener('click', () => {
    state.logoDataUrl = '';
    $('wbLogoFile').value = '';
    $('wbLogoName').textContent = '';
    $('wbRemoveLogo').classList.add('hidden');
    validateBrandUi();
    setStatus('Local logo removed.');
  });

  $('wbDownloadPdf').addEventListener('click', async () => {
    const btn = $('wbDownloadPdf');
    btn.disabled = true;
    try {
      const check = validateBrandUi();
      if (!check.ok) throw new Error(check.errors.join(' '));
      const caps = getCaps();
      const res = await generateDmccDossierPdf(state.dossier, { brand: check.normalized, capabilities: caps, PDFLib: globalThis.PDFLib, auditProfile: state.auditProfile });
      const suffix = caps.allowWhiteLabel ? 'agency-whitelabel' : caps.tier === 'solo' ? 'solo' : 'free-preview';
      triggerDownload(new Blob([res.bytes], { type: 'application/pdf' }), `dmccdossier-${state.auditProfile}-${suffix}.pdf`);
      setStatus(`Exported A4 PDF (${caps.tier}, ${res.bytes.length} B, SHA-256: ${res.sha256.slice(0, 12)}...).`);
    } catch (err) {
      setStatus(String(err?.message || err), true);
    } finally { btn.disabled = false; }
  });

  $('wbDownloadPageCsv').addEventListener('click', () => {
    const caps = getCaps();
    if (!caps.allowCsvExport) { setStatus('BLOCKED: CSV export requires Solo ($39) or UK E-Com Agency ($69) tier.', true); return; }
    const csv = exportFunnelStepMatrixCsv(state.dossier);
    triggerDownload(new Blob([csv], { type: 'text/csv;charset=utf-8' }), `dmccdossier-${state.auditProfile}-funnel-matrix.csv`);
    setStatus(`Exported Funnel Matrix CSV (${csv.length} chars, UTF-8 BOM).`);
  });

  $('wbDownloadRemCsv').addEventListener('click', () => {
    const caps = getCaps();
    if (!caps.allowCsvExport) { setStatus('BLOCKED: CSV export requires Solo ($39) or UK E-Com Agency ($69) tier.', true); return; }
    const csv = exportRemediationRegisterCsv(state.dossier);
    triggerDownload(new Blob([csv], { type: 'text/csv;charset=utf-8' }), `dmccdossier-${state.auditProfile}-remediation.csv`);
    setStatus(`Exported Remediation Register CSV (${csv.length} chars, UTF-8 BOM).`);
  });

  $('wbLookupInput').addEventListener('input', (e) => runLookup(e.target.value));
}

if ($('wbSamplePack')) {
  bindEvents();
  renderWorkbench();
  window.__DMCCDOSSIER_WORKBENCH_READY__ = true;
}
