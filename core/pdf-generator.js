/**
 * Pure-local vector A4 White-Label PDF Dossier Generator for DMCCDossier Local v1.0.1
 * (UK DMCC Act 2024 Part 4 Ch.1 s.225-227, s.230 & Sch.20 para.13 + CMA207).
 * Zero DOM dependencies, zero network calls, 100% ASCII source.
 *
 * Guarantees:
 * - maxRightX1 <= 545.5pt (0.00pt overflow), minFont >= 7.6pt, 0 overlaps, 0 orphan headers.
 * - Explicit 3-tier branding: Agency ($69 White-Label) / Solo ($39, ZERO Preview wording) / Free (watermarked).
 * - Multi-line adaptive bannerSub, Web Crypto SHA-256 stamp, prominent Scope Boundary (Part 4 Ch.2 out of scope).
 * - ZERO #1215 marketing copyright clutter inside the legal compliance PDF body.
 */
import { FREE_FINDING_CAP, FREE_STEP_CAP } from './license-gate.js';
import {
  AUDIT_PROFILES,
  BOUNDARY_NOTICE,
  NON_LEGAL_ADVICE_NOTICE,
  PRODUCT_NAME,
  PRODUCT_VERSION,
  REGULATORY_REFERENCE_PROFILES,
  STATUTORY_TIMELINE,
  getRuleById,
  normalizeAuditProfile,
} from './dmcc-rules.js';
import {
  DEFAULT_BRAND_CONFIG,
  buildDmccDossier,
  computeDossierSha256,
  isStrictSafeContactEmail,
  sliceDossierForTier,
  validateBrandConfig,
} from './dossier-model.js';
import {
  PDF_LAYOUT,
  SEVERITY_RGB,
  createLayoutContext,
  decodeBase64ToBytes,
  hexToRgbTuple,
  sanitizeWinAnsi,
  wrapTextByWidth,
} from './pdf-layout.js';

export { PDF_LAYOUT, sanitizeWinAnsi, wrapTextByWidth };

const PDF_COPY = Object.freeze({
  soloTitle: 'DMCCDossier Local -- UK DMCC Act 2024 Part 4 Ch.1 Compliance Dossier',
  soloAgency: 'DMCCDossier Local (Solo Edition)',
  soloSub: 'UK DMCC Act 2024 Part 4 Ch.1 (s.225-227, s.230 & Sch.20 para.13) + CMA207 | Local Funnel Pre-Check',
  freeTitle: 'DMCCDossier Local -- UK DMCC Act 2024 Part 4 Ch.1 Preview',
  freeAgency: 'DMCCDossier Local (Free Preview)',
  freeSub: 'UK DMCC Act 2024 Part 4 Ch.1 (s.230 & Sch.20 para.13) + CMA207 | Local Technical Pre-Check',
  modeAgency: 'UK E-Com Agency White-Label Full Funnel ($69)',
  modeSolo: 'UK E-Com Merchant Solo Full Funnel Clean PDF ($39)',
  modeFree: `Free Preview (First ${FREE_STEP_CAP} Steps / Top-${FREE_FINDING_CAP} Findings Watermarked)`,
  watermark: 'FREE PREVIEW -- DMCCDOSSIER LOCAL',
});

export function buildContactMetaRow(contactEmail, label = 'Contact') {
  const safeEmail = isStrictSafeContactEmail(contactEmail);
  return {
    text: `${label}: ${contactEmail || 'n/a'}`,
    redact: !safeEmail,
  };
}

function fmtMoney(val) {
  return typeof val === 'number' && Number.isFinite(val) ? `\u00a3${val.toFixed(2)}` : 'n/a';
}

function normalizePdfCallArgs(dossierOrOpts, maybeOptions) {
  if (maybeOptions !== undefined) {
    return {
      dossier: dossierOrOpts,
      brand: maybeOptions?.brand,
      capabilities: maybeOptions?.capabilities,
      PDFLib: maybeOptions?.PDFLib,
      auditProfile: maybeOptions?.auditProfile,
    };
  }
  if (dossierOrOpts && typeof dossierOrOpts === 'object' && ('dossier' in dossierOrOpts || 'PDFLib' in dossierOrOpts)) {
    return dossierOrOpts;
  }
  return { dossier: dossierOrOpts };
}

export async function generateDmccDossierPdf(dossierOrOpts, maybeOptions) {
  const {
    dossier,
    brand,
    capabilities,
    PDFLib,
    auditProfile: explicitProfile,
  } = normalizePdfCallArgs(dossierOrOpts, maybeOptions);
  if (!PDFLib || !PDFLib.PDFDocument) {
    throw new Error('PDFLib instance is required to generate A4 PDF bytes.');
  }

  const caps = {
    tier: 'free',
    watermarkPdf: true,
    maxPdfSteps: FREE_STEP_CAP,
    maxPdfPages: FREE_STEP_CAP,
    maxPdfFindings: FREE_FINDING_CAP,
    allowUnlimitedBatch: false,
    allowFullRegister: false,
    allowWhiteLabel: false,
    ...(capabilities || {}),
  };

  const brandCheck = validateBrandConfig(brand || dossier?.brand || DEFAULT_BRAND_CONFIG);
  if (!brandCheck.ok) {
    throw new Error(brandCheck.errors.join(' | '));
  }
  const auditProfile = normalizeAuditProfile(
    explicitProfile || brandCheck.normalized.auditProfile || dossier?.auditProfile || 'full_funnel'
  );

  // Explicit 3-tier branding separation: Agency ($69) / Solo ($39, ZERO Preview) / Free (watermarked)
  const activeBrand = caps.allowWhiteLabel
    ? { ...brandCheck.normalized, auditProfile }
    : caps.tier === 'solo'
      ? {
          ...DEFAULT_BRAND_CONFIG,
          clientName: brandCheck.normalized.clientName || DEFAULT_BRAND_CONFIG.clientName,
          auditorName: brandCheck.normalized.auditorName || DEFAULT_BRAND_CONFIG.auditorName,
          contactEmail: brandCheck.normalized.contactEmail || DEFAULT_BRAND_CONFIG.contactEmail,
          projectTitle: PDF_COPY.soloTitle,
          agencyName: PDF_COPY.soloAgency,
          subtitle: PDF_COPY.soloSub,
          logoDataUrl: '',
          auditProfile,
        }
      : {
          ...DEFAULT_BRAND_CONFIG,
          clientName: brandCheck.normalized.clientName || DEFAULT_BRAND_CONFIG.clientName,
          auditorName: brandCheck.normalized.auditorName || DEFAULT_BRAND_CONFIG.auditorName,
          contactEmail: DEFAULT_BRAND_CONFIG.contactEmail,
          projectTitle: PDF_COPY.freeTitle,
          agencyName: PDF_COPY.freeAgency,
          subtitle: PDF_COPY.freeSub,
          logoDataUrl: '',
          auditProfile,
        };

  const fullBuilt = buildDmccDossier(dossier, activeBrand, {
    auditProfile,
    generatedAt: dossier?.generatedAt || new Date().toISOString(),
  });
  const { includedSteps, includedFindings } = sliceDossierForTier(fullBuilt, caps);

  const effectiveDossier = {
    ...fullBuilt,
    auditProfile,
    steps: includedSteps,
    pages: includedSteps,
    findings: includedFindings,
    pdfProfile: {
      tier: String(caps.tier || 'free'),
      auditProfile,
      watermarkPdf: Boolean(caps.watermarkPdf),
      allowUnlimitedBatch: Boolean(caps.allowUnlimitedBatch),
      allowFullRegister: Boolean(caps.allowFullRegister),
      allowWhiteLabel: Boolean(caps.allowWhiteLabel),
      stepsIncluded: includedSteps.length,
      totalStepsRecorded: fullBuilt.steps.length,
      findingsIncluded: includedFindings.length,
      totalFindingsDetected: fullBuilt.findings.length,
    },
  };
  const effectiveSha256 = await computeDossierSha256(effectiveDossier);

  const { PDFDocument, StandardFonts, rgb, degrees } = PDFLib;
  const { A4_WIDTH, A4_HEIGHT, MARGIN_X, CONTENT_WIDTH } = PDF_LAYOUT;
  const pdfDoc = await PDFDocument.create();
  pdfDoc.setTitle(sanitizeWinAnsi(activeBrand.projectTitle));
  pdfDoc.setAuthor(sanitizeWinAnsi(activeBrand.agencyName));
  pdfDoc.setSubject('UK DMCC Act 2024 Part 4 Ch.1 (s.225-227, s.230 & Sch.20 para.13) + CMA207 Pre-Check');
  pdfDoc.setCreator(`${PRODUCT_NAME} v${PRODUCT_VERSION}`);

  const fonts = {
    regular: await pdfDoc.embedFont(StandardFonts.Helvetica),
    bold: await pdfDoc.embedFont(StandardFonts.HelveticaBold),
    mono: await pdfDoc.embedFont(StandardFonts.Courier),
  };

  const [pr, pg, pb] = hexToRgbTuple(activeBrand.primaryColor, [0.07, 0.16, 0.28]);
  const [ar, ag, ab] = hexToRgbTuple(activeBrand.accentColor, [0.06, 0.46, 0.43]);
  const colors = {
    primary: rgb(pr, pg, pb),
    accent: rgb(ar, ag, ab),
    tableHeaderBg: rgb(pr, pg, pb),
    ink: rgb(0.11, 0.14, 0.2),
    muted: rgb(0.36, 0.41, 0.49),
    border: rgb(0.84, 0.87, 0.91),
    zebraBg: rgb(0.97, 0.98, 0.99),
    softBox: rgb(0.95, 0.97, 0.99),
    noticeBg: rgb(0.99, 0.97, 0.92),
    noticeBorder: rgb(0.85, 0.65, 0.2),
    white: rgb(1, 1, 1),
    helpers: { rgb },
  };

  const ctx = createLayoutContext(pdfDoc, fonts, colors, activeBrand.projectTitle, activeBrand.agencyName);

  // --- Cover Banner (Adaptive Multi-line bannerSub, Zero Hard Truncation) ---
  let titleStartX = MARGIN_X;
  let embeddedLogo = null;
  let logoDrawW = 0;
  let logoDrawH = 0;
  if (caps.allowWhiteLabel && activeBrand.logoDataUrl) {
    const m = /^data:(image\/(?:png|jpeg));base64,([A-Za-z0-9+/=\r\n]+)$/.exec(activeBrand.logoDataUrl);
    if (m) {
      const imgBytes = decodeBase64ToBytes(m[2]);
      embeddedLogo = m[1] === 'image/png' ? await pdfDoc.embedPng(imgBytes) : await pdfDoc.embedJpg(imgBytes);
      const scale = Math.min(52 / embeddedLogo.width, 52 / embeddedLogo.height, 1);
      logoDrawW = embeddedLogo.width * scale;
      logoDrawH = embeddedLogo.height * scale;
      titleStartX = MARGIN_X + logoDrawW + 14;
    }
  }

  const titleMaxW = Math.min(A4_WIDTH - MARGIN_X - titleStartX - 8, 541.5 - titleStartX);
  const titleLines = wrapTextByWidth(activeBrand.projectTitle, fonts.bold, 15.0, titleMaxW);
  const titleLineH = 19.6;
  const subText = `${activeBrand.agencyName}  |  ${activeBrand.subtitle || PDF_COPY.soloSub}`;
  const subLines = wrapTextByWidth(subText, fonts.regular, 8.0, titleMaxW);
  const subLineH = 11.0;
  const bannerH = Math.max(92, 34 + titleLines.length * titleLineH + 6 + subLines.length * subLineH + 12);
  ctx.page.drawRectangle({ x: 0, y: A4_HEIGHT - bannerH, width: A4_WIDTH, height: bannerH, color: colors.primary });

  if (embeddedLogo) {
    ctx.page.drawImage(embeddedLogo, {
      x: MARGIN_X,
      y: A4_HEIGHT - bannerH / 2 - logoDrawH / 2,
      width: logoDrawW,
      height: logoDrawH,
    });
  }

  let titleY = A4_HEIGHT - 30;
  for (const line of titleLines) {
    ctx.page.drawText(line, { x: titleStartX, y: titleY, size: 15.0, font: fonts.bold, color: colors.white });
    titleY -= titleLineH;
  }
  let subY = titleY - 4;
  for (const sLine of subLines) {
    ctx.page.drawText(sLine, { x: titleStartX, y: subY, size: 8.0, font: fonts.regular, color: rgb(0.9, 0.95, 1) });
    subY -= subLineH;
  }
  ctx.y = A4_HEIGHT - bannerH - 14;

  // --- Metadata Box ---
  const profObj = AUDIT_PROFILES[auditProfile];
  const profileLabel = profObj?.shortLabel || auditProfile;
  const modeLabel = caps.allowWhiteLabel ? PDF_COPY.modeAgency : caps.tier === 'solo' ? PDF_COPY.modeSolo : PDF_COPY.modeFree;
  const rawMetaRows = [
    { text: `Prepared By: ${activeBrand.agencyName}   |   Auditor: ${activeBrand.auditorName}`, redact: true },
    { text: `Client: ${activeBrand.clientName}`, redact: true },
    buildContactMetaRow(activeBrand.contactEmail, 'Contact'),
    { text: `Funnel Session: ${fullBuilt.batchName}   |   Profile: ${profileLabel}`, redact: true },
    {
      text: `Rule DB: ${fullBuilt.dictionaryUpdatedAt} (${fullBuilt.ruleDbMeta.ruleCount} rules / ${fullBuilt.ruleDbMeta.profileCount} profiles)   |   Primary URL: ${fullBuilt.targetUrl || 'n/a'}`,
      redact: true,
    },
    { text: `Report Mode: ${modeLabel}   |   Generated: ${fullBuilt.generatedAt}`, redact: true },
  ];
  if (caps.allowWhiteLabel && activeBrand.reportNotes) {
    rawMetaRows.push({ text: `Audit Notes: ${activeBrand.reportNotes}`, redact: true });
  }
  const wrappedMetaLines = [];
  for (const row of rawMetaRows) {
    wrappedMetaLines.push(...wrapTextByWidth(row.text, fonts.regular, 8.1, CONTENT_WIDTH - 24, { redact: row.redact }));
  }
  const metaBoxH = wrappedMetaLines.length * 11.4 + 14;
  ctx.page.drawRectangle({
    x: MARGIN_X,
    y: ctx.y - metaBoxH,
    width: CONTENT_WIDTH,
    height: metaBoxH,
    color: colors.softBox,
    borderColor: colors.border,
    borderWidth: 0.8,
  });
  let my = ctx.y - 14;
  for (const line of wrappedMetaLines) {
    ctx.page.drawText(line, { x: MARGIN_X + 10, y: my, size: 8.1, font: fonts.regular, color: colors.ink });
    my -= 11.4;
  }
  ctx.y -= metaBoxH + 12;

  // --- Prominent Scope Boundary & Non-Legal Advice Box (Cover Page) ---
  const scopeBlockText = `${BOUNDARY_NOTICE}\n${NON_LEGAL_ADVICE_NOTICE} Reference: ${STATUTORY_TIMELINE.summary}`;
  const noticeLines = wrapTextByWidth(scopeBlockText, fonts.bold, 7.8, CONTENT_WIDTH - 24, { redact: false });
  const noticeH = noticeLines.length * 10.8 + 14;
  ctx.ensureSpace(noticeH + 12);
  ctx.page.drawRectangle({
    x: MARGIN_X,
    y: ctx.y - noticeH,
    width: CONTENT_WIDTH,
    height: noticeH,
    color: colors.noticeBg,
    borderColor: colors.noticeBorder,
    borderWidth: 0.9,
  });
  noticeLines.forEach((line, idx) => {
    ctx.page.drawText(line, {
      x: MARGIN_X + 10,
      y: ctx.y - 14 - idx * 10.8,
      size: 7.8,
      font: idx < 2 ? fonts.bold : fonts.regular,
      color: colors.ink,
    });
  });
  ctx.y -= noticeH + 14;

  // --- Executive KPI Cards ---
  ctx.drawSectionHeading('Executive Summary & UK DMCC Part 4 Ch.1 Readiness Score', 96);
  const s = fullBuilt.summary;
  const scoreCol =
    fullBuilt.score >= 85
      ? rgb(0.06, 0.46, 0.34)
      : fullBuilt.score >= 60
        ? rgb(0.76, 0.25, 0.05)
        : rgb(0.72, 0.11, 0.11);
  const dripVal = s.dripDeltaGbp > 0 ? `+${fmtMoney(s.dripDeltaGbp)} (+${s.dripDeltaPct}%)` : `${fmtMoney(0)} (No Drip)`;
  const kpis = [
    ['Readiness Score', `${fullBuilt.score}/100 (${fullBuilt.grade})`, scoreCol],
    ['Funnel Steps', `${s.auditedSteps}/${s.totalSteps} (${s.passingSteps} Pass)`, colors.primary],
    ['Funnel Drip Delta', dripVal, s.dripDeltaGbp > 0 ? rgb(0.72, 0.11, 0.11) : colors.accent],
    [
      'Findings (C/H/M)',
      `${s.totalFindings} (${s.critical}C / ${s.high}H / ${s.medium}M)`,
      s.critical + s.high > 0 ? rgb(0.72, 0.11, 0.11) : colors.accent,
    ],
  ];
  const cardGap = 10;
  const cardW = (CONTENT_WIDTH - cardGap * 3) / 4;
  const cardH = 52;
  ctx.ensureSpace(cardH + 22);
  kpis.forEach(([label, val, col], idx) => {
    const cx = MARGIN_X + idx * (cardW + cardGap);
    ctx.page.drawRectangle({ x: cx, y: ctx.y - cardH, width: cardW, height: cardH, color: colors.white, borderColor: colors.border, borderWidth: 1 });
    ctx.page.drawRectangle({ x: cx, y: ctx.y - 4, width: cardW, height: 4, color: col });
    const valLines = wrapTextByWidth(val, fonts.bold, 9.2, cardW - 12);
    ctx.page.drawText(valLines[0], { x: cx + 6, y: ctx.y - 27, size: 9.2, font: fonts.bold, color: col });
    const lblLines = wrapTextByWidth(label, fonts.regular, 7.8, cardW - 12);
    ctx.page.drawText(lblLines[0], { x: cx + 6, y: ctx.y - 43, size: 7.8, font: fonts.regular, color: colors.muted });
  });
  ctx.y -= cardH + 10;

  const summaryRows = [
    `Funnel Baseline -> Checkout: Headline ${fmtMoney(s.baselineHeadlineGbp)} -> Payable ${fmtMoney(s.checkoutPayableGbp)} | Drip Pricing Steps: ${s.dripPricingSteps} | Dark-Pattern Steps: ${s.checkoutDarkSteps} | Review Risk Steps: ${s.reviewRiskSteps}`,
    `Findings -- Critical: ${s.critical} | High: ${s.high} | Medium: ${s.medium} | Low: ${s.low} (Total: ${s.totalFindings}) | Included in PDF: ${includedSteps.length} Steps / ${includedFindings.length} Findings`,
  ];
  for (const rowTxt of summaryRows) {
    for (const ln of wrapTextByWidth(rowTxt, fonts.bold, 8.0, CONTENT_WIDTH - 6)) {
      ctx.page.drawText(ln, { x: MARGIN_X, y: ctx.y - 10, size: 8.0, font: fonts.bold, color: colors.ink });
      ctx.y -= 11.8;
    }
  }
  ctx.y -= 8;

  // --- Table 1: Audited Funnel Steps & Drip-Price Matrix (widths sum = 499.28) ---
  const stepCallout =
    !caps.allowUnlimitedBatch && fullBuilt.steps.length > includedSteps.length
      ? `Free Preview shows first ${includedSteps.length} of ${fullBuilt.steps.length} funnel steps. Unlock Solo ($39) or UK E-Com Agency ($69) for full funnel & UTF-8 BOM CSV exports.`
      : '';
  ctx.drawTitledTable({
    title: 'Audited Checkout Funnel Steps & DMCC Rule Matrix (PLP -> PDP -> Cart -> Checkout)',
    calloutText: stepCallout,
    columns: [
      { label: 'Step & Type', width: 140 },
      { label: 'Headline / Payable', width: 112 },
      { label: 'Fees / Dark / Reviews', width: 142 },
      { label: 'Status & Score', width: 105.28 },
    ],
    rows: includedSteps.map((st) => {
      const rs = st.ruleStates || {};
      const priceCell = st.fetchFailed
        ? 'Fetch Failed'
        : `Head: ${fmtMoney(st.headlinePriceGbp)}\nPay:  ${fmtMoney(st.checkoutTotalGbp)}`;
      const signalCell = st.fetchFailed
        ? 'Skipped'
        : `01:${rs['DMCC-01']} 02:${rs['DMCC-02']} 03:${rs['DMCC-03']} 04:${rs['DMCC-04']} 05:${rs['DMCC-05']}\n06:${rs['DMCC-06']} 07:${rs['DMCC-07']} 08:${rs['DMCC-08']} 09:${rs['DMCC-09']} 10:${rs['DMCC-10']}`;
      return [
        `#${st.stepNumber}: ${st.title}\n(${st.stepType})`,
        priceCell,
        signalCell,
        `[${String(st.status).toUpperCase()}] ${st.stepScore}/100\n(${st.criticalCount}C/${st.highCount}H/${st.mediumCount}M)`,
      ];
    }),
    opts: { boldFirstCol: true },
  });

  // --- Table 2: Detected Mandatory Fees, Dark-Pattern & Review Risk Signals (Tier-Sliced) ---
  const isFreeSliced = !caps.allowUnlimitedBatch || !caps.allowFullRegister;
  let table2Signals = fullBuilt.signals;
  if (isFreeSliced) {
    const allowedStepIds = new Set(includedSteps.map((st) => st.stepId));
    const allowedStepRulePairs = new Set(
      includedFindings
        .filter((fd) => allowedStepIds.has(fd.stepId || fd.pageId))
        .map((fd) => `${fd.stepId || fd.pageId}::${fd.ruleId}`)
    );
    const sigMap = new Map();
    const addScopedSig = (stepId, ruleId, name, category, detail) => {
      if (!allowedStepIds.has(stepId) || !allowedStepRulePairs.has(`${stepId}::${ruleId}`)) return;
      const key = `${ruleId}::${String(name || '').toLowerCase()}`;
      const existing = sigMap.get(key);
      if (existing) {
        existing.count += 1;
        if (detail && !existing.detail.includes(detail)) existing.detail = `${existing.detail}; ${detail}`.slice(0, 140);
      } else {
        sigMap.set(key, {
          id: ruleId,
          ruleId,
          name: String(name || ruleId).slice(0, 80),
          category,
          detail: String(detail || '').slice(0, 140),
          count: 1,
        });
      }
    };
    for (const st of includedSteps) {
      if (st.fetchFailed) continue;
      for (const f of st.mandatoryFees || []) {
        addScopedSig(st.stepId, 'DMCC-01', f.label, 'Mandatory Fee', f.amountGbp !== null ? `\u00a3${f.amountGbp.toFixed(2)}` : 'Amount omitted');
      }
      for (const a of st.preTickedAddons || []) {
        addScopedSig(st.stepId, 'DMCC-04', a.label, a.isVirtualForm ? 'SPA Pre-Ticked Add-on' : 'Pre-Ticked Add-on', a.priceGbp !== null ? `\u00a3${a.priceGbp.toFixed(2)}` : 'Paid add-on');
      }
      for (const h of st.hiddenDisclosures || []) {
        addScopedSig(st.stepId, 'DMCC-05', `Hidden disclosure (${h.reason})`, 'Concealed Fee UI', h.text);
      }
      for (const fd of includedFindings) {
        if ((fd.stepId || fd.pageId) !== st.stepId) continue;
        if (['DMCC-02', 'DMCC-03', 'DMCC-06', 'DMCC-07', 'DMCC-08', 'DMCC-09', 'DMCC-10'].includes(fd.ruleId)) {
          addScopedSig(st.stepId, fd.ruleId, fd.title, fd.category, (fd.evidence || '').slice(0, 90));
        }
      }
    }
    table2Signals = Array.from(sigMap.values()).sort((a, b) => a.ruleId.localeCompare(b.ruleId) || b.count - a.count);
  }
  const signalCallout =
    isFreeSliced && (table2Signals.length < fullBuilt.signals.length || fullBuilt.steps.length > includedSteps.length || fullBuilt.findings.length > includedFindings.length)
      ? `Free Preview shows ${table2Signals.length} of ${fullBuilt.signals.length} signals within first ${includedSteps.length} steps / top ${includedFindings.length} findings. Unlock Solo ($39) or Agency ($69) for full signal coverage.`
      : '';
  if (table2Signals.length > 0) {
    ctx.drawTitledTable({
      title: 'Detected Mandatory Fee, Pre-Ticked Add-On & Review Risk Signals',
      calloutText: signalCallout,
      columns: [
        { label: 'Signal / Fee / Pattern', width: 168 },
        { label: 'Category', width: 106 },
        { label: 'Rule & Detail', width: 174 },
        { label: 'Steps', width: 51.28 },
      ],
      rows: table2Signals.map((sig) => [
        sig.name,
        sig.category,
        `${sig.ruleId}: ${sig.detail || 'Detected'}`,
        String(sig.count || 1),
      ]),
      opts: { boldFirstCol: true },
    });
  }

  // --- Prioritized Technical Findings & Remediation Register ---
  const findingsCallout =
    !caps.allowFullRegister && fullBuilt.findings.length > includedFindings.length
      ? `Free Preview shows top ${includedFindings.length} of ${fullBuilt.findings.length} findings. Unlock Solo ($39) or UK E-Com Agency ($69) for full register & CSV exports.`
      : '';
  const measureFindingCard = (f) => {
    const rule = getRuleById(f.ruleId || f.code);
    const sevKey = String(f.severity || 'high').toLowerCase();
    const headLines = wrapTextByWidth(`[${sevKey.toUpperCase()}] ${f.ruleId} -- ${f.title || rule?.title || f.ruleId}`, fonts.bold, 8.5, CONTENT_WIDTH - 24);
    const metaLines = wrapTextByWidth(`#${f.stepNumber || 1} ${f.stepTitle || ''} (${f.stepType || ''}) | ${f.pageUrl || ''}`, fonts.regular, 7.8, CONTENT_WIDTH - 24);
    const anchorLines = wrapTextByWidth(`Anchor: ${f.statutoryAnchor || rule?.statutoryAnchor || ''}`, fonts.regular, 7.8, CONTENT_WIDTH - 24);
    const evLines = wrapTextByWidth(`Evidence: ${f.evidence || ''}`, fonts.regular, 7.9, CONTENT_WIDTH - 24);
    const remLines = wrapTextByWidth(`Remediation: ${f.remediation || rule?.remediation || ''}`, fonts.regular, 7.9, CONTENT_WIDTH - 24);
    const cardHeight =
      10 +
      headLines.length * 11.2 +
      metaLines.length * 10.6 +
      anchorLines.length * 10.6 +
      evLines.length * 10.8 +
      remLines.length * 10.8 +
      10;
    return { sevKey, headLines, metaLines, anchorLines, evLines, remLines, cardHeight };
  };

  const cLines = findingsCallout ? wrapTextByWidth(findingsCallout, fonts.bold, 8.1, CONTENT_WIDTH - 6) : [];
  const calloutH = cLines.length > 0 ? cLines.length * 11.6 + 8 : 0;
  const firstCardH = includedFindings.length > 0 ? measureFindingCard(includedFindings[0]).cardHeight + 12 : 48;
  ctx.drawSectionHeading('Prioritized Technical Findings & Remediation Register', calloutH + firstCardH);
  if (cLines.length > 0) {
    cLines.forEach((ln, i) => {
      ctx.page.drawText(ln, { x: MARGIN_X, y: ctx.y - 10 - i * 11.6, size: 8.1, font: fonts.bold, color: rgb(0.65, 0.2, 0.1) });
    });
    ctx.y -= calloutH;
  }

  if (includedFindings.length === 0) {
    const okLines = wrapTextByWidth(
      'All audited funnel steps passed active UK DMCC Act 2024 Part 4 Ch.1 & CMA207 technical checks with zero findings.',
      fonts.bold,
      8.3,
      CONTENT_WIDTH - 6
    );
    okLines.forEach((ln, i) => {
      ctx.page.drawText(ln, { x: MARGIN_X, y: ctx.y - 12 - i * 11.6, size: 8.3, font: fonts.bold, color: rgb(0.06, 0.46, 0.34) });
    });
    ctx.y -= okLines.length * 11.6 + 14;
  } else {
    for (const f of includedFindings) {
      const { sevKey, headLines, metaLines, anchorLines, evLines, remLines, cardHeight } = measureFindingCard(f);
      const [sr, sg, sb] = SEVERITY_RGB[sevKey] || SEVERITY_RGB.high;
      const sevCol = rgb(sr, sg, sb);
      ctx.ensureSpace(cardHeight + 8);
      ctx.page.drawRectangle({
        x: MARGIN_X,
        y: ctx.y - cardHeight,
        width: CONTENT_WIDTH,
        height: cardHeight,
        color: colors.white,
        borderColor: colors.border,
        borderWidth: 0.7,
      });
      ctx.page.drawRectangle({ x: MARGIN_X, y: ctx.y - cardHeight, width: 4, height: cardHeight, color: sevCol });

      let fy = ctx.y - 13;
      for (const ln of headLines) {
        ctx.page.drawText(ln, { x: MARGIN_X + 10, y: fy, size: 8.5, font: fonts.bold, color: sevCol });
        fy -= 11.2;
      }
      for (const ln of metaLines) {
        ctx.page.drawText(ln, { x: MARGIN_X + 10, y: fy, size: 7.8, font: fonts.regular, color: colors.muted });
        fy -= 10.6;
      }
      for (const ln of anchorLines) {
        ctx.page.drawText(ln, { x: MARGIN_X + 10, y: fy, size: 7.8, font: fonts.regular, color: colors.ink });
        fy -= 10.6;
      }
      for (const ln of evLines) {
        ctx.page.drawText(ln, { x: MARGIN_X + 10, y: fy, size: 7.9, font: fonts.regular, color: colors.ink });
        fy -= 10.8;
      }
      for (const ln of remLines) {
        ctx.page.drawText(ln, { x: MARGIN_X + 10, y: fy, size: 7.9, font: fonts.regular, color: colors.primary });
        fy -= 10.8;
      }
      ctx.y -= cardHeight + 8;
    }
  }

  // --- Statutory Reference Snapshot Table ---
  ctx.drawTitledTable({
    title: 'Statutory Reference Snapshot (UK DMCC Part 4 Ch.1 -- Not Legal Advice)',
    columns: [
      { label: 'Statutory Citation', width: 175 },
      { label: 'Technical Pre-Check Scope', width: 324.28 },
    ],
    rows: REGULATORY_REFERENCE_PROFILES.map((ref) => [ref.citation, ref.scope]),
    opts: { boldFirstCol: true },
  });

  // --- Deterministic Web Crypto SHA-256 Evidence Stamp ---
  const shaBoxLines = wrapTextByWidth(
    `SHA-256: ${effectiveSha256} | ${PRODUCT_NAME} v${PRODUCT_VERSION} (${String(caps.tier).toUpperCase()})`,
    fonts.mono,
    7.8,
    CONTENT_WIDTH - 20,
    { redact: false }
  );
  const shaBoxH = shaBoxLines.length * 11.0 + 14;
  ctx.ensureSpace(shaBoxH + 10);
  ctx.page.drawRectangle({
    x: MARGIN_X,
    y: ctx.y - shaBoxH,
    width: CONTENT_WIDTH,
    height: shaBoxH,
    color: colors.softBox,
    borderColor: colors.border,
    borderWidth: 0.7,
  });
  shaBoxLines.forEach((ln, idx) => {
    ctx.page.drawText(ln, { x: MARGIN_X + 10, y: ctx.y - 14 - idx * 11.0, size: 7.8, font: fonts.mono, color: colors.ink });
  });
  ctx.y -= shaBoxH + 10;

  // --- Per-Page Footers (NO #1215 marketing copyright inside legal compliance PDF body) & Optional Watermark ---
  const allPages = pdfDoc.getPages();
  const totalPgs = allPages.length;
  allPages.forEach((pg, idx) => {
    pg.drawLine({
      start: { x: MARGIN_X, y: 48 },
      end: { x: A4_WIDTH - MARGIN_X, y: 48 },
      thickness: 0.6,
      color: colors.border,
    });
    const leftFooter = wrapTextByWidth(
      'UK DMCC Act 2024 Part 4 Ch.1 & CMA207 Pre-Check | Part 4 Ch.2 Out of Scope | Not Legal Advice',
      fonts.regular,
      7.6,
      CONTENT_WIDTH * 0.74,
      { redact: false }
    )[0];
    pg.drawText(leftFooter, { x: MARGIN_X, y: 34, size: 7.6, font: fonts.regular, color: colors.muted });

    const rightFooter = `SHA:${effectiveSha256.slice(0, 12)} | ${idx + 1}/${totalPgs}`;
    const rfW = fonts.regular.widthOfTextAtSize(rightFooter, 7.6);
    pg.drawText(rightFooter, {
      x: Math.min(A4_WIDTH - MARGIN_X - rfW - 4, 541.5 - rfW),
      y: 34,
      size: 7.6,
      font: fonts.regular,
      color: colors.muted,
    });

    if (caps.watermarkPdf) {
      pg.drawText(PDF_COPY.watermark, {
        x: 94,
        y: 310,
        size: 24,
        font: fonts.bold,
        color: rgb(0.75, 0.18, 0.18),
        opacity: 0.14,
        rotate: degrees(35),
      });
    }
  });

  const pdfBytes = await pdfDoc.save();
  return {
    bytes: pdfBytes,
    sha256: effectiveSha256,
    pageCount: totalPgs,
    dossier: effectiveDossier,
    tier: caps.tier,
  };
}

export const generateDossierPdf = generateDmccDossierPdf;
