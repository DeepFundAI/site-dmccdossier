import { normalizeStepSnapshot } from './core/dossier-model.js';
import {
  extractQuantityFromText,
  redactSensitiveSnippets,
  redactUrlSensitiveQuery,
} from './core/dmcc-analyzer.js';

const PRICE_TOKEN_SRC = '(?:\\u00a3[ \\t]*\\d{1,5}(?:,\\d{3})*(?:\\.\\d{1,2})?|\\bGBP[ \\t]+\\d{1,5}(?:,\\d{3})*(?:\\.\\d{1,2})?\\b|\\b\\d{1,5}(?:,\\d{3})*(?:\\.\\d{1,2})?[ \\t]+GBP\\b|\\b\\d{1,3}p\\b)';
const REF_PREFIX_RE = new RegExp(`\\b(?:was|rrp|save|saving|originally|previous(?:ly)?|list[ \\t]+price|usual[ \\t]+price|compare[ \\t]+at|worth)[ \\t]*:?[ \\t]*${PRICE_TOKEN_SRC}`, 'gi');
const UNIT_PRICE_RE = new RegExp(`${PRICE_TOKEN_SRC}[ \\t]*(?:\\/|per[ \\t]+)(?:month|mo|week|wk|year|yr|100[ \\t]*ml|100[ \\t]*g|kg|litre|liter|unit|item|wash|capsule|tablet|serving)\\b`, 'gi');
const PRICE_RE = new RegExp(PRICE_TOKEN_SRC, 'gi');
const FEE_TOPIC_RE = /\b(?:booking[ \t]+fee|admin(?:istration)?[ \t]+fee|service[ \t]+(?:fee|charge)|handling[ \t]+(?:fee|charge)|card[ \t]+fee|payment[ \t]+fee|order[ \t]+(?:processing[ \t]+)?fee|processing[ \t]+fee|packaging[ \t]+fee|convenience[ \t]+fee|platform[ \t]+fee|facility[ \t]+fee|restoration[ \t]+levy|venue[ \t]+fee|fulfil?lment[ \t]+fee|transaction[ \t]+fee|checkout[ \t]+fee|mandatory[ \t]+(?:fee|charge)|compulsory[ \t]+fee|cleaning[ \t]+fee|resort[ \t]+fee|packing[ \t]+fee|small[ \t]+order[ \t]+fee|VAT|delivery|shipping|postage|surcharge|total[ \t]+price|additional[ \t]+charge)\b/i;
const FREE_ADDON_RE = /\b(?:\u00a3[ \t]*0(?:\.00)?|free|no[ \t]+extra[ \t]+cost|included[ \t]+free|complimentary)\b/i;
const TERMS_PRIVACY_RE = /\b(?:terms[ \t]+(?:&|and)[ \t]+conditions|privacy[ \t]+policy|cookie[ \t]+policy|marketing[ \t]+emails?|newsletter|remember[ \t]+me|same[ \t]+as[ \t]+billing|save[ \t]+address)\b/i;
const PAID_ADDON_RE = /\b(?:protection[ \t]+plan|order[ \t]+protection|ticket[ \t]+protection|extended[ \t]+warranty|warranty|shipping[ \t]+insurance|delivery[ \t]+insurance|insurance|priority[ \t]+dispatch|express[ \t]+processing|gift[ \t]+wrap|carbon[ \t]+offset|damage[ \t]+cover|vip[ \t]+upgrade|paid[ \t]+add-?on|charity[ \t]+donation)\b/i;

function parseStyleDecl(rawStyle) {
  const out = {};
  for (const part of String(rawStyle || '').split(';')) {
    const idx = part.indexOf(':');
    if (idx < 0) continue;
    const k = part.slice(0, idx).trim().toLowerCase();
    const v = part.slice(idx + 1).replace(/!important/gi, '').trim().toLowerCase();
    if (k && v) out[k] = v;
  }
  return out;
}

function parseEmbeddedStyleMap(doc) {
  const map = new Map();
  const css = Array.from(doc.querySelectorAll('style')).map((s) => s.textContent || '').join('\n');
  const ruleRe = /([.#][A-Za-z0-9_-]+)[ \t]*\{([^}]*)\}/g;
  let m;
  while ((m = ruleRe.exec(css)) !== null) {
    map.set(m[1].trim(), { ...(map.get(m[1].trim()) || {}), ...parseStyleDecl(m[2]) });
  }
  return map;
}

function effectiveStyle(el, styleMap) {
  let out = {};
  if (el.classList) {
    for (const cls of el.classList) {
      if (styleMap.has(`.${cls}`)) out = { ...out, ...styleMap.get(`.${cls}`) };
    }
  }
  if (el.id && styleMap.has(`#${el.id}`)) out = { ...out, ...styleMap.get(`#${el.id}`) };
  return { ...out, ...parseStyleDecl(el.getAttribute('style') || '') };
}

const NAMED_CSS_COLORS = Object.freeze({
  transparent: [0, 0, 0, 0],
  white: [255, 255, 255, 1],
  black: [0, 0, 0, 1],
  gray: [128, 128, 128, 1],
  grey: [128, 128, 128, 1],
  silver: [192, 192, 192, 1],
  lightgray: [211, 211, 211, 1],
  lightgrey: [211, 211, 211, 1],
  darkgray: [169, 169, 169, 1],
  darkgrey: [169, 169, 169, 1],
  dimgray: [105, 105, 105, 1],
  dimgrey: [105, 105, 105, 1],
  whitesmoke: [245, 245, 245, 1],
  gainsboro: [220, 220, 220, 1],
  red: [255, 0, 0, 1],
  green: [0, 128, 0, 1],
  blue: [0, 0, 255, 1],
  navy: [0, 0, 128, 1],
});

function clampByte(v) {
  return Math.max(0, Math.min(255, Number.isFinite(v) ? v : 0));
}

function clampAlpha(a) {
  return Math.max(0, Math.min(1, Number.isFinite(a) ? a : 1));
}

function parseAlphaToken(numStr, pctSign) {
  if (numStr === undefined || numStr === null || numStr === '') return 1;
  let a = parseFloat(numStr);
  if (!Number.isFinite(a)) return 1;
  if (pctSign === '%') a /= 100;
  return clampAlpha(a);
}

function hslToRgb(hDeg, sPct, lPct) {
  const h = (((hDeg % 360) + 360) % 360) / 360;
  const s = Math.max(0, Math.min(100, sPct)) / 100;
  const l = Math.max(0, Math.min(100, lPct)) / 100;
  if (s === 0) {
    const v = Math.round(l * 255);
    return [v, v, v];
  }
  const q = l < 0.5 ? l * (1 + s) : l + s - l * s;
  const p = 2 * l - q;
  const hue2rgb = (t) => {
    let tt = t;
    if (tt < 0) tt += 1;
    if (tt > 1) tt -= 1;
    if (tt < 1 / 6) return p + (q - p) * 6 * tt;
    if (tt < 1 / 2) return q;
    if (tt < 2 / 3) return p + (q - p) * (2 / 3 - tt) * 6;
    return p;
  };
  return [
    Math.round(hue2rgb(h + 1 / 3) * 255),
    Math.round(hue2rgb(h) * 255),
    Math.round(hue2rgb(h - 1 / 3) * 255),
  ];
}

function parseCssColor(raw) {
  const s = String(raw || '').trim().toLowerCase();
  if (!s) return null;
  if (NAMED_CSS_COLORS[s]) return NAMED_CSS_COLORS[s].slice();
  const hex3 = /^#([0-9a-f]{3})$/.exec(s);
  if (hex3) {
    return [
      parseInt(hex3[1][0] + hex3[1][0], 16),
      parseInt(hex3[1][1] + hex3[1][1], 16),
      parseInt(hex3[1][2] + hex3[1][2], 16),
      1,
    ];
  }
  const hex4 = /^#([0-9a-f]{4})$/.exec(s);
  if (hex4) {
    return [
      parseInt(hex4[1][0] + hex4[1][0], 16),
      parseInt(hex4[1][1] + hex4[1][1], 16),
      parseInt(hex4[1][2] + hex4[1][2], 16),
      clampAlpha(parseInt(hex4[1][3] + hex4[1][3], 16) / 255),
    ];
  }
  const hex6 = /^#([0-9a-f]{6})$/.exec(s);
  if (hex6) {
    return [
      parseInt(hex6[1].slice(0, 2), 16),
      parseInt(hex6[1].slice(2, 4), 16),
      parseInt(hex6[1].slice(4, 6), 16),
      1,
    ];
  }
  const hex8 = /^#([0-9a-f]{8})$/.exec(s);
  if (hex8) {
    return [
      parseInt(hex8[1].slice(0, 2), 16),
      parseInt(hex8[1].slice(2, 4), 16),
      parseInt(hex8[1].slice(4, 6), 16),
      clampAlpha(parseInt(hex8[1].slice(6, 8), 16) / 255),
    ];
  }
  const rgba = /^rgba?\([ \t]*(\d+(?:\.\d+)?)(%)?[ \t]*[, \t][ \t]*(\d+(?:\.\d+)?)(%)?[ \t]*[, \t][ \t]*(\d+(?:\.\d+)?)(%)?(?:[ \t]*[,/][ \t]*(\d+(?:\.\d+)?)(%)?)?[ \t]*\)$/.exec(s);
  if (rgba) {
    const r = rgba[2] === '%' ? (parseFloat(rgba[1]) * 255) / 100 : parseFloat(rgba[1]);
    const g = rgba[4] === '%' ? (parseFloat(rgba[3]) * 255) / 100 : parseFloat(rgba[3]);
    const b = rgba[6] === '%' ? (parseFloat(rgba[5]) * 255) / 100 : parseFloat(rgba[5]);
    return [clampByte(r), clampByte(g), clampByte(b), parseAlphaToken(rgba[7], rgba[8])];
  }
  const hsla = /^hsla?\([ \t]*(-?\d+(?:\.\d+)?)(deg|rad|grad|turn)?[ \t]*[, \t][ \t]*(\d+(?:\.\d+)?)%[ \t]*[, \t][ \t]*(\d+(?:\.\d+)?)%(?:[ \t]*[,/][ \t]*(\d+(?:\.\d+)?)(%)?)?[ \t]*\)$/.exec(s);
  if (hsla) {
    let deg = parseFloat(hsla[1]);
    const unit = hsla[2] || 'deg';
    if (unit === 'rad') deg = (deg * 180) / Math.PI;
    else if (unit === 'grad') deg *= 0.9;
    else if (unit === 'turn') deg *= 360;
    const [r, g, b] = hslToRgb(deg, parseFloat(hsla[3]), parseFloat(hsla[4]));
    return [r, g, b, parseAlphaToken(hsla[5], hsla[6])];
  }
  return null;
}

function parseBgColorFromDecl(st) {
  const direct = parseCssColor(st['background-color']);
  if (direct) return direct;
  const bgShort = String(st.background || '').trim();
  if (!bgShort) return null;
  const parsedFull = parseCssColor(bgShort);
  if (parsedFull) return parsedFull;
  const funcMatch = /(?:rgba?|hsla?)\([^)]*\)|#[0-9a-f]{3,8}\b/i.exec(bgShort);
  if (funcMatch) return parseCssColor(funcMatch[0]);
  for (const tok of bgShort.split(/[ \t]+/)) {
    const c = parseCssColor(tok);
    if (c) return c;
  }
  return null;
}

function compositeOver(fg, bg) {
  const fa = clampAlpha(fg[3]);
  const ba = clampAlpha(bg[3]);
  const outA = fa + ba * (1 - fa);
  if (outA <= 0) return [255, 255, 255, 0];
  const r = (fg[0] * fa + bg[0] * ba * (1 - fa)) / outA;
  const g = (fg[1] * fa + bg[1] * ba * (1 - fa)) / outA;
  const b = (fg[2] * fa + bg[2] * ba * (1 - fa)) / outA;
  return [clampByte(r), clampByte(g), clampByte(b), outA];
}

function computeContrast(fg, bg) {
  if (!fg || !bg) return null;
  const effBg = bg[3] < 0.999 ? compositeOver(bg, [255, 255, 255, 1]) : bg;
  const effFg = fg[3] < 0.999 ? compositeOver(fg, effBg) : fg;
  const lum = ([r, g, b]) => {
    const lin = [r, g, b].map((v) => {
      const c = Math.max(0, Math.min(255, v)) / 255;
      return c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
    });
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2];
  };
  const l1 = lum(effFg);
  const l2 = lum(effBg);
  return Math.round(((Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05)) * 100) / 100;
}

function resolveEffectiveBgOffline(el, styleMap) {
  const layers = [];
  let cur = el;
  while (cur && cur.nodeType === 1) {
    const bg = parseBgColorFromDecl(effectiveStyle(cur, styleMap));
    if (bg && bg[3] > 0) {
      layers.push(bg);
      if (bg[3] >= 0.999) break;
    }
    cur = cur.parentElement;
  }
  let acc = [255, 255, 255, 1];
  for (let i = layers.length - 1; i >= 0; i -= 1) {
    acc = compositeOver(layers[i], acc);
  }
  return acc;
}

function parseFontPx(raw) {
  const s = String(raw || '').trim().toLowerCase();
  if (!s) return null;
  if (s === '0') return 0;
  const px = /^(\d+(?:\.\d+)?)[ \t]*px$/.exec(s);
  if (px) return Math.round(parseFloat(px[1]) * 10) / 10;
  const pt = /^(\d+(?:\.\d+)?)[ \t]*pt$/.exec(s);
  if (pt) return Math.round(parseFloat(pt[1]) * 1.333 * 10) / 10;
  const em = /^(\d+(?:\.\d+)?)[ \t]*(?:r?em)$/.exec(s);
  if (em) return Math.round(parseFloat(em[1]) * 16 * 10) / 10;
  return null;
}

function resolveInheritedProp(el, prop, styleMap) {
  let cur = el;
  while (cur && cur.nodeType === 1) {
    const st = effectiveStyle(cur, styleMap);
    if (st[prop] !== undefined) return st[prop];
    cur = cur.parentElement;
  }
  return '';
}

function getElementZone(el) {
  let cur = el;
  while (cur && cur.nodeType === 1) {
    const tag = cur.tagName.toLowerCase();
    const role = String(cur.getAttribute('role') || '').toLowerCase();
    if (tag === 'footer' || role === 'contentinfo') return 'footer';
    if (tag === 'header' || role === 'banner') return 'header';
    if (tag === 'nav' || role === 'navigation') return 'nav';
    if (tag === 'aside' || role === 'complementary') return 'aside';
    if (tag === 'main' || role === 'main') return 'main';
    cur = cur.parentElement;
  }
  return 'main';
}

function inspectOfflineVisibility(el, styleMap, collapsedIds) {
  let isHidden = false;
  let isCollapsed = false;
  let hiddenReason = '';
  let minOpacity = 1;
  let cur = el;
  while (cur && cur.nodeType === 1) {
    const tag = cur.tagName.toLowerCase();
    if (tag === 'script' || tag === 'style' || tag === 'noscript' || tag === 'template') {
      return { isHidden: true, isCollapsed: false, hiddenReason: 'non-rendered-tag', fontSizePx: null, opacity: 0, contrastRatio: null, rectWidth: null, rectHeight: null };
    }
    if (/\b(?:sr-only|visually-hidden|screen-reader-text)\b/i.test(String(cur.className || ''))) {
      isHidden = true; hiddenReason = hiddenReason || 'sr-only';
    }
    if (cur.id && collapsedIds.has(cur.id)) { isCollapsed = true; hiddenReason = hiddenReason || 'collapsed-accordion'; }
    if (cur.hasAttribute('hidden')) { isHidden = true; hiddenReason = hiddenReason || 'hidden-attr'; }
    if (String(cur.getAttribute('aria-hidden') || '').toLowerCase() === 'true') { isHidden = true; hiddenReason = hiddenReason || 'aria-hidden'; }
    const parent = cur.parentElement;
    if (parent && parent.tagName.toLowerCase() === 'details' && !parent.hasAttribute('open') && tag !== 'summary') {
      isCollapsed = true; hiddenReason = hiddenReason || 'closed-details';
    }
    const st = effectiveStyle(cur, styleMap);
    if (st.display === 'none') { isHidden = true; hiddenReason = hiddenReason || 'display-none'; }
    if (st.visibility === 'hidden' || st.visibility === 'collapse') { isHidden = true; hiddenReason = hiddenReason || 'visibility-hidden'; }
    if (st.opacity !== undefined) {
      const op = parseFloat(st.opacity);
      if (Number.isFinite(op)) {
        minOpacity = Math.min(minOpacity, op);
        if (op < 0.15) { isHidden = true; hiddenReason = hiddenReason || `low-opacity-${op}`; }
      }
    }
    const w = parseFontPx(st.width), h = parseFontPx(st.height);
    if (w !== null && w <= 1 && h !== null && h <= 1 && (st.overflow === 'hidden' || st.overflow === 'clip')) {
      isHidden = true; hiddenReason = hiddenReason || 'zero-size-clip';
    }
    if (/inset\([ \t]*(?:50|100)%/.test(st['clip-path'] || '') || /rect\([ \t]*0(?:px)?[ \t]*,[ \t]*0(?:px)?[ \t]*,[ \t]*0(?:px)?[ \t]*,[ \t]*0(?:px)?[ \t]*\)/.test(st.clip || '')) {
      isHidden = true; hiddenReason = hiddenReason || 'css-clip';
    }
    cur = parent;
  }
  const fontSizePx = parseFontPx(resolveInheritedProp(el, 'font-size', styleMap));
  if (fontSizePx !== null && fontSizePx === 0) { isHidden = true; hiddenReason = hiddenReason || 'zero-font-0px'; }
  const fg = parseCssColor(resolveInheritedProp(el, 'color', styleMap));
  const bg = resolveEffectiveBgOffline(el, styleMap);
  let contrastRatio = null;
  if (fg) {
    const effAlpha = clampAlpha(fg[3] * minOpacity);
    if (effAlpha <= 0.05) { isHidden = true; hiddenReason = hiddenReason || 'transparent-rgba'; contrastRatio = 1.0; }
    else contrastRatio = computeContrast([fg[0], fg[1], fg[2], effAlpha], bg);
  }
  return { isHidden, isCollapsed, hiddenReason, fontSizePx, opacity: Math.round(minOpacity * 100) / 100, contrastRatio, rectWidth: null, rectHeight: null };
}

function parseGbpValue(raw) {
  const s = String(raw || '').trim();
  const pence = /^(\d{1,3})p$/i.exec(s);
  if (pence) return Math.round((Number(pence[1]) / 100) * 100) / 100;
  const n = Number(s.replace(/\u00a3|GBP|,/gi, '').trim());
  return Number.isFinite(n) && n >= 0 ? Math.round(n * 100) / 100 : null;
}

function extractPrices(text) {
  const clean = String(text || '').replace(/\u00a3[ \t]*300,000\b/g, ' ').replace(REF_PREFIX_RE, ' ').replace(UNIT_PRICE_RE, ' ');
  const out = [];
  PRICE_RE.lastIndex = 0;
  let m;
  while ((m = PRICE_RE.exec(clean)) !== null) {
    const v = parseGbpValue(m[0]);
    if (v !== null) out.push(v);
  }
  return out;
}

function findLabelText(doc, el) {
  const parts = [];
  const id = String(el.getAttribute('id') || '').trim();
  if (id) {
    const escId = id.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
    const lbl = doc.querySelector(`label[for="${escId}"]`);
    if (lbl) parts.push(lbl.textContent || '');
  }
  const wrapLbl = el.closest('label');
  if (wrapLbl) parts.push(wrapLbl.textContent || '');
  if (el.getAttribute('aria-label')) parts.push(el.getAttribute('aria-label'));
  const lblBy = el.getAttribute('aria-labelledby');
  if (lblBy) {
    lblBy.split(/[ \t]+/).forEach((ref) => {
      const node = doc.getElementById(ref);
      if (node) parts.push(node.textContent || '');
    });
  }
  if (!parts.length && el.tagName.toLowerCase() !== 'input') {
    const ownTxt = String(el.textContent || '').trim();
    if (ownTxt) parts.push(ownTxt);
  }
  if (!parts.length && el.parentElement) {
    const siblingCount = el.parentElement.querySelectorAll('input[type="checkbox"], [role="checkbox"]').length;
    if (siblingCount <= 1) parts.push(el.parentElement.textContent || '');
  }
  return redactSensitiveSnippets(parts.join(' ').replace(/[ \t\r\n]+/g, ' ').trim()).slice(0, 180);
}

function getClosedDetailsDirectText(detailsEl) {
  const parts = [];
  for (const child of Array.from(detailsEl.childNodes)) {
    if (child.nodeType === 3) {
      const t = String(child.textContent || '').replace(/[ \t\r\n]+/g, ' ').trim();
      if (t) parts.push(t);
    }
  }
  return parts.join(' ').trim();
}

function extractLinePreservedText(doc) {
  const root = doc.body ? doc.body.cloneNode(true) : null;
  if (!root) return '';
  root.querySelectorAll('script, style, noscript, template').forEach((n) => n.remove());
  // Mirror live browser innerText: exclude non-summary children of closed <details>
  root.querySelectorAll('details:not([open])').forEach((det) => {
    for (const child of Array.from(det.childNodes)) {
      if (child.nodeType === 1 && child.tagName.toLowerCase() === 'summary') continue;
      child.remove();
    }
  });
  // Insert newline markers around block boundaries so inline regexes never bleed across lines
  root.querySelectorAll('p, div, li, tr, h1, h2, h3, h4, h5, h6, section, article, header, footer, summary, dd, dt, br').forEach((el) => {
    el.insertAdjacentText('beforebegin', '\n');
    el.insertAdjacentText('afterend', '\n');
  });
  const lines = String(root.textContent || '').split(/\r?\n/).map((l) => l.replace(/[ \t]+/g, ' ').trim()).filter(Boolean);
  return redactSensitiveSnippets(lines.join('\n')).slice(0, 22000);
}

export function parsePastedHtmlOffline(htmlStr, opts = {}) {
  const doc = new DOMParser().parseFromString(String(htmlStr || ''), 'text/html');
  const styleMap = parseEmbeddedStyleMap(doc);
  const collapsedIds = new Set();
  doc.querySelectorAll('[aria-expanded="false"][aria-controls]').forEach((btn) => {
    const cid = String(btn.getAttribute('aria-controls') || '').trim();
    if (cid) collapsedIds.add(cid);
  });

  const url = redactUrlSensitiveQuery(opts.url || 'https://pasted-uk-store.example.co.uk/funnel-step');
  const title = redactSensitiveSnippets(String(doc.title || doc.querySelector('h1')?.textContent || 'Pasted UK Store HTML')).slice(0, 180);
  const h1 = redactSensitiveSnippets(String(doc.querySelector('h1')?.textContent || '').replace(/[ \t\r\n]+/g, ' ').trim()).slice(0, 180);
  const visibleText = extractLinePreservedText(doc);

  let quantity = 1;
  let hasExplicitQtyControl = false;
  const qtyEl = doc.querySelector('input[name*="qty" i], input[name*="quantity" i], select[name*="qty" i], select[name*="quantity" i], [data-quantity]');
  if (qtyEl) {
    const selOpt = qtyEl.tagName.toLowerCase() === 'select' ? qtyEl.querySelector('option[selected]') : null;
    const rawQ =
      qtyEl.getAttribute('data-quantity') ||
      qtyEl.getAttribute('value') ||
      (selOpt ? selOpt.getAttribute('value') || selOpt.textContent : '') ||
      qtyEl.value ||
      '1';
    const qn = parseInt(String(rawQ).trim(), 10);
    if (Number.isFinite(qn) && qn >= 1 && qn <= 999) {
      quantity = qn;
      hasExplicitQtyControl = true;
    }
  }
  if (!hasExplicitQtyControl) {
    const staticQty = extractQuantityFromText(visibleText);
    if (staticQty !== null) quantity = staticQty;
  }
  let headlinePriceGbp = null;
  const hlNode = doc.querySelector('[data-headline-price], .headline-price, .product-price, [itemprop="price"]');
  if (hlNode) {
    const p = extractPrices(hlNode.getAttribute('content') || hlNode.textContent || '').find((x) => x > 0);
    if (p !== undefined) headlinePriceGbp = p;
  }
  let checkoutTotalGbp = null;
  const totNode = doc.querySelector('[data-checkout-total], .order-total, .checkout-total, .grand-total, .total-payable, #order-total');
  if (totNode) {
    const ps = extractPrices(totNode.textContent || '').filter((x) => x > 0);
    if (ps.length) checkoutTotalGbp = ps[ps.length - 1];
  }
  let deliveryFeeGbp = null;
  const delNode = doc.querySelector('[data-delivery-fee], .delivery-fee, .shipping-fee, .postage-fee');
  if (delNode) {
    const ps = extractPrices(delNode.textContent || '').filter((x) => x > 0);
    if (ps.length) deliveryFeeGbp = ps[ps.length - 1];
  }

  const checkboxes = [];
  for (const el of doc.querySelectorAll('input[type="checkbox"], [role="checkbox"]')) {
    if (el.closest('template, script, style, noscript')) continue;
    const isNative = el.tagName.toLowerCase() === 'input';
    const checked = isNative ? el.hasAttribute('checked') || Boolean(el.checked) : String(el.getAttribute('aria-checked') || '').toLowerCase() === 'true';
    const label = findLabelText(doc, el);
    const candContainer = isNative
      ? (el.closest('label, li, tr, .addon, .upsell, .checkout-addon') || el.parentElement)
      : el;
    const multiBox = candContainer && candContainer !== el && candContainer.querySelectorAll('input[type="checkbox"], [role="checkbox"]').length > 1;
    const containerText = multiBox
      ? label
      : redactSensitiveSnippets(String(candContainer?.textContent || label).replace(/[ \t\r\n]+/g, ' ').trim()).slice(0, 180);
    const prices = extractPrices(`${label} ${containerText}`);
    const posPrice = prices.find((p) => p > 0) ?? null;
    const isFree = (prices.length > 0 && posPrice === null) || (FREE_ADDON_RE.test(`${label} ${containerText}`) && posPrice === null);
    checkboxes.push({
      id: String(el.getAttribute('id') || el.getAttribute('name') || `chk-${checkboxes.length + 1}`).slice(0, 80),
      type: 'checkbox',
      role: isNative ? 'checkbox' : String(el.getAttribute('role') || 'checkbox'),
      label,
      checked,
      ariaChecked: String(el.getAttribute('aria-checked') || '').toLowerCase() === 'true',
      priceGbp: posPrice,
      isPaidAddon: !isFree && (posPrice !== null || PAID_ADDON_RE.test(`${label} ${containerText}`)),
      isTermsOrPrivacy: TERMS_PRIVACY_RE.test(label) && posPrice === null,
      isFree,
      isVirtualForm: !el.closest('form'),
      containerText,
    });
  }

  const feeDisclosures = [];
  const seenDisc = new Set();
  for (const el of doc.querySelectorAll('p, span, small, div, li, td, th, dd, dt, a, summary, details, [aria-hidden], [hidden]')) {
    if (el.closest('template, script, style, noscript')) continue;
    const tag = el.tagName.toLowerCase();
    if (tag === 'details' && !el.hasAttribute('open')) {
      const hasNonSummaryEl = Array.from(el.children).some((c) => c.tagName.toLowerCase() !== 'summary');
      if (hasNonSummaryEl) continue;
      const bareTxt = getClosedDetailsDirectText(el);
      if (!bareTxt || bareTxt.length > 240 || !FEE_TOPIC_RE.test(bareTxt)) continue;
      const zone = getElementZone(el);
      const cleanTxt = redactSensitiveSnippets(bareTxt).slice(0, 220);
      const key = `${zone}::closed-details::${cleanTxt}`;
      if (!seenDisc.has(key)) {
        seenDisc.add(key);
        feeDisclosures.push({ text: cleanTxt, zone, isHidden: false, isCollapsed: true, isProminentInMain: false, hiddenReason: 'closed-details', contrastRatio: null, fontSizePx: null, opacity: 1 });
      }
      continue;
    }
    const rawTxt = String(el.textContent || '').replace(/[ \t\r\n]+/g, ' ').trim();
    if (!rawTxt || rawTxt.length > 240 || !FEE_TOPIC_RE.test(rawTxt)) continue;
    if (el.tagName.toLowerCase() !== 'summary' && el.children.length > 0) {
      if (Array.from(el.children).some((c) => String(c.textContent || '').replace(/[ \t\r\n]+/g, ' ').trim().length === rawTxt.length)) continue;
    }
    const vis = inspectOfflineVisibility(el, styleMap, collapsedIds);
    const zone = getElementZone(el);
    const isProblem = vis.isHidden || vis.isCollapsed || (vis.fontSizePx !== null && vis.fontSizePx < 11) || (vis.contrastRatio !== null && vis.contrastRatio < 4.5);
    const isProminentInMain = zone === 'main' && !isProblem;
    if (!isProblem && !isProminentInMain) continue;
    const cleanTxt = redactSensitiveSnippets(rawTxt).slice(0, 220);
    const key = `${zone}::${vis.hiddenReason}::${cleanTxt}`;
    if (seenDisc.has(key)) continue;
    seenDisc.add(key);
    feeDisclosures.push({ text: cleanTxt, zone, isHidden: vis.isHidden, isCollapsed: vis.isCollapsed, isProminentInMain, hiddenReason: vis.hiddenReason, contrastRatio: vis.contrastRatio, fontSizePx: vis.fontSizePx, opacity: vis.opacity });
  }

  const revNodes = doc.querySelectorAll('[data-reviews], .reviews, .review-widget, .review-card, .review-item, .rating-summary, .customer-reviews, [itemtype*="Review"], [itemtype*="AggregateRating"]');
  const revSnippets = Array.from(revNodes).map((n) => redactSensitiveSnippets(String(n.textContent || '').replace(/[ \t\r\n]+/g, ' ').trim()).slice(0, 220)).filter(Boolean);
  let suppressesNegativeReviews = false;
  for (const sel of doc.querySelectorAll('select')) {
    const meta = `${sel.getAttribute('name') || ''} ${sel.getAttribute('id') || ''} ${sel.getAttribute('aria-label') || ''}`.toLowerCase();
    if (!/(?:review|rating|star)/i.test(meta)) continue;
    const chosen = sel.querySelector('option[selected]') || sel.querySelector('option');
    if (chosen && /(?:4-?5|4_5|positive|highest|top_only|5_only|4\+)/i.test(`${chosen.getAttribute('value') || ''} ${chosen.textContent || ''}`)) {
      suppressesNegativeReviews = true;
    }
  }
  const hiddenReviewDisclosures = [];
  for (const el of doc.querySelectorAll('p, span, small, div, li, a, details')) {
    if (el.closest('template, script, style, noscript')) continue;
    if (el.tagName.toLowerCase() === 'details' && !el.hasAttribute('open')) {
      const hasNonSummaryEl = Array.from(el.children).some((c) => c.tagName.toLowerCase() !== 'summary');
      if (hasNonSummaryEl) continue;
      const bareTxt = getClosedDetailsDirectText(el);
      if (bareTxt && bareTxt.length <= 220 && /\b(?:incentivis(?:ed|ing)?|incentiviz(?:ed|ing)?|gifted|sponsored|voucher|cashback|prize[ \t]+draw|free[ \t]+(?:product|sample|gift))\b/i.test(bareTxt)) {
        hiddenReviewDisclosures.push({ text: redactSensitiveSnippets(bareTxt).slice(0, 180), zone: getElementZone(el), isHidden: false, isCollapsed: true, hiddenReason: 'closed-details', contrastRatio: null, fontSizePx: null, opacity: 1 });
      }
      continue;
    }
    const txt = String(el.textContent || '').replace(/[ \t\r\n]+/g, ' ').trim();
    if (!txt || txt.length > 220 || !/\b(?:incentivis(?:ed|ing)?|incentiviz(?:ed|ing)?|gifted|sponsored|voucher|cashback|prize[ \t]+draw|free[ \t]+(?:product|sample|gift))\b/i.test(txt)) continue;
    const vis = inspectOfflineVisibility(el, styleMap, collapsedIds);
    if (vis.isHidden || vis.isCollapsed || (vis.fontSizePx !== null && vis.fontSizePx < 11) || (vis.contrastRatio !== null && vis.contrastRatio < 4.5)) {
      hiddenReviewDisclosures.push({ text: redactSensitiveSnippets(txt).slice(0, 180), zone: getElementZone(el), isHidden: vis.isHidden, isCollapsed: vis.isCollapsed, hiddenReason: vis.hiddenReason, contrastRatio: vis.contrastRatio, fontSizePx: vis.fontSizePx, opacity: vis.opacity });
    }
  }

  const urgSnippets = [];
  let hasCountdownTimer = false, hasScarcityBanner = false;
  for (const el of doc.querySelectorAll('[data-countdown], .countdown, .timer, .urgency, .scarcity, [role="timer"], p, span, div')) {
    if (el.closest('template, script, style, noscript')) continue;
    const cls = `${el.getAttribute('class') || ''} ${el.getAttribute('id') || ''} ${el.getAttribute('role') || ''}`.toLowerCase();
    const txt = String(el.textContent || '').replace(/[ \t\r\n]+/g, ' ').trim();
    if (!txt || txt.length > 160) continue;
    if (/(?:countdown|timer)/.test(cls) && /\d{1,2}:\d{2}/.test(txt)) { hasCountdownTimer = true; urgSnippets.push(redactSensitiveSnippets(txt).slice(0, 120)); }
    else if (/\b(?:only[ \t]+\d+[ \t]+left[ \t]+in[ \t]+stock|hurry!|offer[ \t]+ends[ \t]+in|basket[ \t]+reserved[ \t]+for|cart[ \t]+reserved[ \t]+for|selling[ \t]+fast|price[ \t]+rises[ \t]+in|deal[ \t]+expires[ \t]+in)\b/i.test(txt)) { hasScarcityBanner = true; urgSnippets.push(redactSensitiveSnippets(txt).slice(0, 120)); }
  }

  const override = String(opts.stepType || 'auto').trim().toLowerCase();
  const stepType = ['plp', 'pdp', 'cart', 'checkout', 'review_page', 'other'].includes(override) ? override : '';

  return normalizeStepSnapshot({
    stepId: opts.stepId || `paste-${Date.now().toString(36)}`,
    url,
    title,
    h1,
    stepType,
    visibleText,
    headlinePriceGbp,
    checkoutTotalGbp,
    quantity,
    priceSignals: { headlinePriceGbp, checkoutTotalGbp, deliveryFeeGbp, mandatoryFees: [] },
    feeDisclosures: feeDisclosures.slice(0, 60),
    checkboxes,
    reviewSignals: {
      hasReviewWidget: revNodes.length > 0,
      hasVerifiedPurchaseBadge: /\b(?:verified[ \t]+purchase|verified[ \t]+buyer|verified[ \t]+order)\b/i.test(visibleText),
      hasFakeReviewPolicy: /\b(?:fake[ \t]+review[ \t]+policy|prevent[ \t]+fake[ \t]+reviews?|review[ \t]+authenticity|review[ \t]+moderation[ \t]+policy|how[ \t]+we[ \t]+verify[ \t]+reviews?)\b/i.test(visibleText),
      incentiveDisclosureHidden: hiddenReviewDisclosures.length > 0,
      suppressesNegativeReviews,
      mergesUnrelatedProducts: /\b(?:merged[ \t]+reviews?[ \t]+across[ \t]+(?:different|unrelated)|combined[ \t]+ratings?[ \t]+from[ \t]+unrelated)\b/i.test(visibleText),
      visibleReviewSnippets: Array.from(new Set(revSnippets)).slice(0, 25),
      hiddenReviewDisclosures: hiddenReviewDisclosures.slice(0, 15),
    },
    urgencySignals: { hasCountdownTimer, hasScarcityBanner, snippets: Array.from(new Set(urgSnippets)).slice(0, 8) },
  }, opts.index || 0);
}
