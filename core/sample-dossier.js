/**
 * Deterministic UK E-Commerce Funnel Sample Packs for DMCCDossier Local v1.0.1.
 * Zero DOM dependencies, zero network calls, 100% ASCII source.
 */
import { buildDmccDossier } from './dossier-model.js';

export const SAMPLE_PACK_KEYS = Object.freeze([
  'uk_drip_funnel_non_compliant',
  'uk_reviews_sch20_risk',
  'uk_compliant_all_in_funnel',
]);

const RAW_SAMPLE_PACKS = Object.freeze({
  uk_drip_funnel_non_compliant: {
    batchName: 'UK Drip Pricing & Dark-Pattern 4-Step Funnel (Non-Compliant Sample)',
    auditProfile: 'full_funnel',
    generatedAt: '2026-12-27T12:00:00.000Z',
    steps: [
      {
        stepId: 'step-1',
        stepType: 'plp',
        url: 'https://shop.albion-events.co.uk/category/weekend-passes',
        title: 'London Weekend Passes -- Category Listing',
        h1: 'Weekend Passes',
        headlinePriceGbp: 49.0,
        visibleText:
          'Weekend Passes from \u00a349.00 + VAT. Delivery calculated at checkout. Hurry! Only 2 left in stock. 19 shoppers viewing right now.',
        priceSignals: {
          headlinePriceGbp: 49.0,
          excludesVat: true,
          hasFromPrice: true,
          hasRepresentativeTotal: false,
          hasFreeDeliveryOption: false,
          hasFreeCollectionOption: false,
          deliveryDisclosedUpfront: false,
          mandatoryFees: [{ label: 'Booking fee', amountGbp: 4.5, unavoidable: true }],
        },
        urgencySignals: { hasScarcityBanner: true, snippets: ['Only 2 left in stock'] },
      },
      {
        stepId: 'step-2',
        stepType: 'pdp',
        url: 'https://shop.albion-events.co.uk/products/thames-weekend-pass',
        title: 'Thames Weekend Pass -- Product Details',
        h1: 'Thames Weekend Pass',
        headlinePriceGbp: 49.0,
        visibleText:
          'Thames Weekend Pass \u00a349.00 ex VAT. Was \u00a365.00. 4.9 out of 5 stars (412 customer reviews). Receive a \u00a310 voucher for leaving a review! Only 4 and 5 star reviews shown.',
        priceSignals: {
          headlinePriceGbp: 49.0,
          excludesVat: true,
          deliveryDisclosedUpfront: false,
        },
        feeDisclosures: [
          {
            text: 'Mandatory \u00a34.50 booking fee and \u00a32.95 order processing fee apply to all tickets.',
            zone: 'main',
            isCollapsed: true,
            hiddenReason: 'collapsed-details',
            fontSizePx: 9,
            contrastRatio: 2.1,
          },
        ],
        reviewSignals: {
          hasReviewWidget: true,
          starRating: 4.9,
          reviewCount: 412,
          hasVerifiedPurchaseBadge: false,
          hasFakeReviewPolicy: false,
          hasIncentivisedContext: true,
          hasProminentIncentiveDisclosure: false,
          suppressesNegativeReviews: true,
        },
      },
      {
        stepId: 'step-3',
        stepType: 'cart',
        url: 'https://shop.albion-events.co.uk/basket',
        title: 'Your Shopping Basket',
        h1: 'Your Basket',
        headlinePriceGbp: 49.0,
        checkoutTotalGbp: 68.74,
        visibleText:
          'Subtotal: \u00a349.00. Mandatory handling fee: \u00a35.95. Basket total: \u00a368.74. Basket reserved for 04:59.',
        priceSignals: {
          headlinePriceGbp: 49.0,
          checkoutTotalGbp: 68.74,
          mandatoryFees: [{ label: 'Handling fee', amountGbp: 5.95, unavoidable: true }],
        },
        checkboxes: [
          {
            id: 'ticket-protection-modal',
            label: 'Add Ticket Protection Plan (+ \u00a34.99)',
            checked: true,
            ariaChecked: true,
            priceGbp: 4.99,
            isPaidAddon: true,
            isVirtualForm: true,
          },
        ],
        urgencySignals: { hasCountdownTimer: true, snippets: ['Basket reserved for 04:59'] },
      },
      {
        stepId: 'step-4',
        stepType: 'checkout',
        url: 'https://shop.albion-events.co.uk/checkout/payment',
        title: 'Secure Checkout -- Order Summary',
        h1: 'Checkout',
        headlinePriceGbp: 49.0,
        checkoutTotalGbp: 77.74,
        visibleText:
          'Item: \u00a349.00. VAT (20%): \u00a39.80. Booking fee: \u00a34.50. Handling fee: \u00a35.95. Standard UK delivery: \u00a33.50. Ticket Protection: \u00a34.99. Order Total: \u00a377.74. Offer ends in 02:15.',
        priceSignals: {
          headlinePriceGbp: 49.0,
          checkoutTotalGbp: 77.74,
          deliveryFeeGbp: 3.5,
          deliveryDisclosedUpfront: false,
          hasFreeDeliveryOption: false,
          hasFreeCollectionOption: false,
          mandatoryFees: [
            { label: 'Booking fee', amountGbp: 4.5, unavoidable: true },
            { label: 'Handling fee', amountGbp: 5.95, unavoidable: true },
          ],
        },
        urgencySignals: { hasCountdownTimer: true, snippets: ['Offer ends in 02:15'] },
      },
    ],
  },
  uk_reviews_sch20_risk: {
    batchName: 'UK Consumer Reviews Sch.20 Risk Audit Sample',
    auditProfile: 'reviews_sch20',
    generatedAt: '2026-12-27T12:00:00.000Z',
    steps: [
      {
        stepId: 'step-1',
        stepType: 'review_page',
        url: 'https://homeware.brightoak.co.uk/reviews/ceramic-kettle',
        title: 'Ceramic Kettle -- Customer Reviews',
        h1: 'Customer Reviews',
        visibleText:
          '4.8/5 stars across 230 customer reviews. Reviewers received a gifted product in exchange for a review. 1-star and 2-star reviews removed. Merged reviews across different products.',
        reviewSignals: {
          hasReviewWidget: true,
          starRating: 4.8,
          reviewCount: 230,
          hasVerifiedPurchaseBadge: false,
          hasFakeReviewPolicy: false,
          hasIncentivisedContext: true,
          hasProminentIncentiveDisclosure: false,
          suppressesNegativeReviews: true,
          mergesUnrelatedProducts: true,
        },
      },
    ],
  },
  uk_compliant_all_in_funnel: {
    batchName: 'UK All-In Transparent 4-Step Funnel (Compliant Sample)',
    auditProfile: 'full_funnel',
    generatedAt: '2026-12-27T12:00:00.000Z',
    steps: [
      {
        stepId: 'step-1',
        stepType: 'plp',
        url: 'https://store.northgate-goods.co.uk/shop/winter-coats',
        title: 'Winter Coats -- Category Listing',
        h1: 'Winter Coats',
        headlinePriceGbp: 59.0,
        visibleText:
          'Wool Parka from \u00a359.00 inc. VAT (Small \u00a359.00, Medium \u00a364.00). Free UK delivery and free click & collect. No booking fee or admin fee.',
        priceSignals: {
          headlinePriceGbp: 59.0,
          hasFreeDeliveryOption: true,
          hasFreeCollectionOption: true,
          deliveryDisclosedUpfront: true,
          hasFromPrice: true,
          isMultiVariantCompliant: true,
        },
      },
      {
        stepId: 'step-2',
        stepType: 'pdp',
        url: 'https://store.northgate-goods.co.uk/products/wool-parka',
        title: 'Wool Parka -- Product Page',
        h1: 'Wool Parka',
        headlinePriceGbp: 59.0,
        visibleText:
          'Wool Parka \u00a359.00 inc. VAT. Free standard UK delivery. 4.6 out of 5 stars (84 customer reviews). Verified Purchase badges shown. We never offer incentivised reviews and we publish both positive and negative reviews. Read our fake review policy.',
        priceSignals: {
          headlinePriceGbp: 59.0,
          hasFreeDeliveryOption: true,
          deliveryDisclosedUpfront: true,
        },
        feeDisclosures: [
          {
            text: 'All-in total \u00a359.00 inc. VAT with free UK delivery and zero mandatory fees.',
            zone: 'main',
            isProminentInMain: true,
            fontSizePx: 14,
            contrastRatio: 9.2,
          },
        ],
        reviewSignals: {
          hasReviewWidget: true,
          starRating: 4.6,
          reviewCount: 84,
          hasVerifiedPurchaseBadge: true,
          hasFakeReviewPolicy: true,
          hasIncentivisedContext: false,
        },
      },
      {
        stepId: 'step-3',
        stepType: 'cart',
        url: 'https://store.northgate-goods.co.uk/basket',
        title: 'Your Basket',
        h1: 'Your Basket',
        headlinePriceGbp: 59.0,
        checkoutTotalGbp: 59.0,
        visibleText: 'Subtotal: \u00a359.00 inc. VAT. Delivery: \u00a30.00. Basket Total: \u00a359.00.',
        priceSignals: { headlinePriceGbp: 59.0, checkoutTotalGbp: 59.0, hasFreeDeliveryOption: true },
        checkboxes: [
          { id: 'gift-wrap', label: 'Optional gift wrap (\u00a33.50)', checked: false, priceGbp: 3.5, isPaidAddon: true },
          { id: 'terms', label: 'I accept the terms and conditions', checked: true, isTermsOrPrivacy: true, isFree: true },
        ],
      },
      {
        stepId: 'step-4',
        stepType: 'checkout',
        url: 'https://store.northgate-goods.co.uk/checkout',
        title: 'Checkout -- Order Summary',
        h1: 'Checkout',
        headlinePriceGbp: 59.0,
        checkoutTotalGbp: 59.0,
        visibleText: 'Wool Parka: \u00a359.00 (VAT included). Standard UK Delivery: Free. Order Total: \u00a359.00.',
        priceSignals: { headlinePriceGbp: 59.0, checkoutTotalGbp: 59.0, hasFreeDeliveryOption: true },
      },
    ],
  },
});

export function getSampleDossierPack(packKey = 'uk_drip_funnel_non_compliant', brandInput = {}, opts = {}) {
  const key = Object.prototype.hasOwnProperty.call(RAW_SAMPLE_PACKS, packKey)
    ? packKey
    : 'uk_drip_funnel_non_compliant';
  const raw = RAW_SAMPLE_PACKS[key];
  return buildDmccDossier(raw, brandInput, {
    auditProfile: opts.auditProfile || raw.auditProfile,
    generatedAt: opts.generatedAt || raw.generatedAt,
  });
}

export function getRawSamplePack(packKey = 'uk_drip_funnel_non_compliant') {
  const key = Object.prototype.hasOwnProperty.call(RAW_SAMPLE_PACKS, packKey)
    ? packKey
    : 'uk_drip_funnel_non_compliant';
  return structuredClone(RAW_SAMPLE_PACKS[key]);
}
