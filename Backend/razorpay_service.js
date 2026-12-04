const crypto = require('crypto');

let cachedClient = null;
let cachedKeyFingerprint = '';

/**
 * Check whether Razorpay credentials look valid (non-empty and not placeholder text).
 */
function getConfigStatus() {
  const keyId = (process.env.RAZORPAY_KEY_ID || '').trim();
  const keySecret = (process.env.RAZORPAY_KEY_SECRET || '').trim();
  const webhookSecret = (process.env.RAZORPAY_WEBHOOK_SECRET || '').trim();

  const isValidKey = Boolean(
    keyId &&
    keySecret &&
    !keyId.includes('XXXX') &&
    !keySecret.includes('XXXX') &&
    /^rzp_(test|live)_/i.test(keyId)
  );

  const hasWebhookSecret = Boolean(
    webhookSecret &&
    !webhookSecret.includes('XXXX')
  );

  return {
    configured: isValidKey,
    hasWebhookSecret,
    mode: keyId.startsWith('rzp_live_') ? 'live' : (keyId.startsWith('rzp_test_') ? 'test' : 'unknown')
  };
}

function getPublicKeyId() {
  return (process.env.RAZORPAY_KEY_ID || '').trim();
}

/**
 * Lazily initialize and return the singleton Razorpay SDK client.
 * Never logs or exposes secret keys.
 */
function getRazorpayClient() {
  const status = getConfigStatus();
  if (!status.configured) return null;

  const keyId = (process.env.RAZORPAY_KEY_ID || '').trim();
  const keySecret = (process.env.RAZORPAY_KEY_SECRET || '').trim();
  const fingerprint = `${keyId}:${crypto.createHash('sha256').update(keySecret).digest('hex').slice(0, 8)}`;

  if (!cachedClient || cachedKeyFingerprint !== fingerprint) {
    try {
      const Razorpay = require('razorpay');
      cachedClient = new Razorpay({
        key_id: keyId,
        key_secret: keySecret
      });
      cachedKeyFingerprint = fingerprint;
    } catch (err) {
      console.error('[RazorpayService] Failed to initialize Razorpay SDK:', err.message);
      return null;
    }
  }
  return cachedClient;
}

/**
 * Constant-time hex signature comparison to prevent timing attacks.
 */
function timingSafeHexEqual(hexA, hexB) {
  if (!hexA || !hexB || typeof hexA !== 'string' || typeof hexB !== 'string') {
    return false;
  }
  const cleanA = hexA.trim().toLowerCase();
  const cleanB = hexB.trim().toLowerCase();
  if (cleanA.length === 0 || cleanA.length !== cleanB.length) {
    return false;
  }
  try {
    const bufA = Buffer.from(cleanA, 'utf8');
    const bufB = Buffer.from(cleanB, 'utf8');
    return bufA.length === bufB.length && crypto.timingSafeEqual(bufA, bufB);
  } catch (_) {
    return false;
  }
}

/**
 * Verify Razorpay Checkout payment signature using HMAC-SHA256.
 * Signature format: HMAC_SHA256(razorpay_order_id + "|" + razorpay_payment_id, RAZORPAY_KEY_SECRET)
 */
function verifyCheckoutSignature({ razorpay_order_id, razorpay_payment_id, razorpay_signature }, overrideSecret = null) {
  const secret = (overrideSecret !== null ? overrideSecret : (process.env.RAZORPAY_KEY_SECRET || '')).trim();
  if (!secret || !razorpay_order_id || !razorpay_payment_id || !razorpay_signature) {
    return false;
  }
  const expected = crypto
    .createHmac('sha256', secret)
    .update(`${String(razorpay_order_id).trim()}|${String(razorpay_payment_id).trim()}`)
    .digest('hex');

  return timingSafeHexEqual(expected, String(razorpay_signature));
}

/**
 * Verify Razorpay Webhook signature using raw body bytes and RAZORPAY_WEBHOOK_SECRET.
 */
function verifyWebhookSignature(rawBody, signatureHeader, overrideSecret = null) {
  const secret = (overrideSecret !== null ? overrideSecret : (process.env.RAZORPAY_WEBHOOK_SECRET || '')).trim();
  if (!secret || !rawBody || !signatureHeader) {
    return false;
  }
  const payload = Buffer.isBuffer(rawBody) ? rawBody : Buffer.from(String(rawBody), 'utf8');
  const expected = crypto
    .createHmac('sha256', secret)
    .update(payload)
    .digest('hex');

  return timingSafeHexEqual(expected, String(signatureHeader));
}

/**
 * Create a server-side Razorpay order with validated integer paise amount.
 */
async function createGatewayOrder({ amountRupees, receiptOrderId, notes = {} }) {
  const rzp = getRazorpayClient();
  if (!rzp) {
    const err = new Error('Razorpay payment gateway is not configured');
    err.code = 'GATEWAY_NOT_CONFIGURED';
    throw err;
  }

  const numericAmount = Number(amountRupees);
  if (!Number.isFinite(numericAmount) || numericAmount <= 0) {
    const err = new Error('Invalid payment amount configured');
    err.code = 'INVALID_AMOUNT';
    throw err;
  }

  const amountPaise = Math.round(numericAmount * 100);
  if (amountPaise < 100) {
    const err = new Error('Payment amount must be at least ₹1.00');
    err.code = 'INVALID_AMOUNT';
    throw err;
  }

  return await rzp.orders.create({
    amount: amountPaise,
    currency: 'INR',
    receipt: String(receiptOrderId).slice(0, 40),
    payment_capture: 1,
    notes
  });
}

/**
 * Validate payment fields (order_id, currency, status, amount) and capture authorized payments if needed.
 */
async function validateAndCapturePaymentObject(paymentInfo, { razorpayOrderId, expectedAmountPaise, expectedCurrency = 'INR', rzpClient = null }) {
  if (!paymentInfo || !paymentInfo.id) {
    return { ok: false, status: 'failed', reason: 'Payment record not found on Razorpay' };
  }

  if (razorpayOrderId && paymentInfo.order_id !== razorpayOrderId) {
    return { ok: false, status: 'rejected', reason: 'Razorpay payment order_id mismatch' };
  }

  if (String(paymentInfo.currency || '').toUpperCase() !== expectedCurrency) {
    return { ok: false, status: 'rejected', reason: `Invalid payment currency: ${paymentInfo.currency}` };
  }

  const paidPaise = Number(paymentInfo.amount);
  if (!Number.isFinite(paidPaise) || paidPaise < expectedAmountPaise) {
    return { ok: false, status: 'rejected', reason: 'Paid amount is less than required order fee' };
  }

  // If payment was authorized (e.g., auto-capture delayed), explicitly capture it on the server
  if (paymentInfo.status === 'authorized') {
    const client = rzpClient || getRazorpayClient();
    if (!client) {
      return { ok: false, status: 'pending', reason: 'Payment authorized; awaiting capture' };
    }
    try {
      const captured = await client.payments.capture(paymentInfo.id, expectedAmountPaise, expectedCurrency);
      if (captured && captured.status === 'captured') {
        return { ok: true, status: 'captured', paymentInfo: captured };
      }
      return { ok: false, status: 'pending', paymentInfo: captured || paymentInfo, reason: 'Capture pending' };
    } catch (capErr) {
      // Check if Razorpay auto-captured it right before our capture call
      try {
        const refreshed = await client.payments.fetch(paymentInfo.id);
        if (refreshed && refreshed.status === 'captured') {
          return { ok: true, status: 'captured', paymentInfo: refreshed };
        }
      } catch (_) {}
      console.error('[RazorpayService] Capture error:', capErr.message);
      return { ok: false, status: 'pending', paymentInfo, reason: 'Payment capture in progress' };
    }
  }

  if (paymentInfo.status === 'captured') {
    return { ok: true, status: 'captured', paymentInfo };
  }

  if (paymentInfo.status === 'failed') {
    const reason = paymentInfo.error_description || paymentInfo.error_reason || 'Payment failed at gateway';
    return { ok: false, status: 'failed', paymentInfo, reason };
  }

  return { ok: false, status: 'pending', paymentInfo, reason: `Payment status is ${paymentInfo.status}` };
}

/**
 * Authoritatively fetch a specific Razorpay payment by ID and validate against order expectations.
 */
async function verifyAndFetchPayment({ razorpayOrderId, razorpayPaymentId, expectedAmountPaise }) {
  const rzp = getRazorpayClient();
  if (!rzp) {
    const err = new Error('Razorpay payment gateway is not configured');
    err.code = 'GATEWAY_NOT_CONFIGURED';
    throw err;
  }

  const paymentInfo = await rzp.payments.fetch(razorpayPaymentId);
  return await validateAndCapturePaymentObject(paymentInfo, {
    razorpayOrderId,
    expectedAmountPaise,
    expectedCurrency: 'INR',
    rzpClient: rzp
  });
}

/**
 * Reconcile an interrupted/pending/cancelled order directly with Razorpay's Orders API.
 * Never trusts client state—checks all payments associated with razorpay_order_id.
 */
async function reconcileOrderWithRazorpay({ razorpayOrderId, expectedAmountPaise }) {
  const rzp = getRazorpayClient();
  if (!rzp || !razorpayOrderId) {
    return { state: 'unavailable', reason: 'Gateway or Razorpay order ID unavailable' };
  }

  const paymentsResp = await rzp.orders.fetchPayments(razorpayOrderId);
  const items = Array.isArray(paymentsResp?.items) ? paymentsResp.items : [];

  if (items.length === 0) {
    return { state: 'pending_payment', reason: 'No payment attempt completed yet' };
  }

  // 1. Prefer any captured or authorized payment
  const capturedOrAuth = items.find(p => p.status === 'captured') || items.find(p => p.status === 'authorized');
  if (capturedOrAuth) {
    const check = await validateAndCapturePaymentObject(capturedOrAuth, {
      razorpayOrderId,
      expectedAmountPaise,
      expectedCurrency: 'INR',
      rzpClient: rzp
    });
    if (check.ok) {
      return { state: 'verified', paymentInfo: check.paymentInfo };
    }
    return {
      state: check.status === 'rejected' ? 'failed' : check.status,
      paymentInfo: check.paymentInfo,
      reason: check.reason
    };
  }

  // 2. Check if any attempt is still created/pending
  const inProgress = items.find(p => p.status === 'created' || p.status === 'pending');
  if (inProgress) {
    return { state: 'pending', paymentInfo: inProgress, reason: 'Payment confirmation is pending from bank/UPI' };
  }

  // 3. Otherwise report the latest failed payment
  const latestFailed = items[0];
  return {
    state: 'failed',
    paymentInfo: latestFailed,
    reason: latestFailed.error_description || latestFailed.error_reason || 'भुगतान असफल रहा (Payment failed)'
  };
}

module.exports = {
  getConfigStatus,
  getPublicKeyId,
  getRazorpayClient,
  timingSafeHexEqual,
  verifyCheckoutSignature,
  verifyWebhookSignature,
  createGatewayOrder,
  validateAndCapturePaymentObject,
  verifyAndFetchPayment,
  reconcileOrderWithRazorpay
};
