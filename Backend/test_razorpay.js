const assert = require('assert');
const crypto = require('crypto');
const razorpayService = require('./razorpay_service');

function signCheckout(orderId, paymentId, secret) {
  return crypto
    .createHmac('sha256', secret)
    .update(`${orderId}|${paymentId}`)
    .digest('hex');
}

function signWebhook(rawBody, secret) {
  return crypto
    .createHmac('sha256', secret)
    .update(rawBody)
    .digest('hex');
}

async function runTests() {
  console.log('Running Razorpay Service & Payment Lifecycle Tests...');

  // 1. Checkout HMAC-SHA256 verification
  const testSecret = 'rzp_test_secret_unit_123456';
  const orderId = 'order_RzpTest001';
  const payId = 'pay_RzpTest001';
  const validSig = signCheckout(orderId, payId, testSecret);

  assert.strictEqual(
    razorpayService.verifyCheckoutSignature(
      { razorpay_order_id: orderId, razorpay_payment_id: payId, razorpay_signature: validSig },
      testSecret
    ),
    true,
    'Valid checkout signature must pass'
  );

  assert.strictEqual(
    razorpayService.verifyCheckoutSignature(
      { razorpay_order_id: orderId, razorpay_payment_id: 'pay_Tampered', razorpay_signature: validSig },
      testSecret
    ),
    false,
    'Tampered payment_id must fail signature verification'
  );

  assert.strictEqual(
    razorpayService.verifyCheckoutSignature(
      { razorpay_order_id: orderId, razorpay_payment_id: payId, razorpay_signature: 'short' },
      testSecret
    ),
    false,
    'Short/malformed signature must fail safely without throwing'
  );

  assert.strictEqual(
    razorpayService.verifyCheckoutSignature(
      { razorpay_order_id: orderId, razorpay_payment_id: payId, razorpay_signature: validSig },
      ''
    ),
    false,
    'Empty secret must fail verification'
  );

  // 2. Webhook HMAC-SHA256 verification
  const webhookSecret = 'whsec_test_unit_secret_999';
  const rawPayload = Buffer.from(JSON.stringify({ event: 'payment.captured', payload: { payment: { entity: { id: payId } } } }));
  const validWhSig = signWebhook(rawPayload, webhookSecret);

  assert.strictEqual(
    razorpayService.verifyWebhookSignature(rawPayload, validWhSig, webhookSecret),
    true,
    'Valid webhook signature must pass'
  );

  assert.strictEqual(
    razorpayService.verifyWebhookSignature(Buffer.from('{"tampered":true}'), validWhSig, webhookSecret),
    false,
    'Tampered webhook payload must fail verification'
  );

  // 3. Payment object validation (captured, underpayment, currency mismatch, failed, authorized auto-capture)
  const capturedValid = await razorpayService.validateAndCapturePaymentObject(
    { id: payId, order_id: orderId, currency: 'INR', amount: 9900, status: 'captured' },
    { razorpayOrderId: orderId, expectedAmountPaise: 9900 }
  );
  assert.strictEqual(capturedValid.ok, true, 'Captured INR payment matching amount must succeed');

  const underpaid = await razorpayService.validateAndCapturePaymentObject(
    { id: payId, order_id: orderId, currency: 'INR', amount: 100, status: 'captured' },
    { razorpayOrderId: orderId, expectedAmountPaise: 9900 }
  );
  assert.strictEqual(underpaid.ok, false, 'Underpaid payment must be rejected');
  assert.strictEqual(underpaid.status, 'rejected');

  const wrongCurrency = await razorpayService.validateAndCapturePaymentObject(
    { id: payId, order_id: orderId, currency: 'USD', amount: 9900, status: 'captured' },
    { razorpayOrderId: orderId, expectedAmountPaise: 9900 }
  );
  assert.strictEqual(wrongCurrency.ok, false, 'Non-INR payment must be rejected');

  const wrongOrder = await razorpayService.validateAndCapturePaymentObject(
    { id: payId, order_id: 'order_Other', currency: 'INR', amount: 9900, status: 'captured' },
    { razorpayOrderId: orderId, expectedAmountPaise: 9900 }
  );
  assert.strictEqual(wrongOrder.ok, false, 'Mismatched order_id must be rejected');

  const failedPay = await razorpayService.validateAndCapturePaymentObject(
    { id: payId, order_id: orderId, currency: 'INR', amount: 9900, status: 'failed', error_description: 'UPI declined' },
    { razorpayOrderId: orderId, expectedAmountPaise: 9900 }
  );
  assert.strictEqual(failedPay.ok, false);
  assert.strictEqual(failedPay.status, 'failed');

  // Authorized -> auto-capture mock test
  let capturedCalled = false;
  const mockRzpClient = {
    payments: {
      capture: async (id, amt, cur) => {
        capturedCalled = true;
        return { id, order_id: orderId, amount: amt, currency: cur, status: 'captured' };
      }
    }
  };
  const authToCapture = await razorpayService.validateAndCapturePaymentObject(
    { id: payId, order_id: orderId, currency: 'INR', amount: 9900, status: 'authorized' },
    { razorpayOrderId: orderId, expectedAmountPaise: 9900, rzpClient: mockRzpClient }
  );
  assert.strictEqual(capturedCalled, true, 'Authorized payment should trigger server-side capture');
  assert.strictEqual(authToCapture.ok, true, 'Captured authorized payment should succeed');

  // 4. Config guard check (never accepts XXXX placeholders)
  const prevId = process.env.RAZORPAY_KEY_ID;
  const prevSec = process.env.RAZORPAY_KEY_SECRET;
  process.env.RAZORPAY_KEY_ID = 'rzp_test_XXXXXXXXXXXXXXXX';
  process.env.RAZORPAY_KEY_SECRET = 'XXXXXXXXXXXXXXXXXXXXXXXX';
  assert.strictEqual(razorpayService.getConfigStatus().configured, false, 'Placeholder keys must not be treated as configured');
  process.env.RAZORPAY_KEY_ID = prevId || '';
  process.env.RAZORPAY_KEY_SECRET = prevSec || '';

  console.log('ALL_RAZORPAY_UNIT_TESTS_PASSED');
}

runTests().catch((err) => {
  console.error('TEST_FAILED:', err);
  process.exit(1);
});
