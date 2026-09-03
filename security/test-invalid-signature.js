'use strict';

const https = require('https');
const crypto = require('crypto');

const bip70 = require('../bip70');
const secp = require('../crypto/secp256k1');
const txBuilder = require('../crypto/tx-builder');

const BASE_URL = 'https://localhost:4743';

const TEST_AMOUNT_BTC = 0.00042;
const EXPECTED_AMOUNT_SAT = 42000;

const SIMULATED_UTXO_VALUE = 43000;
const FEE_SAT = 1000;

/* =========================================================
 * HTTP HELPERS
 * ========================================================= */

function request(method, path, body = null, contentType = null) {
  return new Promise((resolve, reject) => {
    const url = new URL(path, BASE_URL);

    const options = {
      hostname: url.hostname,
      port: url.port || 443,
      path: url.pathname + url.search,
      method,
      rejectUnauthorized: false,
      headers: {}
    };

    let payload = null;

    if (body !== null) {
      if (Buffer.isBuffer(body)) {
        payload = body;
      } else {
        payload = Buffer.from(body, 'utf8');
      }

      if (contentType) {
        options.headers['Content-Type'] = contentType;
      }

      options.headers['Content-Length'] =
        payload.length;
    }

    const req = https.request(
      options,
      (res) => {
        const chunks = [];

        res.on('data', (chunk) => {
          chunks.push(chunk);
        });

        res.on('end', () => {
          resolve({
            status: res.statusCode,
            headers: res.headers,
            body: Buffer.concat(chunks)
          });
        });
      }
    );

    req.on('error', reject);

    if (payload) {
      req.write(payload);
    }

    req.end();
  });
}

function get(path) {
  return request('GET', path);
}

function postJson(path, data) {
  return request(
    'POST',
    path,
    JSON.stringify(data),
    'application/json'
  );
}

function postBinary(path, data) {
  return request(
    'POST',
    path,
    data,
    'application/octet-stream'
  );
}

/* =========================================================
 * HELPERS
 * ========================================================= */

function randomPrivateKey() {
  while (true) {
    const key = BigInt(
      '0x' +
        crypto
          .randomBytes(32)
          .toString('hex')
    );

    if (
      key > 0n &&
      key < secp.N
    ) {
      return key;
    }
  }
}

function generateSimulatedTxId(invoiceId) {
  return crypto
    .createHash('sha256')
    .update(
      Buffer.from(
        `invalid-signature-${invoiceId}-${crypto
          .randomBytes(16)
          .toString('hex')}`,
        'utf8'
      )
    )
    .digest('hex');
}

function extractHash160(script) {
  const s = Buffer.from(script);

  if (
    s.length !== 25 ||
    s[0] !== 0x76 ||
    s[1] !== 0xa9 ||
    s[2] !== 0x14 ||
    s[23] !== 0x88 ||
    s[24] !== 0xac
  ) {
    throw new Error(
      `Không phải P2PKH script: ${s.toString(
        'hex'
      )}`
    );
  }

  return s.subarray(3, 23);
}

/* =========================================================
 * TAMPER SIGNATURE
 * ========================================================= */

/**
 * Locate the first byte of the DER signature
 * inside scriptSig and modify it.
 *
 * Transaction structure:
 *
 * scriptSig =
 *   <signature + sighash byte>
 *   <compressed public key>
 */
function tamperSignature(rawTx) {
  const tx = Buffer.from(rawTx);

  let offset = 0;

  // Version
  if (tx.length < 4) {
    throw new Error(
      'Transaction quá ngắn'
    );
  }

  offset += 4;

  // Input count
  const inputCount =
    tx[offset];

  offset += 1;

  if (inputCount !== 1) {
    throw new Error(
      `Expected 1 input, got ${inputCount}`
    );
  }

  // Previous txid
  offset += 32;

  // Previous output index
  offset += 4;

  // scriptSig length
  const scriptSigLength =
    tx[offset];

  offset += 1;

  if (
    offset + scriptSigLength >
    tx.length
  ) {
    throw new Error(
      'scriptSig vượt quá transaction'
    );
  }

  const scriptSigStart = offset;

  // First pushed item = DER signature + SIGHASH_ALL
  const signaturePushLength =
    tx[offset];

  offset += 1;

  if (
    signaturePushLength < 9 ||
    offset + signaturePushLength >
      tx.length
  ) {
    throw new Error(
      'Không tìm thấy DER signature hợp lệ'
    );
  }

  const signatureStart = offset;

  /*
   * Modify a byte inside the DER signature.
   *
   * We avoid changing the DER structure itself.
   * Changing R/S content is enough to invalidate
   * the ECDSA signature.
   */
  const tamperOffset =
    signatureStart + 4;

  const originalByte =
    tx[tamperOffset];

  tx[tamperOffset] =
    originalByte ^ 0x01;

  if (
    tx[tamperOffset] ===
    originalByte
  ) {
    throw new Error(
      'Không thể thay đổi signature byte'
    );
  }

  return {
    rawTx: tx,
    signatureStart,
    tamperOffset,
    originalByte,
    tamperedByte:
      tx[tamperOffset],
    scriptSigStart
  };
}

/* =========================================================
 * MAIN
 * ========================================================= */

async function main() {
  console.log('');
  console.log(
    '=== TEST INVALID ECDSA SIGNATURE ==='
  );
  console.log('');

  /* =======================================================
   * 1. CREATE FRESH INVOICE
   * ======================================================= */

  const createResponse =
    await postJson(
      '/api/create-invoice',
      {
        amountBTC:
          TEST_AMOUNT_BTC,

        memo:
          'Security test - invalid ECDSA signature'
      }
    );

  if (
    createResponse.status !== 200
  ) {
    throw new Error(
      `Create invoice failed: HTTP ${createResponse.status}\n` +
        createResponse.body.toString('utf8')
    );
  }

  const created =
    JSON.parse(
      createResponse.body.toString(
        'utf8'
      )
    );

  const invoiceId =
    created.invoiceId;

  if (!invoiceId) {
    throw new Error(
      'Response không có invoiceId'
    );
  }

  console.log(
    `Fresh invoice: ${invoiceId}`
  );

  console.log(
    `Expected amount: ${EXPECTED_AMOUNT_SAT} sat`
  );

  /* =======================================================
   * 2. GET PAYMENT REQUEST
   * ======================================================= */

  const prResponse =
    await get(
      `/api/payment-request/${invoiceId}`
    );

  if (
    prResponse.status !== 200
  ) {
    throw new Error(
      `PaymentRequest failed: HTTP ${prResponse.status}\n` +
        prResponse.body.toString('utf8')
    );
  }

  console.log(
    `PaymentRequest size: ${prResponse.body.length} bytes`
  );

  const paymentRequest =
    bip70.decodePaymentRequest(
      prResponse.body
    );

  if (
    !paymentRequest ||
    !paymentRequest.serializedPaymentDetails
  ) {
    throw new Error(
      'PaymentRequest thiếu serializedPaymentDetails'
    );
  }

  const details =
    bip70.decodePaymentDetails(
      paymentRequest.serializedPaymentDetails
    );

  if (
    !details ||
    !details.outputs ||
    details.outputs.length === 0
  ) {
    throw new Error(
      'PaymentDetails không có output'
    );
  }

  if (!details.merchantData) {
    throw new Error(
      'PaymentDetails không có merchantData'
    );
  }

  /* =======================================================
   * 3. MERCHANT OUTPUT
   * ======================================================= */

  const merchantScript =
    Buffer.from(
      details.outputs[0].script
    );

  const merchantHash160 =
    extractHash160(
      merchantScript
    );

  console.log(
    `Merchant script: ${merchantScript.toString(
      'hex'
    )}`
  );

  console.log(
    `Merchant hash160: ${merchantHash160.toString(
      'hex'
    )}`
  );

  /* =======================================================
   * 4. TEST WALLET
   * ======================================================= */

  const privateKey =
    randomPrivateKey();

  const publicKey =
    secp.getPublicKey(
      privateKey,
      true
    );

  console.log(
    `Wallet public key: ${publicKey.toString(
      'hex'
    )}`
  );

  console.log(
    `Simulated UTXO value: ${SIMULATED_UTXO_VALUE} sat`
  );

  const previousTxId =
    generateSimulatedTxId(
      invoiceId
    );

  console.log(
    `Simulated UTXO txid: ${previousTxId}`
  );

  /* =======================================================
   * 5. WALLET P2PKH SCRIPT
   * ======================================================= */

  const walletHash160 =
    crypto
      .createHash('ripemd160')
      .update(
        crypto
          .createHash('sha256')
          .update(publicKey)
          .digest()
      )
      .digest();

  const walletScriptPubKey =
    txBuilder.p2pkhScriptPubKey(
      walletHash160
    );

  console.log(
    `Wallet scriptPubKey: ${walletScriptPubKey.toString(
      'hex'
    )}`
  );

  /* =======================================================
   * 6. BUILD VALID TRANSACTION
   * ======================================================= */

  const tx =
    txBuilder.buildAndSignTransaction({
      inputs: [
        {
          txid:
            previousTxId,

          vout: 0,

          privateKey:
            privateKey,

          publicKey:
            publicKey,

          amount:
            SIMULATED_UTXO_VALUE,

          scriptPubKey:
            walletScriptPubKey
        }
      ],

      outputs: [
        {
          value:
            EXPECTED_AMOUNT_SAT,

          hash160:
            merchantHash160
        }
      ],

      fee:
        FEE_SAT
    });

  const originalRawTx =
    Buffer.from(
      tx.rawTx || tx
    );

  console.log(
    `Original txid: ${tx.txid}`
  );

  console.log(
    `Original size: ${originalRawTx.length} bytes`
  );

  /* =======================================================
   * 7. VERIFY ORIGINAL SIGNATURE
   * ======================================================= */

  try {
    txBuilder.verifyLegacyP2PKHTransaction(
      originalRawTx,
      [
        {
          amount:
            SIMULATED_UTXO_VALUE,

          publicKey:
            publicKey
        }
      ]
    );

    console.log(
      'Original signature verification: PASS'
    );
  } catch (err) {
    throw new Error(
      `Original transaction should be valid: ${err.message}`
    );
  }

  /* =======================================================
   * 8. TAMPER SIGNATURE
   * ======================================================= */

  const tampered =
    tamperSignature(
      originalRawTx
    );

  const tamperedRawTx =
    tampered.rawTx;

  console.log(
    `Tampered signature byte: 0x${tampered.originalByte
      .toString(16)
      .padStart(2, '0')} -> 0x${tampered.tamperedByte
      .toString(16)
      .padStart(2, '0')}`
  );

  /* =======================================================
   * 9. LOCAL VERIFIER MUST REJECT
   * ======================================================= */

  let localRejected =
    false;

  try {
    txBuilder.verifyLegacyP2PKHTransaction(
      tamperedRawTx,
      [
        {
          amount:
            SIMULATED_UTXO_VALUE,

          publicKey:
            publicKey
        }
      ]
    );

    console.log(
      'ERROR: Local verifier ACCEPTED invalid signature'
    );
  } catch (err) {
    localRejected = true;

    console.log(
      `Local verifier rejected signature: ${err.message}`
    );
  }

  if (!localRejected) {
    throw new Error(
      'SECURITY FAILURE: local verifier accepted invalid ECDSA signature'
    );
  }

  console.log(
    'Local invalid-signature test: PASS'
  );

  /* =======================================================
   * 10. BUILD PAYMENT
   * ======================================================= */

  const payment =
    bip70.encodePayment({
      merchantData:
        Buffer.from(
          details.merchantData
        ),

      transactions: [
        tamperedRawTx
      ],

      refundTo: [],

      memo:
        'Invalid ECDSA signature security test'
    });

  console.log(
    `Tampered Payment size: ${payment.length} bytes`
  );

  /* =======================================================
   * 11. SEND TO CORRECT MERCHANT ENDPOINT
   * ======================================================= */

  /*
   * IMPORTANT:
   *
   * Correct BIP70 payment endpoint:
   *
   * POST /api/payment/:id
   *
   * NOT:
   *
   * POST /api/payment
   */

  const merchantResponse =
    await postBinary(
      `/api/payment/${invoiceId}`,
      payment
    );

  console.log(
    `Merchant HTTP status: ${merchantResponse.status}`
  );

  const merchantBody =
    merchantResponse.body.toString(
      'utf8'
    );

  console.log(
    `Merchant response: ${merchantBody}`
  );

  /* =======================================================
   * 12. STRICT HTTP SECURITY CHECK
   * ======================================================= */

  /*
   * Expected:
   *
   * HTTP 400
   *
   * because Merchant should reject
   * invalid ECDSA signature.
   */

  if (
    merchantResponse.status !== 400
  ) {
    throw new Error(
      `SECURITY FAILURE: expected HTTP 400, ` +
        `got HTTP ${merchantResponse.status}`
    );
  }

  if (
    !merchantBody.includes('ECDSA') &&
    !merchantBody.includes('ecdsa')
  ) {
    throw new Error(
      'SECURITY FAILURE: Merchant returned HTTP 400 ' +
        'but response does not mention ECDSA signature validation'
    );
  }

  console.log(
    'Merchant rejected invalid signature: PASS'
  );

  /* =======================================================
   * 13. CHECK INVOICE STATE
   * ======================================================= */

  const invoiceResponse =
    await get(
      `/api/invoice/${invoiceId}`
    );

  if (
    invoiceResponse.status !== 200
  ) {
    throw new Error(
      `Cannot get invoice: HTTP ${invoiceResponse.status}`
    );
  }

  const invoiceData =
    JSON.parse(
      invoiceResponse.body.toString(
        'utf8'
      )
    );

  const status =
    invoiceData.status ||
    invoiceData.invoice?.status;

  console.log(
    `Invoice status after attack: ${status}`
  );

  if (
    status !== 'PENDING'
  ) {
    throw new Error(
      `SECURITY FAILURE: invoice changed to ${status}`
    );
  }

  console.log(
    'Invoice remained PENDING: PASS'
  );

  /* =======================================================
   * FINAL
   * ======================================================= */

  console.log('');

  console.log(
    '========================================'
  );

  console.log(
    'INVALID ECDSA SIGNATURE TEST: PASS'
  );

  console.log(
    '========================================'
  );

  console.log('');
}

/* =========================================================
 * RUN
 * ========================================================= */

main().catch((err) => {
  console.error('');

  console.error(
    '========================================'
  );

  console.error(
    'INVALID ECDSA SIGNATURE TEST: FAIL'
  );

  console.error(
    '========================================'
  );

  console.error(err);

  process.exit(1);
});