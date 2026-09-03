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
 * HTTP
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

      options.headers['Content-Length'] = payload.length;
    }

    const req = https.request(options, (res) => {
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
    });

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
    const candidate = BigInt(
      '0x' + crypto.randomBytes(32).toString('hex')
    );

    if (candidate > 0n && candidate < secp.N) {
      return candidate;
    }
  }
}

function toHex(value) {
  return Buffer.from(value).toString('hex');
}

/**
 * Generate a valid 64-character hexadecimal
 * transaction ID for the simulated UTXO.
 */
function generateSimulatedTxId(invoiceId) {
  const txid = crypto
    .createHash('sha256')
    .update(
      Buffer.from(
        `simulated-utxo-${invoiceId}-${crypto
          .randomBytes(16)
          .toString('hex')}`,
        'utf8'
      )
    )
    .digest('hex');

  if (!/^[0-9a-fA-F]{64}$/.test(txid)) {
    throw new Error(
      `Generated simulated txid không hợp lệ: ${txid}`
    );
  }

  return txid;
}

/* =========================================================
 * SAFE LEGACY BITCOIN PARSER
 * ========================================================= */

/**
 * Read Bitcoin CompactSize / VarInt.
 *
 * This helper intentionally does NOT use
 * txBuilder.readVarInt(), because this security test
 * needs complete control over byte offsets.
 */
function readVarIntSafe(buffer, offset) {
  if (!Number.isInteger(offset)) {
    throw new Error(
      `readVarIntSafe: offset không hợp lệ: ${offset}`
    );
  }

  if (
    offset < 0 ||
    offset >= buffer.length
  ) {
    throw new Error(
      `readVarIntSafe: offset ngoài phạm vi: ${offset}`
    );
  }

  const prefix = buffer[offset];

  if (prefix < 0xfd) {
    return {
      value: BigInt(prefix),
      offset: offset + 1
    };
  }

  if (prefix === 0xfd) {
    if (offset + 3 > buffer.length) {
      throw new Error(
        'Truncated uint16 CompactSize'
      );
    }

    return {
      value: BigInt(
        buffer.readUInt16LE(offset + 1)
      ),
      offset: offset + 3
    };
  }

  if (prefix === 0xfe) {
    if (offset + 5 > buffer.length) {
      throw new Error(
        'Truncated uint32 CompactSize'
      );
    }

    return {
      value: BigInt(
        buffer.readUInt32LE(offset + 1)
      ),
      offset: offset + 5
    };
  }

  if (offset + 9 > buffer.length) {
    throw new Error(
      'Truncated uint64 CompactSize'
    );
  }

  return {
    value: buffer.readBigUInt64LE(offset + 1),
    offset: offset + 9
  };
}

/**
 * Locate the first output's 8-byte amount field
 * in a standard legacy Bitcoin transaction.
 *
 * Transaction structure:
 *
 * version
 * vin count
 * input(s)
 * vout count
 * output(s)
 */
function locateFirstOutputValueOffset(rawTx) {
  const tx = Buffer.from(rawTx);

  let offset = 0;

  /* -----------------------------------------
   * version
   * ----------------------------------------- */

  if (tx.length < 4) {
    throw new Error(
      'Transaction quá ngắn: thiếu version'
    );
  }

  offset += 4;

  /* -----------------------------------------
   * input count
   * ----------------------------------------- */

  const vinInfo = readVarIntSafe(
    tx,
    offset
  );

  const inputCount = Number(
    vinInfo.value
  );

  offset = vinInfo.offset;

  if (inputCount !== 1) {
    throw new Error(
      `Expected exactly 1 input, got ${inputCount}`
    );
  }

  /* -----------------------------------------
   * input #0
   * ----------------------------------------- */

  // Previous transaction ID
  if (offset + 32 > tx.length) {
    throw new Error(
      'Transaction bị thiếu previous txid'
    );
  }

  offset += 32;

  // Previous output index
  if (offset + 4 > tx.length) {
    throw new Error(
      'Transaction bị thiếu previous vout'
    );
  }

  offset += 4;

  // scriptSig length
  const scriptSigInfo = readVarIntSafe(
    tx,
    offset
  );

  const scriptSigLength = Number(
    scriptSigInfo.value
  );

  offset = scriptSigInfo.offset;

  if (
    !Number.isSafeInteger(
      scriptSigLength
    )
  ) {
    throw new Error(
      `scriptSig length không hợp lệ: ${scriptSigLength}`
    );
  }

  // scriptSig
  if (
    offset + scriptSigLength >
    tx.length
  ) {
    throw new Error(
      'Transaction bị thiếu scriptSig'
    );
  }

  offset += scriptSigLength;

  // sequence
  if (offset + 4 > tx.length) {
    throw new Error(
      'Transaction bị thiếu sequence'
    );
  }

  offset += 4;

  /* -----------------------------------------
   * output count
   * ----------------------------------------- */

  const voutInfo = readVarIntSafe(
    tx,
    offset
  );

  const outputCount = Number(
    voutInfo.value
  );

  offset = voutInfo.offset;

  if (outputCount < 1) {
    throw new Error(
      'Transaction has no outputs'
    );
  }

  /* -----------------------------------------
   * first output
   * ----------------------------------------- */

  // The first 8 bytes of an output are
  // the uint64 little-endian amount.
  if (offset + 8 > tx.length) {
    throw new Error(
      'Transaction bị thiếu output value'
    );
  }

  return offset;
}

function readUInt64LE(buffer, offset) {
  if (
    offset < 0 ||
    offset + 8 > buffer.length
  ) {
    throw new Error(
      `readUInt64LE: offset không hợp lệ: ${offset}`
    );
  }

  return buffer.readBigUInt64LE(offset);
}

/**
 * Change ONLY the first output amount.
 *
 * Signature is intentionally NOT changed.
 */
function tamperOutputAmount(
  rawTx,
  newAmount
) {
  const tampered = Buffer.from(rawTx);

  const offset =
    locateFirstOutputValueOffset(
      tampered
    );

  const originalAmount =
    readUInt64LE(
      tampered,
      offset
    );

  let value = BigInt(newAmount);

  for (let i = 0; i < 8; i++) {
    tampered[offset + i] =
      Number(value & 0xffn);

    value >>= 8n;
  }

  return {
    rawTx: tampered,
    offset,
    originalAmount,
    newAmount: BigInt(newAmount)
  };
}

/* =========================================================
 * P2PKH HELPERS
 * ========================================================= */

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
      `Output script is not standard P2PKH: ${s.toString(
        'hex'
      )}`
    );
  }

  return s.subarray(3, 23);
}

/* =========================================================
 * MAIN
 * ========================================================= */

async function main() {
  console.log('');
  console.log(
    '=== TEST TAMPERED TRANSACTION AFTER SIGNING ==='
  );
  console.log('');

  /* =======================================================
   * 1. CREATE FRESH INVOICE
   * ======================================================= */

  const createResponse =
    await postJson(
      '/api/create-invoice',
      {
        amountBTC: TEST_AMOUNT_BTC,
        memo:
          'Security test - tampered transaction'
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
      createResponse.body.toString('utf8')
    );

  const invoiceId =
    created.invoiceId;

  if (!invoiceId) {
    throw new Error(
      'create-invoice response does not contain invoiceId'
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
      'PaymentRequest không chứa serializedPaymentDetails'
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
      'PaymentDetails không có outputs'
    );
  }

  /*
   * IMPORTANT:
   *
   * merchantData belongs to PaymentDetails,
   * NOT PaymentRequest.
   */
  if (!details.merchantData) {
    throw new Error(
      'PaymentDetails không chứa merchantData'
    );
  }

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

  console.log(
    `Merchant data size: ${details.merchantData.length} bytes`
  );

  /* =======================================================
   * 3. CREATE TEST WALLET
   * ======================================================= */

  const privateKey =
    randomPrivateKey();

  const publicKey =
    secp.getPublicKey(
      privateKey,
      true
    );

  console.log(
    `Wallet public key: ${toHex(publicKey)}`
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
   * 4. CREATE WALLET P2PKH SCRIPT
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
   * 5. BUILD VALID TRANSACTION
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

  const originalTxId =
    toHex(
      Buffer.from(
        txBuilder.sha256d(
          originalRawTx
        )
      ).reverse()
    );

  console.log(
    `Original txid: ${originalTxId}`
  );

  console.log(
    `Original size: ${originalRawTx.length} bytes`
  );

  /* =======================================================
   * 6. VERIFY ORIGINAL TRANSACTION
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
      'Original transaction verification: PASS'
    );
  } catch (err) {
    throw new Error(
      `Original transaction should be valid, ` +
      `but verifier rejected it: ${err.message}`
    );
  }

  /* =======================================================
   * 7. TAMPER OUTPUT AMOUNT
   * ======================================================= */

  /*
   * Original:
   *
   * UTXO   = 43000
   * output = 42000
   * fee    = 1000
   *
   * Attacker changes:
   *
   * output = 41000
   *
   * Signature remains unchanged.
   */

  const tamperedAmount =
    EXPECTED_AMOUNT_SAT - 1000;

  const tampered =
    tamperOutputAmount(
      originalRawTx,
      tamperedAmount
    );

  const tamperedRawTx =
    tampered.rawTx;

  console.log(
    `Original output amount: ${tampered.originalAmount} sat`
  );

  console.log(
    `Tampered output amount: ${tampered.newAmount} sat`
  );

  console.log(
    `Tampered value offset: ${tampered.offset}`
  );

  /* =======================================================
   * 8. CONFIRM ONLY AMOUNT CHANGED
   * ======================================================= */

  if (
    tamperedRawTx.length !==
    originalRawTx.length
  ) {
    throw new Error(
      'Tampering unexpectedly changed transaction length'
    );
  }

  let changedBytes = 0;

  for (
    let i = 0;
    i < originalRawTx.length;
    i++
  ) {
    if (
      originalRawTx[i] !==
      tamperedRawTx[i]
    ) {
      changedBytes++;

      if (
        i < tampered.offset ||
        i >= tampered.offset + 8
      ) {
        throw new Error(
          `Unexpected byte modification at offset ${i}`
        );
      }
    }
  }

  if (changedBytes === 0) {
    throw new Error(
      'Tampering did not modify any transaction bytes'
    );
  }

  console.log(
    `Changed bytes: ${changedBytes}`
  );

  console.log(
    'Transaction structure/signature preserved: PASS'
  );

  /* =======================================================
   * 9. PARSE TAMPERED TRANSACTION
   * ======================================================= */

  const parsed =
    txBuilder.parseLegacyTransaction(
      tamperedRawTx
    );

  if (
    !parsed ||
    !parsed.outputs ||
    !parsed.outputs.length
  ) {
    throw new Error(
      'Cannot parse tampered transaction'
    );
  }

  const parsedOutput =
    parsed.outputs[0];

  const parsedValue =
    parsedOutput.value !== undefined
      ? parsedOutput.value
      : parsedOutput.amount;

  if (
    parsedValue === undefined
  ) {
    throw new Error(
      'Parsed output does not contain value/amount'
    );
  }

  const parsedAmount =
    BigInt(parsedValue);

  console.log(
    `Parsed tampered output amount: ${parsedAmount} sat`
  );

  if (
    parsedAmount !==
    BigInt(tamperedAmount)
  ) {
    throw new Error(
      `Parsed amount mismatch: ` +
      `expected ${tamperedAmount}, ` +
      `got ${parsedAmount}`
    );
  }

  console.log(
    'Tampered transaction parsing: PASS'
  );

  /* =======================================================
   * 10. LOCAL VERIFIER MUST REJECT
   * ======================================================= */

  let localRejected = false;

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
      'ERROR: Local verifier ACCEPTED tampered transaction'
    );
  } catch (err) {
    localRejected = true;

    console.log(
      `Local verifier rejected tampered transaction: ${err.message}`
    );
  }

  if (!localRejected) {
    throw new Error(
      'SECURITY FAILURE: tampered transaction passed local verification'
    );
  }

  console.log(
    'Local tampered-transaction test: PASS'
  );

  /* =======================================================
   * 11. BUILD BIP70 PAYMENT
   * ======================================================= */

  const payment =
    bip70.encodePayment({
      /*
       * IMPORTANT:
       *
       * merchantData comes from PaymentDetails.
       */
      merchantData:
        Buffer.from(
          details.merchantData
        ),

      transactions: [
        tamperedRawTx
      ],

      refundTo: [],

      memo:
        'Tampered transaction security test'
    });

  console.log(
    `Tampered Payment size: ${payment.length} bytes`
  );

  /* =======================================================
   * 12. SEND TO MERCHANT
   * ======================================================= */

  const merchantResponse =
    await postBinary(
      `/api/payment/${invoiceId}`,
      payment
    );

  console.log(
    `Merchant HTTP status: ${merchantResponse.status}`
  );

  console.log(
    `Merchant response: ${merchantResponse.body.toString(
      'utf8'
    )}`
  );

  /*
   * Merchant MUST reject the tampered transaction.
   *
   * 4xx = expected security rejection
   * 5xx = server error, therefore test failure
   */

  if (
    merchantResponse.status < 400 ||
    merchantResponse.status >= 500
  ) {
    throw new Error(
      `SECURITY FAILURE: merchant accepted tampered transaction ` +
      `(HTTP ${merchantResponse.status})`
    );
  }

  console.log(
    'Merchant rejected tampered transaction: PASS'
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
      `Cannot get invoice state: HTTP ${invoiceResponse.status}`
    );
  }

  const invoiceState =
    JSON.parse(
      invoiceResponse.body.toString(
        'utf8'
      )
    );

  const status =
    invoiceState.status ||
    invoiceState.invoice?.status;

  console.log(
    `Invoice status after attack: ${status}`
  );

  if (status !== 'PENDING') {
    throw new Error(
      `SECURITY FAILURE: rejected payment changed invoice state to ${status}`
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
    'TAMPERED TRANSACTION TEST: PASS'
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
    'TAMPERED TRANSACTION TEST: FAIL'
  );

  console.error(err);

  process.exit(1);
});