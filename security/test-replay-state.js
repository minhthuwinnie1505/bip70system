'use strict';

const https = require('https');
const bip70 = require('../bip70');
const txb = require('../crypto/tx-builder');
const secp = require('../crypto/secp256k1');
const b58 = require('../crypto/base58');

function get(url) {
  return new Promise(function(resolve, reject) {
    const u = new URL(url);

    https.get(
      u,
      {
        rejectUnauthorized: false
      },
      function(res) {
        const chunks = [];

        res.on('data', function(c) {
          chunks.push(c);
        });

        res.on('end', function() {
          resolve({
            status: res.statusCode,
            body: Buffer.concat(chunks)
          });
        });
      }
    ).on('error', reject);
  });
}

function post(url, body, contentType) {
  return new Promise(function(resolve, reject) {
    const u = new URL(url);

    const req = https.request(
      u,
      {
        method: 'POST',
        rejectUnauthorized: false,
        headers: {
          'Content-Type':
            contentType ||
            'application/bitcoin-payment',

          'Content-Length':
            body.length
        }
      },
      function(res) {
        const chunks = [];

        res.on('data', function(c) {
          chunks.push(c);
        });

        res.on('end', function() {
          resolve({
            status: res.statusCode,
            body: Buffer.concat(chunks)
          });
        });
      }
    );

    req.on('error', reject);

    req.write(body);
    req.end();
  });
}

async function createInvoice(base) {
  const body = Buffer.from(
    JSON.stringify({
      amountBTC: 0.00042,
      memo: 'Security test - replay and state transition'
    })
  );

  const resp = await post(
    base + '/api/create-invoice',
    body,
    'application/json'
  );

  if (resp.status !== 200) {
    throw new Error(
      'Không tạo được invoice. HTTP ' +
      resp.status +
      ': ' +
      resp.body.toString('utf8')
    );
  }

  return JSON.parse(
    resp.body.toString('utf8')
  );
}

(async function() {
  const base = 'https://localhost:4743';

  // ============================================================
  // 1. Tạo invoice mới
  // ============================================================

  const invoice =
    await createInvoice(base);

  const invoiceId =
    invoice.invoiceId;

  console.log(
    'Created fresh invoice: ' +
    invoiceId
  );

  // ============================================================
  // 2. Lấy PaymentRequest
  // ============================================================

  const prResp =
    await get(
      base +
      '/api/payment-request/' +
      invoiceId
    );

  if (prResp.status !== 200) {
    throw new Error(
      'Không lấy được PaymentRequest. HTTP ' +
      prResp.status +
      ': ' +
      prResp.body.toString('utf8')
    );
  }

  const pr =
    bip70.decodePaymentRequest(
      prResp.body
    );

  const details =
    bip70.decodePaymentDetails(
      pr.serializedPaymentDetails
    );

  // ============================================================
  // 3. Tạo test wallet
  // ============================================================

  const privateKey =
    secp.generatePrivateKey();

  const pubkey =
    secp.getPublicKey(
      privateKey,
      true
    );

  const wallet =
    b58.pubkeyToAddress(
      pubkey,
      0x6f
    );

  console.log(
    'Test wallet: ' +
    wallet.address
  );

  // ============================================================
  // 4. UTXO mô phỏng
  // ============================================================

  const utxo = {
    txid:
      'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd',

    vout: 0,

    value: 150000,

    scriptPubKey:
      txb.p2pkhScriptPubKey(
        wallet.hash160
      )
  };

  // ============================================================
  // 5. Lấy merchant HASH160 + amount
  // ============================================================

  const merchantHash160 =
    details.outputs[0].script.slice(
      3,
      23
    );

  const expectedAmount =
    details.outputs[0].amount;

  const fee = 1000;

  const change =
    utxo.value -
    expectedAmount -
    fee;

  // ============================================================
  // 6. Tạo transaction hợp lệ
  // ============================================================

  const tx =
    txb.buildAndSignTransaction({
      inputs: [
        {
          txid:
            utxo.txid,

          vout:
            utxo.vout,

          value:
            utxo.value,

          scriptPubKey:
            utxo.scriptPubKey,

          privateKey:
            privateKey
        }
      ],

      outputs: [
        {
          hash160:
            merchantHash160,

          value:
            expectedAmount
        },

        {
          hash160:
            wallet.hash160,

          value:
            change
        }
      ]
    });

  console.log('');
  console.log(
    '============================================================'
  );

  console.log(
    'SECURITY TEST - REPLAY + STATE TRANSITION'
  );

  console.log(
    '============================================================'
  );

  console.log(
    'Invoice ID:          ' +
    invoiceId
  );

  console.log(
    'Expected amount:     ' +
    expectedAmount +
    ' sat'
  );

  console.log(
    'Attack TXID:         ' +
    tx.txid
  );

  console.log(
    'Transaction size:    ' +
    tx.sizeBytes +
    ' bytes'
  );

  // ============================================================
  // 7. Đóng gói Payment hợp lệ
  // ============================================================

  const payment =
    bip70.encodePayment({
      merchantData:
        details.merchantData,

      transactions: [
        tx.rawTx
      ],

      memo:
        'Replay/state transition security test'
    });

  // ============================================================
  // TEST 1
  // Payment hợp lệ lần đầu
  // ============================================================

  console.log('');
  console.log(
    'TEST 1 - Payment hợp lệ lần đầu'
  );

  const firstResp =
    await post(
      base +
      '/api/payment/' +
      invoiceId,

      payment,

      'application/bitcoin-payment'
    );

  console.log(
    'HTTP: ' +
    firstResp.status
  );

  console.log(
    'Response: ' +
    firstResp.body.toString('utf8')
  );

  if (firstResp.status !== 200) {
    throw new Error(
      'FAIL - Payment hợp lệ lần đầu phải được chấp nhận.'
    );
  }

  console.log(
    'PASS - Payment hợp lệ được chấp nhận.'
  );

  // ============================================================
  // TEST 2
  // Replay cùng Payment lần thứ hai
  // ============================================================

  console.log('');
  console.log(
    'TEST 2 - Replay cùng Payment lần thứ hai'
  );

  const replayResp =
    await post(
      base +
      '/api/payment/' +
      invoiceId,

      payment,

      'application/bitcoin-payment'
    );

  console.log(
    'HTTP: ' +
    replayResp.status
  );

  console.log(
    'Response: ' +
    replayResp.body.toString('utf8')
  );

  if (replayResp.status !== 409) {
    throw new Error(
      'FAIL - Merchant phải từ chối replay bằng HTTP 409.'
    );
  }

  console.log(
    'PASS - Merchant đã từ chối replay.'
  );

  // ============================================================
  // TEST 3
  // Confirm invoice: PAID -> CONFIRMED
  // ============================================================

  console.log('');
  console.log(
    'TEST 3 - Confirm invoice PAID -> CONFIRMED'
  );

  const confirmResp =
    await post(
      base +
      '/api/invoice/' +
      invoiceId +
      '/confirm',

      Buffer.from(''),

      'application/json'
    );

  console.log(
    'HTTP: ' +
    confirmResp.status
  );

  console.log(
    'Response: ' +
    confirmResp.body.toString('utf8')
  );

  if (confirmResp.status !== 200) {
    throw new Error(
      'FAIL - Invoice PAID phải được confirm.'
    );
  }

  console.log(
    'PASS - Invoice đã chuyển PAID -> CONFIRMED.'
  );

  // ============================================================
  // TEST 4
  // Confirm lần thứ hai
  // ============================================================

  console.log('');
  console.log(
    'TEST 4 - Confirm invoice lần thứ hai'
  );

  const confirmAgainResp =
    await post(
      base +
      '/api/invoice/' +
      invoiceId +
      '/confirm',

      Buffer.from(''),

      'application/json'
    );

  console.log(
    'HTTP: ' +
    confirmAgainResp.status
  );

  console.log(
    'Response: ' +
    confirmAgainResp.body.toString('utf8')
  );

  if (confirmAgainResp.status !== 409) {
    throw new Error(
      'FAIL - Invoice CONFIRMED không được confirm lần nữa.'
    );
  }

  console.log(
    'PASS - Merchant đã từ chối confirm lần thứ hai.'
  );

  // ============================================================
  // TEST 5
  // Lấy PaymentRequest sau khi CONFIRMED
  // ============================================================

  console.log('');
  console.log(
    'TEST 5 - Lấy PaymentRequest sau CONFIRMED'
  );

  const afterConfirmPR =
    await get(
      base +
      '/api/payment-request/' +
      invoiceId
    );

  console.log(
    'HTTP: ' +
    afterConfirmPR.status
  );

  console.log(
    'Response: ' +
    afterConfirmPR.body.toString('utf8')
  );

  if (afterConfirmPR.status !== 410) {
    throw new Error(
      'FAIL - PaymentRequest của invoice CONFIRMED phải bị khóa.'
    );
  }

  console.log(
    'PASS - PaymentRequest không còn được cung cấp sau CONFIRMED.'
  );

  console.log('');
  console.log(
    '============================================================'
  );

  console.log(
    'ALL REPLAY + STATE TRANSITION TESTS PASSED'
  );

  console.log(
    '============================================================'
  );

})().catch(function(err) {
  console.error('');
  console.error(
    'TEST ERROR:'
  );
  console.error(err);

  process.exit(1);
});