'use strict';

const https = require('https');
const bip70 = require('../bip70');
const txb = require('../crypto/tx-builder');
const secp = require('../crypto/secp256k1');
const b58 = require('../crypto/base58');

// ============================================================
// POST helper
// ============================================================

function post(url, body) {
  return new Promise(function(resolve, reject) {
    const u = new URL(url);

    const req = https.request(u, {
      method: 'POST',
      rejectUnauthorized: false,
      headers: {
        'Content-Type': 'application/bitcoin-payment',
        'Content-Length': body.length
      }
    }, function(res) {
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
    });

    req.on('error', reject);

    req.write(body);
    req.end();
  });
}

// ============================================================
// GET helper
// ============================================================

function get(url) {
  return new Promise(function(resolve, reject) {
    https.get(
      url,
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

// ============================================================
// CREATE INVOICE
// ============================================================

function createInvoice(base) {
  return new Promise(function(resolve, reject) {
    const body = Buffer.from(
      JSON.stringify({
        amountBTC: 0.00042,
        memo: 'Security test - wrong amount'
      }),
      'utf8'
    );

    const u = new URL(
      base + '/api/create-invoice'
    );

    const req = https.request(u, {
      method: 'POST',
      rejectUnauthorized: false,
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': body.length
      }
    }, function(res) {
      const chunks = [];

      res.on('data', function(c) {
        chunks.push(c);
      });

      res.on('end', function() {
        const raw =
          Buffer.concat(chunks).toString('utf8');

        if (res.statusCode !== 200) {
          return reject(
            new Error(
              'Không tạo được invoice. HTTP ' +
              res.statusCode +
              ': ' +
              raw
            )
          );
        }

        try {
          resolve(JSON.parse(raw));
        } catch (err) {
          reject(
            new Error(
              'Response create-invoice không phải JSON hợp lệ: ' +
              err.message
            )
          );
        }
      });
    });

    req.on('error', reject);

    req.write(body);
    req.end();
  });
}

// ============================================================
// MAIN TEST
// ============================================================

(async function() {
  const base = 'https://localhost:4743';

  // ============================================================
  // 0. Tạo invoice mới
  // ============================================================

  const invoice = await createInvoice(base);

  const invoiceId =
    invoice.invoiceId;

  console.log('');

  console.log(
    'Created fresh invoice: ' +
    invoiceId
  );

  // ============================================================
  // 1. Lấy PaymentRequest
  // ============================================================

  const prResp = await get(
    base +
    '/api/payment-request/' +
    invoiceId
  );

  if (prResp.status !== 200) {
    throw new Error(
      'Không lấy được PaymentRequest. HTTP ' +
      prResp.status +
      ': ' +
      prResp.body.toString()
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
  // 2. Tạo wallet test
  // ============================================================

  // generatePrivateKey() trả về BigInt,
  // đúng kiểu mà getPublicKey() yêu cầu.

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
  // 3. UTXO mô phỏng
  // ============================================================

  const utxo = {
    txid:
      'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',

    vout: 0,

    value: 150000,

    scriptPubKey:
      txb.p2pkhScriptPubKey(
        wallet.hash160
      )
  };

  // ============================================================
  // 4. Lấy merchant HASH160 từ PaymentRequest
  // ============================================================

  const merchantHash160 =
    details.outputs[0].script.slice(
      3,
      23
    );

  // ============================================================
  // 5. WRONG AMOUNT ATTACK
  //
  // Merchant yêu cầu: 42,000 sat
  // Attacker gửi:    41,000 sat
  // ============================================================

  const expectedAmount =
    details.outputs[0].amount;

  const wrongAmount = 41000;

  const fee = 1000;

  const change =
    utxo.value -
    wrongAmount -
    fee;

  console.log('');

  console.log(
    '============================================================'
  );

  console.log(
    'SECURITY TEST - WRONG AMOUNT ATTACK'
  );

  console.log(
    '============================================================'
  );

  console.log(
    'Invoice ID:        ' +
    invoiceId
  );

  console.log(
    'Merchant expected: ' +
    expectedAmount +
    ' sat'
  );

  console.log(
    'Attacker sends:    ' +
    wrongAmount +
    ' sat'
  );

  console.log(
    'Difference:        ' +
    (expectedAmount - wrongAmount) +
    ' sat'
  );

  // ============================================================
  // 6. Dựng + ký transaction
  // ============================================================

  const tx =
    txb.buildAndSignTransaction({
      inputs: [{
        txid: utxo.txid,
        vout: utxo.vout,
        value: utxo.value,
        scriptPubKey:
          utxo.scriptPubKey,
        privateKey: privateKey
      }],

      outputs: [
        {
          hash160: merchantHash160,
          value: wrongAmount
        },
        {
          hash160: wallet.hash160,
          value: change
        }
      ]
    });

  console.log(
    'Attack TXID:        ' +
    tx.txid
  );

  console.log(
    'Transaction size:   ' +
    tx.sizeBytes +
    ' bytes'
  );

  // ============================================================
  // 7. Đóng gói BIP70 Payment
  // ============================================================

  const payment =
    bip70.encodePayment({
      merchantData:
        details.merchantData,

      transactions: [
        tx.rawTx
      ],

      memo:
        'Wrong amount attack'
    });

  // ============================================================
  // 8. Gửi Payment tới Merchant
  // ============================================================

  const resp =
    await post(
      base +
      '/api/payment/' +
      invoiceId,
      payment
    );

  console.log('');

  console.log(
    'HTTP:               ' +
    resp.status
  );

  console.log(
    'Response:           ' +
    resp.body.toString()
  );

  // ============================================================
  // 9. Đánh giá kết quả
  // ============================================================

  if (
    resp.status >= 400 &&
    resp.status < 500
  ) {
    console.log('');

    console.log(
      'PASS - Merchant đã từ chối transaction sai amount.'
    );
  } else if (
    resp.status === 200
  ) {
    console.log('');

    console.log(
      'FAIL - Merchant đã chấp nhận transaction sai amount.'
    );

    process.exitCode = 1;
  } else {
    console.log('');

    console.log(
      'FAIL - Merchant trả HTTP bất thường: ' +
      resp.status
    );

    process.exitCode = 1;
  }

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

