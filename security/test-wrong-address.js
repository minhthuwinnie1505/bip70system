'use strict';

const https = require('https');
const bip70 = require('../bip70');
const txb = require('../crypto/tx-builder');
const secp = require('../crypto/secp256k1');
const b58 = require('../crypto/base58');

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

(async function() {
  const invoiceId = 'a2c1bab402ddde9d';
  const base = 'https://localhost:4743';

  // ============================================================
  // 1. Lấy PaymentRequest
  // ============================================================

  const prResp = await new Promise(function(resolve, reject) {
    https.get(
      base + '/api/payment-request/' + invoiceId,
      { rejectUnauthorized: false },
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

  if (prResp.status !== 200) {
    throw new Error(
      'Không lấy được PaymentRequest. HTTP ' +
      prResp.status +
      ': ' +
      prResp.body.toString()
    );
  }

  const pr = bip70.decodePaymentRequest(prResp.body);

  const details = bip70.decodePaymentDetails(
    pr.serializedPaymentDetails
  );

  // ============================================================
  // 2. Tạo wallet test
  // ============================================================

  const privateKey = secp.generatePrivateKey();

  const pubkey = secp.getPublicKey(
    privateKey,
    true
  );

  const wallet = b58.pubkeyToAddress(
    pubkey,
    0x6f
  );

  console.log('Test wallet: ' + wallet.address);

  // ============================================================
  // 3. UTXO mô phỏng
  // ============================================================

  const utxo = {
    txid: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
    vout: 0,
    value: 150000,

    scriptPubKey: txb.p2pkhScriptPubKey(
      wallet.hash160
    )
  };

  // ============================================================
  // 4. Merchant HASH160 thật từ PaymentRequest
  // ============================================================

  const merchantHash160 =
    details.outputs[0].script.slice(3, 23);

  // ============================================================
  // 5. Tạo MERCHANT ADDRESS GIẢ
  //
  // Amount vẫn đúng 42,000 sat
  // Nhưng tiền KHÔNG gửi tới merchant thật.
  // ============================================================

  const fakePrivateKey = secp.generatePrivateKey();

  const fakePubkey = secp.getPublicKey(
    fakePrivateKey,
    true
  );

  const fakeAddress = b58.pubkeyToAddress(
    fakePubkey,
    0x6f
  );

  const fakeHash160 = fakeAddress.hash160;

  const expectedAmount =
    details.outputs[0].amount;

  const fee = 1000;

  const change =
    utxo.value - expectedAmount - fee;

  console.log('');
  console.log('============================================================');
  console.log('SECURITY TEST - WRONG MERCHANT ADDRESS ATTACK');
  console.log('============================================================');

  console.log('Invoice ID:         ' + invoiceId);
  console.log('Expected amount:    ' + expectedAmount + ' sat');
  console.log(
    'Real merchant H160: ' +
    merchantHash160.toString('hex')
  );
  console.log(
    'Fake merchant H160: ' +
    fakeHash160.toString('hex')
  );

  // ============================================================
  // 6. Dựng + ký transaction
  //
  // Chữ ký hoàn toàn hợp lệ.
  // Amount hoàn toàn đúng.
  // Chỉ có merchant address bị thay đổi.
  // ============================================================

  const tx = txb.buildAndSignTransaction({
    inputs: [{
      txid: utxo.txid,
      vout: utxo.vout,
      value: utxo.value,
      scriptPubKey: utxo.scriptPubKey,
      privateKey: privateKey
    }],

    outputs: [
      {
        hash160: fakeHash160,
        value: expectedAmount
      },
      {
        hash160: wallet.hash160,
        value: change
      }
    ]
  });

  console.log('');
  console.log('Attack TXID:         ' + tx.txid);
  console.log('Transaction size:    ' + tx.sizeBytes + ' bytes');

  // ============================================================
  // 7. Đóng gói BIP70 Payment
  // ============================================================

  const payment = bip70.encodePayment({
    merchantData: details.merchantData,

    transactions: [
      tx.rawTx
    ],

    memo: 'Wrong merchant address attack'
  });

  // ============================================================
  // 8. Gửi Payment tới Merchant
  // ============================================================

  const resp = await post(
    base + '/api/payment/' + invoiceId,
    payment
  );

  console.log('');
  console.log('HTTP:                ' + resp.status);
  console.log(
    'Response:            ' +
    resp.body.toString()
  );

  // ============================================================
  // 9. Đánh giá kết quả
  // ============================================================

  if (resp.status !== 200) {
    console.log('');
    console.log(
      'PASS - Merchant đã từ chối transaction tới sai địa chỉ.'
    );
  } else {
    console.log('');
    console.log(
      'FAIL - Merchant đã chấp nhận transaction tới sai địa chỉ.'
    );
  }

  console.log('============================================================');

})().catch(function(err) {
  console.error('');
  console.error('TEST ERROR:');
  console.error(err);
  process.exit(1);
});

