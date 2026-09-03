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
}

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
  const invoiceId = '8bc50abc689a3d47';
  const base = 'https://localhost:4743';

  // ============================================================
  // 1. Lấy PaymentRequest
  // ============================================================

  const prResp = await get(
    base + '/api/payment-request/' + invoiceId
  );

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
    txid: 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc',
    vout: 0,
    value: 150000,

    scriptPubKey: txb.p2pkhScriptPubKey(
      wallet.hash160
    )
  };

  // ============================================================
  // 4. Merchant HASH160 thật
  // ============================================================

  const merchantHash160 =
    details.outputs[0].script.slice(3, 23);

  const expectedAmount =
    details.outputs[0].amount;

  const fee = 1000;

  const change =
    utxo.value - expectedAmount - fee;

  // ============================================================
  // 5. Tạo merchant_data giả
  // ============================================================

  let originalMerchantData;

  try {
    originalMerchantData =
      JSON.parse(details.merchantData.toString());
  } catch (err) {
    throw new Error(
      'Không parse được merchant_data gốc: ' +
      err.message
    );
  }

  const fakeMerchantData = Object.assign(
    {},
    originalMerchantData,
    {
      orderId: originalMerchantData.orderId,
      nonce: 'ATTACKER-FAKE-NONCE'
    }
  );

  const tamperedMerchantData =
    Buffer.from(JSON.stringify(fakeMerchantData));

  console.log('');
  console.log('============================================================');
  console.log('SECURITY TEST - MERCHANT DATA TAMPERING');
  console.log('============================================================');

  console.log('Invoice ID:          ' + invoiceId);

  console.log(
    'Original merchant_data: ' +
    details.merchantData.toString()
  );

  console.log(
    'Tampered merchant_data: ' +
    tamperedMerchantData.toString()
  );

  // ============================================================
  // 6. Dựng + ký transaction hợp lệ
  //
  // Amount đúng.
  // Merchant address đúng.
  // Chữ ký ECDSA đúng.
  //
  // Chỉ merchant_data bị thay đổi.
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
        hash160: merchantHash160,
        value: expectedAmount
      },
      {
        hash160: wallet.hash160,
        value: change
      }
    ]
  });

  console.log('');
  console.log('Attack TXID:          ' + tx.txid);
  console.log('Transaction size:     ' + tx.sizeBytes + ' bytes');

  // ============================================================
  // 7. Đóng gói BIP70 Payment
  //
  // Dùng merchant_data GIẢ.
  // ============================================================

  const payment = bip70.encodePayment({
    merchantData: tamperedMerchantData,

    transactions: [
      tx.rawTx
    ],

    memo: 'Merchant data tampering attack'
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
      'PASS - Merchant đã từ chối merchant_data bị giả mạo.'
    );
  } else {
    console.log('');
    console.log(
      'FAIL - Merchant đã chấp nhận merchant_data bị giả mạo.'
    );
  }

  console.log('============================================================');

})().catch(function(err) {
  console.error('');
  console.error('TEST ERROR:');
  console.error(err);
  process.exit(1);
});

