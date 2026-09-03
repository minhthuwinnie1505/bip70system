/**
 * benchmark.js
 * ------------
 * Đo thực nghiệm (không phải số liệu tra cứu/ước lượng) cho:
 *  1. Thời gian & kích thước tạo PaymentRequest (BIP70, có ký X.509)
 *  2. Thời gian xác minh PaymentRequest phía ví (chain + chữ ký RSA)
 *  3. Thời gian dựng + ký transaction Bitcoin thật (ECDSA tự cài đặt)
 *  4. So sánh với luồng "thanh toán Bitcoin trực tiếp" kiểu BIP21
 *     (chỉ sinh địa chỉ + chuỗi URI văn bản, không có PaymentRequest,
 *     không có chữ ký merchant, không có PaymentACK).
 *
 * Chạy: node bench/benchmark.js [số lần lặp, mặc định 50]
 */

'use strict';

const { performance } = require('perf_hooks');
const bip70 = require('../bip70');
const x509signer = require('../crypto/x509-signer');
const secp = require('../crypto/secp256k1');
const b58 = require('../crypto/base58');
const txb = require('../crypto/tx-builder');
const validators = require('../security/validators');
const crypto = require('crypto');

const N = parseInt(process.argv[2] || '50', 10);

function stats(arr) {
  const sorted = [...arr].sort((a, b) => a - b);
  const sum = arr.reduce((a, b) => a + b, 0);
  const mean = sum / arr.length;
  const p50 = sorted[Math.floor(sorted.length * 0.5)];
  const p95 = sorted[Math.floor(sorted.length * 0.95)];
  return { mean: +mean.toFixed(3), p50: +p50.toFixed(3), p95: +p95.toFixed(3), min: +sorted[0].toFixed(3), max: +sorted[sorted.length - 1].toFixed(3) };
}

function timeIt(fn, n) {
  const times = [];
  let lastResult;
  for (let i = 0; i < n; i++) {
    const t0 = performance.now();
    lastResult = fn();
    const t1 = performance.now();
    times.push(t1 - t0);
  }
  return { times, stats: stats(times), lastResult };
}

// ===================== Chuẩn bị dữ liệu cố định =====================
const identity = x509signer.loadMerchantIdentity();
const pkiData = x509signer.encodePkiData([identity.merchantCertDer, identity.caCertDer]);
const merchantPriv = secp.generatePrivateKey();
const merchantAddr = b58.pubkeyToAddress(secp.getPublicKey(merchantPriv, true), 0x6f);
const walletPriv = secp.generatePrivateKey();
const walletAddr = b58.pubkeyToAddress(secp.getPublicKey(walletPriv, true), 0x6f);

function makePaymentDetailsBytes(i) {
  return bip70.encodePaymentDetails({
    network: 'test',
    outputs: [{ amount: 42000 + i, script: txb.p2pkhScriptPubKey(merchantAddr.hash160) }],
    time: Math.floor(Date.now() / 1000),
    expires: Math.floor(Date.now() / 1000) + 900,
    memo: `Benchmark order #${i}`,
    paymentUrl: `https://localhost:4743/api/payment/bench${i}`,
    merchantData: Buffer.from(JSON.stringify({ orderId: `bench${i}`, nonce: crypto.randomBytes(8).toString('hex') })),
  });
}

// ===================== 1. Tạo PaymentRequest (BIP70, có ký X.509) =====================
let sizePR = 0;
const createPR = timeIt(() => {
  const i = Math.floor(Math.random() * 1e6);
  const details = makePaymentDetailsBytes(i);
  const unsigned = bip70.encodePaymentRequest({ paymentDetailsVersion: 1, pkiType: 'x509+sha256', pkiData, serializedPaymentDetails: details, signature: Buffer.alloc(0) });
  const sig = x509signer.signPaymentRequestBytes(unsigned, identity.privateKeyPem);
  const signed = bip70.encodePaymentRequest({ paymentDetailsVersion: 1, pkiType: 'x509+sha256', pkiData, serializedPaymentDetails: details, signature: sig });
  sizePR = signed.length;
  return signed;
}, N);

// ===================== 2. Xác minh PaymentRequest phía ví =====================
const samplePR = createPR.lastResult;
const samplePRDecoded = bip70.decodePaymentRequest(samplePR);
const verifyPR = timeIt(() => {
  return validators.verifyPaymentRequestAuthenticity(samplePRDecoded, x509signer, bip70);
}, N);

// ===================== 3. Dựng + ký transaction Bitcoin thật =====================
let sizeTx = 0;
const signTx = timeIt(() => {
  const utxoTxid = crypto.randomBytes(32).toString('hex');
  const { rawTx } = txb.buildAndSignTransaction({
    inputs: [{ txid: utxoTxid, vout: 0, value: 150000, scriptPubKey: txb.p2pkhScriptPubKey(walletAddr.hash160), privateKey: walletPriv }],
    outputs: [{ hash160: merchantAddr.hash160, value: 42000 }, { hash160: walletAddr.hash160, value: 107000 }],
  });
  sizeTx = rawTx.length;
  return rawTx;
}, N);

// ===================== 4. So sánh: PaymentRequest KHÔNG ký (pki_type=none) =====================
let sizePRNone = 0;
const createPRNone = timeIt(() => {
  const i = Math.floor(Math.random() * 1e6);
  const details = makePaymentDetailsBytes(i);
  const pr = bip70.encodePaymentRequest({ paymentDetailsVersion: 1, pkiType: 'none', serializedPaymentDetails: details });
  sizePRNone = pr.length;
  return pr;
}, N);

// ===================== 5. So sánh: BIP21 thuần (không PaymentRequest) =====================
// BIP21: chỉ 1 chuỗi URI "bitcoin:<address>?amount=..&label=..", không ký,
// không PaymentDetails, không PaymentACK — ví chỉ cần build tx trực tiếp.
let sizeBip21 = 0;
const createBip21 = timeIt(() => {
  const amount = (42000 / 1e8).toFixed(8);
  const uri = `bitcoin:${merchantAddr.address}?amount=${amount}&label=${encodeURIComponent('Benchmark order')}`;
  sizeBip21 = Buffer.byteLength(uri, 'utf8');
  return uri;
}, N);

// BIP21 flow: ví chỉ cần parse URI (không cần verify chữ ký gì) rồi ký tx luôn
const bip21WalletFlow = timeIt(() => {
  const uri = createBip21.lastResult;
  const parsed = new URL(uri.replace('bitcoin:', 'bitcoin://'));
  return parsed;
}, N);

// ===================== In kết quả =====================
console.log('='.repeat(70));
console.log(`BENCHMARK — ${N} lần lặp mỗi phép đo`);
console.log('='.repeat(70));

console.log('\n--- 1. Tạo PaymentRequest (BIP70, pki_type=x509+sha256) ---');
console.log(`Kích thước: ${sizePR} bytes`);
console.log('Thời gian (ms):', JSON.stringify(createPR.stats));

console.log('\n--- 2. Xác minh PaymentRequest phía ví (chain X.509 + chữ ký RSA) ---');
console.log('Thời gian (ms):', JSON.stringify(verifyPR.stats));

console.log('\n--- 3. Dựng + ký transaction Bitcoin thật (ECDSA secp256k1) ---');
console.log(`Kích thước: ${sizeTx} bytes`);
console.log('Thời gian (ms):', JSON.stringify(signTx.stats));

console.log('\n--- 4. So sánh kích thước PaymentRequest: có ký vs không ký ---');
console.log(`  pki_type=x509+sha256: ${sizePR} bytes`);
console.log(`  pki_type=none       : ${sizePRNone} bytes`);
console.log(`  Chênh lệch do X.509 : +${sizePR - sizePRNone} bytes (${((sizePR/sizePRNone - 1) * 100).toFixed(1)}%)`);

console.log('\n--- 5. So sánh BIP70 (đầy đủ) vs BIP21 (thanh toán trực tiếp) ---');
console.log(`  BIP21 URI size            : ${sizeBip21} bytes`);
console.log(`  BIP70 PaymentRequest size : ${sizePR} bytes  (gấp ${(sizePR/sizeBip21).toFixed(1)}x)`);
console.log(`  BIP21 tạo URI (ms)        :`, JSON.stringify(stats(createBip21.times)));
console.log(`  BIP70 tạo PaymentRequest (ms):`, JSON.stringify(createPR.stats));
console.log(`  BIP21 ví parse URI (ms)   :`, JSON.stringify(bip21WalletFlow.stats));
console.log(`  BIP70 ví verify (ms)      :`, JSON.stringify(verifyPR.stats));

const bip70TotalMean = createPR.stats.mean + verifyPR.stats.mean + signTx.stats.mean;
console.log('\n--- 6. Tổng chi phí xử lý (merchant tạo + ví verify + ví ký tx) ---');
console.log(`  BIP70 tổng: ~${bip70TotalMean.toFixed(2)} ms`);
console.log(`  BIP21 tổng: ~${(stats(createBip21.times).mean + stats(bip21WalletFlow.times).mean + signTx.stats.mean).toFixed(2)} ms (không có bước verify chữ ký vì không có chữ ký)`);

console.log('\n' + '='.repeat(70));

// Xuất JSON để vẽ biểu đồ / đưa vào báo cáo
const output = {
  n: N,
  createPaymentRequest_x509: { sizeBytes: sizePR, timingMs: createPR.stats },
  verifyPaymentRequest: { timingMs: verifyPR.stats },
  signBitcoinTx: { sizeBytes: sizeTx, timingMs: signTx.stats },
  createPaymentRequest_none: { sizeBytes: sizePRNone },
  bip21: { sizeBytes: sizeBip21, createTimingMs: stats(createBip21.times), walletParseTimingMs: stats(bip21WalletFlow.times) },
};
require('fs').writeFileSync(require('path').join(__dirname, 'results.json'), JSON.stringify(output, null, 2));
console.log('Đã lưu kết quả chi tiết vào bench/results.json');
