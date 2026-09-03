/**
 * wallet/wallet-cli.js
 * --------------------
 * Mô phỏng một ví Bitcoin THẬT xử lý luồng BIP70 — khác với bản demo ban
 * đầu (chỉ hiển thị số liệu đã giải mã) ở chỗ: ví này thực sự
 *   1. Tải PaymentRequest nhị phân qua HTTPS.
 *   2. Xác minh chữ ký X.509 + chuỗi chứng chỉ (không tin mù quáng).
 *   3. Kiểm tra PaymentRequest chưa hết hạn.
 *   4. Dựng một transaction Bitcoin THẬT (đúng định dạng nhị phân), ký bằng
 *      ECDSA secp256k1 tự cài đặt, tính txid thật bằng double-SHA256.
 *   5. Gửi message Payment (chứa rawTx thật) lên merchant, nhận PaymentACK.
 *
 * GIỚI HẠN: vì không có internet để tra cứu UTXO thật trên testnet, ví này
 * dùng một UTXO MÔ PHỎNG (coinbase-like, không tồn tại trên blockchain thật)
 * làm đầu vào. Toàn bộ phần dựng+ký+serialize transaction là thật; chỉ có
 * đầu vào (UTXO) là giả lập. Nếu chạy ở máy có internet, chỉ cần thay hàm
 * `fetchUtxo()` bằng một lệnh gọi API thật (vd: mempool.space/testnet/api)
 * là toàn bộ pipeline sẽ tạo ra transaction có thể broadcast thành công.
 */

'use strict';

const https = require('https');
const bip70 = require('../bip70');
const x509signer = require('../crypto/x509-signer');
const secp = require('../crypto/secp256k1');
const b58 = require('../crypto/base58');
const txb = require('../crypto/tx-builder');
const validators = require('../security/validators');
const crypto = require('crypto');
const { performance } = require('perf_hooks');

function httpsGet(url) {
  return new Promise((resolve, reject) => {
    https.get(url, { rejectUnauthorized: false }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, body: Buffer.concat(chunks) }));
    }).on('error', reject);
  });
}
function httpsPost(url, body, contentType) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const req = https.request(u, {
      method: 'POST', rejectUnauthorized: false,
      headers: { 'Content-Type': contentType, 'Content-Length': body.length },
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, body: Buffer.concat(chunks) }));
    });
    req.on('error', reject);
    req.write(body);
    req.end();
  });
}

/**
 * Mô phỏng tra UTXO khả dụng của ví (thay bằng gọi API block explorer thật
 * nếu có internet, ví dụ GET https://mempool.space/testnet/api/address/<addr>/utxo)
 */
function fetchSimulatedUtxo(walletAddress, walletHash160) {
  return {
    txid: crypto.randomBytes(32).toString('hex'), // KHÔNG có thật trên blockchain
    vout: 0,
    value: 150000, // 0.0015 BTC giả lập đang "sở hữu"
    scriptPubKey: txb.p2pkhScriptPubKey(walletHash160),
  };
}

async function payInvoice({ merchantBaseUrl, invoiceId, walletPrivateKey }) {
  const walletPubkey = secp.getPublicKey(walletPrivateKey, true);
  const walletAddr = b58.pubkeyToAddress(walletPubkey, 0x6f);
  console.log(`[wallet] Địa chỉ ví: ${walletAddr.address}`);

  // ---- Bước 1: tải PaymentRequest ----
  const t0 = performance.now();
  const prResp = await httpsGet(`${merchantBaseUrl}/api/payment-request/${invoiceId}`);
  if (prResp.status !== 200) throw new Error(`Không lấy được PaymentRequest: HTTP ${prResp.status}`);
  const t1 = performance.now();
  const pr = bip70.decodePaymentRequest(prResp.body);
  const details = bip70.decodePaymentDetails(pr.serializedPaymentDetails);
  console.log(`[wallet] Đã tải PaymentRequest (${prResp.body.length} bytes, ${(t1 - t0).toFixed(1)}ms)`);
  console.log(`[wallet] Merchant memo: "${details.memo}", số tiền: ${details.outputs[0].amount} sat`);

  // ---- Bước 2: xác minh X.509 ----
  const authResult = validators.verifyPaymentRequestAuthenticity(pr, x509signer, bip70);
  if (authResult.authenticated) {
    console.log(`[wallet] ✓ Đã XÁC THỰC merchant: ${authResult.merchantSubject.split('\n').find(l=>l.startsWith('O='))}`);
  } else if (authResult.ok) {
    console.log(`[wallet] ⚠ CẢNH BÁO: ${authResult.warning}`);
  } else {
    throw new Error(`Từ chối thanh toán — xác thực thất bại: ${authResult.reason}`);
  }

  // ---- Bước 3: kiểm tra hết hạn ----
  const expiryCheck = validators.checkNotExpired(details);
  if (!expiryCheck.ok) throw new Error(expiryCheck.reason);
  console.log(`[wallet] ✓ PaymentRequest còn hiệu lực (còn ${details.expires - Math.floor(Date.now()/1000)}s)`);

  // ---- Bước 4: dựng + ký transaction Bitcoin THẬT ----
  const utxo = fetchSimulatedUtxo(walletAddr.address, walletAddr.hash160);
  const amountToPay = details.outputs[0].amount;
  const fee = 1000; // satoshi, phí giả định
  const change = utxo.value - amountToPay - fee;
  if (change < 0) throw new Error('UTXO không đủ số dư (mô phỏng)');

  // Địa chỉ merchant lấy từ script trong PaymentDetails (P2PKH: byte 3-22 là hash160)
  const merchantHash160 = details.outputs[0].script.slice(3, 23);

  const t2 = performance.now();
  const { rawTx, rawTxHex, txid, sizeBytes } = txb.buildAndSignTransaction({
    inputs: [{ txid: utxo.txid, vout: utxo.vout, value: utxo.value, scriptPubKey: utxo.scriptPubKey, privateKey: walletPrivateKey }],
    outputs: [
      { hash160: merchantHash160, value: amountToPay },
      { hash160: walletAddr.hash160, value: change },
    ],
  });
  const t3 = performance.now();
  console.log(`[wallet] ✓ Đã ký transaction Bitcoin thật: txid=${txid}`);
  console.log(`[wallet]   size=${sizeBytes} bytes, thời gian ký=${(t3 - t2).toFixed(1)}ms`);
  console.log(`[wallet]   raw tx hex (có thể broadcast nếu UTXO có thật): ${rawTxHex.slice(0, 60)}...`);

  // ---- Bước 5: gửi Payment ----
  const paymentBuf = bip70.encodePayment({
    merchantData: details.merchantData,
    transactions: [rawTx],
    memo: 'Thanh toán từ ví CLI demo',
  });
  const t4 = performance.now();
  const payResp = await httpsPost(details.paymentUrl, paymentBuf, 'application/bitcoin-payment');
  const t5 = performance.now();
  if (payResp.status !== 200) throw new Error(`Merchant từ chối Payment: HTTP ${payResp.status} - ${payResp.body.toString()}`);
  const ack = bip70.decodePaymentACK(payResp.body);
  console.log(`[wallet] ✓ Nhận PaymentACK (${(t5 - t4).toFixed(1)}ms): "${ack.memo}"`);

  return {
    txid, rawTxHex, walletAddress: walletAddr.address,
    timings: { fetchPR: t1 - t0, signTx: t3 - t2, sendPayment: t5 - t4, total: t5 - t0 },
  };
}

module.exports = { payInvoice, fetchSimulatedUtxo };

// ---- Chạy trực tiếp: node wallet/wallet-cli.js <merchantBaseUrl> <invoiceId> ----
if (require.main === module) {
  const merchantBaseUrl = process.argv[2];
  const invoiceId = process.argv[3];
  if (!merchantBaseUrl || !invoiceId) {
    console.error('Cách dùng: node wallet/wallet-cli.js <merchantBaseUrl> <invoiceId>');
    process.exit(1);
  }
  const walletPrivateKey = secp.generatePrivateKey();
  payInvoice({ merchantBaseUrl, invoiceId, walletPrivateKey })
    .then((r) => { console.log('\n=== HOÀN TẤT ===\n' + JSON.stringify(r, null, 2)); })
    .catch((e) => { console.error('LỖI:', e.message); process.exit(1); });
}
