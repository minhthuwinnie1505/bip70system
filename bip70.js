/**
 * bip70.js
 * --------
 * Hiện thực các message chính của BIP70 (Payment Protocol):
 *   - Output
 *   - PaymentDetails
 *   - PaymentRequest
 *   - Payment
 *   - PaymentACK
 *
 * Theo đúng định nghĩa trong paymentrequest.proto của BIP70:
 * https://github.com/bitcoin/bips/blob/master/bip-0070.mediawiki
 *
 * Trong bản demo này, pki_type = "none" (không có chữ ký X.509),
 * đây là một giá trị HỢP LỆ theo đặc tả BIP70 (dùng khi merchant
 * không muốn/không cần xác thực bằng chứng chỉ số). Phần comment
 * trong file server.js sẽ giải thích thêm nếu muốn nâng cấp lên
 * pki_type = "x509+sha256".
 */

'use strict';

const pb = require('./protobuf-lite');

// ---------------- Output ----------------
// message Output {
//   optional uint64 amount = 1 [default = 0];
//   optional bytes script = 2;
// }
function encodeOutput({ amount, script }) {
  const parts = [];
  if (amount !== undefined) parts.push(pb.encodeVarintField(1, amount));
  if (script) parts.push(pb.encodeBytesField(2, script));
  return Buffer.concat(parts);
}

// ---------------- PaymentDetails ----------------
// message PaymentDetails {
//   optional string network = 1 [default = "main"];
//   repeated Output outputs = 2;
//   required uint64 time = 3;
//   optional uint64 expires = 4;
//   optional string memo = 5;
//   optional string payment_url = 6;
//   optional bytes merchant_data = 7;
// }
function encodePaymentDetails({ network, outputs, time, expires, memo, paymentUrl, merchantData }) {
  const parts = [];
  if (network) parts.push(pb.encodeBytesField(1, network));
  for (const out of outputs || []) {
    parts.push(pb.encodeBytesField(2, encodeOutput(out)));
  }
  parts.push(pb.encodeVarintField(3, time));
  if (expires !== undefined) parts.push(pb.encodeVarintField(4, expires));
  if (memo) parts.push(pb.encodeBytesField(5, memo));
  if (paymentUrl) parts.push(pb.encodeBytesField(6, paymentUrl));
  if (merchantData) parts.push(pb.encodeBytesField(7, merchantData));
  return Buffer.concat(parts);
}

function decodePaymentDetails(buf) {
  const f = pb.decodeMessage(buf);
  return {
    network: f[1] ? f[1][0].toString('utf8') : 'main',
    outputs: (f[2] || []).map((raw) => {
      const of = pb.decodeMessage(raw);
      return {
        amount: of[1] ? Number(of[1][0]) : 0,
        script: of[2] ? of[2][0] : null,
      };
    }),
    time: f[3] ? Number(f[3][0]) : null,
    expires: f[4] ? Number(f[4][0]) : null,
    memo: f[5] ? f[5][0].toString('utf8') : null,
    paymentUrl: f[6] ? f[6][0].toString('utf8') : null,
    merchantData: f[7] ? f[7][0] : null,
  };
}

// ---------------- PaymentRequest ----------------
// message PaymentRequest {
//   optional uint32 payment_details_version = 1 [default = 1];
//   optional string pki_type = 2 [default = "none"];
//   optional bytes pki_data = 3;
//   required bytes serialized_payment_details = 4;
//   optional bytes signature = 5;
// }
function encodePaymentRequest({ paymentDetailsVersion = 1, pkiType = 'none', pkiData, serializedPaymentDetails, signature }) {
  const parts = [];
  parts.push(pb.encodeVarintField(1, paymentDetailsVersion));
  parts.push(pb.encodeBytesField(2, pkiType));
  if (pkiData) parts.push(pb.encodeBytesField(3, pkiData));
  parts.push(pb.encodeBytesField(4, serializedPaymentDetails));
  if (signature) parts.push(pb.encodeBytesField(5, signature));
  return Buffer.concat(parts);
}

function decodePaymentRequest(buf) {
  const f = pb.decodeMessage(buf);
  return {
    paymentDetailsVersion: f[1] ? Number(f[1][0]) : 1,
    pkiType: f[2] ? f[2][0].toString('utf8') : 'none',
    pkiData: f[3] ? f[3][0] : null,
    serializedPaymentDetails: f[4][0],
    signature: f[5] ? f[5][0] : null,
  };
}

// ---------------- Payment ----------------
// message Payment {
//   optional bytes merchant_data = 1;
//   repeated bytes transactions = 2;
//   repeated Output refund_to = 3;
//   optional string memo = 4;
// }
function encodePayment({ merchantData, transactions, refundTo, memo }) {
  const parts = [];
  if (merchantData) parts.push(pb.encodeBytesField(1, merchantData));
  for (const tx of transactions || []) parts.push(pb.encodeBytesField(2, tx));
  for (const out of refundTo || []) parts.push(pb.encodeBytesField(3, encodeOutput(out)));
  if (memo) parts.push(pb.encodeBytesField(4, memo));
  return Buffer.concat(parts);
}

function decodePayment(buf) {
  const f = pb.decodeMessage(buf);
  return {
    merchantData: f[1] ? f[1][0] : null,
    transactions: f[2] || [],
    refundTo: (f[3] || []).map((raw) => {
      const of = pb.decodeMessage(raw);
      return { amount: of[1] ? Number(of[1][0]) : 0, script: of[2] ? of[2][0] : null };
    }),
    memo: f[4] ? f[4][0].toString('utf8') : null,
  };
}

// ---------------- PaymentACK ----------------
// message PaymentACK {
//   required Payment payment = 1;
//   optional string memo = 2;
// }
function encodePaymentACK({ payment, memo }) {
  const parts = [];
  parts.push(pb.encodeBytesField(1, encodePayment(payment)));
  if (memo) parts.push(pb.encodeBytesField(2, memo));
  return Buffer.concat(parts);
}

function decodePaymentACK(buf) {
  const f = pb.decodeMessage(buf);
  return {
    payment: decodePayment(f[1][0]),
    memo: f[2] ? f[2][0].toString('utf8') : null,
  };
}

module.exports = {
  encodeOutput,
  encodePaymentDetails,
  decodePaymentDetails,
  encodePaymentRequest,
  decodePaymentRequest,
  encodePayment,
  decodePayment,
  encodePaymentACK,
  decodePaymentACK,
};
