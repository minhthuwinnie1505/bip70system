/**
 * x509-signer.js
 * --------------
 * Ký và xác minh PaymentRequest theo đúng pki_type = "x509+sha256" của BIP70:
 *   - pki_data   = chuỗi chứng chỉ X.509 (DER), gồm cert merchant + cert CA
 *                  trung gian/gốc, đóng gói theo message X509Certificates
 *                  của BIP70 (repeated bytes certificate).
 *   - signature  = chữ ký RSA-SHA256 trên toàn bộ PaymentRequest (với field
 *                  signature tạm để rỗng khi tính chữ ký), ký bằng private
 *                  key tương ứng với chứng chỉ merchant (cert lá).
 *
 * Việc xác minh phía ví gồm 2 bước, đúng như một trình duyệt xác thực HTTPS:
 *   1. Xác minh chữ ký RSA trên PaymentRequest bằng public key rút ra từ
 *      chứng chỉ merchant (chứng minh PaymentRequest không bị sửa đổi).
 *   2. Xác minh chuỗi chứng chỉ (merchant cert được CA ký hợp lệ, còn hạn)
 *      bằng public key của CA — chứng minh merchant cert đáng tin.
 *
 * Chứng chỉ dùng ở đây do openssl sinh cục bộ (không cần internet) — xem
 * thư mục certs/ và script certs/generate.sh.
 */

'use strict';

const fs = require('fs');
const crypto = require('crypto');
const path = require('path');

const CERT_DIR = path.join(__dirname, '..', 'certs');

function pemToDer(pem) {
  const b64 = pem.toString('utf8')
    .replace(/-----BEGIN CERTIFICATE-----/, '')
    .replace(/-----END CERTIFICATE-----/, '')
    .replace(/\s+/g, '');
  return Buffer.from(b64, 'base64');
}

function loadMerchantIdentity() {
  const merchantKeyPem = fs.readFileSync(path.join(CERT_DIR, 'merchant_key.pem'));
  const merchantCertPem = fs.readFileSync(path.join(CERT_DIR, 'merchant_cert.pem'));
  const caCertPem = fs.readFileSync(path.join(CERT_DIR, 'ca_cert.pem'));
  return {
    privateKeyPem: merchantKeyPem,
    merchantCertDer: pemToDer(merchantCertPem),
    caCertDer: pemToDer(caCertPem),
    merchantCertPem,
    caCertPem,
  };
}

// ---- Đóng gói pki_data theo message X509Certificates của BIP70 ----
// message X509Certificates { repeated bytes certificate = 1; }
function encodeVarint(num) {
  const bytes = [];
  let n = BigInt(num);
  while (n > 0x7fn) { bytes.push(Number((n & 0x7fn) | 0x80n)); n >>= 7n; }
  bytes.push(Number(n));
  return Buffer.from(bytes);
}
function encodeCertField(certDer) {
  const tag = Buffer.from([(1 << 3) | 2]); // field 1, wiretype 2
  return Buffer.concat([tag, encodeVarint(certDer.length), certDer]);
}
function encodePkiData(certDerList) {
  return Buffer.concat(certDerList.map(encodeCertField));
}

// ---- Giải mã ngược để lấy danh sách certDer từ pki_data ----
function decodePkiData(buf) {
  const certs = [];
  let offset = 0;
  while (offset < buf.length) {
    // đọc tag (luôn là 0x0A = field1/wiretype2 cho message này)
    offset += 1;
    let shift = 0n, len = 0n, b;
    do { b = buf[offset]; offset += 1; len |= BigInt(b & 0x7f) << shift; shift += 7n; } while (b & 0x80);
    const l = Number(len);
    certs.push(buf.slice(offset, offset + l));
    offset += l;
  }
  return certs;
}

/**
 * Ký một PaymentRequest chưa có signature: nhận vào hàm build lại toàn bộ
 * PaymentRequest với signature = "" để tính chữ ký, theo đúng quy định BIP70
 * (chữ ký được tính trên PaymentRequest mà field signature là rỗng).
 */
function signPaymentRequestBytes(paymentRequestBytesWithEmptySignature, privateKeyPem) {
  const signature = crypto.sign('sha256', paymentRequestBytesWithEmptySignature, {
    key: privateKeyPem,
  });
  return signature;
}

function verifyPaymentRequestSignature(paymentRequestBytesWithEmptySignature, signature, certDerLeaf) {
  const cert = new crypto.X509Certificate(certDerLeaf);
  const publicKey = cert.publicKey;
  return crypto.verify('sha256', paymentRequestBytesWithEmptySignature, publicKey, signature);
}

/**
 * Xác minh chuỗi chứng chỉ: cert lá (merchant) phải được ký hợp lệ bởi cert
 * kế tiếp trong chuỗi (ở đây là CA gốc trực tiếp, demo 2 tầng), và còn hạn.
 * Trả về { valid, reason, subject, issuer }.
 */
function verifyCertificateChain(certDerList) {
  if (certDerList.length < 2) {
    return { valid: false, reason: 'Chuỗi chứng chỉ cần ít nhất 2 phần tử (merchant + CA)' };
  }
  const leaf = new crypto.X509Certificate(certDerList[0]);
  const ca = new crypto.X509Certificate(certDerList[1]);

  const now = new Date();
  const validFrom = new Date(leaf.validFrom);
  const validTo = new Date(leaf.validTo);
  if (now < validFrom || now > validTo) {
    return { valid: false, reason: `Chứng chỉ merchant hết hạn hoặc chưa hiệu lực (${leaf.validFrom} - ${leaf.validTo})` };
  }

  const chainOk = leaf.checkIssued ? leaf.checkIssued(ca) : true; // Node >=15.6 hỗ trợ checkIssued
  const sigOk = leaf.verify ? leaf.verify(ca.publicKey) : true;

  if (!sigOk) {
    return { valid: false, reason: 'Chữ ký của CA trên chứng chỉ merchant không hợp lệ' };
  }

  return {
    valid: true,
    subject: leaf.subject,
    issuer: leaf.issuer,
    caSubject: ca.subject,
    validFrom: leaf.validFrom,
    validTo: leaf.validTo,
  };
}

module.exports = {
  loadMerchantIdentity,
  encodePkiData,
  decodePkiData,
  signPaymentRequestBytes,
  verifyPaymentRequestSignature,
  verifyCertificateChain,
  pemToDer,
};
