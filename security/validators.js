/**
 * validators.js
 * -------------
 * Các hàm kiểm tra bảo mật mà merchant backend và wallet phải thực hiện
 * trong luồng BIP70. Đây là những điểm mà nếu bỏ qua, hệ thống sẽ dễ bị
 * tấn công (giả mạo PaymentRequest, replay, sửa amount/address giữa đường).
 */

'use strict';

/**
 * Kiểm tra PaymentRequest chưa hết hạn tại thời điểm ví xử lý.
 * (Wallet PHẢI tự kiểm tra field expires — không chỉ dựa vào server.)
 */
function checkNotExpired(
  paymentDetails,
  nowSec = Math.floor(Date.now() / 1000)
) {
  if (!paymentDetails.expires) {
    return { ok: true };
  }

  if (nowSec > paymentDetails.expires) {
    return {
      ok: false,
      reason:
        `PaymentRequest đã hết hạn lúc ` +
        `${new Date(paymentDetails.expires * 1000).toISOString()}`
    };
  }

  return { ok: true };
}

/**
 * Chống replay:
 *
 * merchant_data chứa:
 *   - orderId
 *   - nonce
 *
 * Merchant sẽ kiểm tra cả orderId và nonce với invoice trong database.
 * Nếu attacker cố gửi lại Payment cũ hoặc thay đổi merchant_data,
 * request sẽ bị từ chối.
 *
 * Hàm này chỉ kiểm tra cấu trúc và định dạng dữ liệu.
 * Việc invoice đã được thanh toán hay chưa nằm ở database.
 */
function checkNonceFormat(merchantDataBuf) {
  try {
    const parsed = JSON.parse(
      merchantDataBuf.toString('utf8')
    );

    if (
      !parsed.orderId ||
      typeof parsed.orderId !== 'string'
    ) {
      return {
        ok: false,
        reason: 'merchant_data thiếu orderId'
      };
    }

    return {
      ok: true,
      orderId: parsed.orderId,
      nonce: parsed.nonce || null
    };
  } catch (e) {
    return {
      ok: false,
      reason:
        'merchant_data không parse được (có thể bị giả mạo)'
    };
  }
}

/**
 * Kiểm tra output trong Payment transaction có khớp chính xác
 * với số tiền và địa chỉ merchant đã cam kết trong invoice hay không.
 *
 * expectedSatoshis:
 *   Số satoshi merchant yêu cầu.
 *
 * expectedHash160Hex:
 *   HASH160 của địa chỉ merchant.
 *
 * actualOutputs:
 *   Danh sách output thực tế của transaction.
 *
 * QUAN TRỌNG:
 * Không kiểm tra tổng tất cả output == expectedSatoshis,
 * vì transaction Bitcoin có thể chứa output "change" trả lại cho wallet.
 *
 * Thay vào đó, phải tìm chính xác 1 output:
 *   value     == expectedSatoshis
 *   hash160   == merchantHash160
 */
function checkAmountAndAddressMatch(
  expectedSatoshis,
  expectedHash160Hex,
  actualOutputs
) {
  if (
    !Number.isSafeInteger(Number(expectedSatoshis)) ||
    Number(expectedSatoshis) < 0
  ) {
    return {
      ok: false,
      reason: 'expectedSatoshis không hợp lệ'
    };
  }

  const expected = Buffer.isBuffer(expectedHash160Hex)
    ? expectedHash160Hex.toString('hex').toLowerCase()
    : String(expectedHash160Hex).toLowerCase();

  const matches = actualOutputs.filter((o) =>
    Number(o.value ?? o.amount) ===
      Number(expectedSatoshis) &&
    Buffer.isBuffer(o.hash160) &&
    o.hash160.toString('hex').toLowerCase() === expected
  );

  if (matches.length !== 1) {
    return {
      ok: false,
      reason:
        `Không tìm thấy đúng 1 output merchant có ` +
        `${expectedSatoshis} sat tới ${expected} ` +
        `(tìm thấy ${matches.length})`
    };
  }

  return { ok: true };
}

/**
 * Kiểm tra chữ ký X.509 + chain.
 *
 * Wallet gọi hàm này để xác thực PaymentRequest nhận được
 * từ merchant.
 *
 * Các bước:
 *   1. Kiểm tra pki_type.
 *   2. Decode certificate chain.
 *   3. Verify certificate chain.
 *   4. Tái tạo PaymentRequest với signature rỗng.
 *   5. Verify chữ ký RSA trên PaymentRequest.
 */
function verifyPaymentRequestAuthenticity(
  pr,
  x509signer,
  bip70
) {
  /**
   * PaymentRequest không ký.
   *
   * BIP70 vẫn cho phép pki_type=none,
   * nhưng wallet không thể xác minh danh tính merchant.
   */
  if (pr.pkiType === 'none') {
    return {
      ok: true,
      authenticated: false,
      warning:
        'PaymentRequest KHÔNG được ký (pki_type=none) — ' +
        'không thể xác minh danh tính merchant. ' +
        'Cẩn trọng trước khi thanh toán.'
    };
  }

  /**
   * Demo hiện tại chỉ hỗ trợ X.509 + SHA-256.
   */
  if (pr.pkiType !== 'x509+sha256') {
    return {
      ok: false,
      authenticated: false,
      reason:
        `pki_type không được hỗ trợ: ${pr.pkiType}`
    };
  }

  /**
   * Decode certificate chain từ pki_data.
   */
  const certList =
    x509signer.decodePkiData(pr.pkiData);

  /**
   * Xác minh certificate chain.
   */
  const chainResult =
    x509signer.verifyCertificateChain(certList);

  if (!chainResult.valid) {
    return {
      ok: false,
      authenticated: false,
      reason:
        'Chuỗi chứng chỉ không hợp lệ: ' +
        chainResult.reason
    };
  }

  /**
   * Tái tạo chính xác byte sequence được merchant ký:
   *
   * PaymentRequest giống bản gốc nhưng field signature
   * được thay bằng Buffer.alloc(0).
   */
  const unsignedPRBytes =
    bip70.encodePaymentRequest({
      paymentDetailsVersion:
        pr.paymentDetailsVersion,

      pkiType:
        pr.pkiType,

      pkiData:
        pr.pkiData,

      serializedPaymentDetails:
        pr.serializedPaymentDetails,

      signature:
        Buffer.alloc(0),
    });

  /**
   * Verify chữ ký RSA.
   */
  const sigOk =
    x509signer.verifyPaymentRequestSignature(
      unsignedPRBytes,
      pr.signature,
      certList[0]
    );

  if (!sigOk) {
    return {
      ok: false,
      authenticated: false,
      reason:
        'Chữ ký RSA không hợp lệ — ' +
        'PaymentRequest có thể đã bị giả mạo/sửa đổi'
    };
  }

  /**
   * PaymentRequest hợp lệ và merchant đã được xác thực.
   */
  return {
    ok: true,
    authenticated: true,
    merchantSubject: chainResult.subject,
    caSubject: chainResult.caSubject
  };
}

module.exports = {
  checkNotExpired,
  checkNonceFormat,
  checkAmountAndAddressMatch,
  verifyPaymentRequestAuthenticity,
};