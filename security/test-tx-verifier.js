'use strict';

const crypto = require('crypto');
const secp = require('../crypto/secp256k1');
const txb = require('../crypto/tx-builder');
const b58 = require('../crypto/base58');

function assert(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}

function cloneBuffer(buf) {
  return Buffer.from(buf);
}

function verifySafely(rawTx) {
  try {
    const result = txb.verifyLegacyP2PKHTransaction(rawTx);

    return {
      ok: result.valid === true,
      reason: result.valid === true ? null : 'Verifier trả về valid=false'
    };
  } catch (e) {
    return {
      ok: false,
      reason: e.message
    };
  }
}

console.log('='.repeat(70));
console.log('SECURITY TEST — Bitcoin Transaction ECDSA Verifier');
console.log('='.repeat(70));

/*
 * 1. Tạo wallet key
 */
const privateKey = secp.generatePrivateKey();
const publicKey = secp.getPublicKey(privateKey, true);
const wallet = b58.pubkeyToAddress(publicKey, 0x6f);

console.log('\n[1] Wallet');
console.log(`    Address: ${wallet.address}`);

/*
 * 2. Tạo một UTXO mô phỏng
 */
const utxo = {
  txid: crypto.randomBytes(32).toString('hex'),
  vout: 0,
  value: 150000,
  scriptPubKey: txb.p2pkhScriptPubKey(wallet.hash160),
};

/*
 * 3. Tạo merchant address giả
 */
const merchantPrivateKey = secp.generatePrivateKey();
const merchantPublicKey = secp.getPublicKey(merchantPrivateKey, true);
const merchant = b58.pubkeyToAddress(merchantPublicKey, 0x6f);

const amountToPay = 42000;
const fee = 1000;
const change = utxo.value - amountToPay - fee;

/*
 * 4. Tạo transaction hợp lệ
 */
console.log('\n[2] Tạo transaction hợp lệ');

const tx = txb.buildAndSignTransaction({
  inputs: [
    {
      txid: utxo.txid,
      vout: utxo.vout,
      value: utxo.value,
      scriptPubKey: utxo.scriptPubKey,
      privateKey,
    },
  ],
  outputs: [
    {
      hash160: merchant.hash160,
      value: amountToPay,
    },
    {
      hash160: wallet.hash160,
      value: change,
    },
  ],
});

console.log(`    TXID: ${tx.txid}`);
console.log(`    Size: ${tx.sizeBytes} bytes`);

/*
 * 5. Test transaction hợp lệ
 */
console.log('\n[3] Test #1 — Transaction hợp lệ');

const validResult = verifySafely(tx.rawTx);

assert(
  validResult.ok === true,
  `Transaction hợp lệ nhưng verifier từ chối: ${validResult.reason}`
);

console.log('    ✓ PASS — Transaction hợp lệ được chấp nhận');

/*
 * 6. Test transaction bị thay đổi
 *
 * Thay đổi một byte trong output.
 * Chữ ký cũ sẽ không còn khớp với transaction mới.
 */
console.log('\n[4] Test #2 — Transaction bị thay đổi sau khi ký');

const tamperedTx = cloneBuffer(tx.rawTx);

const tamperedIndex = tamperedTx.length - 20;
tamperedTx[tamperedIndex] ^= 0x01;

const tamperedResult = verifySafely(tamperedTx);

assert(
  tamperedResult.ok === false,
  'Transaction bị sửa nhưng verifier vẫn chấp nhận!'
);

console.log('    ✓ PASS — Transaction bị sửa bị từ chối');
console.log(`    Reason: ${tamperedResult.reason}`);

/*
 * 7. Test signature bị thay đổi
 */
console.log('\n[5] Test #3 — Signature bị thay đổi');

const badSignatureTx = cloneBuffer(tx.rawTx);

/*
 * Tìm DER signature:
 *   0x30 ...
 */
let signatureIndex = -1;

for (let i = 0; i < badSignatureTx.length - 2; i++) {
  if (
    badSignatureTx[i] === 0x30 &&
    badSignatureTx[i + 1] >= 0x40
  ) {
    signatureIndex = i;
    break;
  }
}

assert(
  signatureIndex !== -1,
  'Không tìm thấy DER signature trong transaction'
);

badSignatureTx[signatureIndex + 5] ^= 0x01;

const badSignatureResult =
  verifySafely(badSignatureTx);

assert(
  badSignatureResult.ok === false,
  'Signature bị sửa nhưng verifier vẫn chấp nhận!'
);

console.log('    ✓ PASS — Signature bị sửa bị từ chối');
console.log(`    Reason: ${badSignatureResult.reason}`);

/*
 * 8. Tổng kết
 */
console.log('\n' + '='.repeat(70));
console.log('KẾT QUẢ SECURITY TEST');
console.log('='.repeat(70));

console.log('✓ Transaction hợp lệ       → ACCEPT');
console.log('✓ Transaction bị sửa       → REJECT');
console.log('✓ Signature bị sửa         → REJECT');

console.log('\nTất cả security test đã PASS.');
console.log('='.repeat(70));