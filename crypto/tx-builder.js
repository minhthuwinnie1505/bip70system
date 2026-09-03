/**
 * tx-builder.js
 * -------------
 * Dựng, ký và serialize giao dịch Bitcoin định dạng legacy (P2PKH), đúng
 * chuẩn nhị phân mà một node Bitcoin thật sẽ chấp nhận và verify được.
 *
 * Không dùng thư viện ngoài (bitcoinjs-lib...) — tự cài đặt:
 *  - Serialize tx theo định dạng Bitcoin (version, vin, vout, locktime)
 *  - Thuật toán sighash legacy (SIGHASH_ALL)
 *  - Ký bằng secp256k1.js
 *  - Build scriptSig (DER signature + sighash type + public key)
 *  - Tính txid = double-SHA256(tx), đảo byte-order hiển thị
 *
 * LƯU Ý:
 * UTXO trong demo là UTXO MÔ PHỎNG, không tồn tại trên blockchain thật.
 * Tuy nhiên transaction format, sighash và ECDSA signing/verification
 * đều được thực hiện theo cơ chế Bitcoin legacy P2PKH.
 */

'use strict';

const crypto = require('crypto');
const secp = require('./secp256k1');
const { hash160, sha256 } = require('./base58');

function sha256d(buf) {
  return sha256(sha256(buf));
}

// ============================================================
// VARINT
// ============================================================

function encodeVarInt(n) {
  if (!Number.isInteger(n) || n < 0) {
    throw new Error('VarInt phải là số nguyên không âm');
  }

  if (n < 0xfd) {
    return Buffer.from([n]);
  }

  if (n <= 0xffff) {
    const b = Buffer.alloc(3);
    b[0] = 0xfd;
    b.writeUInt16LE(n, 1);
    return b;
  }

  if (n <= 0xffffffff) {
    const b = Buffer.alloc(5);
    b[0] = 0xfe;
    b.writeUInt32LE(n, 1);
    return b;
  }

  const b = Buffer.alloc(9);
  b[0] = 0xff;
  b.writeBigUInt64LE(BigInt(n), 1);
  return b;
}

function readVarInt(buf, offset) {
  if (offset >= buf.length) {
    throw new Error('VarInt vượt quá kích thước transaction');
  }

  const first = buf[offset];

  if (first < 0xfd) {
    return {
      value: first,
      nextOffset: offset + 1
    };
  }

  if (first === 0xfd) {
    if (offset + 3 > buf.length) {
      throw new Error('VarInt uint16 bị thiếu dữ liệu');
    }

    return {
      value: buf.readUInt16LE(offset + 1),
      nextOffset: offset + 3
    };
  }

  if (first === 0xfe) {
    if (offset + 5 > buf.length) {
      throw new Error('VarInt uint32 bị thiếu dữ liệu');
    }

    return {
      value: buf.readUInt32LE(offset + 1),
      nextOffset: offset + 5
    };
  }

  if (offset + 9 > buf.length) {
    throw new Error('VarInt uint64 bị thiếu dữ liệu');
  }

  const value = buf.readBigUInt64LE(offset + 1);

  if (value > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new Error('VarInt quá lớn');
  }

  return {
    value: Number(value),
    nextOffset: offset + 9
  };
}

// ============================================================
// SCRIPT
// ============================================================

function pushData(buf) {
  if (buf.length < 0x4c) {
    return Buffer.concat([
      Buffer.from([buf.length]),
      buf
    ]);
  }

  throw new Error(
    'pushData: dữ liệu quá lớn cho phiên bản demo này'
  );
}

function p2pkhScriptPubKey(hash160Buf) {
  if (!Buffer.isBuffer(hash160Buf) || hash160Buf.length !== 20) {
    throw new Error('P2PKH hash160 phải có đúng 20 bytes');
  }

  return Buffer.concat([
    Buffer.from([0x76, 0xa9, 0x14]),
    hash160Buf,
    Buffer.from([0x88, 0xac])
  ]);
}

function isP2PKHScriptPubKey(script) {
  return (
    Buffer.isBuffer(script) &&
    script.length === 25 &&
    script[0] === 0x76 &&
    script[1] === 0xa9 &&
    script[2] === 0x14 &&
    script[23] === 0x88 &&
    script[24] === 0xac
  );
}

// ============================================================
// TRANSACTION SERIALIZATION
// ============================================================

function serializeTx(
  {
    version = 1,
    inputs,
    outputs,
    locktime = 0
  },
  { scriptSigs } = {}
) {
  const parts = [];

  const v = Buffer.alloc(4);
  v.writeInt32LE(version, 0);
  parts.push(v);

  parts.push(
    encodeVarInt(inputs.length)
  );

  inputs.forEach((input, i) => {
    if (
      typeof input.txid !== 'string' ||
      !/^[0-9a-fA-F]{64}$/.test(input.txid)
    ) {
      throw new Error(
        `Input #${i}: txid phải là 64 hex characters`
      );
    }

    const txidLE =
      Buffer.from(input.txid, 'hex').reverse();

    parts.push(txidLE);

    const voutBuf = Buffer.alloc(4);

    voutBuf.writeUInt32LE(
      input.vout,
      0
    );

    parts.push(voutBuf);

    const script =
      scriptSigs
        ? scriptSigs[i]
        : Buffer.alloc(0);

    parts.push(
      encodeVarInt(script.length)
    );

    parts.push(script);

    const seq = Buffer.alloc(4);

    seq.writeUInt32LE(
      input.sequence ?? 0xfffffffd,
      0
    );

    parts.push(seq);
  });

  parts.push(
    encodeVarInt(outputs.length)
  );

  outputs.forEach((out, i) => {
    if (
      !Number.isSafeInteger(out.value) ||
      out.value < 0
    ) {
      throw new Error(
        `Output #${i}: value không hợp lệ`
      );
    }

    if (
      !Buffer.isBuffer(out.hash160) ||
      out.hash160.length !== 20
    ) {
      throw new Error(
        `Output #${i}: hash160 phải có 20 bytes`
      );
    }

    const val = Buffer.alloc(8);

    val.writeBigUInt64LE(
      BigInt(out.value),
      0
    );

    parts.push(val);

    const script =
      p2pkhScriptPubKey(out.hash160);

    parts.push(
      encodeVarInt(script.length)
    );

    parts.push(script);
  });

  const lt = Buffer.alloc(4);

  lt.writeUInt32LE(
    locktime,
    0
  );

  parts.push(lt);

  return Buffer.concat(parts);
}

// ============================================================
// SIGHASH
// ============================================================

const SIGHASH_ALL = 0x01;

function computeSighash(
  txSkeleton,
  inputIndex,
  prevScriptPubKey,
  sighashType = SIGHASH_ALL
) {
  const scriptSigs =
    txSkeleton.inputs.map((_, i) =>
      i === inputIndex
        ? prevScriptPubKey
        : Buffer.alloc(0)
    );

  const preimage =
    serializeTx(
      txSkeleton,
      { scriptSigs }
    );

  const sighashTypeBuf =
    Buffer.alloc(4);

  sighashTypeBuf.writeUInt32LE(
    sighashType,
    0
  );

  return sha256d(
    Buffer.concat([
      preimage,
      sighashTypeBuf
    ])
  );
}

// ============================================================
// BUILD + SIGN
// ============================================================

function buildAndSignTransaction({
  inputs,
  outputs,
  locktime = 0,
  version = 1
}) {
  const skeleton = {
    version,
    inputs,
    outputs,
    locktime
  };

  const scriptSigs =
    inputs.map((input, i) => {
      const sighash =
        computeSighash(
          skeleton,
          i,
          input.scriptPubKey
        );

      const sig =
        secp.signHash(
          sighash,
          input.privateKey
        );

      const derSig =
        secp.derEncodeSignature(sig);

      const sigWithType =
        Buffer.concat([
          derSig,
          Buffer.from([SIGHASH_ALL])
        ]);

      const pubkey =
        secp.getPublicKey(
          input.privateKey,
          true
        );

      return Buffer.concat([
        pushData(sigWithType),
        pushData(pubkey)
      ]);
    });

  const rawTx =
    serializeTx(
      skeleton,
      { scriptSigs }
    );

  const txid =
    sha256d(rawTx)
      .reverse()
      .toString('hex');

  return {
    rawTx,
    rawTxHex: rawTx.toString('hex'),
    txid,
    sizeBytes: rawTx.length
  };
}

// ============================================================
// PARSE LEGACY TRANSACTION
// ============================================================

function parseLegacyTransaction(rawTx) {
  const buf =
    Buffer.isBuffer(rawTx)
      ? rawTx
      : Buffer.from(rawTx, 'hex');

  let offset = 0;

  if (buf.length < 10) {
    throw new Error(
      'Transaction quá ngắn'
    );
  }

  const version =
    buf.readInt32LE(offset);

  offset += 4;

  // Không hỗ trợ SegWit trong verifier demo.
  if (
    buf[offset] === 0x00 &&
    buf[offset + 1] === 0x01
  ) {
    throw new Error(
      'Transaction SegWit không được hỗ trợ bởi verifier demo'
    );
  }

  const inputCountResult =
    readVarInt(
      buf,
      offset
    );

  const inputCount =
    inputCountResult.value;

  offset =
    inputCountResult.nextOffset;

  if (inputCount === 0) {
    throw new Error(
      'Transaction không có input'
    );
  }

  const inputs = [];

  for (
    let i = 0;
    i < inputCount;
    i++
  ) {
    if (
      offset + 36 >
      buf.length
    ) {
      throw new Error(
        `Input #${i} bị thiếu outpoint`
      );
    }

    const prevTxid =
      buf.subarray(
        offset,
        offset + 32
      );

    offset += 32;

    const prevIndex =
      buf.readUInt32LE(offset);

    offset += 4;

    const scriptLenResult =
      readVarInt(
        buf,
        offset
      );

    const scriptLen =
      scriptLenResult.value;

    offset =
      scriptLenResult.nextOffset;

    if (
      offset +
        scriptLen +
        4 >
      buf.length
    ) {
      throw new Error(
        `Input #${i} có scriptSig không hợp lệ`
      );
    }

    const scriptSig =
      buf.subarray(
        offset,
        offset + scriptLen
      );

    offset += scriptLen;

    const sequence =
      buf.readUInt32LE(offset);

    offset += 4;

    inputs.push({
      prevTxid,
      prevIndex,
      scriptSig,
      sequence
    });
  }

  const outputCountResult =
    readVarInt(
      buf,
      offset
    );

  const outputCount =
    outputCountResult.value;

  offset =
    outputCountResult.nextOffset;

  if (outputCount === 0) {
    throw new Error(
      'Transaction không có output'
    );
  }

  const outputs = [];

  for (
    let i = 0;
    i < outputCount;
    i++
  ) {
    if (
      offset + 8 >
      buf.length
    ) {
      throw new Error(
        `Output #${i} thiếu value`
      );
    }

    const valueBigInt =
      buf.readBigUInt64LE(offset);

    offset += 8;

    if (
      valueBigInt >
      BigInt(Number.MAX_SAFE_INTEGER)
    ) {
      throw new Error(
        `Output #${i} có value quá lớn`
      );
    }

    const value =
      Number(valueBigInt);

    const scriptLenResult =
      readVarInt(
        buf,
        offset
      );

    const scriptLen =
      scriptLenResult.value;

    offset =
      scriptLenResult.nextOffset;

    if (
      offset + scriptLen >
      buf.length
    ) {
      throw new Error(
        `Output #${i} thiếu scriptPubKey`
      );
    }

    const scriptPubKey =
      buf.subarray(
        offset,
        offset + scriptLen
      );

    offset += scriptLen;

    outputs.push({
      value,
      scriptPubKey
    });
  }

  if (
    offset + 4 >
    buf.length
  ) {
    throw new Error(
      'Transaction thiếu locktime'
    );
  }

  const locktime =
    buf.readUInt32LE(offset);

  offset += 4;

  if (
    offset !== buf.length
  ) {
    throw new Error(
      'Transaction chứa dữ liệu thừa hoặc không hợp lệ'
    );
  }

  return {
    version,
    inputs,
    outputs,
    locktime
  };
}

// ============================================================
// DER SIGNATURE PARSER
// ============================================================

function parseDerSignature(der) {
  if (!Buffer.isBuffer(der)) {
    throw new Error(
      'DER signature phải là Buffer'
    );
  }

  if (der.length < 8) {
    throw new Error(
      'DER signature quá ngắn'
    );
  }

  if (der[0] !== 0x30) {
    throw new Error(
      'DER signature thiếu SEQUENCE'
    );
  }

  const totalLen =
    der[1];

  if (
    totalLen + 2 !==
    der.length
  ) {
    throw new Error(
      'DER signature có độ dài không hợp lệ'
    );
  }

  let offset = 2;

  if (
    offset >= der.length ||
    der[offset] !== 0x02
  ) {
    throw new Error(
      'DER signature thiếu INTEGER r'
    );
  }

  const rLen =
    der[offset + 1];

  offset += 2;

  if (
    rLen === 0 ||
    offset + rLen >
      der.length
  ) {
    throw new Error(
      'DER r không hợp lệ'
    );
  }

  const rBytes =
    der.subarray(
      offset,
      offset + rLen
    );

  offset += rLen;

  if (
    offset >= der.length ||
    der[offset] !== 0x02
  ) {
    throw new Error(
      'DER signature thiếu INTEGER s'
    );
  }

  const sLen =
    der[offset + 1];

  offset += 2;

  if (
    sLen === 0 ||
    offset + sLen !==
      der.length
  ) {
    throw new Error(
      'DER s không hợp lệ'
    );
  }

  const sBytes =
    der.subarray(
      offset,
      offset + sLen
    );

  const r =
    BigInt(
      '0x' +
      rBytes.toString('hex')
    );

  const s =
    BigInt(
      '0x' +
      sBytes.toString('hex')
    );

  return {
    r,
    s
  };
}

// ============================================================
// P2PKH SCRIPTSIG PARSER
// ============================================================

function parseP2PKHScriptSig(scriptSig) {
  let offset = 0;

  if (
    !Buffer.isBuffer(scriptSig) ||
    scriptSig.length < 2
  ) {
    throw new Error(
      'scriptSig quá ngắn'
    );
  }

  // Push signature
  const sigLen =
    scriptSig[offset];

  offset += 1;

  if (
    sigLen === 0 ||
    offset + sigLen >
      scriptSig.length
  ) {
    throw new Error(
      'Signature trong scriptSig không hợp lệ'
    );
  }

  const sigWithType =
    scriptSig.subarray(
      offset,
      offset + sigLen
    );

  offset += sigLen;

  if (
    sigWithType.length < 2
  ) {
    throw new Error(
      'Signature thiếu SIGHASH type'
    );
  }

  const sighashType =
    sigWithType[
      sigWithType.length - 1
    ];

  if (
    sighashType !== SIGHASH_ALL
  ) {
    throw new Error(
      `Chỉ hỗ trợ SIGHASH_ALL, nhận ${sighashType}`
    );
  }

  const derSig =
    sigWithType.subarray(
      0,
      sigWithType.length - 1
    );

  // Push public key
  if (
    offset >= scriptSig.length
  ) {
    throw new Error(
      'scriptSig thiếu public key'
    );
  }

  const pubkeyLen =
    scriptSig[offset];

  offset += 1;

  if (
    pubkeyLen !== 33 &&
    pubkeyLen !== 65
  ) {
    throw new Error(
      'Public key P2PKH phải dài 33 hoặc 65 bytes'
    );
  }

  if (
    offset + pubkeyLen !==
    scriptSig.length
  ) {
    throw new Error(
      'Public key trong scriptSig không hợp lệ'
    );
  }

  const pubkey =
    scriptSig.subarray(
      offset,
      offset + pubkeyLen
    );

  // Validate public key prefix
  if (
    pubkey.length === 33 &&
    pubkey[0] !== 0x02 &&
    pubkey[0] !== 0x03
  ) {
    throw new Error(
      'Compressed public key không hợp lệ'
    );
  }

  if (
    pubkey.length === 65 &&
    pubkey[0] !== 0x04
  ) {
    throw new Error(
      'Uncompressed public key không hợp lệ'
    );
  }

  const signature =
    parseDerSignature(derSig);

  return {
    signature,
    pubkey,
    sighashType
  };
}

// ============================================================
// TRANSACTION VERIFIER
// ============================================================

/**
 * Verify transaction legacy P2PKH.
 *
 * Các bước:
 *
 *   1. Parse transaction.
 *   2. Parse scriptSig.
 *   3. Extract DER signature + public key.
 *   4. Chuyển public key Buffer thành EC point.
 *   5. Reconstruct P2PKH prevout script.
 *   6. Recalculate legacy SIGHASH.
 *   7. Verify ECDSA secp256k1.
 *
 * LƯU Ý:
 *
 * Hàm này xác minh cryptographic signature.
 *
 * Nó KHÔNG thể tự chứng minh:
 *   - UTXO thực sự tồn tại.
 *   - UTXO chưa được spend.
 *   - Input value thực tế.
 *
 * Muốn kiểm tra các điều này phải truy vấn blockchain node /
 * UTXO set.
 */
function verifyLegacyP2PKHTransaction(rawTx) {
  const tx =
    parseLegacyTransaction(rawTx);

  if (tx.inputs.length === 0) {
    throw new Error(
      'Transaction không có input'
    );
  }

  if (tx.outputs.length === 0) {
    throw new Error(
      'Transaction không có output'
    );
  }

  const scriptSigs =
    tx.inputs.map(
      (input, i) => {
        try {
          return parseP2PKHScriptSig(
            input.scriptSig
          );
        } catch (e) {
          throw new Error(
            `Input #${i}: ${e.message}`
          );
        }
      }
    );

  // Reconstruct transaction skeleton.
  //
  // Lưu ý:
  // prevTxid trong raw transaction đang ở little-endian.
  // serializeTx() nhận txid dạng explorer/display big-endian,
  // nên phải reverse lại.
  const skeleton = {
    version: tx.version,

    inputs: tx.inputs.map(
      (input) => ({
        txid:
          Buffer.from(
            input.prevTxid
          )
            .reverse()
            .toString('hex'),

        vout:
          input.prevIndex,

        sequence:
          input.sequence
      })
    ),

    outputs: tx.outputs.map(
      (output, i) => {
        if (
          !isP2PKHScriptPubKey(
            output.scriptPubKey
          )
        ) {
          throw new Error(
            `Output #${i}: chỉ hỗ trợ P2PKH scriptPubKey`
          );
        }

        return {
          value:
            output.value,

          hash160:
            output.scriptPubKey.subarray(
              3,
              23
            )
        };
      }
    ),

    locktime:
      tx.locktime
  };

  // Verify từng input.
  for (
    let i = 0;
    i < tx.inputs.length;
    i++
  ) {
    const parsed =
      scriptSigs[i];

    /**
     * Xác định public key point.
     *
     * parsed.pubkey là Buffer:
     *
     *   02/03 + X        (compressed)
     * hoặc
     *   04 + X + Y       (uncompressed)
     *
     * secp.verify() cần:
     *
     *   { x: BigInt, y: BigInt }
     *
     * Đây là điểm sửa quan trọng so với phiên bản trước.
     */
    let publicKeyPoint;

    try {
      publicKeyPoint =
        secp.pointFromPubkey(
          parsed.pubkey
        );
    } catch (e) {
      throw new Error(
        `Input #${i}: public key không hợp lệ - ${e.message}`
      );
    }

    /**
     * Kiểm tra public key nằm trên secp256k1.
     *
     * pointFromPubkey() đã giải mã tọa độ.
     * Ở đây kiểm tra cơ bản kiểu dữ liệu.
     */
    if (
      typeof publicKeyPoint.x !== 'bigint' ||
      typeof publicKeyPoint.y !== 'bigint'
    ) {
      throw new Error(
        `Input #${i}: public key point không phải BigInt`
      );
    }

    /**
     * Reconstruct P2PKH scriptPubKey của UTXO:
     *
     * OP_DUP
     * OP_HASH160
     * HASH160(pubkey)
     * OP_EQUALVERIFY
     * OP_CHECKSIG
     */
    const pubkeyHash160 =
      hash160(
        parsed.pubkey
      );

    const prevScriptPubKey =
      p2pkhScriptPubKey(
        pubkeyHash160
      );

    /**
     * Tính lại sighash từ transaction hiện tại.
     */
    const sighash =
      computeSighash(
        skeleton,
        i,
        prevScriptPubKey,
        parsed.sighashType
      );

    /**
     * Verify ECDSA.
     *
     * QUAN TRỌNG:
     * Truyền publicKeyPoint, không truyền Buffer pubkey.
     */
    let valid;

    try {
      valid =
        secp.verify(
          sighash,
          parsed.signature,
          publicKeyPoint
        );
    } catch (e) {
      throw new Error(
        `Input #${i}: lỗi verify ECDSA - ${e.message}`
      );
    }

    if (!valid) {
      throw new Error(
        `Chữ ký ECDSA input #${i} không hợp lệ`
      );
    }
  }

  return {
    valid: true,
    tx,
    signatures: scriptSigs
  };
}

// ============================================================
// EXPORT
// ============================================================

module.exports = {
  encodeVarInt,
  p2pkhScriptPubKey,
  serializeTx,
  computeSighash,
  buildAndSignTransaction,

  readVarInt,
  parseLegacyTransaction,
  parseDerSignature,
  parseP2PKHScriptSig,
  verifyLegacyP2PKHTransaction,

  sha256d,
  SIGHASH_ALL
};