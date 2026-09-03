/**
 * protobuf-lite.js
 * -----------------
 * Một bộ encode/decode Protocol Buffers TỐI GIẢN, tự viết bằng tay,
 * đủ dùng để tạo đúng các message nhị phân theo chuẩn BIP70
 * (PaymentDetails, PaymentRequest, Output, Payment, PaymentACK)
 * mà KHÔNG cần cài thư viện ngoài (protobufjs, google-protobuf...).
 *
 * BIP70 quy định các message này bằng file .proto (paymentrequest.proto).
 * Ở đây ta không dùng .proto + compiler, mà tự hiện thực đúng
 * "wire format" của Protobuf cho từng field theo đúng số thứ tự (tag)
 * và kiểu (wire type) mà BIP70 định nghĩa. Kết quả byte-for-byte
 * tương thích với một implementation protobuf chuẩn.
 *
 * Wire types dùng trong file này:
 *   0 = varint  (int32, int64, uint64, bool, enum...)
 *   2 = length-delimited (string, bytes, embedded message)
 */

'use strict';

// ---- Varint encode/decode (LEB128, giống chuẩn Protobuf) ----

function encodeVarint(num) {
  num = BigInt(num);
  const bytes = [];
  while (num > 0x7fn) {
    bytes.push(Number((num & 0x7fn) | 0x80n));
    num >>= 7n;
  }
  bytes.push(Number(num));
  return Buffer.from(bytes);
}

function decodeVarint(buf, offset) {
  let result = 0n;
  let shift = 0n;
  let pos = offset;
  for (;;) {
    const b = buf[pos];
    pos += 1;
    result |= BigInt(b & 0x7f) << shift;
    if ((b & 0x80) === 0) break;
    shift += 7n;
  }
  return { value: result, offset: pos };
}

// ---- Ghi 1 field theo tag + wire type ----

function tagByte(fieldNumber, wireType) {
  return encodeVarint((fieldNumber << 3) | wireType);
}

function encodeVarintField(fieldNumber, value) {
  if (value === undefined || value === null) return Buffer.alloc(0);
  return Buffer.concat([tagByte(fieldNumber, 0), encodeVarint(value)]);
}

function encodeBytesField(fieldNumber, bufferOrString) {
  if (bufferOrString === undefined || bufferOrString === null) return Buffer.alloc(0);
  const data = Buffer.isBuffer(bufferOrString) ? bufferOrString : Buffer.from(bufferOrString, 'utf8');
  return Buffer.concat([tagByte(fieldNumber, 2), encodeVarint(data.length), data]);
}

// Đọc toàn bộ message thành danh sách { field, wireType, value(raw bytes hoặc bigint) }
function decodeMessage(buf) {
  const fields = {};
  let offset = 0;
  while (offset < buf.length) {
    const tagRes = decodeVarint(buf, offset);
    offset = tagRes.offset;
    const tag = Number(tagRes.value);
    const fieldNumber = tag >> 3;
    const wireType = tag & 0x7;

    let value;
    if (wireType === 0) {
      const v = decodeVarint(buf, offset);
      offset = v.offset;
      value = v.value;
    } else if (wireType === 2) {
      const lenRes = decodeVarint(buf, offset);
      offset = lenRes.offset;
      const len = Number(lenRes.value);
      value = buf.slice(offset, offset + len);
      offset += len;
    } else {
      throw new Error('Wire type không được hỗ trợ trong bản demo: ' + wireType);
    }

    if (fields[fieldNumber] === undefined) fields[fieldNumber] = [];
    fields[fieldNumber].push(value);
  }
  return fields;
}

module.exports = {
  encodeVarint,
  decodeVarint,
  encodeVarintField,
  encodeBytesField,
  decodeMessage,
};
