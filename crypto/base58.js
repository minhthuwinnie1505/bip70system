/**
 * base58.js
 * ---------
 * Base58Check encoding — dùng để tạo địa chỉ Bitcoin dạng "1..." (mainnet)
 * hoặc "m.../n..." (testnet) từ hash160 của public key.
 */

'use strict';

const crypto = require('crypto');

const ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

function sha256(buf) { return crypto.createHash('sha256').update(buf).digest(); }
function hash160(buf) {
  const s = sha256(buf);
  return crypto.createHash('ripemd160').update(s).digest();
}

function base58Encode(buffer) {
  let num = BigInt('0x' + (buffer.toString('hex') || '00'));
  let encoded = '';
  const base = 58n;
  while (num > 0n) {
    const rem = num % base;
    num = num / base;
    encoded = ALPHABET[Number(rem)] + encoded;
  }
  // giữ số byte 0x00 đứng đầu thành ký tự '1'
  for (let i = 0; i < buffer.length && buffer[i] === 0; i++) {
    encoded = '1' + encoded;
  }
  return encoded;
}

function base58Decode(str) {
  let num = 0n;
  const base = 58n;
  for (const ch of str) {
    const idx = ALPHABET.indexOf(ch);
    if (idx === -1) throw new Error('Ký tự base58 không hợp lệ: ' + ch);
    num = num * base + BigInt(idx);
  }
  let hex = num.toString(16);
  if (hex.length % 2) hex = '0' + hex;
  let buf = Buffer.from(hex, 'hex');
  let leadingZeros = 0;
  for (const ch of str) { if (ch === '1') leadingZeros++; else break; }
  return Buffer.concat([Buffer.alloc(leadingZeros, 0), buf]);
}

function base58CheckEncode(payload) {
  const checksum = sha256(sha256(payload)).slice(0, 4);
  return base58Encode(Buffer.concat([payload, checksum]));
}

function base58CheckDecode(str) {
  const full = base58Decode(str);
  const payload = full.slice(0, -4);
  const checksum = full.slice(-4);
  const expected = sha256(sha256(payload)).slice(0, 4);
  if (!checksum.equals(expected)) throw new Error('Checksum base58check không khớp');
  return payload;
}

/**
 * Tạo địa chỉ P2PKH từ public key (compressed, 33 bytes).
 * versionByte: 0x00 = mainnet ("1..."), 0x6f = testnet ("m.../n...")
 */
function pubkeyToAddress(pubkeyBuf, versionByte = 0x6f) {
  const h160 = hash160(pubkeyBuf);
  const payload = Buffer.concat([Buffer.from([versionByte]), h160]);
  return { address: base58CheckEncode(payload), hash160: h160 };
}

module.exports = { base58Encode, base58Decode, base58CheckEncode, base58CheckDecode, pubkeyToAddress, hash160, sha256 };
