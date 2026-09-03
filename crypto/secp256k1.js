/**
 * secp256k1.js
 * ------------
 * Hiện thực thuần JavaScript (dùng BigInt) của đường cong elliptic secp256k1
 * — chính xác đường cong mà Bitcoin dùng để sinh khóa và ký giao dịch.
 *
 * Lý do tự viết thay vì dùng thư viện (elliptic, secp256k1, tiny-secp256k1...):
 * môi trường phát triển không có internet để npm install. Mọi phép toán ở đây
 * (cộng điểm, nhân đôi điểm, nhân vô hướng, nghịch đảo modulo) đều là toán học
 * chuẩn của đường cong Weierstrass y² = x³ + 7 (mod p), không phải giả lập.
 *
 * Chữ ký dùng ECDSA với nonce (k) sinh tất định theo RFC 6979 — đúng cách mà
 * Bitcoin Core và các ví thật sự làm (tránh rủi ro rò rỉ private key nếu k bị
 * trùng lặp hoặc dự đoán được, như vụ Sony PS3 / một số ví Android 2013).
 */

'use strict';

const crypto = require('crypto');

// ---- Tham số đường cong secp256k1 (chuẩn SEC2) ----
const P = 2n ** 256n - 2n ** 32n - 977n; // trường hữu hạn
const N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n; // bậc của G
const Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798n;
const Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8n;
const G = { x: Gx, y: Gy };

function mod(a, m) {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

function modInv(a, m) {
  // Thuật toán Euclid mở rộng
  let [old_r, r] = [mod(a, m), m];
  let [old_s, s] = [1n, 0n];
  while (r !== 0n) {
    const q = old_r / r;
    [old_r, r] = [r, old_r - q * r];
    [old_s, s] = [s, old_s - q * s];
  }
  return mod(old_s, m);
}

function pointAdd(P1, P2) {
  if (P1 === null) return P2;
  if (P2 === null) return P1;
  if (P1.x === P2.x && mod(P1.y + P2.y, P) === 0n) return null; // P + (-P) = O

  let m;
  if (P1.x === P2.x && P1.y === P2.y) {
    // nhân đôi điểm: m = (3x^2) / (2y)
    m = mod(3n * P1.x * P1.x * modInv(2n * P1.y, P), P);
  } else {
    m = mod((P2.y - P1.y) * modInv(P2.x - P1.x, P), P);
  }
  const x3 = mod(m * m - P1.x - P2.x, P);
  const y3 = mod(m * (P1.x - x3) - P1.y, P);
  return { x: x3, y: y3 };
}

function scalarMult(k, point) {
  let result = null;
  let addend = point;
  let n = k;
  while (n > 0n) {
    if (n & 1n) result = pointAdd(result, addend);
    addend = pointAdd(addend, addend);
    n >>= 1n;
  }
  return result;
}

// ---- Chuyển đổi buffer <-> bigint ----
function bufToBig(buf) { return BigInt('0x' + buf.toString('hex')); }
function bigToBuf(num, len = 32) {
  let hex = num.toString(16);
  if (hex.length % 2) hex = '0' + hex;
  hex = hex.padStart(len * 2, '0');
  return Buffer.from(hex, 'hex');
}

// ---- Sinh cặp khóa ----
function generatePrivateKey() {
  let d;
  do {
    d = bufToBig(crypto.randomBytes(32));
  } while (d <= 0n || d >= N);
  return d;
}

function getPublicKey(privateKeyBig, compressed = true) {
  const point = scalarMult(privateKeyBig, G);
  if (compressed) {
    const prefix = (point.y % 2n === 0n) ? 0x02 : 0x03;
    return Buffer.concat([Buffer.from([prefix]), bigToBuf(point.x)]);
  }
  return Buffer.concat([Buffer.from([0x04]), bigToBuf(point.x), bigToBuf(point.y)]);
}

// ---- RFC 6979: sinh nonce k tất định từ private key + message hash ----
function hmacSha256(key, data) {
  return crypto.createHmac('sha256', key).update(data).digest();
}

function rfc6979Nonce(privateKeyBig, msgHash32) {
  const x = bigToBuf(privateKeyBig);
  let v = Buffer.alloc(32, 0x01);
  let k = Buffer.alloc(32, 0x00);

  k = hmacSha256(k, Buffer.concat([v, Buffer.from([0x00]), x, msgHash32]));
  v = hmacSha256(k, v);
  k = hmacSha256(k, Buffer.concat([v, Buffer.from([0x01]), x, msgHash32]));
  v = hmacSha256(k, v);

  for (;;) {
    v = hmacSha256(k, v);
    const candidate = bufToBig(v);
    if (candidate > 0n && candidate < N) return candidate;
    k = hmacSha256(k, Buffer.concat([v, Buffer.from([0x00])]));
    v = hmacSha256(k, v);
  }
}

// ---- Ký ECDSA trên hash 32 byte đã có sẵn (KHÔNG hash thêm lần nữa) ----
// Đây chính là điểm khác biệt quan trọng so với dùng crypto.sign('sha256', ...):
// Bitcoin sighash đã là kết quả double-SHA256 của tx preimage, ECDSA phải ký
// trực tiếp trên 32 byte đó chứ không hash thêm — nên phải tự cài ECDSA.
function signHash(msgHash32, privateKeyBig) {
  const z = bufToBig(msgHash32);
  let r, s;
  let k;
  for (;;) {
    k = rfc6979Nonce(privateKeyBig, msgHash32);
    const R = scalarMult(k, G);
    r = mod(R.x, N);
    if (r === 0n) continue;
    const kInv = modInv(k, N);
    s = mod(kInv * (z + r * privateKeyBig), N);
    if (s === 0n) continue;
    // Chuẩn hóa low-S (BIP62 / luật consensus mềm để tx được relay)
    if (s > N / 2n) s = N - s;
    break;
  }
  return { r, s };
}

function verify(msgHash32, sig, publicKeyPoint) {
  const z = bufToBig(msgHash32);
  const { r, s } = sig;
  if (r <= 0n || r >= N || s <= 0n || s >= N) return false;
  const sInv = modInv(s, N);
  const u1 = mod(z * sInv, N);
  const u2 = mod(r * sInv, N);
  const point = pointAdd(scalarMult(u1, G), scalarMult(u2, publicKeyPoint));
  if (point === null) return false;
  return mod(point.x, N) === r;
}

// ---- DER encoding cho chữ ký (chuẩn Bitcoin dùng trong scriptSig) ----
function derEncodeInt(big) {
  let buf = bigToBuf(big, 0) ; // không pad, độ dài tự nhiên
  // bigToBuf với len=0 sẽ padStart(0,...) -> không đủ, viết lại thủ công:
  let hex = big.toString(16);
  if (hex.length % 2) hex = '0' + hex;
  buf = Buffer.from(hex, 'hex');
  if (buf[0] & 0x80) buf = Buffer.concat([Buffer.from([0x00]), buf]); // tránh bị hiểu là số âm
  return Buffer.concat([Buffer.from([0x02, buf.length]), buf]);
}

function derEncodeSignature(sig) {
  const rBuf = derEncodeInt(sig.r);
  const sBuf = derEncodeInt(sig.s);
  const body = Buffer.concat([rBuf, sBuf]);
  return Buffer.concat([Buffer.from([0x30, body.length]), body]);
}

function pointFromPubkey(pubkeyBuf) {
  if (pubkeyBuf[0] === 0x04) {
    return { x: bufToBig(pubkeyBuf.slice(1, 33)), y: bufToBig(pubkeyBuf.slice(33, 65)) };
  }
  // nén: tính y từ x
  const x = bufToBig(pubkeyBuf.slice(1, 33));
  const ySq = mod(x * x % P * x + 7n, P);
  let y = modPow(ySq, (P + 1n) / 4n, P);
  const isEven = (y % 2n === 0n);
  const wantEven = pubkeyBuf[0] === 0x02;
  if (isEven !== wantEven) y = P - y;
  return { x, y };
}
function modPow(base, exp, m) {
  let result = 1n;
  base = mod(base, m);
  while (exp > 0n) {
    if (exp & 1n) result = mod(result * base, m);
    exp >>= 1n;
    base = mod(base * base, m);
  }
  return result;
}

module.exports = {
  P, N, G,
  generatePrivateKey,
  getPublicKey,
  signHash,
  verify,
  derEncodeSignature,
  pointFromPubkey,
  bufToBig,
  bigToBuf,
};
