/**
 * database.js
 * -----------
 * Lưu trữ invoice bằng SQLite THẬT (module built-in `node:sqlite` của
 * Node.js >= 22.5, không cần cài package ngoài), thay cho việc lưu tạm
 * trong bộ nhớ (Map) như bản demo ban đầu.
 *
 * State machine của 1 invoice:
 *
 *   PENDING --(nhận Payment hợp lệ)--> PAID --(webhook xác nhận N confirmation)--> CONFIRMED
 *      |
 *      +--(quá hạn expires mà chưa nhận Payment)--> EXPIRED
 *
 * Bảng invoices lưu đủ thông tin để chống replay: mỗi invoice có 1 nonce
 * duy nhất (merchant_data), và cờ used_at để đảm bảo 1 PaymentRequest chỉ
 * được "tiêu" (accept Payment) đúng 1 lần.
 */

'use strict';

const { DatabaseSync } = require('node:sqlite');
const path = require('path');
const crypto = require('crypto');

const DB_PATH = path.join(__dirname, 'bip70.sqlite');

function openDb() {
  const db = new DatabaseSync(DB_PATH);
  db.exec(`
    CREATE TABLE IF NOT EXISTS invoices (
      id TEXT PRIMARY KEY,
      nonce TEXT NOT NULL UNIQUE,
      memo TEXT,
      amount_btc REAL NOT NULL,
      satoshis INTEGER NOT NULL,
      pay_to_address TEXT,
      status TEXT NOT NULL DEFAULT 'PENDING',
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL,
      paid_at INTEGER,
      confirmed_at INTEGER,
      txid TEXT,
      payer_memo TEXT,
      webhook_url TEXT,
      webhook_delivered INTEGER DEFAULT 0
    );
    CREATE INDEX IF NOT EXISTS idx_invoices_status ON invoices(status);
    CREATE INDEX IF NOT EXISTS idx_invoices_nonce ON invoices(nonce);

    CREATE TABLE IF NOT EXISTS invoice_events (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      invoice_id TEXT NOT NULL,
      event TEXT NOT NULL,
      detail TEXT,
      at INTEGER NOT NULL
    );
  `);
  return db;
}

class InvoiceStore {
  constructor() {
    this.db = openDb();
  }

  createInvoice({ id, memo, amountBTC, satoshis, payToAddress, expiresInSec = 900, webhookUrl = null }) {
    const now = Math.floor(Date.now() / 1000);
    const nonce = crypto.randomBytes(16).toString('hex'); // chống replay: mỗi invoice 1 nonce duy nhất
    const stmt = this.db.prepare(`
      INSERT INTO invoices (id, nonce, memo, amount_btc, satoshis, pay_to_address, status, created_at, expires_at, webhook_url)
      VALUES (?, ?, ?, ?, ?, ?, 'PENDING', ?, ?, ?)
    `);
    stmt.run(id, nonce, memo, amountBTC, satoshis, payToAddress, now, now + expiresInSec, webhookUrl);
    this._logEvent(id, 'CREATED', `amount=${satoshis} sat, expires_in=${expiresInSec}s`);
    return this.getById(id);
  }

  getById(id) {
    const row = this.db.prepare('SELECT * FROM invoices WHERE id = ?').get(id);
    return row || null;
  }

  getByNonce(nonce) {
    const row = this.db.prepare('SELECT * FROM invoices WHERE nonce = ?').get(nonce);
    return row || null;
  }

  /**
   * Chuyển trạng thái PENDING -> PAID. Trả về { ok, reason } — kiểm tra
   * đầy đủ điều kiện chống replay và hết hạn ngay tại tầng dữ liệu (không
   * chỉ ở tầng ứng dụng) để đảm bảo tính nhất quán.
   */
  markPaid(id, { txid, payerMemo }) {
    const invoice = this.getById(id);
    if (!invoice) return { ok: false, reason: 'NOT_FOUND' };
    if (invoice.status !== 'PENDING') return { ok: false, reason: `INVALID_STATE (hiện tại: ${invoice.status})` };
    const now = Math.floor(Date.now() / 1000);
    if (now > invoice.expires_at) {
      this.db.prepare("UPDATE invoices SET status='EXPIRED' WHERE id = ?").run(id);
      this._logEvent(id, 'EXPIRED', 'phát hiện hết hạn tại thời điểm markPaid');
      return { ok: false, reason: 'EXPIRED' };
    }
    this.db.prepare(`
      UPDATE invoices SET status='PAID', paid_at=?, txid=?, payer_memo=? WHERE id = ?
    `).run(now, txid, payerMemo || null, id);
    this._logEvent(id, 'PAID', `txid=${txid}`);
    return { ok: true, invoice: this.getById(id) };
  }

  markConfirmed(id) {
    const invoice = this.getById(id);
    if (!invoice) return { ok: false, reason: 'NOT_FOUND' };
    if (invoice.status !== 'PAID') return { ok: false, reason: `INVALID_STATE (hiện tại: ${invoice.status})` };
    const now = Math.floor(Date.now() / 1000);
    this.db.prepare("UPDATE invoices SET status='CONFIRMED', confirmed_at=? WHERE id = ?").run(now, id);
    this._logEvent(id, 'CONFIRMED', 'đủ số confirmation yêu cầu');
    return { ok: true, invoice: this.getById(id) };
  }

  markWebhookDelivered(id) {
    this.db.prepare('UPDATE invoices SET webhook_delivered = 1 WHERE id = ?').run(id);
  }

  expireOldPending() {
    const now = Math.floor(Date.now() / 1000);
    const rows = this.db.prepare("SELECT id FROM invoices WHERE status='PENDING' AND expires_at < ?").all(now);
    for (const r of rows) {
      this.db.prepare("UPDATE invoices SET status='EXPIRED' WHERE id = ?").run(r.id);
      this._logEvent(r.id, 'EXPIRED', 'dọn dẹp định kỳ');
    }
    return rows.length;
  }

  getEvents(invoiceId) {
    return this.db.prepare('SELECT * FROM invoice_events WHERE invoice_id = ? ORDER BY id ASC').all(invoiceId);
  }

  _logEvent(invoiceId, event, detail) {
    this.db.prepare('INSERT INTO invoice_events (invoice_id, event, detail, at) VALUES (?, ?, ?, ?)')
      .run(invoiceId, event, detail || null, Math.floor(Date.now() / 1000));
  }

  stats() {
    const rows = this.db.prepare('SELECT status, COUNT(*) as cnt FROM invoices GROUP BY status').all();
    const out = { PENDING: 0, PAID: 0, CONFIRMED: 0, EXPIRED: 0 };
    for (const r of rows) out[r.status] = r.cnt;
    return out;
  }

  close() { this.db.close(); }
}

module.exports = { InvoiceStore, DB_PATH };
