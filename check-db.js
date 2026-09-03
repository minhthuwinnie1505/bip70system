const { DatabaseSync } = require('node:sqlite');

const db = new DatabaseSync('./db/bip70.sqlite');

const sql = "SELECT id, status, created_at, expires_at, datetime(created_at, 'unixepoch') AS created, datetime(expires_at, 'unixepoch') AS expires FROM invoices ORDER BY rowid DESC LIMIT 10";

const rows = db.prepare(sql).all();

console.log(rows);
