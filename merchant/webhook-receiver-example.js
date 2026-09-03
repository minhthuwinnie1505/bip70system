/**
 * webhook-receiver-example.js
 * ----------------------------
 * Một endpoint HTTP tối giản đóng vai trò hệ thống BÊN THỨ BA (ví dụ hệ
 * thống kế toán / CRM của merchant) nhận webhook callback khi invoice đổi
 * trạng thái (invoice.paid, invoice.confirmed). Dùng để test tính năng
 * webhook của merchant/server.js.
 *
 * Chạy: node merchant/webhook-receiver-example.js [port]
 * Rồi tạo invoice với webhookUrl = "http://localhost:<port>/webhook"
 */
'use strict';
const http = require('http');

const PORT = process.argv[2] || 5000;
const received = [];

const server = http.createServer((req, res) => {
  if (req.method === 'POST' && req.url === '/webhook') {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const payload = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      received.push(payload);
      console.log(`[webhook-receiver] Nhận sự kiện: ${payload.event} | invoice=${payload.invoiceId} | status=${payload.status}`);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    return;
  }
  if (req.method === 'GET' && req.url === '/received') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify(received, null, 2));
  }
  res.writeHead(404); res.end('Not found');
});

server.listen(PORT, () => console.log(`[webhook-receiver] Đang lắng nghe tại http://localhost:${PORT}/webhook`));
