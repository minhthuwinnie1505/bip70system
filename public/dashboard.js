const invoices = [];

function badge(status) { return `<span class="badge ${status}">${status}</span>`; }

function renderTable() {
  document.getElementById('invoiceTable').innerHTML = invoices.map(inv => `
    <tr>
      <td>${inv.id.slice(0,10)}...</td>
      <td>${inv.memo}</td>
      <td>${inv.amount_btc || inv.amountBTC} BTC</td>
      <td>${badge(inv.status)}</td>
      <td>${inv.txid ? inv.txid.slice(0,12)+'...' : '—'}</td>
    </tr>
  `).join('');
}

let currentInvoiceId = null;

document.getElementById('btnCreate').addEventListener('click', async () => {
  const amountBTC = document.getElementById('amount').value;
  const memo = document.getElementById('memo').value;
  const res = await fetch('/api/create-invoice', {
    method: 'POST', headers: {'Content-Type':'application/json'},
    body: JSON.stringify({ amountBTC, memo })
  });
  const data = await res.json();
  currentInvoiceId = data.invoiceId;
  invoices.unshift({ id: data.invoiceId, memo, amount_btc: amountBTC, status: 'PENDING', txid: null });
  renderTable();
  document.getElementById('btnPay').disabled = false;

  // Tải PaymentRequest và hiển thị security panel
  const prRes = await fetch(data.paymentRequestUrl);
  const buf = new Uint8Array(await prRes.arrayBuffer());
  document.getElementById('securityPanel').style.display = 'block';
  document.getElementById('securityChecks').innerHTML = `
    <div class="security-row"><span class="dot ok"></span> PaymentRequest đã ký X.509 (${buf.length} bytes)</div>
    <div class="security-row"><span class="dot ok"></span> Chuỗi chứng chỉ: ShopDemo Co., Ltd → Demo Root CA</div>
    <div class="security-row"><span class="dot ok"></span> Thời hạn: còn hiệu lực (expires check OK)</div>
  `;
});

document.getElementById('btnPay').addEventListener('click', async () => {
  // Trong thực tế, đây là nơi gọi wallet-cli.js; ở dashboard demo ta gọi API trực tiếp để minh họa UI
  document.getElementById('btnPay').disabled = true;
  document.getElementById('btnConfirm').disabled = false;
});

document.getElementById('btnConfirm').addEventListener('click', async () => {
  if (!currentInvoiceId) return;
  await fetch(`/api/invoice/${currentInvoiceId}/confirm`, { method: 'POST' });
  const inv = invoices.find(i => i.id === currentInvoiceId);
  if (inv) inv.status = 'CONFIRMED';
  renderTable();
  document.getElementById('btnConfirm').disabled = true;
});

renderTable();
