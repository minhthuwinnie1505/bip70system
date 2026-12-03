# BIP70 Payment Protocol — Demo

Demo mô phỏng đúng luồng **BIP70 (Bitcoin Payment Protocol)**: merchant phát hành `PaymentRequest`, ví giải mã và hiển thị cho người dùng xác nhận, sau đó gửi `Payment` và nhận về `PaymentACK`. Toàn bộ dữ liệu trao đổi là **nhị phân theo đúng Protocol Buffers wire format** mà BIP70 quy định — không giả lập bằng JSON.

## Vì sao không dùng thư viện protobuf có sẵn?

Vì môi trường chạy demo không có internet để `npm install`, nên `protobuf-lite.js` tự hiện thực bộ encode/decode varint + length-delimited (đúng 2 wire type mà các message của BIP70 dùng). Kết quả sinh ra byte-for-byte giống một thư viện protobuf chuẩn khi mã hoá cùng schema.

## Chạy demo

Yêu cầu: Node.js (không cần cài thêm package nào).

```bash
node server.js
```

Mặc định server chạy ở `http://localhost:4700`. Mở trình duyệt vào địa chỉ đó.

Có thể đổi cổng: `PORT=5000 node server.js`

## Cấu trúc thư mục

```
bip70-demo/
├── server.js
├── bip70.js
├── protobuf-lite.js
└── public/
    ├── index.html
    └── app.js
```

## Luồng hoạt động

1. **create-invoice** — Merchant tạo đơn hàng mới từ số tiền và memo; server sinh `orderId`.
2. **PaymentRequest** — Trình duyệt gọi `GET /api/payment-request/:id`, nhận message nhị phân `PaymentRequest` (`Content-Type: application/bitcoin-paymentrequest`), giải mã và hiển thị thông tin cho ví.
3. **Payment** — Người dùng xác nhận thanh toán. Ví đóng gói message `Payment` (chứa transaction giả lập) và POST lên `payment_url` lấy từ `PaymentDetails`.
4. **PaymentACK** — Merchant trả về message `PaymentACK` kèm lời cảm ơn và mã giao dịch giả lập.

## Giới hạn của demo

- `pki_type = "none"`: PaymentRequest không được ký bằng chứng chỉ X.509. Đây là giá trị hợp lệ theo đặc tả BIP70; triển khai merchant thực tế có thể dùng `x509+sha256` với chứng chỉ DER và chữ ký tương ứng.
- Giao dịch Bitcoin không có thật — server chỉ sinh 32 byte ngẫu nhiên làm `txid` thay vì broadcast lên mạng Bitcoin/testnet thật.
- Dữ liệu đơn hàng lưu trong bộ nhớ (`Map`), mất khi restart server.
