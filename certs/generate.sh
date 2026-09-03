#!/bin/bash
# generate.sh — Tái tạo toàn bộ chứng chỉ X.509 dùng cho hệ thống.
# Chạy: bash certs/generate.sh   (từ thư mục gốc bip70-system/)
set -e
cd "$(dirname "$0")"

echo "== 1. Root CA tự ký =="
openssl req -x509 -newkey rsa:2048 -keyout ca_key.pem -out ca_cert.pem -days 3650 -nodes \
  -subj "/C=VN/O=Demo Root CA/CN=Demo Bitcoin Payment Root CA"

echo "== 2. Merchant identity cert (được CA ký) — dùng để ký PaymentRequest =="
openssl req -newkey rsa:2048 -keyout merchant_key.pem -out merchant.csr -nodes \
  -subj "/C=VN/O=ShopDemo Co., Ltd/CN=shop.example.com"
openssl x509 -req -in merchant.csr -CA ca_cert.pem -CAkey ca_key.pem -CAcreateserial \
  -out merchant_cert.pem -days 825 -sha256

echo "== 3. TLS cert cho HTTPS server (tự ký, riêng biệt với merchant identity) =="
openssl req -x509 -newkey rsa:2048 -keyout tls_key.pem -out tls_cert.pem -days 365 -nodes \
  -subj "/C=VN/O=Demo Bitcoin Shop/CN=localhost"

echo "== Kiểm tra chain =="
openssl verify -CAfile ca_cert.pem merchant_cert.pem

echo "Xong. Các file .pem trong thư mục này CHỈ dùng cho demo/đồ án, KHÔNG dùng cho hệ thống thật."
