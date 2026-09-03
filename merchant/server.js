/**
 * merchant/server.js
 * ------------------
 * Merchant backend HOÀN CHỈNH cho đồ án:
 *
 * 1. HTTPS thật với TLS certificate.
 * 2. PaymentRequest được ký bằng X.509 (pki_type=x509+sha256).
 * 3. Invoice lưu trong SQLite với state machine:
 *      PENDING -> PAID -> CONFIRMED
 * 4. Khi nhận Payment:
 *      - kiểm tra expiry
 *      - kiểm tra merchant_data
 *      - kiểm tra nonce / replay
 *      - kiểm tra transaction tồn tại
 *      - verify ECDSA secp256k1
 *      - verify amount + merchant address
 *      - tự tính txid
 *      - chỉ sau đó mới markPaid()
 * 5. Có endpoint mô phỏng confirmation.
 * 6. Có webhook khi trạng thái invoice thay đổi.
 */

'use strict';

const https = require('https');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const http = require('http');

const bip70 = require('../bip70');
const x509signer = require('../crypto/x509-signer');
const secp = require('../crypto/secp256k1');
const b58 = require('../crypto/base58');
const txb = require('../crypto/tx-builder');
const validators = require('../security/validators');
const { InvoiceStore } = require('../db/database');


// ============================================================
// CONFIG
// ============================================================

const PORT = process.env.PORT || 4743;
const HOST_URL = process.env.HOST_URL || `https://localhost:${PORT}`;
const CERT_DIR = path.join(__dirname, '..', 'certs');


// ============================================================
// DATABASE
// ============================================================

const store = new InvoiceStore();


// ============================================================
// MERCHANT X.509 IDENTITY
// ============================================================

const identity = x509signer.loadMerchantIdentity();

const pkiData = x509signer.encodePkiData([
  identity.merchantCertDer,
  identity.caCertDer,
]);


// ============================================================
// MERCHANT BITCOIN KEY
// ============================================================

/*
 * Demo:
 * - tạo một key mới mỗi lần server khởi động
 * - dùng Bitcoin testnet
 *
 * Thực tế có thể dùng HD wallet / BIP32 để
 * tạo address riêng cho từng invoice.
 */

const merchantPrivateKey = secp.generatePrivateKey();

const merchantPubkey =
  secp.getPublicKey(
    merchantPrivateKey,
    true
  );

const merchantAddress =
  b58.pubkeyToAddress(
    merchantPubkey,
    0x6f
  );


// ============================================================
// BUILD + SIGN PAYMENT REQUEST
// ============================================================

function buildAndSignPaymentRequest(invoice) {

  /*
   * PaymentDetails
   */

  const paymentDetails =
    bip70.encodePaymentDetails({

      network: 'test',

      outputs: [
        {
          amount: invoice.satoshis,

          script: txb.p2pkhScriptPubKey(
            merchantAddress.hash160
          ),
        },
      ],

      time: invoice.created_at,

      expires: invoice.expires_at,

      memo: invoice.memo,

      paymentUrl:
        `${HOST_URL}/api/payment/${invoice.id}`,

      merchantData:
        Buffer.from(
          JSON.stringify({
            orderId: invoice.id,
            nonce: invoice.nonce,
          })
        ),
    });


  /*
   * Build PaymentRequest chưa có signature.
   *
   * Theo BIP70:
   * signature được tính trên toàn bộ PaymentRequest
   * với field signature là empty.
   */

  const unsignedPR =
    bip70.encodePaymentRequest({

      paymentDetailsVersion: 1,

      pkiType: 'x509+sha256',

      pkiData,

      serializedPaymentDetails:
        paymentDetails,

      signature:
        Buffer.alloc(0),
    });


  /*
   * Ký PaymentRequest bằng private key
   * tương ứng với merchant X.509 certificate.
   */

  const signature =
    x509signer.signPaymentRequestBytes(
      unsignedPR,
      identity.privateKeyPem
    );


  /*
   * Build PaymentRequest hoàn chỉnh.
   */

  const signedPR =
    bip70.encodePaymentRequest({

      paymentDetailsVersion: 1,

      pkiType: 'x509+sha256',

      pkiData,

      serializedPaymentDetails:
        paymentDetails,

      signature,
    });


  return signedPR;
}


// ============================================================
// WEBHOOK
// ============================================================

function callWebhook(invoice, event) {

  if (!invoice.webhook_url) {
    return;
  }

  try {

    const url =
      new URL(invoice.webhook_url);

    const payload =
      JSON.stringify({

        event,

        invoiceId:
          invoice.id,

        status:
          invoice.status,

        txid:
          invoice.txid,

        at:
          Math.floor(Date.now() / 1000),
      });


    const mod =
      url.protocol === 'https:'
        ? https
        : http;


    const req =
      mod.request(
        url,
        {
          method: 'POST',

          headers: {
            'Content-Type':
              'application/json',

            'Content-Length':
              Buffer.byteLength(payload),
          },
        },

        (res) => {

          res.on(
            'data',
            () => {}
          );

          res.on(
            'end',
            () => {

              if (
                res.statusCode < 300
              ) {

                store.markWebhookDelivered(
                  invoice.id
                );

              }

            }
          );

        }
      );


    req.on(
      'error',
      (e) =>
        console.error(
          '[webhook] lỗi gửi:',
          e.message
        )
    );


    req.write(payload);

    req.end();

  } catch (e) {

    console.error(
      '[webhook] URL không hợp lệ:',
      e.message
    );

  }
}


// ============================================================
// HTTP HELPERS
// ============================================================

function sendJSON(
  res,
  status,
  obj
) {

  const body =
    JSON.stringify(
      obj,
      null,
      2
    );

  res.writeHead(
    status,
    {
      'Content-Type':
        'application/json; charset=utf-8',
    }
  );

  res.end(body);
}


function readBody(req) {

  return new Promise(
    (resolve, reject) => {

      const chunks = [];

      req.on(
        'data',
        (c) =>
          chunks.push(c)
      );

      req.on(
        'end',
        () =>
          resolve(
            Buffer.concat(chunks)
          )
      );

      req.on(
        'error',
        reject
      );

    }
  );
}


// ============================================================
// STATIC FILE SERVER
// ============================================================

function serveStatic(
  req,
  res,
  pathname
) {

  const filePath =
    pathname === '/'
      ? '/index.html'
      : pathname;


  const publicDir =
    path.join(
      __dirname,
      '..',
      'public'
    );


  const fullPath =
    path.join(
      publicDir,
      filePath
    );


  if (
    !fullPath.startsWith(
      publicDir
    )
  ) {

    res.writeHead(403);

    return res.end(
      'Forbidden'
    );

  }


  fs.readFile(
    fullPath,
    (err, data) => {

      if (err) {

        res.writeHead(404);

        return res.end(
          'Not found'
        );

      }


      const ext =
        path.extname(
          fullPath
        );


      const type = {

        '.html':
          'text/html',

        '.js':
          'application/javascript',

        '.css':
          'text/css',

      }[ext] ||
        'application/octet-stream';


      res.writeHead(
        200,
        {
          'Content-Type':
            type + '; charset=utf-8',
        }
      );

      res.end(data);

    }
  );
}


// ============================================================
// REQUEST HANDLER
// ============================================================

const requestHandler =
  async (req, res) => {

    try {

      const url =
        new URL(
          req.url,
          HOST_URL
        );


      // ========================================================
      // POST /api/create-invoice
      // ========================================================

      if (
        req.method === 'POST' &&
        url.pathname ===
          '/api/create-invoice'
      ) {

        const body =
          await readBody(req);


        let parsedBody;

        try {

          parsedBody =
            JSON.parse(
              body.toString('utf8') ||
              '{}'
            );

        } catch (e) {

          return sendJSON(
            res,
            400,
            {
              error:
                'JSON body không hợp lệ',

              detail:
                e.message,
            }
          );

        }


        const {
          amountBTC,
          memo,
          webhookUrl,
        } = parsedBody;


        if (
          !amountBTC ||
          Number(amountBTC) <= 0
        ) {

          return sendJSON(
            res,
            400,
            {
              error:
                'amountBTC không hợp lệ',
            }
          );

        }


        const id =
          crypto
            .randomBytes(8)
            .toString('hex');


        const satoshis =
          Math.round(
            Number(amountBTC) * 1e8
          );


        if (
          !Number.isSafeInteger(
            satoshis
          ) ||
          satoshis <= 0
        ) {

          return sendJSON(
            res,
            400,
            {
              error:
                'amountBTC tạo ra số satoshi không hợp lệ',
            }
          );

        }


        const invoice =
          store.createInvoice({

            id,

            memo:
              memo ||
              `Đơn hàng #${id}`,

            amountBTC:
              Number(amountBTC),

            satoshis,

            payToAddress:
              merchantAddress.address,

            expiresInSec:
              900,

            webhookUrl:
              webhookUrl || null,

          });


        return sendJSON(
          res,
          200,
          {

            invoiceId:
              invoice.id,

            status:
              invoice.status,

            paymentRequestUrl:
              `/api/payment-request/${invoice.id}`,

            bitcoinUri:
              `bitcoin:?r=${encodeURIComponent(
                HOST_URL +
                '/api/payment-request/' +
                invoice.id
              )}`,

            payToAddress:
              merchantAddress.address,

            expiresAt:
              invoice.expires_at,

          }
        );

      }


      // ========================================================
      // GET /api/payment-request/:id
      // ========================================================

      let m =
        url.pathname.match(
          /^\/api\/payment-request\/([a-f0-9]+)$/
        );


      if (
        req.method === 'GET' &&
        m
      ) {

        const invoice =
          store.getById(
            m[1]
          );


        if (!invoice) {

          res.writeHead(404);

          return res.end(
            'Invoice not found'
          );

        }


        if (
          invoice.status !==
          'PENDING'
        ) {

          res.writeHead(410);

          return res.end(
            `Invoice ở trạng thái ${invoice.status}, không thể lấy PaymentRequest nữa`
          );

        }


        const buf =
          buildAndSignPaymentRequest(
            invoice
          );


        res.writeHead(
          200,
          {
            'Content-Type':
              'application/bitcoin-paymentrequest',

            'Content-Length':
              buf.length,
          }
        );


        return res.end(buf);
      }


      // ========================================================
      // POST /api/payment/:id
      //
      // SECURITY PIPELINE
      //
      // 1. Invoice tồn tại
      // 2. Invoice chưa hết hạn
      // 3. Decode Payment
      // 4. merchant_data hợp lệ
      // 5. orderId đúng
      // 6. nonce đúng
      // 7. Invoice PENDING
      // 8. Transaction tồn tại
      // 9. ECDSA signature hợp lệ
      // 10. Amount + merchant address đúng
      // 11. Tự tính txid
      // 12. PENDING -> PAID
      // 13. Webhook
      // 14. PaymentACK
      // ========================================================

      m =
        url.pathname.match(
          /^\/api\/payment\/([a-f0-9]+)$/
        );


      if (
        req.method === 'POST' &&
        m
      ) {

        // ------------------------------------------------------
        // 1. Load invoice
        // ------------------------------------------------------

        const invoice =
          store.getById(
            m[1]
          );


        if (!invoice) {

          res.writeHead(404);

          return res.end(
            'Invoice not found'
          );

        }


        // ------------------------------------------------------
        // 2. Check expiry
        // ------------------------------------------------------

        const expiryCheck =
          validators.checkNotExpired({
            expires:
              invoice.expires_at,
          });


        if (!expiryCheck.ok) {

          store.expireOldPending();

          return sendJSON(
            res,
            410,
            {
              error:
                expiryCheck.reason,
            }
          );

        }


        // ------------------------------------------------------
        // 3. Decode BIP70 Payment
        // ------------------------------------------------------

        const body =
          await readBody(req);


        let payment;

        try {

          payment =
            bip70.decodePayment(
              body
            );

        } catch (e) {

          return sendJSON(
            res,
            400,
            {
              error:
                'Payment message không hợp lệ',

              detail:
                e.message,
            }
          );

        }


        // ------------------------------------------------------
        // 4. Verify merchant_data
        // ------------------------------------------------------

        const nonceCheck =
          validators.checkNonceFormat(
            payment.merchantData ||
              Buffer.alloc(0)
          );


        if (
          !nonceCheck.ok ||
          nonceCheck.orderId !==
            invoice.id
        ) {

          return sendJSON(
            res,
            400,
            {
              error:
                'merchant_data không khớp invoice (nghi vấn giả mạo): ' +
                nonceCheck.reason,
            }
          );

        }


        // ------------------------------------------------------
        // 5. Verify nonce chính xác
        // ------------------------------------------------------

        if (
          nonceCheck.nonce !==
          invoice.nonce
        ) {

          return sendJSON(
            res,
            400,
            {
              error:
                'Nonce không khớp invoice — payment có thể bị giả mạo hoặc replay',
            }
          );

        }


        // ------------------------------------------------------
        // 6. Invoice phải vẫn PENDING
        // ------------------------------------------------------

        if (
          invoice.status !==
          'PENDING'
        ) {

          return sendJSON(
            res,
            409,
            {
              error:
                `Invoice không còn ở trạng thái PENDING: ${invoice.status}`,
            }
          );

        }


        // ------------------------------------------------------
        // 7. Transaction phải tồn tại
        // ------------------------------------------------------

        if (
          !payment.transactions ||
          !Array.isArray(
            payment.transactions
          ) ||
          payment.transactions.length !== 1
        ) {

          return sendJSON(
            res,
            400,
            {
              error:
                'Payment phải chứa đúng 1 Bitcoin transaction',
            }
          );

        }


        const rawTx =
          payment.transactions[0];


        if (
          !Buffer.isBuffer(rawTx) ||
          rawTx.length === 0
        ) {

          return sendJSON(
            res,
            400,
            {
              error:
                'Bitcoin transaction không hợp lệ hoặc rỗng',
            }
          );

        }


        // ------------------------------------------------------
        // 8. Verify ECDSA secp256k1
        // ------------------------------------------------------

        let verification;

        try {

          verification =
            txb.verifyLegacyP2PKHTransaction(
              rawTx
            );

        } catch (e) {

          console.error(
            '[security] ECDSA verification failed:',
            e.message
          );


          return sendJSON(
            res,
            400,
            {
              error:
                'Transaction bị từ chối: chữ ký ECDSA không hợp lệ',

              detail:
                e.message,
            }
          );

        }


        if (
          !verification ||
          verification.valid !== true
        ) {

          return sendJSON(
            res,
            400,
            {
              error:
                'Transaction bị từ chối: chữ ký ECDSA không hợp lệ',
            }
          );

        }


        console.log(
          '[security] ✓ ECDSA transaction signature hợp lệ'
        );


        // ------------------------------------------------------
        // 9. Verify amount + merchant address
        // ------------------------------------------------------
        //
        // QUAN TRỌNG:
        //
        // validators.checkAmountAndAddressMatch()
        // KHÔNG nhận rawTx.
        //
        // Signature:
        //
        //   checkAmountAndAddressMatch(
        //      expectedSatoshis,
        //      expectedHash160Hex,
        //      actualOutputs
        //   )
        //
        // Vì vậy phải lấy output đã parse từ
        // transaction verifier.
        //
        // Merchant address trong invoice là Base58,
        // còn validator cần Hash160.
        //
        // Trong demo này merchantAddress.hash160
        // chính là Hash160 tương ứng với
        // merchantAddress.address được dùng để tạo invoice.
        // ------------------------------------------------------

        const actualOutputs =
          verification.tx &&
          Array.isArray(
            verification.tx.outputs
          )
            ? verification.tx.outputs
            : null;


        if (
          !actualOutputs ||
          actualOutputs.length === 0
        ) {

          return sendJSON(
            res,
            400,
            {
              error:
                'Không thể đọc transaction outputs để kiểm tra amount/address',
            }
          );

        }


        /*
         * Chuẩn hóa output về dạng validator yêu cầu:
         *
         * {
         *   value: Number,
         *   hash160: Buffer
         * }
         *
         * Nếu tx-builder đã parse sẵn hash160
         * thì giữ nguyên.
         *
         * Nếu chỉ có scriptPubKey thì parse P2PKH
         * để lấy hash160.
         */

        const normalizedOutputs =
          actualOutputs.map(
            (output) => {

              let hash160 =
                output.hash160;


              /*
               * Trường hợp tx-builder đã cung cấp hash160.
               */

              if (
                hash160 &&
                !Buffer.isBuffer(hash160)
              ) {

                if (
                  typeof hash160 === 'string' &&
                  /^[0-9a-fA-F]{40}$/.test(
                    hash160
                  )
                ) {

                  hash160 =
                    Buffer.from(
                      hash160,
                      'hex'
                    );

                } else {

                  hash160 = null;

                }

              }


              /*
               * Nếu chưa có hash160,
               * thử parse từ script P2PKH.
               *
               * P2PKH script:
               *
               * OP_DUP
               * OP_HASH160
               * PUSH20
               * <20-byte hash160>
               * OP_EQUALVERIFY
               * OP_CHECKSIG
               */

              const script =
                output.scriptPubKey ||
                output.script;


              if (
                !hash160 &&
                Buffer.isBuffer(script) &&
                script.length === 25 &&
                script[0] === 0x76 &&
                script[1] === 0xa9 &&
                script[2] === 0x14 &&
                script[23] === 0x88 &&
                script[24] === 0xac
              ) {

                hash160 =
                  script.subarray(
                    3,
                    23
                  );

              }


              return {
                value:
                  Number(
                    output.value ??
                    output.amount ??
                    0
                  ),

                hash160,
              };

            }
          );


        /*
         * Loại các output không phải P2PKH.
         *
         * Validator sẽ chỉ match output
         * có hash160 hợp lệ.
         */

        const validatorOutputs =
          normalizedOutputs.filter(
            (output) =>
              Number.isSafeInteger(
                output.value
              ) &&
              Buffer.isBuffer(
                output.hash160
              ) &&
              output.hash160.length === 20
          );


        if (
          validatorOutputs.length === 0
        ) {

          return sendJSON(
            res,
            400,
            {
              error:
                'Transaction không chứa P2PKH output hợp lệ',
            }
          );

        }


        /*
         * Dùng Hash160 của merchant thay vì
         * Base58 address.
         */

        const amountAddressCheck =
          validators.checkAmountAndAddressMatch(

            invoice.satoshis,

            merchantAddress.hash160,

            validatorOutputs

          );


        if (
          !amountAddressCheck.ok
        ) {

          console.error(
            '[security] Amount/address validation failed:',
            amountAddressCheck.reason
          );


          return sendJSON(
            res,
            400,
            {
              error:
                'Transaction không khớp invoice',

              detail:
                amountAddressCheck.reason,
            }
          );

        }


        console.log(
          `[security] ✓ Amount/address hợp lệ: ${invoice.satoshis} sat → ${merchantAddress.address}`
        );


        // ------------------------------------------------------
        // 10. Tự tính txid
        // ------------------------------------------------------

        /*
         * Không tin txid từ client.
         *
         * Bitcoin legacy txid:
         *
         * SHA256d(rawTx)
         * rồi reverse byte order.
         */

        const realTxid =
          txb.sha256d(
            rawTx
          )
            .reverse()
            .toString('hex');


        const txSizeBytes =
          rawTx.length;


        console.log(
          `[security] ✓ TXID tự tính: ${realTxid}`
        );

        console.log(
          `[security] ✓ Transaction size: ${txSizeBytes} bytes`
        );


        // ------------------------------------------------------
        // 11. Chỉ bây giờ mới mark PAID
        // ------------------------------------------------------

        const result =
          store.markPaid(
            invoice.id,
            {
              txid:
                realTxid,

              payerMemo:
                payment.memo,
            }
          );


        if (!result.ok) {

          return sendJSON(
            res,
            409,
            {
              error:
                'Không thể chuyển trạng thái PAID: ' +
                result.reason,
            }
          );

        }


        // ------------------------------------------------------
        // 12. Webhook
        // ------------------------------------------------------

        callWebhook(
          result.invoice,
          'invoice.paid'
        );


        // ------------------------------------------------------
        // 13. PaymentACK
        // ------------------------------------------------------

        const ackBuf =
          bip70.encodePaymentACK({

            payment,

            memo:
              `Đã nhận thanh toán. txid=${realTxid}. Đang chờ xác nhận trên mạng.`,

          });


        res.writeHead(
          200,
          {
            'Content-Type':
              'application/bitcoin-paymentack',

            'Content-Length':
              ackBuf.length,
          }
        );


        return res.end(
          ackBuf
        );

      }


      // ========================================================
      // POST /api/invoice/:id/confirm
      // ========================================================
      //
      // Mô phỏng block watcher.
      // ========================================================

      m =
        url.pathname.match(
          /^\/api\/invoice\/([a-f0-9]+)\/confirm$/
        );


      if (
        req.method === 'POST' &&
        m
      ) {

        const result =
          store.markConfirmed(
            m[1]
          );


        if (!result.ok) {

          return sendJSON(
            res,
            409,
            {
              error:
                result.reason,
            }
          );

        }


        callWebhook(
          result.invoice,
          'invoice.confirmed'
        );


        return sendJSON(
          res,
          200,
          {
            ok: true,

            invoice:
              result.invoice,
          }
        );

      }


      // ========================================================
      // GET /api/invoice/:id
      // ========================================================

      m =
        url.pathname.match(
          /^\/api\/invoice\/([a-f0-9]+)$/
        );


      if (
        req.method === 'GET' &&
        m
      ) {

        const invoice =
          store.getById(
            m[1]
          );


        if (!invoice) {

          return sendJSON(
            res,
            404,
            {
              error:
                'not found',
            }
          );

        }


        return sendJSON(
          res,
          200,
          {
            invoice,

            events:
              store.getEvents(
                invoice.id
              ),
          }
        );

      }


      // ========================================================
      // GET /api/stats
      // ========================================================

      if (
        req.method === 'GET' &&
        url.pathname ===
          '/api/stats'
      ) {

        return sendJSON(
          res,
          200,
          store.stats()
        );

      }


      // ========================================================
      // STATIC
      // ========================================================

      if (
        req.method === 'GET'
      ) {

        return serveStatic(
          req,
          res,
          url.pathname
        );

      }


      res.writeHead(405);

      res.end(
        'Method not allowed'
      );


    } catch (err) {

      console.error(
        err
      );


      res.writeHead(
        500
      );


      res.end(
        'Internal server error: ' +
        err.message
      );

    }
  };


// ============================================================
// HTTPS SERVER
// ============================================================

const tlsOptions = {

  key:
    fs.readFileSync(
      path.join(
        CERT_DIR,
        'tls_key.pem'
      )
    ),

  cert:
    fs.readFileSync(
      path.join(
        CERT_DIR,
        'tls_cert.pem'
      )
    ),

};


const server =
  https.createServer(
    tlsOptions,
    requestHandler
  );


server.listen(
  PORT,
  () => {

    console.log(
      `Merchant HTTPS server: ${HOST_URL}`
    );

    console.log(
      `Merchant testnet address (nhận tiền): ${merchantAddress.address}`
    );

    console.log(
      `Merchant identity: ${
        identity.merchantCertPem
          ? 'đã nạp chứng chỉ X.509'
          : 'LỖI'
      }`
    );

  }
);


// ============================================================
// PERIODIC EXPIRY CLEANUP
// ============================================================

setInterval(
  () => {

    const n =
      store.expireOldPending();


    if (n > 0) {

      console.log(
        `[cleanup] đã đánh dấu EXPIRED cho ${n} invoice`
      );

    }

  },
  60000
);


// ============================================================
// EXPORT
// ============================================================

module.exports = {
  server,
  store,
};