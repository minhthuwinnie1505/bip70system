'use strict';

const validators = require('./validators');

function assert(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}

function test(name, fn) {
  try {
    fn();
    console.log(`    âœ“ PASS â€” ${name}`);
    return true;
  } catch (e) {
    console.log(`    âœ— FAIL â€” ${name}`);
    console.log(`      Reason: ${e.message}`);
    return false;
  }
}

let passed = 0;
let failed = 0;

function run(name, fn) {
  if (test(name, fn)) {
    passed++;
  } else {
    failed++;
  }
}

console.log('='.repeat(70));
console.log('SECURITY TEST â€” BIP70 Validators');
console.log('='.repeat(70));

console.log('\n[1] PaymentRequest Expiry');

run('PaymentRequest cÃ²n háº¡n â†’ ACCEPT', () => {
  const result = validators.checkNotExpired(
    { expires: 2000 },
    1500
  );

  assert(
    result.ok === true,
    result.reason || 'PaymentRequest cÃ²n háº¡n nhÆ°ng bá»‹ tá»« chá»‘i'
  );
});

run('PaymentRequest háº¿t háº¡n â†’ REJECT', () => {
  const result = validators.checkNotExpired(
    { expires: 1000 },
    1500
  );

  assert(
    result.ok === false,
    'PaymentRequest háº¿t háº¡n nhÆ°ng váº«n Ä‘Æ°á»£c cháº¥p nháº­n'
  );
});

run('PaymentRequest khÃ´ng cÃ³ expires â†’ ACCEPT', () => {
  const result = validators.checkNotExpired(
    {},
    1500
  );

  assert(
    result.ok === true,
    'PaymentRequest khÃ´ng cÃ³ expires nhÆ°ng bá»‹ tá»« chá»‘i'
  );
});

console.log('\n[2] merchant_data / nonce');

run('merchant_data há»£p lá»‡ â†’ ACCEPT', () => {
  const merchantData = Buffer.from(
    JSON.stringify({
      orderId: 'invoice-001',
      nonce: 'abc123'
    }),
    'utf8'
  );

  const result = validators.checkNonceFormat(merchantData);

  assert(
    result.ok === true,
    result.reason || 'merchant_data há»£p lá»‡ nhÆ°ng bá»‹ tá»« chá»‘i'
  );

  assert(result.orderId === 'invoice-001', 'orderId bá»‹ parse sai');
  assert(result.nonce === 'abc123', 'nonce bá»‹ parse sai');
});

run('merchant_data thiáº¿u orderId â†’ REJECT', () => {
  const merchantData = Buffer.from(
    JSON.stringify({
      nonce: 'abc123'
    }),
    'utf8'
  );

  const result = validators.checkNonceFormat(merchantData);

  assert(
    result.ok === false,
    'merchant_data thiáº¿u orderId nhÆ°ng váº«n Ä‘Æ°á»£c cháº¥p nháº­n'
  );
});

run('merchant_data JSON khÃ´ng há»£p lá»‡ â†’ REJECT', () => {
  const merchantData = Buffer.from(
    '{this-is-not-valid-json',
    'utf8'
  );

  const result = validators.checkNonceFormat(merchantData);

  assert(
    result.ok === false,
    'merchant_data khÃ´ng há»£p lá»‡ nhÆ°ng váº«n Ä‘Æ°á»£c cháº¥p nháº­n'
  );
});

console.log('\n[3] Amount + Merchant Address');

const merchantHash160 = Buffer.from(
  '00112233445566778899aabbccddeeff00112233',
  'hex'
);

const anotherHash160 = Buffer.from(
  'ffeeddccbbaa99887766554433221100ffeeddcc',
  'hex'
);

run('Amount + address chÃ­nh xÃ¡c â†’ ACCEPT', () => {
  const outputs = [
    {
      value: 42000,
      hash160: merchantHash160
    },
    {
      value: 107000,
      hash160: anotherHash160
    }
  ];

  const result = validators.checkAmountAndAddressMatch(
    42000,
    merchantHash160,
    outputs
  );

  assert(
    result.ok === true,
    result.reason || 'Output há»£p lá»‡ nhÆ°ng bá»‹ tá»« chá»‘i'
  );
});

run('Sai amount â†’ REJECT', () => {
  const outputs = [
    {
      value: 41000,
      hash160: merchantHash160
    }
  ];

  const result = validators.checkAmountAndAddressMatch(
    42000,
    merchantHash160,
    outputs
  );

  assert(
    result.ok === false,
    'Sai amount nhÆ°ng output váº«n Ä‘Æ°á»£c cháº¥p nháº­n'
  );
});

run('Sai merchant address â†’ REJECT', () => {
  const outputs = [
    {
      value: 42000,
      hash160: anotherHash160
    }
  ];

  const result = validators.checkAmountAndAddressMatch(
    42000,
    merchantHash160,
    outputs
  );

  assert(
    result.ok === false,
    'Sai merchant address nhÆ°ng output váº«n Ä‘Æ°á»£c cháº¥p nháº­n'
  );
});

run('CÃ³ 2 output merchant giá»‘ng nhau â†’ REJECT', () => {
  const outputs = [
    {
      value: 42000,
      hash160: merchantHash160
    },
    {
      value: 42000,
      hash160: merchantHash160
    }
  ];

  const result = validators.checkAmountAndAddressMatch(
    42000,
    merchantHash160,
    outputs
  );

  assert(
    result.ok === false,
    'CÃ³ nhiá»u output merchant giá»‘ng nhau nhÆ°ng váº«n Ä‘Æ°á»£c cháº¥p nháº­n'
  );
});

run('Amount Ã¢m â†’ REJECT', () => {
  const result = validators.checkAmountAndAddressMatch(
    -42000,
    merchantHash160,
    []
  );

  assert(
    result.ok === false,
    'Amount Ã¢m nhÆ°ng váº«n Ä‘Æ°á»£c cháº¥p nháº­n'
  );
});

console.log('\n[4] PaymentRequest Authenticity');

console.log(
  '    â†’ X.509 + RSA Ä‘Æ°á»£c kiá»ƒm tra qua wallet integration flow.'
);

console.log('\n' + '='.repeat(70));
console.log('Káº¾T QUáº¢ SECURITY TEST');
console.log('='.repeat(70));

console.log(`âœ“ PASS: ${passed}`);
console.log(`âœ— FAIL: ${failed}`);
console.log(`TOTAL : ${passed + failed}`);

if (failed === 0) {
  console.log('\nTáº¥t cáº£ validator security test Ä‘Ã£ PASS.');
} else {
  console.log('\nCÃ³ security test FAILED â€” cáº§n kiá»ƒm tra láº¡i.');
}

console.log('='.repeat(70));

process.exitCode = failed === 0 ? 0 : 1;
