const test = require('node:test');
const assert = require('node:assert/strict');
const {
  ENTITY_TYPES,
  REDACTION_MODES,
  isValidLuhn,
  detectEntities,
  sanitizeText,
} = require('../js/sanitizer.js');
const { SAMPLES } = require('../js/samples.js');

test('Luhn validation accepts valid cards and rejects random 16-digit strings', () => {
  assert.equal(isValidLuhn('4532-0155-7890-1230'), true);
  assert.equal(isValidLuhn('5412 7512 3412 3452'), true);
  assert.equal(isValidLuhn('4111111111111111'), true);
  // Off-by-one checksum failure
  assert.equal(isValidLuhn('4532-0155-7890-1234'), false);
  // Random 16-digit numeric strings
  assert.equal(isValidLuhn('9876543210987654'), false);
  assert.equal(isValidLuhn('8812-4490-1123-9901'), false);
  // Repeated zeros should be rejected
  assert.equal(isValidLuhn('0000000000000000'), false);
  // Too short
  assert.equal(isValidLuhn('123456789012'), false);
});

test('Detects all 6 mandatory PII categories accurately', () => {
  const input = [
    'Email: alice.verma+work@corp.co.in',
    'Phone: +91 98765 43210',
    'IP: 192.168.10.25',
    'PAN: ABCDE1234F',
    'Aadhaar: 4829 6153 7042',
    'Card: 4532-0155-7890-1230',
  ].join('\n');

  const res = detectEntities(input);
  assert.equal(res.counts.EMAIL, 1);
  assert.equal(res.counts.PHONE, 1);
  assert.equal(res.counts.IP_ADDRESS, 1);
  assert.equal(res.counts.PAN, 1);
  assert.equal(res.counts.AADHAAR, 1);
  assert.equal(res.counts.CREDIT_CARD, 1);
  assert.equal(res.counts.total, 6);
});

test('Prevents false positives on non-Luhn 16-digit numbers, invalid IPs, and version strings', () => {
  const input = [
    'Order ID: 4532-0155-7890-1234',
    'Tracking: 9876543210987654',
    'Invalid IP: 999.168.1.1',
    'Version: v2.14.0.1',
    'Date: 2026-11-27',
  ].join('\n');

  const res = detectEntities(input);
  assert.equal(res.counts.total, 0);
  assert.equal(res.luhnRejected.length, 2);
});

test('Full Mask redaction replaces all detected entities with [REDACTED]', () => {
  const input = 'User a@b.com PAN ABCDE1234F Card 4532-0155-7890-1230';
  const res = sanitizeText(input, { mode: REDACTION_MODES.FULL });
  assert.equal(res.sanitizedText, 'User [REDACTED] PAN [REDACTED] Card [REDACTED]');
});

test('Partial Mask retains verification context', () => {
  const input = [
    'Card: 4532-0155-7890-1230',
    'Aadhaar: 4829-6153-7042',
    'IP: 192.168.14.88',
    'Email: arjun.sharma@fintech.in',
    'PAN: ABCDE1234F',
    'Phone: +91 98765 43210',
  ].join('\n');

  const res = sanitizeText(input, { mode: REDACTION_MODES.PARTIAL });
  assert.match(res.sanitizedText, /XXXX-XXXX-XXXX-1230/);
  assert.match(res.sanitizedText, /XXXX-XXXX-7042/);
  assert.match(res.sanitizedText, /192\.168\.XXX\.XXX/);
  assert.match(res.sanitizedText, /ar\*+@fintech\.in/);
  assert.match(res.sanitizedText, /ABXXXXXX4F/);
  assert.match(res.sanitizedText, /\+XX XXXXX X3210/);
});

test('Consistent Pseudonymization maps recurring entities identically across document', () => {
  const input = [
    'Line 1: arjun@acme.io logged in from 10.0.0.1 with PAN abcde1234f',
    'Line 2: bob@acme.io logged in from 10.0.0.2',
    'Line 3: ARJUN@ACME.IO re-verified PAN ABCDE1234F from 10.0.0.1',
    'Line 4: Phone +91 98765 43210 and 9876543210 belong to same user',
  ].join('\n');

  const res = sanitizeText(input, { mode: REDACTION_MODES.PSEUDONYM });
  const lines = res.sanitizedText.split('\n');
  assert.match(lines[0], /USER_01.*IP_01.*PAN_01/);
  assert.match(lines[1], /USER_02.*IP_02/);
  assert.match(lines[2], /USER_01.*PAN_01.*IP_01/);
  assert.match(lines[3], /PHONE_01 and PHONE_01/);
  assert.equal(res.pseudonymMap.length, 6);
});

test('Default incident_log sample parses cleanly with expected entity counts and Luhn rejections', () => {
  const sample = SAMPLES.incident_log.content;
  const res = sanitizeText(sample, { mode: REDACTION_MODES.PSEUDONYM });
  assert.ok(res.counts.EMAIL >= 3);
  assert.ok(res.counts.CREDIT_CARD === 2);
  assert.ok(res.counts.AADHAAR === 2);
  assert.ok(res.counts.PAN === 3);
  assert.ok(res.counts.IP_ADDRESS >= 4);
  assert.ok(res.counts.PHONE >= 3);
  assert.equal(res.luhnRejected.length, 2);
});

test('CSV sample preserves comma-delimited structure and consistent pseudonyms across rows', () => {
  const csv = SAMPLES.customer_csv.content;
  const res = sanitizeText(csv, { mode: REDACTION_MODES.PSEUDONYM });
  const rows = res.sanitizedText.split('\n');
  assert.equal(rows.length, 5);
  // Header untouched
  assert.equal(rows[0], 'record_id,customer_email,phone,pan,aadhaar,card_or_ref,client_ip');
  // Row 101 and Row 103 share meera.iyer@retailhub.in, phone, PAN, Aadhaar, and IP
  const row101 = rows[1].split(',');
  const row103 = rows[3].split(',');
  assert.equal(row101[1], 'USER_01');
  assert.equal(row103[1], 'USER_01');
  assert.equal(row101[3], row103[3]); // Same PAN placeholder
  assert.equal(row101[4], row103[4]); // Same Aadhaar placeholder (dashed vs undashed normalized)
  assert.equal(row101[6], row103[6]); // Same IP placeholder
  // Row 103 has non-Luhn 4532-0155-7890-1234 which must remain intact
  assert.equal(row103[5], '4532-0155-7890-1234');
});
