import test from 'node:test';
import assert from 'node:assert/strict';
import {
  decodeMigrationData,
  decodeMigrationUri,
  parseOtpauthUri,
  buildTxt,
  bytesToBase32,
  entryLabel,
} from '../migration.js';

// A Google Authenticator style payload: secret "Hello!" plus four bytes,
// account "Example:alice@google.com", issuer "Example", TOTP.
const SAMPLE = 'CjEKCkhlbGxvId6tvu8SGEV4YW1wbGU6YWxpY2VAZ29vZ2xlLmNvbRoHRXhhbXBsZTAC';

test('base32 matches RFC 4648', () => {
  const enc = (s) => bytesToBase32(new TextEncoder().encode(s));
  assert.equal(enc(''), '');
  assert.equal(enc('f'), 'MY');
  assert.equal(enc('fo'), 'MZXQ');
  assert.equal(enc('foo'), 'MZXW6');
  assert.equal(enc('foob'), 'MZXW6YQ');
  assert.equal(enc('fooba'), 'MZXW6YTB');
  assert.equal(enc('foobar'), 'MZXW6YTBOI');
});

test('decodes a Google Authenticator export', () => {
  const decoded = decodeMigrationUri(`otpauth-migration://offline?data=${SAMPLE}`);
  assert.equal(decoded.entries.length, 1);
  const entry = decoded.entries[0];
  assert.equal(entry.type, 'TOTP');
  assert.equal(entry.algorithm, 'SHA1');
  assert.equal(entry.digits, 6);
  assert.equal(entry.issuer, 'Example');
  assert.equal(entry.name, 'Example:alice@google.com');
  assert.equal(entry.secret, 'JBSWY3DPEHPK3PXP');
  assert.equal(entry.supported, true);
});

test('rejects a payload without accounts', () => {
  assert.throws(() => decodeMigrationData('CAE='), /does not contain any accounts/);
});

test('marks SHA256 / 8-digit entries as unsupported', () => {
  const payload = new Uint8Array([
    0x0a, 0x15,
    0x0a, 0x03, 0x66, 0x6f, 0x6f,
    0x12, 0x03, 0x61, 0x40, 0x62,
    0x1a, 0x03, 0x49, 0x73, 0x73,
    0x20, 0x02, 0x28, 0x02, 0x30, 0x02,
    0x10, 0x01, 0x18, 0x01, 0x20, 0x00, 0x28, 0x07,
  ]);
  const base64 = Buffer.from(payload).toString('base64');
  const entry = decodeMigrationData(base64).entries[0];
  assert.equal(entry.secret, 'MZXW6');
  assert.equal(entry.algorithm, 'SHA256');
  assert.equal(entry.digits, 8);
  assert.equal(entry.supported, false);
  assert.match(entry.reason, /SHA256/);

  const txt = buildTxt([entry]);
  const uriLines = txt.split('\n').filter((l) => l.startsWith('otpauth://'));
  assert.equal(uriLines.length, 0);
  assert.match(txt, /1 key\(s\) were omitted/);
});

test('round-trips a supported 8-digit TOTP entry through the TXT', () => {
  const original = parseOtpauthUri(
    'otpauth://totp/Example:alice?secret=mzxw6ytboi&issuer=Example&algorithm=SHA1&digits=8&period=30'
  );
  assert.equal(original.supported, true);
  assert.equal(entryLabel(original), 'Example: alice');

  const txt = buildTxt([original]);
  const line = txt.split('\n').find((l) => l.startsWith('otpauth://'));
  const roundTripped = parseOtpauthUri(line);
  assert.equal(roundTripped.secret, 'MZXW6YTBOI');
  assert.equal(roundTripped.digits, 8);
  assert.equal(roundTripped.type, 'TOTP');
  assert.equal(roundTripped.issuer, 'Example');
  assert.equal(entryLabel(roundTripped), 'Example: alice');
});

test('keeps HOTP counters', () => {
  const txt = buildTxt([
    parseOtpauthUri('otpauth://hotp/GitHub:alice?secret=MZXW6YTBOI&counter=12'),
  ]);
  const line = txt.split('\n').find((l) => l.startsWith('otpauth://'));
  assert.match(line, /counter=12/);
  const entry = parseOtpauthUri(line);
  assert.equal(entry.type, 'HOTP');
  assert.equal(entry.counter, 12);
});
