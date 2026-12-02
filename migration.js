/*
 * Google Authenticator export decoding for sym2fa.
 *
 * The export QR contains an otpauth-migration:// URI whose data= parameter is
 * a base64 encoded protobuf:
 *
 *   message MigrationPayload {
 *     repeated OtpParameters otp_parameters = 1;
 *     int32 version = 2;
 *     int32 batch_size = 3;
 *     int32 batch_index = 4;
 *     int32 batch_id = 5;
 *   }
 *   message OtpParameters {
 *     bytes secret = 1;
 *     string name = 2;
 *     string issuer = 3;
 *     Algorithm algorithm = 4;  // 1 SHA1, 2 SHA256, 3 SHA512, 4 MD5
 *     DigitCount digits = 5;    // 1 SIX, 2 EIGHT
 *     OtpType type = 6;         // 1 HOTP, 2 TOTP
 *     int64 counter = 7;
 *   }
 *
 * Everything runs locally. No secret is ever sent anywhere.
 */

const ALGORITHMS = { 0: 'SHA1', 1: 'SHA1', 2: 'SHA256', 3: 'SHA512', 4: 'MD5' };
const DIGITS = { 0: 6, 1: 6, 2: 8 };
const TYPES = { 0: 'TOTP', 1: 'HOTP', 2: 'TOTP' };

export function base64ToBytes(input) {
  let text = String(input).replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
  while (text.length % 4 !== 0) text += '=';
  const binary = atob(text);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

export function bytesToBase32(bytes) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0;
  let value = 0;
  let output = '';
  for (let i = 0; i < bytes.length; i++) {
    value = (value << 8) | bytes[i];
    bits += 8;
    while (bits >= 5) {
      output += alphabet[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
    // Drop the bits already emitted, otherwise the 32-bit shift overflows.
    value &= (1 << bits) - 1;
  }
  if (bits > 0) output += alphabet[(value << (5 - bits)) & 31];
  return output;
}

function readVarint(bytes, start) {
  let result = 0;
  let shift = 0;
  let pos = start;
  while (pos < bytes.length) {
    const b = bytes[pos++];
    result += (b & 0x7f) * Math.pow(2, shift);
    if ((b & 0x80) === 0) return { value: result, pos };
    shift += 7;
    if (shift > 56) throw new Error('protobuf varint too long');
  }
  throw new Error('truncated protobuf varint');
}

function parseFields(bytes) {
  const fields = [];
  let pos = 0;
  while (pos < bytes.length) {
    const key = readVarint(bytes, pos);
    pos = key.pos;
    const field = Math.floor(key.value / 8);
    const wire = key.value % 8;
    if (wire === 0) {
      const v = readVarint(bytes, pos);
      pos = v.pos;
      fields.push({ field, wire, value: v.value });
    } else if (wire === 2) {
      const len = readVarint(bytes, pos);
      pos = len.pos;
      const end = pos + len.value;
      if (end > bytes.length) throw new Error('truncated protobuf field');
      fields.push({ field, wire, value: bytes.subarray(pos, end) });
      pos = end;
    } else if (wire === 1) {
      pos += 8;
    } else if (wire === 5) {
      pos += 4;
    } else {
      throw new Error('unsupported protobuf wire type');
    }
  }
  return fields;
}

function utf8(bytes) {
  try {
    return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  } catch (e) {
    return '';
  }
}

function decodeOtpParameters(bytes) {
  const values = {};
  for (const f of parseFields(bytes)) {
    if (f.field >= 1 && f.field <= 7) values[f.field] = f.value;
  }
  const secret = values[1] ? bytesToBase32(values[1]) : '';
  const name = values[2] ? utf8(values[2]).trim() : '';
  const issuer = values[3] ? utf8(values[3]).trim() : '';
  const algorithm = ALGORITHMS[values[4] || 0] || `UNKNOWN(${values[4]})`;
  const digits = DIGITS[values[5] || 0] || 0;
  const type = TYPES[values[6] || 0] || 'TOTP';
  const counter = values[7] || 0;
  return withSupport({ secret, name, issuer, algorithm, digits, type, counter });
}

function withSupport(entry) {
  let reason = '';
  if (!entry.secret) reason = 'missing secret';
  else if (entry.algorithm !== 'SHA1') {
    reason = `uses ${entry.algorithm}; sym2fa only generates SHA1`;
  } else if (entry.digits !== 6 && entry.digits !== 8) {
    reason = `uses ${entry.digits || '?'} digits; sym2fa only generates 6 or 8`;
  }
  return { ...entry, supported: reason === '', reason };
}

export function decodeMigrationData(data) {
  const payload = parseFields(base64ToBytes(data));
  const entries = [];
  let version = 0;
  let batchSize = 1;
  let batchIndex = 0;
  let batchId = 0;
  for (const f of payload) {
    if (f.field === 1 && f.wire === 2) {
      entries.push(decodeOtpParameters(f.value));
    } else if (f.field === 2) version = f.value;
    else if (f.field === 3) batchSize = f.value;
    else if (f.field === 4) batchIndex = f.value;
    else if (f.field === 5) batchId = f.value;
  }
  if (entries.length === 0) throw new Error('The QR code does not contain any accounts');
  return { version, batchSize, batchIndex, batchId, entries };
}

export function decodeMigrationUri(uri) {
  const text = String(uri).trim();
  const match = /^otpauth-migration:\/\/[^?]*\?(.*)$/i.exec(text);
  if (!match) throw new Error('Not an otpauth-migration:// link');
  let data = null;
  for (const part of match[1].split('&')) {
    const eq = part.indexOf('=');
    const key = decodeURIComponent(eq < 0 ? part : part.slice(0, eq));
    if (key === 'data') {
      data = decodeURIComponent(eq < 0 ? '' : part.slice(eq + 1));
      break;
    }
  }
  if (!data) throw new Error('The link has no data= parameter');
  return decodeMigrationData(data);
}

export function parseOtpauthUri(uri) {
  const text = String(uri).trim();
  const match = /^otpauth:\/\/(totp|hotp)\/([^?]*)(?:\?(.*))?$/i.exec(text);
  if (!match) throw new Error('Not an otpauth:// link');
  const type = match[1].toUpperCase();
  const params = {};
  const query = match[3] || '';
  for (const part of query.split('&')) {
    const eq = part.indexOf('=');
    if (eq < 0) continue;
    params[decodeURIComponent(part.slice(0, eq))] = decodeURIComponent(part.slice(eq + 1));
  }
  const label = decodeURIComponent(match[2]);
  let name = label;
  let issuer = params.issuer || '';
  const colon = label.indexOf(':');
  if (colon >= 0) {
    if (!issuer) issuer = label.slice(0, colon).trim();
    name = label.slice(colon + 1).trim();
  }
  return withSupport({
    secret: (params.secret || '').replace(/[\s=-]/g, '').toUpperCase(),
    name,
    issuer,
    algorithm: (params.algorithm || 'SHA1').toUpperCase(),
    digits: Number(params.digits || 6),
    type,
    counter: Number(params.counter || 0),
  });
}

export function entryLabel(entry) {
  if (entry.issuer && entry.name) {
    if (entry.name.startsWith(entry.issuer + ':')) return entry.name;
    return `${entry.issuer}: ${entry.name}`;
  }
  return entry.issuer || entry.name || 'Sin nombre';
}

export function toOtpauthUri(entry) {
  const label = encodeURIComponent(entryLabel(entry));
  const params = [`secret=${entry.secret}`];
  if (entry.issuer) params.push(`issuer=${encodeURIComponent(entry.issuer)}`);
  params.push(`algorithm=${encodeURIComponent(entry.algorithm)}`);
  params.push(`digits=${entry.digits}`);
  if (entry.type === 'HOTP') {
    params.push(`counter=${entry.counter || 0}`);
  } else {
    params.push('period=30');
  }
  return `otpauth://${entry.type.toLowerCase()}/${label}?${params.join('&')}`;
}

export function buildTxt(entries) {
  const supported = entries.filter((e) => e.supported);
  const skipped = entries.length - supported.length;
  const lines = [
    '# sym2fa key export',
    '# One otpauth:// URI per line. Keep this file private; it contains your secrets.',
    `# ${supported.length} key(s) for sym2fa.`,
  ];
  if (skipped > 0) {
    lines.push(`# ${skipped} key(s) were omitted because sym2fa only generates SHA1 6/8-digit codes.`);
  }
  for (const entry of supported) lines.push(toOtpauthUri(entry));
  return lines.join('\n') + '\n';
}
