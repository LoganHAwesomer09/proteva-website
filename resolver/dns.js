// Minimal DNS wire-format helpers for a DNS-over-HTTPS filter (RFC 1035, RFC 8484).
// Only what the filter needs: read the single question of a query, and build a
// "blocked" or "refused" answer. Everything else is passed to the upstream resolver.
// No Node-only APIs, so this runs on Vercel, Cloudflare Workers, or a plain server.

export const TYPE = { A: 1, AAAA: 28 };
const MAX_MESSAGE = 4096;

// Returns { id, name, type, qclass, end } or null when the query is not one we can read.
export function parseQuery(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length < 17 || bytes.length > MAX_MESSAGE) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const flags = view.getUint16(2);
  if (flags & 0x8000) return null; // a response, not a query
  if (view.getUint16(4) !== 1) return null; // exactly one question
  const labels = [];
  let offset = 12, length = 0;
  for (;;) {
    if (offset >= bytes.length) return null;
    const size = bytes[offset++];
    if (size === 0) break;
    if (size > 63 || offset + size > bytes.length) return null; // no compression in questions
    length += size + 1;
    if (length > 254) return null;
    let label = '';
    for (let i = 0; i < size; i++) {
      const c = bytes[offset + i];
      label += String.fromCharCode(c >= 65 && c <= 90 ? c + 32 : c);
    }
    labels.push(label);
    offset += size;
  }
  if (offset + 4 > bytes.length) return null;
  return { id: view.getUint16(0), flags, name: labels.join('.'), type: view.getUint16(offset), qclass: view.getUint16(offset + 2), end: offset + 4 };
}

function header(query, parsed, rcode, answers) {
  const out = new Uint8Array(12);
  const view = new DataView(out.buffer);
  view.setUint16(0, parsed.id);
  // QR=1, keep opcode and RD from the query, RA=1.
  view.setUint16(2, 0x8000 | (parsed.flags & 0x7900) | 0x0080 | rcode);
  view.setUint16(4, 1);
  view.setUint16(6, answers);
  return out;
}
function join(parts) {
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let offset = 0;
  for (const part of parts) { out.set(part, offset); offset += part.length; }
  return out;
}

// A blocked name resolves to 0.0.0.0 / :: so the page cannot load. Other record types
// get an empty answer. The short TTL lets a later unblock take effect quickly.
export function blockedResponse(query, parsed, ttl = 60) {
  const question = query.subarray(12, parsed.end);
  const isA = parsed.type === TYPE.A && parsed.qclass === 1;
  const isAAAA = parsed.type === TYPE.AAAA && parsed.qclass === 1;
  if (!isA && !isAAAA) return join([header(query, parsed, 0, 0), question]);
  const size = isA ? 4 : 16;
  const answer = new Uint8Array(12 + size);
  const view = new DataView(answer.buffer);
  view.setUint16(0, 0xc00c); // pointer to the question name
  view.setUint16(2, parsed.type);
  view.setUint16(4, 1);
  view.setUint32(6, ttl);
  view.setUint16(10, size); // address bytes stay zero
  return join([header(query, parsed, 0, 1), question, answer]);
}

export function refusedResponse(query, parsed) {
  return join([header(query, parsed, 5, 0), query.subarray(12, parsed.end)]);
}
export function serverFailureResponse(query, parsed) {
  return join([header(query, parsed, 2, 0), query.subarray(12, parsed.end)]);
}

// RFC 8484 GET requests carry the query as unpadded base64url in ?dns=.
export function decodeBase64Url(text) {
  if (typeof text !== 'string' || !/^[A-Za-z0-9_-]{1,6000}$/.test(text)) return null;
  const base64 = text.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - text.length % 4) % 4);
  try {
    const binary = atob(base64);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
    return out;
  } catch { return null; }
}
