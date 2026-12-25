// Minimal, strict ASN.1 DER codec for IronRDP RDCleanPath VERSION_1 (3390).
// Pure Node/JS Buffer implementation — zero external dependencies.

export const RDCLEANPATH_VERSION_1 = 3390;

export interface RDCleanPathRequest {
  version: number;
  destination: string;
  proxyAuth: string;
  serverAuth: string;
  preconnectionBlob: string;
  x224ConnectionPdu: Buffer | null;
}

function derLength(len: number): Buffer {
  if (len < 0x80) return Buffer.from([len]);
  if (len <= 0xff) return Buffer.from([0x81, len]);
  if (len <= 0xffff) return Buffer.from([0x82, (len >> 8) & 0xff, len & 0xff]);
  if (len <= 0xffffff) {
    return Buffer.from([0x83, (len >> 16) & 0xff, (len >> 8) & 0xff, len & 0xff]);
  }
  return Buffer.from([
    0x84,
    (len >>> 24) & 0xff,
    (len >> 16) & 0xff,
    (len >> 8) & 0xff,
    len & 0xff,
  ]);
}

function derTlv(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), derLength(content.length), content]);
}

function derInteger(value: number): Buffer {
  let n = Math.max(0, Math.floor(value));
  const bytes: number[] = [];
  if (n === 0) {
    bytes.push(0);
  } else {
    while (n > 0) {
      bytes.unshift(n & 0xff);
      n = Math.floor(n / 256);
    }
    if (bytes[0] & 0x80) bytes.unshift(0);
  }
  return derTlv(0x02, Buffer.from(bytes));
}

function derUtf8(str: string): Buffer {
  return derTlv(0x0c, Buffer.from(str, 'utf8'));
}

function derOctet(buf: Buffer): Buffer {
  return derTlv(0x04, buf);
}

function derSeq(items: Buffer[]): Buffer {
  return derTlv(0x30, Buffer.concat(items));
}

function derCtx(tagNumber: number, content: Buffer): Buffer {
  return derTlv(0xa0 | (tagNumber & 0x1f), content);
}

interface Tlv {
  tag: number;
  value: Buffer;
  nextOffset: number;
}

function readTlv(buf: Buffer, offset: number): Tlv {
  if (offset >= buf.length) throw new Error('Unexpected end of DER input');
  const tag = buf[offset];
  let idx = offset + 1;
  if (idx >= buf.length) throw new Error('Missing DER length');
  let len = buf[idx++];
  if (len & 0x80) {
    const count = len & 0x7f;
    if (count === 0 || count > 4 || idx + count > buf.length) {
      throw new Error('Invalid DER length encoding');
    }
    len = 0;
    for (let i = 0; i < count; i++) {
      len = len * 256 + buf[idx++];
    }
  }
  if (idx + len > buf.length) throw new Error('DER element exceeds buffer bounds');
  return { tag, value: buf.subarray(idx, idx + len), nextOffset: idx + len };
}

function readInteger(buf: Buffer): number {
  const tlv = readTlv(buf, 0);
  if (tlv.tag !== 0x02 || tlv.value.length === 0 || tlv.value.length > 6) {
    throw new Error('Expected DER INTEGER');
  }
  let n = 0;
  for (const byte of tlv.value) {
    n = n * 256 + byte;
  }
  return n;
}

function readUtf8(buf: Buffer): string {
  const tlv = readTlv(buf, 0);
  if (tlv.tag !== 0x0c) throw new Error('Expected DER UTF8String');
  return tlv.value.toString('utf8');
}

function readOctet(buf: Buffer): Buffer {
  const tlv = readTlv(buf, 0);
  if (tlv.tag !== 0x04) throw new Error('Expected DER OCTET STRING');
  return Buffer.from(tlv.value);
}

export function decodeRDCleanPathRequest(raw: Buffer): RDCleanPathRequest {
  const outer = readTlv(raw, 0);
  if (outer.tag !== 0x30) {
    throw new Error('RDCleanPath PDU must be an ASN.1 SEQUENCE');
  }

  let version = 0;
  let destination = '';
  let proxyAuth = '';
  let serverAuth = '';
  let preconnectionBlob = '';
  let x224ConnectionPdu: Buffer | null = null;

  let offset = 0;
  while (offset < outer.value.length) {
    const field = readTlv(outer.value, offset);
    offset = field.nextOffset;
    const ctxClass = field.tag & 0xe0;
    const ctxNum = field.tag & 0x1f;
    if (ctxClass !== 0xa0) continue;

    if (ctxNum === 0) version = readInteger(field.value);
    else if (ctxNum === 2) destination = readUtf8(field.value);
    else if (ctxNum === 3) proxyAuth = readUtf8(field.value);
    else if (ctxNum === 4) serverAuth = readUtf8(field.value);
    else if (ctxNum === 5) preconnectionBlob = readUtf8(field.value);
    else if (ctxNum === 6) x224ConnectionPdu = readOctet(field.value);
  }

  if (version !== RDCLEANPATH_VERSION_1) {
    throw new Error(`Unsupported RDCleanPath version: ${version}`);
  }

  return {
    version,
    destination,
    proxyAuth,
    serverAuth,
    preconnectionBlob,
    x224ConnectionPdu,
  };
}

export function encodeRDCleanPathResponse(params: {
  x224ConfirmPdu: Buffer;
  serverCertChain: Buffer[];
  serverAddr: string;
}): Buffer {
  const fields: Buffer[] = [
    derCtx(0, derInteger(RDCLEANPATH_VERSION_1)),
    derCtx(6, derOctet(params.x224ConfirmPdu)),
    derCtx(7, derSeq(params.serverCertChain.map((c) => derOctet(c)))),
    derCtx(9, derUtf8(params.serverAddr)),
  ];
  return derSeq(fields);
}

export function encodeRDCleanPathError(params: {
  errorCode?: number;
  httpStatusCode?: number;
  wsaLastError?: number;
  tlsAlertCode?: number;
}): Buffer {
  const errFields: Buffer[] = [derCtx(0, derInteger(params.errorCode ?? 1))];
  if (params.httpStatusCode !== undefined) {
    errFields.push(derCtx(1, derInteger(params.httpStatusCode)));
  }
  if (params.wsaLastError !== undefined) {
    errFields.push(derCtx(2, derInteger(params.wsaLastError)));
  }
  if (params.tlsAlertCode !== undefined) {
    errFields.push(derCtx(3, derInteger(params.tlsAlertCode)));
  }
  return derSeq([derCtx(0, derInteger(RDCLEANPATH_VERSION_1)), derCtx(1, derSeq(errFields))]);
}
