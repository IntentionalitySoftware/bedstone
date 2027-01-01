/** Byte checks on public keys and signatures that run before any platform importer (§3.1, §3.5). */

function toBigInt(bytes: Uint8Array): bigint {
  let hex = "0x0";
  for (const byte of bytes) hex += byte.toString(16).padStart(2, "0");
  return BigInt(hex);
}

function toBigIntLittleEndian(bytes: Uint8Array): bigint {
  return toBigInt(Uint8Array.from(bytes).reverse());
}

export interface Curve {
  /** Coordinate and scalar length in bytes. */
  readonly size: number;
  readonly p: bigint;
  readonly b: bigint;
  /** Group order. */
  readonly n: bigint;
}

export const P256: Curve = {
  size: 32,
  p: 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn,
  b: 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn,
  n: 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n,
};

export const P384: Curve = {
  size: 48,
  p: 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffffn,
  b: 0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aefn,
  n: 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n,
};

/** An uncompressed SEC1 point with both coordinates in the field, on the curve. */
export function isUncompressedPoint(curve: Curve, key: Uint8Array): boolean {
  if (key.length !== 1 + 2 * curve.size || key[0] !== 0x04) return false;
  const x = toBigInt(key.subarray(1, 1 + curve.size));
  const y = toBigInt(key.subarray(1 + curve.size));
  const { p, b } = curve;
  return x < p && y < p && (y * y - (x * x * x - 3n * x + b)) % p === 0n;
}

/** `r` and `s` of an IEEE P1363 signature are both in [1, n - 1]. */
export function isScalarPairInRange(curve: Curve, signature: Uint8Array): boolean {
  const r = toBigInt(signature.subarray(0, curve.size));
  const s = toBigInt(signature.subarray(curve.size));
  return r > 0n && r < curve.n && s > 0n && s < curve.n;
}

/** Reads one strict DER INTEGER as a big-endian scalar of `size` bytes, or returns undefined. */
function readDerScalar(curve: Curve, der: Uint8Array, at: number): { scalar: Uint8Array; end: number } | undefined {
  const length = der[at + 1];
  if (der[at] !== 0x02 || length === undefined || length === 0 || length >= 0x80) return undefined;
  const end = at + 2 + length;
  if (end > der.length) return undefined;
  const body = der.subarray(at + 2, end);
  if (body[0]! >= 0x80) return undefined;
  if (body[0] === 0 && (body.length === 1 || body[1]! < 0x80)) return undefined;
  const value = toBigInt(body);
  if (value === 0n || value >= curve.n) return undefined;
  const digits = body[0] === 0 ? body.subarray(1) : body;
  const scalar = new Uint8Array(curve.size);
  scalar.set(digits, curve.size - digits.length);
  return { scalar, end };
}

/** Strict DER `SEQUENCE { INTEGER r, INTEGER s }` to fixed-length `r || s` (§3.6), or undefined. */
export function derToFixed(curve: Curve, der: Uint8Array): Uint8Array | undefined {
  if (der[0] !== 0x30 || der[1] === undefined || der[1] >= 0x80 || der[1] !== der.length - 2) return undefined;
  const r = readDerScalar(curve, der, 2);
  const s = r && readDerScalar(curve, der, r.end);
  if (!r || !s || s.end !== der.length) return undefined;
  const out = new Uint8Array(2 * curve.size);
  out.set(r.scalar, 0);
  out.set(s.scalar, curve.size);
  return out;
}

export function fixedToDer(signature: Uint8Array): Uint8Array {
  const size = signature.length / 2;
  const integer = (scalar: Uint8Array): number[] => {
    let start = 0;
    while (start < scalar.length - 1 && scalar[start] === 0) start++;
    const digits = [...scalar.subarray(start)];
    if (digits[0]! >= 0x80) digits.unshift(0);
    return [0x02, digits.length, ...digits];
  };
  const body = [...integer(signature.subarray(0, size)), ...integer(signature.subarray(size))];
  return Uint8Array.from([0x30, body.length, ...body]);
}

const ED_P = (1n << 255n) - 19n;
const ED_L = (1n << 252n) + 27742317777372353535851937790883648493n;
const ED_D = 37095705934669439343138083508754565189542113879843219016388785533085940283555n;

const SMALL_ORDER_POINTS: ReadonlySet<string> = new Set([
  "0100000000000000000000000000000000000000000000000000000000000000",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0000000000000000000000000000000000000000000000000000000000000080",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
]);

/** The eight canonical encodings of small-order Ed25519 points (§3.1). */
export function isSmallOrderEncoding(point: Uint8Array): boolean {
  let hex = "";
  for (const byte of point) hex += byte.toString(16).padStart(2, "0");
  return SMALL_ORDER_POINTS.has(hex);
}

function powMod(base: bigint, exponent: bigint, modulus: bigint): bigint {
  let result = 1n;
  let square = base % modulus;
  for (let e = exponent; e > 0n; e >>= 1n) {
    if (e & 1n) result = (result * square) % modulus;
    square = (square * square) % modulus;
  }
  return result;
}

/** A canonical encoding of an Ed25519 point whose order is not small (§3.1). */
export function isEd25519PublicKey(key: Uint8Array): boolean {
  if (key.length !== 32 || isSmallOrderEncoding(key)) return false;
  const y = toBigIntLittleEndian(key) & ((1n << 255n) - 1n);
  if (y >= ED_P) return false;
  // x^2 = u / v is a square exactly when u * v is. u = 0 means x = 0, and those points are small-order:
  // the two with a clear sign bit are in the list, and the two with it set are not valid encodings.
  const u = (y * y - 1n + ED_P) % ED_P;
  const v = (ED_D * y * y + 1n) % ED_P;
  return u !== 0n && powMod((u * v) % ED_P, (ED_P - 1n) / 2n, ED_P) === 1n;
}

/** `S` of an Ed25519 signature is below the group order (§3.5). */
export function isReducedEd25519Scalar(signature: Uint8Array): boolean {
  return toBigIntLittleEndian(signature.subarray(32, 64)) < ED_L;
}
