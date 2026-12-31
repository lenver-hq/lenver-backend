import {
  createHash,
  createPrivateKey,
  createPublicKey,
  sign,
  verify,
  type KeyObject,
} from 'node:crypto';

export type SignedDocument = Record<string, unknown> & { signature: string };

export class RecoveryEvidenceError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'RecoveryEvidenceError';
  }
}

export function canonicalJson(value: unknown): string {
  if (Array.isArray(value))
    return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  if (value && typeof value === 'object') {
    const record = value as Record<string, unknown>;
    return `{${Object.keys(record)
      .filter((key) => record[key] !== undefined)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key])}`)
      .join(',')}}`;
  }
  return JSON.stringify(value) ?? 'null';
}

export function digestDocument(value: unknown): string {
  return createHash('sha256').update(canonicalJson(value)).digest('hex');
}

export function keyIdFor(publicKey: string | KeyObject): string {
  const key =
    typeof publicKey === 'string' ? createPublicKey(publicKey) : publicKey;
  if (key.asymmetricKeyType !== 'ed25519')
    throw new RecoveryEvidenceError('Recovery signatures require Ed25519 keys');
  return createHash('sha256')
    .update(key.export({ format: 'der', type: 'spki' }))
    .digest('hex')
    .slice(0, 24);
}

export function signDocument<T extends Record<string, unknown>>(
  body: T,
  privateKey: string | KeyObject,
): T & { signature: string } {
  const key =
    typeof privateKey === 'string' ? createPrivateKey(privateKey) : privateKey;
  if (key.asymmetricKeyType !== 'ed25519')
    throw new RecoveryEvidenceError('Recovery signatures require Ed25519 keys');
  return {
    ...body,
    signature: sign(null, Buffer.from(canonicalJson(body)), key).toString(
      'base64',
    ),
  };
}

export function verifyDocument(
  document: SignedDocument,
  publicKey: string | KeyObject,
): boolean {
  if (typeof document.signature !== 'string') return false;
  const key =
    typeof publicKey === 'string' ? createPublicKey(publicKey) : publicKey;
  const { signature, ...body } = document;
  try {
    const signatureBytes = Buffer.from(signature, 'base64');
    return (
      signatureBytes.length === 64 &&
      signatureBytes.toString('base64') === signature &&
      verify(null, Buffer.from(canonicalJson(body)), key, signatureBytes)
    );
  } catch {
    return false;
  }
}
