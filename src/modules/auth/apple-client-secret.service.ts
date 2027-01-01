import { Injectable } from '@nestjs/common';
import { createPrivateKey, createPublicKey, KeyObject, sign, verify } from 'crypto';
import { AppleSigningStartupError } from './apple-auth.errors';
import { AuthConfig } from './auth.config';

const APPLE_AUDIENCE = 'https://appleid.apple.com';
const CLIENT_SECRET_TTL_SECONDS = 5 * 60;

@Injectable()
export class AppleClientSecretService {
  private signingKey?: KeyObject;

  constructor(private readonly config: AuthConfig) {}

  generate(): string {
    const now = Math.floor(Date.now() / 1_000);
    const header = encodeJson({ alg: 'ES256', kid: this.config.appleKeyId });
    const payload = encodeJson({
      iss: this.config.appleTeamId,
      iat: now,
      exp: now + CLIENT_SECRET_TTL_SECONDS,
      aud: APPLE_AUDIENCE,
      sub: this.config.appleClientId,
    });

    const signature = sign(
      'sha256',
      Buffer.from(`${header}.${payload}`, 'ascii'),
      { key: this.key(), dsaEncoding: 'ieee-p1363' },
    );
    if (signature.length !== 64) throw invalidConfiguration('es256');
    return `${header}.${payload}.${signature.toString('base64url')}`;
  }

  assertStartupSignature(): void {
    const [header, payload, signature] = this.generate().split('.');
    const valid = verify(
      'sha256',
      Buffer.from(`${header}.${payload}`, 'ascii'),
      { key: createPublicKey(this.key()), dsaEncoding: 'ieee-p1363' },
      Buffer.from(signature, 'base64url'),
    );
    if (!valid) throw invalidConfiguration('es256');
  }

  private key(): KeyObject {
    if (this.signingKey) return this.signingKey;

    // Keep protected file validation errors distinct from PEM decoding errors.
    const pem = this.config.applePrivateKeyP8;
    let key: KeyObject;
    try {
      key = createPrivateKey(pem);
    } catch {
      throw invalidConfiguration('pem');
    }
    const curve = key.asymmetricKeyDetails?.namedCurve;
    if (
      key.asymmetricKeyType !== 'ec' ||
      (curve !== 'prime256v1' && curve !== 'P-256')
    ) {
      throw invalidConfiguration('es256');
    }

    this.signingKey = key;
    return key;
  }
}

function encodeJson(value: object): string {
  return Buffer.from(JSON.stringify(value)).toString('base64url');
}

function invalidConfiguration(stage: 'pem' | 'es256'): AppleSigningStartupError {
  return new AppleSigningStartupError(
    stage,
    'Apple private key configuration is invalid',
  );
}
