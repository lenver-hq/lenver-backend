import { Injectable } from '@nestjs/common';
import { closeSync, constants, fstatSync, openSync, readFileSync } from 'node:fs';
import { isAbsolute } from 'node:path';
import { AppleAuthError, AppleSigningStartupError } from './apple-auth.errors';
import {
  isAuthorizedRenderAppleSecret,
  readRenderAppleSecretFile,
} from './render-apple-secret-file';

@Injectable()
export class AuthConfig {
  readonly jwtSecret = this.required('JWT_ACCESS_SECRET', 32);
  readonly jwtIssuer = this.required('JWT_ISSUER');
  readonly jwtAudience = this.required('JWT_AUDIENCE');
  readonly accessTokenSeconds = 15 * 60;
  readonly refreshTokenSeconds = 30 * 24 * 60 * 60;

  get appleClientId(): string {
    const environment = this.requiredAppleValue('LENVER_APPLE_ENVIRONMENT');
    const clientId = this.requiredAppleValue('APPLE_CLIENT_ID');
    if (
      (environment === 'staging' &&
        clientId === 'com.ferrari.lenver.staging') ||
      (environment === 'production' && clientId === 'com.ferrari.lenver')
    ) {
      return clientId;
    }
    throw new AppleAuthError(
      'INVALID_APPLE_CONFIGURATION',
      'APPLE_CLIENT_ID must match the native App ID for LENVER_APPLE_ENVIRONMENT',
    );
  }

  get appleTeamId(): string {
    return this.appleIdentifier('APPLE_TEAM_ID');
  }

  get appleKeyId(): string {
    return this.appleIdentifier('APPLE_KEY_ID');
  }

  get applePrivateKeyP8(): string {
    const file = process.env.APPLE_PRIVATE_KEY_P8_FILE;
    if (file !== undefined) {
      if (!isAbsolute(file) || process.env.APPLE_PRIVATE_KEY_P8 !== undefined)
        throw invalidAppleKeyReference();
      let descriptor: number | undefined;
      try {
        if (isAuthorizedRenderAppleSecret(file, process.env))
          return readRenderAppleSecretFile();
        descriptor = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW);
        const info = fstatSync(descriptor);
        if (!info.isFile() || info.size < 1 || info.size > 16_384 || (info.mode & 0o022))
          throw invalidAppleKeyReference();
        return readFileSync(descriptor, 'utf8').replace(/\\n/g, '\n');
      } catch (error) {
        if (error instanceof AppleSigningStartupError) {
          throw new AppleSigningStartupError(
            error.stage,
            invalidAppleKeyReference().message,
          );
        }
        throw invalidAppleKeyReference();
      } finally {
        if (descriptor !== undefined) closeSync(descriptor);
      }
    }
    const value = process.env.APPLE_PRIVATE_KEY_P8;
    if (!value || value.trim().length === 0) {
      throw new AppleAuthError(
        'INVALID_APPLE_CONFIGURATION',
        'APPLE_PRIVATE_KEY_P8 is required',
      );
    }
    return value.replace(/\\n/g, '\n');
  }

  get appleRefreshTokenEncryptionKey(): Buffer {
    const value = this.requiredAppleValue('APPLE_REFRESH_TOKEN_ENCRYPTION_KEY');
    if (!/^[A-Za-z0-9_-]+$/.test(value)) {
      throw invalidAppleEncryptionKey();
    }

    const key = Buffer.from(value, 'base64url');
    if (key.length !== 32 || key.toString('base64url') !== value) {
      throw invalidAppleEncryptionKey();
    }
    return key;
  }

  private required(name: string, minimumLength = 1): string {
    const value = process.env[name];

    if (!value || value.length < minimumLength) {
      throw new Error(
        `${name} is required and must contain at least ${minimumLength} characters`,
      );
    }

    return value;
  }

  private requiredAppleValue(name: string): string {
    const value = process.env[name];

    if (!value || value.trim().length === 0 || value !== value.trim()) {
      throw new AppleAuthError(
        'INVALID_APPLE_CONFIGURATION',
        `${name} is required and must not contain surrounding whitespace`,
      );
    }

    return value;
  }

  private appleIdentifier(name: string): string {
    const value = this.requiredAppleValue(name);
    if (!/^[A-Za-z0-9]{10}$/.test(value)) {
      throw new AppleAuthError(
        'INVALID_APPLE_CONFIGURATION',
        `${name} must be a 10-character alphanumeric identifier`,
      );
    }

    return value;
  }
}

function invalidAppleKeyReference(): AppleAuthError {
  return new AppleAuthError(
    'INVALID_APPLE_CONFIGURATION',
    'Apple private key reference is invalid',
  );
}

function invalidAppleEncryptionKey(): AppleAuthError {
  return new AppleAuthError(
    'INVALID_APPLE_CONFIGURATION',
    'APPLE_REFRESH_TOKEN_ENCRYPTION_KEY must be an unpadded Base64URL-encoded 32-byte key',
  );
}
