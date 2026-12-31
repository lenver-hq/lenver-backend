import { Injectable } from '@nestjs/common';
import { assertAppleAuthenticationAllowed } from '../../common/synthetic-staging';
import { AppleApiClient, type AppleRevocationResult } from './apple-api.client';
import { AppleAuthError } from './apple-auth.errors';
import { AppleClientSecretService } from './apple-client-secret.service';
import { AppleIdentityTokenVerifier } from './apple-identity-token.verifier';
import { AuthConfig } from './auth.config';

export interface AppleAuthorizationExchange {
  subject: string;
  refreshToken: string;
  issuedAt: number;
  email?: string;
  isPrivateEmail: boolean;
}

@Injectable()
export class AppleTokenService {
  constructor(
    private readonly api: AppleApiClient,
    private readonly clientSecrets: AppleClientSecretService,
    private readonly identityTokens: AppleIdentityTokenVerifier,
    private readonly config: AuthConfig,
  ) {}

  async exchangeAuthorizationCode(
    identityToken: string,
    authorizationCode: string,
    nonce: string,
  ): Promise<AppleAuthorizationExchange> {
    if (!authorizationCode) throw rejectedAuthorizationCode();

    const originalIdentity = await this.identityTokens.verify(
      identityToken,
      nonce,
    );
    const response = await this.api.exchangeAuthorizationCode(
      authorizationCode,
      this.config.appleClientId,
      this.clientSecrets.generate(),
    );
    const exchangedIdentity = await this.identityTokens.verifyTokenResponse(
      response.idToken,
      nonce,
    );
    if (exchangedIdentity.subject !== originalIdentity.subject) {
      throw invalidIdentityToken();
    }
    if (
      originalIdentity.email &&
      exchangedIdentity.email &&
      originalIdentity.email !== exchangedIdentity.email
    ) {
      throw invalidIdentityToken();
    }

    const identityWithEmail = originalIdentity.email
      ? originalIdentity
      : exchangedIdentity;

    return {
      subject: originalIdentity.subject,
      refreshToken: response.refreshToken,
      issuedAt: originalIdentity.issuedAt,
      email: identityWithEmail.email,
      isPrivateEmail: identityWithEmail.isPrivateEmail ?? false,
    };
  }

  async revokeStagingRefreshToken(
    refreshToken: string,
  ): Promise<AppleRevocationResult> {
    try {
      assertAppleAuthenticationAllowed();
      const clientId = this.config.appleClientId;
      if (clientId !== 'com.ferrari.lenver.staging') return 'indeterminate';
      return await this.api.revokeRefreshToken(
        refreshToken,
        clientId,
        this.clientSecrets.generate(),
      );
    } catch {
      return 'indeterminate';
    }
  }

  async validateRefreshToken(
    refreshToken: string,
    expectedSubject: string,
  ): Promise<void> {
    const response = await this.api.validateRefreshToken(
      refreshToken,
      this.config.appleClientId,
      this.clientSecrets.generate(),
    );
    const identity = await this.identityTokens.verifyRefreshToken(
      response.idToken,
    );
    if (identity.subject !== expectedSubject)
      throw new AppleAuthError(
        'INVALID_IDENTITY_TOKEN',
        'Invalid Apple identity token',
      );
  }
}

function rejectedAuthorizationCode(): AppleAuthError {
  return new AppleAuthError(
    'APPLE_AUTHORIZATION_CODE_REJECTED',
    'Apple authorization code was rejected',
  );
}

function invalidIdentityToken(): AppleAuthError {
  return new AppleAuthError(
    'INVALID_IDENTITY_TOKEN',
    'Invalid Apple identity token',
  );
}
