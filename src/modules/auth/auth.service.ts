import {
  beginAuthorizedTransaction,
  commitTransaction,
  recoveryEpochContext,
  releaseTransactionClient,
  rollbackTransaction,
  transactionStateIsUncertain,
} from '../../common/database/recovery-epoch-context';
import { isRecoveryEpoch } from '../recovery/recovery-epoch';
import {
  BadRequestException,
  ConflictException,
  ForbiddenException,
  HttpException,
  Inject,
  InternalServerErrorException,
  Injectable,
  ServiceUnavailableException,
  UnauthorizedException,
} from '@nestjs/common';
import {
  createHash,
  createHmac,
  randomBytes,
  randomUUID,
  scrypt as nodeScrypt,
  timingSafeEqual,
} from 'crypto';
import { promisify } from 'util';
import type { PoolClient } from 'pg';
import { isUUID } from 'class-validator';
import { IdentityDatabaseService } from '../../common/database/database.service';
import {
  IdentityMethodReceipt,
  type IdentityMethodAction,
} from './identity-method-receipt';
import { lockHolder, sessionAuthority } from './session-authority';
import { AuthConfig } from './auth.config';
import { AuthMethod, AuthPrincipal, AuthResponse } from './auth.types';
import { AppleAuthError } from './apple-auth.errors';
import { AppleRefreshTokenCipherService } from './apple-refresh-token-cipher.service';
import {
  AppleAuthorizationExchange,
  AppleTokenService,
} from './apple-token.service';
import { AppleAuthenticationDto } from './dto/apple-authentication.dto';
import { CredentialsDto } from './dto/credentials.dto';
import { RecoveryWriterEvidenceService } from '../recovery/recovery-writer-evidence';
import { IdentityRecoveryWitness } from './identity-recovery-witness';
import {
  assertAppleAuthenticationAllowed,
  assertSyntheticIdentityEmail,
  isAuthorizedSyntheticEmail,
  syntheticStagingRequested,
} from '../../common/synthetic-staging';
import { identitySqlWriter, type IdentityWrite } from './identity-sql-writer';

const scrypt = promisify(nodeScrypt);

interface UserRow {
  id: string;
  password_hash: string | null;
}

interface RefreshSessionRow {
  user_id: string;
  auth_identity_id: string | null;
  family_id: string;
  family_expires_at: Date | null;
  expired: boolean;
  revoked_at: Date | null;
}

interface AppleIdentityRefreshRow {
  id: string;
  provider_subject: string;
  provider_refresh_token_ciphertext: string | null;
  validation_due: boolean;
  unlinked_at: Date | null;
  revoked_at: Date | null;
}

interface JwtPayload {
  sub: unknown;
  iss: unknown;
  aud: unknown;
  iat: unknown;
  exp: unknown;
  jti: unknown;
  auth_method?: unknown;
  sid?: unknown;
  authority_epoch?: unknown;
}

interface AuthIdentityRow {
  revoked_at: Date | null;
  unlinked_at: Date | null;
  id: string;
  user_id: string;
}

@Injectable()
export class AuthService {
  // ponytail: backoff is process-local; shared attempt state is needed before scale-out.
  private readonly appleValidationBackoff = new Map<string, number>();
  private readonly appleValidations = new Map<string, Promise<boolean>>();
  constructor(
    private readonly db: IdentityDatabaseService,
    private readonly config: AuthConfig,
    private readonly appleTokens: AppleTokenService,
    private readonly appleRefreshTokens: AppleRefreshTokenCipherService,
    @Inject(RecoveryWriterEvidenceService)
    private readonly recoveryEvidence: RecoveryWriterEvidenceService = new RecoveryWriterEvidenceService(),
  ) {}

  async register(dto: CredentialsDto): Promise<AuthResponse> {
    assertSyntheticIdentityEmail(dto.email);
    const witness = this.identityWitness('auth.register', dto.email, [
      dto.email, dto.password,
    ]);
    const userId = holderIdForRegistration(witness.operationRef);
    const familyId = randomUUID();
    const passwordHash = await this.hashPassword(dto.password);
    const refresh = this.newRefreshToken();

    try {
      const result = await this.holderTransaction(userId, async (client) => {
        await client.query(
          'SELECT pg_advisory_xact_lock(hashtextextended($1, 0))',
          [witness.operationRef],
        );
        await this.recoveryEvidence.assertIdentityNotSuppressed(client, [
          { method: 'password', value: dto.email },
        ]);
        const prior = await witness.read(client, userId);
        if (prior) {
          await witness.reserve(client, userId, prior);
          return { row: prior, replay: true };
        }
        const existing = await client.query(
          'SELECT 1 FROM public.users WHERE email = $1', [dto.email],
        );
        if (existing.rowCount) throw new ConflictException('Email already registered');
        const write = await witness.reserve(client, userId);
        await write(['create_password_user', dto.email, passwordHash]);
        await write(['issue_session', randomUUID(), familyId, refresh.hash, null, null]);
        return {
          row: await witness.record(client, userId, ['registered', familyId, refresh.hash]),
          replay: false,
        };
      });
      await witness.confirm(result.row);
      if (result.replay) throw new ConflictException('Email already registered');
    } catch (error) {
      if (isUsersEmailConflict(error)) {
        throw new ConflictException('Email already registered');
      }
      throw error;
    }

    return this.authResponse(userId, refresh.token, 'password', familyId);
  }

  async login(dto: CredentialsDto, operationId: string = randomUUID()): Promise<AuthResponse> {
    assertSyntheticIdentityEmail(dto.email);
    const result = await this.db.query<UserRow>(
      `SELECT id, password_hash FROM public.users WHERE email = $1`,
      [dto.email],
    );
    const user = result.rows[0];
    const passwordMatches = user?.password_hash
      ? await this.verifyPassword(dto.password, user.password_hash)
      : await this.consumeScrypt(dto.password);

    if (!user || !passwordMatches) {
      throw new UnauthorizedException('Invalid email or password');
    }

    const witness = this.identityWitness('auth.login', [
      user.id, operationId.toLowerCase(),
    ], [dto.email, user.password_hash]);
    const resultWithReceipt = await this.holderTransaction(user.id, async (client) => {
      await this.recoveryEvidence.assertIdentityNotSuppressed(client, [
        { method: 'password', value: dto.email },
      ]);
      const current = await client.query<UserRow>(
        'SELECT id, password_hash FROM public.users WHERE id = $1 AND email = $2',
        [user.id, dto.email],
      );
      if (current.rows[0]?.password_hash !== user.password_hash) {
        throw new UnauthorizedException('Invalid email or password');
      }
      const prior = await witness.read(client, user.id);
      const write = await witness.reserve(client, user.id, prior);
      if (prior) return { row: prior };
      const refresh = this.newRefreshToken();
      const familyId = randomUUID();
      await write(['issue_session', randomUUID(), familyId, refresh.hash, null, null]);
      return {
        row: await witness.record(client, user.id, ['password-session-issued', familyId, refresh.hash]),
        response: this.authResponse(user.id, refresh.token, 'password', familyId),
      };
    });
    await witness.confirm(resultWithReceipt.row);
    if (!resultWithReceipt.response)
      throw new ConflictException({ code: 'FRESH_AUTHENTICATION_REQUIRED' });
    return resultWithReceipt.response;
  }

  async apple(dto: AppleAuthenticationDto): Promise<AuthResponse> {
    assertAppleAuthenticationAllowed();
    try {
      this.appleRefreshTokens.assertConfigured();
      const witness = this.identityWitness('auth.apple', dto.authorizationCode, [
        dto.identityToken, dto.authorizationCode, dto.nonce,
      ]);
      const prior = await witness.read(this.db);
      if (prior) {
        const row = await this.holderTransaction(prior.user_id, async (client) => {
          const current = await witness.read(client, prior.user_id);
          if (!current) throw new ServiceUnavailableException();
          await witness.reserve(client, prior.user_id, current);
          return current;
        });
        await witness.confirm(row);
        throw new UnauthorizedException('Invalid Apple authentication');
      }
      const authorization = await this.appleTokens.exchangeAuthorizationCode(
        dto.identityToken,
        dto.authorizationCode,
        dto.nonce,
      );
      return await this.createAppleSession(authorization, witness);
    } catch (error) {
      if (error instanceof AppleAuthError) this.throwPublicAppleError(error);
      throw error;
    }
  }

  async linkApple(
    principal: AuthPrincipal,
    dto: AppleAuthenticationDto,
    password?: string,
    operationId?: string,
  ): Promise<void> {
    assertAppleAuthenticationAllowed();
    if (principal.authMethod !== 'password') {
      throw new ForbiddenException('Password authentication required');
    }

    const receipt = this.methodReceipt(
      principal,
      operationId,
      'apple_link',
      [dto.identityToken, dto.authorizationCode, dto.nonce, password ?? null],
    );
    if (await this.replayIdentityMethod(principal, receipt)) return;

    const passwordHash = await this.provePassword(principal.userId, password);
    const authorization = await this.exchangeIdentityMethod(
      principal,
      dto,
      receipt,
    );
    if (authorization) {
      await this.linkAppleIdentity(
        principal,
        authorization,
        passwordHash,
        receipt,
      );
    }
  }

  async withAppleProof<T>(
    principal: AuthPrincipal,
    dto: AppleAuthenticationDto,
    work: (client: PoolClient) => Promise<T>,
    receipt?: IdentityMethodReceipt,
  ): Promise<T | undefined> {
    if (principal.authMethod !== 'apple') throw new ForbiddenException();
    if (await this.replayIdentityMethod(principal, receipt)) return;
    const authorization = await this.exchangeIdentityMethod(
      principal,
      dto,
      receipt,
    );
    if (!authorization) return;
    const response = await this.holderTransaction(principal.userId, async (client) => {
      await sessionAuthority(client, principal);
      await this.assertHolderNotSuppressed(client, principal);
      if (receipt && await receipt.exists(client)) {
        await this.reserveMethodEvidence(client, receipt);
        return;
      }
      const result = await client.query(
        `SELECT 1 FROM public.refresh_sessions s
         JOIN public.auth_identities i ON i.id = s.auth_identity_id
         WHERE s.user_id = $1 AND s.family_id = $2 AND s.revoked_at IS NULL
           AND i.provider = 'apple' AND i.provider_subject = $3`,
        [principal.userId, principal.familyId, authorization.subject],
      );
      if (!result.rowCount)
        throw new ForbiddenException('Invalid method proof');
      if (receipt) await this.reserveMethodEvidence(client, receipt);
      const response = await work(client);
      if (receipt) await receipt.record(this.methodWriter(client, receipt));
      return response;
    });
    if (receipt) await this.confirmMethodEvidence(receipt);
    return response;
  }

  async contextualProofWork<T>(
    db: Pick<IdentityDatabaseService, 'getClient'>,
    principal: AuthPrincipal,
    proof: { password?: string; apple?: AppleAuthenticationDto },
    work: (client: PoolClient) => Promise<T>,
  ): Promise<T> {
    if (Boolean(proof.password) === Boolean(proof.apple)) {
      throw new BadRequestException('Provide one identity proof');
    }
    if ((proof.password ? 'password' : 'apple') !== principal.authMethod) {
      throw new ForbiddenException(
        'Use the current session authentication method',
      );
    }
    const hash = proof.password
      ? await this.provePassword(principal.userId, proof.password)
      : undefined;
    const apple = proof.apple
      ? await this.exchangeApple(proof.apple)
      : undefined;
    return this.holderTransaction(
      principal.userId,
      async (client) => {
        await sessionAuthority(client, principal, true);
        await this.assertHolderNotSuppressed(client, principal);
        if (hash) {
          await this.assertPasswordUnchanged(client, principal.userId, hash);
        } else {
          const result = await client.query(
            `SELECT 1 FROM public.refresh_sessions s
           JOIN public.auth_identities i ON i.id = s.auth_identity_id AND i.user_id = s.user_id
           WHERE s.user_id = $1 AND s.family_id = $2 AND s.revoked_at IS NULL
             AND i.provider = 'apple' AND i.provider_subject = $3
             AND i.revoked_at IS NULL AND i.unlinked_at IS NULL`,
            [principal.userId, principal.familyId, apple?.subject],
          );
          if (!result.rowCount)
            throw new ForbiddenException('Invalid method proof');
        }
        const result = await work(client);
        await sessionAuthority(client, principal, true);
        return result;
      },
      db,
    );
  }

  private async exchangeIdentityMethod(
    principal: AuthPrincipal,
    dto: AppleAuthenticationDto,
    receipt?: IdentityMethodReceipt,
  ): Promise<AppleAuthorizationExchange | undefined> {
    try {
      return await this.exchangeApple(dto);
    } catch (error) {
      if (await this.replayIdentityMethod(principal, receipt)) return;
      throw error;
    }
  }

  async replayIdentityMethod(
    principal: AuthPrincipal,
    receipt?: IdentityMethodReceipt,
  ): Promise<boolean> {
    if (!receipt) return false;
    await sessionAuthority(this.db, principal, true);
    if (!(await receipt.exists(this.db))) return false;
    const existing = await this.holderTransaction(principal.userId, async (client) => {
      await sessionAuthority(client, principal, true);
      await this.assertHolderNotSuppressed(client, principal);
      if (!(await receipt.exists(client))) return false;
      return this.reserveMethodEvidence(client, receipt);
    });
    if (existing) await this.confirmMethodEvidence(receipt);
    return existing;
  }

  methodReceipt(
    principal: AuthPrincipal,
    operationId: string | undefined,
    action: IdentityMethodAction,
    terms: unknown,
  ): IdentityMethodReceipt {
    const clientKey = operationId !== undefined;
    const resolvedOperationId = operationId?.toLowerCase() ?? holderIdForRegistration(
      this.recoveryOperationReference('auth.method_operation', [
        principal.userId,
        principal.familyId,
        action,
        terms,
      ]),
    );
    return new IdentityMethodReceipt(
      principal,
      resolvedOperationId,
      action,
      this.recoveryOperationReference(
        'auth.method_request',
        clientKey ? terms : [principal.userId, principal.familyId, action, terms],
      ),
    );
  }

  async reserveMethodEvidence(
    client: PoolClient,
    receipt: IdentityMethodReceipt,
  ): Promise<boolean> {
    const existing = await receipt.exists(client);
    const covered = await this.recoveryEvidence.reserve(
      this.methodOperationRef(receipt),
      receipt.principal.userId,
      receipt.requestRef,
      existing,
      client,
    );
    if (!covered) throw new ServiceUnavailableException({
      code: 'RECOVERY_EVIDENCE_INCONCLUSIVE',
    });
    return existing;
  }

  methodWriter(client: PoolClient, receipt: IdentityMethodReceipt): IdentityWrite {
    return identitySqlWriter(
      this.recoveryEvidence, client, this.methodOperationRef(receipt),
      receipt.principal.userId, receipt.requestRef, receipt.principal,
    );
  }

  async confirmMethodEvidence(receipt: IdentityMethodReceipt): Promise<void> {
    await this.recoveryEvidence.confirm(
      this.methodOperationRef(receipt),
      receipt.principal.userId,
      receipt.requestRef,
      { action: receipt.action },
      { familyId: receipt.principal.familyId, operationId: receipt.operationId },
    );
  }

  private methodOperationRef(receipt: IdentityMethodReceipt): string {
    return this.recoveryOperationReference(`auth.${receipt.action}`, [
      receipt.principal.userId,
      receipt.principal.familyId,
      receipt.operationId,
    ]);
  }

  private async exchangeApple(
    dto: AppleAuthenticationDto,
  ): Promise<AppleAuthorizationExchange> {
    assertAppleAuthenticationAllowed();
    try {
      this.appleRefreshTokens.assertConfigured();
      return await this.appleTokens.exchangeAuthorizationCode(
        dto.identityToken,
        dto.authorizationCode,
        dto.nonce,
      );
    } catch (error) {
      if (error instanceof AppleAuthError) this.throwPublicAppleError(error);
      throw error;
    }
  }

  async refresh(refreshToken: string): Promise<AuthResponse> {
    const hash = this.hashToken(refreshToken);
    const initial = await this.findRefresh(this.db, hash);
    if (!initial?.family_expires_at) throw new UnauthorizedException();
    if (syntheticStagingRequested()) {
      if (initial.auth_identity_id) assertAppleAuthenticationAllowed();
      const { rows: [identity] } = await this.db.query<{
        email: string | null;
        hasApple: boolean;
      }>(
        `SELECT u.email,
                EXISTS (SELECT 1 FROM public.auth_identities i
                  WHERE i.user_id = u.id AND i.provider = 'apple'
                    AND i.revoked_at IS NULL AND i.unlinked_at IS NULL) AS "hasApple"
         FROM public.users u WHERE u.id = $1`,
        [initial.user_id],
      );
      if (!isAuthorizedSyntheticEmail(identity?.email) || identity?.hasApple)
        throw new UnauthorizedException();
    }
    const scope = [initial.user_id, initial.family_id, hash];
    const rotation = this.identityWitness('auth.refresh_rotate', scope, scope);
    const revocation = this.identityWitness('auth.refresh_revoke', scope, scope);

    let providerResult:
      { ciphertext: string | null; accepted: boolean } | undefined;
    if (initial.auth_identity_id && !initial.revoked_at && !initial.expired) {
      const identity = await this.findAppleRefresh(
        this.db,
        initial.auth_identity_id,
      );
      if (
        identity?.validation_due &&
        !identity.revoked_at &&
        !identity.unlinked_at
      ) {
        providerResult = {
          ciphertext: identity.provider_refresh_token_ciphertext,
          accepted: await this.validateAppleRefresh(identity),
        };
      }
    }

    const outcome = await this.holderTransaction(
      initial.user_id,
      async (client) => {
        const session = await this.findRefresh(client, hash);
        if (!session?.family_expires_at) return;
        if (session.user_id !== initial.user_id || session.family_id !== initial.family_id)
          throw new ServiceUnavailableException();
        const priorRotation = await rotation.read(client, session.user_id);
        const priorRevocation = await revocation.read(client, session.user_id);
        if (priorRotation) await rotation.reserve(client, session.user_id, priorRotation);
        if (priorRevocation) {
          await revocation.reserve(client, session.user_id, priorRevocation);
          return { rotationRow: priorRotation, revocationRow: priorRevocation };
        }
        if (priorRotation && !session.revoked_at)
          throw new ServiceUnavailableException();
        const identity = session.auth_identity_id
          ? await this.findAppleRefresh(client, session.auth_identity_id)
          : undefined;
        const matchingProviderResult =
          providerResult &&
          providerResult.ciphertext ===
            identity?.provider_refresh_token_ciphertext
            ? providerResult
            : undefined;
        if (
          identity &&
          matchingProviderResult?.accepted === false &&
          !identity.revoked_at &&
          !identity.unlinked_at
        ) {
          const write = await revocation.reserve(client, session.user_id);
          await write(['revoke_apple_identity', identity.id]);
          return {
            rotationRow: priorRotation,
            revocationRow: await revocation.record(client, session.user_id, [
              'apple-provider-rejected', identity.id, identity.provider_refresh_token_ciphertext,
            ]),
          };
        }
        if (
          session.revoked_at ||
          session.expired ||
          (session.auth_identity_id && (!identity || identity.revoked_at || identity.unlinked_at))
        ) {
          if (!(await this.hasUnrevokedFamily(client, session.user_id, session.family_id)))
            return { rotationRow: priorRotation };
          const write = await revocation.reserve(client, session.user_id);
          await write(['revoke_family', session.family_id]);
          return {
            rotationRow: priorRotation,
            revocationRow: await revocation.record(client, session.user_id, [
              'refresh-family-revoked', session.family_id,
            ]),
          };
        }

        await this.assertHolderNotSuppressed(client, {
          userId: session.user_id,
          familyId: session.family_id,
          authMethod: session.auth_identity_id ? 'apple' : 'password',
        });

        if (identity) {
          if (identity.validation_due && !matchingProviderResult?.accepted)
            throw new ServiceUnavailableException(
              'Apple authentication is temporarily unavailable',
            );
        } else {
          const password = await client.query(
            'SELECT 1 FROM public.users WHERE id = $1 AND password_hash IS NOT NULL',
            [session.user_id],
          );
          if (!password.rowCount) return;
        }

        const write = await rotation.reserve(client, session.user_id);
        const usable = await this.findRefresh(client, hash);
        if (usable?.expired || usable?.revoked_at || !usable?.family_expires_at)
          return;
        if (identity?.validation_due) await write(['confirm_apple_validation', identity.id]);
        await write(['revoke_session', hash]);
        const next = this.newRefreshToken();
        await write(['issue_session', randomUUID(), session.family_id, next.hash,
          session.auth_identity_id, session.family_expires_at]);
        return {
          rotationRow: await rotation.record(client, session.user_id, [
            'refresh-rotated', session.family_id, next.hash, identity?.id ?? null,
            Boolean(identity?.validation_due),
          ]),
          response: this.authResponse(
            session.user_id,
            next.token,
            session.auth_identity_id ? 'apple' : 'password',
            session.family_id,
          ),
        };
      },
    ).catch((error: unknown) => {
      if (initial.auth_identity_id && !(error instanceof HttpException)) {
        throw new InternalServerErrorException();
      }
      throw error;
    });
    await rotation.confirm(outcome?.rotationRow);
    await revocation.confirm(outcome?.revocationRow);
    if (!outcome?.response) throw new UnauthorizedException('Invalid refresh token');
    return outcome.response;
  }

  private async findRefresh(
    db: Pick<IdentityDatabaseService, 'query'>,
    hash: string,
  ) {
    const epoch = recoveryEpochContext.getStore()?.epoch;
    const result = await db.query<RefreshSessionRow>(
      `SELECT user_id, auth_identity_id, family_id, family_expires_at, revoked_at,
              clock_timestamp() >= LEAST(expires_at, family_expires_at) AS expired
       FROM public.refresh_sessions WHERE token_hash = $1
       ${epoch ? 'AND authority_epoch = $2::bigint' : ''}`,
      epoch ? [hash, epoch] : [hash],
    );
    return result.rows[0];
  }

  private async findAppleRefresh(
    db: Pick<IdentityDatabaseService, 'query'>,
    id: string,
  ) {
    const result = await db.query<AppleIdentityRefreshRow>(
      `SELECT id, provider_subject, provider_refresh_token_ciphertext, revoked_at, unlinked_at,
              COALESCE(last_provider_validation_at <= clock_timestamp() - interval '24 hours', true) AS validation_due
       FROM public.auth_identities WHERE id = $1 AND provider = 'apple'`,
      [id],
    );
    return result.rows[0];
  }

  private async validateAppleRefresh(
    identity: AppleIdentityRefreshRow,
  ): Promise<boolean> {
    const unavailable = new ServiceUnavailableException(
      'Apple authentication is temporarily unavailable',
    );
    const ciphertext = identity.provider_refresh_token_ciphertext;
    if (!ciphertext) throw unavailable;
    const backoffKey = `${identity.id}:${createHash('sha256').update(ciphertext).digest('hex')}`;
    const existing = this.appleValidations.get(backoffKey);
    if (existing) return existing;
    const validating = this.validateAppleCiphertext(
      identity,
      ciphertext,
      backoffKey,
    ).finally(() => this.appleValidations.delete(backoffKey));
    this.appleValidations.set(backoffKey, validating);
    return validating;
  }

  private async validateAppleCiphertext(
    identity: AppleIdentityRefreshRow,
    ciphertext: string,
    backoffKey: string,
  ): Promise<boolean> {
    const unavailable = new ServiceUnavailableException(
      'Apple authentication is temporarily unavailable',
    );
    this.pruneAppleValidationBackoff();
    if ((this.appleValidationBackoff.get(backoffKey) ?? 0) > Date.now())
      throw unavailable;
    try {
      await this.appleTokens.validateRefreshToken(
        this.appleRefreshTokens.decrypt(ciphertext, identity.id),
        identity.provider_subject,
      );
      this.appleValidationBackoff.delete(backoffKey);
      return true;
    } catch (error) {
      if (
        error instanceof AppleAuthError &&
        error.code === 'APPLE_REFRESH_TOKEN_REJECTED'
      )
        return false;
      if (this.appleValidationBackoff.size >= 10_000) {
        const [oldest] = this.appleValidationBackoff.keys();
        if (oldest) this.appleValidationBackoff.delete(oldest);
      }
      this.appleValidationBackoff.set(backoffKey, Date.now() + 60_000);
      throw unavailable;
    }
  }

  private pruneAppleValidationBackoff(): void {
    const now = Date.now();
    for (const [key, expiresAt] of this.appleValidationBackoff) {
      if (expiresAt <= now) this.appleValidationBackoff.delete(key);
    }
  }

  async logout(refreshToken: string): Promise<void> {
    const tokenHash = this.hashToken(refreshToken);
    const session = await this.findRefresh(this.db, tokenHash);
    if (!session) return;
    const witness = this.identityWitness(
      'auth.logout_family',
      [session.user_id, session.family_id, tokenHash],
      tokenHash,
    );
    const row = await this.holderTransaction(
      session.user_id,
      async (client) => {
        const current = await this.findRefresh(client, tokenHash);
        if (
          !current ||
          current.user_id !== session.user_id ||
          current.family_id !== session.family_id
        )
          return;
        const prior = await witness.read(client, session.user_id);
        const active = await this.hasUnrevokedFamily(client, session.user_id, session.family_id);
        if (prior) {
          if (active) throw new ServiceUnavailableException();
          await witness.reserve(client, session.user_id, prior);
          return prior;
        }
        if (!active) return;
        const write = await witness.reserve(client, session.user_id);
        await write(['revoke_family', session.family_id]);
        return witness.record(client, session.user_id, ['session-family-revoked', session.family_id]);
      },
    );
    await witness.confirm(row);
  }

  async holderEvidenceTransaction<T>(
    userId: string,
    operationRef: string,
    requestHash: string,
    effect: unknown,
    receipt: unknown,
    work: (
      client: PoolClient,
      reserve: (existingReceipt?: boolean) => Promise<boolean>,
      write: IdentityWrite,
    ) => Promise<T>,
    principal: AuthPrincipal,
  ): Promise<T> {
    const { result, reserved } = await this.holderTransaction(
      userId,
      async (client) => {
        let reserved = false;
        const result = await work(client, async (existingReceipt = false) => {
          const covered = await this.recoveryEvidence.reserve(
            operationRef,
            userId,
            requestHash,
            existingReceipt,
            client,
          );
          reserved ||= covered;
          return covered;
        }, identitySqlWriter(this.recoveryEvidence, client, operationRef, userId, requestHash, principal));
        return { result, reserved };
      },
    );
    if (reserved)
      await this.recoveryEvidence.confirm(
        operationRef,
        userId,
        requestHash,
        effect,
        receipt,
      );
    return result;
  }

  recoveryOperationReference(operation: string, value: unknown): string {
    return this.recoveryEvidence.operationReference(operation, value);
  }

  identityWitness(operation: string, key: unknown, terms: unknown, principal?: AuthPrincipal) {
    return new IdentityRecoveryWitness(
      this.recoveryEvidence,
      operation,
      key,
      terms,
      principal,
    );
  }

  async assertNotSuppressed(principal: AuthPrincipal): Promise<void> {
    await this.holderTransaction(principal.userId, (client) =>
      this.assertHolderNotSuppressed(client, principal),
    );
  }

  async assertHolderNotSuppressed(
    client: PoolClient,
    principal: AuthPrincipal,
  ): Promise<void> {
    if (!principal.familyId || !principal.authMethod)
      throw new UnauthorizedException();
    await this.recoveryEvidence.assertHolderNotSuppressed(
      client,
      principal.userId,
      principal.familyId,
      principal.authMethod,
    );
  }

  async assertIdentitiesNotSuppressed(
    client: PoolClient,
    identities: readonly { method: 'password' | 'apple'; value: string }[],
  ): Promise<void> {
    await this.recoveryEvidence.assertIdentityNotSuppressed(client, identities);
  }

  private async hasUnrevokedFamily(
    client: PoolClient,
    userId: string,
    familyId: string,
  ): Promise<boolean> {
    const result = await client.query(
      `SELECT 1 FROM public.refresh_sessions
       WHERE user_id = $1 AND family_id = $2 AND revoked_at IS NULL LIMIT 1`,
      [userId, familyId],
    );
    return Boolean(result.rowCount);
  }

  async holderTransaction<T>(
    userId: string,
    work: (client: PoolClient) => Promise<T>,
    db: Pick<IdentityDatabaseService, 'getClient'> = this.db,
  ): Promise<T> {
    for (let attempt = 0; ; attempt += 1) {
      const client = await db.getClient();
      let retryDeadlock = false;
      let commitAttempted = false;
      try {
        await beginAuthorizedTransaction(client);
        await lockHolder(client, userId);
        const result = await work(client);
        commitAttempted = true;
        await commitTransaction(client);
        return result;
      } catch (error) {
        await rollbackTransaction(client);
        if (
          typeof error === 'object' &&
          error !== null &&
          'constraint' in error &&
          error.constraint === 'account_deletion_fence'
        ) throw new ForbiddenException('Identity unavailable');
        retryDeadlock =
          attempt < 2 &&
          !(commitAttempted && transactionStateIsUncertain(client)) &&
          typeof error === 'object' &&
          error !== null &&
          'code' in error &&
          error.code === '40P01';
        if (!retryDeadlock) throw error;
      } finally {
        releaseTransactionClient(client);
      }
      await new Promise((resolve) => setTimeout(resolve, 25 * (attempt + 1)));
    }
  }

  verifyAccessToken(token: string): AuthPrincipal {
    try {
      const segments = token.split('.');
      if (segments.length !== 3) {
        throw new Error('Invalid JWT structure');
      }

      const [encodedHeader, encodedPayload, encodedSignature] = segments;
      const header = this.decodeJson(encodedHeader) as {
        alg?: unknown;
        typ?: unknown;
      };
      if (header.alg !== 'HS256' || header.typ !== 'JWT') {
        throw new Error('Invalid JWT header');
      }

      const expectedSignature = createHmac('sha256', this.config.jwtSecret)
        .update(`${encodedHeader}.${encodedPayload}`)
        .digest();
      const signature = Buffer.from(encodedSignature, 'base64url');
      if (
        signature.length !== expectedSignature.length ||
        !timingSafeEqual(signature, expectedSignature)
      ) {
        throw new Error('Invalid JWT signature');
      }

      const payload = this.decodeJson(encodedPayload) as JwtPayload;
      const now = Math.floor(Date.now() / 1000);
      if (
        payload.iss !== this.config.jwtIssuer ||
        payload.aud !== this.config.jwtAudience ||
        typeof payload.exp !== 'number' ||
        payload.exp <= now ||
        typeof payload.iat !== 'number' ||
        typeof payload.jti !== 'string' ||
        !isUUID(payload.jti) ||
        typeof payload.sub !== 'string' ||
        !isUUID(payload.sub)
      ) {
        throw new Error('Invalid JWT claims');
      }

      if (
        (payload.auth_method !== 'password' &&
          payload.auth_method !== 'apple') ||
        typeof payload.sid !== 'string' ||
        !isUUID(payload.sid)
      ) {
        throw new Error('Invalid authentication method');
      }

      return {
        userId: payload.sub,
        authMethod: payload.auth_method,
        familyId: payload.sid,
        expiresAt: payload.exp * 1_000,
        ...(isRecoveryEpoch(payload.authority_epoch) && {
          authorityEpoch: payload.authority_epoch,
        }),
      };
    } catch {
      throw new UnauthorizedException();
    }
  }

  private async createAppleSession(
    authorization: AppleAuthorizationExchange,
    witness: IdentityRecoveryWitness,
  ): Promise<AuthResponse> {
    const client = await this.db.getClient();
    const refresh = this.newRefreshToken();
    const familyId = randomUUID();
    let transactionOpen = false;

    try {
      await beginAuthorizedTransaction(client);
      transactionOpen = true;
      await client.query(
        'SELECT pg_advisory_xact_lock(hashtextextended($1, 0))',
        [`apple:${authorization.subject}`],
      );
      await this.assertIdentitiesNotSuppressed(client, [
        { method: 'apple', value: authorization.subject },
        ...(authorization.email
          ? [{ method: 'password' as const, value: authorization.email }]
          : []),
      ]);

      const existing = await client.query<AuthIdentityRow>(
        `
          SELECT id, user_id, unlinked_at, revoked_at
          FROM public.auth_identities
          WHERE provider = 'apple' AND provider_subject = $1
        `,
        [authorization.subject],
      );
      let identityId = existing.rows[0]?.id;
      let userId = existing.rows[0]?.user_id;
      const prior = await witness.read(client);
      if (prior) {
        if (!userId || prior.user_id !== userId) throw new ServiceUnavailableException();
        await lockHolder(client, userId);
        await witness.reserve(client, userId, prior);
        await commitTransaction(client);
        transactionOpen = false;
        await witness.confirm(prior);
        throw new UnauthorizedException('Invalid Apple authentication');
      }

      let write: IdentityWrite;
      if (identityId && userId) {
        await lockHolder(client, userId);
        const current = await this.findAppleRefresh(client, identityId);
        if (!current || current.unlinked_at) throw accountLinkRequired();
        assertNewAppleAuthority(authorization, current.revoked_at);
        write = await witness.reserve(client, userId);
        const ciphertext = this.appleRefreshTokens.encrypt(authorization.refreshToken, identityId);
        await write(['renew_apple_identity', identityId,
          authorization.email ?? null, authorization.isPrivateEmail, ciphertext]);
      } else {
        if (authorization.email) {
          const collision = await client.query(
            'SELECT 1 FROM public.users WHERE email = $1',
            [authorization.email],
          );
          if (collision.rowCount) throw accountLinkRequired();
        }

        userId = holderIdForRegistration(
          this.recoveryOperationReference('auth.apple_holder', authorization.subject),
        );
        identityId = randomUUID();
        await lockHolder(client, userId);
        write = await witness.reserve(client, userId);
        const ciphertext = this.appleRefreshTokens.encrypt(authorization.refreshToken, identityId);
        await write(['create_apple_user', authorization.email ?? null]);
        await write(['create_apple_identity', identityId, authorization.subject,
          authorization.email ?? null, authorization.isPrivateEmail, ciphertext]);
      }

      await write(['issue_session', randomUUID(), familyId, refresh.hash, identityId, null]);
      const row = await witness.record(client, userId, [
        'apple-session-issued', identityId, familyId, refresh.hash, authorization.issuedAt,
      ]);
      await commitTransaction(client);
      transactionOpen = false;
      await witness.confirm(row);
      return this.authResponse(userId, refresh.token, 'apple', familyId);
    } catch (error) {
      if (transactionOpen) await rollbackTransaction(client);
      if (isUsersEmailConflict(error)) throw accountLinkRequired();
      throw error;
    } finally {
      releaseTransactionClient(client);
    }
  }

  private async linkAppleIdentity(
    principal: AuthPrincipal,
    authorization: AppleAuthorizationExchange,
    passwordHash: string,
    receipt: IdentityMethodReceipt,
  ): Promise<void> {
    const { userId } = principal;
    const client = await this.db.getClient();
    let transactionOpen = false;

    try {
      await beginAuthorizedTransaction(client);
      transactionOpen = true;
      await client.query(
        'SELECT pg_advisory_xact_lock(hashtextextended($1, 0))',
        [`apple:${authorization.subject}`],
      );
      await lockHolder(client, userId);
      await sessionAuthority(client, principal, true);
      await this.assertHolderNotSuppressed(client, principal);
      await this.assertIdentitiesNotSuppressed(client, [
        { method: 'apple', value: authorization.subject },
        ...(authorization.email
          ? [{ method: 'password' as const, value: authorization.email }]
          : []),
      ]);
      if (receipt && await receipt.exists(client)) {
        await this.reserveMethodEvidence(client, receipt);
        await commitTransaction(client);
        transactionOpen = false;
        await this.confirmMethodEvidence(receipt);
        return;
      }
      await this.assertPasswordUnchanged(client, userId, passwordHash);

      const existing = await client.query<AuthIdentityRow>(
        `
          SELECT id, user_id, unlinked_at, revoked_at
          FROM public.auth_identities
          WHERE provider = 'apple' AND provider_subject = $1
        `,
        [authorization.subject],
      );
      const identity = existing.rows[0];

      if (identity && identity.user_id !== userId) {
        throw appleIdentityLinkConflict();
      }
      if (identity) assertNewAppleAuthority(authorization, identity.revoked_at, identity.unlinked_at);

      const identityId = identity?.id ?? randomUUID();
      await this.reserveMethodEvidence(client, receipt);
      const write = this.methodWriter(client, receipt);
      const ciphertext = this.appleRefreshTokens.encrypt(authorization.refreshToken, identityId);
      if (identity) {
        await write(['relink_apple_identity', identityId, authorization.email ?? null,
          authorization.isPrivateEmail, ciphertext]);
      } else {
        await write(['create_apple_identity', identityId, authorization.subject, authorization.email ?? null,
          authorization.isPrivateEmail, ciphertext]);
      }

      await receipt.record(write);
      await commitTransaction(client);
      transactionOpen = false;
      if (receipt) await this.confirmMethodEvidence(receipt);
    } catch (error) {
      if (transactionOpen) await rollbackTransaction(client);
      if (isAppleIdentityConflict(error)) throw appleIdentityLinkConflict();
      throw error;
    } finally {
      releaseTransactionClient(client);
    }
  }

  private authResponse(
    userId: string,
    refreshToken: string,
    authMethod: AuthMethod,
    familyId: string,
  ): AuthResponse {
    return {
      accessToken: this.signAccessToken(userId, authMethod, familyId),
      refreshToken,
      tokenType: 'Bearer',
      expiresIn: 900,
    };
  }

  private signAccessToken(
    userId: string,
    authMethod: AuthMethod,
    familyId: string,
  ): string {
    const now = Math.floor(Date.now() / 1000);
    const header = this.encodeJson({ alg: 'HS256', typ: 'JWT' });
    const payload = this.encodeJson({
      sub: userId,
      iss: this.config.jwtIssuer,
      aud: this.config.jwtAudience,
      iat: now,
      exp: now + this.config.accessTokenSeconds,
      jti: randomUUID(),
      auth_method: authMethod,
      sid: familyId,
      authority_epoch: recoveryEpochContext.getStore()?.epoch,
    });
    const signature = createHmac('sha256', this.config.jwtSecret)
      .update(`${header}.${payload}`)
      .digest('base64url');
    return `${header}.${payload}.${signature}`;
  }

  private encodeJson(value: object): string {
    return Buffer.from(JSON.stringify(value)).toString('base64url');
  }

  private decodeJson(value: string): unknown {
    return JSON.parse(
      Buffer.from(value, 'base64url').toString('utf8'),
    ) as unknown;
  }

  private newRefreshToken(): { token: string; hash: string } {
    const token = randomBytes(32).toString('base64url');
    return { token, hash: this.hashToken(token) };
  }

  private hashToken(token: string): string {
    return createHash('sha256').update(token).digest('hex');
  }

  async provePassword(
    userId: string,
    password?: string,
    verified = true,
  ): Promise<string> {
    const result = await this.db.query<UserRow>(
      'SELECT password_hash FROM public.users WHERE id = $1 AND ($2 = false OR email_verified_at IS NOT NULL)',
      [userId, verified],
    );
    const hash = result.rows[0]?.password_hash;
    if (!hash || !password || !(await this.verifyPassword(password, hash))) {
      throw new ForbiddenException('Invalid method proof');
    }
    return hash;
  }

  async assertPasswordUnchanged(
    client: PoolClient,
    userId: string,
    hash: string,
  ): Promise<void> {
    const result = await client.query(
      'SELECT 1 FROM public.users WHERE id = $1 AND password_hash = $2 AND email_verified_at IS NOT NULL',
      [userId, hash],
    );
    if (!result.rowCount) throw new ForbiddenException('Invalid method proof');
  }

  async unlinkApple(
    principal: AuthPrincipal,
    password: string,
    operationId?: string,
  ): Promise<void> {
    assertAppleAuthenticationAllowed();
    if (principal.authMethod !== 'password') {
      throw new ForbiddenException(
        'Password session required for a reconcilable Apple unlink',
      );
    }
    const terms: unknown[] = [password];
    if (!operationId) {
      const state = await this.db.query<{
        id: string;
        unlinked_at: Date | null;
        provider_refresh_token_ciphertext: string | null;
      }>(
        `SELECT id, unlinked_at, provider_refresh_token_ciphertext
         FROM public.auth_identities WHERE user_id = $1 AND provider = 'apple'`,
        [principal.userId],
      );
      terms.push(state.rows);
    }
    const receipt = this.methodReceipt(
      principal,
      operationId,
      'apple_unlink',
      terms,
    );
    if (await this.replayIdentityMethod(principal, receipt)) return;
    const hash = await this.provePassword(principal.userId, password);
    await this.holderTransaction(principal.userId, async (client) => {
      await sessionAuthority(client, principal);
      await this.assertHolderNotSuppressed(client, principal);
      await this.assertPasswordUnchanged(client, principal.userId, hash);
      if (receipt && await this.reserveMethodEvidence(client, receipt)) return;
      const write = this.methodWriter(client, receipt);
      await write(['unlink_apple_identity']);
      await receipt.record(write);
    });
    if (receipt) await this.confirmMethodEvidence(receipt);
  }

  async hashPassword(password: string): Promise<string> {
    const salt = randomBytes(16);
    const derived = (await scrypt(password, salt, 64)) as Buffer;
    return `scrypt$${salt.toString('base64url')}$${derived.toString('base64url')}`;
  }

  private async verifyPassword(
    password: string,
    encodedHash: string,
  ): Promise<boolean> {
    const [algorithm, saltValue, hashValue] = encodedHash.split('$');
    if (algorithm !== 'scrypt' || !saltValue || !hashValue) {
      return false;
    }

    const expected = Buffer.from(hashValue, 'base64url');
    const actual = (await scrypt(
      password,
      Buffer.from(saltValue, 'base64url'),
      expected.length,
    )) as Buffer;
    return (
      actual.length === expected.length && timingSafeEqual(actual, expected)
    );
  }

  private async consumeScrypt(password: string): Promise<false> {
    await scrypt(password, Buffer.alloc(16), 64);
    return false;
  }

  private throwPublicAppleError(error: AppleAuthError): never {
    if (
      error.code === 'INVALID_IDENTITY_TOKEN' ||
      error.code === 'UNKNOWN_APPLE_KID' ||
      error.code === 'APPLE_AUTHORIZATION_CODE_REJECTED' ||
      error.code === 'APPLE_TOKEN_REQUEST_REJECTED' ||
      error.code === 'APPLE_REFRESH_TOKEN_REJECTED'
    ) {
      throw new UnauthorizedException('Invalid Apple authentication');
    }
    throw new ServiceUnavailableException(
      'Apple authentication is temporarily unavailable',
    );
  }
}

function holderIdForRegistration(operationRef: string): string {
  const hex = operationRef.split(':')[1];
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-4${hex.slice(13, 16)}-8${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
}

function assertNewAppleAuthority(
  authorization: AppleAuthorizationExchange,
  ...fences: (Date | null | undefined)[]
): void {
  if (fences.some((fence) => fence &&
    (!Number.isSafeInteger(authorization.issuedAt) ||
      authorization.issuedAt * 1000 <= fence.getTime()))) {
    throw new UnauthorizedException('Invalid Apple authentication');
  }
}

function accountLinkRequired(): ConflictException {
  return new ConflictException({
    statusCode: 409,
    message: 'Account linking required',
    code: 'ACCOUNT_LINK_REQUIRED',
  });
}

function isUsersEmailConflict(error: unknown): boolean {
  const databaseError = error as { code?: unknown; constraint?: unknown };
  return (
    databaseError.code === '23505' &&
    databaseError.constraint === 'users_email_key'
  );
}

function appleIdentityLinkConflict(): ConflictException {
  return new ConflictException('Apple identity cannot be linked');
}

function isAppleIdentityConflict(error: unknown): boolean {
  const databaseError = error as { code?: unknown; constraint?: unknown };
  return (
    databaseError.code === '23505' &&
    (databaseError.constraint ===
      'auth_identities_provider_provider_subject_key' ||
      databaseError.constraint === 'auth_identities_user_id_provider_key')
  );
}
