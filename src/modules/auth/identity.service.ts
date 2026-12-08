import {
  BadRequestException,
  ConflictException,
  ForbiddenException,
  Injectable,
  ServiceUnavailableException,
} from '@nestjs/common';
import { createHmac, randomUUID } from 'crypto';
import type { PoolClient } from 'pg';
import { setTimeout as delay } from 'timers/promises';
import { IdentityDatabaseService } from '../../common/database/database.service';
import { AuthConfig } from './auth.config';
import type { AppleAuthenticationDto } from './dto/apple-authentication.dto';
import { IdentityMethodReceipt } from './identity-method-receipt';
import { AuthService } from './auth.service';
import type { AuthPrincipal } from './auth.types';
import {
  IdentityEmailDelivery,
  type EmailPurpose,
} from './identity-email-delivery';
import { sessionAuthority } from './session-authority';
import type { IdentityWrite } from './identity-sql-writer';
import { assertSyntheticIdentityEmail } from '../../common/synthetic-staging';

@Injectable()
export class IdentityService {
  constructor(
    private readonly db: IdentityDatabaseService,
    private readonly auth: AuthService,
    private readonly config: AuthConfig,
    private readonly mail: IdentityEmailDelivery,
  ) {}

  status(principal: AuthPrincipal) {
    return sessionAuthority(this.db, principal);
  }

  async requestVerification(principal: AuthPrincipal): Promise<void> {
    this.mail.assertAvailable();
    if (principal.authMethod !== 'password') throw new ForbiddenException();
    const delivery = await this.auth.holderTransaction(
      principal.userId,
      async (client) => {
        await this.auth.assertHolderNotSuppressed(client, principal);
        const state = await sessionAuthority(client, principal);
        if (state.email && !state.passwordVerified) {
          return this.issueEmailProof(
            client,
            principal.userId,
            state.email,
            'verify',
            principal,
          );
        }
      },
    );
    if (delivery) await this.deliver(delivery);
  }

  async verifyEmail(principal: AuthPrincipal, code: string): Promise<void> {
    if (principal.authMethod !== 'password') throw new ForbiddenException();
    // Keep duplicates behind the post-commit J/K confirmation to preserve single-use responses.
    await this.withVerificationLock(principal.userId, async () => {
      const outcome = await this.auth.holderTransaction(
        principal.userId,
        async (client) => {
        const { email } = await sessionAuthority(client, principal);
        await this.auth.assertHolderNotSuppressed(client, principal);
        if (!email) return;
        const { rows: [proof] } = await client.query<{
          recovery_epoch: string | null;
          usable: boolean;
          proof_hash: string;
        }>(
          `SELECT recovery_epoch, proof_hash,
                  attempts < 5 AND consumed_at IS NULL AND expires_at > clock_timestamp() AS usable
           FROM public.identity_email_proofs
           WHERE user_id = $1 AND purpose = 'verify'`,
          [principal.userId],
        );
        if (!proof?.recovery_epoch) return;
        const codeMatches = proof.proof_hash === this.digest(
          `${principal.userId}:verify:${email}`,
          code,
        );
        const key = codeMatches
          ? [principal.userId, principal.familyId, proof.recovery_epoch, code]
          : [principal.userId, principal.familyId, proof.recovery_epoch, randomUUID()];
        const witness = this.auth.identityWitness('auth.email_verify', key, [
          ...key,
          email,
        ], principal);
        const prior = await witness.read(client, principal.userId);
        if (prior) {
          if (await witness.isConfirmed(prior)) return { valid: false };
          await witness.reserve(client, principal.userId, prior);
          return {
            valid: witness.matchesEffect(prior, [
              'email-proof-attempt', proof.recovery_epoch, true,
            ]),
            row: prior,
            witness,
          };
        }
        if (!proof.usable) return;
        const write = await witness.reserve(client, principal.userId);
        const valid = await write(['consume_email_proof', 'verify', email,
          this.digest(`${principal.userId}:verify:${email}`, code), null]);
        if (valid) await write(['verify_email']);
        return {
          valid,
          row: await witness.record(client, principal.userId, [
            'email-proof-attempt', proof.recovery_epoch, valid,
          ]),
          witness,
        };
        },
      );
      if (outcome?.row) await outcome.witness.confirm(outcome.row);
      if (!outcome?.valid)
        throw new BadRequestException('Invalid or expired proof');
    });
  }

  private async withVerificationLock<T>(
    userId: string,
    work: () => Promise<T>,
  ): Promise<T> {
    const client = await this.db.getClient();
    const key = `auth.email_verify:${userId}`;
    let locked = false;
    let discard = false;
    try {
      await client.query(
        'SELECT pg_advisory_lock(hashtextextended($1, 0))',
        [key],
      );
      locked = true;
      return await work();
    } catch (error) {
      if (!locked) discard = true;
      throw error;
    } finally {
      if (locked) {
        try {
          const { rows: [result] } = await client.query<{ released: boolean }>(
            'SELECT pg_advisory_unlock(hashtextextended($1, 0)) AS released',
            [key],
          );
          if (!result?.released) discard = true;
        } catch {
          discard = true;
        }
      }
      client.release(discard || undefined);
    }
  }

  async requestRecovery(email: string): Promise<void> {
    assertSyntheticIdentityEmail(email);
    this.mail.assertAvailable();
    const minimumResponseTime = delay(150);
    try {
      const userId = await this.recoveryHolder(email);
      if (userId) {
        const delivery = await this.auth.holderTransaction(
          userId,
          async (client) => {
            await this.auth.assertIdentitiesNotSuppressed(client, [
              { method: 'password', value: email },
            ]);
            if ((await this.recoveryHolder(email, client)) === userId) {
              return this.issueEmailProof(client, userId, email, 'recover');
            }
          },
        );
        if (delivery) {
          await delivery.confirm();
          void this.deliver(delivery).catch(() => undefined);
        }
      }
    } catch (error) {
      if (!(error instanceof ForbiddenException)) throw error;
    } finally {
      await minimumResponseTime;
    }
  }

  async resetPassword(
    email: string,
    code: string,
    newPassword: string,
  ): Promise<void> {
    assertSyntheticIdentityEmail(email);
    const passwordHash = await this.auth.hashPassword(newPassword);
    const userId = await this.recoveryHolder(email);
    if (!userId) throw new BadRequestException('Invalid or expired proof');
    const passwordRef = this.auth.recoveryOperationReference(
      'auth.new_password',
      newPassword,
    );
    const outcome = await this.auth.holderTransaction(userId, async (client) => {
      await this.auth.assertIdentitiesNotSuppressed(client, [
        { method: 'password', value: email },
      ]);
      if ((await this.recoveryHolder(email, client)) !== userId) return;
      const { rows: [proof] } = await client.query<{
        recovery_epoch: string | null;
        usable: boolean;
        proof_hash: string;
      }>(
        `SELECT recovery_epoch, proof_hash,
                attempts < 5 AND consumed_at IS NULL AND expires_at > clock_timestamp() AS usable
         FROM public.identity_email_proofs WHERE user_id = $1 AND purpose = 'recover'`,
        [userId],
      );
      if (!proof?.recovery_epoch) return;
      const codeMatches = proof.proof_hash === this.digest(
        `${userId}:recover:${email}`,
        code,
      );
      const key = codeMatches
        ? [userId, proof.recovery_epoch, code]
        : [userId, proof.recovery_epoch, randomUUID()];
      const witness = this.auth.identityWitness('auth.recovery_confirm', key, [
        userId, email, ...key, passwordRef,
      ]);
      const prior = await witness.read(client, userId);
      if (prior) {
        await witness.reserve(client, userId, prior);
        return {
          valid: false,
          row: prior,
          witness,
        };
      }
      if (!proof.usable) return;
      const write = await witness.reserve(client, userId);
      const valid = await write(['consume_email_proof', 'recover', email,
        this.digest(`${userId}:recover:${email}`, code), null]);
      if (valid) await write(['replace_password', passwordHash, null]);
      return {
        valid,
        row: await witness.record(client, userId, [
          'recovery-password-attempt', proof.recovery_epoch, passwordRef, valid,
        ]),
        witness,
      };
    });
    if (outcome?.row) await outcome.witness.confirm(outcome.row);
    if (!outcome?.valid) throw new BadRequestException('Invalid or expired proof');
  }

  async changePendingEmail(
    principal: AuthPrincipal,
    email: string,
    password: string,
  ): Promise<void> {
    assertSyntheticIdentityEmail(email);
    if (principal.authMethod !== 'password') throw new ForbiddenException();
    const hash = await this.auth.provePassword(
      principal.userId,
      password,
      false,
    );
    const outcome = await this.auth.holderTransaction(principal.userId, async (client) => {
      const status = await sessionAuthority(client, principal);
      await this.auth.assertHolderNotSuppressed(client, principal);
      await this.auth.assertIdentitiesNotSuppressed(client, [
        { method: 'password', value: email },
      ]);
      if (status.passwordVerified) throw new ForbiddenException();
      const terms = [
        principal.userId,
        principal.familyId,
        status.email,
        email,
        hash,
      ];
      const witness = this.auth.identityWitness(
        'auth.pending_email_change',
        terms,
        terms,
        principal,
      );
      const prior = await witness.read(client, principal.userId);
      if (prior) {
        await witness.reserve(client, principal.userId, prior);
        return { row: prior, witness };
      }
      const write = await witness.reserve(client, principal.userId);
      await this.updateEmailCredential(write, email, hash, false);
      if (status.email !== email) await write(['invalidate_verification']);
      return {
        row: await witness.record(client, principal.userId, [
          'pending-email-changed', status.email, email,
        ]),
        witness,
      };
    });
    await outcome.witness.confirm(outcome.row);
  }

  async requestPasswordLink(
    principal: AuthPrincipal,
    email: string,
    proof: AppleAuthenticationDto,
  ): Promise<void> {
    assertSyntheticIdentityEmail(email);
    this.mail.assertAvailable();
    const delivery = await this.auth.withAppleProof(
      principal,
      proof,
      async (client) => {
        await this.auth.assertIdentitiesNotSuppressed(client, [
          { method: 'password', value: email },
        ]);
        const status = await sessionAuthority(client, principal);
        if (status.hasPassword)
          throw new ConflictException('Password already configured');
        return this.issueEmailProof(
          client,
          principal.userId,
          email,
          'add_password',
          principal,
        );
      },
    );
    if (delivery) await this.deliver(delivery);
  }

  async linkPassword(
    principal: AuthPrincipal,
    email: string,
    code: string,
    password: string,
    operationId?: string,
  ): Promise<void> {
    assertSyntheticIdentityEmail(email);
    if (principal.authMethod !== 'apple') throw new ForbiddenException();
    const receipt = this.auth.methodReceipt(
      principal,
      operationId,
      'password_link',
      [email, code, password],
    );
    if (await this.auth.replayIdentityMethod(principal, receipt)) return;
    const hash = await this.auth.hashPassword(password);
    const outcome = await this.auth.holderTransaction(
      principal.userId,
      async (client) => {
        const status = await sessionAuthority(client, principal);
        await this.auth.assertIdentitiesNotSuppressed(client, [
          { method: 'password', value: email },
        ]);
        await this.auth.assertHolderNotSuppressed(client, principal);
        if (receipt && await receipt.exists(client)) {
          await this.auth.reserveMethodEvidence(client, receipt);
          return { valid: true };
        }
        if (status.hasPassword) return { valid: false };
        const { rows: [proof] } = await client.query<{
          recovery_epoch: string | null;
          proof_hash: string;
          usable: boolean;
        }>(
          `SELECT recovery_epoch, proof_hash,
                  attempts < 5 AND consumed_at IS NULL AND expires_at > clock_timestamp()
                    AND family_id IS NOT DISTINCT FROM $2::uuid AS usable
           FROM public.identity_email_proofs
           WHERE user_id = $1 AND purpose = 'add_password' AND email = $3`,
          [principal.userId, principal.familyId, email],
        );
        if (
          proof?.usable &&
          proof.proof_hash !== this.digest(
            `${principal.userId}:add_password:${email}`, code,
          )
        ) {
          const epoch = proof.recovery_epoch ?? proof.proof_hash;
          const key = [
            principal.userId, principal.familyId, epoch, randomUUID(),
          ];
          const witness = this.auth.identityWitness(
            'auth.password_link_attempt',
            key,
            [email, epoch, code],
            principal,
          );
          const write = await witness.reserve(client, principal.userId);
          await write(['consume_email_proof', 'add_password', email,
            this.digest(`${principal.userId}:add_password:${email}`, code), principal.familyId ?? null]);
          return {
            valid: false,
            witness,
            row: await witness.record(client, principal.userId, [
              'password-link-proof-attempt', epoch, false,
            ]),
          };
        }
        if (!proof?.usable) return { valid: false };
        const proofHash = this.digest(`${principal.userId}:add_password:${email}`, code);
        if (proof.proof_hash !== proofHash) return { valid: false };
        await this.auth.reserveMethodEvidence(client, receipt);
        const write = this.auth.methodWriter(client, receipt);
        if (!(await write(['consume_email_proof', 'add_password', email, proofHash,
          principal.familyId ?? null]))) return { valid: false };
        await this.updateEmailCredential(write, email, hash, true);
        await receipt.record(write);
        return { valid: true };
      },
    );
    if (outcome.witness) await outcome.witness.confirm(outcome.row);
    if (!outcome.valid) throw new BadRequestException('Invalid or expired proof');
    if (receipt) await this.auth.confirmMethodEvidence(receipt);
  }

  async unlinkPassword(
    principal: AuthPrincipal,
    proof: AppleAuthenticationDto,
    operationId?: string,
  ): Promise<void> {
    const receipt = this.auth.methodReceipt(
      principal,
      operationId,
      'password_unlink',
      [proof.identityToken, proof.authorizationCode, proof.nonce],
    );
    await this.auth.withAppleProof(
      principal,
      proof,
      async (client) => {
        await this.auth.methodWriter(client, receipt)(['unlink_password']);
      },
      receipt,
    );
  }

  async methodOutcome(principal: AuthPrincipal, operationId: string) {
    const receipt = await IdentityMethodReceipt.read(this.db, principal, operationId);
    if (
      !receipt?.recovery_request_ref ||
      !(await this.auth.replayIdentityMethod(
        principal,
        new IdentityMethodReceipt(
          principal,
          operationId.toLowerCase(),
          receipt.action,
          receipt.recovery_request_ref,
        ),
      ))
    ) return { status: 'unknown' };
    return { status: 'committed', action: receipt.action };
  }

  private async updateEmailCredential(
    write: IdentityWrite,
    email: string,
    hash: string,
    verified: boolean,
  ) {
    try {
      if (!(await write(['set_email_credential', email, hash, verified])))
        throw new ForbiddenException('Invalid method proof');
    } catch (error) {
      if ((error as { constraint?: string }).constraint === 'users_email_key') {
        throw new ConflictException('Email unavailable');
      }
      throw error;
    }
  }

  async prepareChange(
    principal: AuthPrincipal,
    operationId: string,
    password: string,
  ) {
    const hash = await this.auth.provePassword(principal.userId, password);
    operationId = operationId.toLowerCase();
    const scope = [principal.userId, principal.familyId, operationId];
    const proof = createHmac('sha256', this.config.jwtSecret)
      .update(JSON.stringify(['identity-v1', 'change-proof-issuance', JSON.stringify(scope)]))
      .digest('base64url');
    const proofHash = this.digest('change', proof);
    const witness = this.auth.identityWitness(
      'auth.password_change_proof',
      scope,
      [...scope, hash],
      principal,
    );
    const result = await this.auth.holderTransaction(principal.userId, async (client) => {
      await sessionAuthority(client, principal, true);
      await this.auth.assertHolderNotSuppressed(client, principal);
      await this.auth.assertPasswordUnchanged(client, principal.userId, hash);
      const prior = await witness.read(client, principal.userId);
      const existing = await client.query<{ usable: boolean }>(
        `SELECT proof_hash = $4 AND committed_at IS NULL
             AND expires_at > clock_timestamp() AS usable
         FROM public.identity_password_changes
         WHERE user_id = $1 AND family_id = $2 AND operation_id = $3`,
        [...scope, proofHash],
      );
      if (prior) {
        await witness.reserve(client, principal.userId, prior);
        return { row: prior, usable: Boolean(existing.rows[0]?.usable) };
      }
      if (existing.rowCount) throw new ConflictException('Operation already exists');
      const write = await witness.reserve(client, principal.userId);
      await sessionAuthority(client, principal, true);
      if (!(await write(['issue_password_change', principal.familyId!, operationId,
        proofHash, new Date(principal.expiresAt!)])))
        throw new ConflictException('Operation already exists');
      return {
        row: await witness.record(client, principal.userId, ['password-change-proof', proofHash]),
        usable: true,
      };
    });
    await witness.confirm(result.row);
    if (!result.usable) throw new ConflictException('Operation already exists');
    return { proof };
  }

  async changePassword(
    principal: AuthPrincipal,
    operationId: string,
    proof: string,
    password: string,
  ): Promise<void> {
    const hash = await this.auth.hashPassword(password);
    const proofHash = this.digest('change', proof);
    const requestHash = JSON.stringify([
      principal.familyId,
      operationId,
      proofHash,
      this.digest('change-password', password),
    ]);
    const operationRef = this.auth.recoveryOperationReference(
      'auth.password_change',
      [principal.userId, principal.familyId, operationId],
    );
    const replayed = await this.auth.holderEvidenceTransaction(
      principal.userId,
      operationRef,
      requestHash,
      { type: 'password-credential-replaced' },
      { familyId: principal.familyId, operationId, proofHash },
      async (client, reserve, write) => {
        await sessionAuthority(client, principal, true);
        await this.auth.assertHolderNotSuppressed(client, principal);
        const receipt = await client.query<{
          proof_hash: string;
          committed_at: Date | null;
          proof_valid: boolean;
        }>(
          `SELECT proof_hash, committed_at,
                  clock_timestamp() < expires_at AS proof_valid
           FROM public.identity_password_changes
           WHERE user_id = $1 AND family_id = $2 AND operation_id = $3`,
          [principal.userId, principal.familyId, operationId],
        );
        const change = receipt.rows[0];
        if (
          !change ||
          change.proof_hash !== proofHash ||
          (!change.committed_at && !change.proof_valid)
        )
          throw new BadRequestException('Invalid or expired proof');
        const covered = await reserve(Boolean(change.committed_at));
        if (change.committed_at && !covered)
          throw new ServiceUnavailableException({
            code: 'RECOVERY_EVIDENCE_INCONCLUSIVE',
          });
        if (change.committed_at) return true;
        if (!(await write(['commit_password_change', principal.familyId!, operationId, proofHash])))
          throw new BadRequestException('Invalid or expired proof');
        await write(['replace_password', hash, principal.familyId ?? null]);
        return false;
      },
      principal,
    );
    if (replayed) throw new BadRequestException('Invalid or expired proof');
  }

  async changeOutcome(principal: AuthPrincipal, operationId: string) {
    await sessionAuthority(this.db, principal, true);
    const result = await this.db.query(
      `SELECT 1 FROM public.identity_password_changes
       WHERE user_id = $1 AND family_id = $2 AND operation_id = $3 AND committed_at IS NOT NULL`,
      [principal.userId, principal.familyId, operationId],
    );
    return { status: result.rowCount ? 'committed' : 'unknown' };
  }

  private async recoveryHolder(
    email: string,
    db: Pick<IdentityDatabaseService, 'query'> = this.db,
  ) {
    const result = await db.query<{ id: string }>(
      'SELECT id FROM public.users WHERE email = $1 AND password_hash IS NOT NULL AND email_verified_at IS NOT NULL',
      [email],
    );
    return result.rows[0]?.id;
  }

  private async issueEmailProof(
    client: PoolClient,
    userId: string,
    email: string,
    purpose: EmailPurpose,
    principal?: AuthPrincipal,
  ) {
    const familyId = purpose === 'add_password' ? principal?.familyId : undefined;
    const { rows: [previous] } = await client.query<{
      recovery_epoch: string | null;
      same_scope: boolean;
      usable: boolean;
      replaceable: boolean;
    }>(
      `SELECT recovery_epoch, email = $3 AND family_id IS NOT DISTINCT FROM $4::uuid AS same_scope,
          consumed_at IS NULL AND attempts < 5 AND expires_at > clock_timestamp() AS usable,
          expires_at <= clock_timestamp() OR
            (attempts < 5 AND expires_at <= clock_timestamp() + interval '14 minutes') AS replaceable
       FROM public.identity_email_proofs WHERE user_id = $1 AND purpose = $2`,
      [userId, purpose, email, familyId ?? null],
    );
    const replay = previous && !previous.replaceable;
    const epoch = replay ? previous.recovery_epoch : randomUUID();
    if (!epoch || (replay && (!previous.same_scope || !previous.usable))) return;
    const terms = [userId, purpose, email, familyId ?? null, epoch];
    const witness = this.auth.identityWitness('auth.email_issue', terms, terms, principal);
    const codeSeed = this.digest('email-proof-issue', JSON.stringify(terms));
    const code = String(parseInt(codeSeed.slice(0, 12), 16) % 1_000_000).padStart(6, '0');
    const hash = this.digest(`${userId}:${purpose}:${email}`, code);
    if (replay) {
      const prior = await witness.read(client, userId);
      if (!prior) throw new ServiceUnavailableException();
      await witness.reserve(client, userId, prior);
      if (await witness.isConfirmed(prior)) return;
      return { userId, email, purpose, code, hash, epoch, confirm: () => witness.confirm(prior) };
    }
    const write = await witness.reserve(client, userId);
    if (!(await write(['issue_email_proof', purpose, email, hash, familyId ?? null, epoch])))
      throw new ServiceUnavailableException();
    const row = await witness.record(client, userId, ['email-proof-issued', purpose, epoch, hash]);
    return { userId, email, purpose, code, hash, epoch, confirm: () => witness.confirm(row) };
  }

  private async deliver(delivery: {
    userId: string;
    email: string;
    purpose: EmailPurpose;
    code: string;
    hash: string;
    epoch: string;
    confirm: () => Promise<void>;
  }) {
    await delivery.confirm();
    try {
      await this.mail.deliver(delivery.email, delivery.purpose, delivery.code);
    } catch (error) {
      const scope = [delivery.userId, delivery.purpose, delivery.epoch];
      const witness = this.auth.identityWitness('auth.email_delivery_revoke', scope, scope);
      const row = await this.auth.holderTransaction(delivery.userId, async (client) => {
        const prior = await witness.read(client, delivery.userId);
        if (prior) {
          await witness.reserve(client, delivery.userId, prior);
          return prior;
        }
        const current = await client.query(
          `SELECT 1 FROM public.identity_email_proofs
           WHERE user_id = $1 AND purpose = $2 AND recovery_epoch = $3 AND consumed_at IS NULL`,
          scope,
        );
        if (!current.rowCount) return;
        const write = await witness.reserve(client, delivery.userId);
        await write(['invalidate_email_proof', delivery.purpose, delivery.epoch]);
        return witness.record(client, delivery.userId, ['email-proof-invalidated', delivery.epoch]);
      });
      await witness.confirm(row);
      throw error;
    }
  }

  private digest(scope: string, proof: string) {
    return createHmac('sha256', this.config.jwtSecret)
      .update(JSON.stringify(['identity-v1', scope, proof]))
      .digest('hex');
  }
}
