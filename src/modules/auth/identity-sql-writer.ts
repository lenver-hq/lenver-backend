import type { PoolClient } from 'pg';
import type { RecoveryWriterEvidenceService } from '../recovery/recovery-writer-evidence';
import type { EmailPurpose } from './identity-email-delivery';
import type { AuthPrincipal } from './auth.types';
import type { IdentityMethodAction } from './identity-method-receipt';

type IdentityCommand =
  | ['create_password_user', email: string, passwordHash: string]
  | ['create_apple_user', email: string | null]
  | [
      'create_apple_identity',
      id: string,
      subject: string,
      email: string | null,
      privateEmail: boolean,
      ciphertext: string,
    ]
  | [
      'renew_apple_identity',
      id: string,
      email: string | null,
      privateEmail: boolean,
      ciphertext: string,
    ]
  | [
      'relink_apple_identity',
      id: string,
      email: string | null,
      privateEmail: boolean,
      ciphertext: string,
    ]
  | ['revoke_apple_identity', id: string]
  | ['confirm_apple_validation', id: string]
  | ['unlink_apple_identity']
  | [
      'issue_session',
      id: string,
      familyId: string,
      tokenHash: string,
      identityId: string | null,
      familyExpiresAt: Date | null,
    ]
  | ['revoke_session', tokenHash: string]
  | ['revoke_family', familyId: string]
  | ['verify_email']
  | ['invalidate_verification']
  | [
      'issue_email_proof',
      purpose: EmailPurpose,
      email: string,
      proofHash: string,
      familyId: string | null,
      epoch: string,
    ]
  | [
      'consume_email_proof',
      purpose: EmailPurpose,
      email: string,
      proofHash: string,
      familyId: string | null,
    ]
  | ['invalidate_email_proof', purpose: EmailPurpose, epoch: string]
  | [
      'set_email_credential',
      email: string,
      passwordHash: string,
      verified: boolean,
    ]
  | ['unlink_password']
  | [
      'issue_password_change',
      familyId: string,
      operationId: string,
      proofHash: string,
      sessionExpiresAt: Date,
    ]
  | [
      'commit_password_change',
      familyId: string,
      operationId: string,
      proofHash: string,
    ]
  | ['replace_password', passwordHash: string, preserveFamily: string | null]
  | [
      'record_method',
      familyId: string,
      operationId: string,
      action: IdentityMethodAction,
    ]
  | ['record_witness', effectRef: string];

export type IdentityWrite = (command: IdentityCommand) => Promise<boolean>;

export function identitySqlWriter(
  evidence: RecoveryWriterEvidenceService,
  client: PoolClient,
  operationRef: string,
  holderId: string,
  requestRef: string,
  principal?: AuthPrincipal,
): IdentityWrite {
  return async (command) => {
    const terms = [
      command,
      principal?.familyId ?? null,
      principal?.authMethod ?? null,
    ];
    const attestation = await evidence.authorizeIdentityMutation(
      client,
      operationRef,
      holderId,
      requestRef,
      terms,
    );
    const {
      rows: [row],
    } = await client.query<{ applied: boolean }>(
      'SELECT public.apply_attested_identity_command($1,$2,$3,$4,$5,$6,$7) AS applied',
      [
        operationRef,
        holderId,
        requestRef,
        JSON.stringify(terms),
        attestation.termsDigest,
        attestation.expires,
        attestation.mac,
      ],
    );
    return row?.applied === true;
  };
}
