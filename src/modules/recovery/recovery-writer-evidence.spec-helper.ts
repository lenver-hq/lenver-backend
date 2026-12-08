import type { RecoveryWriterEvidenceService } from './recovery-writer-evidence';

export function recoveryWriterEvidenceStub() {
  return {
    operationReference: jest.fn(
      (operation: string, value: unknown) =>
        `${operation}:${JSON.stringify(value)}`,
    ),
    reserve: jest.fn().mockResolvedValue(true),
    authorizeFinancialMutation: jest.fn().mockResolvedValue({
      termsDigest: '0'.repeat(64),
      expires: Date.now() + 15_000,
      mac: Buffer.alloc(32),
    }),
    authorizeIdentityMutation: jest.fn().mockResolvedValue({
      termsDigest: '0'.repeat(64),
      expires: Date.now() + 15_000,
      mac: Buffer.alloc(32),
    }),
    authorizeDeletionAcceptance: jest.fn().mockResolvedValue({
      termsDigest: '0'.repeat(64),
      expires: Date.now() + 15_000,
      mac: Buffer.alloc(32),
    }),
    confirm: jest.fn().mockResolvedValue(undefined),
    hasEffect: jest.fn().mockResolvedValue(true),
    assertIdentityNotSuppressed: jest.fn().mockResolvedValue(undefined),
    assertHolderNotSuppressed: jest.fn().mockResolvedValue(undefined),
    lockDeletionIdentityReferences: jest.fn().mockResolvedValue([]),
    recordDeletionEvent: jest.fn().mockResolvedValue(undefined),
    readDeletionEvents: jest.fn().mockResolvedValue([]),
  } as unknown as RecoveryWriterEvidenceService;
}
