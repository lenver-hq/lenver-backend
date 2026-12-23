import {
  IdentityDatabaseService,
  ProofIssuerDatabaseService,
} from '../../common/database/database.service';
import type { RecoveryEpoch } from '../../common/database/recovery-epoch-context';
import { RecoveryAdmissionService } from '../recovery/recovery-admission';
import {
  isRecoveryEpoch,
  type RecoveryEpochService,
} from '../recovery/recovery-epoch';
import type { DeletionWorkerStep } from '../recovery/recovery-writer-evidence';
import { recoveryWriterEvidenceStub } from '../recovery/recovery-writer-evidence.spec-helper';
import { DeletionsService } from './deletions.service';

const activeRecoveryEpoch: RecoveryEpoch = {
  epoch: '1',
  sourceGeneration: '1:1',
  schemaMarker: 'lenver-v6b-test',
  replayDigest: 'a'.repeat(64),
  evidenceDigest: 'b'.repeat(64),
};

function recoveryEpochIsValid(current: RecoveryEpoch | undefined): boolean {
  return (
    current !== undefined &&
    isRecoveryEpoch(current.epoch) &&
    typeof current.sourceGeneration === 'string' &&
    /^\d+:\d+$/.test(current.sourceGeneration) &&
    typeof current.schemaMarker === 'string' &&
    current.schemaMarker.length > 0 &&
    /^[a-f0-9]{64}$/.test(current.replayDigest) &&
    /^[a-f0-9]{64}$/.test(current.evidenceDigest)
  );
}

function recoveryEpochServiceDouble(
  current: RecoveryEpoch | undefined = activeRecoveryEpoch,
): RecoveryEpochService {
  return {
    withCurrent: jest.fn(async (work: () => Promise<unknown>) => {
      if (!recoveryEpochIsValid(current))
        throw new Error('Recovery epoch is unavailable or invalid');
      return work();
    }),
  } as unknown as RecoveryEpochService;
}

describe('DeletionsService', () => {
  function stubWorkerStep(service: DeletionsService) {
    return jest.spyOn(
      service as unknown as {
        applyWorkerStep(
          step: DeletionWorkerStep,
          requestId: string,
          holderId: string,
          terminalAt?: string,
        ): Promise<Date | null>;
      },
      'applyWorkerStep',
    );
  }

  it('retries deletion processing after PostgreSQL 40P01', async () => {
    const requestId = '00000000-0000-4000-8000-000000000001';
    let processed = false;
    let deadlockOnce = true;
    const before = {
      holder_id: '00000000-0000-4000-8000-000000000002',
      provider_required: false,
      data_status: 'pending',
      provider_status: 'not_applicable',
      status: 'accepted',
      provider_evidence_preserved: false,
      holder_present: true,
      live_sessions: '0',
      remaining_data: '3',
      tombstone_completed: false,
    };
    const after = {
      ...before,
      data_status: 'complete',
      status: 'processing',
      holder_present: false,
      remaining_data: '0',
      tombstone_completed: true,
    };
    const query = jest.fn((sql: string) => {
      if (sql.includes('next_account_deletion'))
        return Promise.resolve({ rows: [{ request_id: requestId }] });
      if (sql.includes('account_deletion_worker_witness'))
        return Promise.resolve({ rows: [processed ? after : before] });
      return Promise.resolve({ rows: [] });
    });
    const recoveryEvidence = recoveryWriterEvidenceStub();
    recoveryEvidence.readDeletionEvents = jest
      .fn()
      .mockResolvedValue([
        { eventType: 'DELETION_ACCEPTED' },
        { eventType: 'SESSION_REVOKED' },
      ]) as never;
    const epochs = recoveryEpochServiceDouble();
    const service = new DeletionsService(
      { query } as unknown as IdentityDatabaseService,
      {} as ProofIssuerDatabaseService,
      {} as never,
      {
        isWriterCovered: jest.fn().mockResolvedValue(true),
      } as unknown as RecoveryAdmissionService,
      recoveryEvidence,
      undefined,
      epochs,
    );

    const apply = stubWorkerStep(service).mockImplementation(async (step) => {
      if (step === 'purge' && deadlockOnce) {
        deadlockOnce = false;
        throw { code: '40P01' };
      }
      if (step === 'purge') processed = true;
      return null;
    });
    await (
      service as unknown as { processOne: () => Promise<void> }
    ).processOne();

    const processCalls = apply.mock.calls.filter(([step]) => step === 'purge');
    expect(processCalls).toHaveLength(2);
    expect(processCalls[0]).toEqual(processCalls[1]);
    expect(apply).toHaveBeenNthCalledWith(
      3,
      'confirm_purge',
      requestId,
      before.holder_id,
    );
    expect(recoveryEvidence.recordDeletionEvent).toHaveBeenCalledWith(
      expect.objectContaining({ eventType: 'DELETION_PURGE_PREPARED' }),
    );
    expect(recoveryEvidence.recordDeletionEvent).toHaveBeenCalledWith(
      expect.objectContaining({ eventType: 'DELETION_DATA_PURGED' }),
    );
    expect(epochs.withCurrent).toHaveBeenCalledTimes(1);
  });

  it('purges Apple-backed local data and leaves provider revocation pending', async () => {
    let processed = false;
    const before = {
      holder_id: 'holder',
      provider_required: true,
      data_status: 'pending',
      provider_status: 'pending',
      status: 'accepted',
      provider_evidence_preserved: true,
      holder_present: true,
      live_sessions: '0',
      remaining_data: '2',
      tombstone_completed: false,
    };
    const after = {
      ...before,
      data_status: 'complete',
      status: 'partial',
      holder_present: false,
      remaining_data: '0',
      tombstone_completed: true,
    };
    const query = jest.fn((sql: string) => {
      if (sql.includes('next_account_deletion'))
        return Promise.resolve({ rows: [{ request_id: 'request' }] });
      if (sql.includes('account_deletion_worker_witness'))
        return Promise.resolve({ rows: [processed ? after : before] });
      return Promise.resolve({ rows: [] });
    });
    const recoveryEvidence = recoveryWriterEvidenceStub();
    recoveryEvidence.readDeletionEvents = jest
      .fn()
      .mockResolvedValue([
        { eventType: 'DELETION_ACCEPTED' },
        { eventType: 'SESSION_REVOKED' },
      ]) as never;
    const epochs = recoveryEpochServiceDouble();
    const service = new DeletionsService(
      { query } as unknown as IdentityDatabaseService,
      {} as ProofIssuerDatabaseService,
      {} as never,
      {
        isWriterCovered: jest.fn().mockResolvedValue(true),
      } as unknown as RecoveryAdmissionService,
      recoveryEvidence,
      undefined,
      epochs,
    );

    const apply = stubWorkerStep(service).mockImplementation(async (step) => {
      if (step === 'purge') processed = true;
      return null;
    });
    await (
      service as unknown as { processOne: () => Promise<void> }
    ).processOne();

    expect(apply.mock.calls).toEqual([
      ['purge', 'request', 'holder'],
      ['confirm_purge', 'request', 'holder'],
    ]);
    expect(recoveryEvidence.recordDeletionEvent).toHaveBeenCalledWith(
      expect.objectContaining({
        eventType: 'DELETION_DATA_PURGED',
        effect: expect.objectContaining({
          providerStatus: 'pending',
          providerEvidencePreserved: true,
        }),
      }),
    );
    expect(epochs.withCurrent).toHaveBeenCalledTimes(1);
  });

  it('records status expiry before and after the retention purge', async () => {
    const requestId = '00000000-0000-4000-8000-000000000005';
    const holderId = '00000000-0000-4000-8000-000000000006';
    const terminalAt = new Date('2026-01-01T00:00:00.000Z');
    const query = jest.fn((sql: string) => {
      if (sql.includes('next_account_deletion'))
        return Promise.resolve({ rows: [{ request_id: null }] });
      if (sql.includes('expired_account_deletion_status_candidates'))
        return Promise.resolve({
          rows: [
            {
              request_id: requestId,
              holder_id: holderId,
              terminal_at: terminalAt,
            },
          ],
        });
      return Promise.resolve({ rows: [] });
    });
    const recoveryEvidence = recoveryWriterEvidenceStub();
    recoveryEvidence.readDeletionEvents = jest
      .fn()
      .mockResolvedValue([{ eventType: 'DELETION_DATA_PURGED' }]) as never;
    const epochs = recoveryEpochServiceDouble();
    const service = new DeletionsService(
      { query } as unknown as IdentityDatabaseService,
      {} as ProofIssuerDatabaseService,
      {} as never,
      {
        isWriterCovered: jest.fn().mockResolvedValue(true),
      } as unknown as RecoveryAdmissionService,
      recoveryEvidence,
      undefined,
      epochs,
    );

    const apply = stubWorkerStep(service).mockImplementation(async (step) =>
      step === 'expire' ? terminalAt : null,
    );
    await (
      service as unknown as { processOne: () => Promise<void> }
    ).processOne();

    expect(apply.mock.calls).toEqual([
      ['expire', requestId, holderId, terminalAt.toISOString()],
      ['confirm_expiry', requestId, holderId, terminalAt.toISOString()],
    ]);
    expect(recoveryEvidence.recordDeletionEvent).toHaveBeenNthCalledWith(
      1,
      expect.objectContaining({ eventType: 'DELETION_STATUS_EXPIRY_PREPARED' }),
    );
    expect(recoveryEvidence.recordDeletionEvent).toHaveBeenNthCalledWith(
      2,
      expect.objectContaining({ eventType: 'DELETION_STATUS_EXPIRED' }),
    );
    expect(epochs.withCurrent).toHaveBeenCalledTimes(1);
  });

  it('retries request acceptance after a deadlock using the original request identity', async () => {
    const result = {
      requestId: '00000000-0000-4000-8000-000000000001',
      status: 'accepted',
      dataStatus: 'pending',
      providerStatus: 'not_applicable',
      acceptedAt: '2026-12-05T00:00:00.000Z',
      updatedAt: '2026-12-05T00:00:00.000Z',
      completedAt: null,
      errorCode: null,
    };
    let deadlockOnce = true;
    const query = jest.fn((sql: string) => {
      if (sql.includes('accept_account_deletion') && deadlockOnce) {
        deadlockOnce = false;
        return Promise.reject({ code: '40P01' });
      }
      if (sql.includes('accept_account_deletion'))
        return Promise.resolve({ rows: [{ result }] });
      if (sql.includes('account_deletion_acceptance_witness'))
        return Promise.resolve({
          rows: [
            {
              holder_id: '00000000-0000-4000-8000-000000000002',
              provider_required: false,
              result,
            },
          ],
        });
      return Promise.resolve({ rows: [] });
    });
    const auth = {
      holderTransaction: async (
        _holder: string,
        work: (client: { query: typeof query }) => Promise<unknown>,
      ) => {
        for (let attempt = 0; attempt < 3; attempt += 1) {
          try {
            return await work({ query });
          } catch (error) {
            if ((error as { code?: string }).code !== '40P01' || attempt === 2)
              throw error;
          }
        }
      },
    };
    const recoveryEvidence = recoveryWriterEvidenceStub();
    recoveryEvidence.readDeletionEvents = jest
      .fn()
      .mockResolvedValue([{ eventType: 'DELETION_REQUEST_PREPARED' }]) as never;
    const service = new DeletionsService(
      { query } as unknown as IdentityDatabaseService,
      {} as ProofIssuerDatabaseService,
      auth as never,
      {
        isWriterCovered: jest.fn().mockResolvedValue(true),
      } as unknown as RecoveryAdmissionService,
      recoveryEvidence,
    );

    await expect(
      service.accept(
        {
          userId: '00000000-0000-4000-8000-000000000002',
          familyId: '00000000-0000-4000-8000-000000000003',
          authMethod: 'password',
          expiresAt: Date.now() + 60_000,
        } as never,
        result.requestId,
        '00000000-0000-4000-8000-000000000004',
        Buffer.alloc(32).toString('base64url'),
      ),
    ).resolves.toEqual(result);
    const acceptedCalls = query.mock.calls.filter(([sql]) =>
      sql.includes('accept_account_deletion'),
    );
    expect(acceptedCalls).toHaveLength(2);
    expect(acceptedCalls[0]).toEqual(acceptedCalls[1]);
  });

  it('keeps the deletion worker quiescent without signed writer coverage', async () => {
    const query = jest.fn();
    const service = new DeletionsService(
      { query } as unknown as IdentityDatabaseService,
      {} as ProofIssuerDatabaseService,
      {} as never,
      {
        isWriterCovered: jest.fn().mockResolvedValue(false),
      } as unknown as RecoveryAdmissionService,
    );

    service.onModuleInit();
    await (
      service as unknown as { processOne: () => Promise<void> }
    ).processOne();

    expect(query).not.toHaveBeenCalled();
    service.onModuleDestroy();
  });

  it('keeps the deletion worker quiescent when the recovery epoch is absent or invalid', async () => {
    const admission = {
      isWriterCovered: jest.fn().mockResolvedValue(true),
    } as unknown as RecoveryAdmissionService;

    const absentEpochQuery = jest.fn();
    const absentEpochService = new DeletionsService(
      { query: absentEpochQuery } as unknown as IdentityDatabaseService,
      {} as ProofIssuerDatabaseService,
      {} as never,
      admission,
      recoveryWriterEvidenceStub(),
    );
    await (
      absentEpochService as unknown as { processOne: () => Promise<void> }
    ).processOne();

    const invalidEpochQuery = jest.fn();
    const invalidEpochs = recoveryEpochServiceDouble({
      ...activeRecoveryEpoch,
      epoch: '0',
    });
    const invalidEpochService = new DeletionsService(
      { query: invalidEpochQuery } as unknown as IdentityDatabaseService,
      {} as ProofIssuerDatabaseService,
      {} as never,
      admission,
      recoveryWriterEvidenceStub(),
      undefined,
      invalidEpochs,
    );
    await (
      invalidEpochService as unknown as { processOne: () => Promise<void> }
    ).processOne();

    expect(absentEpochQuery).not.toHaveBeenCalled();
    expect(invalidEpochs.withCurrent).toHaveBeenCalledTimes(1);
    expect(invalidEpochQuery).not.toHaveBeenCalled();
  });
});
