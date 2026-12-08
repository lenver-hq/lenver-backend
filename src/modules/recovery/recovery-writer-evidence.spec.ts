import {
  LocalRecoveryEvidenceStore,
  RecoveryEvidenceError,
  hmacRecoveryReference,
  type RecoveryEvidenceInput,
  type SignedEvidenceRecord,
  type VerifiedRecoveryHead,
} from './recovery-evidence';
import { RecoveryWriterEvidenceService } from './recovery-writer-evidence';

describe('RecoveryWriterEvidenceService', () => {
  const referenceKey = Buffer.alloc(32, 1);

  it('bases financial attestation expiry on PostgreSQL time', async () => {
    const holderId = '00000000-0000-4000-8000-000000000001';
    const operationRef =
      'transactions.create:00000000-0000-4000-8000-000000000002';
    const requestHash = 'a'.repeat(64);
    const records = [
      {
        eventType: 'INTENT_RESERVED',
        operationRef,
        holderRef: hmacRecoveryReference(holderId, referenceKey),
        requestDigest: hmacRecoveryReference(requestHash, referenceKey),
        sourceGeneration: 'generation',
        schemaMarker: 'schema',
        sourcePosition: '0/10',
        sequence: 1,
      },
    ] as SignedEvidenceRecord[];
    const client = {
      query: jest.fn().mockResolvedValue({
        rows: [
          {
            binding: 'database|started|pid|xid',
            termsDigest: 'b'.repeat(64),
            serverNowMs: '1796646173482',
          },
        ],
      }),
    };
    const service = new RecoveryWriterEvidenceService({
      store: {
        readVerifiedRecords: jest.fn().mockResolvedValue(records),
      } as unknown as LocalRecoveryEvidenceStore,
      provenance: jest.fn().mockResolvedValue({
        sourceGeneration: 'generation',
        schemaMarker: 'schema',
        sourcePosition: '0/20',
      }),
      referenceKey,
      financialWriterKey: Buffer.alloc(32, 2),
    });
    const originalNow = jest.spyOn(Date, 'now').mockReturnValue(1);

    try {
      const attestation = await service.authorizeFinancialMutation(
        client as never,
        operationRef,
        holderId,
        requestHash,
        { id: '00000000-0000-4000-8000-000000000003' },
      );
      expect(attestation.expires).toBe(1796646188482);
      expect(client.query.mock.calls[0][0]).toContain('clock_timestamp()');
    } finally {
      originalNow.mockRestore();
    }
  });

  it('replays an existing canonical receipt without inventing a historical intent', async () => {
    const appendIf = jest.fn(
      (decide: Parameters<LocalRecoveryEvidenceStore['appendIf']>[0]) => {
        expect(decide([])).toBeUndefined();
        return Promise.resolve(undefined);
      },
    );
    const store = { appendIf } as unknown as LocalRecoveryEvidenceStore;
    const provenance = jest.fn();
    const service = new RecoveryWriterEvidenceService({
      store,
      provenance,
      referenceKey,
    });

    await expect(
      service.reserve(
        'transactions.create:key',
        'holder',
        'a'.repeat(64),
        true,
      ),
    ).resolves.toBe(false);
    expect(appendIf).toHaveBeenCalledTimes(1);
    expect(provenance).not.toHaveBeenCalled();
  });

  it('rechecks a receipt when a concurrent commit wins after the initial lookup', async () => {
    const operationRef = 'transactions.create:key';
    const requestHash = 'a'.repeat(64);
    const records = [
      {
        eventType: 'INTENT_RESERVED',
        operationRef,
        holderRef: hmacRecoveryReference('holder', referenceKey),
        requestDigest: hmacRecoveryReference(requestHash, referenceKey),
        sequence: 1,
      },
      {
        eventType: 'EFFECT_COMMITTED',
        operationRef,
        holderRef: hmacRecoveryReference('holder', referenceKey),
        requestDigest: hmacRecoveryReference(requestHash, referenceKey),
        effectDigest: 'effect-digest',
        receiptDigest: 'receipt-digest',
        sequence: 2,
      },
    ] as SignedEvidenceRecord[];
    const head = {
      sequence: 2,
      digest: 'd'.repeat(64),
    } as VerifiedRecoveryHead;
    const appendIf = jest.fn(
      (decide: Parameters<LocalRecoveryEvidenceStore['appendIf']>[0]) => {
        expect(decide(records)).toBeUndefined();
        return Promise.resolve(head);
      },
    );
    const receiptExists = jest.fn().mockResolvedValue(true);
    const service = new RecoveryWriterEvidenceService({
      store: { appendIf } as unknown as LocalRecoveryEvidenceStore,
      provenance: jest.fn(),
      receiptExists,
      referenceKey,
    });

    await expect(
      service.reserve(operationRef, 'holder', requestHash),
    ).resolves.toBe(true);
    expect(receiptExists).toHaveBeenCalledWith(
      'holder',
      'key',
      requestHash,
      undefined,
      'transactions.create',
    );
  });

  it('refreshes PostgreSQL provenance after a stale-LSN append rejection', async () => {
    const records: SignedEvidenceRecord[] = [];
    const head = {
      sequence: 1,
      eventId: 'event-1',
      digest: 'd'.repeat(64),
    } as VerifiedRecoveryHead;
    const append = jest
      .fn<Promise<VerifiedRecoveryHead>, [RecoveryEvidenceInput]>()
      .mockRejectedValueOnce(
        new RecoveryEvidenceError(
          'Evidence source position cannot move backwards',
        ),
      )
      .mockImplementationOnce((input) => {
        records.push({
          ...input,
          evidenceVersion: 1,
          environmentId: 'test',
          sequence: 1,
          previousDigest: '0'.repeat(64),
          keyId: 'test',
          digest: head.digest,
          signature: 'test',
        });
        return Promise.resolve({
          ...head,
          eventId: input.eventId,
          eventType: input.eventType,
        });
      });
    const store = {
      appendIf: jest.fn(
        (decide: Parameters<LocalRecoveryEvidenceStore['appendIf']>[0]) => {
          const input = decide(records);
          if (input) return append(input);
          return Promise.resolve(head);
        },
      ),
    } as unknown as LocalRecoveryEvidenceStore;
    const provenance = jest
      .fn()
      .mockResolvedValueOnce({
        sourceGeneration: 'generation',
        schemaMarker: 'schema',
        sourcePosition: '0/10',
      })
      .mockResolvedValueOnce({
        sourceGeneration: 'generation',
        schemaMarker: 'schema',
        sourcePosition: '0/20',
      });
    const service = new RecoveryWriterEvidenceService({
      store,
      provenance,
      referenceKey,
    });

    await expect(
      service.reserve('transactions.create:key', 'holder', 'a'.repeat(64)),
    ).resolves.toBe(true);
    expect(provenance).toHaveBeenCalledTimes(2);
    expect(append).toHaveBeenCalledTimes(2);
    expect(append.mock.calls[1][0].sourcePosition).toBe('0/20');
  });
});
