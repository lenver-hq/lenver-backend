import { BadRequestException, ConflictException } from '@nestjs/common';
import { Test, TestingModule } from '@nestjs/testing';
import { createHash } from 'crypto';
import { DatabaseService } from '../../common/database/database.service';
import {
  CreateTransactionDto,
  TransactionType,
} from './dto/create-transaction.dto';
import { MvpWriteIntentService } from '../accounts/mvp-write-intent.service';
import { TransactionsService } from './transactions.service';
import { RecoveryWriterEvidenceService } from '../recovery/recovery-writer-evidence';

describe('TransactionsService', () => {
  interface TestQueryResult {
    rows: unknown[];
  }

  const dto: CreateTransactionDto = {
    accountId: '00000000-0000-4000-8000-000000000001',
    categoryId: '00000000-0000-4000-8000-000000000002',
    type: TransactionType.INCOME,
    amountMinor: '15000',
    currency: 'BRL',
    description: 'Salary',
    occurredAt: '2026-07-30T18:00:00.000000Z',
    clientMutationId: '00000000-0000-4000-8000-000000000003',
  };
  const idempotencyKey = '00000000-0000-4000-8000-000000000004';
  const userId = '00000000-0000-4000-8000-000000000010';
  const persistenceRecord = {
    id: '00000000-0000-4000-8000-000000000005',
    account_id: dto.accountId,
    category_id: dto.categoryId ?? null,
    type: dto.type,
    amount_minor: dto.amountMinor,
    currency: dto.currency,
    description: dto.description ?? null,
    occurred_at: '2026-07-30T18:00:00.000000Z',
    created_at: '2026-07-30T18:00:01.123456Z',
  };
  const response = {
    id: persistenceRecord.id,
    accountId: dto.accountId,
    categoryId: dto.categoryId ?? null,
    type: dto.type,
    amountMinor: dto.amountMinor,
    currency: dto.currency,
    description: dto.description ?? null,
    occurredAt: dto.occurredAt,
    createdAt: '2026-07-30T18:00:01.123456Z',
  };

  let service: TransactionsService;
  let query: jest.Mock<Promise<TestQueryResult>, [string, unknown[]?]>;
  let release: jest.Mock<void, [discard?: boolean]>;
  let confirm: jest.Mock;
  type TestClientQuery = (
    text: string,
    params?: unknown[],
  ) => Promise<TestQueryResult>;
  let getClient: jest.Mock<
    Promise<{ query: TestClientQuery; release: typeof release }>,
    []
  >;

  beforeEach(async () => {
    query = jest.fn<Promise<TestQueryResult>, [string, unknown[]?]>();
    release = jest.fn<void, [discard?: boolean]>();
    confirm = jest.fn().mockResolvedValue(undefined);
    getClient = jest
      .fn<Promise<{ query: TestClientQuery; release: typeof release }>, []>()
      .mockResolvedValue({
        query: (text: string, params?: unknown[]) =>
          text.startsWith('SELECT public.lenver_lock_holder')
            ? Promise.resolve({ rows: [{ id: userId }] })
            : params
              ? query(text, params)
              : query(text),
        release,
      });

    const module: TestingModule = await Test.createTestingModule({
      providers: [
        TransactionsService,
        MvpWriteIntentService,
        {
          provide: DatabaseService,
          useValue: { getClient },
        },
        {
          provide: RecoveryWriterEvidenceService,
          useValue: {
            reserve: jest.fn().mockResolvedValue(true),
            authorizeFinancialMutation: jest.fn().mockResolvedValue({
              termsDigest: '0'.repeat(64),
              expires: Date.now() + 15_000,
              mac: Buffer.alloc(32),
            }),
            confirm,
          },
        },
      ],
    }).compile();

    service = module.get<TransactionsService>(TransactionsService);
  });

  it('maps a newly created PostgreSQL row to the camelCase contract', async () => {
    query
      .mockResolvedValueOnce({ rows: [] })
      .mockResolvedValueOnce({ rows: [] })
      .mockResolvedValueOnce({ rows: [] })
      .mockResolvedValueOnce({ rows: [{ currency: 'BRL' }] })
      .mockResolvedValueOnce({ rows: [{ exists: 1 }] })
      .mockResolvedValueOnce({ rows: [persistenceRecord] })
      .mockResolvedValueOnce({ rows: [] })
      .mockResolvedValueOnce({ rows: [] });

    await expect(
      service.createTransaction(dto, idempotencyKey, userId),
    ).resolves.toEqual(response);

    const command = query.mock.calls.find(([sql]) =>
      sql.includes('FROM public.insert_authorized_transaction'),
    );
    expect(command?.[1]).toEqual(
      expect.arrayContaining([`transactions.create:${idempotencyKey}`]),
    );
    expect(query).toHaveBeenLastCalledWith('COMMIT');
    expect(release).toHaveBeenCalledTimes(1);
  });

  it('retries the whole transaction after a PostgreSQL deadlock', async () => {
    query
      .mockRejectedValueOnce({ code: '40P01' })
      .mockResolvedValueOnce({ rows: [] }) // rollback
      .mockResolvedValueOnce({ rows: [] }) // advisory lock
      .mockResolvedValueOnce({ rows: [] }) // idempotency lookup
      .mockResolvedValueOnce({ rows: [] }) // durable intent
      .mockResolvedValueOnce({ rows: [{ currency: 'BRL' }] })
      .mockResolvedValueOnce({ rows: [{ exists: 1 }] })
      .mockResolvedValueOnce({ rows: [persistenceRecord] })
      .mockResolvedValueOnce({ rows: [] }) // receipt
      .mockResolvedValueOnce({ rows: [] }); // commit

    await expect(
      service.createTransaction(dto, idempotencyKey, userId),
    ).resolves.toEqual(response);

    expect(getClient).toHaveBeenCalledTimes(2);
    expect(query.mock.calls.filter(([sql]) => sql === 'ROLLBACK')).toHaveLength(
      1,
    );
    expect(release).toHaveBeenCalledTimes(2);
  });

  it.each(['COMMIT', 'confirmation'])(
    'does not retry a deadlock-coded failure at %s',
    async (phase) => {
      const requestHash = await getRequestHash();
      getClient.mockClear();
      release.mockClear();
      confirm.mockClear();
      query.mockReset();

      // Use the retry classifier's code to verify that transaction phase takes precedence.
      const failure = Object.assign(new Error('synthetic failure'), { code: '40P01' });
      query
        .mockResolvedValueOnce({ rows: [] })
        .mockResolvedValueOnce({ rows: [] })
        .mockResolvedValueOnce({ rows: [{ response, request_hash: requestHash }] });
      if (phase === 'COMMIT') {
        query.mockRejectedValueOnce(failure).mockResolvedValueOnce({ rows: [] });
      } else {
        query.mockResolvedValueOnce({ rows: [] });
        confirm.mockRejectedValueOnce(failure);
      }

      await expect(service.createTransaction(dto, idempotencyKey, userId))
        .rejects.toBe(failure);
      expect(getClient).toHaveBeenCalledTimes(1);
      expect(query.mock.calls.filter(([sql]) => sql === 'COMMIT')).toHaveLength(1);
      expect(query.mock.calls.filter(([sql]) => sql === 'ROLLBACK'))
        .toHaveLength(phase === 'COMMIT' ? 1 : 0);
      expect(confirm).toHaveBeenCalledTimes(phase === 'COMMIT' ? 0 : 1);
      expect(release.mock.calls).toEqual([[phase === 'COMMIT' ? true : undefined]]);
    },
  );

  it('normalizes a legacy snake_case stored response on identical replay', async () => {
    const requestHash = await getRequestHash();
    query.mockReset();
    query
      .mockResolvedValueOnce({ rows: [] })
      .mockResolvedValueOnce({ rows: [] })
      .mockResolvedValueOnce({
        rows: [{ response: persistenceRecord, request_hash: requestHash }],
      })
      .mockResolvedValueOnce({ rows: [] });

    await expect(
      service.createTransaction(dto, idempotencyKey, userId),
    ).resolves.toEqual(response);
    expect(query).toHaveBeenCalledTimes(4);
    expect(query).toHaveBeenLastCalledWith('COMMIT');
  });

  it('replays a pre-rename idempotency key using the renamed transaction type', async () => {
    const legacyRequestHash = createHash('sha256')
      .update(
        JSON.stringify({
          accountId: dto.accountId,
          categoryId: dto.categoryId ?? null,
          type: 'credit',
          amountMinor: dto.amountMinor,
          currency: dto.currency,
          description: dto.description ?? null,
          occurredAt: dto.occurredAt,
          clientMutationId: dto.clientMutationId,
        }),
      )
      .digest('hex');
    query
      .mockResolvedValueOnce({ rows: [] })
      .mockResolvedValueOnce({ rows: [] })
      .mockResolvedValueOnce({
        rows: [{ response, request_hash: legacyRequestHash }],
      })
      .mockResolvedValueOnce({ rows: [] });

    await expect(
      service.createTransaction(dto, idempotencyKey, userId),
    ).resolves.toEqual(response);
    expect(query).toHaveBeenLastCalledWith('COMMIT');
  });

  it('rolls back and returns 409 for conflicting replay', async () => {
    query
      .mockResolvedValueOnce({ rows: [] })
      .mockResolvedValueOnce({ rows: [] })
      .mockResolvedValueOnce({
        rows: [{ response, request_hash: 'different-request-hash' }],
      })
      .mockResolvedValueOnce({ rows: [] });

    await expect(
      service.createTransaction(dto, idempotencyKey, userId),
    ).rejects.toBeInstanceOf(ConflictException);
    expect(query).toHaveBeenLastCalledWith('ROLLBACK');
    expect(release).toHaveBeenCalledTimes(1);
  });

  it('rejects a missing idempotency key before opening a connection', async () => {
    await expect(
      service.createTransaction(dto, '', userId),
    ).rejects.toBeInstanceOf(BadRequestException);
    expect(getClient).not.toHaveBeenCalled();
  });

  it('rejects an invalid idempotency key before opening a connection', async () => {
    await expect(
      service.createTransaction(dto, 'not-a-uuid', userId),
    ).rejects.toBeInstanceOf(BadRequestException);
    expect(getClient).not.toHaveBeenCalled();
  });

  async function getRequestHash(): Promise<string> {
    query.mockReset();
    query
      .mockResolvedValueOnce({ rows: [] })
      .mockResolvedValueOnce({ rows: [] })
      .mockResolvedValueOnce({ rows: [] })
      .mockResolvedValueOnce({ rows: [{ currency: 'BRL' }] })
      .mockResolvedValueOnce({ rows: [{ exists: 1 }] })
      .mockResolvedValueOnce({ rows: [persistenceRecord] })
      .mockResolvedValueOnce({ rows: [] })
      .mockResolvedValueOnce({ rows: [] });

    await service.createTransaction(dto, idempotencyKey, userId);
    const parameters = query.mock.calls.find(([sql]) =>
      sql.includes('FROM public.insert_authorized_transaction'),
    )?.[1];
    if (typeof parameters?.[2] !== 'string') {
      throw new Error('Expected the request hash command parameter');
    }
    return parameters[2];
  }
});
