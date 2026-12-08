import { Test, TestingModule } from '@nestjs/testing';
import { DatabaseService } from '../../common/database/database.service';
import { AccountsService } from './accounts.service';
import { RecoveryWriterEvidenceService } from '../recovery/recovery-writer-evidence';

describe('AccountsService', () => {
  type QueryCall = [string, unknown[]?];
  type QueryResult = { rows: unknown[] };

  const userId = '10000000-0000-4000-8000-000000000010';
  const account = {
    id: '10000000-0000-4000-8000-000000000001',
    name: 'Main',
    currency: 'BRL',
    created_at: '2026-09-10T15:00:00.123456Z',
  };

  let service: AccountsService;
  let applyFinanceCommand: jest.Mock;
  let query: jest.Mock<Promise<QueryResult>, QueryCall>;

  beforeEach(async () => {
    query = jest.fn<Promise<QueryResult>, QueryCall>();
    applyFinanceCommand = jest.fn();
    const module: TestingModule = await Test.createTestingModule({
      providers: [
        AccountsService,
        {
          provide: RecoveryWriterEvidenceService,
          useValue: {
            reserve: jest.fn().mockResolvedValue(true),
            applyFinanceCommand,
            confirm: jest.fn().mockResolvedValue(undefined),
          },
        },
        {
          provide: DatabaseService,
          useValue: { query, getClient: () => ({ query, release: jest.fn() }) },
        },
      ],
    }).compile();

    service = module.get<AccountsService>(AccountsService);
  });

  it('returns an empty list without accounts', async () => {
    query.mockResolvedValue({ rows: [] });

    await expect(service.listAccounts(userId)).resolves.toEqual([]);
    expect(query).toHaveBeenCalledWith(
      expect.stringContaining('WHERE user_id = $1'),
      [userId],
    );
  });

  it('filters account listing by the authenticated user', async () => {
    query.mockResolvedValue({ rows: [account] });

    await expect(service.listAccounts(userId)).resolves.toEqual([
      {
        id: account.id,
        name: account.name,
        currency: account.currency,
        createdAt: account.created_at,
      },
    ]);
    expect(query.mock.calls[0][1]).toEqual([userId]);
  });

  it('creates only an account using the authenticated user id', async () => {
    query.mockResolvedValue({ rows: [] });
    applyFinanceCommand.mockResolvedValue({
      rows: [{ ...account, createdAt: account.created_at }],
    });

    await expect(
      service.createAccount(
        { name: 'Main', currency: 'BRL' },
        account.id,
        userId,
      ),
    ).resolves.toMatchObject({ id: account.id, name: 'Main', currency: 'BRL' });

    expect(applyFinanceCommand).toHaveBeenCalledWith(
      expect.anything(),
      undefined,
      `accounts.create.v2:${account.id}`,
      userId,
      expect.stringMatching(/^[a-f0-9]{64}$/),
      'account',
      [expect.any(String), 'Main', 'BRL'],
    );
    expect(query).toHaveBeenCalledWith('COMMIT');
  });
});
