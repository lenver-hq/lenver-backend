import { DatabaseService } from '../src/common/database/database.service';

const oldDatabaseUrl = process.env.TEST_RECOVERY_SCHEMA_OLD_DATABASE_URL;
const epochOnlyDatabaseUrl =
  process.env.TEST_RECOVERY_SCHEMA_EPOCH_ONLY_DATABASE_URL;
const completeDatabaseUrl =
  process.env.TEST_RECOVERY_SCHEMA_COMPLETE_DATABASE_URL;
const describeWithDatabases =
  oldDatabaseUrl && epochOnlyDatabaseUrl && completeDatabaseUrl
    ? describe
    : describe.skip;

describeWithDatabases('V6B schema preflight', () => {
  const originalDatabaseUrl = process.env.DATABASE_URL;

  afterAll(() => {
    if (originalDatabaseUrl === undefined) delete process.env.DATABASE_URL;
    else process.env.DATABASE_URL = originalDatabaseUrl;
  });

  it('rejects the prior schema and the epoch-only schema, then accepts both migrations', async () => {
    await expectAuthority(oldDatabaseUrl!, false);
    await expectAuthority(epochOnlyDatabaseUrl!, false);
    await expectAuthority(completeDatabaseUrl!, true);
  });
});

async function expectAuthority(url: string, accepted: boolean) {
  process.env.DATABASE_URL = url;
  const database = new DatabaseService();
  try {
    if (accepted) {
      await expect(database.authority('lenver_finance')).resolves.toEqual(
        expect.any(String),
      );
    } else {
      await expect(database.authority('lenver_finance')).rejects.toThrow(
        'Database authority is not ready',
      );
    }
  } finally {
    await database.onModuleDestroy();
  }
}
