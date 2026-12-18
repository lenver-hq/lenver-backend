import { DatabaseService } from '../src/common/database/database.service';

const databaseUrl = process.env.TEST_TLS_DATABASE_URL;
const expectation = process.env.TEST_TLS_EXPECTATION;
const itWithTlsFixture = databaseUrl && expectation ? it : it.skip;

describe('DatabaseService PostgreSQL TLS verification', () => {
  itWithTlsFixture(
    'uses verify-full for the configured PostgreSQL pool',
    async () => {
      if (!databaseUrl || !expectation) return;
      const url = new URL(databaseUrl);
      if (
        url.protocol !== 'postgresql:' ||
        url.searchParams.getAll('sslmode').length !== 1 ||
        url.searchParams.get('sslmode') !== 'verify-full'
      ) {
        throw new Error(
          'TLS fixture must use one sslmode=verify-full parameter',
        );
      }

      process.env.DATABASE_URL = url.href;
      const database = new DatabaseService();
      try {
        if (expectation === 'accept') {
          const { rows } = await database.query<{
            ssl: boolean;
            version: string;
            cipher: string;
          }>(
            `SELECT ssl, version, cipher FROM pg_stat_ssl
           WHERE pid = pg_backend_pid()`,
          );
          expect(rows).toHaveLength(1);
          expect(rows[0]).toMatchObject({ ssl: true });
          expect(rows[0].version).toMatch(/^TLSv1\.[23]$/);
          expect(rows[0].cipher).not.toBe('');
        } else if (expectation === 'reject') {
          await expect(database.query('SELECT 1')).rejects.toBeDefined();
        } else {
          throw new Error('Unknown TEST_TLS_EXPECTATION');
        }
      } finally {
        await database.onModuleDestroy();
      }
    },
  );
});
