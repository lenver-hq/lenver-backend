import { DatabaseService } from '../../common/database/database.service';
import { PostgresRecoveryProvenanceObserver } from './recovery-postgres-observer';

describe('PostgresRecoveryProvenanceObserver', () => {
  it('reads cluster generation, current schema, and a live WAL position each time', async () => {
    const queryWithTimeout = jest
      .fn<
        Promise<{
          rows: Array<{
            system_identifier: string;
            timeline_id: string;
            source_position: string | null;
            schema_marker: string;
          }>;
        }>,
        [string, number]
      >()
      .mockResolvedValue({
        rows: [
          {
            system_identifier: '7312345678901234567',
            timeline_id: '4',
            source_position: '0/AbC',
            schema_marker: 'schema-v6',
          },
        ],
      });
    const observer = new PostgresRecoveryProvenanceObserver({
      queryWithTimeout,
    } as unknown as DatabaseService);

    await expect(observer.observe()).resolves.toEqual({
      sourceGeneration: '7312345678901234567:4',
      schemaMarker: 'schema-v6',
      sourcePosition: '0/ABC',
    });
    queryWithTimeout.mockResolvedValueOnce({
      rows: [
        {
          system_identifier: '7312345678901234567',
          timeline_id: '4',
          source_position: 'a/ABE',
          schema_marker: 'schema-v6',
        },
      ],
    });
    await expect(observer.observe()).resolves.toMatchObject({
      sourcePosition: 'A/ABE',
    });
    expect(queryWithTimeout).toHaveBeenCalledTimes(2);
    expect(queryWithTimeout).toHaveBeenNthCalledWith(
      1,
      'SELECT * FROM public.lenver_recovery_provenance()',
      1_500,
    );
    expect(queryWithTimeout.mock.calls[1]).toEqual(
      queryWithTimeout.mock.calls[0],
    );
  });

  it('rejects a missing or malformed provenance row', async () => {
    const observer = new PostgresRecoveryProvenanceObserver({
      queryWithTimeout: jest.fn().mockResolvedValue({ rows: [] }),
    } as unknown as DatabaseService);

    await expect(observer.observe()).rejects.toThrow(
      'PostgreSQL recovery provenance is unavailable',
    );
  });
});
