import { Injectable } from '@nestjs/common';
import type { PoolClient } from 'pg';
import { DatabaseService } from '../../common/database/database.service';

export type PostgresRecoveryProvenance = {
  sourceGeneration: string;
  schemaMarker: string;
  sourcePosition: string;
};

type ProvenanceRow = {
  system_identifier: string;
  timeline_id: string;
  source_position: string | null;
  schema_marker: string;
};
const provenanceSql = 'SELECT * FROM public.lenver_recovery_provenance()';

@Injectable()
export class PostgresRecoveryProvenanceObserver {
  constructor(private readonly database: DatabaseService) {}

  async observe(client?: PoolClient): Promise<PostgresRecoveryProvenance> {
    if (client) return readPostgresRecoveryProvenance(client);
    const { rows } = await this.database.queryWithTimeout<ProvenanceRow>(
      provenanceSql,
      1_500,
    );
    return parseProvenance(rows[0]);
  }
}

export async function readPostgresRecoveryProvenance(client: {
  query: (sql: string) => Promise<{ rows: ProvenanceRow[] }>;
}): Promise<PostgresRecoveryProvenance> {
  const { rows } = await client.query(provenanceSql);
  return parseProvenance(rows[0]);
}

function parseProvenance(
  row: ProvenanceRow | undefined,
): PostgresRecoveryProvenance {
  if (
    !row ||
    !/^\d+$/.test(row.system_identifier) ||
    !/^\d+$/.test(row.timeline_id) ||
    !row.source_position ||
    !/^[0-9A-F]{1,8}\/[0-9A-F]{1,8}$/i.test(row.source_position) ||
    typeof row.schema_marker !== 'string' ||
    row.schema_marker.length === 0
  ) {
    throw new Error('PostgreSQL recovery provenance is unavailable');
  }
  return {
    sourceGeneration: `${row.system_identifier}:${row.timeline_id}`,
    schemaMarker: row.schema_marker,
    sourcePosition: row.source_position.toUpperCase(),
  };
}
