import { ServiceUnavailableException } from '@nestjs/common';
import type { PoolClient } from 'pg';
import { recoveryEpochContext } from '../../common/database/recovery-epoch-context';
import type { DatabaseService } from '../../common/database/database.service';
import type { AuthPrincipal } from '../auth/auth.types';
import type { RecoveryWriterEvidenceService } from '../recovery/recovery-writer-evidence';
import type { MvpWriteIntentService } from '../accounts/mvp-write-intent.service';
import { OfxService } from './ofx.service';

const epoch = {
  epoch: '5',
  sourceGeneration: '123456789:1',
  schemaMarker: 'schema-v6b',
  replayDigest: 'a'.repeat(64),
  evidenceDigest: 'b'.repeat(64),
};

function strictClient(
  failureFor = (sql: string) =>
    sql.includes('bind_recovery_epoch') || sql === 'ROLLBACK',
) {
  const queries: string[] = [];
  const releases: Array<boolean | Error | undefined> = [];
  const client = {
    async query(sql: string) {
      queries.push(sql);
      if (failureFor(sql)) throw new Error('synthetic query failure');
      return { rows: [{ financialAccess: true }] };
    },
    release(discard?: boolean | Error) {
      releases.push(discard);
      if (releases.length > 1) throw new Error('Release called twice');
    },
  };
  return { client: client as unknown as PoolClient, queries, releases };
}

const principal = {
  userId: 'synthetic-holder',
  authorityEpoch: epoch.epoch,
  familyId: 'synthetic-family',
  authMethod: 'password',
  expiresAt: Number.MAX_SAFE_INTEGER,
} as AuthPrincipal;

function ofx(
  client: PoolClient,
  evidence = {} as RecoveryWriterEvidenceService,
) {
  const db = { getClient: jest.fn(async () => client) };
  const service = new OfxService(
    db as unknown as DatabaseService,
    evidence,
    {} as MvpWriteIntentService,
  );
  return { db, service };
}

describe('M04 OFX connection ownership', () => {
  it('discards once and preserves the public recovery error after bind and rollback fail', async () => {
    const { client, queries, releases } = strictClient();
    const { service } = ofx(client);
    let failure: unknown;
    try {
      await recoveryEpochContext.run(epoch, () =>
        service['transaction'](principal, async () => 'unreachable'),
      );
    } catch (error) {
      failure = error;
    }
    expect(queries).toEqual([
      'BEGIN ISOLATION LEVEL READ COMMITTED',
      'SELECT public.bind_recovery_epoch($1,$2,$3,$4)',
      'ROLLBACK',
      'ROLLBACK',
    ]);
    expect(releases).toEqual([true]);
    expect(failure).toBeInstanceOf(ServiceUnavailableException);
    expect((failure as ServiceUnavailableException).getResponse()).toEqual({
      status: 'recovery_fenced',
    });
  });

  it.each([false, true])(
    'commits and releases once with epoch present=%s',
    async (withEpoch) => {
      const { client, queries, releases } = strictClient(() => false);
      const { service } = ofx(client);
      const action = jest.fn(async () => 'result');
      const transact = () => service['transaction'](principal, action);

      await expect(
        withEpoch ? recoveryEpochContext.run(epoch, transact) : transact(),
      ).resolves.toBe('result');
      expect(
        queries.map((sql) => sql.trim().split(/\s+/).slice(0, 2).join(' ')),
      ).toEqual([
        'BEGIN ISOLATION',
        ...(withEpoch
          ? ['SELECT public.bind_recovery_epoch($1,$2,$3,$4)']
          : []),
        'SET LOCAL',
        'SELECT public.lenver_lock_holder($1)',
        'SELECT email,',
        'SELECT email,',
        'COMMIT',
      ]);
      expect(action).toHaveBeenCalledTimes(1);
      expect(releases).toEqual([undefined]);
    },
  );

  it.each([
    { firstRollbackFails: false, discard: undefined },
    { firstRollbackFails: true, discard: true },
  ])(
    'preserves fencing when bind fails ($firstRollbackFails)',
    async ({ firstRollbackFails, discard }) => {
      let rollbacks = 0;
      const { client, releases } = strictClient(
        (sql) =>
          sql.includes('bind_recovery_epoch') ||
          (sql === 'ROLLBACK' && ++rollbacks === 1 && firstRollbackFails),
      );
      const { service } = ofx(client);
      const action = jest.fn();

      await expect(
        recoveryEpochContext.run(epoch, () =>
          service['transaction'](principal, action),
        ),
      ).rejects.toMatchObject({ response: { status: 'recovery_fenced' } });
      expect(action).not.toHaveBeenCalled();
      expect(rollbacks).toBe(2);
      expect(releases).toEqual([discard]);
    },
  );

  it.each([
    { failing: 'BEGIN', rollbackFails: false, discard: true, actionCalls: 0 },
    {
      failing: 'ACTION',
      rollbackFails: false,
      discard: undefined,
      actionCalls: 1,
    },
    { failing: 'ACTION', rollbackFails: true, discard: true, actionCalls: 1 },
    { failing: 'COMMIT', rollbackFails: false, discard: true, actionCalls: 1 },
  ])(
    'releases once after $failing fails (rollback fails=$rollbackFails)',
    async ({ failing, rollbackFails, discard, actionCalls }) => {
      const { client, queries, releases } = strictClient(
        (sql) =>
          sql.split(' ')[0] === failing ||
          (sql === 'ROLLBACK' && rollbackFails),
      );
      const { db, service } = ofx(client);
      const action = jest.fn(async () => {
        if (failing === 'ACTION') throw new Error('synthetic action failure');
      });

      await expect(
        service['transaction'](principal, action),
      ).rejects.toMatchObject({
        response: { code: 'OFX_TEMPORARILY_UNAVAILABLE' },
      });
      expect(action).toHaveBeenCalledTimes(actionCalls);
      expect(db.getClient).toHaveBeenCalledTimes(1);
      expect(queries.filter((sql) => sql === 'COMMIT')).toHaveLength(
        failing === 'COMMIT' ? 1 : 0,
      );
      expect(queries.at(-1)).toBe('ROLLBACK');
      expect(releases).toEqual([discard]);
    },
  );

  it('confirms a stored receipt only after commit and leaves confirmation failure to the caller', async () => {
    const { client, queries, releases } = strictClient(() => false);
    const failure = new ServiceUnavailableException(
      'synthetic confirmation failure',
    );
    const confirm = jest.fn(async () => {
      expect(queries.at(-1)).toBe('COMMIT');
      expect(releases).toEqual([undefined]);
      throw failure;
    });
    const { db, service } = ofx(client, {
      confirm,
    } as unknown as RecoveryWriterEvidenceService);
    const accountId = '00000000-0000-4000-8000-000000000001';
    const key = '00000000-0000-4000-8000-000000000002';
    const dto = {
      accountId,
      ofx: 'synthetic',
      decisions: [],
      previewToken: 'synthetic',
    };
    const { requestHash } = service['prepareIntent'](principal, dto);
    const proof = { synthetic: 'proof' };
    const receipt = { synthetic: 'receipt' };
    const query = client.query.bind(client);
    client.query = (async (sql: string) => {
      await query(sql);
      if (sql.includes('idempotency_keys')) {
        return {
          rows: [
            {
              operation: 'mvp.ofx.confirm',
              target_id: accountId,
              request_hash: requestHash,
              response: { proof, receipt },
            },
          ],
        };
      }
      return { rows: [{ financialAccess: true }] };
    }) as typeof client.query;

    await expect(service.confirm(principal, dto, key)).rejects.toBe(failure);
    expect(confirm).toHaveBeenCalledWith(
      `mvp.ofx.confirm:${key}`,
      principal.userId,
      requestHash,
      proof,
      receipt,
    );
    expect(confirm).toHaveBeenCalledTimes(1);
    expect(db.getClient).toHaveBeenCalledTimes(1);
    expect(queries).not.toContain('ROLLBACK');
  });
});
