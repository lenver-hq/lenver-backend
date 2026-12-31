import { AuthService } from '../src/modules/auth/auth.service';
import type { IdentityDatabaseService } from '../src/common/database/database.service';
import type { PoolClient } from 'pg';

function deadlock(): Error & { code: string } {
  return Object.assign(new Error('synthetic deadlock'), { code: '40P01' });
}

function client(failWrite: () => boolean) {
  const query = jest.fn(async (statement: string) => {
    if (statement === 'UPDATE synthetic' && failWrite()) throw deadlock();
    return { rows: [], rowCount: 0 };
  });
  return { query, release: jest.fn() } as unknown as PoolClient;
}

function serviceWithClients(clients: PoolClient[]) {
  let index = 0;
  const db = {
    getClient: jest.fn(async () => clients[index++]),
  } as unknown as IdentityDatabaseService;
  return {
    auth: new AuthService(db, {} as never, {} as never, {} as never),
    db,
  };
}

describe('AuthService holder transaction deadlock retry', () => {
  it('restarts the complete transaction after 40P01', async () => {
    let fail = true;
    const clients = [client(() => {
      if (!fail) return false;
      fail = false;
      return true;
    }), client(() => false)];
    const { auth, db } = serviceWithClients(clients);
    let workRuns = 0;

    await expect(auth.holderTransaction('synthetic-holder', async (connection) => {
      workRuns += 1;
      await connection.query('UPDATE synthetic');
      return 'committed';
    })).resolves.toBe('committed');

    expect(workRuns).toBe(2);
    expect(db.getClient).toHaveBeenCalledTimes(2);
    expect(clients[0].release).toHaveBeenCalledTimes(1);
    expect(clients[1].release).toHaveBeenCalledTimes(1);
  });

  it('discards the client and does not retry a failed commit', async () => {
    const connection = client(() => false);
    const failure = deadlock();
    const query = connection.query as jest.Mock;
    query.mockImplementation(async (sql: string) => {
      if (sql === 'COMMIT') throw failure;
      return { rows: [], rowCount: 0 };
    });
    const { auth, db } = serviceWithClients([connection]);
    const work = jest.fn(async () => 'synthetic result');

    await expect(auth.holderTransaction('synthetic-holder', work)).rejects.toBe(failure);
    expect(db.getClient).toHaveBeenCalledTimes(1);
    expect(work).toHaveBeenCalledTimes(1);
    expect(query.mock.calls.slice(-2)).toEqual([['COMMIT'], ['ROLLBACK']]);
    expect((connection.release as jest.Mock).mock.calls).toEqual([[true]]);
  });

  it('stops after three complete transaction attempts', async () => {
    const clients = [client(() => true), client(() => true), client(() => true)];
    const { auth, db } = serviceWithClients(clients);
    let workRuns = 0;

    await expect(auth.holderTransaction('synthetic-holder', async (connection) => {
      workRuns += 1;
      await connection.query('UPDATE synthetic');
    })).rejects.toMatchObject({ code: '40P01' });

    expect(workRuns).toBe(3);
    expect(db.getClient).toHaveBeenCalledTimes(3);
    for (const transactionClient of clients) {
      expect(transactionClient.release).toHaveBeenCalledTimes(1);
    }
  });
});
