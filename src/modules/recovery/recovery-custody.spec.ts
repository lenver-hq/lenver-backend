import { randomUUID } from 'node:crypto';
import { recoveryEpochContext } from '../../common/database/recovery-epoch-context';
import { createCustodyFixture } from './recovery-custody.spec-helper';
import type { RecoveryEvidenceInput } from './recovery-evidence';

const source = {
  sourceGeneration: '100:1',
  schemaMarker: 'schema-a',
  sourcePosition: '0/10',
};
const destination = {
  sourceGeneration: '200:2',
  schemaMarker: 'schema-a',
  sourcePosition: '0/12',
};

function write(): RecoveryEvidenceInput {
  return {
    ...destination,
    eventId: randomUUID(),
    eventType: 'EFFECT_COMMITTED',
    operationRef: `transactions.create:${randomUUID()}`,
    holderRef: `hmac-sha256:v1:${'a'.repeat(64)}`,
    requestDigest: `hmac-sha256:v1:${'b'.repeat(64)}`,
    occurredAt: new Date().toISOString(),
  };
}

describe('Independent recovery custody protocol', () => {
  it('verifies independently signed exact versions, the seal and the observed target', async () => {
    const fixture = createCustodyFixture(destination, source);
    await expect(
      fixture.authority().withCurrent((epoch) => Promise.resolve(epoch)),
    ).resolves.toMatchObject({
      epoch: '1',
      fenceRevision: '1',
      sourceGeneration: destination.sourceGeneration,
    });
    const { records, head } = await fixture.custody.readCheckpoint();
    expect(head.digest).toBe(records[0].digest);
  });

  it.each([
    [
      'a modified record',
      (s: ReturnType<ReturnType<typeof createCustodyFixture>['snapshot']>) => {
        s.records[0].body = s.records[0].body.replace('schema-a', 'schema-z');
      },
    ],
    [
      'a different object version',
      (s: ReturnType<ReturnType<typeof createCustodyFixture>['snapshot']>) => {
        s.records[0].versionId = randomUUID();
      },
    ],
    [
      'expired retention',
      (s: ReturnType<ReturnType<typeof createCustodyFixture>['snapshot']>) => {
        s.records[0].retainUntil = '2001-01-01T00:00:00Z';
      },
    ],
    [
      'insufficient class retention',
      (s: ReturnType<ReturnType<typeof createCustodyFixture>['snapshot']>) => {
        s.records[0].retainUntil = new Date(Date.now() + 1_000).toISOString();
      },
    ],
    [
      'insufficient head retention',
      (s: ReturnType<ReturnType<typeof createCustodyFixture>['snapshot']>) => {
        s.pin.retainUntil = new Date(Date.now() + 1_000).toISOString();
      },
    ],
    [
      'a truncated chain',
      (s: ReturnType<ReturnType<typeof createCustodyFixture>['snapshot']>) => {
        s.records = s.records.slice(1);
      },
    ],
    [
      'a discontinuous sequence',
      (s: ReturnType<ReturnType<typeof createCustodyFixture>['snapshot']>) => {
        s.records = [...s.records].reverse();
      },
    ],
    [
      'a substituted pin signature',
      (s: ReturnType<ReturnType<typeof createCustodyFixture>['snapshot']>) => {
        s.pin.body = s.anchor.body;
      },
    ],
  ] as const)('rejects %s', async (_label, change) => {
    const fixture = createCustodyFixture(destination, source);
    fixture.append({ ...write(), authorityEpoch: '1' });
    fixture.publishPin();
    const snapshot = fixture.snapshot();
    change(snapshot);
    fixture.restoreSnapshot(snapshot);
    await expect(fixture.custody.readCheckpoint()).rejects.toThrow();
  });

  it('rejects a fully signed old head after observing a valid extension', async () => {
    const fixture = createCustodyFixture(destination, source);
    const historical = fixture.snapshot();
    fixture.append({ ...write(), authorityEpoch: '1' });
    fixture.publishPin();
    await expect(fixture.custody.verify()).resolves.toMatchObject({
      sequence: 2,
    });
    fixture.restoreSnapshot(historical);
    await expect(fixture.custody.verify()).rejects.toThrow(
      'regressed or forked',
    );
  });

  it('rejects replacement of an already verified immutable object version', async () => {
    const fixture = createCustodyFixture(destination, source);
    await fixture.custody.verify();
    fixture.replaceFirstVersion();
    await expect(fixture.custody.verify()).rejects.toThrow(
      'regressed or forked',
    );
  });

  it('rejects a fresh chain with a signed suffix for a prior authority epoch', async () => {
    const fixture = createCustodyFixture(destination, source, '2');
    fixture.append({ ...write(), authorityEpoch: '1' });
    fixture.publishPin();
    await expect(fixture.custody.verify()).rejects.toThrow('regressed');
  });

  it.each([
    ['an incompatible seal', { evidenceDigest: 'd'.repeat(64) }],
    ['an incompatible epoch', { epoch: '2' }],
    ['the wrong environment', { environmentId: 'different-environment' }],
    ['the wrong administrative key', { keyId: 'different-key' }],
    ['an incompatible origin', { origin: destination }],
    ['a different target ID', { destinationId: 'different-target' }],
  ] as const)('rejects %s even when signed', async (_label, changes) => {
    const fixture = createCustodyFixture(destination, source);
    fixture.setGrant(fixture.signGrant(changes));
    const work = jest.fn(() => Promise.resolve());
    await expect(fixture.authority().withCurrent(work)).rejects.toThrow();
    expect(work).not.toHaveBeenCalled();
  });

  it('rejects a stale observation of the destination and a stale custody pin', async () => {
    const fixture = createCustodyFixture(destination, source);
    fixture.setDestination({ ...destination, sourcePosition: '0/11' });
    const authority = fixture.authority();
    await expect(
      authority.withCurrent(() => Promise.resolve()),
    ).rejects.toThrow('destination');
    fixture.setDestination(destination);
    fixture.advanceClock(11_000);
    await expect(
      authority.withCurrent(() => Promise.resolve()),
    ).rejects.toThrow('checkpoint');
  });

  it('closes on unavailable custody and cannot append with an expired callback scope', async () => {
    const fixture = createCustodyFixture(destination, source);
    const authority = fixture.authority();
    const scope = await authority.withCurrent((snapshot) =>
      Promise.resolve(snapshot),
    );
    await expect(
      recoveryEpochContext.run(scope, () =>
        fixture.custody.appendIf(() => write()),
      ),
    ).rejects.toThrow();
    await expect(
      recoveryEpochContext.run(scope, () =>
        fixture.custody.appendIf(() => undefined),
      ),
    ).rejects.toThrow();
    expect(fixture.attempts()).toBe(0);
    fixture.setAvailable(false);
    await expect(
      authority.withCurrent(() => Promise.resolve()),
    ).rejects.toThrow('unavailable');
  });

  it('retries a conditional collision and requires independent readback before confirming', async () => {
    const fixture = createCustodyFixture(destination, source);
    const authority = fixture.authority();
    const input = write();
    const run = () =>
      authority.withCurrent((snapshot) =>
        recoveryEpochContext.run(snapshot, () =>
          fixture.custody.appendIf((records) =>
            records.some((r) => r.eventId === input.eventId)
              ? undefined
              : input,
          ),
        ),
      );
    fixture.setConflicts(1);
    fixture.setSkipPin(true);
    await expect(run()).rejects.toThrow('inconclusive');
    expect(fixture.attempts()).toBe(2);
    fixture.publishPin();
    await expect(run()).resolves.toMatchObject({
      eventId: input.eventId,
      sequence: 2,
    });
    expect(fixture.attempts()).toBe(2);
  });

  it('denies recovery-only seal publication from the runtime', async () => {
    const fixture = createCustodyFixture(destination, source);
    const authority = fixture.authority();
    await expect(
      authority.withCurrent((snapshot) =>
        recoveryEpochContext.run(snapshot, () =>
          fixture.custody.appendIf(() => ({
            ...write(),
            eventType: 'COVERAGE_SEAL',
          })),
        ),
      ),
    ).rejects.toThrow('outside its authority');
    expect(fixture.attempts()).toBe(0);
  });

  it('rejects opaque-reference violations before reaching storage', async () => {
    const fixture = createCustodyFixture(destination, source);
    await expect(
      fixture.authority().withCurrent((scope) =>
        recoveryEpochContext.run(scope, () =>
          fixture.custody.appendIf(() => ({
            ...write(),
            operationRef: 'auth.login:synthetic@example.test',
          })),
        ),
      ),
    ).rejects.toThrow('Invalid custody publication request');
    expect(fixture.attempts()).toBe(0);
  });

  it('drains an admitted confirmation before fencing and rejects a signed prior revision after fencing', async () => {
    const fixture = createCustodyFixture(destination, source);
    const historical = fixture.currentGrant();
    const authority = fixture.authority();
    let signalEntered!: () => void;
    let release!: () => void;
    const entered = new Promise<void>((resolve) => {
      signalEntered = resolve;
    });
    const hold = new Promise<void>((resolve) => {
      release = resolve;
    });
    const confirmation = authority.withCurrent((snapshot) =>
      recoveryEpochContext.run(snapshot, async () => {
        signalEntered();
        await hold;
        return fixture.custody.appendIf(() => write());
      }),
    );
    await entered;
    const transition = fixture.fenceAfterDrain({ revision: '2' });
    try {
      await expect(
        authority.withCurrent(() => Promise.resolve()),
      ).rejects.toThrow('fenced');
      expect(fixture.currentGrant().revision).toBe('1');
    } finally {
      release();
    }
    await expect(confirmation).resolves.toMatchObject({ sequence: 2 });
    await transition;
    await expect(
      authority.withCurrent(() => Promise.resolve()),
    ).rejects.toThrow('incompatible');
    fixture.setGrant(historical);
    await expect(
      authority.withCurrent(() => Promise.resolve()),
    ).rejects.toThrow('regressed');
  });
});
