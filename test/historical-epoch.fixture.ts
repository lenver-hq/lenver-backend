import { Test } from '@nestjs/testing';
import { RecoveryEpochService } from '../src/modules/recovery/recovery-epoch';

const historicalEpoch = { withCurrent: <T>(work: () => Promise<T>) => work() };

/** Explicit harness for legacy schemas and fixtures that predate epoch binding. */
export function createHistoricalTestingModule(
  metadata: Parameters<typeof Test.createTestingModule>[0],
) {
  return Test.createTestingModule({
    ...metadata,
    providers: [
      ...(metadata.providers ?? []),
      { provide: RecoveryEpochService, useValue: historicalEpoch },
    ],
  })
    .overrideProvider(RecoveryEpochService)
    .useValue(historicalEpoch);
}
