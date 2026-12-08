import { DeletionsService } from './deletions.service';

describe('synthetic staging deletion worker', () => {
  const original = process.env.LENVER_SYNTHETIC_STAGING;

  afterEach(() => {
    if (original === undefined) delete process.env.LENVER_SYNTHETIC_STAGING;
    else process.env.LENVER_SYNTHETIC_STAGING = original;
    jest.restoreAllMocks();
  });

  it('does not start the background deletion job in the internal lane', () => {
    process.env.LENVER_SYNTHETIC_STAGING = '1';
    const interval = jest.spyOn(global, 'setInterval');
    const service = new DeletionsService(
      {} as never,
      {} as never,
      {} as never,
      {} as never,
    );

    service.onModuleInit();

    expect(interval).not.toHaveBeenCalled();
  });
});
