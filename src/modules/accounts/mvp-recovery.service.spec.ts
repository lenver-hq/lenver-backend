import { BadRequestException, NotFoundException } from '@nestjs/common';
import { createHash } from 'node:crypto';
import { DatabaseService } from '../../common/database/database.service';
import type { AuthConfig } from '../auth/auth.config';
import { MvpRecoveryService } from './mvp-recovery.service';
import { recoveryWriterEvidenceStub } from '../recovery/recovery-writer-evidence.spec-helper';

describe('MvpRecoveryService preview', () => {
  const account = '10000000-0000-4000-8000-000000000001';
  const check = '10000000-0000-4000-8000-000000000002';
  const user = '10000000-0000-4000-8000-000000000003';
  const input = {
    accountId: account,
    checkId: check,
    day: '2026-11-15',
    amountMinor: '2500',
  };
  let query: jest.Mock;
  let service: MvpRecoveryService;

  beforeEach(() => {
    query = jest.fn().mockResolvedValue({
      rows: [{ accountId: account, checkId: check, revision: '4' }],
    });
    service = new MvpRecoveryService(
      { query } as unknown as DatabaseService,
      {
        jwtSecret: 'fictional-recovery-preview-secret',
      } as unknown as AuthConfig,
    );
  });

  it('keeps civil dates without assigning a timestamp and passes only a supplied external reference', async () => {
    await service.preview(user, { ...input, description: ' Padaria ' });
    expect(query).toHaveBeenCalledWith(expect.any(String), [
      user,
      account,
      check,
      '2500',
      '2026-11-15',
      null,
      'Padaria',
      null,
      null,
      null,
    ]);
    await service.preview(user, {
      ...input,
      occurredAt: '2026-11-15T15:00:00.123Z',
      externalSource: 'bank-a',
      externalReference: ' Fk-12 ',
    });
    expect(query).toHaveBeenLastCalledWith(expect.any(String), [
      user,
      account,
      check,
      '2500',
      '2026-11-15',
      '2026-11-15T15:00:00.123000Z',
      null,
      'bank-a',
      'Fk-12',
      null,
    ]);
  });

  it('binds a selected movement and evidence into a final review token', async () => {
    const movementId = '10000000-0000-4000-8000-000000000004';
    query.mockResolvedValueOnce({
      rows: [
        {
          accountId: account,
          checkId: check,
          revision: '4',
          selectedMovement: { id: movementId, amountMinor: '2500' },
          remainingDifferenceMinor: '4500',
          previewToken: null,
        },
      ],
    });
    const preview = await service.preview(user, {
      ...input,
      action: 'link',
      transactionId: movementId,
      evidence: '  comprovante conferido  ',
    });
    expect(preview.selectedMovement?.id).toBe(movementId);
    expect(preview.previewToken).toMatch(/^[0-9a-f]{64}$/);
    expect(query).toHaveBeenLastCalledWith(expect.any(String), [
      user,
      account,
      check,
      '2500',
      '2026-11-15',
      null,
      null,
      null,
      null,
      movementId,
    ]);
  });

  it('does not issue a token for a create review without an eligible open difference', async () => {
    query.mockResolvedValueOnce({
      rows: [
        {
          accountId: account,
          checkId: check,
          revision: '4',
          dateStatus: 'eligible',
          remainingDifferenceMinor: '0',
          projectedRemainingDifferenceMinor: null,
          existingRecovery: null,
        },
      ],
    });
    const preview = await service.preview(user, {
      ...input,
      action: 'create',
      evidence: 'comprovante conferido',
    });
    expect(preview.previewToken).toBeNull();
  });

  it('rejects the incomplete external reference before querying and conceals unowned checks', async () => {
    await expect(
      service.preview(user, { ...input, externalSource: 'bank-a' }),
    ).rejects.toBeInstanceOf(BadRequestException);
    expect(query).not.toHaveBeenCalled();
    query.mockResolvedValueOnce({ rows: [] });
    await expect(service.preview(user, input)).rejects.toBeInstanceOf(
      NotFoundException,
    );
  });

  it('replays a stored confirmation after the preview signing key rotates', async () => {
    const evidence = 'Comprovante conferido';
    const key = '10000000-0000-4000-8000-000000000005';
    query.mockResolvedValueOnce({
      rows: [
        {
          accountId: account,
          checkId: check,
          revision: '4',
          dateStatus: 'eligible',
          remainingDifferenceMinor: '100',
          projectedRemainingDifferenceMinor: '75',
          existingRecovery: null,
        },
      ],
    });
    const originalPreview = await service.preview(user, {
      ...input,
      action: 'create',
      evidence,
    });
    expect(originalPreview.previewToken).toMatch(/^[0-9a-f]{64}$/);

    const normalized = {
      accountId: account,
      checkId: check,
      amountMinor: '2500',
      day: '2026-11-15',
      occurredAt: null,
      description: null,
      externalSource: null,
      externalReference: null,
    };
    const requestHash = createHash('sha256')
      .update(
        JSON.stringify([
          'mvp.recovery.confirm',
          1,
          user,
          normalized,
          'create',
          null,
          evidence,
          '4',
          originalPreview.previewToken,
          true,
        ]),
      )
      .digest('hex');
    const response = {
      id: '10000000-0000-4000-8000-000000000006',
      accountId: account,
      checkId: check,
      authorId: user,
      action: 'create' as const,
      transactionId: '10000000-0000-4000-8000-000000000006',
      revision: '5',
      createdAt: '2026-11-30T12:00:00.000000Z',
    };
    const clientQuery = jest.fn(async (statement: string) =>
      statement.startsWith('SELECT request_hash, response')
        ? { rows: [{ request_hash: requestHash, response }] }
        : { rows: [] },
    );
    const release = jest.fn();
    const rotatedService = new MvpRecoveryService(
      {
        getClient: jest.fn().mockResolvedValue({ query: clientQuery, release }),
      } as unknown as DatabaseService,
      {
        jwtSecret: 'fictional-rotated-preview-secret',
      } as unknown as AuthConfig,
      undefined,
      recoveryWriterEvidenceStub(),
    );

    await expect(
      rotatedService.confirm(user, key, {
        ...input,
        expectedRevision: '4',
        action: 'create',
        evidence,
        confirmed: true,
        previewToken: originalPreview.previewToken!,
      }),
    ).resolves.toEqual(response);
    expect(clientQuery).toHaveBeenCalledTimes(6);
    expect(release).toHaveBeenCalledTimes(1);
  });
});
