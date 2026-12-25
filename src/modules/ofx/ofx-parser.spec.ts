import { BadRequestException } from '@nestjs/common';
import { maxOfxBytes, parseOfx } from './ofx-parser';

const entry = (
  posted = '20260203153025.123456[-3:BRT]',
  fitid = 'SYNTHETIC-FITID',
) =>
  `<STMTTRN><FITID>${fitid}</FITID><DTPOSTED>${posted}</DTPOSTED>
     <TRNTYPE>DEBIT</TRNTYPE><TRNAMT>-12.30</TRNAMT><NAME>Café &amp; pão</NAME></STMTTRN>`;
const document = (rows = entry()) =>
  `<?xml version="1.0" encoding="UTF-8"?>
  <?OFX OFXHEADER="200" VERSION="220"?>
  <OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>BRL</CURDEF>
  <BANKACCTFROM><BANKID>SYNTHETIC-BANK</BANKID><ACCTID>SYNTHETIC-ACCOUNT</ACCTID>
  <ACCTTYPE>CHECKING</ACCTTYPE></BANKACCTFROM>
  <BANKTRANLIST>${rows}</BANKTRANLIST></STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>`;

describe('synthetic OFX document profile', () => {
  it('keeps exact cents and microseconds, and distinguishes civil day and insufficient precision', () => {
    const rows = parseOfx(
      document(
        [
          entry(),
          entry('20260204', 'DAY'),
          entry('20260204120105', 'LOCAL'),
        ].join(''),
      ),
    ).rows;
    expect(rows[0]).toMatchObject({
      type: 'expense',
      amountMinor: '1230',
      description: 'Café & pão',
      instant: '2026-02-03T18:30:25.123456Z',
      day: null,
    });
    expect(rows[1]).toMatchObject({ day: '2026-02-04', instant: null });
    expect(rows[2]).toMatchObject({ day: null, instant: null });
  });

  it('does not substitute floating-point rounding or merge legitimate identical rows', () => {
    const rows = parseOfx(
      document(
        entry(undefined, 'FIRST').replace('-12.30', '-0.01') +
          entry(undefined, 'SECOND').replace('-12.30', '-0.01'),
      ),
    ).rows;
    expect(rows.map(({ fitid, amountMinor }) => [fitid, amountMinor])).toEqual([
      ['FIRST', '1'],
      ['SECOND', '1'],
    ]);
  });

  it.each([
    [
      'external entity',
      document().replace(
        '<OFX>',
        '<!DOCTYPE OFX SYSTEM "file:///synthetic-secret"><OFX>',
      ),
    ],
    ['unrecognized entity', document().replace('&amp;', '&custom;')],
    ['duplicate FITID', document(entry() + entry())],
    [
      'conflicting FITID',
      document(entry() + entry().replace('-12.30', '-12.31')),
    ],
    [
      'duplicate account',
      document().replace('<ACCTID>', '<ACCTID>OTHER</ACCTID><ACCTID>'),
    ],
    ['another account profile', document().replace('CHECKING', 'SAVINGS')],
    ['another currency', document().replace('<CURDEF>BRL', '<CURDEF>USD')],
    [
      'correction',
      document().replace(
        '<FITID>',
        '<CORRECTFITID>OTHER</CORRECTFITID><FITID>',
      ),
    ],
    ['invalid date', document(entry('20260230'))],
    ['invalid time', document(entry('20260203250000[-3:BRT]'))],
    ['invalid precision', document(entry('20260203151500.1234567[-3:BRT]'))],
    ['non-cent amount', document().replace('-12.30', '-0.001')],
    ['missing rows', document('')],
    [
      'oversized UTF-8',
      document().replace('Café', 'é'.repeat(maxOfxBytes / 2)),
    ],
  ])(
    'rejects %s without including identifiers in the error',
    (_scenario, input) => {
      try {
        parseOfx(input);
        throw new Error('Malformed synthetic document was accepted');
      } catch (error) {
        expect(error).toBeInstanceOf(BadRequestException);
        expect(JSON.stringify(error)).not.toMatch(
          /SYNTHETIC-FITID|SYNTHETIC-ACCOUNT|synthetic-secret/,
        );
      }
    },
  );
});
