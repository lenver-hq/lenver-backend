import { BadRequestException } from '@nestjs/common';

export const maxOfxBytes = 65_536;
export const maxOfxRows = 100;

type Element = { name: string; children: Element[]; value: string };
export type OfxRow = {
  fitid: string;
  type: 'income' | 'expense' | null;
  amountMinor: string;
  description: string | null;
  day: string | null;
  instant: string | null;
  posted: string;
};
export type OfxStatement = {
  institution: string;
  account: string;
  rows: OfxRow[];
};

function invalid(): never {
  throw new BadRequestException({
    statusCode: 400,
    code: 'INVALID_OFX',
    message: 'The OFX document is invalid or outside the supported profile',
  });
}

function decode(value: string) {
  const entities: Record<string, string> = {
    '&amp;': '&',
    '&lt;': '<',
    '&gt;': '>',
    '&quot;': '"',
    '&apos;': "'",
  };
  return value.replace(
    /&(?:amp;|lt;|gt;|quot;|apos;)?/g,
    (entity) => entities[entity] ?? invalid(),
  );
}

// Deliberately limited XML grammar. No DTDs, namespaces, attributes, external
// resolution, or entity expansion. The input and nesting limits are independent.
function parseXml(document: string) {
  /* eslint-disable no-control-regex -- These code points are forbidden by XML 1.0. */
  const forbidden =
    /[\u0000-\u0008\u000B\u000C\u000E-\u001F\uD800-\uDFFF\uFFFE\uFFFF]/u;
  /* eslint-enable no-control-regex */
  if (
    Buffer.byteLength(document, 'utf8') > maxOfxBytes ||
    forbidden.test(document)
  )
    invalid();
  const body = document
    .trim()
    .replace(
      /^<\?xml\s+version=["']1\.0["'](?:\s+encoding=["']UTF-8["'])?\s*\?>\s*/i,
      '',
    )
    .replace(/^<\?OFX (?:[A-Z]+="[A-Za-z0-9._-]+"\s*)+\?>\s*/, '');
  const root: Element = { name: '', children: [], value: '' };
  const stack = [root];
  const token = /<\/?[A-Z][A-Z0-9]*>|[^<]+/gy;
  let position = 0;
  while (position < body.length) {
    const match = token.exec(body);
    if (!match) invalid();
    position = token.lastIndex;
    const part = match[0];
    const current = stack[stack.length - 1];
    if (part.startsWith('</')) {
      if (current.name !== part.slice(2, -1)) invalid();
      if (current.children.length && current.value.trim()) invalid();
      stack.pop();
    } else if (part.startsWith('<')) {
      if (stack.length > 12) invalid();
      const child = { name: part.slice(1, -1), children: [], value: '' };
      current.children.push(child);
      stack.push(child);
    } else {
      if (part.includes(']]>')) invalid();
      current.value += decode(part);
    }
  }
  if (stack.length !== 1 || root.value.trim() || root.children.length !== 1)
    invalid();
  return child(root, 'OFX');
}

function child(parent: Element, name: string) {
  const matches = parent.children.filter((node) => node.name === name);
  if (matches.length !== 1) invalid();
  return matches[0];
}

function only(parent: Element, names: readonly string[]) {
  if (parent.children.some(({ name }) => !names.includes(name))) invalid();
}

function scalar(
  parent: Element,
  name: string,
  optional = false,
): string | null {
  if (optional && !parent.children.some((node) => node.name === name))
    return null;
  const node = child(parent, name);
  if (node.children.length) invalid();
  return node.value.trim();
}

function identity(value: string | null) {
  if (!value || !/^[A-Za-z0-9][A-Za-z0-9._:/ -]{0,127}$/.test(value)) invalid();
  return value;
}

function dateTerms(posted: string) {
  const match =
    /^(\d{4})(\d{2})(\d{2})(?:(\d{2})(\d{2})(\d{2})(?:\.(\d{1,6}))?(?:\[([+-]?\d{1,2})(?:\.(\d{1,2}))?(?::[A-Za-z0-9+-]{1,8})?\])?)?$/.exec(
      posted,
    );
  if (!match) invalid();
  const [
    ,
    year,
    month,
    date,
    hour,
    minute,
    second,
    fraction,
    offset,
    fractionOffset,
  ] = match;
  const day = `${year}-${month}-${date}`;
  const valid = new Date(`${day}T00:00:00Z`);
  if (
    year === '0000' ||
    !Number.isFinite(valid.getTime()) ||
    valid.toISOString().slice(0, 10) !== day
  )
    invalid();
  if (!hour) return { day, instant: null, posted: day };
  if (+hour > 23 || +minute > 59 || +second > 59) invalid();
  if (!offset) return { day: null, instant: null, posted };
  const minutes =
    Math.abs(Number(offset)) * 60 + Number(`0.${fractionOffset ?? '0'}`) * 60;
  if (!Number.isInteger(minutes) || minutes > 14 * 60) invalid();
  const zone = `${offset.startsWith('-') && minutes ? '-' : '+'}${String(Math.floor(minutes / 60)).padStart(2, '0')}:${String(minutes % 60).padStart(2, '0')}`;
  const instant = `${day}T${hour}:${minute}:${second}.${(fraction ?? '').padEnd(6, '0')}${zone}`;
  // Canonicalize the instant while preserving PostgreSQL's six digits.
  const utc = new Date(instant).toISOString();
  if (utc.length !== 24 || utc.startsWith('0000')) invalid();
  const canonical =
    utc.slice(0, 23) + (fraction ?? '').padEnd(6, '0').slice(3) + 'Z';
  return { day: null, instant: canonical, posted: canonical };
}

export function parseOfx(document: string): OfxStatement {
  const root = parseXml(document);
  only(root, ['SIGNONMSGSRSV1', 'BANKMSGSRSV1']);
  const bank = child(root, 'BANKMSGSRSV1');
  only(bank, ['STMTTRNRS']);
  const response = child(bank, 'STMTTRNRS');
  only(response, ['TRNUID', 'STATUS', 'STMTRS']);
  if (
    response.children.some((node) => node.name === 'STATUS') &&
    !/^0+$/.test(scalar(child(response, 'STATUS'), 'CODE') ?? '')
  )
    invalid();
  const statement = child(response, 'STMTRS');
  only(statement, [
    'CURDEF',
    'BANKACCTFROM',
    'BANKTRANLIST',
    'LEDGERBAL',
    'AVAILBAL',
  ]);
  if (scalar(statement, 'CURDEF') !== 'BRL') invalid();
  const origin = child(statement, 'BANKACCTFROM');
  only(origin, ['BANKID', 'BRANCHID', 'ACCTID', 'ACCTTYPE']);
  if (scalar(origin, 'ACCTTYPE') !== 'CHECKING') invalid();
  const institution = identity(scalar(origin, 'BANKID'));
  const branch = scalar(origin, 'BRANCHID', true);
  const account = JSON.stringify([
    branch === null ? null : identity(branch),
    identity(scalar(origin, 'ACCTID')),
  ]);
  const list = child(statement, 'BANKTRANLIST');
  only(list, ['DTSTART', 'DTEND', 'STMTTRN']);
  const entries = list.children.filter((node) => node.name === 'STMTTRN');
  if (!entries.length || entries.length > maxOfxRows) invalid();
  const seen = new Set<string>();
  const rows = entries.map((entry): OfxRow => {
    if (
      entry.children.some(
        ({ name }) => name.startsWith('CORRECT') || name === 'REVERSALFITID',
      )
    )
      invalid();
    const fitid = identity(scalar(entry, 'FITID'));
    if (seen.has(fitid)) {
      throw new BadRequestException({
        statusCode: 400,
        code: 'OFX_FITID_CONFLICT',
        message: 'The document repeats a transaction identifier',
      });
    }
    seen.add(fitid);
    const amount = /^([+-]?)(\d{1,10})(?:\.(\d{1,2}))?$/.exec(
      scalar(entry, 'TRNAMT') ?? '',
    );
    if (!amount) invalid();
    const cents =
      BigInt(amount[2]) * 100n + BigInt((amount[3] ?? '').padEnd(2, '0'));
    const category = scalar(entry, 'TRNTYPE');
    const type =
      cents === 0n || cents > 999_999_999n
        ? null
        : category === 'CREDIT' && amount[1] !== '-'
          ? 'income'
          : category === 'DEBIT' && amount[1] === '-'
            ? 'expense'
            : null;
    const description = (
      scalar(entry, 'NAME', true) ||
      scalar(entry, 'MEMO', true) ||
      ''
    ).normalize('NFC');
    if (description.length > 255) invalid();
    return {
      fitid,
      type,
      amountMinor: cents.toString(),
      description: description || null,
      ...dateTerms(scalar(entry, 'DTPOSTED') ?? ''),
    };
  });
  return { institution, account, rows };
}
