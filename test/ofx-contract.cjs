const { readFileSync } = require('node:fs');
const assert = require('node:assert/strict');
const { test } = require('node:test');
const { join } = require('node:path');
const Ajv = require('ajv');
const { load } = require('js-yaml');

const spec = load(readFileSync(join(__dirname, '../openapi.yaml'), 'utf8'));
const ajv = new Ajv({ allErrors: true });
ajv.addSchema({ components: spec.components }, 'lenver');

const accountId = '2ad60786-acfe-4780-9611-5cfce895708d';
const movementId = '7556189c-0aae-4df8-8a70-c41b503d93d7';
const linkedId = 'e30e4e8d-7f6c-44bd-9ee6-47f61b1e662d';
const id = '857f2ca8-7ef6-4965-9ef9-1f76d69f8850';
const previewToken = `ofx.preview:${'0'.repeat(64)}`;
const plan = { accountId, ofx: '<OFX/>', previewToken };
const receipt = {
  id,
  accountId,
  previousRevision: '7',
  revision: '9',
  confirmedAt: '2026-01-04T15:00:00.000001Z',
  items: [
    { row: 1, status: 'imported', movementId, revision: '8' },
    { row: 2, status: 'linked', movementId: linkedId, revision: '9' },
    { row: 3, status: 'ignored', reason: 'already_registered' },
    { row: 4, status: 'ineligible', reason: 'insufficient_precision' },
  ],
};

function validate(schema, value) {
  return ajv.validate({ $ref: `lenver#/components/schemas/${schema}` }, value);
}

test('OFX operations require financial authentication and use explicit request and response references', () => {
  for (const [path, schema] of [
    ['preview', 'OfxPreviewRequest'],
    ['reserve', 'OfxConfirmationRequest'],
    ['confirm', 'OfxConfirmationRequest'],
    ['receipt', 'OfxAccountRequest'],
  ]) {
    const operation = spec.paths[`/mvp/ofx-imports/${path}`].post;
    assert.deepEqual(operation.security, [{ bearerAuth: [] }]);
    assert.equal(
      operation.requestBody.content['application/json'].schema.$ref,
      `#/components/schemas/${schema}`,
    );
    assert.equal(
      (operation.responses['200'].$ref
        ? spec.components.responses[
            operation.responses['200'].$ref.replace(
              '#/components/responses/',
              '',
            )
          ]
        : operation.responses['200']
      ).headers['Cache-Control'].schema.const,
      'no-store',
    );
    assert.equal(Boolean(operation.parameters), path !== 'preview');
  }

  const intentList = spec.paths['/mvp/ofx-imports/intents'].get;
  assert.deepEqual(intentList.security, [{ bearerAuth: [] }]);
  assert.equal(
    intentList.responses['200'].headers['Cache-Control'].schema.const,
    'no-store',
  );
  assert.equal(
    intentList.responses['200'].content['application/json'].schema.properties
      .intents.items.$ref,
    '#/components/schemas/MvpPendingIntent',
  );
});

test('OFX reservation revalidates revision and describes conflict recovery', () => {
  const description = spec.paths['/mvp/ofx-imports/reserve'].post.description;
  assert.match(description, /current account revision on every call/);
  assert.match(description, /conflict does not establish absence of a committed effect/i);
  assert.match(description, /keep the original key and recover through/i);
  assert.match(description, /closed without the original document/i);
});

test('OFX review requires a movement target exclusively for link decisions', () => {
  assert.ok(
    validate('OfxConfirmationRequest', {
      ...plan,
      decisions: [
        { row: 1, action: 'link', movementId },
        { row: 2, action: 'import' },
        { row: 3, action: 'ignore' },
      ],
    }),
    ajv.errorsText(),
  );
  for (const decision of [
    { row: 1, action: 'link' },
    { row: 1, action: 'import', movementId },
    { row: 1, action: 'ignore', movementId },
    { row: 1, action: 'import', amountMinor: '100' },
    { row: 101, action: 'import' },
  ]) {
    assert.equal(
      validate('OfxConfirmationRequest', { ...plan, decisions: [decision] }),
      false,
    );
  }
});

test('OFX result distinguishes each outcome and keeps internal proof out of the receipt', () => {
  assert.ok(validate('OfxImportReceipt', receipt), ajv.errorsText());
  assert.equal(validate('OfxImportReceipt', { ...receipt, proof: {} }), false);
  for (const item of [
    { row: 1, status: 'imported', movementId },
    { row: 1, status: 'linked', revision: '9' },
    { row: 1, status: 'ignored', movementId, reason: 'user_ignored' },
    { row: 1, status: 'ineligible' },
    { row: 1, status: 'ineligible', reason: 'user_ignored' },
    { row: 1, status: 'ignored', reason: 'before_coverage' },
  ]) {
    assert.equal(
      validate('OfxImportReceipt', { ...receipt, items: [item] }),
      false,
    );
  }
});
