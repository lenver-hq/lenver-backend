// Run manually with a protected environment. Never print connection strings or keys.
const { Client } = require('pg');
const { databaseFingerprint, portfolioReleaseDigest } =
  require('../../dist/modules/recovery/portfolio-staging-config.js');
let phase = 'configuration';

function requireValue(name, pattern) {
  const value = process.env[name];
  if (!value || (pattern && !pattern.test(value))) throw new Error('configuration');
  return value;
}

function key(name) {
  const value = requireValue(name, /^[A-Za-z0-9_-]{43}$/);
  const bytes = Buffer.from(value, 'base64url');
  if (bytes.length !== 32 || bytes.toString('base64url') !== value)
    throw new Error('key');
  return bytes;
}

async function main() {
  const action = process.argv[2];
  if (!['--inspect', '--initialize-empty', '--bind-release'].includes(action)) throw new Error('action');
  if (action !== '--inspect' && process.argv[3] !== '--approved')
    throw new Error('approval');
  const url = new URL(requireValue('LENVER_PORTFOLIO_MIGRATION_URL'));
  const target = requireValue('LENVER_PORTFOLIO_TARGET_FINGERPRINT', /^[a-f0-9]{64}$/);
  const production = requireValue('LENVER_PORTFOLIO_PRODUCTION_TARGET_FINGERPRINT', /^[a-f0-9]{64}$/);
  const environmentId = requireValue('LENVER_PORTFOLIO_ENVIRONMENT_ID', /^[0-9a-f-]{36}$/);
  const serviceId = requireValue('LENVER_PORTFOLIO_SERVICE_ID', /^srv-[a-z0-9]+$/);
  const productionService = requireValue('LENVER_PORTFOLIO_PRODUCTION_SERVICE_ID', /^srv-[a-z0-9]+$/);
  const legacyService = requireValue('LENVER_PORTFOLIO_LEGACY_SERVICE_ID', /^srv-[a-z0-9]+$/);
  const commit = requireValue('LENVER_PORTFOLIO_COMMIT', /^[a-f0-9]{40}$/);
  const databaseName = requireValue('LENVER_PORTFOLIO_DATABASE_NAME', /^[A-Za-z0-9_]+$/);
  if (url.searchParams.get('sslmode') !== 'verify-full' ||
      !['postgres:', 'postgresql:'].includes(url.protocol) ||
      !url.username || !url.password || url.hash || /-pooler\./i.test(url.hostname) ||
      new Set(url.searchParams.keys()).size !== [...url.searchParams.keys()].length ||
      [...url.searchParams.keys()].some((k) => !['sslmode', 'channel_binding'].includes(k)) ||
      databaseFingerprint(url.toString()) !== target || target === production ||
      serviceId === productionService || serviceId === legacyService ||
      decodeURIComponent(url.pathname.slice(1)) !== databaseName)
    throw new Error('binding');
  // Supply TLS explicitly so URL options cannot override verification.
  url.search = '';
  const client = new Client({ connectionString: url.toString(), ssl: {
    rejectUnauthorized: true, servername: url.hostname,
  }, connectionTimeoutMillis: 10000 });
  phase = 'connection';
  await client.connect();
  try {
    phase = 'destination';
    await client.query(action === '--inspect' ? 'BEGIN READ ONLY' : 'BEGIN');
    await client.query("SELECT set_config('lock_timeout', '1500ms', true)");
    const { rows: [facts] } = await client.query(`
      SELECT current_database() AS database_name, session_user = current_user
        AND (SELECT datdba = current_user::regrole FROM pg_database WHERE datname = current_database()) AS owner_session,
        e.authority_id::text AS environment_id, e.reconciliation_required AS fenced,
        (SELECT count(*)::int FROM public.users) AS users,
        (SELECT count(*)::int FROM public.recovery_epoch_projection) AS projections,
        (SELECT count(*)::int FROM public.portfolio_staging_journal) AS journal,
        (SELECT count(*)::int FROM public.financial_writer_evidence_key) AS finance_keys,
        (SELECT count(*)::int FROM public.deletion_worker_evidence_key) AS deletion_keys
      FROM public.lenver_environment e WHERE e.singleton ${action === '--inspect' ? '' : 'FOR UPDATE OF e'}`);
    if (!facts || !facts.owner_session ||
        facts.database_name !== databaseName || facts.environment_id !== environmentId)
      throw new Error('destination');
    phase = 'provenance';
    const { rows: [source] } = await client.query('SELECT * FROM public.lenver_recovery_provenance()');
    if (!source || !/^\d+$/.test(source.system_identifier) || !/^\d+$/.test(source.timeline_id))
      throw new Error('provenance');
    const release = portfolioReleaseDigest({ serviceId, commit, environmentId, targetFingerprint: target });
    if (action === '--inspect') {
      await client.query('ROLLBACK');
      console.log(JSON.stringify({ ...facts, generation: source.system_identifier + ':' + source.timeline_id,
        schema: source.schema_marker, proposed_release_digest: release }));
      return;
    }
    if (action === '--bind-release') {
      phase = 'release binding';
      const previous = requireValue('LENVER_PORTFOLIO_PREVIOUS_RELEASE_DIGEST', /^[a-f0-9]{64}$/);
      if (process.env.LENVER_PORTFOLIO_SERVICE_DRAINED !== 'YES' || facts.fenced ||
          facts.projections !== 1 || facts.finance_keys !== 1 || facts.deletion_keys !== 1 ||
          previous === release)
        throw new Error('release state');
      await client.query('SELECT pg_advisory_xact_lock(311061702, 5)');
      await client.query('UPDATE public.lenver_environment SET reconciliation_required = true WHERE singleton');
      const { rowCount } = await client.query(`UPDATE public.recovery_epoch_projection
        SET release_digest = $1 WHERE singleton AND release_digest = $2
          AND database_name = current_database() AND generation = $3 AND schema_marker = $4`,
        [release, previous, source.system_identifier + ':' + source.timeline_id, source.schema_marker]);
      if (rowCount !== 1) throw new Error('previous binding');
      await client.query('UPDATE public.lenver_environment SET reconciliation_required = false WHERE singleton');
      await client.query('COMMIT');
      console.log('Portfolio release bound to the existing, unchanged database generation.');
      return;
    }
    if (process.env.LENVER_PORTFOLIO_SERVICE_DRAINED !== 'YES' ||
        facts.fenced !== true || facts.users !== 0 || facts.projections !== 0 ||
        facts.journal !== 0 || facts.finance_keys !== 0 || facts.deletion_keys !== 0)
      throw new Error('not empty or fenced');
    phase = 'initialization';
    const financeKey = key('LENVER_PORTFOLIO_FINANCIAL_KEY');
    const deletionKey = key('LENVER_PORTFOLIO_DELETION_KEY');
    const journalKey = key('LENVER_PORTFOLIO_JOURNAL_KEY');
    const referenceKey = key('LENVER_PORTFOLIO_REFERENCE_KEY');
    if (new Set([financeKey, deletionKey, journalKey, referenceKey].map(k => k.toString('hex'))).size !== 4)
      throw new Error('keys must be distinct');
    const generation = source.system_identifier + ':' + source.timeline_id;
    // This digest is a local initial binding, not evidence of a replay or a seal.
    const baseline = require('node:crypto').createHash('sha256')
      .update(JSON.stringify(['lenver-portfolio-initial-v1', environmentId, generation, source.schema_marker]))
      .digest('hex');
    await client.query('SELECT pg_advisory_xact_lock(311061702, 5)');
    await client.query('INSERT INTO public.financial_writer_evidence_key(key_bytes) VALUES ($1)', [financeKey]);
    await client.query('INSERT INTO public.deletion_worker_evidence_key(key_bytes) VALUES ($1)', [deletionKey]);
    await client.query(`INSERT INTO public.recovery_epoch_projection
      (singleton, epoch, generation, schema_marker, database_name, replay_digest, release_digest)
      VALUES (true, 1, $1, $2, current_database(), $3, $4)`,
      [generation, source.schema_marker, baseline, release]);
    await client.query('UPDATE public.lenver_environment SET reconciliation_required = false WHERE singleton');
    await client.query('COMMIT');
    console.log('Portfolio staging initialized for the specified release.');
  } catch (error) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw error;
  } finally {
    await client.end();
  }
}

main().catch((error) => {
  const code = typeof error.code === 'string' && /^[A-Z0-9_]+$/.test(error.code) ? error.code : 'refused';
  console.error('Portfolio preparation failed at ' + phase + ' (' + code + ').');
  process.exitCode = 1;
});
