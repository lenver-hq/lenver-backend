import {
  beginAuthorizedTransaction,
  releaseTransactionClient,
  rollbackTransaction,
} from '../../common/database/recovery-epoch-context';
import { lookupMvpReceipt } from './mvp-receipt-lookup';
import {
  authorizeFinancialWrite,
  commitFinancialWrite,
} from '../auth/session-authority';
import type { AuthPrincipal } from '../auth/auth.types';
import {
  BadRequestException,
  ConflictException,
  HttpException,
  Injectable,
  NotFoundException,
  ServiceUnavailableException,
} from '@nestjs/common';
import { createHash, randomUUID } from 'node:crypto';
import { isISO8601, isUUID } from 'class-validator';
import { DatabaseService } from '../../common/database/database.service';
import { AccountResponseDto } from './dto/account-response.dto';
import { MvpOpeningDto } from './mvp-opening.dto';
import { MvpHistoryQuery } from './mvp-history.dto';
import type { MvpTransactionReceipt } from '../transactions/dto/mvp-transaction.dto';
import {
  MvpWriteIntentService,
  type MvpIntentReservation,
} from './mvp-write-intent.service';
import { RecoveryWriterEvidenceService } from '../recovery/recovery-writer-evidence';

export interface MvpAccountSummary {
  principalId: string;
  account: AccountResponseDto | null;
  legacyAccounts: AccountResponseDto[];
  status: 'no_account' | 'base_required' | 'unavailable' | 'available';
  base: {
    baseMinor: string;
    coverageStart: string;
    referenceZone: string;
    confirmedAt: string;
  } | null;
  balanceMinor: string | null;
  baseSuspended?: boolean | null;
  revision: string | null;
  legacyAdoptionAvailable?: boolean | null;
  asOf: string;
}

const legacyAdoptionEnabled = () =>
  process.env.LENVER_LEGACY_ADOPTION_ENABLED === '1';
const legacyWriterFenceSql = `(
  (
    SELECT count(*) FROM pg_catalog.pg_trigger
    WHERE tgrelid = 'public.transactions'::pg_catalog.regclass
      AND (tgname, tgtype::pg_catalog.int4) IN (
        ('a_mvp_acquire_transaction_holder', 7),
        ('mvp_transaction_writes_disabled', 31)
      )
      AND tgenabled IN ('O', 'A')
      AND NOT tgisinternal
  ) = 2
  AND EXISTS (
    SELECT 1 FROM pg_catalog.pg_trigger
    WHERE tgrelid = 'public.accounts'::pg_catalog.regclass
      AND tgname = 'a_lenver_acquire_holder'
      AND tgtype::pg_catalog.int4 = 31
      AND tgenabled IN ('O', 'A')
      AND NOT tgisinternal
  )
)`;

export const summarySql = (cut = 'statement_timestamp()') => `
  WITH params AS (
    SELECT $1::pg_catalog.uuid AS principal, $2::pg_catalog.uuid AS target, ${cut} AS cut
  )
  SELECT p.principal AS "principalId",
    to_char(p.cut AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS "asOf",
    CASE WHEN a.id IS NOT NULL THEN
      jsonb_build_object('id', a.id, 'name', a.name, 'currency', a.currency,
        'createdAt', to_char(a.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'))
    END AS account,
    CASE WHEN ${legacyAdoptionEnabled()} AND a.id IS NOT NULL AND m.account_id IS NULL
      AND NOT EXISTS (SELECT 1 FROM public.mvp_accounts own WHERE own.user_id = p.principal)
      AND ${legacyWriterFenceSql} THEN true
    END AS "legacyAdoptionAvailable",
    CASE WHEN p.target IS NULL AND a.id IS NULL THEN COALESCE((
      SELECT jsonb_agg(jsonb_build_object('id', l.id, 'name', l.name,
        'currency', l.currency, 'createdAt', to_char(l.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')) ORDER BY l.created_at, l.id)
      FROM public.accounts l WHERE l.user_id = p.principal AND l.currency = 'BRL'
    ), '[]'::pg_catalog.jsonb) ELSE '[]'::pg_catalog.jsonb END AS "legacyAccounts",
    CASE
      WHEN a.id IS NULL THEN 'no_account'
      WHEN m.account_id IS NULL THEN 'base_required'
      WHEN m.base_suspended OR p.cut < m.coverage_start THEN 'unavailable'
      ELSE 'available'
    END AS status,
    CASE WHEN m.account_id IS NOT NULL THEN
      jsonb_build_object('baseMinor', m.base_minor::pg_catalog.text,
        'coverageStart', to_char(m.coverage_start AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
        'referenceZone', m.reference_zone,
        'confirmedAt', to_char(m.confirmed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'))
    END AS base,
    CASE WHEN m.base_suspended THEN true END AS "baseSuspended",
    CASE WHEN NOT m.base_suspended THEN
      public.mvp_balance_at(p.principal, m.account_id, m.base_minor, m.coverage_start, p.cut)::pg_catalog.text END AS "balanceMinor",
    m.revision::pg_catalog.text AS revision
  FROM params p
  LEFT JOIN public.mvp_accounts m ON m.user_id = p.principal
    AND (p.target IS NULL OR m.account_id = p.target)
  LEFT JOIN public.accounts a ON a.id = COALESCE(p.target, m.account_id)
    AND a.user_id = p.principal AND a.currency = 'BRL'
`;

const legacyCandidateSql = `
  SELECT a.currency,
    NOT ${legacyWriterFenceSql} OR EXISTS (
      SELECT 1 FROM public.transactions t
      LEFT JOIN public.categories c ON c.id = t.category_id
      WHERE t.account_id = a.id AND (
        t.user_id <> a.user_id OR t.currency <> a.currency OR t.amount_minor <= 0
        OR NOT isfinite(t.occurred_at) OR NOT isfinite(t.created_at)
        OR t.occurred_at > statement_timestamp()
        OR t.mvp_revision IS NOT NULL OR t.mvp_write_key IS NOT NULL
        OR t.mvp_recovery_id IS NOT NULL
        OR (t.category_id IS NOT NULL AND c.user_id IS DISTINCT FROM t.user_id)
        OR NOT EXISTS (
          SELECT 1
          FROM public.idempotency_keys i
          WHERE i.user_id = t.user_id AND i.response->>'id' = t.id::text
          GROUP BY i.user_id
          HAVING count(*) = 1 AND bool_and(
            i.response->>'accountId' = t.account_id::text
            AND i.response->>'amountMinor' = t.amount_minor::text
            AND i.response->>'currency' = t.currency
            AND i.response->>'type' = t.type::text
            AND i.response ?& ARRAY['categoryId', 'description']
            AND (i.response->>'categoryId') IS NOT DISTINCT FROM t.category_id::text
            AND (i.response->>'description') IS NOT DISTINCT FROM t.description
            AND i.response->>'occurredAt' IN (
              to_char(t.occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
              to_char(t.occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')
            )
            AND i.response->>'createdAt' IN (
              to_char(t.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
              to_char(t.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')
            )
          )
        )
      )
    ) AS ineligible
  FROM public.accounts a
  WHERE a.user_id = $1 AND a.id = $2
`;

type HistoryEntry = Omit<MvpTransactionReceipt, 'revision' | 'occurredAt'> & {
  civilDay: string;
  hasTime: boolean;
  occurredAt: string | null;
  occurrenceDay: string | null;
  occurrenceZone: string | null;
  auditAction: 'correct' | 'invalidate' | null;
  coverage: 'covered' | 'before_base' | 'after_cut' | 'no_base';
};

interface HistoryCursor {
  accountId: string;
  asOf: string;
  version: string;
  civilDay: string;
  hasTime: boolean;
  occurredAt: string | null;
  createdAt: string;
  id: string;
  filterHash?: string;
}

interface NormalizedHistoryFilters {
  search: string | null;
  startDate: string | null;
  endDate: string | null;
  type: 'income' | 'expense' | null;
}

const historySql = `
  WITH summary AS (
    ${summarySql('COALESCE($3::pg_catalog.timestamptz, statement_timestamp())')}
  )
  SELECT to_jsonb(s) AS summary,
    COALESCE(s.revision, (
      SELECT md5(COALESCE(string_agg(t.id::pg_catalog.text || ':' || t.xmin::pg_catalog.text, ',' ORDER BY t.id), ''))
      FROM public.transactions t WHERE t.user_id = $1 AND t.account_id = $2
    )) AS version,
    COALESCE(entries.items, '[]'::pg_catalog.jsonb) AS entries
  FROM summary s
  LEFT JOIN LATERAL (
    SELECT jsonb_agg(to_jsonb(page)
      ORDER BY page."civilDay" DESC, page."hasTime" DESC,
        page."occurredAt" DESC NULLS LAST, page."createdAt" DESC, page.id ASC) AS items
    FROM (
      SELECT t.id, t.account_id AS "accountId", t.type, t.amount_minor::pg_catalog.text AS "amountMinor",
        t.currency, t.description, t.audit_action AS "auditAction", t.occurrence_day::pg_catalog.text AS "occurrenceDay",
        t.occurrence_zone AS "occurrenceZone",
        day.civil_day::pg_catalog.text AS "civilDay",
        (t.occurrence_day IS NULL) AS "hasTime",
        CASE WHEN t.occurrence_day IS NULL
          THEN to_char(t.occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') END AS "occurredAt",
        to_char(t.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS "createdAt",
        CASE
          WHEN s.base IS NULL THEN 'no_base'
          WHEN t.occurred_at < (s.base->>'coverageStart')::pg_catalog.timestamptz THEN 'before_base'
          WHEN COALESCE(t.latest_occurrence_at, t.occurred_at) > s."asOf"::pg_catalog.timestamptz THEN 'after_cut'
          ELSE 'covered'
        END AS coverage
      FROM public.mvp_effective_movements t
      CROSS JOIN LATERAL (
        SELECT COALESCE(t.occurrence_day,
          (t.occurred_at AT TIME ZONE COALESCE(s.base->>'referenceZone', t.occurrence_zone, 'UTC'))::date) AS civil_day
      ) day
      WHERE s.account IS NOT NULL AND t.user_id = $1 AND t.account_id = $2
        AND (
          $4::pg_catalog.date IS NULL
          OR day.civil_day < $4::pg_catalog.date
          OR (day.civil_day = $4::pg_catalog.date AND (
            ($5::pg_catalog.bool AND t.occurrence_day IS NOT NULL)
            OR (t.occurrence_day IS NOT NULL AND NOT $5::pg_catalog.bool AND (
              t.created_at < $7::pg_catalog.timestamptz
              OR (t.created_at = $7::pg_catalog.timestamptz AND t.id > $8::pg_catalog.uuid)
            ))
            OR ($5::pg_catalog.bool AND t.occurrence_day IS NULL AND (
              t.occurred_at < $6::pg_catalog.timestamptz
              OR (t.occurred_at = $6::pg_catalog.timestamptz AND (
                t.created_at < $7::pg_catalog.timestamptz
                OR (t.created_at = $7::pg_catalog.timestamptz AND t.id > $8::pg_catalog.uuid)
              ))
            ))
          ))
        )
        AND ($9::pg_catalog.text IS NULL OR position(
          lower(public.unaccent(normalize(btrim(regexp_replace($9::pg_catalog.text, '[[:space:]]+', ' ', 'g')), NFC)))
          IN lower(public.unaccent(normalize(btrim(regexp_replace(COALESCE(t.description, ''), '[[:space:]]+', ' ', 'g')), NFC)))
        ) > 0)
        AND ($10::pg_catalog.date IS NULL OR day.civil_day >= $10::pg_catalog.date)
        AND ($11::pg_catalog.date IS NULL OR day.civil_day < $11::pg_catalog.date + 1)
        AND ($12::pg_catalog.text IS NULL OR t.type = $12::public.transaction_type)
      ORDER BY day.civil_day DESC, (t.occurrence_day IS NULL) DESC,
        CASE WHEN t.occurrence_day IS NULL THEN t.occurred_at END DESC NULLS LAST,
        t.created_at DESC, t.id ASC LIMIT 51
    ) page
  ) entries ON true
`;

@Injectable()
export class MvpAccountService {
  constructor(
    private readonly db: DatabaseService,
    private readonly writeIntents: MvpWriteIntentService = new MvpWriteIntentService(
      db,
    ),
    private readonly recoveryEvidence: RecoveryWriterEvidenceService = new RecoveryWriterEvidenceService(),
  ) {}

  async read(userId: string, accountId?: string): Promise<MvpAccountSummary> {
    const {
      rows: [summary],
    } = await this.db.query<MvpAccountSummary>(summarySql(), [
      userId,
      accountId ?? null,
    ]);
    if (accountId && !summary.account) {
      throw new NotFoundException('Account not found');
    }
    return summary;
  }

  async history(
    userId: string,
    accountId: string,
    query: MvpHistoryQuery = {},
  ) {
    accountId = accountId.toLowerCase();
    const filters = this.normalizeHistoryFilters(query);
    const filterHash = Object.values(filters).some((value) => value !== null)
      ? createHash('sha256').update(JSON.stringify(filters)).digest('hex')
      : undefined;
    const cursor =
      query.cursor === undefined
        ? null
        : this.historyCursor(query.cursor, accountId, filterHash);
    const {
      rows: [page],
    } = await this.db.query<{
      summary: MvpAccountSummary;
      version: string;
      entries: HistoryEntry[];
    }>(historySql, [
      userId,
      accountId,
      cursor?.asOf ?? null,
      cursor?.civilDay ?? null,
      cursor?.hasTime ?? null,
      cursor?.occurredAt ?? null,
      cursor?.createdAt ?? null,
      cursor?.id ?? null,
      filters.search,
      filters.startDate,
      filters.endDate,
      filters.type,
    ]);
    if (!page.summary.account) throw new NotFoundException('Account not found');
    if ((filters.startDate || filters.endDate) && !page.summary.base) {
      throw new BadRequestException(
        'History date filters require a confirmed account reference zone',
      );
    }
    if (cursor && cursor.version !== page.version) {
      this.conflict('STALE_REVISION', 'History changed; reload the account');
    }
    const pageEntries = page.entries.slice(0, 50);
    const last = pageEntries.at(-1);
    const nextCursor =
      last && page.entries.length > pageEntries.length
        ? Buffer.from(
            JSON.stringify({
              accountId,
              version: page.version,
              asOf: page.summary.asOf,
              civilDay: last.civilDay,
              hasTime: last.hasTime,
              occurredAt: last.occurredAt,
              createdAt: last.createdAt,
              id: last.id,
              ...(filterHash ? { filterHash } : {}),
            } satisfies HistoryCursor),
          ).toString('base64url')
        : null;
    const entries = pageEntries.map(
      ({ civilDay: _civilDay, hasTime: _hasTime, ...entry }) => entry,
    );
    return { summary: page.summary, entries, nextCursor };
  }

  private historyCursor(
    token: string,
    accountId: string,
    filterHash?: string,
  ): HistoryCursor {
    const validTimestamp = (value: string) =>
      typeof value === 'string' &&
      /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/.test(value) &&
      !value.startsWith('0000') &&
      isISO8601(value, { strict: true });
    const validCivilDay = (value: string) =>
      typeof value === 'string' &&
      /^(?!0000)\d{4}-\d{2}-\d{2}$/.test(value) &&
      isISO8601(value, { strict: true, strictSeparator: true });
    try {
      if (!/^[A-Za-z0-9_-]{1,600}$/.test(token)) throw new Error();
      const cursor = JSON.parse(
        Buffer.from(token, 'base64url').toString(),
      ) as HistoryCursor;
      if (
        cursor.accountId === accountId &&
        isUUID(cursor.id) &&
        typeof cursor.version === 'string' &&
        /^(?:[1-9]\d{0,18}|[a-f0-9]{32})$/.test(cursor.version) &&
        (cursor.filterHash === filterHash ||
          (!filterHash && cursor.filterHash === undefined)) &&
        validTimestamp(cursor.asOf) &&
        validCivilDay(cursor.civilDay) &&
        typeof cursor.hasTime === 'boolean' &&
        (cursor.hasTime
          ? typeof cursor.occurredAt === 'string' &&
            validTimestamp(cursor.occurredAt)
          : cursor.occurredAt === null) &&
        validTimestamp(cursor.createdAt)
      ) {
        return cursor;
      }
    } catch {
      // A malformed cursor never reaches the database.
    }
    throw new BadRequestException('Invalid history cursor');
  }

  private normalizeHistoryFilters(
    query: MvpHistoryQuery,
  ): NormalizedHistoryFilters {
    const startDate = query.startDate ?? null;
    const endDate = query.endDate ?? null;
    if (startDate && endDate && startDate > endDate) {
      throw new BadRequestException(
        'History start date must not follow end date',
      );
    }
    return {
      search: query.search?.replace(/\s+/gu, ' ').trim() || null,
      startDate,
      endDate,
      type: query.type ?? null,
    };
  }

  async preview(userId: string, dto: MvpOpeningDto): Promise<MvpOpeningDto> {
    const terms = this.normalize(dto);
    if (terms.accountId) {
      if (!legacyAdoptionEnabled()) {
        await this.read(userId, terms.accountId);
        this.conflict(
          'LEGACY_ADOPTION_BLOCKED',
          'Existing account adoption is disabled',
        );
      }
      const {
        rows: [candidate],
      } = await this.db.query<{
        currency: string;
        ineligible: boolean;
      }>(legacyCandidateSql, [userId, terms.accountId]);
      this.assertLegacyAdoptionCandidate(candidate);
    }
    const {
      rows: [state],
    } = await this.db.query<{ active: boolean; future: boolean }>(
      `SELECT EXISTS (SELECT 1 FROM public.mvp_accounts WHERE user_id = $1) AS active,
        $2::pg_catalog.timestamptz > statement_timestamp() AS future`,
      [userId, terms.coverageStart],
    );
    if (state.future) {
      throw new BadRequestException('Coverage start must not be in the future');
    }
    if (state.active) {
      this.conflict(
        'MVP_ACCOUNT_EXISTS',
        'A personal account is already active',
      );
    }
    return terms;
  }

  async open(
    userId: string,
    key: string,
    dto: MvpOpeningDto,
    principal?: AuthPrincipal,
  ): Promise<MvpAccountSummary>;
  async open(
    userId: string,
    key: string,
    dto: MvpOpeningDto,
    principal: AuthPrincipal,
    receiptOnly: true,
  ): Promise<MvpAccountSummary | null>;
  async open(
    userId: string,
    key: string,
    dto: MvpOpeningDto,
    principal?: AuthPrincipal,
    receiptOnly = false,
  ): Promise<MvpAccountSummary | null> {
    if (!isUUID(key)) {
      throw new BadRequestException('Idempotency-Key must be a UUID');
    }
    const terms = this.normalize(dto);
    key = key.toLowerCase();
    const hash = this.openingHash(userId, terms);
    if (receiptOnly) {
      return lookupMvpReceipt<MvpAccountSummary>(
        this.db,
        principal,
        userId,
        key,
        [hash],
      );
    }
    const operationRef = `mvp.account.open:${key}`;
    const evidenceCovered = await this.reserveOpeningEvidence(
      operationRef,
      userId,
      key,
      hash,
    );
    const client = await this.db.getClient();
    let committed = false;
    try {
      await beginAuthorizedTransaction(client);
      await client.query("SET LOCAL lock_timeout = '3s'");
      await authorizeFinancialWrite(client, userId, principal);
      await client.query('SELECT pg_advisory_xact_lock(hashtext($1))', [
        `${userId}:${key}`,
      ]);
      const {
        rows: [receipt],
      } = await client.query<{
        request_hash: string;
        response: MvpAccountSummary;
      }>(
        'SELECT request_hash, response FROM public.idempotency_keys WHERE user_id = $1 AND idempotency_key = $2',
        [userId, key],
      );
      const commitAndConfirm = async (response: MvpAccountSummary) => {
        await commitFinancialWrite(client, principal);
        committed = true;
        await this.recoveryEvidence.confirm(
          operationRef,
          userId,
          hash,
          {
            account: response.account,
            base: response.base,
            revision: response.revision,
          },
          response,
        );
        return response;
      };
      if (receipt) {
        if (receipt.request_hash !== hash) {
          this.conflict(
            'IDEMPOTENCY_CONFLICT',
            'Idempotency key already used for another request',
          );
        }
        if (!evidenceCovered) {
          await commitFinancialWrite(client, principal);
          committed = true;
          return receipt.response;
        }
        return await commitAndConfirm(receipt.response);
      }

      const completed = await this.writeIntents.claim<MvpAccountSummary>(
        client,
        principal,
        key,
        {
          operation: 'mvp.account.open',
          targetId: null,
          requestHash: hash,
          terms,
        },
      );
      if (completed) {
        return await commitAndConfirm(completed);
      }

      if (terms.accountId) {
        if (!legacyAdoptionEnabled()) {
          const { rowCount } = await client.query(
            "SELECT 1 FROM public.accounts WHERE user_id = $1 AND id = $2 AND currency = 'BRL'",
            [userId, terms.accountId],
          );
          if (!rowCount) {
            throw new NotFoundException('Account not found');
          }
          this.conflict(
            'LEGACY_ADOPTION_BLOCKED',
            'Existing account adoption is disabled',
          );
        }
        const { rowCount } = await client.query(
          'SELECT 1 FROM public.accounts WHERE user_id = $1 AND id = $2',
          [userId, terms.accountId],
        );
        if (!rowCount) throw new NotFoundException('Account not found');
        const {
          rows: [candidate],
        } = await client.query<{
          currency: string;
          ineligible: boolean;
        }>(legacyCandidateSql, [userId, terms.accountId]);
        this.assertLegacyAdoptionCandidate(candidate);
      }

      const active = await client.query(
        'SELECT 1 FROM public.mvp_accounts WHERE user_id = $1',
        [userId],
      );
      if (active.rowCount) {
        this.conflict(
          'MVP_ACCOUNT_EXISTS',
          'A personal account is already active',
        );
      }

      const accountId = terms.accountId ?? randomUUID();
      if (!terms.accountId) {
        await this.recoveryEvidence.applyFinanceCommand(
          client,
          principal,
          operationRef,
          userId,
          hash,
          'personal_account',
          [accountId],
        );
      }
      const opened = await this.recoveryEvidence.applyFinanceCommand(
        client,
        principal,
        operationRef,
        userId,
        hash,
        'opening',
        [accountId, terms.baseMinor, terms.coverageStart, terms.referenceZone],
      );
      if (!opened.rowCount) {
        throw new BadRequestException(
          'Coverage start must not be in the future',
        );
      }

      const {
        rows: [summary],
      } = await client.query<MvpAccountSummary>(summarySql(), [userId, null]);
      await this.recoveryEvidence.applyFinanceCommand(
        client,
        principal,
        operationRef,
        userId,
        hash,
        'receipt',
        [randomUUID(), summary],
      );
      return await commitAndConfirm(summary);
    } catch (error) {
      if (!committed) await rollbackTransaction(client);
      if (error instanceof HttpException) throw error;
      if ((error as { code?: string }).code === '55P03') {
        throw new ServiceUnavailableException(
          'Opening is temporarily unavailable; retry the same request',
        );
      }
      throw error;
    } finally {
      releaseTransactionClient(client);
    }
  }

  private normalize(dto: MvpOpeningDto): MvpOpeningDto {
    const baseMinor = BigInt(dto.baseMinor);
    if (
      baseMinor.toString() !== dto.baseMinor ||
      baseMinor < -(1n << 63n) ||
      baseMinor >= 1n << 63n
    ) {
      throw new BadRequestException(
        'Opening balance is outside the supported range',
      );
    }
    try {
      new Intl.DateTimeFormat('en', { timeZone: dto.referenceZone });
    } catch {
      throw new BadRequestException('Invalid reference time zone');
    }
    const [seconds, fraction = ''] = dto.coverageStart.slice(0, -1).split('.');
    return {
      baseMinor: dto.baseMinor,
      coverageStart: `${seconds}.${fraction.padEnd(6, '0')}Z`,
      referenceZone: dto.referenceZone,
      ...(dto.accountId ? { accountId: dto.accountId.toLowerCase() } : {}),
    };
  }

  async reserveOpening(
    userId: string,
    key: string,
    dto: MvpOpeningDto,
    principal: AuthPrincipal,
  ): Promise<MvpIntentReservation> {
    if (!isUUID(key))
      throw new BadRequestException('Idempotency-Key must be a UUID');
    const terms = this.normalize(dto);
    const normalizedKey = key.toLowerCase();
    const hash = this.openingHash(userId, terms);
    const operationRef = `mvp.account.open:${normalizedKey}`;
    return this.writeIntents.reserve(
      principal,
      normalizedKey,
      {
        operation: 'mvp.account.open',
        targetId: null,
        requestHash: hash,
        terms,
      },
      (client, existingReceipt) =>
        this.recoveryEvidence.reserve(
          operationRef,
          userId,
          hash,
          existingReceipt,
          client,
        ),
    );
  }

  private async reserveOpeningEvidence(
    operationRef: string,
    userId: string,
    key: string,
    requestHash: string,
  ): Promise<boolean> {
    const existing = await this.db.query<{ request_hash: string }>(
      `SELECT request_hash FROM public.idempotency_keys
       WHERE user_id = $1 AND idempotency_key = $2`,
      [userId, key],
    );
    if (existing.rows[0] && existing.rows[0].request_hash !== requestHash) {
      throw new ConflictException({ code: 'IDEMPOTENCY_CONFLICT' });
    }
    return this.recoveryEvidence.reserve(
      operationRef,
      userId,
      requestHash,
      Boolean(existing.rowCount),
    );
  }

  private openingHash(userId: string, terms: MvpOpeningDto) {
    return createHash('sha256')
      .update(JSON.stringify(['mvp.account.open', 1, userId, terms]))
      .digest('hex');
  }

  private assertLegacyAdoptionCandidate(candidate?: {
    currency: string;
    ineligible: boolean;
  }) {
    if (!candidate) throw new NotFoundException('Account not found');
    if (candidate.currency !== 'BRL' || candidate.ineligible) {
      this.conflict(
        'LEGACY_ADOPTION_INELIGIBLE',
        'Existing account does not meet legacy adoption requirements',
      );
    }
  }

  private conflict(code: string, message: string): never {
    throw new ConflictException({ statusCode: 409, code, message });
  }
}
