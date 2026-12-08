import { TransactionType } from './create-transaction.dto';

export interface TransactionPersistenceRecord {
  id: string;
  account_id: string;
  category_id: string | null;
  type: TransactionType;
  amount_minor: number | string;
  currency: string;
  description: string | null;
  occurred_at: string;
  created_at: string;
}

export class TransactionResponseDto {
  id: string;
  accountId: string;
  categoryId: string | null;
  type: TransactionType;
  amountMinor: string;
  currency: string;
  description: string | null;
  occurredAt: string;
  createdAt: string;

  static fromPersistence(
    transaction: TransactionPersistenceRecord,
  ): TransactionResponseDto {
    return {
      id: transaction.id,
      accountId: transaction.account_id,
      categoryId: transaction.category_id,
      type: transaction.type,
      amountMinor: this.minorString(transaction.amount_minor),
      currency: transaction.currency,
      description: transaction.description,
      occurredAt: transaction.occurred_at,
      createdAt: transaction.created_at,
    };
  }

  static fromStoredResponse(
    transaction:
      | TransactionPersistenceRecord
      | TransactionResponseDto
      | (Omit<TransactionResponseDto, 'amountMinor'> & {
          amountMinor: number | string;
        }),
  ): TransactionResponseDto {
    if ('account_id' in transaction) {
      return this.fromPersistence(transaction);
    }

    return { ...transaction, amountMinor: this.minorString(transaction.amountMinor) };
  }

  private static minorString(value: number | string): string {
    if (typeof value === 'string' && /^[1-9]\d*$/.test(value)) return value;
    if (typeof value === 'number' && Number.isSafeInteger(value) && value > 0) {
      return String(value);
    }
    throw new TypeError('Transaction amount must be an exact positive integer');
  }

}
