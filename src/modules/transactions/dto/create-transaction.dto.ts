import {
  IsUUID,
  IsEnum,
  IsISO8601,
  IsString,
  IsOptional,
  Matches,
} from 'class-validator';
import { Transform } from 'class-transformer';

export enum TransactionType {
  EXPENSE = 'expense',
  INCOME = 'income',
}

export class CreateTransactionDto {
  @IsUUID()
  accountId: string;

  @IsUUID()
  @IsOptional()
  categoryId?: string;

  @IsEnum(TransactionType)
  type: TransactionType;

  @Transform(
    ({ value }) =>
      typeof value === 'number' && Number.isSafeInteger(value)
        ? String(value)
        : value,
    { toClassOnly: true },
  )
  @IsString()
  @Matches(/^[1-9]\d{0,8}$/)
  amountMinor: string;

  @Matches(/^[A-Z]{3}$/)
  currency: string;

  @IsString()
  @IsOptional()
  description?: string;

  @IsISO8601({ strict: true, strictSeparator: true })
  @Matches(/T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})$/)
  occurredAt: string;

  @IsUUID()
  clientMutationId: string;
}
