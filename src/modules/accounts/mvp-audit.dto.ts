import {
  IsBoolean,
  IsIn,
  IsISO8601,
  IsObject,
  IsOptional,
  IsString,
  IsUUID,
  Matches,
  MaxLength,
  MinLength,
  ValidateNested,
} from 'class-validator';
import { Type } from 'class-transformer';
import { AppleAuthenticationDto } from '../auth/dto/apple-authentication.dto';

const utcInstant =
  /^(?!0000)\d{4}-\d{2}-\d{2}T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,6})?Z$/;

export class MvpAuditInput {
  @IsUUID()
  accountId: string;

  @IsUUID()
  targetId: string;

  @IsIn([
    'correct',
    'invalidate',
    'replace_check',
    'suspend_base',
    'correct_base',
    'refine_occurrence',
    'withdraw_attribution',
    'restore_attribution',
  ])
  action:
    | 'correct'
    | 'invalidate'
    | 'replace_check'
    | 'suspend_base'
    | 'correct_base'
    | 'refine_occurrence'
    | 'withdraw_attribution'
    | 'restore_attribution';

  @IsString()
  @Matches(/\S/u)
  @MaxLength(1000)
  reason: string;

  @IsOptional()
  @IsString()
  @Matches(/\S/u)
  @MaxLength(1000)
  evidence?: string;

  @IsOptional()
  @Matches(/^[1-9]\d{0,8}$/)
  amountMinor?: string;

  @IsOptional()
  @IsString()
  @MaxLength(240)
  description?: string;

  @IsOptional()
  @IsISO8601({ strict: true, strictSeparator: true })
  @Matches(utcInstant)
  occurredAt?: string;

  @IsOptional()
  @Matches(/^(0|-?[1-9]\d{0,18})$/)
  observedMinor?: string;

  @IsOptional()
  @IsISO8601({ strict: true, strictSeparator: true })
  @Matches(utcInstant)
  referenceAt?: string;
  @IsOptional()
  @Matches(/^(0|-?[1-9]\d{0,18})$/)
  baseMinor?: string;

  @IsOptional()
  @IsISO8601({ strict: true, strictSeparator: true })
  @Matches(utcInstant)
  coverageStart?: string;
}

export class MvpAuditConfirmation extends MvpAuditInput {
  @IsOptional()
  @IsBoolean()
  confirmed?: boolean;

  @Matches(/^[1-9]\d{0,18}$/)
  expectedRevision: string;

  @Matches(/^[0-9a-f]{64}$/)
  previewToken: string;
}

export class MvpContextualProofInput extends MvpAuditConfirmation {
  @IsOptional()
  @IsString()
  @MinLength(1)
  @MaxLength(1024)
  password?: string;

  @IsOptional()
  @IsObject()
  @ValidateNested()
  @Type(() => AppleAuthenticationDto)
  apple?: AppleAuthenticationDto;
}
