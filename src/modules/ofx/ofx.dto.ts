import { Type } from 'class-transformer';
import {
  ArrayMaxSize,
  IsArray,
  IsDefined,
  IsIn,
  IsInt,
  IsObject,
  IsString,
  IsUUID,
  Matches,
  Max,
  MaxLength,
  Min,
  ValidateIf,
  ValidateNested,
} from 'class-validator';
import { maxOfxBytes, maxOfxRows } from './ofx-parser';

export class OfxAccountDto {
  @IsUUID()
  accountId!: string;
}

export class OfxPreviewDto extends OfxAccountDto {
  @IsString()
  @MaxLength(maxOfxBytes)
  ofx!: string;
}

export class OfxDecisionDto {
  @IsInt()
  @Min(1)
  @Max(maxOfxRows)
  row!: number;

  @IsIn(['import', 'link', 'ignore'])
  action!: 'import' | 'link' | 'ignore';

  @ValidateIf((_dto, value: unknown) => value !== undefined)
  @IsUUID()
  movementId?: string;
}

export class OfxConfirmationDto extends OfxPreviewDto {
  @IsString()
  @Matches(/^ofx\.preview:[a-f0-9]{64}$/)
  previewToken!: string;

  @IsDefined()
  @IsArray()
  @ArrayMaxSize(maxOfxRows)
  @IsObject({ each: true })
  @ValidateNested({ each: true })
  @Type(() => OfxDecisionDto)
  decisions!: OfxDecisionDto[];
}
