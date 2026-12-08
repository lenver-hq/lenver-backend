import { Type } from 'class-transformer';
import {
  IsBoolean,
  IsOptional,
  IsString,
  IsUUID,
  ValidateNested,
} from 'class-validator';
import { AppleAuthenticationDto } from '../auth/dto/apple-authentication.dto';

export class DeletionReauthenticationDto {
  @IsUUID()
  requestId: string;

  @IsOptional()
  @IsString()
  password?: string;

  @IsOptional()
  @ValidateNested()
  @Type(() => AppleAuthenticationDto)
  apple?: AppleAuthenticationDto;
}

export class CreateDeletionDto {
  @IsUUID()
  requestId: string;

  @IsUUID()
  proofId: string;

  @IsBoolean()
  confirmed: boolean;
}
