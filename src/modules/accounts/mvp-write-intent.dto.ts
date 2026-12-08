import { Equals, IsBoolean } from 'class-validator';

export class MvpWriteIntentCloseDto {
  @IsBoolean()
  @Equals(true)
  confirmed: true;
}

export class MvpWriteIntentAcknowledgeDto {
  @IsBoolean()
  @Equals(true)
  confirmed: true;
}
