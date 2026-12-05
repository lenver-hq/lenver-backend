import { Module } from '@nestjs/common';
import {
  DatabaseService,
  IdentityDatabaseService,
  ProofIssuerDatabaseService,
} from './database.service';

@Module({
  providers: [
    DatabaseService,
    IdentityDatabaseService,
    ProofIssuerDatabaseService,
  ],
  exports: [
    DatabaseService,
    IdentityDatabaseService,
    ProofIssuerDatabaseService,
  ],
})
export class DatabaseModule {}
