import { Module } from '@nestjs/common';
import {
  DatabaseService,
  DeletionWorkerDatabaseService,
  IdentityDatabaseService,
  ProofIssuerDatabaseService,
} from './database.service';

@Module({
  providers: [
    DatabaseService,
    DeletionWorkerDatabaseService,
    IdentityDatabaseService,
    ProofIssuerDatabaseService,
  ],
  exports: [
    DatabaseService,
    DeletionWorkerDatabaseService,
    IdentityDatabaseService,
    ProofIssuerDatabaseService,
  ],
})
export class DatabaseModule {}
