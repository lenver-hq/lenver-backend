# Fundação da importação OFX

A operação atende uma conta pessoal BRL ativa do titular autenticado. O arquivo é uma declaração do usuário. A autorização financeira cobre a conta Lenver de destino. Instituição, agência quando presente, conta de origem e FITID vêm do arquivo. O sistema associa a primeira origem confirmada com efeito à conta Lenver e recusa origens divergentes nas próximas prévias.

## Contrato

1. `POST /mvp/ofx-imports/preview` recebe o ID da conta e o texto OFX. Retorna uma prévia sem efeitos financeiros, a revisão, o fuso da conta e um token que vincula o documento exato e os candidatos à prévia.
2. A revisão usa as linhas numeradas da prévia. Cada linha elegível exige uma decisão explícita de importar, vincular ou ignorar. A mesma direção, valor e dia civil da conta propõem coincidências manuais. Vincular exige selecionar um candidato e preserva o movimento existente. Importar uma linha com candidatos declara que ela é distinta.
3. `POST /mvp/ofx-imports/reserve` recebe o mesmo texto, token, decisões e `Idempotency-Key`. A API valida a prévia contra a revisão atual e a reserva assinada persiste o titular, a conta, o digest do documento, o token, a revisão observada e as decisões normalizadas; não persiste o texto OFX.
4. `POST /mvp/ofx-imports/confirm` recebe os mesmos termos. O servidor revalida a titularidade, revisão, candidatos, cobertura e identidades antes de qualquer efeito. Clientes anteriores podem continuar chamando confirmação diretamente: a API cria a reserva antes de tentar o lote. Efeitos, revisões, identidades e recibos continuam atômicos em uma única transação. Um rollback deixa a reserva durável.
5. `GET /mvp/ofx-imports/intents` recupera as reservas OFX não reconhecidas sem o arquivo. Se a revisão mudou depois de um rollback, a tentativa original retorna conflito de prévia vencida e a reserva permanece consultável. `POST /mvp/intents/close` encerra a reserva como `closed_no_effect`, com a chave original e sem arquivo; esse estado terminal rejeita reenvios.
6. `POST /mvp/ofx-imports/receipt` recebe o ID da conta e a chave original. O titular pode recuperar o recibo de um lote confirmado sem o arquivo. Uma resposta nula mantém o resultado indeterminado e não prova ausência de efeito. O cliente OFX conserva a chave para consultar o recibo ou fechar a intenção. A listagem genérica de intenções continua omitindo operações OFX para preservar os clientes anteriores.

O recibo registra uma categoria por linha. `imported` criou um movimento, `linked` vinculou um existente, `ignored` indica um FITID já efetivado ou uma decisão de ignorar, e `ineligible` informa o motivo da inelegibilidade. Ignorar por decisão do usuário deixa o FITID disponível para uma revisão futura. O saldo inicial declarado e as observações originais das conferências permanecem preservados. As projeções derivadas seguem o comportamento habitual do domínio.

## Persistência e recuperação

- O parser recebe até 64 KiB UTF-8 e 100 linhas em uma única resposta bancária OFX XML de conta corrente. O perfil inicial cobre `CREDIT` positivo e `DEBIT` negativo. SGML, correções de FITID e outros perfis bancários ficam fora do subconjunto validado. O parser recusa entidades além das cinco predefinidas em XML, DTDs, estruturas conflitantes e valores que exigiriam arredondamento.
- O PostgreSQL interpreta datas civis no fuso da conta. Uma data civil é elegível apenas se todo o intervalo couber na cobertura vigente e o intervalo for inequívoco para o instante atual e os cortes existentes. Horários OFX precisam de deslocamento numérico explícito. Os instantes aceitos preservam até seis casas.
- O documento é usado em memória na prévia e confirmação. A reserva durável contém somente seu digest, o token da prévia e as decisões normalizadas. A retenção inclui os dados normalizados da movimentação, referências HMAC por titular para a origem e o FITID, a impressão digital dos termos normalizados e os recibos. O artefato original e os identificadores bancários em claro ficam fora da persistência, da prova de recuperação e das mensagens de erro. A continuidade da deduplicação depende da chave de referências de recuperação já usada pelo ambiente.
- O escritor SQL exige sessão financeira, domínio de recuperação aberto e atestado do backend. A confirmação usa o bloqueio por titular e o bloqueio da conta. Cada efeito mantém sua revisão. Cada nova movimentação tem chave, intenção e recibo individuais sob as restrições existentes. Uma vinculação acrescenta uma revisão com evidência persistida e efeito monetário zero.
- O rastreador existente valida cada revisão enquanto ela está corrente, dentro da transação do lote. A confirmação só é visível após o commit de todos os efeitos, vínculos, identidades, recibos e revisões. O recibo canônico registra as revisões inicial e final. O inventário de recuperação verifica o lote, o vínculo com a origem, seus efeitos e os recibos filhos. A exclusão coordenada remove os vínculos e a origem via cascata da conta MVP.
- A lista de admissão de recuperação inclui o escritor e a recuperação do recibo. A admissão permanece sujeita às barreiras vigentes e ao selo correspondente. A migração `20261225_mvp_ofx_imports.sql` sucede as migrações V6-B de escrita protegida e recuperação.

## Verificação local

Execute a partir do checkout do backend. Para o teste PostgreSQL, use um cluster local descartável ligado a `127.0.0.1`, um banco vazio com sufixo `_test` e um usuário com autoridade de migração. Aplique `db.sql`, `20261202_er03_p04.sql` e `20261202_er03_p05.sql` nessa ordem. Provisione, depois dessas três etapas, os logins sintéticos `finance_login`, `identity_login` e `proof_issuer_login` como membros dos papéis `lenver_finance`, `lenver_identity` e `lenver_proof_issuer`, respectivamente. O harness aplica as migrações restantes e injeta a autoridade e custódia sintéticas.

```sh
node --test test/ofx-contract.cjs
node_modules/.bin/tsc --noEmit
node_modules/.bin/jest --runInBand ofx-parser.spec transactions.service.spec \
  recovery-writer-evidence.spec recovery-reconciliation.spec recovery-admission.spec
TEST_CONTEXTUAL_DATABASE_URL=postgresql://ofx_owner@127.0.0.1:55472/lenver_ofx_test \
  node_modules/.bin/jest --config test/jest-integration.json --runInBand \
  test/mvp-contextual.integration-spec.ts
TEST_DELETION_JK_DATABASE_URL=postgresql://ofx_owner@127.0.0.1:55473/lenver_ofx_test \
  node_modules/.bin/jest --config test/jest-integration.json --runInBand \
  test/deletions-jk.integration-spec.ts
```

Use a second clean local cluster for the deletion suite because PostgreSQL roles are cluster-wide.

Os cenários OFX verificam reserva recuperável após perda de resposta, rollback seguido por mudança de revisão, recuperação e encerramento sem efeito sem o arquivo, rejeição de reenvio encerrado, disputa entre chaves, concorrência com a mesma chave, falha de evidência após commit, recuperação por recibo, titularidade, precisão, reimportação, invariantes do registro manual e detecção de recibo filho ausente no inventário. A integração de exclusão coordenada também cobre a remoção de movimentos importados e vinculados.
