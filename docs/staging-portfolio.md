# Staging de portfólio

## Composição e limites

A decisão [ADR 0008](adr/0008-portfolio-staging.md) seleciona um Web Service Render Free e um projeto Neon Free dedicado ao Staging. O runtime usa PostgreSQL, quatro logins distintos e funções SQL restritas. A interface continua Guest-first. O perfil é ativado explicitamente por LENVER_PORTFOLIO_MODE=postgres-v1. Sem essa opção, os caminhos existentes permanecem disponíveis. J/K/F e o observador ficam preservados como código e evidência, fora do caminho crítico deste perfil.

Render Free oferece 750 horas por workspace por mês, suspensão após 15 minutos sem tráfego e sistema de arquivos efêmero. A inicialização pode levar cerca de um minuto. Outros serviços Free consomem a mesma franquia. Neon Free oferece 100 CU-horas por projeto por mês, 1 GB por projeto, 5 GB de transferência pública por projeto, uma captura manual e histórico de restauração de até 6 horas, sujeito ao limite de mudanças. O compute suspende após 5 minutos de inatividade. A 0,25 CU, 100 CU-h equivalem a cerca de 400 horas ativas. A suspensão por quota impede acesso até a renovação. Conferir planos e limites reais antes de criar recursos.

O fluxo de identidade existente usa Resend quando e-mail é necessário. O plano Free publicado inclui 3.000 mensagens mensais e 100 diárias. Confirmar plano, domínio verificado e limites da conta existente. O uso de Apple depende da configuração de desenvolvimento já existente. Não habilitar planos pagos, excedentes ou recursos adicionais.

Fontes consultadas em 31 de dezembro de 2026

- [Render Free](https://render.com/docs/free)
- [Neon planos](https://neon.com/docs/introduction/plans)
- [Neon restauração](https://neon.com/docs/introduction/branch-restore)
- [Resend limites](https://resend.com/docs/knowledge-base/account-quotas-and-limits)

## Garantias e limites

A autorização continua no backend e a segregação SQL P04 limita os efeitos de cada login. Escritas financeiras seguem transações, escopo por titular e idempotência. A admissão valida serviço, revisão, destino e geração observada. O diário local encadeia registros autenticados por HMAC e verifica sua integridade. Seu limite é de 10.000 registros. Ao atingir o limite, interromper e revisar o plano de retenção antes de qualquer alteração.

O diário e os dados compartilham o mesmo domínio de falha. Uma restauração integral pode reverter ambos sem detecção local. Não há observador independente, custódia J/K/F, prova externa de todos os escritores ou garantia de RPO/RTO. O proprietário do banco e o operador podem afetar ambos. Os controles preservados não qualificam a arquitetura independente. O worker de exclusão pode atrasar durante suspensão do Render, indisponibilidade ou quota esgotada. Conferir pendências e despertar o serviço manualmente quando necessário, sobretudo antes do prazo aplicável à revogação Apple. Resultados indeterminados exigem tratamento operacional explícito.

## Configuração protegida

Criar somente após autorização específica. Usar um novo serviço Free em Ohio, branch dedicada, autodeploy desligado, Node 24.24.0, build npm ci --include=dev && npm run build, start node dist/main.js, health check /health. O primeiro deploy deve apontar para o SHA publicado. Manter o legado suspenso. /health mede o processo e /ready exige admissão. Não enviar tráfego de usuários antes de /ready retornar 200 no serviço e revisão esperados. O primeiro deploy sem configuração protegida pode falhar fechado.

Configurar no painel protegido do Render os valores de NODE_ENV=production, LENVER_PORTFOLIO_MODE=postgres-v1, LENVER_APPLE_ENVIRONMENT=staging e LENVER_APPLE_DELETION_REVOCATION=1. Usar a identidade de serviço e commit fornecida pelo Render. Definir os IDs esperados do serviço, ambiente, legado e produção e os fingerprints distintos de destino. O fingerprint é SHA-256 do JSON compacto de hostname minúsculo, porta efetiva e pathname, sem credenciais. A origem do fingerprint de produção deve ser evidência autorizada já disponível. Não consultar nem alterar produção.

As quatro URLs diretas do mesmo banco exigem usuários e senhas distintos e sslmode=verify-full. Os nomes são DATABASE_URL, IDENTITY_DATABASE_URL, PROOF_ISSUER_DATABASE_URL e DELETION_WORKER_DATABASE_URL. Usar as quatro chaves aleatórias distintas LENVER_PORTFOLIO_{FINANCIAL,DELETION,REFERENCE,JOURNAL}_KEY em base64url de 32 bytes. Configurar JWT e emissor de e-mail. No Render, criar o arquivo secreto lenver-apple-staging.p8 e definir APPLE_PRIVATE_KEY_P8_FILE=/etc/secrets/lenver-apple-staging.p8. Não definir APPLE_PRIVATE_KEY_P8 nesse perfil. Validar o Client ID, Team ID e Key ID da prova física. O runtime verifica a referência e a assinatura localmente, sem enviar ou registrar o token gerado. Não registrar valores ou enviar credenciais no chat.

## Migrações e admissão

Antes de qualquer SQL remoto, obter autorização específica para o projeto, branch, banco, SHA, janela e operações. Confirmar plano Free, endpoint direto, TLS, ausência de dados e isolamento de produção e legado. Se já houver dados, parar e revisar o plano. Nunca usar o bootstrap vazio em um banco existente.

A cadeia local está enumerada em scripts/device-development.sh e inclui db.sql, P04 gerenciada, migrações versionadas subsequentes, a migração Apple e 20261231_portfolio_staging_journal.sql. Aplicar ops/p04-managed/managed-close.sql depois de todas as migrações, antes dos logins. O pin de ops/p04-managed/catalog-digest.sql precisa de revisão e aprovação do catálogo efetivo imediatamente antes de P04. Não aprovar o próprio resultado automaticamente. Usar a configuração lenver_p04.approved_catalog_sha256 apenas após a aprovação. Preservar as guardas da P04, inclusive a retirada do criador temporário e a verificação dos privilégios efetivos.

Aprovisionar os logins reais separadamente, com as alçadas de lenver_finance, lenver_identity, lenver_proof_issuer e lenver_deletion_worker respectivamente, sem SET ou ADMIN. A verificação de autoridade ocorre na inicialização. Não usar os logins de exemplo do fixture. Não executar o exemplo de fechamento de fixture como se fosse provisionamento Neon.

Em uma sessão administrativa protegida, configurar LENVER_PORTFOLIO_MIGRATION_URL para o proprietário real com TLS verificado e as variáveis de destino descritas acima. Após a migração e com o serviço drenado, executar node ops/portfolio-staging/prepare-release.cjs --inspect. A inspeção é somente leitura e devolve metadados sem credenciais. Para banco novo, após aprovação, definir LENVER_PORTFOLIO_SERVICE_DRAINED=YES e executar node ops/portfolio-staging/prepare-release.cjs --initialize-empty --approved. As quatro chaves devem ser as mesmas do runtime. O comando exige banco vazio e cercado.

Para revisão posterior no mesmo banco e geração, parar e drenar o serviço com autorização, preservar o digest anterior e configurar LENVER_PORTFOLIO_PREVIOUS_RELEASE_DIGEST. Após revisar o catálogo e a continuidade, --bind-release --approved vincula o novo SHA ao mesmo destino, recusando geração divergente. Esta operação não reconcilia restaurações. Não usá-la após restauração ou suspeita de rollback.

## Backup e recuperação

Manter uma cópia lógica criptografada fora do Neon, em armazenamento local protegido, com chave de 32 bytes separada e recuperação de chave verificada. O exportador usa pg_dump compatível com a versão do servidor, TLS verificado e channel binding. O login de exportação precisa de leitura efetiva de todos os objetos, inclusive os protegidos. Qualificar essa permissão no destino sem concedê-la aos logins de runtime. O dump contém dados sensíveis e material de autoridade. Não o versionar.

Em uma sessão protegida, definir LENVER_PORTFOLIO_BACKUP_URL, LENVER_PORTFOLIO_BACKUP_KEY, os fingerprints de destino e produção e o nome do banco. node ops/portfolio-staging/backup.cjs backup /caminho/novo.lvpg cria arquivo novo com AES-256-GCM. verify autentica o arquivo. unseal recebe arquivo criptografado e caminho novo para o dump em diretório privado. A saída aberta é sensível e deve ser protegida e descartada conforme a política local após o ensaio. Os comandos nunca substituem arquivos existentes.

Fazer exportação manual antes de alterações e em intervalos compatíveis com a perda aceitável. O último dump e o histórico Neon delimitam a recuperação disponível. O histórico de 6 horas não cobre interrupções mais longas e não substitui o dump. Uma captura manual Neon pode ser usada dentro da franquia comprovada. Nenhum RPO ou RTO é garantido.

Em incidente, fechar ingressos e parar o serviço com autorização. Preservar o banco afetado e os logs disponíveis. Restaurar primeiro para destino isolado, com os papéis e proprietários necessários às funções SECURITY DEFINER. Não usar --no-owner ou --no-acl como atalho. Confirmar P04, integridade financeira, estados de exclusão, revogações e geração. Uma restauração pode ressuscitar identidades ou perder lançamentos posteriores ao ponto escolhido. A cópia local do diário não prova a ausência de rollback. Sem evidência independente suficiente para reconciliar essas alterações, manter a restauração fechada. Para dados exclusivamente sintéticos e mediante autorização específica, preferir um banco novo vazio. A reabertura de dados restaurados exige revisão e procedimento de reconciliação específico. O script de inicialização não abre bancos não vazios.

## Aceite operacional

Comprovar no ambiente efetivo o plano e o destino, revisão, quatro logins restritos e negativas SQL, TLS, migrações e resultado P04, /ready, isolamento, idempotência, sessão, logout, OFX e recuperação ensaiada. Vincular o iOS ao hostname real somente após a admissão. Compilar e assinar StagingRelease. Instalação e jornadas físicas exigem autorização específica. Revogação e exclusão reais exigem autorização própria e identidade descartável comprovada. Distribuição continua NO-GO.

A prova física Apple anterior e a qualificação P04 Neon anterior mantêm seus escopos. V6B, D09 e V7 preservam seus resultados históricos. Os novos critérios de aceitação não aprovam retroativamente os gates originais.
