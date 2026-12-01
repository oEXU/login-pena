# Pena Pay login

Frontend React/Vite ligado a um serviço de autenticação Spring Boot 3 e PostgreSQL. O login não usa senha: identificação por e-mail seguida de TOTP em aplicativo autenticador.

## Arquitetura e modelo de dados

O serviço fica em `backend/` e separa controllers, serviços, entidades JPA, repositórios e configuração de segurança. O React chama `/api/auth/identify` e `/api/auth/verify-2fa`. O backend exige CSRF em operações de escrita, limita tentativas no Redis e entrega a sessão em cookies `HttpOnly`, `Secure` e `SameSite=Strict`.

O Flyway cria estas tabelas:

| Tabela | Uso |
| --- | --- |
| `users` | E-mail normalizado, papel e estado de bloqueio; não existe coluna de senha |
| `user_invites` | Hash do convite de uso único, validade e tentativas do setup |
| `user_2fa` | Secret TOTP cifrado com AES-256-GCM, estado de confirmação e último passo aceito |
| `recovery_codes` | Hash HMAC dos códigos de recuperação e estado de uso |
| `auth_challenges` | Challenge opaco de cinco minutos, limite de cinco tentativas |
| `refresh_tokens` | Hash dos refresh tokens, família e rotação/revogação |
| `login_attempts` | Tentativas com e-mail e IP em forma de HMAC, para defesa distribuída por conta |
| `audit_logs` | Eventos de convite, setup, autenticação, bloqueio, sessão e recuperação |

Os papéis do banco são separados: `pena_migrator` executa migrations; `pena_app` tem apenas acesso de leitura e escrita às tabelas. O Redis mantém rate limits entre instâncias. O e-mail de convite e aviso de bloqueio usa SMTP; o compose local fornece Mailpit.

## Executar localmente

Requisitos: Docker Desktop com o daemon iniciado e Node.js 22 ou mais recente.

```powershell
node backend/scripts/init-dev-env.mjs
docker compose up --build -d
npm install
npm run dev
```

Abra a tela em `http://localhost:5173`. O Swagger de desenvolvimento fica em `http://localhost:8080/swagger-ui/index.html`; mensagens de convite podem ser vistas em `http://localhost:8025`.

O script cria segredos aleatórios em `.env` (RSA 2048, AES 256, senha de banco/Redis e TOTP de teste). Esse arquivo é ignorado pelo Git. Para testar o admin, cadastre o valor `TEST_ADMIN_TOTP_SECRET` do `.env` no aplicativo autenticador e use `admin@admin.com`. O usuário de teste só é criado nos perfis `dev` e `test`; remova `admin@admin.com` e seus secrets antes de qualquer deploy. O perfil `prod` interrompe a inicialização se a conta ainda existir.

Postgres e Valkey ficam apenas na rede privada do compose, sem portas publicadas no host. Para consultar o Postgres, use `docker compose exec postgres psql -U pena_bootstrap -d pena_auth`. Para recriar um banco local limpo, pare os serviços e remova os volumes apenas se puder apagar os dados locais: `docker compose down -v`.

## Endpoints

| Método e rota | Uso |
| --- | --- |
| `GET /api/auth/csrf` | Obtém token CSRF e cria o cookie correspondente |
| `POST /api/auth/identify` | `{ "email": "..." }`; sempre devolve challenge genérico de cinco minutos |
| `POST /api/auth/verify-2fa` | `{ "challengeId": "...", "code": "123456" }`; aceita TOTP ou código de recuperação |
| `POST /api/auth/refresh` | Rotaciona o refresh token HttpOnly e revoga a família se detectar reuso |
| `POST /api/auth/logout` | Revoga o refresh token e limpa os cookies |
| `GET /api/auth/me` | Retorna o usuário da sessão atual |
| `POST /api/admin/invites` | Admin cria usuário e envia convite de setup de uso único, válido por 24 horas |
| `POST /api/admin/users/{id}/recover-2fa` | Recuperação manual aprovada por admin; revoga sessões e secret anterior |
| `POST /api/2fa/setup` | Recebe `{ "inviteToken": "..." }` e devolve URI otpauth e QR code |
| `POST /api/2fa/confirm` | Recebe convite e TOTP; ativa 2FA e exibe dez códigos de recuperação uma vez |
| `POST /api/2fa/recovery-codes` | Sessão autenticada + TOTP recente para regenerar códigos |

O frontend usa o fragmento da URL do convite (`/setup#TOKEN`) e o remove do histórico antes de enviar o token no corpo da requisição. Tokens de sessão não são colocados em `localStorage` ou `sessionStorage`.

## Configuração para produção

Não use `.env` local nem os segredos de desenvolvimento. Configure no secret manager:

- `AUTH_ENCRYPTION_KEY`: base64 de exatamente 32 bytes;
- `AUTH_JWT_PRIVATE_KEY` e `AUTH_JWT_PUBLIC_KEY`: par RSA, chave privada PKCS#8 e pública X.509, no mínimo 2048 bits;
- `SPRING_DATASOURCE_*` com usuário runtime sem DDL e `SPRING_FLYWAY_*` com usuário de migration;
- Redis protegido e compartilhado entre instâncias;
- SMTP, `AUTH_ALLOWED_ORIGINS` com origens exatas e `AUTH_FRONTEND_URL` HTTPS.

Execute com `SPRING_PROFILES_ACTIVE=prod`. Termine TLS 1.2+ em um proxy confiável e configure-o para remover e sobrescrever `Forwarded`/`X-Forwarded-*` recebidos do cliente antes de encaminhar ao Spring. O perfil `prod` exige requisições seguras, desativa Swagger e mantém Actuator desabilitado. Faça rotação planejada das chaves AES/RSA e restrinja o acesso aos logs/auditoria.

## Testes e varreduras

```bash
cd backend
mvn verify
mvn -Psecurity-scans verify
```

Os 55 testes Java passaram, incluindo integração com PostgreSQL 17.8 e Valkey 9.2 reais via Testcontainers. A cobertura JaCoCo está em 85,8% de linhas nos pacotes `service`, `config` e `web` (65,4% de branches); o bundle completo está em 84,5% de linhas. O relatório HTML fica em `backend/target/site/jacoco/index.html`.

Scans executados neste workspace: SpotBugs + Find Security Bugs sem findings, Semgrep sem findings e Gitleaks sem leaks. O ZAP baseline e full não encontraram alertas no nível de falha; há um alerta baixo justificado para o cookie `XSRF-TOKEN` sem `HttpOnly`, necessário para a SPA enviar o token CSRF. Os demais alertas são informativos. Os relatórios estão em [docs/security/evidence](docs/security/evidence).

O OWASP Dependency-Check foi iniciado, mas não concluiu a análise: a API NVD retornou HTTP 524 durante a atualização dos CVEs. Portanto, a situação de vulnerabilidades das dependências permanece não verificada; não interprete isso como resultado sem CVEs. Configure o secret `NVD_API_KEY` no GitHub Actions para melhorar a disponibilidade da atualização. O CodeQL está configurado no workflow, mas só produzirá relatório após uma execução no GitHub Actions. TLS ainda precisa ser testado no endpoint HTTPS implantado, atrás do proxy de produção.

## Threat model resumido (STRIDE)

- **Spoofing:** TOTP por convite de 256 bits; usuário sem 2FA confirmado não autentica; cookies e JWT RS256.
- **Tampering:** DTOs validados, JPA parametrizado, assinatura JWT, AES-GCM autenticado.
- **Repudiation:** auditoria persistida com eventos e identificadores pseudonimizados de IP.
- **Information disclosure:** resposta de identificação genérica, segredos/tokens não são registrados em logs, erros RFC 7807 sem stack trace.
- **Denial of service:** rate limits Redis por IP/e-mail/conta, tentativas de challenge e bloqueio progressivo. Redis e banco são dependências de disponibilidade.
- **Elevation of privilege:** endpoints admin exigem role `ADMIN`; autorização de negócio ainda precisa ser revisada no pentest e nas rotas adicionadas futuramente.

## Limitações e risco residual

O fluxo TOTP é um fator único sem senha e é mais fraco que senha + 2FA, além de ser suscetível a phishing em tempo real. Passkeys/WebAuthn são a evolução recomendada. A mitigação de enumeração faz o mesmo trabalho criptográfico e mantém status/corpo iguais, mas não há garantia matemática de latência indistinguível em uma aplicação com banco, rede e escalonamento do sistema operacional.

Esta implementação não deve ser chamada de livre de vulnerabilidades. Os testes verificam rotação e reuso de refresh, rate limit distribuído, convite adulterado/expirado/usado, CSRF, rejeição de entradas SQLi/XSS e bloqueio do admin de desenvolvimento. A cobertura de linhas nos pacotes de segurança chegou a 85,8%, mas a cobertura de branches é 65,4%. A comparação de latência de identificação não é uma garantia matemática. O ZAP não substitui DAST autenticado, revisão de arquitetura ou pentest manual; análise de dependências, validação TLS, revisão ASVS completa, operação de chaves, backup/auditoria e monitoramento externo ainda exigem validação. Consulte [docs/security-checklist.md](docs/security-checklist.md) para o estado item a item.
