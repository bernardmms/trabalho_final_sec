# Laboratório OAuth2 / OpenID Connect

Trabalho final de DCC075. Grupo 15: Bernard de Moura e Souza e Vitor Trindade do Vale.

Laboratório em TypeScript com Bun puro (sem dependências) que implementa o fluxo
Authorization Code + PKCE, sessão em cookie e controle de acesso por escopos e papéis.
Três falhas comuns podem ser ligadas pela variável `VULN_MODE`: redirect_uri sem
validação, state ausente e escopos excessivos.

## Rodar

Direto com Bun:

```bash
bun run src/index.ts                  # modo seguro
VULN_MODE=true bun run src/index.ts   # modo vulnerável
```

Com Docker, subindo os dois modos:

```bash
docker compose up -d --build
```

- seguro: http://localhost:3000 (autorizador em 3002)
- vulnerável: http://localhost:3010 (autorizador em 3012)

Para parar: `docker compose down`.

Binários por plataforma (saem em `dist/`):

```bash
make linux
make windows
make mac          # Apple silicon
make mac-intel
```

A primeira compilação de cada plataforma baixa o runtime do alvo (~45 MB); depois leva
menos de um segundo.

Variáveis: `CLIENT_PORT` (3000), `AS_PORT` (3002), `VULN_MODE` (false), `SIGNING_SECRET`,
`TOKEN_TTL` (900).

## Usuários

| login | papel | escopo no modo seguro |
| --- | --- | --- |
| Ana (user) | `user` | `openid profile:read` |
| Bruno (admin) | `admin` | `openid profile:read admin:audit` |

A autenticação é simulada pelo parâmetro `login_hint`; o foco é o fluxo, não a senha.

## Falhas

- **redirect_uri**: no modo vulnerável o autorizador aceita qualquer URI e envia o código
  para ela; no modo seguro compara com `http://localhost:3000/callback`.
- **state**: no modo vulnerável o callback não exige nem confere o state; no modo seguro ele
  é aleatório, fica em cookie `HttpOnly` e é usado uma vez.
- **escopos**: no modo vulnerável todo login pede `admin:audit`; no modo seguro o login
  comum pede só `profile:read` e o administrativo pede o escopo extra.

## Testes

```bash
./scripts/verificar.sh http://localhost:3000 http://localhost:3002
./scripts/ataque-redirect-uri.sh http://localhost:3010 http://localhost:3012 admin
./scripts/ataque-state.sh http://localhost:3010 http://localhost:3012 user
```

No Burp: interceptar `GET /authorize`, mandar para o Repeater, trocar o `redirect_uri` por
`/attacker-sink` e enviar. A resposta 302 leva o código para o endpoint do atacante.

Ambiente real: o Dex roda local com `docker run -d --name dex-lab -p 5556:5556 -v
$PWD/dex:/etc/dex ghcr.io/dexidp/dex:v2.41.1 dex serve /etc/dex/config.yaml`. Ele recusa
redirect_uri não registrada, mas aceita authorization sem state e sem PKCE.

## Endpoints

| Serviço | Caminho |
| --- | --- |
| cliente | `/`, `/login`, `/callback`, `/logout`, `/api/profile`, `/api/admin/audit`, `/attacker-sink` |
| autorizador | `/authorize`, `/token`, `/userinfo` |

## Estrutura

```
src/         código da aplicação
scripts/     ataques e verificação
dex/         configuração do Dex
relatorio/   relatório em LaTeX e PDF (modelo SBC)
slides/      slides em Beamer e PDF
figuras/     capturas usadas no relatório e nos slides
entrega/     PDFs com o nome do grupo, prontos para o Classroom
docs/        ética e registro de experimentos
```

Modelo de escopo e autorização para teste em serviço real: `docs/ETICA.md`.
