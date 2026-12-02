# Laboratório de Segurança em OAuth2 / OpenID Connect

**Grupo 15** — Bernard de Moura e Souza e Vitor Trindade do Vale
(DCC075 — Segurança em Sistemas de Computação, UFJF)

Repositório: <https://github.com/bernardmms/trabalho_final_sec>

Implementação didática de um fluxo **Authorization Code + PKCE** com **RBAC**, e de três
falhas de configuração comuns em OAuth2, cada uma com a sua correção. O projeto roda em
**Bun puro**: nenhuma dependência externa, só `Bun.serve`, `Bun.CryptoHasher`, Web Crypto e
`Bun.env`.

O laboratório tem dois servidores em um único processo:

| Serviço | Porta | Papel |
| --- | --- | --- |
| Cliente | 3000 | Interface, login, callback, endpoints protegidos e `/attacker-sink` |
| Authorization Server (AS) | 3002 | `/authorize`, `/token`, `/userinfo` |

O modo é controlado pela variável `VULN_MODE`. Em `false` as três falhas ficam corrigidas.

---

## 1. Requisitos

- [Bun](https://bun.sh) 1.2 ou superior (`bun --version`)
- Nenhuma instalação de pacotes: não há `node_modules`, `package-lock` nem dependências
- Portas 3000 e 3002 livres (a 3001 é usada por outro serviço nesta máquina e por isso o AS
  ficou na 3002)

## 2. Como executar

```bash
# modo seguro (proteções ativas)
bun run src/index.ts

# modo vulnerável (falhas ativas)
VULN_MODE=true bun run src/index.ts
```

### Com Docker (recomendado para avaliar)

```bash
# sobe os dois modos de uma vez
make docker-up

# ou, sem make
docker compose up -d --build
```

| Serviço | Cliente | Autorizador |
| --- | --- | --- |
| seguro | <http://localhost:3000> | <http://localhost:3002> |
| vulnerável | <http://localhost:3010> | <http://localhost:3012> |

Para derrubar: `make docker-down` ou `docker compose down`.
A imagem usa dois estágios: o Bun compila um binário e a imagem final (Debian slim) leva só
o binário, sem toolchain.

### Binários prontos (Linux, Windows, macOS)

O Bun compila o projeto em um executável único por plataforma:

```bash
make linux       # dist/lab-oauth2-linux
make windows     # dist/lab-oauth2-windows.exe
make mac         # dist/lab-oauth2-mac-arm64   (Apple silicon)
make mac-intel   # dist/lab-oauth2-mac-x64     (Intel)
make all-bin     # os quatro
```

O binário lê as mesmas variáveis de ambiente. Exemplo:

```bash
VULN_MODE=true CLIENT_PORT=3010 AS_PORT=3012 ./dist/lab-oauth2-linux
```

Na primeira compilação de cada plataforma o Bun baixa o runtime do alvo (~45 MB) e guarda
em cache; as compilações seguintes levam menos de um segundo.

O terminal mostra as URLs:

```
 Cliente .......... http://localhost:3000  (porta 3000)
 Autorizador ...... http://localhost:3002  (porta 3002)
 client_id ........ lab-client
 redirect_uri ..... http://localhost:3000/callback
 escopos .......... openid profile:read / openid profile:read admin:audit (admin)
 VULN_MODE ........ false
```

Abra <http://localhost:3000> e use os botões **Entrar como user** ou **Entrar como admin**.

Para rodar os dois modos ao mesmo tempo (útil para comparar):

```bash
VULN_MODE=true CLIENT_PORT=3010 AS_PORT=3012 bun run src/index.ts
```

Nesse caso o modo seguro continua em 3000/3002 e o vulnerável em 3010/3012.

### Variáveis de ambiente

Todas opcionais (veja `.env.example`):

| Variável | Padrão | Descrição |
| --- | --- | --- |
| `CLIENT_PORT` | 3000 | Porta do cliente |
| `AS_PORT` | 3002 | Porta do Authorization Server |
| `VULN_MODE` | false | `true` liga as três falhas |
| `SIGNING_SECRET` | aleatório por processo | Segredo do HMAC dos tokens |
| `TOKEN_TTL` | 900 | Validade do access token (segundos) |

## 3. Usuários de teste

A autenticação no AS é **simulada**: o parâmetro `login_hint` escolhe o usuário. Isso é
intencional, porque o foco é o fluxo OAuth2, não o formulário de senha.

| Usuário | Papel | sub | Escopos no modo seguro |
| --- | --- | --- | --- |
| Ana Usuária | `user` | `u-1001` | `openid profile:read` |
| Bruno Admin | `admin` | `u-2001` | `openid profile:read admin:audit` |

## 4. Arquitetura

```
src/config.ts       configuração e seleção de escopos por fluxo
src/cryptoUtils.ts  PKCE (Bun.CryptoHasher), HMAC (Web Crypto), tokens, cookies, helpers HTTP
src/idp.ts          Authorization Server: /authorize, /token, /userinfo
src/rbac.ts         validação do token, escopos e papéis
src/client.ts       cliente OAuth2: /login, /callback, /api/*, /attacker-sink
src/ui.ts           HTML do laboratório
src/index.ts        sobe os dois servidores
```

Fluxo implementado:

1. `GET /login?user=user|admin` no cliente. Gera `code_verifier` (32 bytes aleatórios),
   `code_challenge = base64url(SHA-256(verifier))` e, no modo seguro, um `state` aleatório
   guardado em cookie `HttpOnly`.
2. Redireciona para `GET /authorize` no AS com `response_type=code`, `client_id`,
   `redirect_uri`, `scope`, `code_challenge`, `code_challenge_method=S256`, `state` e
   `login_hint`.
3. O AS valida os parâmetros, cria um `code` de uso único (60 s) e redireciona para o
   `redirect_uri` com `code` e `state`.
4. `GET /callback` no cliente valida o `state` (modo seguro), troca o `code` por token em
   `POST /token` com o `code_verifier` e cria a sessão em cookie `HttpOnly`.
5. Os endpoints protegidos validam o access token (assinatura HS256, `iss`, `aud`, `exp`) e
   aplicam o RBAC.

### Endpoints

| Método | Caminho | Serviço | Descrição |
| --- | --- | --- | --- |
| GET | `/` | cliente | Interface do laboratório |
| GET | `/login?user=` | cliente | Inicia o fluxo (PKCE + state) |
| GET | `/callback` | cliente | Recebe o code e troca por token |
| GET | `/logout` | cliente | Encerra a sessão |
| GET | `/api/profile` | cliente | Requer `profile:read` |
| GET | `/api/admin/audit` | cliente | Requer `admin:audit` **e** papel `admin` |
| GET | `/attacker-sink` | cliente | Simula o servidor do atacante; registra o code |
| GET | `/attacker-codes` | cliente | Lista em JSON os codes capturados (apoio aos scripts) |
| GET | `/api/whoami` | cliente | Sessão atual em JSON (apoio aos scripts) |
| GET | `/authorize` | AS | Autorização (valida client, redirect_uri, PKCE, state, escopos) |
| POST | `/token` | AS | Troca o code por access/id token (valida PKCE e redirect_uri) |
| GET | `/userinfo` | AS | Dados do usuário a partir do Bearer token |

## 5. As três falhas e as correções

### Falha 1: `redirect_uri` permissivo

**Vulnerável:** o AS aceita qualquer `redirect_uri` e envia o `code` para ele.
**Corrigido:** comparação exata (`===`) com o valor registrado; caso contrário responde 400.

Exploração com o script (modo vulnerável em 3010/3012):

```bash
./scripts/ataque-redirect-uri.sh http://localhost:3010 http://localhost:3012 admin
```

O script gera o próprio par PKCE, chama `/authorize` com
`redirect_uri=http://localhost:3010/attacker-sink`, mostra o `Location` com o `code`, troca o
código por token e chama `/userinfo`, obtendo a identidade do admin.

O mesmo ataque pelo Burp (passo a passo da seção 6) mostra a resposta `302` com
`Location: http://localhost:3010/attacker-sink?code=...`.

### Falha 2: `state` ausente ou não validado

**Vulnerável:** o cliente não gera nem valida o `state`; o `/callback` processa qualquer
`code`.
**Corrigido:** o `state` é aleatório, fica em cookie `HttpOnly`, é comparado em tempo
constante e invalidado depois do uso (uso único).

```bash
./scripts/ataque-state.sh http://localhost:3010 http://localhost:3012 user   # HTTP 302, login ok
./scripts/ataque-state.sh http://localhost:3000 http://localhost:3002 user   # HTTP 400, State inválido
```

### Falha 3: escopos excessivos

**Vulnerável:** todo login pede `openid profile:read admin:audit`, inclusive o do usuário
comum. O token da Ana carrega `admin:audit`.
**Corrigido:** o fluxo comum pede `openid profile:read`; `admin:audit` só é pedido no login
administrativo, que é o único que usa o endpoint de auditoria.

Impacto e defesa em profundidade: o `/api/admin/audit` continua exigindo o papel `admin`,
então a Ana recebe 403 mesmo com o escopo no token (veja a figura `fig_403`). Se outro
serviço confiasse só no escopo, o excesso seria explorado. A correção remove o escopo
desnecessário do token, reduzindo a superfície.

Token da Ana no modo vulnerável:

```json
{
  "iss": "http://localhost:3012",
  "sub": "u-1001",
  "aud": "lab-client",
  "role": "user",
  "scope": "openid profile:read admin:audit"
}
```

## 6. Exploração com Burp Suite

Pré-requisitos: Burp aberto, um listener de proxy em `127.0.0.1:8085` e o navegador apontando
para esse proxy. Como o laboratório é HTTP, não é preciso instalar o certificado do Burp.

1. Suba o modo vulnerável em 3010/3012 e abra `http://localhost:3010`.
2. No Burp, ligue **Proxy > Intercept is ON**.
3. Clique em **Entrar como user**. A requisição `GET /login` é interceptada; clique em
   **Forward** para liberar o redirecionamento.
4. A próxima requisição é `GET http://localhost:3012/authorize?...` no **Proxy > Intercept**.
   Ela contém `redirect_uri=http%3A%2F%2Flocalhost%3A3010%2Fcallback`.
5. Clique com o botão direito e escolha **Send to Repeater**.
6. No **Repeater**, troque `callback` por `attacker-sink` no `redirect_uri` e clique em
   **Send**. A resposta é `302 Found` com
   `Location: http://localhost:3010/attacker-sink?code=...`.
7. Abra essa URL no navegador. O `/attacker-sink` registra o código, que aparece na página e
   na interface do laboratório. O mesmo código pode ser trocado por token com o
   `code_verifier` de quem iniciou o fluxo (é o que o script da falha 1 faz).
8. Repita com `VULN_MODE=false`: o passo 4 já devolve `400 redirect_uri não registrada`.

Para a falha 2, no modo vulnerável intercepte o `GET /callback?code=...&state=...` e remova
o `state`: o login continua (302). No modo seguro a resposta é `400 State inválido`.

## 7. Captura com Wireshark (opcional)

O tráfego é local e em HTTP puro, então a captura mostra o `code` e os tokens em claro, o
que é justamente o risco quando não há TLS.

```bash
# captura do loopback, salvando em pcap
sudo tshark -i lo -f "tcp port 3000 or tcp port 3002" -w oauth2-lab.pcap

# leitura, só com as linhas HTTP
tshark -r oauth2-lab.pcap -Y http -T fields -e http.request.full_uri -e http.request.line
```

No Wireshark gráfico, use o filtro `http` e siga o stream TCP do `POST /token` (Analyze >
Follow > TCP Stream). Filtros úteis: `http.request.method == "GET" && http.host contains "3012"`.

## 8. Teste em ambiente real: Dex (OIDC de produção)

Para cumprir o item de "testar um ambiente real", subimos o **Dex**, um provedor OIDC de
código aberto usado em produção (Kubernetes), rodando localmente e com contas do próprio
grupo. O objetivo não é atacar o Dex, e sim verificar como uma implementação real se comporta
nos mesmos cenários.

```bash
docker run -d --name dex-lab -p 5556:5556 -v $PWD/dex:/etc/dex \
  ghcr.io/dexidp/dex:v2.41.1 dex serve /etc/dex/config.yaml
```

O teste aplicado:

```bash
# redirect_uri registrada: abre o login
curl -s -o /dev/null -w '%{http_code}\n' \
  "http://localhost:5556/dex/auth?client_id=lab-client&response_type=code&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback&scope=openid&state=abc&code_challenge=...&code_challenge_method=S256"

# redirect_uri não registrada: recusada
curl -sL "http://localhost:5556/dex/auth?client_id=lab-client&response_type=code&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fattacker-sink&scope=openid&state=abc&code_challenge=...&code_challenge_method=S256"
# => Bad Request: Unregistered redirect_uri ("http://localhost:3000/attacker-sink").
```

Resultados observados: o Dex recusa `redirect_uri` não registrada, recusa `client_id`
desconhecido e devolve erro ao cliente para escopo inválido. Ele **não** exige `state` (o
parâmetro é opcional na RFC 6749; a exigência é responsabilidade do cliente) e não força
PKCE para o cliente público configurado. Ou seja: a validação de `redirect_uri` é do
servidor, enquanto `state` e PKCE dependem do cliente. É exatamente o que as correções do
laboratório implementam.

Configuração usada (`dex/config.yaml`, resumida): `issuer http://localhost:5556/dex`,
cliente público `lab-client` com a única `redirectURIs: [http://localhost:3000/callback]`,
`enablePasswordDB: true` com dois usuários de teste.

## 9. Ética e escopo em ambiente real

O laboratório é local e usa dados fictícios. Qualquer teste em serviço de terceiros exige
autorização. O modelo abaixo resume o que foi adotado e pode ser reaproveitado:

- **Alvo:** apenas instâncias próprias (laboratório e Dex local) ou serviço com programa de
  recompensas cujo escopo permita o teste.
- **Contas:** somente contas criadas pelo grupo, nunca contas de terceiros.
- **Dados:** nenhum dado real de usuário; os códigos e tokens do exercício são fictícios.
- **Ações proibidas:** negação de serviço, alteração de dados, acesso a dados de outros
  usuários, engenharia social.
- **Divulgação:** qualquer achado real deve seguir o processo do programa (relato privado,
  prazo de correção), nunca publicação imediata.

## 10. Reprodutibilidade

A ideia é que outra pessoa consiga refazer os passos e obter os mesmos resultados:

| Elemento | Como reproduzir |
| --- | --- |
| Código | `git clone <repo>` e `bun run src/index.ts` (sem instalar nada) |
| Modo seguro | `bun run src/index.ts` (VULN_MODE=false) |
| Modo vulnerável | `VULN_MODE=true bun run src/index.ts` |
| Verificação automatizada | `./scripts/verificar.sh http://localhost:3000 http://localhost:3002` |
| Falha 1 | `./scripts/ataque-redirect-uri.sh http://localhost:3010 http://localhost:3012 admin` |
| Falha 2 | `./scripts/ataque-state.sh http://localhost:3010 http://localhost:3012 user` |
| Falha 3 | abrir `/` no modo vulnerável e ver o token da Ana com `admin:audit` |
| Ambiente real | Docker com Dex (seção 8) |

Os scripts imprimem `OK`/`FALHA` e códigos HTTP, então o resultado é verificável sem
interpretação manual.

## 11. Limitações conhecidas

- A autenticação do AS é simulada (`login_hint`), sem senha.
- Estado em memória: reiniciar o processo perde códigos e sessões.
- HMAC HS256 com segredo compartilhado entre AS e cliente, no mesmo processo. Em produção
  usaríamos RS256/ES256 com chaves assimétricas e `jwks_uri`.
- Sem TLS. O laboratório serve para mostrar o fluxo; em produção o TLS é obrigatório.
- O `/attacker-sink` e o `/attacker-codes` são deliberadamente inseguros e só existem para a
  demonstração.

## 12. Estrutura do repositório

```
src/            código da aplicação
scripts/        ataque e verificação em shell
dex/            configuração do Dex usada no teste de ambiente real
figuras/        capturas usadas no relatório e nos slides
relatorio/      relatório em LaTeX (modelo SBC/DCC075) e PDF
slides/         slides em Beamer e PDF
docs/           documentação complementar (ética, evidências)
```
