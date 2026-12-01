# Registro de experimentos e evidências

Comandos executados e resultados observados em 30/11/2026, máquina local.
O modo seguro rodou em 3000/3002 e o vulnerável em 3010/3012.

## E1. Fluxo normal e RBAC (modo seguro)

```bash
curl -c jar -b jar -L "http://localhost:3000/login?user=admin" -o /dev/null -w '%{http_code}\n'
# 200 (termina em /?login=ok)
curl -b jar -o /dev/null -w '%{http_code}\n' http://localhost:3000/api/profile
# 200
curl -b jar -o /dev/null -w '%{http_code}\n' http://localhost:3000/api/admin/audit
# 200 (admin com escopo admin:audit)
```

Usuária comum:

```bash
curl -c jarU -b jarU -L "http://localhost:3000/login?user=user" -o /dev/null -w '%{http_code}\n'
# 200
curl -b jarU -o /dev/null -w '%{http_code}\n' http://localhost:3000/api/profile
# 200
curl -b jarU -o /dev/null -w '%{http_code}\n' http://localhost:3000/api/admin/audit
# 403 {"error":"insufficient_role","error_description":"O papel \"user\" nao atende ..."}
```

## E2. redirect_uri não registrada (modo seguro)

```bash
curl -o /dev/null -w '%{http_code}\n' \
 "http://localhost:3002/authorize?response_type=code&client_id=lab-client&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fattacker-sink&scope=openid&state=x&code_challenge=abc&code_challenge_method=S256&login_hint=user"
# 400  (página "redirect_uri não registrada")
```

## E3. state ausente (modo seguro vs vulnerável)

Fluxo capturado com curl (sem seguir o redirect final), removendo o `state`:

| Modo | Requisição | Resultado |
| --- | --- | --- |
| seguro (3000) | `GET /callback?code=...` | `400 State inválido` |
| vulnerável (3010) | `GET /callback?code=...` | `302 /?login=ok` |

`./scripts/ataque-state.sh http://localhost:3010 http://localhost:3012 user` imprime
`HTTP 302` e `login concluído sem state (vulnerável)`.

## E4. redirect_uri permissivo (modo vulnerável)

```bash
./scripts/ataque-redirect-uri.sh http://localhost:3010 http://localhost:3012 admin
```

Resultado:

```
[2] O Authorization Server respondeu com redirect para:
    http://localhost:3010/attacker-sink?code=V1U8JC3KGIVYzTtmKgiSHfDmkDbW3Ro
[4] Troca do código por token (feita pelo atacante): access_token emitido
[5] /userinfo com o token roubado: {"sub":"u-2001","name":"Bruno Admin","role":"admin"}
```

O mesmo pelo Burp Repeater: `302 Found` com
`Location: http://localhost:3010/attacker-sink?code=QM4OPtDbZetOy-nRLY4lMC54-tID5d4p`.

## E5. Escopos excessivos (modo vulnerável)

Token da usuária comum (Ana, papel `user`) conforme exibido na interface:

```json
{"iss":"http://localhost:3012","sub":"u-1001","aud":"lab-client",
 "role":"user","scope":"openid profile:read admin:audit"}
```

`GET /api/admin/audit` com esse token: `403 insufficient_role`. O escopo excessivo está no
token; a barreira que impede o acesso é o RBAC por papel.

No modo seguro, o token da Ana tem `scope: "openid profile:read"`.

## E6. Dex (ambiente real, OIDC de produção)

```bash
docker run -d --name dex-lab -p 5556:5556 -v $PWD/dex:/etc/dex \
  ghcr.io/dexidp/dex:v2.41.1 dex serve /etc/dex/config.yaml
```

| Teste | Resultado |
| --- | --- |
| `redirect_uri` registrada | 302 para a tela de login do Dex |
| `redirect_uri` não registrada | `Bad Request: Unregistered redirect_uri` |
| `client_id` inexistente | `Not Found: Invalid client_id` |
| sem `state` | aceito (o parâmetro é opcional na RFC 6749) |
| sem PKCE (cliente público) | aceito pelo Dex; a exigência fica no cliente |

Conclusão: a validação de `redirect_uri` é feita pelo servidor; `state` e PKCE dependem do
cliente, que é o que o laboratório explora e corrige.

## E7. Verificação automatizada

```bash
./scripts/verificar.sh http://localhost:3000 http://localhost:3002
# 1) login OK (200)
# 2) profile OK (200)
# 3) audit negado para user (403) OK
# 4) redirect_uri estranha recusada (400) OK
```
