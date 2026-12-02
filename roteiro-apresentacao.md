# Roteiro de apresentação (10 minutos)

## Antes de começar (5 minutos antes)

```bash
cd trabalho-final-oauth2
docker compose up -d --build
curl -s -o /dev/null -w '%{http_code}\n' http://localhost:3010/   # deve responder 200
```

- Abrir duas abas no navegador: <http://localhost:3010> (vulnerável) e <http://localhost:3000> (seguro).
- Deixar um terminal na pasta do projeto, fonte grande (Ctrl + Shift + +), tela limpa.
- Fechar notificações e qualquer outra janela.

## Ordem e tempo

| tempo | slide | o que fazer |
| --- | --- | --- |
| 0:00 | 1 - capa | dizer nome dos dois integrantes e o tema em uma frase |
| 0:40 | 2 - problema | as três falhas aparecem em tutorial e código de exemplo |
| 1:30 | 3 - objetivo | laboratório com as falhas ligáveis e teste no Dex |
| 2:10 | 4 - fundamentos | PKCE, state e RBAC; fechar com "redirect é do servidor, state e PKCE são do cliente" |
| 3:00 | 5 - arquitetura | dois servidores em um processo, Bun puro, seis módulos |
| 3:40 | 6 - metodologia | modo seguro e vulnerável ao mesmo tempo, Burp, scripts e Dex |
| 4:20 | 7 - falha 1 | apontar o 302 do Repeater para o sink e o código na URL |
| 5:00 | 8 - falha 2 | callback sem state aceito; no modo seguro, 400 |
| 5:40 | 9 - falha 3 | token da Ana com admin:audit e o 403 do RBAC |
| 6:20 | 10 - VRT | P4, P3 e P1-P2; dizer que o caso do trabalho é P3 |
| 6:50 | 11 - Dex | provedor real recusa redirect_uri, mas aceita sem state e sem PKCE |
| 7:20 | DEMO | comandos abaixo (70 segundos) |
| 8:30 | 12 - conclusão | correções pequenas, risco alto; provedor correto não salva cliente errado |
| 9:20 | 13 - referências | agradecer e abrir para perguntas |

Se estiver atrasado, corte o slide 10 (VRT) ou reduza a demo para o primeiro comando. Não corte os
slides 7, 8 e 9.

## Demo (slide 12 para trás, 70 segundos)

No terminal, com o laboratório no ar:

```bash
./scripts/verificar.sh http://localhost:3000 http://localhost:3002
```

Falar: "no modo seguro, os quatro testes passam: login, profile, auditoria negada para o usuário e
redirect_uri estranha recusada com 400".

```bash
./scripts/ataque-redirect-uri.sh http://localhost:3010 http://localhost:3012 admin
```

Falar enquanto roda: "o autorizador aceita o redirect_uri do atacante, o código vai para o sink, o
atacante troca por token e recebe a identidade do admin".

No navegador, aba do modo vulnerável, abrir <http://localhost:3010/attacker-sink>:

Falar: "aqui está o código que nunca deveria ter saído do cliente".

Se sobrar tempo:

```bash
./scripts/ataque-state.sh http://localhost:3010 http://localhost:3012 user
```

Falar: "callback sem state aceito no modo vulnerável; no modo seguro o mesmo teste recebe 400".

### Se a demo falhar

Não tente consertar ao vivo. Diga "o ambiente está no ar nas capturas" e siga para o slide 12,
usando os prints 7 a 9, que mostram as mesmas três evidências.

## Falas de uma linha por slide

- **2**: "as três falhas cabem em uma linha de configuração e aparecem em muito tutorial".
- **4**: "o servidor compara o redirect_uri; o state e o PKCE dependem de quem implementa o cliente".
- **5**: "dois servidores, sem framework, sem dependência externa".
- **6**: "os dois modos rodam juntos, então a comparação é feita com o mesmo teste".
- **7**: "o código saiu para o domínio do atacante com uma troca de parâmetro".
- **8**: "sem state, o cliente aceita um callback que não é dele".
- **9**: "o token leva uma permissão que a usuária não deveria ter; o RBAC segura, mas nem todo
  serviço confere papel".
- **10**: "open redirect sozinho é P4; com vazamento de código vira P3; com tomada de conta, P1-P2".
- **11**: "o Dex mostra que provedor bom não compensa cliente sem state e sem PKCE".
- **12**: "três correções pequenas e baratas; o custo de não fazer é alto".

## Checklist final

- [ ] containers no ar e as duas abas abertas
- [ ] terminal na pasta certa, fonte grande, tela limpa
- [ ] slides em tela cheia, começar pelo 1
- [ ] cronômetro no celular
- [ ] não mostrar tokens reais de terceiros (os do laboratório são fictícios)

## Perguntas prováveis (e resposta curta)

1. **OAuth2 é autenticação ou autorização?** Autorização. Quem autentica é o OpenID Connect, que
   acrescenta o `id_token` com a identidade.
2. **Para que serve o PKCE?** Para um código interceptado não virar token sem o `code_verifier`,
   que fica só no cliente. É proteção para cliente público, que não tem segredo.
3. **Para que serve o state?** Para amarrar a resposta ao navegador que iniciou o fluxo. Sem ele,
   alguém pode entregar um código de outra conta e fazer login CSRF.
4. **Por que validar o redirect_uri por igualdade?** Porque se o servidor aceita qualquer URI, o
   código vai para o domínio do atacante. Comparação exata resolve.
5. **Por que escopos mínimos?** Se o token carrega permissão que a operação não usa, um vazamento
   entrega mais poder do que deveria.
6. **Se o admin tem o escopo, por que o usuário comum recebe 403?** Porque o endpoint exige escopo
   e papel. O RBAC confere o papel; o escopo sozinho não libera.
7. **Como o token é protegido?** Assinado com HMAC-SHA256; o cliente valida assinatura, emissor,
   audiência e validade em cada requisição.
8. **Por que HS256 e não RS256?** Por simplicidade no laboratório, com tudo no mesmo processo. Em
   produção o certo é chave assimétrica com `jwks_uri`, para o cliente validar sem conhecer o segredo.
9. **O que é o VULN_MODE?** Uma variável que liga e desliga as três falhas, para comparar o mesmo
   teste nos dois modos sem trocar o código.
10. **O que o Dex acrescentou?** Um provedor real recusa redirect_uri não registrada, mas aceita
    authorization sem state e sem PKCE. Isso mostra que `state` e PKCE são responsabilidade do cliente.
11. **Por que a autenticação é simulada?** O foco é o fluxo OAuth2, não o formulário de senha. O
    `login_hint` escolhe o usuário de teste.
12. **Como reproduzir?** `bun run src/index.ts`, `docker compose up` ou `make linux`; os scripts de
    verificação e ataque imprimem OK/FALHA.
13. **Quais as limitações?** Autenticação simulada, estado em memória, HS256 e HTTP sem TLS. São
    escolhas de laboratório, não de produção.
14. **O que é P3 no VRT?** Open redirect encadeado com impacto, como vazamento de código em fluxo
    OAuth. Open redirect sozinho é P4; com tomada de conta vira P1-P2.
