# Ética, escopo e autorização para teste em ambiente real

Este documento registra a postura adotada no trabalho. O laboratório roda em máquina local,
com dados fictícios, e não toca em serviços de terceiros. As regras abaixo valem para
qualquer validação fora do laboratório.

## 1. Alvo

- Instância própria do laboratório (`localhost:3000/3002`) e instância local do Dex
  (`localhost:5556`), executadas pelo próprio grupo.
- Se for testar um serviço de terceiros, apenas se houver autorização explícita do
  responsável ou se o programa de recompensas (bug bounty) listar o escopo e permitir o
  teste. Fora dessas condições, não testar.
- Não usar alvos que processem dados de terceiros para "demonstrar" o ataque.

## 2. Contas e dados

- Apenas contas criadas pelo grupo, com e-mail e dados fictícios.
- Nenhuma tentativa de acessar, ler ou alterar dados de outros usuários.
- Nenhum dado real coletado é armazenado no repositório ou nos slides. IPs e URLs reais de
  alvos ficam de fora da apresentação (ver item 8 do enunciado).

## 3. Ações permitidas no laboratório

- Interceptar e alterar requisições do próprio fluxo (Burp).
- Reproduzir o `code` para um `redirect_uri` controlado (`/attacker-sink`).
- Repetir o callback sem `state`.
- Inspecionar tokens e chamar endpoints protegidos com o próprio token.

## 4. Ações proibidas

- Negação de serviço, flood, brute force ou qualquer teste de carga.
- Alteração de dados, upload de arquivos ou execução de comandos no servidor do alvo.
- Engenharia social, phishing ou contato com usuários do serviço.
- Divulgação pública de vulnerabilidade ainda não corrigida.

## 5. Divulgação responsável

Se um achado real aparecer:

1. Interromper os testes e registrar data, hora e evidências mínimas.
2. Relatar em canal privado do programa (formulário ou e-mail de segurança).
3. Dar prazo razoável para correção antes de qualquer publicação.
4. Não incluir dados de terceiros no relato.

## 6. Declaração de escopo (modelo para o relatório)

> Os testes foram realizados exclusivamente em ambiente controlado pelo grupo (laboratório
> local e instância local do Dex), com contas fictícias. Nenhum serviço de terceiros foi
> testado. Caso um serviço real venha a ser avaliado, será feito apenas dentro do escopo
> autorizado pelo programa de recompensas ou por autorização escrita do responsável.
