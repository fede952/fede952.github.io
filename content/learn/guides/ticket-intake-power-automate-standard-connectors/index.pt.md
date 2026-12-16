---
title: "Abertura de tickets no Teams sem licença Premium"
date: 2026-12-16
slug: ticket-intake-power-automate-standard-connectors
description: "Como substituí cinco minutos de trabalho manual por ticket por um fluxo do Power Automate só com conectores padrão: chat do Teams, Excel e seis idiomas."
tags: ["Power Automate", "Microsoft Teams", "Automation", "Service Desk"]
categories: ["Guides", "Automation"]
author: "Federico Sella"
draft: false
---

## Contexto

Trabalho como L2 numa fila de suporte de segurança. Os tickets chegam de dois sistemas de ticketing diferentes e cobrem dois serviços. Para cada um, abrimos um chat de grupo no Teams com o usuário afetado e adicionamos uma linha a um registro Excel compartilhado, que a equipe usa para acompanhar status e histórico.

Nada disso é difícil. É só repetitivo, e o trabalho manual repetitivo é onde os erros nascem.

## Problema

Antes da automação, abrir um ticket significava cerca de cinco minutos de trabalho de "cola" entre ferramentas:

- copiar o número do ticket para o registro, na planilha certa para o serviço, e digitar o status à mão
- criar um chat de grupo e adicionar os membros um por um
- renomear o chat com o número do ticket
- escrever a primeira mensagem, no idioma do usuário, adaptada ao que precisávamos dele

Três coisas davam errado com frequência: chats duplicados quando um ticket era reaberto, nomes e status inconsistentes no registro, e tickets que nunca chegavam ao registro.

A solução óbvia, chamar o Microsoft Graph diretamente ou criar um conector personalizado, não estava ao meu alcance. Eu não tinha licença do Power Automate Premium, e usuários com um plano do Microsoft 365 só têm acesso aos conectores padrão ([FAQ de licenciamento da Microsoft](https://learn.microsoft.com/power-platform/admin/power-automate-licensing/faqs)). Por isso, todo o fluxo tinha de caber no que o nível padrão oferece.

## Abordagem

Construí o fluxo de abertura com apenas dois conectores padrão: **Microsoft Teams** e **Excel Online (Business)**, ambos classificados como Standard na [referência de conectores](https://learn.microsoft.com/connectors/connector-reference/connector-reference-standard-connectors) da Microsoft.

O analista o executa a partir de um formulário manual curto. São quatro campos obrigatórios: número do ticket, e-mail do usuário, origem e serviço. Campos opcionais acrescentam um texto extra, o idioma da mensagem e um cenário.

O fluxo, passo a passo:

1. **Formulário manual**: número do ticket, e-mail(s) do usuário, origem, serviço.
2. **Verificação do registro**: se o ticket já existe, é marcado como reaberto e nenhum chat novo é criado.
3. **Chat de grupo**: criado, nomeado com o número do ticket, membros adicionados.
4. **Primeira mensagem**: escolhida numa tabela idioma × cenário e publicada com uma menção ao usuário principal.
5. **Seção**: o chat é arquivado na seção do Teams da sua fila.
6. **Linha do registro**: escrita com o status e um link para o chat.

A lógica, em pseudocódigo genérico:

```text
on manual trigger(ticket, emails, source, service, language?, scenario?):
    row = register.find(ticket)
    if row exists:
        mark row as reopened
        stop                       # no duplicate chat
    chat = teams.create_group_chat(members = emails + team)
    chat.rename(ticket)
    text = messages[language or "EN"][scenario or "generic"]
    chat.post(text, mention = emails[0])    # convention: main user first
    file chat into section(source, service)
    register.add_row(source, ticket, status_for(source), chat link)
```

Algumas escolhas de design que fizeram diferença:

- **Mensagens por cenário, não um modelo único.** Nem todo ticket precisa de uma sessão remota. Às vezes enviamos ao usuário um procedimento para executar, às vezes só precisamos de mais detalhes. O fluxo escolhe um dos três pedidos localizados, ou uma mensagem genérica quando não há cenário definido. Seis idiomas, uma única tabela de textos.
- **O primeiro endereço é o usuário principal.** O campo de e-mail aceita vários endereços; todos viram membros, mas só o primeiro é mencionado. Uma convenção custa menos que um parser.
- **O registro é a fonte da verdade.** Consultá-lo primeiro é o que elimina os chats duplicados nos tickets reabertos.
- **Conheça os limites do conector.** A ação "Create a chat" do Teams suporta no máximo 20 usuários por chat e não suporta usuários convidados ([referência do conector do Teams](https://learn.microsoft.com/connectors/teams/)). Suficiente para um chat de suporte; vale saber antes de projetar em cima disso.

Resultado: um formulário no lugar de cinco minutos de copiar e colar, nomes e status consistentes, e tickets reabertos reconhecidos em vez de duplicados. A abertura e o fechamento do ticket nas plataformas de ticketing continuam manuais, assim como a análise técnica.

## Lições

1. **Mapeie a cola antes de comprar uma licença.** A maior parte do tempo manual estava entre as ferramentas, não dentro delas. Os conectores padrão alcançavam tudo.
2. **Restrições encolhem o design.** Só conectores padrão significou nenhum registro de aplicativo, nenhum gerenciamento de tokens, nenhum segredo para rotacionar.
3. **Escolha uma fonte da verdade e consulte-a primeiro.** Num fluxo low-code, idempotência é só "olhe antes de criar".
4. **Pense cedo em quem é o dono.** Um fluxo que roda na conta de uma única pessoa é um ponto único de falha. A propriedade compartilhada é o próximo passo.

## Fontes

- FAQ de licenciamento do Power Automate: https://learn.microsoft.com/power-platform/admin/power-automate-licensing/faqs
- Lista de conectores do nível Standard: https://learn.microsoft.com/connectors/connector-reference/connector-reference-standard-connectors
- Referência do conector do Microsoft Teams: https://learn.microsoft.com/connectors/teams/
- Enviar uma mensagem no Teams com o Power Automate: https://learn.microsoft.com/power-automate/teams/send-a-message-in-teams
