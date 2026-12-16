---
title: "Apertura ticket su Teams senza licenza Premium"
date: 2026-12-16
slug: ticket-intake-power-automate-standard-connectors
description: "Come ho sostituito cinque minuti di lavoro manuale per ticket con un flow Power Automate solo a connettori standard: chat Teams, registro Excel, sei lingue."
tags: ["Power Automate", "Microsoft Teams", "Automation", "Service Desk"]
categories: ["Guides", "Automation"]
author: "Federico Sella"
draft: false
---

## Contesto

Lavoro come L2 su una coda di supporto di sicurezza. I ticket arrivano da due sistemi di ticketing diversi e riguardano due servizi. Per ognuno apriamo una chat di gruppo su Teams con l'utente coinvolto e aggiungiamo una riga a un registro Excel condiviso, che il team usa per seguire stato e storico.

Niente di tutto questo è difficile. È solo ripetitivo, e il lavoro manuale ripetitivo è quello dove nascono gli errori.

## Problema

Prima dell'automazione, aprire un ticket voleva dire circa cinque minuti di lavoro "di collante":

- copiare il numero del ticket nel registro, nel foglio giusto per il servizio, e scrivere lo stato a mano
- creare una chat di gruppo e aggiungere i membri uno per uno
- rinominare la chat con il numero del ticket
- scrivere il primo messaggio, nella lingua dell'utente, adattato a quello che ci serviva da lui

Tre cose andavano storte con regolarità: chat duplicate quando un ticket veniva riaperto, nomi e stati incoerenti nel registro, e ticket che nel registro non finivano proprio.

La soluzione ovvia, cioè chiamare direttamente Microsoft Graph o costruire un connettore personalizzato, per me non era disponibile. Non avevo una licenza Power Automate Premium, e chi ha un piano Microsoft 365 può usare solo i connettori standard ([FAQ sulle licenze Microsoft](https://learn.microsoft.com/power-platform/admin/power-automate-licensing/faqs)). Quindi tutto il flow doveva stare dentro quello che offre il livello standard.

## Approccio

Ho costruito il flow di apertura con due soli connettori standard: **Microsoft Teams** ed **Excel Online (Business)**, entrambi classificati come Standard nella [documentazione dei connettori](https://learn.microsoft.com/connectors/connector-reference/connector-reference-standard-connectors) di Microsoft.

L'analista lo avvia da un breve form manuale. I campi obbligatori sono quattro: numero del ticket, email dell'utente, origine e servizio. I campi facoltativi aggiungono un testo extra, la lingua del messaggio e uno scenario.

Il flow, passo per passo:

1. **Form manuale**: numero del ticket, email dell'utente (o più email), origine, servizio.
2. **Controllo sul registro**: se il ticket esiste già, viene segnato come riaperto e non si crea nessuna nuova chat.
3. **Chat di gruppo**: creata, rinominata con il numero del ticket, membri aggiunti.
4. **Primo messaggio**: scelto da una tabella lingua × scenario e pubblicato menzionando l'utente principale.
5. **Sezione**: la chat viene archiviata nella sezione Teams della sua coda.
6. **Riga nel registro**: scritta con lo stato e il link alla chat.

La logica, in pseudocodice generico:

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

Alcune scelte di design che hanno fatto la differenza:

- **Messaggi per scenario, non un unico modello.** Non tutti i ticket richiedono una sessione remota. A volte mandiamo all'utente una procedura da eseguire, a volte ci servono solo più dettagli. Il flow sceglie una delle tre richieste localizzate, oppure un messaggio generico se lo scenario non è impostato. Sei lingue, una sola tabella di testi.
- **Il primo indirizzo è l'utente principale.** Il campo email accetta più indirizzi: diventano tutti membri, ma viene menzionato solo il primo. Una convenzione costa meno di un parser.
- **Il registro è la fonte di verità.** Controllarlo per primo è ciò che elimina le chat duplicate sui ticket riaperti.
- **Conosci i limiti del connettore.** L'azione "Create a chat" di Teams gestisce al massimo 20 utenti per chat e non supporta gli utenti guest ([documentazione del connettore Teams](https://learn.microsoft.com/connectors/teams/)). Per una chat di supporto va benissimo; meglio saperlo prima di progettarci sopra.

Risultato: un form al posto di cinque minuti di copia-incolla, nomi e stati coerenti, e ticket riaperti riconosciuti invece che duplicati. L'apertura e la chiusura del ticket sulle piattaforme di ticketing restano manuali, e così l'analisi tecnica.

## Lezioni

1. **Mappa il collante prima di comprare una licenza.** La maggior parte del tempo manuale stava tra uno strumento e l'altro, non dentro gli strumenti. I connettori standard arrivavano ovunque serviva.
2. **I vincoli rimpiccioliscono il design.** Solo connettori standard ha voluto dire niente registrazione di app, niente gestione di token, nessun segreto da ruotare.
3. **Scegli una fonte di verità e controllala per prima.** In un flow low-code, l'idempotenza si riduce a "guarda prima di creare".
4. **Pensa presto a chi ne è proprietario.** Un flow che gira sull'account di una sola persona è un single point of failure. La proprietà condivisa è il prossimo passo.

## Fonti

- FAQ sulle licenze Power Automate: https://learn.microsoft.com/power-platform/admin/power-automate-licensing/faqs
- Elenco dei connettori di livello Standard: https://learn.microsoft.com/connectors/connector-reference/connector-reference-standard-connectors
- Documentazione del connettore Microsoft Teams: https://learn.microsoft.com/connectors/teams/
- Inviare un messaggio in Teams con Power Automate: https://learn.microsoft.com/power-automate/teams/send-a-message-in-teams
