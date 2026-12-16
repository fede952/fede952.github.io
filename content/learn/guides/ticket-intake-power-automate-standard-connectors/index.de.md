---
title: "Ticket-Eröffnung in Teams ohne Premium-Lizenz"
date: 2026-12-16
slug: ticket-intake-power-automate-standard-connectors
description: "Wie ich fünf Minuten Handarbeit pro Ticket durch einen Power-Automate-Flow mit Standard-Connectors ersetzt habe: Teams-Chat, Excel-Register, sechs Sprachen."
tags: ["Power Automate", "Microsoft Teams", "Automation", "Service Desk"]
categories: ["Guides", "Automation"]
author: "Federico Sella"
draft: false
---

## Kontext

Ich arbeite im L2 einer Security-Support-Queue. Tickets kommen aus zwei verschiedenen Ticketsystemen und betreffen zwei Services. Für jedes Ticket eröffnen wir einen Teams-Gruppenchat mit dem betroffenen Benutzer und tragen eine Zeile in ein gemeinsames Excel-Register ein, mit dem das Team Status und Verlauf verfolgt.

Nichts davon ist schwierig. Es ist nur repetitiv, und repetitive Handarbeit ist genau dort, wo Fehler entstehen.

## Problem

Vor der Automatisierung bedeutete das Eröffnen eines Tickets etwa fünf Minuten Verbindungsarbeit zwischen den Tools:

- die Ticketnummer ins Register kopieren, in das richtige Blatt für den Service, und den Status von Hand eintragen
- einen Gruppenchat erstellen und die Mitglieder einzeln hinzufügen
- den Chat nach der Ticketnummer umbenennen
- die erste Nachricht schreiben, in der Sprache des Benutzers und passend zu dem, was wir von ihm brauchten

Drei Dinge gingen regelmäßig schief: doppelte Chats, wenn ein Ticket wieder geöffnet wurde, uneinheitliche Namen und Status im Register und Tickets, die nie im Register ankamen.

Die naheliegende Lösung, Microsoft Graph direkt aufzurufen oder einen benutzerdefinierten Connector zu bauen, stand mir nicht zur Verfügung. Ich hatte keine Power-Automate-Premium-Lizenz, und Benutzer mit einem Microsoft-365-Plan haben nur Zugriff auf Standard-Connectors ([Microsoft-Lizenz-FAQ](https://learn.microsoft.com/power-platform/admin/power-automate-licensing/faqs)). Der ganze Flow musste also in das passen, was die Standardstufe bietet.

## Vorgehen

Ich habe den Eröffnungs-Flow mit nur zwei Standard-Connectors gebaut: **Microsoft Teams** und **Excel Online (Business)**, beide in Microsofts [Connector-Referenz](https://learn.microsoft.com/connectors/connector-reference/connector-reference-standard-connectors) als Standard eingestuft.

Der Analyst startet ihn über ein kurzes manuelles Formular. Vier Felder sind Pflicht: Ticketnummer, E-Mail des Benutzers, Quelle und Service. Optionale Felder ergänzen Zusatztext, die Sprache der Nachricht und ein Szenario.

Der Flow, Schritt für Schritt:

1. **Manuelles Formular**: Ticketnummer, E-Mail(s) des Benutzers, Quelle, Service.
2. **Registerprüfung**: Existiert das Ticket bereits, wird es als wieder geöffnet markiert und kein neuer Chat erstellt.
3. **Gruppenchat**: erstellt, nach der Ticketnummer benannt, Mitglieder hinzugefügt.
4. **Erste Nachricht**: aus einer Tabelle Sprache × Szenario gewählt und mit einer Erwähnung des Hauptbenutzers gepostet.
5. **Abschnitt**: Der Chat wird im Teams-Abschnitt seiner Queue abgelegt.
6. **Registerzeile**: mit Status und einem Link zum Chat geschrieben.

Die Logik in generischem Pseudocode:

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

Einige Designentscheidungen, auf die es ankam:

- **Nachrichten pro Szenario statt einer einzigen Vorlage.** Nicht jedes Ticket braucht eine Remote-Sitzung. Manchmal schicken wir dem Benutzer eine Anleitung zum Ausführen, manchmal brauchen wir nur mehr Details. Der Flow wählt eine von drei lokalisierten Anfragen oder eine generische Nachricht, wenn kein Szenario gesetzt ist. Sechs Sprachen, eine einzige Texttabelle.
- **Die erste Adresse ist der Hauptbenutzer.** Das E-Mail-Feld akzeptiert mehrere Adressen; alle werden Mitglieder, aber nur die erste wird erwähnt. Eine Konvention ist billiger als ein Parser.
- **Das Register ist die Single Source of Truth.** Es zuerst zu prüfen, verhindert doppelte Chats bei wieder geöffneten Tickets.
- **Die Grenzen des Connectors kennen.** Die Teams-Aktion „Create a chat“ unterstützt höchstens 20 Benutzer pro Chat und keine Gastbenutzer ([Referenz des Teams-Connectors](https://learn.microsoft.com/connectors/teams/)). Für einen Support-Chat reicht das; gut zu wissen, bevor man darauf aufbaut.

Ergebnis: ein Formular statt fünf Minuten Copy-and-paste, einheitliche Namen und Status, und wieder geöffnete Tickets werden erkannt statt dupliziert. Das Eröffnen und Schließen des Tickets in den Ticketsystemen bleibt manuell, ebenso die technische Analyse.

## Lektionen

1. **Erst die Verbindungsarbeit kartieren, dann eine Lizenz kaufen.** Der größte Teil der Handarbeit lag zwischen den Tools, nicht in ihnen. Die Standard-Connectors deckten alles ab.
2. **Einschränkungen verkleinern das Design.** Nur Standard-Connectors hieß: keine App-Registrierung, kein Token-Handling, keine Secrets zum Rotieren.
3. **Eine Single Source of Truth wählen und zuerst prüfen.** In einem Low-Code-Flow heißt Idempotenz einfach „erst nachsehen, dann anlegen“.
4. **Früh an die Verantwortung denken.** Ein Flow, der unter dem Konto einer einzigen Person läuft, ist ein Single Point of Failure. Geteilte Verantwortung ist der nächste Schritt.

## Quellen

- Power-Automate-Lizenz-FAQ: https://learn.microsoft.com/power-platform/admin/power-automate-licensing/faqs
- Liste der Standard-Connectors: https://learn.microsoft.com/connectors/connector-reference/connector-reference-standard-connectors
- Referenz des Microsoft-Teams-Connectors: https://learn.microsoft.com/connectors/teams/
- Nachricht in Teams mit Power Automate senden: https://learn.microsoft.com/power-automate/teams/send-a-message-in-teams
