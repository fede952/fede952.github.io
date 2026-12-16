---
title: "Ticket intake in Teams without a Premium licence"
date: 2026-12-16
slug: ticket-intake-power-automate-standard-connectors
description: "How I replaced five minutes of manual setup per ticket with a Power Automate flow built only on standard connectors: Teams chat, Excel register, six languages."
tags: ["Power Automate", "Microsoft Teams", "Automation", "Service Desk"]
categories: ["Guides", "Automation"]
author: "Federico Sella"
draft: true
---

## Context

I work L2 on a security support queue. Tickets arrive from two different ticketing sources and cover two services. Each one gets a dedicated Teams group chat with the affected user, plus a row in a shared Excel register that the team uses to track status and history.

None of this is hard. It is just repetitive, and repetitive manual work is where mistakes come from.

## Problem

Before automation, opening a ticket meant about five minutes of glue work:

- copy the ticket number into the register, in the right sheet for the service, and type the status by hand
- create a group chat and add the members one by one
- rename the chat to the ticket number
- type the opening message, in the user's language, adapted to what we needed from them

Three things went wrong regularly: duplicate chats when a ticket was reopened, inconsistent names and statuses in the register, and tickets that never made it into the register at all.

The obvious fix (call Microsoft Graph directly or build a custom connector) needs a Power Automate Premium licence. I didn't have one. Users on Microsoft 365 plans only get standard connectors ([Microsoft licensing FAQ](https://learn.microsoft.com/power-platform/admin/power-automate-licensing/faqs)), and the generic HTTP action is not in that tier [UNVERIFIED: confirm on the HTTP connector reference page before publishing].

## Approach

I built the intake flow with two standard connectors only: **Microsoft Teams** and **Excel Online (Business)**, both listed as Standard in Microsoft's [connector reference](https://learn.microsoft.com/connectors/connector-reference/connector-reference-standard-connectors).

The analyst runs it from a short manual form. Four fields are required: ticket number, user email, source and service. Optional fields add extra text, the message language and a scenario.

The flow, step by step:

1. **Manual form**: ticket number, user email(s), source, service.
2. **Register check**: if the ticket already exists, it is flagged as reopened and no new chat is created.
3. **Group chat**: created, named after the ticket number, members added.
4. **First message**: picked from a table of language × scenario, posted with a mention of the main user.
5. **Section**: the chat is filed in the Teams section of its queue.
6. **Register row**: written with status and a link to the chat.

The logic, in generic pseudocode:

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

A few design choices that mattered:

- **Messages by scenario, not one template.** Not every ticket needs a remote session. Sometimes we send the user a procedure to run, sometimes we only need more details. The flow picks one of three localized asks, or a generic one when no scenario is set. Six languages, one table of strings.
- **The first address is the main user.** The email field accepts several addresses; all become members, but only the first is mentioned. A convention is cheaper than a parser.
- **The register is the source of truth.** Checking it first is what kills duplicate chats on reopened tickets.
- **Know the connector limits.** The Teams "Create a chat" action handles at most 20 users per chat and doesn't support guest users ([Teams connector reference](https://learn.microsoft.com/connectors/teams/)). Fine for a support chat; worth knowing before you design around it.

Result: one form instead of five minutes of copy-paste, consistent names and statuses, and reopened tickets recognised instead of duplicated. Opening and closing the ticket on the ticketing platforms is still manual, and so is the technical analysis.

## Lessons

1. **Map the glue before buying a licence.** Most of the manual time sat between tools, not inside them. Standard connectors reached all of it.
2. **Constraints shrink the design.** No HTTP action meant no app registration, no token handling, no secrets to rotate.
3. **Pick a source of truth and check it first.** Idempotency in a low-code flow is just "look before you create".
4. **Plan for ownership early.** A flow that runs under one person's account is a single point of failure. Shared ownership is the next step.

## Sources

- Power Automate licensing FAQ: https://learn.microsoft.com/power-platform/admin/power-automate-licensing/faqs
- Standard tier connectors list: https://learn.microsoft.com/connectors/connector-reference/connector-reference-standard-connectors
- Microsoft Teams connector reference: https://learn.microsoft.com/connectors/teams/
- Send a message in Teams using Power Automate: https://learn.microsoft.com/power-automate/teams/send-a-message-in-teams
