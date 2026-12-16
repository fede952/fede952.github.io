---
title: "Ouverture de tickets dans Teams sans licence Premium"
date: 2026-12-16
slug: ticket-intake-power-automate-standard-connectors
description: "Comment j'ai remplacé cinq minutes de travail manuel par ticket par un flux Power Automate en connecteurs standard : chat Teams, registre Excel, six langues."
tags: ["Power Automate", "Microsoft Teams", "Automation", "Service Desk"]
categories: ["Guides", "Automation"]
author: "Federico Sella"
draft: false
---

## Contexte

Je travaille en niveau 2 sur une file de support sécurité. Les tickets arrivent de deux outils de ticketing différents et concernent deux services. Pour chacun, nous ouvrons une conversation de groupe Teams avec l'utilisateur concerné et ajoutons une ligne dans un registre Excel partagé, que l'équipe utilise pour suivre le statut et l'historique.

Rien de tout cela n'est difficile. C'est simplement répétitif, et c'est dans le travail manuel répétitif que naissent les erreurs.

## Problème

Avant l'automatisation, ouvrir un ticket demandait environ cinq minutes de travail de liaison :

- copier le numéro du ticket dans le registre, dans la bonne feuille selon le service, et saisir le statut à la main
- créer une conversation de groupe et ajouter les membres un par un
- renommer la conversation avec le numéro du ticket
- rédiger le premier message, dans la langue de l'utilisateur, adapté à ce dont nous avions besoin de lui

Trois choses se passaient mal régulièrement : des conversations en double quand un ticket était rouvert, des noms et des statuts incohérents dans le registre, et des tickets qui n'arrivaient jamais dans le registre.

La solution évidente, appeler directement Microsoft Graph ou créer un connecteur personnalisé, ne m'était pas accessible. Je n'avais pas de licence Power Automate Premium, et les utilisateurs disposant d'un plan Microsoft 365 n'ont accès qu'aux connecteurs standard ([FAQ Microsoft sur les licences](https://learn.microsoft.com/power-platform/admin/power-automate-licensing/faqs)). Tout le flux devait donc tenir dans ce qu'offre le niveau standard.

## Approche

J'ai construit le flux d'ouverture avec seulement deux connecteurs standard : **Microsoft Teams** et **Excel Online (Business)**, tous deux classés Standard dans la [référence des connecteurs](https://learn.microsoft.com/connectors/connector-reference/connector-reference-standard-connectors) de Microsoft.

L'analyste le lance depuis un court formulaire manuel. Quatre champs sont obligatoires : numéro du ticket, e-mail de l'utilisateur, origine et service. Des champs facultatifs ajoutent un texte libre, la langue du message et un scénario.

Le flux, étape par étape :

1. **Formulaire manuel** : numéro du ticket, e-mail(s) de l'utilisateur, origine, service.
2. **Vérification du registre** : si le ticket existe déjà, il est marqué comme rouvert et aucune nouvelle conversation n'est créée.
3. **Conversation de groupe** : créée, nommée d'après le numéro du ticket, membres ajoutés.
4. **Premier message** : choisi dans une table langue × scénario, publié avec une mention de l'utilisateur principal.
5. **Section** : la conversation est rangée dans la section Teams de sa file.
6. **Ligne du registre** : écrite avec le statut et un lien vers la conversation.

La logique, en pseudocode générique :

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

Quelques choix de conception qui ont compté :

- **Des messages par scénario, pas un modèle unique.** Tous les tickets ne nécessitent pas une session à distance. Parfois nous envoyons à l'utilisateur une procédure à exécuter, parfois il nous faut seulement plus de détails. Le flux choisit l'une des trois demandes localisées, ou un message générique si aucun scénario n'est défini. Six langues, une seule table de textes.
- **La première adresse est l'utilisateur principal.** Le champ e-mail accepte plusieurs adresses ; toutes deviennent membres, mais seule la première est mentionnée. Une convention coûte moins cher qu'un parseur.
- **Le registre est la source de vérité.** Le consulter en premier, c'est ce qui élimine les conversations en double sur les tickets rouverts.
- **Connaître les limites du connecteur.** L'action Teams « Create a chat » gère au maximum 20 utilisateurs par conversation et ne prend pas en charge les invités ([référence du connecteur Teams](https://learn.microsoft.com/connectors/teams/)). Suffisant pour une conversation de support ; bon à savoir avant de concevoir autour.

Résultat : un formulaire au lieu de cinq minutes de copier-coller, des noms et des statuts cohérents, et des tickets rouverts reconnus au lieu d'être dupliqués. L'ouverture et la clôture du ticket sur les plateformes de ticketing restent manuelles, tout comme l'analyse technique.

## Leçons

1. **Cartographier la liaison avant d'acheter une licence.** La plus grande partie du temps manuel se trouvait entre les outils, pas à l'intérieur. Les connecteurs standard couvraient tout.
2. **Les contraintes réduisent la conception.** Uniquement des connecteurs standard, cela voulait dire aucune inscription d'application, aucune gestion de jetons, aucun secret à renouveler.
3. **Choisir une source de vérité et la consulter en premier.** Dans un flux low-code, l'idempotence se résume à « regarder avant de créer ».
4. **Penser tôt à la propriété.** Un flux qui tourne sous le compte d'une seule personne est un point de défaillance unique. La propriété partagée est la prochaine étape.

## Sources

- FAQ sur les licences Power Automate : https://learn.microsoft.com/power-platform/admin/power-automate-licensing/faqs
- Liste des connecteurs de niveau Standard : https://learn.microsoft.com/connectors/connector-reference/connector-reference-standard-connectors
- Référence du connecteur Microsoft Teams : https://learn.microsoft.com/connectors/teams/
- Envoyer un message dans Teams avec Power Automate : https://learn.microsoft.com/power-automate/teams/send-a-message-in-teams
