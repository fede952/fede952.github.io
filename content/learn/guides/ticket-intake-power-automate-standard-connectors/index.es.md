---
title: "Apertura de tickets en Teams sin licencia Premium"
date: 2026-12-16
slug: ticket-intake-power-automate-standard-connectors
description: "Cómo sustituí cinco minutos de trabajo manual por ticket con un flujo de Power Automate solo con conectores estándar: chat de Teams, Excel y seis idiomas."
tags: ["Power Automate", "Microsoft Teams", "Automation", "Service Desk"]
categories: ["Guides", "Automation"]
author: "Federico Sella"
draft: false
---

## Contexto

Trabajo como L2 en una cola de soporte de seguridad. Los tickets llegan desde dos sistemas de ticketing distintos y cubren dos servicios. Para cada uno abrimos un chat de grupo en Teams con el usuario afectado y añadimos una fila a un registro Excel compartido, que el equipo usa para seguir el estado y el historial.

Nada de esto es difícil. Solo es repetitivo, y el trabajo manual repetitivo es donde nacen los errores.

## Problema

Antes de la automatización, abrir un ticket suponía unos cinco minutos de trabajo de "pegamento":

- copiar el número del ticket en el registro, en la hoja correcta según el servicio, y escribir el estado a mano
- crear un chat de grupo y añadir a los miembros uno a uno
- renombrar el chat con el número del ticket
- escribir el primer mensaje, en el idioma del usuario, adaptado a lo que necesitábamos de él

Tres cosas fallaban con regularidad: chats duplicados cuando se reabría un ticket, nombres y estados incoherentes en el registro, y tickets que nunca llegaban al registro.

La solución obvia, llamar directamente a Microsoft Graph o crear un conector personalizado, no estaba a mi alcance. No tenía licencia de Power Automate Premium, y los usuarios con un plan de Microsoft 365 solo tienen acceso a los conectores estándar ([FAQ de licencias de Microsoft](https://learn.microsoft.com/power-platform/admin/power-automate-licensing/faqs)). Así que todo el flujo tenía que caber en lo que ofrece el nivel estándar.

## Enfoque

Construí el flujo de apertura con solo dos conectores estándar: **Microsoft Teams** y **Excel Online (Business)**, ambos clasificados como Standard en la [referencia de conectores](https://learn.microsoft.com/connectors/connector-reference/connector-reference-standard-connectors) de Microsoft.

El analista lo lanza desde un formulario manual breve. Hay cuatro campos obligatorios: número del ticket, email del usuario, origen y servicio. Los campos opcionales añaden un texto extra, el idioma del mensaje y un escenario.

El flujo, paso a paso:

1. **Formulario manual**: número del ticket, email(s) del usuario, origen, servicio.
2. **Comprobación del registro**: si el ticket ya existe, se marca como reabierto y no se crea ningún chat nuevo.
3. **Chat de grupo**: creado, con el número del ticket como nombre y los miembros añadidos.
4. **Primer mensaje**: elegido de una tabla idioma × escenario y publicado con una mención al usuario principal.
5. **Sección**: el chat se archiva en la sección de Teams de su cola.
6. **Fila del registro**: escrita con el estado y un enlace al chat.

La lógica, en pseudocódigo genérico:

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

Algunas decisiones de diseño que importaron:

- **Mensajes por escenario, no una sola plantilla.** No todos los tickets necesitan una sesión remota. A veces enviamos al usuario un procedimiento para ejecutar, a veces solo necesitamos más detalles. El flujo elige una de las tres peticiones localizadas, o un mensaje genérico si no hay escenario. Seis idiomas, una sola tabla de textos.
- **La primera dirección es el usuario principal.** El campo de email acepta varias direcciones; todas pasan a ser miembros, pero solo se menciona la primera. Una convención es más barata que un parser.
- **El registro es la fuente de verdad.** Consultarlo primero es lo que elimina los chats duplicados en los tickets reabiertos.
- **Conoce los límites del conector.** La acción "Create a chat" de Teams admite como máximo 20 usuarios por chat y no admite usuarios invitados ([referencia del conector de Teams](https://learn.microsoft.com/connectors/teams/)). Suficiente para un chat de soporte; conviene saberlo antes de diseñar alrededor.

Resultado: un formulario en lugar de cinco minutos de copiar y pegar, nombres y estados coherentes, y tickets reabiertos reconocidos en vez de duplicados. La apertura y el cierre del ticket en las plataformas de ticketing siguen siendo manuales, igual que el análisis técnico.

## Lecciones

1. **Mapea el pegamento antes de comprar una licencia.** La mayor parte del tiempo manual estaba entre las herramientas, no dentro de ellas. Los conectores estándar llegaban a todo.
2. **Las restricciones reducen el diseño.** Solo conectores estándar significó ningún registro de aplicación, ninguna gestión de tokens, ningún secreto que rotar.
3. **Elige una fuente de verdad y consúltala primero.** En un flujo low-code, la idempotencia se reduce a "mira antes de crear".
4. **Piensa pronto en la propiedad.** Un flujo que corre con la cuenta de una sola persona es un punto único de fallo. La propiedad compartida es el siguiente paso.

## Fuentes

- FAQ de licencias de Power Automate: https://learn.microsoft.com/power-platform/admin/power-automate-licensing/faqs
- Lista de conectores de nivel Standard: https://learn.microsoft.com/connectors/connector-reference/connector-reference-standard-connectors
- Referencia del conector de Microsoft Teams: https://learn.microsoft.com/connectors/teams/
- Enviar un mensaje en Teams con Power Automate: https://learn.microsoft.com/power-automate/teams/send-a-message-in-teams
