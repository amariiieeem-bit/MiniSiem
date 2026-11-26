# Architecture

## Vue d'ensemble

Mini-SIEM suit le schéma classique d'un SIEM : **collecte → normalisation → stockage →
corrélation → alerte → traitement**.

```mermaid
sequenceDiagram
    participant W as Journal Sécurité Windows
    participant A as Agent
    participant S as API (FastAPI)
    participant D as Moteur de détection
    participant DB as SQLite
    participant N as Webhook
    participant UI as Dashboard

    loop toutes les 2 s
        A->>W: wevtutil qe Security (EventRecordID > bookmark)
        W-->>A: événements XML
        A->>A: normalisation (parser.py)
        A->>S: POST /api/v1/events (lot JSON, X-API-Key)
        S->>DB: INSERT events
        S->>D: run_detection(lot)
        D->>DB: requêtes sur la fenêtre de corrélation
        D->>DB: INSERT / UPDATE alerts
        S-->>A: 201 {received, alerts_triggered}
        A->>A: avance le bookmark
        S-)N: nouvelles alertes ≥ seuil (thread séparé)
    end
    UI->>S: GET /stats, /alerts, /events (toutes les 5 s)
    UI->>S: PATCH /alerts/{id} (triage)
```

## Composants

### Agent (`minisiem/agent/`)

- Interroge le journal **Sécurité** avec `wevtutil` (outil intégré à Windows, aucune
  dépendance) en filtrant sur les identifiants d'événements utiles et sur
  `EventRecordID > dernier envoyé`.
- **Bookmark** (`data/bookmark.json`, écrit de façon atomique) : il n'avance qu'après
  un envoi réussi. Si le serveur est indisponible, les événements restent dans le
  journal Windows et partent au retour du serveur. Les tentatives sont de plus en plus
  espacées, jusqu'à 60 s.
- Premier lancement : démarre à partir de maintenant, ou de tout l'historique avec
  `--from-start`.
- Doit tourner avec les droits administrateur (lecture du journal Sécurité). Le script
  `scripts/install-agent.ps1` l'installe comme tâche planifiée sous le compte SYSTEM.

### Normalisation (`minisiem/agent/parser.py`)

Chaque événement Windows devient un objet plat commun à tous les types :

| Champ | Exemple | Origine |
|---|---|---|
| `timestamp` | `2026-11-26T15:56:27Z` | `TimeCreated`, tronqué à la seconde, UTC |
| `host` | `DESKTOP-01` | `Computer` |
| `event_type` | `login_failure` | dérivé de l'`EventID` |
| `user` | `admin` | compte visé (`TargetUserName`, `MemberName`…) |
| `src_ip` | `203.0.113.50` | `IpAddress`, débarrassée du préfixe `::ffff:` |
| `logon_type` | `10` | type de connexion (2 local, 3 réseau, 10 Bureau à distance) |
| `reason` | `wrong_password` | `Status` / `SubStatus` NTSTATUS décodé |
| `subject_user` | `admin` | compte qui a effectué l'action |
| `target` | `Administrateurs` | objet visé (groupe, machine d'origine d'un verrouillage) |
| `user_sid` | `S-1-5-21-…-1005` | SID du compte visé, pour les corrélations |
| `raw_id` | `4625` | identifiant d'événement Windows d'origine |

| EventID | `event_type` |
|---|---|
| 4624 / 4625 | `login_success` / `login_failure` |
| 4740 | `account_lockout` |
| 4720 / 4726 | `account_created` / `account_deleted` |
| 4728 / 4732 / 4756 | `group_member_added` |
| 1102 | `audit_log_cleared` |

### API (`minisiem/server/app.py`)

- **FastAPI** + **pydantic** : chaque événement est validé (types, longueurs, format de
  date, champs inconnus refusés) avant d'être stocké.
- Authentification par **clé partagée** (`X-API-Key`), comparée en temps constant.
- L'insertion d'un lot et les alertes qui en découlent sont faites dans **une seule
  transaction** : pas d'état à moitié écrit.
- Une tâche de fond applique la **rétention** au démarrage puis toutes les 6 heures.

### Moteur de détection (`minisiem/server/detection.py`)

Deux familles de règles :

- **Règles par couple (machine, IP)**, évaluées une fois par lot pour chaque IP
  présente : comptages sur une fenêtre glissante de 60 s (brute force, spraying,
  succès après échecs).
- **Règles par événement** : verrouillage, création de compte, changement de groupe,
  effacement du journal, nouvelle IP. Certaines corrèlent avec l'historique (compte
  créé il y a moins de 24 h, IP déjà vue pour l'utilisateur).

Chaque règle produit des `Finding`. `upsert_alert` les transforme en alertes :
elle **met à jour** l'alerte ouverte correspondante (même règle, machine, IP,
utilisateur, activité récente) ou en **crée** une. Le compteur d'événements d'une
alerte est recalculé depuis son début et sa sévérité ne peut que monter.

### Notifications (`minisiem/server/notify.py`)

À la **création** d'une alerte (pas à ses mises à jour) dont la sévérité atteint
`MINISIEM_WEBHOOK_MIN_SEVERITY`, un POST JSON part vers `MINISIEM_WEBHOOK_URL` depuis un
thread séparé : un webhook lent ne ralentit jamais l'ingestion. Le message contient
`text` (Slack, Teams, Mattermost), `content` (Discord) et l'alerte complète en JSON
structuré.

### Dashboard (`minisiem/dashboard/app.py`)

Application **Streamlit** qui ne parle au serveur que par l'API REST : elle peut
tourner sur une autre machine. Les données venant des postes (noms, descriptions) sont
échappées avant d'être insérées dans du HTML.

## Modèle de données

```mermaid
erDiagram
    EVENTS {
        int id PK
        text timestamp
        text host
        text event_type
        text user
        text src_ip
        int logon_type
        text reason
        text subject_user
        text target
        text user_sid
        int raw_id
        text received_at
    }
    ALERTS {
        int id PK
        text rule
        text severity
        text status
        text host
        text src_ip
        text user
        text first_seen
        text last_seen
        int count
        text description
        text mitre
        text assignee
        text note
        text updated_at
    }
    EVENTS ||..o{ ALERTS : "corrélés (host, src_ip / user, période)"
```

- Les dates sont stockées en texte ISO 8601 UTC : elles se trient correctement comme
  du texte, ce qui rend les requêtes par fenêtre de temps simples et indexables.
- Index sur `(host, src_ip, event_type, timestamp)`, `(host, user, event_type, timestamp)`
  et `(host, user_sid, event_type)` pour les corrélations.
- SQLite en mode **WAL** : le dashboard lit pendant que l'agent écrit.
- **Migrations versionnées** (`PRAGMA user_version`) : une base créée par une ancienne
  version est mise à niveau automatiquement au démarrage, sans perte de données.

## Modèle de sécurité

| Menace | Mesure |
|---|---|
| Envoi de faux événements à l'API | clé API obligatoire en production |
| Interception de la clé | reverse proxy HTTPS recommandé dès qu'on sort de `localhost` |
| Données malveillantes venant d'un poste (injection) | validation pydantic, requêtes SQL paramétrées, échappement HTML dans le dashboard |
| Saturation de l'API | lots limités à 5000 événements |
| Attaquant effaçant ses traces sur le poste | événements déjà centralisés sur le serveur, alerte `audit_log_cleared` |
| Conteneur compromis | image Docker exécutée avec un utilisateur non privilégié |
