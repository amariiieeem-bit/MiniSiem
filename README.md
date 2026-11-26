<p align="center"><img src="docs/banner.svg" alt="Mini-SIEM" width="100%"></p>

# Mini-SIEM

![Tests](../../actions/workflows/tests.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.10%20%7C%203.12-3776AB)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-mapped-E11D48)
![Version](https://img.shields.io/badge/version-2.2.0-3B82F6)

**Mini-SIEM** est un SIEM (*Security Information and Event Management*) léger pour
Windows. Un agent collecte les événements de sécurité du journal **Sécurité**, un
serveur les corrèle en temps réel et lève des **alertes reliées à MITRE ATT&CK**,
qu'un analyste traite dans un **dashboard SOC** : enquête, assignation, notes, export.

Il détecte notamment les attaques par force brute et par *password spraying*, les
comptes compromis, la création de comptes de persistance et l'effacement des traces.

<table>
<tr>
<td width="50%"><img src="docs/dashboard.png" alt="Dashboard SOC, thème sombre"></td>
<td width="50%"><img src="docs/dashboard-light.png" alt="Dashboard SOC, thème clair"></td>
</tr>
<tr><td align="center"><sub>Thème sombre</sub></td><td align="center"><sub>Thème clair</sub></td></tr>
</table>

---

## Sommaire

- [Fonctionnalités](#fonctionnalités)
- [Architecture](#architecture)
- [Démarrage rapide](#démarrage-rapide)
- [Déploiement](#déploiement)
- [Détections](#détections)
- [API REST](#api-rest)
- [Configuration](#configuration)
- [Développement](#développement)
- [Sécurité et limites](#sécurité-et-limites)

## Fonctionnalités

| Domaine | Ce que fait Mini-SIEM |
|---|---|
| **Collecte** | Agent Windows : 9 types d'événements (connexions, verrouillages, comptes, groupes, effacement du journal). Bookmark persistant : rien n'est perdu ni envoyé deux fois, reprise automatique si le serveur tombe. |
| **Normalisation** | Format commun : IP nettoyées, motifs d'échec décodés, comptes machine et logons de service filtrés, SID nuls ignorés. Gère Windows en anglais et en français. |
| **Détection** | 10 règles de corrélation (seuils, fenêtres glissantes, corrélation entre événements), chacune reliée à une technique MITRE ATT&CK. |
| **Alertes** | Déduplication (une attaque en cours met à jour la même alerte), cycle de vie *open → acknowledged → resolved*, assignation, notes d'analyste. |
| **Enquête** | Pour chaque alerte : détail, lien MITRE et **liste des événements qui l'ont déclenchée**. |
| **Réponse** | Notifications webhook (Slack, Discord, Teams, Mattermost) dès qu'une alerte grave apparaît. Export CSV des alertes. |
| **Réduction du bruit** | Liste d'IP de confiance (IP seules ou plages CIDR) exclues des détections réseau. |
| **Exploitation** | Rétention automatique des données, migrations de base versionnées, logs structurés, API documentée (Swagger). |
| **Interface** | Dashboard SOC en **thème sombre ou clair** (menu ⋮ → *Settings*, ou réglage du système), identité visuelle complète : logo, icône par règle, cartes de statistiques. |
| **Plateforme** | Une commande pour tout lancer, image Docker et docker-compose, agent installable au démarrage de Windows, CI GitHub Actions sous Linux et Windows. |

## Architecture

```mermaid
flowchart LR
    subgraph Hosts["Postes Windows surveillés"]
        A1["Agent<br/>wevtutil + bookmark"]
    end
    subgraph Server["Serveur Mini-SIEM"]
        API["API FastAPI<br/>validation · auth"] --> DET["Moteur de détection<br/>10 règles MITRE"]
        API --> DB[("SQLite<br/>WAL")]
        DET --> DB
        DET --> WH["Webhook<br/>Slack / Discord"]
    end
    A1 -- "HTTP JSON + X-API-Key" --> API
    DASH["Dashboard SOC<br/>Streamlit"] -- REST --> API
    Analyst(("Analyste")) --> DASH
```

Détail des composants, du flux de données et du schéma : [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Démarrage rapide

Prérequis : Python 3.10 ou plus récent (Windows pour l'agent).

```powershell
git clone <url-du-depot> MiniSiem
cd MiniSiem
python -m venv .venv; .venv\Scripts\activate
pip install -r requirements.txt

copy .env.example .env
python -c "import secrets; print(secrets.token_urlsafe(32))"   # collez la clé dans .env

python -m minisiem start          # serveur + dashboard, ouvre le navigateur
python -m minisiem simulate       # (autre terminal) joue 7 scénarios d'attaque
```

- Dashboard : http://localhost:8501
- Documentation de l'API : http://127.0.0.1:8000/docs

### Surveiller un vrai poste

```powershell
# PowerShell en administrateur
.\scripts\enable-auditing.ps1     # active les stratégies d'audit nécessaires
python -m minisiem agent          # au premier plan, pour essayer
.\scripts\install-agent.ps1       # ou : tâche planifiée au démarrage (compte SYSTEM)
```

Test rapide : verrouillez la session (Win+L), tapez 5 fois un mauvais mot de passe, puis
le bon. Une alerte *Brute Force* puis *Success After Failures* apparaît.

## Déploiement

| Méthode | Commande | Usage |
|---|---|---|
| Local, tout-en-un | `python -m minisiem start` | démo, poste unique |
| Composants séparés | `python -m minisiem server` / `dashboard` / `agent` | développement |
| Docker | `docker compose up -d --build` | serveur et dashboard sur une machine dédiée |
| Agent au démarrage | `.\scripts\install-agent.ps1` | chaque poste Windows surveillé |

Avec Docker, définissez `MINISIEM_API_KEY` dans `.env` ; la base est conservée dans le
volume `siem-data`. Sur les postes, pointez l'agent vers le serveur :
`python -m minisiem agent --server http://ip-du-serveur:8000`.

## Détections

| Règle | Sévérité | MITRE | Déclencheur |
|---|---|---|---|
| `brute_force` | high | T1110.001 | ≥ 5 échecs depuis une IP en 60 s, sur peu de comptes |
| `password_spray` | high | T1110.003 | échecs depuis une IP sur ≥ 4 comptes différents en 60 s |
| `success_after_failures` | **critical** | T1110 | connexion réussie depuis une IP en pleine attaque |
| `locked_account_access` | medium | T1110 | tentatives sur un compte verrouillé |
| `account_lockout` | medium | T1110 | un compte vient d'être verrouillé (4740) |
| `new_source_ip` | low | T1078 | un utilisateur se connecte depuis une IP jamais vue pour lui |
| `account_created` | medium | T1136.001 | création d'un compte utilisateur (4720) |
| `privileged_group_change` | high | T1098 | ajout à un groupe à privilèges (Administrateurs, Domain Admins…) |
| `new_account_made_admin` | **critical** | T1136.001 | un compte créé il y a moins de 24 h devient administrateur |
| `audit_log_cleared` | **critical** | T1070.001 | le journal Sécurité a été effacé (1102) |

Logique, faux positifs connus et conduite à tenir pour chaque règle :
[docs/DETECTIONS.md](docs/DETECTIONS.md).

## API REST

Les routes `/api/v1/*` exigent l'en-tête `X-API-Key` dès que `MINISIEM_API_KEY` est défini.

| Méthode | Route | Description |
|---|---|---|
| GET | `/health` | état du serveur (sans authentification) |
| POST | `/api/v1/events` | ingestion d'un lot d'événements (5000 max) |
| GET | `/api/v1/events` | filtres : `host`, `event_type`, `user`, `src_ip`, `since`, `limit` |
| GET | `/api/v1/alerts` | filtres : `status`, `severity`, `rule`, `host`, `since`, `limit` |
| GET | `/api/v1/alerts/{id}` | détail d'une alerte |
| GET | `/api/v1/alerts/{id}/events` | événements à l'origine de l'alerte (preuves) |
| PATCH | `/api/v1/alerts/{id}` | `{"status": "...", "assignee": "...", "note": "..."}` (champs facultatifs) |
| GET | `/api/v1/alerts/export.csv` | export CSV (filtres `status`, `severity`, `since`) |
| GET | `/api/v1/rules` | règles de détection chargées |
| GET | `/api/v1/stats` | chiffres clés |

```powershell
$h = @{ "X-API-Key" = $env:MINISIEM_API_KEY }
Invoke-RestMethod "http://127.0.0.1:8000/api/v1/alerts?severity=critical" -Headers $h
Invoke-RestMethod "http://127.0.0.1:8000/api/v1/alerts/7" -Method Patch -Headers $h `
  -ContentType "application/json" -Body '{"status":"acknowledged","assignee":"analyst1"}'
```

## Configuration

Variables d'environnement ou fichier `.env` (voir [.env.example](.env.example)), toutes
facultatives :

| Variable | Défaut | Rôle |
|---|---|---|
| `MINISIEM_API_KEY` | *(vide = API ouverte)* | clé partagée par l'agent, le dashboard et le serveur |
| `MINISIEM_SERVER_URL` | `http://127.0.0.1:8000` | URL du serveur pour l'agent, le dashboard et le simulateur |
| `MINISIEM_HOST` / `MINISIEM_PORT` | `127.0.0.1` / `8000` | adresse d'écoute du serveur |
| `MINISIEM_DB_PATH` | `data/siem.db` | base SQLite |
| `MINISIEM_WINDOW_SECONDS` | `60` | fenêtre de corrélation |
| `MINISIEM_FAIL_THRESHOLD` | `5` | échecs déclenchant `brute_force` |
| `MINISIEM_SPRAY_USER_THRESHOLD` | `4` | comptes distincts déclenchant `password_spray` |
| `MINISIEM_ALERT_GAP_SECONDS` | `300` | silence après lequel une attaque ouvre une nouvelle alerte |
| `MINISIEM_ALLOWLIST_IPS` | *(vide)* | IP ou plages de confiance, séparées par des virgules : `10.0.0.0/8,192.168.1.5` |
| `MINISIEM_RETENTION_DAYS` | `90` | durée de conservation (`0` = illimitée). Les alertes non résolues ne sont jamais supprimées. |
| `MINISIEM_WEBHOOK_URL` | *(vide)* | webhook entrant Slack, Discord, Teams… |
| `MINISIEM_WEBHOOK_MIN_SEVERITY` | `high` | sévérité minimale notifiée |
| `MINISIEM_LOG_LEVEL` | `INFO` | niveau de logs |

## Développement

```
minisiem/
├── __main__.py          # CLI : start | server | agent | dashboard | simulate | init-db
├── config.py            # configuration (variables d'environnement / .env)
├── simulator.py         # 7 scénarios d'attaque synthétiques
├── agent/
│   ├── parser.py        # XML Windows → format normalisé
│   └── windows_agent.py # collecte wevtutil, bookmark, envoi par lots, backoff
├── server/
│   ├── app.py           # API FastAPI, rétention
│   ├── detection.py     # moteur et règles de corrélation
│   ├── notify.py        # notifications webhook
│   ├── schemas.py       # modèles pydantic
│   └── database.py      # SQLite, migrations versionnées, purge
└── dashboard/           # dashboard Streamlit, thème et logo
scripts/                 # installation de l'agent, activation de l'audit Windows
tests/                   # tests pytest + échantillons XML Windows
docs/                    # architecture, détections, captures
```

```powershell
pip install -r requirements-dev.txt
python -m pytest
```

**Ajouter une règle** : déclarez-la dans `RULES` ([detection.py](minisiem/server/detection.py)),
écrivez une fonction qui renvoie des `Finding`, ajoutez-la à `IP_RULES` ou
`EVENT_RULES`, puis ajoutez un test, un scénario au simulateur et une fiche dans
[docs/DETECTIONS.md](docs/DETECTIONS.md).

Historique des versions : [CHANGELOG.md](CHANGELOG.md).

## Sécurité et limites

- Définissez toujours `MINISIEM_API_KEY` avant d'exposer le serveur hors de `127.0.0.1`,
  et placez-le derrière un reverse proxy HTTPS (Caddy, nginx) : sinon la clé circule en
  clair sur le réseau.
- Les données venant des postes sont considérées comme non fiables : elles sont
  validées par l'API et échappées avant tout affichage HTML dans le dashboard.
- SQLite convient à quelques dizaines de postes ; au-delà, prévoyez PostgreSQL.
- Les seuils sont volontairement simples : ajustez-les à votre environnement et
  utilisez la liste d'IP de confiance pour limiter les faux positifs.

### Pistes d'évolution

- Événements supplémentaires : 4688 (création de processus), 7045 (nouveau service),
  4698 (tâche planifiée), Sysmon.
- Règles au format Sigma, chargées depuis des fichiers.
- Géolocalisation des IP et réputation (listes de blocage).
- Authentification des utilisateurs du dashboard et rôles.
