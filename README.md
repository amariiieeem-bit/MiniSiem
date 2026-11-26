# 🛡️ Mini-SIEM

![Tests](../../actions/workflows/tests.yml/badge.svg)

Un SIEM (Security Information and Event Management) léger pour Windows : il collecte
les événements d'authentification du journal **Sécurité**, les corrèle en temps réel et
lève des **alertes mappées sur MITRE ATT&CK**, visibles et triables dans un dashboard SOC.

```
┌──────────────────┐    HTTP/JSON    ┌───────────────────────────┐        ┌──────────────┐
│  Agent Windows   │ ──────────────▶ │  API FastAPI              │ ◀───── │  Dashboard   │
│  (wevtutil)      │   X-API-Key     │  ├─ validation (pydantic) │  REST  │  Streamlit   │
│  4624 / 4625     │                 │  ├─ moteur de détection   │        │  (SOC view)  │
│  + bookmark      │                 │  └─ SQLite (WAL)          │        └──────────────┘
└──────────────────┘                 └───────────────────────────┘
```

![Dashboard SOC](docs/dashboard.png)

## Fonctionnalités

- **Collecte** des ouvertures de session réussies (4624) et échouées (4625), avec
  bookmark persistant : aucun événement perdu ni envoyé deux fois, même si le serveur
  est arrêté (reprise automatique avec backoff exponentiel).
- **Normalisation** : IP nettoyées, motif d'échec décodé (mauvais mot de passe, compte
  verrouillé, utilisateur inconnu…), bruit filtré (comptes machine, logons de service).
- **Détection** par règles de corrélation :

  | Règle | Sévérité | MITRE | Déclencheur |
  |---|---|---|---|
  | `brute_force` | high | T1110.001 | ≥ 5 échecs depuis une IP en 60 s |
  | `password_spray` | high | T1110.003 | échecs depuis une IP sur ≥ 4 comptes différents en 60 s |
  | `success_after_failures` | **critical** | T1110 | connexion réussie depuis une IP en pleine attaque |
  | `locked_account_access` | medium | T1110 | tentatives sur un compte verrouillé |
  | `new_source_ip` | low | T1078 | connexion d'un utilisateur depuis une IP jamais vue pour lui |

- **Gestion des alertes** : déduplication (une attaque en cours met à jour la même
  alerte), cycle de vie `open → acknowledged → resolved`.
- **API REST versionnée** documentée automatiquement (Swagger sur `/docs`), protégée par
  clé API.
- **Dashboard SOC** : KPI, alertes triées par sévérité avec liens MITRE, triage en un
  clic, chronologie des connexions, top IP / comptes ciblés / motifs d'échec, recherche
  dans les événements, rafraîchissement automatique.

## Installation

Prérequis : Python 3.10+ (Windows pour l'agent).

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env      # puis éditez MINISIEM_API_KEY
```

Générer une clé API solide :

```powershell
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

## Utilisation

Ouvrez trois terminaux à la racine du projet :

```powershell
python -m minisiem server       # 1. API + détection   → http://127.0.0.1:8000/docs
python -m minisiem dashboard    # 2. Dashboard SOC     → http://localhost:8501
python -m minisiem agent        # 3. Agent (PowerShell en ADMINISTRATEUR)
```

Options utiles de l'agent : `--from-start` (envoie tout l'historique au premier
lancement), `--interval 5`, `--server http://ip-du-serveur:8000`, `--once`.

### Démonstration sans attaque réelle

```powershell
python -m minisiem simulate            # joue tous les scénarios
python -m minisiem simulate spray      # ou un seul : normal | brute-force | spray | lockout | new-ip
```

> Pour générer de vrais événements 4625 : verrouillez la session (Win+L) et tapez
> plusieurs fois un mauvais mot de passe. L'audit des ouvertures de session doit être
> actif (`auditpol /get /subcategory:"Logon"`).

## API

Toutes les routes `/api/v1/*` exigent l'en-tête `X-API-Key` si `MINISIEM_API_KEY` est
défini.

| Méthode | Route | Description |
|---|---|---|
| GET | `/health` | état du serveur (sans authentification) |
| POST | `/api/v1/events` | ingestion d'un lot d'événements (max 5000) |
| GET | `/api/v1/events` | filtres : `host`, `event_type`, `user`, `src_ip`, `since`, `limit` |
| GET | `/api/v1/alerts` | filtres : `status`, `severity`, `rule`, `host`, `limit` |
| GET | `/api/v1/alerts/{id}` | détail d'une alerte |
| PATCH | `/api/v1/alerts/{id}` | `{"status": "acknowledged" \| "resolved" \| "open"}` |
| GET | `/api/v1/rules` | règles de détection chargées |
| GET | `/api/v1/stats` | chiffres clés |

```powershell
curl -H "X-API-Key: $env:MINISIEM_API_KEY" "http://127.0.0.1:8000/api/v1/alerts?severity=critical"
```

## Configuration

Variables d'environnement (ou fichier `.env`), toutes optionnelles :

| Variable | Défaut | Rôle |
|---|---|---|
| `MINISIEM_API_KEY` | *(vide = API ouverte)* | clé partagée agent / dashboard / serveur |
| `MINISIEM_SERVER_URL` | `http://127.0.0.1:8000` | URL utilisée par l'agent, le dashboard, le simulateur |
| `MINISIEM_HOST` / `MINISIEM_PORT` | `127.0.0.1` / `8000` | écoute du serveur |
| `MINISIEM_DB_PATH` | `data/siem.db` | base SQLite |
| `MINISIEM_WINDOW_SECONDS` | `60` | fenêtre de corrélation |
| `MINISIEM_FAIL_THRESHOLD` | `5` | échecs pour `brute_force` |
| `MINISIEM_SPRAY_USER_THRESHOLD` | `4` | comptes distincts pour `password_spray` |
| `MINISIEM_ALERT_GAP_SECONDS` | `300` | silence après lequel une attaque crée une nouvelle alerte |
| `MINISIEM_LOG_LEVEL` | `INFO` | niveau de logs |

## Structure du projet

```
minisiem/
├── __main__.py          # CLI : server | agent | dashboard | simulate | init-db
├── config.py            # configuration (env / .env)
├── timeutil.py
├── simulator.py         # scénarios d'attaque synthétiques
├── agent/
│   ├── parser.py        # XML Windows → format normalisé
│   └── windows_agent.py # collecte wevtutil, bookmark, envoi par lots
├── server/
│   ├── app.py           # API FastAPI
│   ├── schemas.py       # modèles pydantic
│   ├── detection.py     # moteur et règles de corrélation
│   └── database.py      # SQLite + migrations versionnées
└── dashboard/
    └── app.py           # dashboard Streamlit
tests/                   # pytest : parser, détection, API, migration
```

## Tests

```powershell
pip install -r requirements-dev.txt
python -m pytest
```

## Ajouter une règle de détection

1. Déclarez-la dans `RULES` ([minisiem/server/detection.py](minisiem/server/detection.py)).
2. Écrivez une fonction qui renvoie une liste de `Finding` ; ajoutez-la à `IP_RULES`
   (évaluée par couple hôte/IP) ou `EVENT_RULES` (évaluée par événement).
3. Ajoutez un test dans `tests/test_detection.py` et un scénario dans `simulator.py`.

## Sécurité et limites

- Définissez toujours `MINISIEM_API_KEY` avant d'exposer le serveur hors de `127.0.0.1`,
  et placez-le derrière un reverse proxy HTTPS (nginx, Caddy) : la clé circule en clair
  sinon.
- SQLite convient à quelques machines ; au-delà, prévoir PostgreSQL.
- Les règles sont volontairement simples (seuils fixes) : ajustez-les à votre
  environnement pour limiter les faux positifs.

## Feuille de route

- Événements supplémentaires : 4740 (verrouillage), 4720/4732 (création de compte,
  ajout à un groupe admin), 1102 (effacement du journal).
- Notifications (e-mail, Slack, webhook) sur les alertes critiques.
- Agent installable comme service Windows.
- Export des alertes (CSV, Sigma), rétention et purge automatique.
