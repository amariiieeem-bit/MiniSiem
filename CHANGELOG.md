# Changelog

Format inspiré de [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/) ; les versions
suivent le [versionnage sémantique](https://semver.org/lang/fr/).

## [2.2.0] - 2026-11-26

### Ajouté
- **Thème clair** pour le dashboard, en plus du thème sombre. Le choix se fait dans le
  menu ⋮ → *Settings* ; par défaut le dashboard suit le réglage clair/sombre du système.
  Toutes les couleurs personnalisées (cartes, en-tête, graphiques, tableaux, logo)
  suivent le thème actif.
- Nouvelle identité visuelle : logo hexagonal « radar », bannière du README, icône par
  règle de détection, dégradé de marque cyan → bleu → violet.

### Modifié
- La légende du graphique des connexions est placée au-dessus du graphique.
- L'indicateur d'exécution de Streamlit est masqué (il clignotait à chaque
  rafraîchissement automatique).

## [2.1.0] - 2026-11-26

### Ajouté
- **Nouveaux événements Windows** : 4740 (verrouillage de compte), 4720 / 4726 (création
  et suppression de compte), 4728 / 4732 / 4756 (ajout à un groupe), 1102 (effacement
  du journal Sécurité).
- **5 nouvelles règles** : `account_lockout`, `account_created`,
  `privileged_group_change`, `new_account_made_admin` (corrélation par SID, critique)
  et `audit_log_cleared` (critique).
- **Enquête** : route `GET /api/v1/alerts/{id}/events` et panneau du dashboard avec les
  événements à l'origine de chaque alerte.
- **Triage** : assignation et notes d'analyste sur les alertes (`PATCH` partiel).
- **Export CSV** des alertes (`GET /api/v1/alerts/export.csv` et bouton du dashboard).
- **Notifications webhook** (Slack, Discord, Teams, Mattermost) pour les nouvelles alertes
  graves.
- **IP de confiance** (`MINISIEM_ALLOWLIST_IPS`, IP seules ou plages CIDR).
- **Rétention** automatique (`MINISIEM_RETENTION_DAYS`) ; les alertes non résolues sont
  toujours conservées.
- Commande `python -m minisiem start` : serveur et dashboard en une commande.
- Dockerfile et `docker-compose.yml`.
- Scripts PowerShell : installation de l'agent au démarrage (tâche planifiée SYSTEM),
  désinstallation, activation de l'audit Windows.
- Simulateur : scénarios `persistence` et `log-clear` ; le scénario `lockout` inclut
  l'événement 4740.
- Documentation : guide des détections et architecture (`docs/`), CHANGELOG.
- CI : vérification des 10 règles en bout en bout et construction de l'image Docker.

### Modifié
- Schéma de base v3 (migration automatique depuis v1 et v2).
- Dashboard : section « Account & audit changes », événements colorés par type, colonnes
  vides masquées.
- Le scénario `new-ip` utilise une IP différente à chaque exécution.

## [2.0.0] - 2026-11-25

### Ajouté
- Restructuration en package `minisiem` avec CLI unique.
- Authentification par clé API, validation stricte, API versionnée `/api/v1`.
- Moteur de détection modulaire : `brute_force`, `password_spray`,
  `success_after_failures`, `locked_account_access`, `new_source_ip`.
- Cycle de vie des alertes et migrations de schéma.
- Dashboard SOC (thème sombre, cartes de statistiques, triage, graphiques).
- Simulateur d'attaques, tests pytest, CI GitHub Actions.

## [1.0.0]

- Version initiale : agent, serveur FastAPI, dashboard Streamlit, détection de force
  brute.
