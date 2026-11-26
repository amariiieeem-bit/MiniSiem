# Guide des détections

Ce guide décrit chaque règle de Mini-SIEM : ce qu'elle détecte, sa logique exacte, les
faux positifs connus et la conduite à tenir quand elle se déclenche. Les seuils cités
sont les valeurs par défaut ; ils se règlent dans `.env` (voir le README).

Toutes les règles sont évaluées à chaque lot d'événements reçu. Une nouvelle
occurrence de la même activité (même règle, même machine, même IP ou utilisateur)
**met à jour** l'alerte ouverte tant qu'il ne s'écoule pas plus de 5 minutes sans
activité (`MINISIEM_ALERT_GAP_SECONDS`). Une alerte résolue n'est jamais rouverte : une
nouvelle activité crée une nouvelle alerte.

| Sévérité | Signification | Délai de prise en charge conseillé |
|---|---|---|
| **critical** | compromission probable | immédiat |
| **high** | attaque en cours | dans l'heure |
| **medium** | activité anormale à vérifier | dans la journée |
| **low** | information, contexte | revue périodique |

---

## Attaques sur l'authentification

### `brute_force` · high · [T1110.001](https://attack.mitre.org/techniques/T1110/001/)

**Ce qu'elle détecte** : un attaquant essaie de nombreux mots de passe sur un ou
quelques comptes.

**Logique** : au moins **5 échecs** de connexion (4625) depuis la **même IP** sur la
**même machine** en **60 s**, visant moins de 4 comptes différents (au-delà, c'est
`password_spray`).

**Faux positifs** : un service ou une tâche planifiée avec un mot de passe périmé ; un
utilisateur qui se trompe plusieurs fois ; un scanner de vulnérabilités autorisé.
Ajoutez les IP légitimes à `MINISIEM_ALLOWLIST_IPS`.

**Conduite à tenir**
1. Ouvrir l'alerte et consulter les preuves : comptes visés, rythme, type de connexion
   (10 = Bureau à distance, 3 = réseau).
2. Vérifier si l'IP est interne (poste mal configuré) ou externe (attaque).
3. IP externe : la bloquer sur le pare-feu ; si le Bureau à distance est exposé sur
   Internet, le placer derrière un VPN.
4. Vérifier qu'aucune alerte `success_after_failures` n'existe pour cette IP.

### `password_spray` · high · [T1110.003](https://attack.mitre.org/techniques/T1110/003/)

**Ce qu'elle détecte** : l'attaquant essaie un ou deux mots de passe courants sur
beaucoup de comptes, pour passer sous les seuils de verrouillage.

**Logique** : échecs depuis la même IP sur la même machine visant **au moins 4 comptes
différents** en 60 s, quel que soit le nombre total d'échecs.

**Faux positifs** : serveur partagé (proxy, NAT, bastion) derrière lequel plusieurs
utilisateurs se trompent en même temps. Rare sur une fenêtre de 60 s.

**Conduite à tenir**
1. Lister les comptes visés (preuves de l'alerte) : la présence de comptes inexistants
   (`unknown_user`) indique une liste de noms devinés.
2. Bloquer l'IP.
3. Forcer le changement de mot de passe des comptes visés qui ont un mot de passe faible.

### `success_after_failures` · critical · [T1110](https://attack.mitre.org/techniques/T1110/)

**Ce qu'elle détecte** : l'attaque par force brute ou spraying **a réussi**.

**Logique** : quand `brute_force` ou `password_spray` est actif pour une IP, une
connexion réussie (4624) depuis cette même IP, **postérieure au premier échec** de la
rafale, déclenche cette alerte. Une connexion réussie *avant* les échecs ne compte pas.

**Faux positifs** : l'utilisateur légitime qui s'est trompé plusieurs fois puis a tapé
le bon mot de passe depuis son poste. Vérifiez avec lui.

**Conduite à tenir** : traiter comme une compromission.
1. Désactiver le compte ou réinitialiser son mot de passe immédiatement.
2. Fermer les sessions ouvertes (`query session` / `logoff`).
3. Rechercher ce qu'a fait le compte ensuite : créations de comptes, ajouts à des
   groupes, effacement du journal (les autres règles de ce guide).
4. Isoler la machine du réseau si une activité suspecte est confirmée.

### `locked_account_access` · medium · [T1110](https://attack.mitre.org/techniques/T1110/)

**Logique** : échecs de connexion dont le motif est `account_locked` (statut
`0xC0000234`) : quelqu'un continue d'essayer un compte déjà verrouillé.

**Faux positifs** : un appareil (téléphone, lecteur réseau) qui garde un ancien mot de
passe en mémoire et réessaie en boucle.

**Conduite à tenir** : identifier la source des tentatives (IP, poste dans les preuves).
Si elle est inconnue, la bloquer et prévenir le titulaire du compte.

### `account_lockout` · medium · [T1110](https://attack.mitre.org/techniques/T1110/)

**Logique** : événement 4740, un compte vient d'être verrouillé par la stratégie de
verrouillage. Le champ *Target* indique la machine d'où venaient les échecs.

**Conduite à tenir** : contacter l'utilisateur. S'il n'est pas à l'origine des échecs,
examiner la machine source et chercher une alerte `brute_force` associée.

### `new_source_ip` · low · [T1078](https://attack.mitre.org/techniques/T1078/)

**Ce qu'elle détecte** : un compte valide utilisé depuis un endroit inhabituel, ce qui
peut signaler des identifiants volés.

**Logique** : connexion réussie d'un utilisateur depuis une IP **jamais vue pour lui**
sur cette machine, alors qu'on lui connaît déjà d'autres IP. Les IP locales
(`127.0.0.1`, `::1`) et les IP de confiance sont ignorées. La première IP d'un
utilisateur ne déclenche rien : il faut un historique.

**Faux positifs** : fréquents (télétravail, Wi-Fi, IP dynamiques). D'où la sévérité
*low* : cette alerte apporte surtout du contexte aux autres.

**Conduite à tenir** : vérifier avec l'utilisateur. Escalader si d'autres alertes
concernent le même compte.

---

## Persistance et élévation de privilèges

### `account_created` · medium · [T1136.001](https://attack.mitre.org/techniques/T1136/001/)

**Logique** : événement 4720, création d'un compte utilisateur. Le champ *Actor* indique
qui l'a créé.

**Faux positifs** : arrivée d'un collaborateur, création par l'équipe informatique.
Rapprocher des demandes de création connues.

**Conduite à tenir** : confirmer que la création était prévue. Sinon, désactiver le
compte et enquêter sur le compte créateur.

### `privileged_group_change` · high · [T1098](https://attack.mitre.org/techniques/T1098/)

**Logique** : événements 4728, 4732 ou 4756, ajout d'un membre à un groupe à privilèges.
Groupes surveillés (noms anglais et français) : Administrators / Administrateurs,
Domain Admins, Enterprise Admins, Schema Admins, Backup Operators,
Remote Desktop Users.

**Faux positifs** : changement de poste ou dépannage ponctuel par l'équipe informatique.

**Conduite à tenir** : vérifier qui a fait l'ajout (*Actor*) et pourquoi. Sans
justification, retirer le membre du groupe et enquêter sur l'auteur.

### `new_account_made_admin` · critical · [T1136.001](https://attack.mitre.org/techniques/T1136/001/)

**Ce qu'elle détecte** : la technique classique de persistance d'un attaquant, qui crée
un compte à lui puis lui donne les droits d'administrateur.

**Logique** : corrélation entre un ajout à un groupe à privilèges et une création de
compte (4720) **du même compte** sur la même machine dans les **24 heures**
précédentes. Les deux événements sont rapprochés par **SID** : pour les comptes locaux,
Windows n'écrit pas le nom du membre dans l'événement 4732, seulement son SID.

**Faux positifs** : création d'un compte administrateur légitime. Ces créations devraient
être rares et tracées par une demande.

**Conduite à tenir** : traiter comme une compromission.
1. Désactiver le compte créé.
2. Examiner le compte créateur (*Actor*) : il est probablement compromis.
3. Rechercher une alerte `audit_log_cleared` sur la même machine.

---

## Défense contre la détection

### `audit_log_cleared` · critical · [T1070.001](https://attack.mitre.org/techniques/T1070/001/)

**Ce qu'elle détecte** : quelqu'un a effacé le journal Sécurité, en général pour cacher
ce qu'il vient de faire.

**Logique** : événement 1102, que Windows écrit toujours, même quand la stratégie
d'audit est désactivée. Le champ *Actor* donne le compte responsable.

**Faux positifs** : très rares. Un administrateur peut vider le journal lors d'une
maintenance, mais c'est une mauvaise pratique.

**Conduite à tenir**
1. Considérer la machine comme compromise tant que le contraire n'est pas démontré.
2. Les événements reçus par Mini-SIEM **avant** l'effacement sont conservés côté
   serveur : les examiner (connexions, créations de comptes juste avant).
3. Interroger le compte responsable ; isoler la machine si l'action n'est pas justifiée.

---

## Couverture MITRE ATT&CK

| Tactique | Techniques couvertes |
|---|---|
| Accès aux identifiants (Credential Access) | T1110, T1110.001, T1110.003 |
| Accès initial / persistance (comptes valides) | T1078 |
| Persistance | T1136.001, T1098 |
| Défense contre la détection (Defense Evasion) | T1070.001 |
