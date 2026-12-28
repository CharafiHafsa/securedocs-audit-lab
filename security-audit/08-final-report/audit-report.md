---
title: "SecureDocs — Rapport d’audit de sécurité initial"
subtitle: "ENSET Mohammedia — Sécurité des applications — Version auditée : securedocs-vulnerable"
date: "Tests du 27 décembre 2026 — rapport du 28 décembre 2026"
---

# 1. Synthèse

L’application **ne doit pas être mise en production** en l’état. Un visiteur anonyme peut obtenir les secrets de l’application, et un utilisateur standard peut lire, modifier ou supprimer les documents d’autrui.

| Niveau | Vulnérabilités confirmées | Nombre |
|---|---|---|
| Critique | SEC-001 | 1 |
| Élevé | SEC-002, SEC-003, SEC-007 | 3 |
| Moyen | SEC-004, SEC-005, SEC-008 | 3 |
| Faible | SEC-006 | 1 |

S’y ajoutent trois faiblesses vues à la revue de code, **à confirmer par un test** (section 5). L’une d’elles (C-01) serait critique.

# 2. Périmètre et méthodologie

Application web locale `http://localhost:8080` : Spring Boot, Spring Security, JWT, PostgreSQL, interface JavaScript. Comptes de test USER et ADMIN. Référentiels : OWASP Top 10, OWASP API Security Top 10, WSTG ; menaces STR-01 à STR-14 (matrice STRIDE du projet).

Méthodes : reconnaissance (PowerShell), tests manuels (Burp Suite Community), DAST (ZAP 2.17.0), SAST (Semgrep 1.168.0), tests d’API (Schemathesis 4.36.5), revue ciblée du code. **Confirmé** = preuve dynamique (capture ou sortie d’outil). Les scores CVSS 3.1 sont des estimations de l’auditeur.

# 3. Matrice des vulnérabilités

| ID | Vulnérabilité | OWASP 2021 | CVSS | Gravité | Priorité |
|:--|:----------|:---|:-|:--|:-|
| SEC-001 | Actuator exposé avec secrets | A05 | 9.8 | Critique | P0 |
| SEC-002 | IDOR sur les documents | A01 | 8.8 | Élevé | P1 |
| SEC-003 | Fonctions administrateur ouvertes | A01 | 8.1 | Élevé | P1 |
| SEC-007 | Injection SQL (recherche) | A03 | 7.6 | Élevé | P1 |
| SEC-005 | Stack traces dans les erreurs | A05 | 5.3 | Moyen | P2 |
| SEC-004 | Contenu des fichiers non vérifié | A04 | 4.3 | Moyen | P2 |
| SEC-008 | CSP et anti-clickjacking absents | A05 | 4.3 | Moyen | P2 |
| SEC-006 | CORS permissif | A05 | 3.1 | Faible | P3 |

P0 : immédiatement. P1 : avant toute démonstration hors poste local. P2 : avant la livraison. P3 : durcissement.

**Impact / exploitabilité :** SEC-001, 002 et 007 touchent directement la confidentialité ; SEC-002 et 003 demandent seulement un compte ; SEC-006 dépend d’un vol préalable du jeton.

# 4. Vulnérabilités confirmées

## SEC-001 — Actuator exposé sans authentification (Critique)

**Composant :** `/actuator`, `/env`, `/configprops`, `/loggers`, `/mappings`, `/metrics`, `/scheduledtasks`. STR-08. **Vecteur :** AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H.

**Reproduction :** sans jeton, envoyer `GET /actuator/env`.

**Preuve :** HTTP 200 ; l’analyse locale indique que `JWT_SECRET`, `DATA_KEY`, `DB_PASSWORD` et `ADMIN_PASSWORD` sont présents (valeurs non reproduites). Fichiers : `01-reconnaissance/evidence/actuator/`. Cause : `exposure.include=*`, `env.show-values=always`, `/actuator/**` en `permitAll`.

**Impact :** les secrets exposés permettraient de se connecter en administrateur ou de forger des jetons. Cette exploitation n’a pas été exécutée ; le score suppose les secrets valides.

**Correction :** n’exposer que `health` ; supprimer `show-values=always` ; retirer le `permitAll` ; **changer tous les secrets** (changer `DATA_KEY` impose de rechiffrer ou supprimer les fichiers de test).

## SEC-002 — IDOR sur les documents (Élevé)

**Endpoints :** `GET`, `PUT`, `DELETE /api/resources/{id}` et `GET /{id}/file`. STR-03, 04, 09, 14. **Vecteur :** AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H.

**Reproduction :** A crée un document ; B se connecte et envoie les quatre requêtes avec l’identifiant de A et son propre jeton.

**Preuve :** 200 à la consultation, au téléchargement (74 943 octets) et à la modification ; 204 à la suppression.

![Lecture du document 1 (propriétaire : autre compte)](<../10-evidences/Screenshot 2026-12-27 183254.png>){width=6in}

![Modification du document 1](<../10-evidences/Screenshot 2026-12-27 192011.png>){width=6in}

![Suppression : DELETE /api/resources/3, réponse 204](<../10-evidences/Screenshot 2026-12-27 192549.png>){width=6in}

**Réserve :** la capture de suppression vise le document 3 (et non 1) et ne montre pas son propriétaire ; à refaire pour une preuve complète.

**Correction :** vérifier `owner.email == authentication.getName()` avant toute opération ; répondre 404.

## SEC-003 — Fonctions administrateur accessibles à un USER (Élevé)

**Endpoints :** `GET /api/admin/users`, `/stats`, `/resources`. STR-13. **Vecteur :** AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N.

**Reproduction :** avec un jeton USER, appeler les trois URL. **Preuve :** HTTP 200 (Burp, PowerShell, Schemathesis).

![Liste des utilisateurs obtenue avec un compte USER](<../10-evidences/Screenshot 2026-12-27 193018.png>){width=6in}

**Impact :** fuite des comptes et métadonnées. D’après le code, `DELETE /api/admin/resources/{id}` est aussi ouvert (non testé) ; le score l’inclut (6.5 pour la seule lecture démontrée).

**Correction :** `.requestMatchers("/api/admin/**").hasRole("ADMIN")` ; tester que USER reçoit 403.

## SEC-007 — Injection SQL dans la recherche (Élevé)

**Endpoint :** `GET /api/resources?q=`. CWE-89. **Vecteur :** AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:L.

**Reproduction :** `q=%27` donne 500 ; `q=%27%20AND%20%271%27%3D%271%27--` renvoie des documents ; avec `'1'='2'`, la liste est vide.

**Preuves concordantes :** Burp, ZAP (règle 40018, confiance *Low*, confirmée manuellement), Semgrep (`tainted-sql-string`, `ResourceController.java:54`), Schemathesis (erreur serveur).

![Condition vraie : documents retournés](<../10-evidences/Screenshot 2026-12-27 221944.png>){width=6in}

![Condition fausse : liste vide](<../10-evidences/Screenshot 2026-12-27 222046.png>){width=6in}

**Impact :** manipulation de la requête. La lecture de données d’autrui par SQL n’a pas encore été démontrée.

**Correction :** remplacer la concaténation par une requête dérivée JPA ou des paramètres liés.

## SEC-005 — Divulgation par les erreurs (Moyen)

**Composant :** toute l’API, y compris `/api/auth/login` **sans authentification**. CWE-209, STR-10. **Vecteur :** AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N.

**Reproduction :** identifiants faux (401), `/api/resources/abc/file` (400), identifiant 999999 (404), `PATCH` (405). **Preuve :** champ `trace` avec classes, méthodes et lignes.

![Stack trace sur un échec de connexion](<../10-evidences/Screenshot 2026-12-27 180233.png>){width=6in}

**Correction :** `include-stacktrace=never` et gestionnaire d’erreurs global sans détail interne.

## SEC-004 — Contenu des fichiers non vérifié (Moyen)

**Endpoint :** `POST /api/resources`. CWE-434, STR-05. **Vecteur :** AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N.

**Reproduction :** envoyer un texte nommé `doc1.pdf`. **Preuve :** 201, puis le même texte est téléchargé.

![Texte accepté comme PDF](<../10-evidences/Screenshot 2026-12-27 201953.png>){width=6in}

**Limites :** aucune exécution de code démontrée (téléchargement en pièce jointe, `nosniff`). Le fichier de 1 Mo accepté **n’est pas une faille** : la limite configurée est 10 Mo. Le scénario « vrai PDF déclaré `text/plain` » est écarté, les captures montrant un contenu texte. L’absence de quota (STR-12) reste à tester.

**Correction :** liste blanche d’extensions et contrôle de la signature du fichier.

## SEC-008 — En-têtes de protection absents (Moyen)

**Composant :** page d’accueil. **Vecteur :** AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N. **Reproduction :** `GET /` et lire les en-têtes. **Preuve :** ZAP 10038 et 10020 ; le code désactive `frameOptions` et ne définit pas de CSP.

![Alerte ZAP : CSP absente](<../10-evidences/Screenshot 2026-12-27 215457.png>){width=6in}

**Correction :** CSP `default-src 'self'` avec `frame-ancestors 'none'` ; rétablir `X-Frame-Options`.

## SEC-006 — CORS permissif (Faible)

**Composant :** toute l’API. CWE-942. **Vecteur :** AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N.

**Reproduction :** `OPTIONS /api/resources` avec `Origin: https://evil.example`. **Preuve :** origine réfléchie et `Allow-Credentials: true`.

![Origine arbitraire acceptée](<../10-evidences/Screenshot 2026-12-27 213509.png>){width=6in}

**Gravité abaissée :** le jeton est envoyé par en-tête et stocké dans `sessionStorage` ; un site tiers ne peut pas l’utiliser sans l’avoir volé. Les tests Burp ne démontrent pas une exploitation par navigateur.

**Correction :** supprimer la configuration CORS (interface et API ont la même origine) ou lister les origines autorisées.

# 5. À confirmer (revue de code, sans preuve dynamique)

| ID | Faiblesse | Test à exécuter | Correction |
|:--|:-------|:-------|:------|
| C-01 (critique potentiel) | Le client choisit son rôle à l’inscription | `POST /api/auth/register` avec `"role":"ADMIN"` | Rôle imposé par le serveur |
| C-02 (élevé potentiel) | XSS stockée : nom de document inséré par `innerHTML`, aussi dans la vue admin | Renommer en `<img src=x onerror=alert(1)>` | `textContent` et CSP |
| C-03 (moyen) | Pas de limite de tentatives ni de taille minimale du mot de passe côté serveur ; JWT de 30 jours | 20 essais erronés ; mot de passe d’un caractère ; lire `exp` | Limitation, politique, JWT de 30 min |

À vérifier aussi : accès à `/actuator/heapdump` et modification des niveaux via `/actuator/loggers`.

# 6. Alertes écartées et faux positifs

| Alerte | Décision et justification |
|:----|:---------|
| ZAP : CORS `*` | Faux positif : URL `edge-consumer-static.azureedge.net`, service tiers hors périmètre |
| ZAP : HSTS et `X-Content-Type-Options` absents | Hors périmètre : même hôte tiers ; l’application envoie `nosniff` |
| ZAP : HTTP Only Site | Limite du laboratoire local ; HTTPS obligatoire en production |
| ZAP : Actuator health | Doublon de SEC-001 ; `health` seul serait acceptable |
| ZAP : sessionStorage | Information ; aggravant si C-02 est confirmée |
| ZAP : version du serveur, informations dans l’URL, cache | Non retenues : preuve insuffisante dans les captures |
| Schemathesis ST103 | Écart de documentation OpenAPI, pas une vulnérabilité |
| Énumération de comptes | Non observée : même message pour les échecs testés |

**Contrôle efficace observé :** jeton absent, vide ou mal formé refusé (401). Jeton expiré ou signature modifiée : non testés.

# 7. Rapports par outil

**Périmètre des preuves :** les synthèses Burp et ZAP sont établies à partir des captures ; les exports natifs ne figurent pas dans l’archive.

## 7.1 Burp Suite

Authentification, rejet des jetons invalides, IDOR (SEC-002), administration (SEC-003), téléversement (SEC-004), erreurs (SEC-005), CORS (SEC-006) et SQL (SEC-007).

## 7.2 OWASP ZAP

Analyses passive et active ; 17 types d’alertes à la dernière capture : 1 élevé (SQL), des moyens (CSP, cross-domain, HTTP seul, anti-clickjacking, Actuator), puis des alertes faibles et informatives. Tri en sections 4 et 6.

![Liste des alertes ZAP](<../10-evidences/Screenshot 2026-12-27 221325.png>){width=4.5in}

## 7.3 Semgrep

10 fichiers analysés, aucune erreur, **1 résultat** (injection SQL, confirmé). Il n’a pas signalé les défauts d’autorisation ni la configuration : l’absence d’alerte ne prouve pas l’absence de faille.

## 7.4 Schemathesis

Dernière exécution : 6 opérations GET sur 12, 970 cas ; **1 erreur serveur (ST101)** et 8 statuts non documentés (ST103). Les cas enregistrés montrent des erreurs 500 sur `q` (apostrophe, octet nul), ce qui recoupe SEC-007. POST, PUT et DELETE ne sont pas couverts.

# 8. Plan de correction et validation

| Ordre | Action | Test après correction |
|:-|:---------|:---------|
| 1 | SEC-001 et C-01, rotation des secrets | Actuator sensible refusé ; rôle ADMIN ignoré |
| 2 | SEC-002, 003, 007 | 404 entre comptes ; 403 admin ; injection sans effet |
| 3 | SEC-005, C-02, SEC-008, C-03 | Pas de `trace` ; script affiché comme texte ; blocage des essais |
| 4 | SEC-004, SEC-006 | Faux PDF refusé ; origine tierce refusée |

Rejouer ensuite Burp, ZAP, Semgrep et Schemathesis sur la version `securedocs` et compléter la comparaison avant/après.

**Risques résiduels et travaux restants :** HTTPS, journal d’audit (STR-06, 07), quotas (STR-11, 12) et matrice ASVS (au moins 8 exigences).
