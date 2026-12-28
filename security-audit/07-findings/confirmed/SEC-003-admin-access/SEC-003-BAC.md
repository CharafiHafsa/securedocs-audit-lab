# SEC-003 — Accès non autorisé aux fonctionnalités administrateur (Broken Access Control)

## 1. Informations générales

- **ID :** SEC-003
- **Titre :** Accès aux endpoints administrateur avec un compte utilisateur standard
- **Catégorie OWASP :** A01 — Broken Access Control
- **CWE :** CWE-862 — Missing Authorization
- **Endpoints concernés :**
  - `GET /api/admin/users`
  - `GET /api/admin/stats`
  - `GET /api/admin/resources`
- **Outil :** Burp Suite Community Edition
- **Statut :** Confirmed
- **Gravité :** High (provisoire)
- **Catégorie STRIDE :** STR-13 — Elevation of Privilege

## 2. Description

L'application SecureDocs expose plusieurs endpoints destinés aux fonctionnalités administrateur.

Les tests réalisés démontrent qu'un utilisateur authentifié avec un compte standard (rôle `USER`) peut accéder à ces endpoints en utilisant son propre JWT, sans disposer du rôle `ADMIN`.

Les trois endpoints testés retournent une réponse HTTP `200 OK` avec un compte utilisateur standard.

Ce comportement indique que les contrôles d'autorisation basés sur les rôles sont absents ou incorrectement appliqués sur les opérations concernées.

## 3. Scénario de reproduction

1. Un utilisateur se connecte avec un compte standard disposant du rôle `USER`.
2. Il récupère son propre JWT après authentification.
3. Il ouvre Burp Suite Community Edition et utilise Repeater.
4. Il envoie les requêtes suivantes en conservant le JWT de l'utilisateur standard.

### 3.1 Consultation de la liste des utilisateurs

**Requête :**

`GET /api/admin/users`

**Résultat :**

Le serveur retourne une réponse HTTP `200 OK` et permet à l'utilisateur standard de consulter la liste des utilisateurs.

### 3.2 Consultation des statistiques administratives

**Requête :**

`GET /api/admin/stats`

**Résultat :**

Le serveur retourne une réponse HTTP `200 OK` avec un compte utilisateur standard.

L'utilisateur peut ainsi accéder aux statistiques normalement réservées aux fonctionnalités administrateur.

### 3.3 Consultation des ressources administratives

**Requête :**

`GET /api/admin/resources`

**Résultat :**

Le serveur retourne une réponse HTTP `200 OK` avec un compte utilisateur standard.

L'utilisateur peut ainsi accéder à l'endpoint de consultation des ressources administratives.

## 4. Preuves techniques

| Endpoint | Méthode | Identité utilisée | Réponse |
|---|---|---|---|
| `/api/admin/users` | GET | USER | HTTP 200 OK |
| `/api/admin/stats` | GET | USER | HTTP 200 OK |
| `/api/admin/resources` | GET | USER | HTTP 200 OK |

**Environnement de test :**
- Application : SecureDocs, environnement local.
- Outil : Burp Suite Community Edition.
- Authentification : JWT valide d'un utilisateur standard.
- Rôle du compte : `USER`.

**Preuves à conserver :**
- Captures Burp Suite des trois requêtes et réponses.
- Copies des réponses HTTP, avec les données personnelles et les informations sensibles masquées.

## 5. Impact

Cette vulnérabilité permet à un utilisateur standard d'accéder à des fonctionnalités qui devraient être réservées à un administrateur.

Les conséquences potentielles sont :

- **Divulgation d'informations :** consultation de la liste des utilisateurs et de données administratives.
- **Exposition des ressources :** accès aux informations relatives aux documents gérés par l'administration.
- **Atteinte à la séparation des privilèges :** absence de distinction effective entre les permissions d'un utilisateur standard et celles d'un administrateur.

Selon la sensibilité des informations retournées, cette vulnérabilité peut faciliter d'autres attaques, notamment le ciblage de comptes utilisateurs.

## 6. Recommandations

- Appliquer un contrôle d'autorisation basé sur les rôles pour tous les endpoints administrateur.
- Réserver explicitement les routes `/api/admin/**` aux utilisateurs disposant du rôle `ADMIN`.
- Vérifier les permissions côté serveur, et ne jamais se fier uniquement à la visibilité des fonctionnalités dans l'interface utilisateur.
- Centraliser les règles d'autorisation dans la configuration Spring Security et/ou utiliser les annotations de sécurité adaptées sur les méthodes concernées.
- Ajouter des tests automatisés vérifiant qu'un compte `USER` reçoit une réponse `403 Forbidden` lorsqu'il tente d'accéder aux endpoints administrateur.
- Vérifier qu'un compte `ADMIN` conserve l'accès légitime à ces fonctionnalités après correction.

## 7. Validation

- **Résultat :** vulnérabilité reproduite sur les trois endpoints administrateur testés.
- **Faux positif :** Non.
- **Justification :** les trois requêtes ont retourné HTTP `200 OK` en utilisant le JWT valide d'un compte standard disposant du rôle `USER`.
- **Conclusion :** les contrôles d'autorisation administrateur ne sont pas correctement appliqués sur les endpoints testés.
- **Statut :** Confirmed — à corriger et à retester après remédiation.