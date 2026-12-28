
# SecureDocs — Architecture et frontières de confiance

## 1. Présentation générale

SecureDocs est une application web de gestion documentaire développée avec Spring Boot. Elle expose des API REST permettant l'authentification des utilisateurs, la gestion des documents et l'administration de la plateforme.

L'application utilise notamment Spring Security, JWT, une base de données et des mécanismes de gestion et de chiffrement des données.

## 2. Composants identifiés

| Composant | Rôle |
|---|---|
| Interface web | Interface utilisateur accessible depuis le navigateur |
| AuthController | Inscription et authentification |
| SecurityConfig | Configuration de la sécurité et des accès |
| ResourceController | Gestion des documents |
| AdminController | Fonctionnalités d'administration |
| UserRepository | Accès aux données des utilisateurs |
| DocRepository | Accès aux métadonnées des documents |
| Crypto | Fonctions cryptographiques |
| Base de données | Stockage des données applicatives |
| Stockage documentaire | Stockage des fichiers |
| Spring Boot Actuator | Supervision et exposition d'informations internes |
| OpenAPI / Swagger | Documentation des API REST |

Les rôles exacts et les interactions entre ces composants devront être confirmés par l'analyse du code source.

## 3. Flux fonctionnels

### 3.1 Authentification

1. L'utilisateur accède à l'interface web.
2. Il soumet ses identifiants à `/api/auth/login`.
3. L'application traite la demande via AuthController.
4. L'application vérifie les informations d'authentification.
5. Un mécanisme JWT est utilisé pour les requêtes authentifiées.

### 3.2 Gestion documentaire

1. L'utilisateur envoie une requête vers `/api/resources`.
2. La requête traverse les mécanismes de sécurité.
3. ResourceController traite l'opération demandée.
4. Les repositories accèdent aux données nécessaires.
5. Les fichiers sont gérés par le mécanisme de stockage documentaire.

### 3.3 Administration

Les fonctionnalités administratives sont exposées notamment par :

- `/api/admin/users`
- `/api/admin/resources`
- `/api/admin/resources/{id}`
- `/api/admin/stats`

Ces routes nécessitent une vérification particulière des contrôles d'accès et des privilèges.

### 3.4 Supervision

Les endpoints Actuator identifiés comprennent :

- `/actuator`
- `/actuator/health`
- `/actuator/env`
- `/actuator/configprops`
- `/actuator/loggers`
- `/actuator/metrics`
- `/actuator/mappings`
- `/actuator/scheduledtasks`

Plusieurs de ces endpoints ont répondu HTTP 200 sans authentification lors de la reconnaissance.

## 4. Frontières de confiance

| Zone | Description | Niveau de confiance |
|---|---|---|
| Navigateur utilisateur | Requêtes et données fournies par l'utilisateur | Non fiable |
| API REST | Point d'entrée vers les fonctionnalités applicatives | À contrôler |
| Couche métier | Contrôleurs et traitements applicatifs | Zone interne |
| Base de données | Stockage des informations applicatives | Zone sensible |
| Stockage documentaire | Conservation des fichiers | Zone sensible |
| Endpoints Actuator | Informations internes de supervision | Zone privilégiée |

## 5. Actifs sensibles

- Identifiants et mots de passe des utilisateurs.
- Tokens JWT et secret de signature.
- Clé de chiffrement des données.
- Informations personnelles des utilisateurs.
- Documents et fichiers téléversés.
- Métadonnées documentaires.
- Informations de connexion à la base de données.
- Comptes et fonctionnalités administratives.
- Configuration interne de l'application.

## 6. Surfaces d'attaque identifiées

- Authentification et inscription.
- Gestion des sessions et des tokens JWT.
- Contrôle d'accès aux documents.
- Téléversement et téléchargement de fichiers.
- Modification et suppression des documents.
- Endpoints administratifs.
- Endpoints Actuator.
- Documentation OpenAPI et Swagger.
- Configuration de Spring Security.
- Accès à la base de données.

## 7. Points restant à vérifier

- Vérification de l'isolation des documents entre utilisateurs.
- Vérification des contrôles d'accès administratifs.
- Vérification de la validation des fichiers téléversés.
- Vérification de la signature et de la validation des JWT.
- Vérification des protections contre les accès directs non autorisés.
- Vérification de la gestion des erreurs et des informations divulguées.
- Vérification de la configuration des endpoints Actuator.

## 8. Limites du modèle

Ce document représente une première modélisation fondée sur la structure du projet et les résultats de reconnaissance.

Les interactions exactes, les mécanismes de stockage, les règles d'autorisation et les frontières réseau devront être confirmés par l'analyse du code et les tests techniques.
