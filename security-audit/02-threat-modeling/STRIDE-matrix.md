
# SecureDocs — Matrice d'analyse des menaces STRIDE

## 1. Objectif

Cette matrice identifie les menaces de sécurité pouvant affecter SecureDocs à partir de son architecture et de ses surfaces d'attaque.

La méthode STRIDE classe les menaces en six catégories :

- Spoofing : usurpation d'identité.
- Tampering : modification non autorisée des données.
- Repudiation : impossibilité de prouver une action.
- Information Disclosure : divulgation d'informations sensibles.
- Denial of Service : indisponibilité du service.
- Elevation of Privilege : élévation de privilèges.

Les scénarios présentés sont des hypothèses à vérifier pendant l'audit. Ils ne constituent pas tous des vulnérabilités confirmées.

## 2. Matrice STRIDE

| ID | Catégorie | Actif concerné | Menace | Scénario d'attaque | Impact potentiel | Contrôle à vérifier |
|---|---|---|---|---|---|---|
| STR-01 | Spoofing | Comptes utilisateurs | Usurpation d'identité | Un attaquant tente d'utiliser un JWT falsifié, expiré ou appartenant à un autre utilisateur. | Accès au compte d'une victime. | Validation de signature, expiration et claims JWT. |
| STR-02 | Spoofing | Authentification | Attaque sur les identifiants | Un attaquant effectue des tentatives répétées de connexion. | Compromission de comptes utilisateurs. | Limitation des tentatives et protection contre les attaques automatisées. |
| STR-03 | Tampering | Documents | Modification non autorisée | Un utilisateur tente de modifier un document appartenant à un autre utilisateur en changeant son identifiant. | Altération ou perte de documents. | Contrôle de propriété côté serveur. |
| STR-04 | Tampering | Documents | Suppression non autorisée | Un utilisateur tente de supprimer le document d'un autre utilisateur. | Perte de données. | Vérification des autorisations avant suppression. |
| STR-05 | Tampering | Fichiers téléversés | Fichier malveillant ou non conforme | Un utilisateur soumet un fichier dont le type réel ne correspond pas au type annoncé. | Stockage ou traitement de contenu dangereux. | Validation du type réel, taille, extension et contenu des fichiers. |
| STR-06 | Repudiation | Actions utilisateurs | Absence de traçabilité | Un utilisateur réalise une opération sensible sans qu'une trace suffisante soit conservée. | Difficulté à attribuer une action ou enquêter sur un incident. | Journalisation des événements et protection des journaux. |
| STR-07 | Repudiation | Administration | Absence de preuve des actions administratives | Un administrateur supprime un utilisateur ou un document sans journal d'audit exploitable. | Difficulté d'investigation et de responsabilité. | Journalisation des actions administratives. |
| STR-08 | Information Disclosure | Configuration | Exposition des informations internes | Un utilisateur non authentifié consulte les endpoints Actuator. | Divulgation d'informations sur l'environnement et la configuration. | Authentification, restriction réseau et désactivation des endpoints inutiles. |
| STR-09 | Information Disclosure | Données utilisateurs | Accès aux données d'un autre utilisateur | Un utilisateur tente de consulter un document ou des métadonnées en changeant l'identifiant dans l'URL. | Atteinte à la confidentialité. | Contrôle d'accès objet côté serveur. |
| STR-10 | Information Disclosure | API REST | Divulgation d'informations techniques | Un attaquant consulte les messages d'erreur, les mappings ou la documentation exposée. | Facilitation de la reconnaissance et des attaques ciblées. | Gestion des erreurs et limitation des informations exposées. |
| STR-11 | Denial of Service | API REST | Saturation des ressources | Un attaquant envoie un grand nombre de requêtes ou des requêtes coûteuses. | Indisponibilité de l'application. | Rate limiting, timeouts et limites de ressources. |
| STR-12 | Denial of Service | Stockage documentaire | Saturation du stockage | Un utilisateur téléverse des fichiers volumineux ou en grand nombre. | Épuisement de l'espace disque et indisponibilité. | Limites de taille, quotas et contrôle des téléversements. |
| STR-13 | Elevation of Privilege | Fonctions administratives | Accès administratif non autorisé | Un utilisateur standard tente d'accéder aux routes `/api/admin/**`. | Prise de contrôle de fonctions privilégiées. | Contrôle des rôles côté serveur. |
| STR-14 | Elevation of Privilege | Gestion documentaire | Contournement des autorisations | Un utilisateur appelle directement une API protégée sans passer par l'interface web. | Accès ou modification d'informations non autorisés. | Autorisation vérifiée sur chaque endpoint. |

## 3. Analyse des menaces prioritaires

Les menaces suivantes sont prioritaires pour les tests techniques :

### Priorité élevée

- STR-08 : exposition des informations via Actuator.
- STR-09 : accès non autorisé aux documents d'autres utilisateurs.
- STR-13 : accès non autorisé aux fonctionnalités administratives.
- STR-01 : validation incorrecte des JWT.
- STR-03 : modification non autorisée des documents.

### Priorité moyenne

- STR-05 : validation insuffisante des fichiers.
- STR-10 : divulgation d'informations techniques.
- STR-11 : saturation des API.
- STR-12 : saturation du stockage.

### Priorité à évaluer

- STR-02 : protection contre les tentatives répétées de connexion.
- STR-06 : traçabilité des opérations.
- STR-07 : traçabilité des actions administratives.
- STR-14 : cohérence des contrôles d'autorisation.

La priorité est indicative et devra être réévaluée en fonction de la vraisemblance, de l'exposition et de l'impact démontré.

## 4. Correspondance avec les tests d'audit

| ID STRIDE | Test à réaliser | Outil envisagé |
|---|---|---|
| STR-01 | Tester les JWT invalides, expirés et modifiés. | Burp Suite |
| STR-02 | Examiner les protections contre les tentatives répétées de connexion. | Burp Suite |
| STR-03 | Tester la modification d'un document avec un autre compte. | Burp Suite |
| STR-04 | Tester la suppression d'un document avec un autre compte. | Burp Suite |
| STR-05 | Tester les validations de fichiers téléversés. | Tests manuels |
| STR-06 | Examiner les journaux d'événements. | Analyse des logs |
| STR-07 | Examiner la traçabilité des opérations administratives. | Analyse des logs |
| STR-08 | Vérifier l'exposition des endpoints Actuator. | PowerShell / Burp Suite |
| STR-09 | Tester les accès directs aux documents d'autres utilisateurs. | Burp Suite |
| STR-10 | Examiner les réponses HTTP et les messages d'erreur. | Burp Suite / OWASP ZAP |
| STR-11 | Examiner les limites de requêtes et de ressources. | Tests contrôlés |
| STR-12 | Examiner les limites de téléversement. | Tests manuels |
| STR-13 | Tester l'accès aux API administratives avec un compte standard. | Burp Suite |
| STR-14 | Tester les API directement sans utiliser l'interface web. | Burp Suite |

## 5. Conclusion

La modélisation STRIDE identifie plusieurs risques potentiels concernant l'authentification, l'autorisation, la confidentialité des documents, l'exposition de la configuration et la disponibilité de SecureDocs.

Ces menaces seront vérifiées par des tests techniques contrôlés. Seules les vulnérabilités reproduites et accompagnées de preuves seront classées comme confirmées dans le registre des vulnérabilités.

Les résultats de cette analyse serviront à orienter les phases suivantes de l'audit offensif.