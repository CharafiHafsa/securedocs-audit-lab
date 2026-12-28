# SEC-006 — Politique CORS trop permissive (Cross-Origin Resource Sharing)

## 1. Informations générales

- **ID :** SEC-006
- **Titre :** Politique CORS trop permissive permettant l'acceptation d'origines externes non fiables
- **Catégorie OWASP :** A05:2021 – Security Misconfiguration
- **CWE :** CWE-942 – Permissive Cross-domain Policy with Untrusted Domains
- **Composant concerné :** Configuration CORS de l'API REST
- **Endpoint testé :** `GET /api/resources/{id}/file`
- **Méthodes testées :** OPTIONS, GET
- **Outil :** Burp Suite Community Edition – Repeater
- **Statut :** Configuration permissive confirmée
- **Sévérité estimée :** Moyenne (Medium), à confirmer selon le contexte d'exploitation
- **STRIDE :** Information Disclosure (STR-10)

## 2. Description de la vulnérabilité

L'application présente une politique CORS trop permissive. Lors des tests, le serveur a accepté plusieurs origines externes arbitraires et les a reproduites directement dans l'en-tête HTTP `Access-Control-Allow-Origin`.

Les tests ont notamment montré que le serveur retourne les en-têtes suivants :

- `Access-Control-Allow-Origin` : reprend l'origine externe fournie par le client.
- `Access-Control-Allow-Credentials: true` : autorise les requêtes CORS avec credentials.
- `Access-Control-Allow-Headers` : autorise notamment les en-têtes `authorization` et `content-type`.
- `Access-Control-Allow-Methods` : autorise la méthode `GET` lors du preflight testé.

Cette configuration peut permettre à des applications web hébergées sur des origines non fiables d'effectuer des requêtes cross-origin et, lorsque les conditions du navigateur sont réunies, de lire les réponses de l'API.

## 3. Scénarios de reproduction

Les tests ont été réalisés sur l'environnement local de l'application avec Burp Suite Repeater.

### Test 1 — Vérification d'une origine externe

**Requête envoyée :**

```http
OPTIONS /api/resources HTTP/1.1
Host: localhost:8080
Origin: https://evil.example
Access-Control-Request-Method: GET
Access-Control-Request-Headers: authorization,content-type
```

**Résultat obtenu :**

```http
HTTP/1.1 200
Access-Control-Allow-Origin: https://evil.example
Access-Control-Allow-Methods: GET
Access-Control-Allow-Headers: authorization, content-type
Access-Control-Allow-Credentials: true
```

**Observation :**

Le serveur accepte l'origine `https://evil.example` et retourne explicitement cette origine dans `Access-Control-Allow-Origin`.

**Conclusion :** une origine externe non déclarée comme fiable est acceptée par la politique CORS.

### Test 2 — Vérification avec une deuxième origine externe

Afin de vérifier si le comportement dépendait d'une origine particulière, une deuxième requête a été envoyée.

**Requête envoyée :**

```http
OPTIONS /api/resources HTTP/1.1
Host: localhost:8080
Origin: https://attacker.example
Access-Control-Request-Method: GET
Access-Control-Request-Headers: authorization,content-type
```

**Résultat obtenu :**

```http
HTTP/1.1 200
Access-Control-Allow-Origin: https://attacker.example
Access-Control-Allow-Methods: GET
Access-Control-Allow-Headers: authorization, content-type
Access-Control-Allow-Credentials: true
```

**Observation :**

Le serveur accepte également cette deuxième origine et la reproduit dans sa réponse.

**Conclusion :** le comportement observé indique que la politique CORS ne limite pas les origines à une liste de domaines de confiance.

### Test 3 — Vérification sur un endpoint authentifié de téléchargement

Une requête GET authentifiée a ensuite été envoyée vers l'endpoint de téléchargement d'un document.

**Requête envoyée :**

```http
GET /api/resources/11/file HTTP/1.1
Host: localhost:8080
Authorization: Bearer <TOKEN>
Origin: https://attacker.example
```

**Résultat obtenu :**

- Code HTTP : `200 OK`.
- `Access-Control-Allow-Origin: https://attacker.example`
- `Access-Control-Allow-Credentials: true`
- `Content-Type: application/octet-stream`
- `Content-Length: 81`

Le corps de la réponse contenait le fichier de test :

```text
THIS IS A TEST FILE.
IT IS NOT A PDF DOCUMENT.
STR-05 CONTENT VALIDATION TEST.
```

**Observation :**

La politique CORS permissive est également appliquée à une réponse authentifiée contenant le contenu d'un document.

**Conclusion :** le comportement ne concerne pas uniquement les requêtes preflight OPTIONS ; il est également observé sur un endpoint protégé qui retourne des données.

## 4. Impact potentiel

Une politique CORS trop permissive peut augmenter le risque d'exposition des données de l'application lorsque les conditions nécessaires à une exploitation dans un navigateur sont réunies.

Les impacts potentiels sont :

- **Accès cross-origin non souhaité :** des origines externes peuvent être autorisées à lire certaines réponses de l'API.
- **Exposition de documents :** des réponses contenant des fichiers ou des informations confidentielles pourraient être accessibles depuis une application web externe si celle-ci dispose d'un moyen légitime d'obtenir et de transmettre un token valide.
- **Augmentation de la surface d'attaque :** la confiance accordée à des origines non contrôlées facilite certains scénarios d'attaque côté navigateur.
- **Risque pour la confidentialité :** des données protégées pourraient être exposées dans un contexte où le navigateur transmet une authentification valide.

**Limite de validation :**

Les tests ont été réalisés avec Burp Suite Repeater. Cet outil ne reproduit pas les mécanismes de sécurité CORS appliqués par les navigateurs.

L'accès effectif aux données depuis un site externe malveillant n'a donc pas été démontré. En particulier, la récupération automatique d'un JWT Bearer par un domaine externe n'a pas été établie.

La vulnérabilité confirmée à ce stade concerne la configuration CORS trop permissive côté serveur.

## 5. Classification et sévérité

| Critère | Évaluation |
|---|---|
| Confidentialité | Risque potentiel modéré |
| Intégrité | Aucun impact direct démontré |
| Disponibilité | Aucun impact direct démontré |
| Configuration CORS | Trop permissive |
| Exploitation depuis un navigateur | Non démontrée |
| Sévérité estimée | Moyenne (Medium) |

La sévérité est provisoirement estimée à **Medium** en raison de l'acceptation d'origines arbitraires et de l'autorisation des credentials sur des endpoints authentifiés.

Une réévaluation sera nécessaire après validation dans un navigateur réel et analyse du mécanisme de stockage et de transmission des JWT.

## 6. Recommandations de remédiation

Les mesures suivantes sont recommandées :

1. Définir une liste blanche explicite des origines autorisées.
2. Ne jamais refléter automatiquement toute valeur reçue dans l'en-tête `Origin`.
3. Autoriser uniquement les domaines réellement nécessaires au fonctionnement de l'application.
4. Limiter les méthodes HTTP autorisées aux méthodes nécessaires.
5. Limiter les en-têtes autorisés aux seuls en-têtes nécessaires, notamment `Authorization` si son utilisation est justifiée.
6. Désactiver `Access-Control-Allow-Credentials` si l'application n'a pas besoin de requêtes CORS avec credentials.
7. Vérifier que les règles CORS sont appliquées de manière cohérente à tous les endpoints de l'API.
8. Éviter de considérer CORS comme un mécanisme d'authentification ou de contrôle d'accès : les autorisations doivent rester appliquées côté serveur.

### Exemple de politique recommandée

Pour une application qui n'autorise que son interface officielle, une configuration restrictive peut être définie :

```text
Allowed Origins:
https://app.example.com

Allowed Methods:
GET, POST, PUT, DELETE

Allowed Headers:
Authorization, Content-Type

Allow Credentials:
Selon le besoin réel de l'application
```

Les valeurs ci-dessus sont des exemples à adapter aux origines et aux fonctionnalités réellement utilisées par SecureDocs.

## 7. Résultat attendu après correction

Après remédiation :

- Les origines non autorisées doivent être rejetées.
- Le serveur ne doit plus refléter automatiquement une origine arbitraire.
- Les méthodes et les en-têtes autorisés doivent être limités au strict nécessaire.
- Les endpoints authentifiés doivent appliquer une politique CORS restrictive.
- Les requêtes provenant des origines légitimes doivent continuer à fonctionner.

**Exemple de résultat attendu pour une origine non autorisée :**

```http
OPTIONS /api/resources HTTP/1.1
Host: localhost:8080
Origin: https://attacker.example
Access-Control-Request-Method: GET
```

La réponse ne doit pas contenir :

```http
Access-Control-Allow-Origin: https://attacker.example
```

## 8. Preuves associées

Les preuves doivent être conservées dans le répertoire :

`security-audit/07-findings/confirmed/SEC-006-CORS-misconfiguration/evidence/`

Fichiers recommandés :

- `01-cors-evil-origin.png` — Acceptation de la première origine externe.
- `02-cors-attacker-origin.png` — Acceptation d'une deuxième origine externe.
- `03-cors-authenticated-file-download.png` — Réponse authentifiée avec en-têtes CORS permissifs et contenu du fichier.

## 9. Conclusion

La vulnérabilité SEC-006 est confirmée au niveau de la configuration CORS.

Trois scénarios réalisés avec Burp Suite ont démontré que l'application accepte plusieurs origines externes arbitraires, autorise l'en-tête `Authorization` et retourne des en-têtes CORS permissifs sur une réponse authentifiée contenant un document.

Cette configuration peut faciliter l'exposition de données à travers des applications web externes lorsque les conditions d'exploitation côté navigateur sont réunies.

La correction doit reposer sur une politique CORS restrictive, fondée sur une liste blanche d'origines de confiance et sur le principe du moindre privilège.

**Statut final : Configuration CORS permissive confirmée — Exploitation effective depuis un navigateur non démontrée — Remédiation à effectuer par le membre chargé de la correction.**