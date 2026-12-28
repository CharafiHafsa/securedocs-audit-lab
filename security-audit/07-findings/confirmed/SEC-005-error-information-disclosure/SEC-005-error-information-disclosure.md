# SEC-005 — Exposition de détails techniques et de stack traces dans les réponses d'erreur

## 1. Informations générales

- **ID :** SEC-005
- **Titre :** Exposition de détails techniques et de stack traces dans les réponses d'erreur
- **Catégorie OWASP :** A05:2021 – Security Misconfiguration
- **CWE :** CWE-209 – Generation of Error Message Containing Sensitive Information
- **Composant concerné :** API REST – Gestion des erreurs HTTP
- **Endpoint testé :** `GET /api/resources/{id}/file`
- **Méthodes testées :** GET, PATCH
- **Outil :** Burp Suite Community Edition – Repeater
- **Statut :** Confirmée
- **Sévérité estimée :** Moyenne (Medium)
- **STRIDE :** Information Disclosure (STR-10)

## 2. Description de la vulnérabilité

L'application retourne des informations techniques détaillées dans le corps des réponses HTTP lorsqu'une erreur survient.

Les réponses d'erreur contiennent notamment une stack trace Java complète, révélant des informations internes sur l'architecture et le fonctionnement de l'application.

Les informations observées comprennent :

- Les noms des exceptions Java et Spring déclenchées.
- Les noms des classes internes de l'application.
- Les méthodes exécutées et leurs emplacements dans le code source.
- Les composants du framework Spring MVC et Spring Security.
- Les composants internes du serveur Tomcat.
- Les détails de conversion des paramètres et des erreurs de traitement HTTP.

Cette exposition facilite la compréhension de l'architecture technique de l'application par un utilisateur distant et peut aider un attaquant à préparer des attaques plus ciblées.

## 3. Scénarios de reproduction

Les tests ont été réalisés avec Burp Suite Repeater sur l'environnement local de l'application.

### Test 1 — Accès à une ressource inexistante

**Requête envoyée :**

```http
GET /api/resources/999999/file HTTP/1.1
Host: localhost:8080
Authorization: Bearer <TOKEN>
```

**Résultat obtenu :**

- Code HTTP : `404 Not Found`
- Taille de la réponse : 17 311 octets.
- Le corps JSON contient les champs `timestamp`, `status`, `error`, `trace`, `message` et `path`.

**Informations exposées :**

La réponse révèle notamment l'exception :

`org.springframework.web.server.ResponseStatusException`

Elle expose également des références aux méthodes internes :

- `ResourceController.lambda$owned$0`
- `ResourceController.owned`
- `ResourceController.download`

La stack trace complète révèle ensuite les appels internes de Spring MVC, Spring Security et Tomcat.

**Conclusion :** une requête visant une ressource inexistante provoque une réponse contenant une stack trace détaillée.

**Preuve :** `01-stacktrace-nonexistent-id.png`

### Test 2 — Envoi d'un identifiant malformé

**Requête envoyée :**

```http
GET /api/resources/abc/file HTTP/1.1
Host: localhost:8080
Authorization: Bearer <TOKEN>
```

**Résultat obtenu :**

- Code HTTP : `400 Bad Request`
- Taille de la réponse : 18 782 octets.

**Informations exposées :**

La réponse révèle l'exception :

`MethodArgumentTypeMismatchException`

Elle indique également :

- Le paramètre concerné : `id`.
- Le type attendu : `java.lang.Long`.
- Le type de conversion effectué.
- L'exception sous-jacente : `NumberFormatException`.
- Les appels internes de Spring MVC et du serveur Tomcat.

**Conclusion :** l'envoi d'un paramètre malformé permet d'obtenir des informations détaillées sur le traitement interne des paramètres et les exceptions déclenchées.

**Preuve :** `02-stacktrace-malformed-id.png`

### Test 3 — Utilisation d'une méthode HTTP non autorisée

**Requête envoyée :**

```http
PATCH /api/resources/11/file HTTP/1.1
Host: localhost:8080
Authorization: Bearer <TOKEN>
```

**Résultat obtenu :**

- Code HTTP : `405 Method Not Allowed`
- Taille de la réponse : 16 831 octets.
- En-tête `Allow: GET`.

**Informations exposées :**

La réponse contient l'exception :

`org.springframework.web.HttpRequestMethodNotSupportedException`

Elle révèle également une stack trace complète comprenant des classes et composants internes de Spring MVC, Spring Security et Tomcat.

Le serveur refuse correctement la méthode HTTP `PATCH`, mais expose inutilement les détails de l'exception dans la réponse.

**Conclusion :** même lorsqu'une méthode HTTP non autorisée est correctement rejetée, les détails techniques de l'erreur sont exposés au client.

**Preuve :** `03-stacktrace-method-not-allowed.png`

## 4. Impact potentiel

L'exposition des stack traces peut faciliter la reconnaissance technique de l'application et réduire l'effort nécessaire pour préparer des attaques ciblées.

Les impacts potentiels sont :

- **Divulgation d'informations techniques :** identification des frameworks, composants et mécanismes internes utilisés.
- **Reconnaissance de l'application :** découverte de noms de classes, méthodes et chemins d'exécution.
- **Facilitation d'autres attaques :** utilisation des informations exposées pour cibler des composants ou des comportements spécifiques.
- **Exposition de détails d'implémentation :** meilleure compréhension de la gestion des erreurs et du traitement des paramètres.

Aucun accès non autorisé à des données métier ni aucune compromission du serveur n'ont été démontrés par ces tests. L'impact constaté concerne la divulgation d'informations techniques.

## 5. Classification et sévérité

| Critère | Évaluation |
|---|---|
| Confidentialité | Faible à modérée |
| Intégrité | Aucun impact direct démontré |
| Disponibilité | Aucun impact direct démontré |
| Exploitabilité | Faible à modérée |
| Sévérité estimée | Moyenne |

La sévérité est estimée à **Medium**, car les informations techniques sont accessibles à distance et peuvent faciliter d'autres attaques. Cette estimation pourra être ajustée lors de l'évaluation globale des risques.

## 6. Recommandations de remédiation

Les mesures suivantes sont recommandées :

1. Désactiver l'exposition des stack traces dans les réponses HTTP en environnement de production.
2. Configurer Spring Boot pour ne pas inclure les traces d'exceptions dans les réponses :
   - `server.error.include-stacktrace=never`
   - `server.error.include-message=never`
   - `server.error.include-binding-errors=never`
3. Mettre en place un mécanisme centralisé de gestion des exceptions avec `@ControllerAdvice` et `@ExceptionHandler`.
4. Retourner des messages d'erreur génériques et adaptés au client, sans détails d'implémentation.
5. Conserver les détails techniques des exceptions exclusivement dans les journaux internes du serveur.
6. Vérifier que les journaux internes ne sont pas accessibles publiquement et qu'ils ne contiennent pas de secrets ou de données sensibles.
7. Réaliser de nouveaux tests après correction afin de vérifier que les réponses `400`, `404` et `405` ne contiennent plus de stack traces.

## 7. Résultat attendu après correction

Après remédiation, les réponses d'erreur doivent conserver un code HTTP approprié et un message compréhensible, sans divulguer de détails techniques internes.

Exemples :

**Ressource inexistante :**

```http
HTTP/1.1 404 Not Found
Content-Type: application/json
```

```json
{
  "status": 404,
  "error": "Not Found",
  "message": "Ressource introuvable"
}
```

**Identifiant malformé :**

```http
HTTP/1.1 400 Bad Request
Content-Type: application/json
```

```json
{
  "status": 400,
  "error": "Bad Request",
  "message": "Paramètre invalide"
}
```

**Méthode non autorisée :**

```http
HTTP/1.1 405 Method Not Allowed
Allow: GET
Content-Type: application/json
```

```json
{
  "status": 405,
  "error": "Method Not Allowed",
  "message": "Méthode HTTP non autorisée"
}
```

Ces exemples illustrent le format attendu ; ils ne représentent pas des réponses déjà observées après correction.

## 8. Preuves associées

Les captures d'écran sont conservées dans :

`security-audit/07-findings/confirmed/SEC-005-error-information-disclosure/evidence/`

Fichiers :

- `01-stacktrace-nonexistent-id.png`
- `02-stacktrace-malformed-id.png`
- `03-stacktrace-method-not-allowed.png`

## 9. Conclusion

La vulnérabilité SEC-005 est confirmée par trois scénarios distincts réalisés avec Burp Suite Repeater.

L'application expose des stack traces complètes dans ses réponses HTTP `400`, `404` et `405`. Cette faiblesse constitue une divulgation d'informations techniques susceptible de faciliter la préparation d'attaques ciblées.

La correction recommandée consiste à centraliser la gestion des exceptions, à désactiver l'exposition des détails techniques aux clients et à conserver les informations nécessaires au diagnostic dans les journaux internes du serveur.

**Statut final de l'audit : Confirmée — Remédiation à effectuer par le membre chargé de la correction.**