# SEC-007 — Injection SQL booléenne dans la recherche des documents

## 1. Informations générales

- **ID :** SEC-007
- **Titre :** Injection SQL booléenne dans le paramètre de recherche des documents
- **Catégorie :** Injection SQL (SQL Injection)
- **OWASP Top 10 :** A03:2021 – Injection
- **CWE :** CWE-89 – Improper Neutralization of Special Elements used in an SQL Command
- **Sévérité :** High (provisoire)
- **Statut :** Confirmée
- **Type de test :** DAST – OWASP ZAP, validation manuelle avec Burp Suite Repeater
- **Composant concerné :** API REST – Recherche des documents

## 2. Description

L'endpoint de recherche des documents accepte un paramètre utilisateur `q` dont la valeur semble être intégrée directement dans une requête SQL native.

Un caractère apostrophe (`'`) envoyé dans ce paramètre provoque une erreur SQL PostgreSQL. La réponse HTTP 500 expose notamment la requête SQL générée ainsi que des détails techniques internes.

La requête révélée par le message d'erreur est :

```sql
select d.* from resources d
join users u on u.id = d.owner_id
where u.email = '...'
and d.name ilike '%...%'
```

Des tests différentiels booléens ont ensuite démontré que l'ajout de conditions SQL dans le paramètre `q` influence les résultats retournés par l'API.

Cette situation indique une neutralisation insuffisante des entrées utilisateur dans la construction de la requête SQL.

## 3. Composant et endpoint concernés

- **URL :** `http://localhost:8080/api/resources`
- **Méthode HTTP :** GET
- **Paramètre vulnérable :** `q`
- **Authentification :** JWT requis
- **Base de données :** PostgreSQL
- **Technologie ORM :** Hibernate / JPA avec requête SQL native révélée dans l'erreur

## 4. Étapes de reproduction

Les tests ont été effectués avec un compte utilisateur de test authentifié.

### Test 1 — Détection initiale

Envoyer une requête contenant une apostrophe dans le paramètre `q` :

```http
GET /api/resources?q=%27 HTTP/1.1
```

**Résultat obtenu :**

- Code HTTP : `500 Internal Server Error`
- Exception : `org.hibernate.exception.SQLGrammarException`
- Erreur PostgreSQL : `Unterminated string literal`
- Exposition de la requête SQL dans le corps de la réponse.
- Exposition de la stack trace Java / Spring / Hibernate.

Ce comportement révèle une construction SQL sensible aux caractères fournis par l'utilisateur.

### Test 2 — Condition booléenne vraie

Envoyer une requête avec une condition SQL vraie :

```http
GET /api/resources?q=%27%20AND%20%271%27%3D%271%27-- HTTP/1.1
```

Condition injectée :

```sql
'1'='1'
```

**Résultat obtenu :**

- Code HTTP : `200 OK`
- Réponse JSON contenant les documents correspondant au compte utilisateur.
- Aucune erreur SQL.

### Test 3 — Condition booléenne fausse

Envoyer une requête avec une condition SQL fausse :

```http
GET /api/resources?q=%27%20AND%20%271%27%3D%272%27-- HTTP/1.1
```

Condition injectée :

```sql
'1'='2'
```

**Résultat obtenu :**

- Code HTTP : `200 OK`
- Corps de réponse : `[]`
- Aucun document retourné.

### Comparaison des résultats

| Test | Condition | Code HTTP | Résultat |
|---|---|---|---|
| 1 | Apostrophe seule | 500 | Erreur SQL |
| 2 | Condition vraie | 200 | Documents retournés |
| 3 | Condition fausse | 200 | Liste vide |

La différence entre les résultats des tests booléens démontre que le paramètre `q` permet d'influencer la logique de la requête SQL.

## 5. Preuves collectées

Les éléments suivants sont conservés dans le dossier :

`security-audit/07-findings/confirmed/SEC-007-SQL-Injection/evidence/`

| Fichier | Description |
|---|---|
| `01-sql-error-single-quote.png` | Erreur PostgreSQL après l'envoi d'une apostrophe |
| `02-sql-injection-true-condition.png` | Résultat de la condition booléenne vraie |
| `03-sql-injection-false-condition.png` | Résultat de la condition booléenne fausse |

Les requêtes et réponses HTTP originales sont également conservées, après suppression des informations d'authentification sensibles.

## 6. Impact potentiel

Un utilisateur authentifié peut manipuler la logique de la requête SQL exécutée par l'application.

Selon les possibilités d'exploitation supplémentaires et les privilèges du compte utilisé pour accéder à PostgreSQL, cette vulnérabilité pourrait permettre :

- Le contournement de certaines conditions de recherche.
- L'accès non autorisé à des informations stockées dans la base de données.
- La compromission de la confidentialité des documents et des données associées.
- Une altération des données si des opérations SQL supplémentaires sont accessibles.

**Limite du test :** l'extraction arbitraire de données, la modification de données et l'exécution de commandes SQL supplémentaires n'ont pas été démontrées pendant cet audit.

## 7. Recommandations de correction

1. Remplacer la concaténation de chaînes SQL par des requêtes paramétrées.
2. Utiliser des paramètres liés avec JPA/Hibernate ou `PreparedStatement`.
3. Ne jamais intégrer directement une entrée utilisateur dans une requête SQL native.
4. Valider la longueur et le format du paramètre `q`.
5. Limiter les privilèges du compte PostgreSQL utilisé par l'application.
6. Désactiver l'exposition des stack traces et des requêtes SQL dans les réponses HTTP.
7. Ajouter des tests de sécurité pour les caractères spéciaux et les entrées malveillantes dans les paramètres de recherche.

## 8. Classification et traçabilité

- **OWASP Top 10 :** A03:2021 – Injection
- **CWE :** CWE-89
- **STRIDE :** STR-03 – Tampering ; STR-09 – Information Disclosure
- **Outil de détection :** OWASP ZAP – Automated Scan
- **Outil de validation :** Burp Suite Repeater
- **Endpoint :** `GET /api/resources`
- **Paramètre :** `q`

## 9. Conclusion

L'audit a confirmé une injection SQL booléenne dans le paramètre `q` de l'endpoint `GET /api/resources`.

Les tests différentiels ont montré que des conditions SQL injectées influencent directement les résultats de recherche. L'erreur initiale expose également la requête SQL et la stack trace interne.

Cette vulnérabilité est classée **High (provisoire)** et nécessite une correction prioritaire par l'utilisation de requêtes paramétrées et une gestion sécurisée des erreurs.