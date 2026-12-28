# SCHEM-001 — Codes HTTP non documentés dans le contrat OpenAPI

## 1. Informations générales

- **ID :** SCHEM-001
- **Titre :** Codes HTTP retournés non déclarés dans le contrat OpenAPI
- **Catégorie :** Incohérence de spécification API
- **Outil :** Schemathesis 4.36.5
- **Sévérité :** Informative
- **Statut :** Confirmé
- **Périmètre :** API REST SecureDocs

## 2. Description

L'analyse automatisée avec Schemathesis a identifié plusieurs réponses HTTP qui ne figurent pas parmi les réponses documentées dans le contrat OpenAPI de l'application.

Le contrat documente principalement le statut `200` pour les opérations GET testées, alors que l'application retourne également des réponses `401 Unauthorized` et `404 Not Found` dans certaines situations.

Schemathesis signale ces écarts avec la règle `ST103 — Undocumented status code`.

## 3. Résultats observés

Deux exécutions ont été réalisées :

**Premier lancement sans authentification :**
- 6 opérations GET sélectionnées sur 12.
- 476 cas de test générés.
- 7 échecs ST103.
- 111 scénarios Stateful réussis et 2 échoués.

**Deuxième lancement avec tentative d'authentification :**
- 6 opérations GET sélectionnées sur 12.
- 833 cas de test générés.
- 7 échecs ST103.
- 149 scénarios Stateful réussis et 2 échoués.
- 5 liens API couverts sur 5.

Les réponses observées comprennent :
- `401 Unauthorized` sur plusieurs endpoints protégés.
- `404 Not Found` pour des identifiants de documents inexistants.

Les réponses 404 contiennent également des traces d'exécution Java, déjà documentées dans le finding SEC-005.

## 4. Vérification complémentaire

Une vérification directe avec un JWT valide de rôle USER a donné les résultats suivants :

| Endpoint | Résultat |
|---|---|
| GET /api/resources | 200 OK |
| GET /api/admin/users | 200 OK |

Le second résultat confirme à nouveau le finding SEC-003 concernant l'accès aux fonctionnalités administrateur par un utilisateur standard.

L'authentification n'ayant pas été transmise de manière cohérente à toutes les requêtes générées par Schemathesis, les erreurs 401 ne sont pas considérées comme des vulnérabilités supplémentaires.

## 5. Impact

Une documentation OpenAPI incomplète peut :
- compliquer l'intégration des clients de l'API ;
- provoquer des interprétations incorrectes des réponses HTTP ;
- réduire la fiabilité des tests automatisés et des outils consommateurs du contrat.

Ce constat ne démontre pas, à lui seul, une vulnérabilité exploitable.

## 6. Recommandations

- Documenter les réponses `401`, `403`, `404` et les autres codes réellement retournés par les endpoints.
- Définir précisément les schémas JSON des réponses d'erreur.
- Documenter les exigences d'authentification et les rôles autorisés pour chaque opération.
- Maintenir le contrat OpenAPI synchronisé avec le comportement réel de l'application.
- Éviter l'exposition des traces d'exécution dans les réponses d'erreur (voir SEC-005).

## 7. Conclusion

Schemathesis a permis d'identifier des écarts entre le contrat OpenAPI et le comportement réel de l'API. Les résultats ont également renforcé les constats SEC-003 et SEC-005.

Aucune nouvelle vulnérabilité distincte n'a été confirmée par ces seuls écarts de statut HTTP.

**Référence :** Rapport d'exécution Schemathesis — `security-audit/06-schemathesis/reports/`.