# SEC-004 — Validation insuffisante des fichiers téléversés

## 1. Informations générales

- **ID :** SEC-004
- **Titre :** Validation insuffisante du contenu et du type des fichiers téléversés
- **Catégorie OWASP :** A04:2021 – Insecure Design
- **CWE :** CWE-434 – Unrestricted Upload of File with Dangerous Type
- **Sévérité :** Moyenne (provisoire)
- **Statut :** Confirmée
- **Type :** File Upload Validation
- **Endpoint concerné :** `POST /api/resources`
- **Fonctionnalité concernée :** Téléversement et stockage de documents
- **Méthode de découverte :** Audit manuel avec Burp Suite – Repeater
- **Menace STRIDE :** STR-05 – Tampering

## 2. Description de la vulnérabilité

L'application SecureDocs présente des contrôles insuffisants lors du téléversement des fichiers.

Les tests réalisés avec Burp Suite ont montré que le serveur accepte des fichiers dont le contenu réel ne correspond pas au format annoncé.

Plus précisément, un fichier contenant uniquement du texte brut a été accepté avec une extension `.pdf` et un type MIME `application/pdf`. Le serveur a également accepté un véritable fichier PDF transmis avec le type MIME `text/plain`.

Ces résultats indiquent que les informations déclarées par le client ne sont pas suffisamment vérifiées par le serveur et que la validation du format réel du fichier semble insuffisante.

Par ailleurs, un fichier de 1 Mo a été accepté sans rejet. La taille maximale autorisée n'a cependant pas été déterminée pendant cet audit.

## 3. Scénarios de reproduction

### Scénario 1 — Téléversement d'un fichier non PDF avec une extension PDF

1. Se connecter à l'application avec un compte utilisateur de test.
2. Intercepter la requête d'upload avec Burp Suite.
3. Envoyer la requête vers Repeater.
4. Conserver les valeurs suivantes :

```http
Content-Disposition: form-data; name="file"; filename="doc1.pdf"
Content-Type: application/pdf
```

5. Remplacer le contenu réel du PDF par un texte inoffensif :

```text
THIS IS A TEST FILE.
IT IS NOT A PDF DOCUMENT.
STR-05 CONTENT VALIDATION TEST.
```

6. Envoyer la requête.

**Résultat observé :**

Le serveur retourne `201 Created` et crée une ressource :

```json
{
  "id": 5,
  "name": "doc1.pdf",
  "type": "pdf",
  "size": 81
}
```

Le fichier est ensuite téléchargeable avec `GET /api/resources/5/file`, qui retourne `200 OK` et le contenu texte original.

### Scénario 2 — Incohérence entre le contenu réel et le type MIME déclaré

1. Préparer un véritable fichier PDF de test.
2. Intercepter sa requête de téléversement.
3. Modifier uniquement le type MIME déclaré :

```http
Content-Disposition: form-data; name="file"; filename="doc1.pdf"
Content-Type: text/plain
```

4. Conserver le contenu PDF original.
5. Envoyer la requête.

**Résultat observé :**

Le serveur retourne `201 Created`, ce qui démontre qu'un PDF peut être accepté même lorsque son type MIME déclaré est `text/plain`.

### Scénario 3 — Vérification de la taille du fichier

1. Générer un fichier texte inoffensif de 1 Mo.
2. Le téléverser avec Burp Suite.
3. Vérifier la réponse du serveur.

**Résultat observé :**

Le serveur retourne `201 Created` :

```json
{
  "id": 15,
  "name": "securedocs-size-test.txt",
  "type": "txt",
  "size": 1048576
}
```

Le serveur accepte donc au moins les fichiers de 1 Mo. La limite maximale éventuelle n'a pas été déterminée.

## 4. Preuves techniques

| Preuve | Description |
|---|---|
| `01-non-pdf-accepted.png` | Acceptation d'un fichier texte avec extension `.pdf` – HTTP 201 |
| `02-non-pdf-downloadable.png` | Téléchargement du fichier non PDF – HTTP 200 |
| `03-pdf-with-text-plain-mime.png` | Acceptation d'un PDF avec MIME `text/plain` – HTTP 201 |
| `04-one-mb-upload.png` | Acceptation d'un fichier de 1 Mo – HTTP 201 |

**Emplacement des preuves :**

`security-audit/07-findings/confirmed/SEC-004-file-upload-validation/evidence/`

## 5. Impact potentiel

Une validation insuffisante des fichiers téléversés peut exposer l'application à plusieurs risques :

- **Intégrité :** stockage de fichiers dont le format réel ne correspond pas au type annoncé.
- **Disponibilité :** risque de consommation excessive de l'espace de stockage si aucune limite de taille ou aucun quota n'est appliqué.
- **Sécurité des traitements :** risque de dysfonctionnements ou de vulnérabilités si les fichiers sont ensuite traités par des composants qui supposent un format particulier.
- **Sécurité des utilisateurs :** risque lié à la manipulation ou à l'ouverture de fichiers non conformes.

Aucune exécution de code, compromission du serveur ou attaque par fichier malveillant n'a été démontrée pendant cet audit.

## 6. Recommandations de sécurité

- Vérifier le format réel du fichier côté serveur, notamment à l'aide de sa signature binaire (*magic bytes*).
- Définir une liste blanche des extensions autorisées.
- Vérifier la cohérence entre l'extension, le type MIME et le contenu réel du fichier.
- Ne jamais faire confiance au nom ou au type MIME transmis par le client.
- Définir une taille maximale de fichier et appliquer des quotas de stockage par utilisateur.
- Générer des noms de stockage internes plutôt que d'utiliser directement les noms fournis par les utilisateurs.
- Stocker les fichiers dans un emplacement qui ne permet pas leur exécution directe.
- Ajouter des tests automatisés pour les fichiers malformés et les formats non autorisés.

## 7. Correspondance avec STRIDE

| Menace | Description | Résultat |
|---|---|---|
| STR-05 | Téléversement d'un fichier malveillant ou non conforme | Faiblesse de validation confirmée |

## 8. Conclusion

L'audit manuel a confirmé que l'endpoint `POST /api/resources` accepte des fichiers dont le contenu réel ne correspond pas nécessairement à l'extension ou au type MIME déclaré.

Le serveur accepte également des fichiers de 1 Mo, mais la limite maximale de taille reste inconnue.

Cette faiblesse est classée avec une sévérité provisoire moyenne. Une validation stricte du contenu, du type de fichier et de sa taille doit être mise en place côté serveur.

**Statut final : Confirmée – Remédiation à effectuer par le membre chargé de la sécurisation.**