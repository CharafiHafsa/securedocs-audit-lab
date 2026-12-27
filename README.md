# SecureDocs

Gestion de documents confidentiels (Spring Boot, Spring Security, JWT, PostgreSQL, Swagger).

| Dossier | Contenu |
|---|---|
| `securedocs` | Version sécurisée (après correction) |
| `securedocs-vulnerable` | Version volontairement vulnérable (avant), **en local uniquement** |

## Prérequis
- Docker Desktop installé et démarré
- Port 8080 libre

Java et Maven ne sont pas nécessaires.

## Lancement

1. Entrer dans le dossier de la version voulue :
   ```powershell
   cd securedocs
   ```
2. Créer le fichier de configuration :
   ```powershell
   copy env.example .env
   ```
3. Modifier `.env`. Éviter `$`, `#`, les espaces et les guillemets.
   ```
   DB_PASSWORD=choisir-un-mot-de-passe
   JWT_SECRET=au-moins-32-caracteres-aleatoires-ici
   DATA_KEY=une-autre-longue-phrase-aleatoire
   ADMIN_EMAIL=admin@securedocs.ma
   ADMIN_PASSWORD=au-moins-10-caracteres
   ```
4. Démarrer :
   ```powershell
   docker compose up --build
   ```

## Accès
- Application : http://localhost:8080
- Swagger : http://localhost:8080/swagger-ui.html
- Administrateur : `ADMIN_EMAIL` et `ADMIN_PASSWORD` du `.env`
- Utilisateur : bouton « Créer un compte »

## Arrêt
```powershell
docker compose down
```
Arrêter une version avant de lancer l'autre (même port).

## Problèmes fréquents
`password authentication failed` ou connexion admin refusée après un changement du `.env` :
```powershell
docker compose down -v
docker compose up --build
```
Attention : `-v` efface la base et les fichiers téléversés.

## Sécurité
- Ne jamais publier le fichier `.env` sur Git.
- Ne jamais déployer la version vulnérable sur un serveur ou un réseau public.
- Utiliser uniquement des données fictives.