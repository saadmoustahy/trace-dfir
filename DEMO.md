# Trace · Ancien laboratoire CSV

Le DFIR regroupe l’investigation numérique et la réponse aux incidents.
Ici, tu joues le rôle de l’analyste qui doit choisir quelle session examiner en premier.

## Reproduire une enquête DFIR

Lis le [rapport du premier exercice](enquetes/20261214T161302535056Z/rapport.md). Pour refaire la collecte de `scenario.csv` et son analyse dans un nouveau dossier, lance la commande suivante depuis le projet.

```powershell
docker compose run --build --rm enquete
```

Chaque exécution crée un sous-dossier horodaté dans `enquetes` avec une copie du CSV, un manifeste SHA-256, une chronologie et les résultats du triage. Le script `enquete.py` fonctionne aussi avec `python -B enquete.py connexions.csv`. Le rapport écrit par l’analyste reste propre à chaque enquête. Pour travailler dans le tableau de bord sur les mêmes données, importe le fichier `preuve.csv` et compare son empreinte au manifeste.

## Ouvrir le tableau de bord

Dans PowerShell, depuis ce dossier, avec Docker Desktop démarré, exécute la commande suivante.

```powershell
docker compose up -d --build demo
```

Ouvre [la démonstration](http://127.0.0.1:8766). Pour l’arrêter, utilise `docker compose stop demo`.

## Première enquête · Pourquoi Amal apparaît-elle dans les alertes ?

1. Clique sur **Démo**. Le fichier fictif `scenario.csv` contient 16 événements répartis sur huit sessions. Quatre sont signalées, dont une en priorité haute.
2. Ouvre **Yassine**. Repère les quatre échecs et le succès. Compare les trois votes du modèle avec son profil (4, 1).
3. Clique sur **Voir les sessions de cette IP**. Tu retrouves Yassine, Amal et Omar. Ouvre Amal. Avec un seul échec sur un appareil connu, le KNN vote « Habituel ».
4. Une règle indépendante marque toutes les sessions d’une IP dès que trois comptes distincts ou plus ont connu un échec depuis cette IP dans le fichier. C’est le cas d’Amal. Un réseau partagé peut aussi expliquer cette observation.
5. Le tableau indique une priorité haute quand au moins un signal (KNN ou IP) accompagne un succès dans la session, quel que soit l’ordre des événements. Examine toujours la chronologie avant de conclure.
6. Ajoute une note, puis clique sur **Rapport HTML**. Le rapport autonome contient toutes les sessions, même celles masquées par un filtre. La clôture enregistre ton suivi sans modifier le classement initial.

**Expérience** — Télécharge le CSV d’exemple, change uniquement l’adresse d’Omar en `192.0.2.99` dans une copie et importe-la. Il reste deux comptes avec des échecs sur l’ancienne IP. Amal et Omar ne sont plus signalés. Le vote KNN de chacun reste inchangé.

## Comprendre les fichiers

| Fichier | Rôle |
|---|---|
| `agent.py` | Calcule le profil et les trois votes. Propose aussi le premier exercice en terminal. |
| `analyse.py` | Valide les lignes, regroupe les sessions, relie les comptes par IP et attribue les priorités. |
| `serveur.py` | Sert la page et reçoit le CSV sur la route locale `/analyse`. |
| `index.html`, `style.css`, `app.js` | Affichent les résultats, filtrent les sessions et produisent le rapport dans le navigateur. |

Le tableau de bord utilise Python et les fonctions natives du navigateur. Aucune clé API ni aucun LLM requis.
Pour vérifier les décisions avec les exemples fournis, lance `python -B -m unittest -v`.

## Import et confidentialité

Utilise des données fictives ou anonymisées. Le serveur de démonstration sans authentification est publié sur la boucle locale. Garde cette configuration pour un usage individuel.
Le CSV passe en mémoire sur le serveur local. Les notes et le statut sont conservés en clair dans le stockage local du navigateur, par empreinte SHA-256 du fichier et identifiant de session. Modifier un seul octet crée une nouvelle enquête. Pour retrouver les notes, réimporte le fichier original dans le même navigateur à la même adresse. Effacer les données du site supprime les notes. Le rapport téléchargé contient les comptes, les IP et les notes.

Le format attendu est un CSV UTF-8 séparé par des virgules, jusqu’à 1 Mo et 5 000 événements sur une journée. La colonne `ip` est facultative. Sans elle, seule la classification KNN fournit des alertes. Conserve le même compte, appareil et IP dans chaque session. À heure égale, l’ordre du fichier est conservé.

```csv
heure,session,compte,appareil,resultat,ip
09:00,A,sara,connu,echec,192.0.2.8
09:01,A,sara,connu,succes,192.0.2.8
```

Les valeurs acceptées sont `connu` ou `nouveau` et `echec` ou `succes`. Les fichiers EVTX bruts nécessitent une conversion préalable.

## Exercice initial en terminal avec Docker Compose

Ce mode conserve les trois sessions de `connexions.csv` et se concentre sur le KNN. Pour comparer avec le tableau de bord, importe ce même fichier dans la page.

Démarre Docker Desktop en mode conteneurs Linux. Dans PowerShell, depuis le dossier du projet, lance cette commande au premier démarrage et après chaque modification de `agent.py`.

```powershell
docker compose run --build --rm agent
```

1. Avec `--build`, Docker lit le `Dockerfile` pour préparer une image contenant Python 3.12 et le script. La première construction peut nécessiter Internet. Le fichier `.dockerignore` exclut les CSV du contexte de construction.
2. Avec `run`, Compose crée un conteneur pour le service `agent` défini dans `compose.yaml`. Il rend les deux CSV de ton dossier accessibles en lecture seule dans `/app`. Le script tourne sans accès réseau et sans privilèges administrateur.
3. Le script affiche les trois décisions et la chronologie de B, puis se termine. Avec `--rm`, Docker supprime le conteneur à la fin. L’image et tes fichiers restent disponibles.

Si tu modifies uniquement les CSV pour l’exercice, relance simplement l’analyse avec l’image existante.

```powershell
docker compose run --rm agent
```

## Lancer directement avec Python

Si tu préfères utiliser Python 3.10 ou plus récent installé sur ton ordinateur, lance cette commande depuis le dossier du projet.

```powershell
python -X utf8 agent.py
```

Tout reste en local. Le programme lit deux fichiers fictifs et affiche ses résultats dans le terminal.

## Suis la session B dans le code

1. Ouvre `connexions.csv`. À 09:12, Ines se connecte pendant les tentatives de Yassine. Dans `main()`, le regroupement par session évite de mélanger leurs activités.
2. Dans `observer()`, chaque échec ajoute 1 au compteur. Un appareil connu vaut 0 et un nouveau vaut 1. Pour B, on obtient **(4, 1)**. Le succès final ne compte pas dans ce calcul.
3. Dans `classer()`, l’algorithme des trois plus proches voisins (k-NN) compare ce profil aux exemples étiquetés à la main dans `exemples.csv`. Il additionne les écarts absolus sur les deux valeurs. Voici le calcul pour B.

| Exemple | Distance à (4, 1) | Vote |
|---|---:|---|
| (4, 1) | 0 + 0 = 0 | a_verifier |
| (3, 1) | 1 + 0 = 1 | a_verifier |
| (5, 1) | 1 + 0 = 1 | a_verifier |

4. Dans `main()`, le vote majoritaire déclenche `enqueter()`. Cette fonction affiche les événements dans l’ordre et relève le succès final. L’agent s’arrête là. Seul un humain peut confirmer avec Yassine s’il reconnaît cette connexion.

## À toi de tester

Dans `connexions.csv`, garde pour B uniquement les lignes de 09:10 et 09:15. Avant de relancer le programme, essaie de prédire les trois votes pour **(1, 1)**.

Tu devrais obtenir trois votes `habituel`. La chronologie disparaît, même si la session finit toujours par un succès. Remets ensuite les trois lignes pour retrouver la démo initiale.

## Limites

Les dix exemples sont inventés pour comprendre le calcul. Le choix de trois voisins et le poids identique donné à un échec et à un changement d’appareil sont des choix pédagogiques. À distance égale, les premières lignes du fichier passent en premier. Le programme suppose une seule journée, des heures HH:MM et un seul compte et appareil par session. Il ne permet pas de conclure qu’un compte est compromis ou qu’une session est sûre.
