# Trace · Investigation numérique et réponse à incident

Trace est un mini-projet DFIR pour Windows et Linux. Il permet d’examiner un PC en activité, de reconstruire une chronologie à partir de journaux et d’analyser des copies de disques, de mémoire et de trafic réseau. Les alertes proviennent de règles explicites. Elles orientent les vérifications de l’analyste.

| Dans Trace | Ce que tu peux examiner | Conservation par Trace |
|---|---|---|
| **Examiner mon PC** | Journaux, processus, sockets, utilisation de la RAM et volumes | Session privée en mémoire |
| **Journaux Windows et Linux** | EVTX, XML, syslog, journaux d’authentification et exports journalctl | Rapport local dans Docker |
| **Disque ou machine virtuelle** | Journaux extraits de copies de disques et de VM à l’arrêt | Rapport local dans Docker |
| **Mémoire RAM** | Processus, sockets et bibliothèques dans une capture avec Volatility 3 | Rapport local après accord |
| **Trafic réseau** | Flux IP, ports, volumes et DNS dans une capture avec Scapy | Rapport local après accord |

**Périmètre** — Version pilote. L’interface est publiée sur la boucle locale sans authentification. Toute personne ayant accès au service local peut consulter les rapports. Utiliser un poste d’analyse dédié avec des copies autorisées. Pour des fichiers suspects, isoler le laboratoire du réseau et des données de production. Le conteneur web a un réseau Docker, le collecteur VM fonctionne sans réseau.

## 1. Démarrer

Sur Windows avec Python 3.11+, Tk et Docker Desktop en mode Linux, double-clique sur [Ouvrir Trace.cmd](Ouvrir%20Trace.cmd). Le lanceur démarre le tableau de bord si nécessaire puis ouvre Trace dans ton navigateur. Le premier démarrage peut prendre quelques minutes.

Pour activer les mesures du PC sur une nouvelle installation, installe `psutil` dans le Python du lanceur avec `python -m pip install psutil`. Les dépendances du tableau de bord et du collecteur sont installées dans Docker.

Pour démarrer les services Docker manuellement ou reconstruire les images après une mise à jour, exécute depuis la racine du projet

```sh
docker compose up -d --build dashboard collecteur
```

Ouvre [Trace sur ce PC](http://127.0.0.1:8765). Sous Linux avec systemd, Python 3.11+ et Tk, lance la session privée avec `python3 -B mon_pc.py`. Sous Windows, utilise le lanceur pour activer le bouton **Examiner mon PC** dans le navigateur.

**Confidentialité** — Avant de traiter des preuves sensibles, choisis un répertoire dédié non synchronisé, accessible à Docker, sur un support protégé. Dans un fichier local `.env` à la racine du projet, renseigne par exemple `TRACE_DEPOT=D:/DFIR/depot` puis relance les services. Par défaut, le collecteur lit `depot/`. Garde les exports et les originaux hors des dossiers synchronisés et des dépôts Git.

## Examiner mon PC en mémoire

Le bouton **Examiner mon PC** associe les journaux de la période demandée à une mesure ponctuelle sur le PC qui exécute le lanceur. Le module Python local `psutil` (testé en version 6.0.0) est nécessaire pour les mesures Windows et Linux. En son absence, Trace signale la couverture réduite et garde l’examen des journaux. Docker seul ne donne pas accès aux processus du PC.

- **Processus** affiche le PID, le parent observé, le chemin et la mémoire résidente. Clique sur une ligne pour voir les sockets associées.
- **Réseau** présente les adresses locales et distantes, les ports, le protocole et l’état des sockets visibles.
- **RAM** indique la mémoire physique, la part disponible et les dix processus les plus consommateurs. Les pages partagées peuvent être comptées plusieurs fois.
- **Disques** présente le format et l’espace disponible des volumes visibles.

Un programme situé dans un dossier temporaire ou de téléchargement avec une connexion TCP établie vers une adresse publique mérite une vérification. Une alerte de priorité moyenne présente les éléments observés. Une installation légitime peut produire ce signal. La lecture des processus et des sockets est successive. Des processus très courts, la réutilisation de PID et les restrictions de Windows ou Linux peuvent limiter les rapprochements. Ferme la session et relance l’examen pour une nouvelle mesure.

Pour une analyse complète de capture avec Volatility ou Scapy, utilise les sections de dépôt séparées. Le mode privé ne produit aucun dump mémoire, fichier PCAP ou rapport sur disque.

1. Dans **Mon PC**, choisis **1 h**, **24 h** ou **7 jours**.
2. Clique sur **Examiner mon PC**. Le rapport privé s’ouvre dans une fenêtre séparée sur la machine qui exécute le lanceur.
3. Consulte **Alertes**, **Chronologie** ou **Bilan**. Clique sur **Fermer la session** pour terminer l’examen.

### Autorisations Windows dans la fenêtre privée

Au début de chaque examen Windows, Trace vérifie la configuration du canal Sysmon sans lire ses événements. Si le canal est disponible, une fenêtre demande ton accord pour cette session. **Oui** autorise la lecture. Si Windows refuse la lecture standard, une demande Windows PowerShell permet une lecture ponctuelle. **Non**, sélectionné par défaut, laisse l’examen continuer sans Sysmon. Trace ne mémorise pas ta décision.

Ouvre l’onglet **Sysmon** pour voir les événements même en l’absence d’alerte. Après installation ou en cas de refus, utilise **Actualiser Sysmon** pour demander une lecture en mémoire depuis le début de l’examen jusqu’à maintenant. Les événements Sysmon sont remplacés, les autres journaux restent inchangés et les alertes sont recalculées. La limite de 5 000 événements récents reste active pour Sysmon, System et Defender.

**Activer le profil Sysmon étendu** remplace les règles existantes après confirmation. Refuse sur un PC géré ou si tu veux conserver tes filtres. Windows journalise ensuite les processus (1), les connexions réseau (3), les créations ou écrasements de fichiers (11) et les changements du registre (12 à 14). Le volume peut accélérer la rotation du journal. Clique sur **Actualiser Sysmon** pour voir les nouvelles traces. Le bilan compte chaque type. Les alertes ciblent notamment les connexions sortantes publiques depuis Temp ou Downloads et les changements au démarrage. Une alerte nécessite une vérification.

Si le canal et les composants connus sont absents, le rapport affiche **Installer et configurer Sysmon**. Si le canal est désactivé, inaccessible ou que l’installation semble incomplète, Trace signale le problème et ne propose pas de réinstallation. L’installation et l’accès à Security demandent chacun une confirmation distincte. Windows peut ensuite demander une élévation. Une fois une installation autorisée et démarrée, fermer Trace ne l’annule pas.

- **Autoriser l’accès à Security** demande une lecture unique de la période affichée, sans plafond fixe pour les événements encore disponibles. Les résultats arrivent en mémoire par un canal Windows local et actualisent le rapport. Les groupes et permissions du compte restent inchangés.
- **Installer et configurer Sysmon** propose une installation persistante sur Windows x64. Trace vérifie les composants existants puis privilégie la [fonctionnalité Windows intégrée](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/how-to-enable-sysmon). Windows peut demander un redémarrage, qui reste manuel. Seuls les systèmes dépourvus de cette fonctionnalité utilisent le téléchargement Microsoft Sysinternals. Les deux parcours contrôlent la signature du fichier. Un échec d’activation ne déclenche aucun téléchargement de la version autonome. Si Microsoft présente une licence, examine-la avant de l’accepter. Trace vérifie le service et le canal après installation. Ferme ensuite la session et ouvre un nouvel examen pour consulter les événements générés depuis.

**Confidentialité** — Le rapport privé reste en mémoire. Le service et le pilote [Microsoft Sysmon](https://learn.microsoft.com/fr-fr/sysinternals/downloads/sysmon) restent actifs après redémarrage. Windows conserve les événements de Sysmon, qui peuvent inclure des lignes de commande sensibles. Si tu ne souhaites pas cette journalisation sur le PC, refuse l’installation. L’autorisation Security reste indépendante.

Le lanceur local écoute sur la boucle locale au port 8767. Il se ferme après 15 minutes sans contact avec la page d’accueil et sans examen actif. Si la page affiche « Lanceur déconnecté », rouvre **Ouvrir Trace.cmd** puis clique sur **Reconnecter**. Aucune installation au démarrage de Windows. Le navigateur reçoit uniquement un jeton et l’état d’exécution. Le bouton ne peut pas lancer d’action de réponse.

La période par défaut est de 24 heures. Sur Windows, les journaux examinés sont System, Security, Defender et Sysmon lorsqu’ils sont accessibles. Sur Linux, la collecte locale utilise le journal systemd.

Les données de ce mode restent dans le processus local. Security est lu progressivement sans plafond fixe et la chronologie affiche 500 lignes par page. Les événements normalisés restent en mémoire et peuvent consommer beaucoup de RAM. Les autres journaux locaux gardent un maximum de 5 000 événements chacun, sans fichier temporaire, export ni envoi vers Docker. Ferme la fenêtre ou appuie sur Échap pour terminer le processus. Les journaux originaux, les traces du système d’exploitation, la pagination mémoire et les anciens dossiers Trace restent hors du contrôle de ce mode. Les imports manuels et les enquêtes VM conservent leur stockage habituel.

La collecte est ponctuelle. Elle peut générer ses propres traces dans Windows. Elle ne lit ni la mémoire vive ni les documents et ne lance aucune action de réponse. Pour les détections Defender, consulte aussi [les événements documentés par Microsoft](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus).

## 2. Importer de véritables journaux

| Origine | Fichiers à sélectionner |
|---|---|
| Windows | Security.evtx, System.evtx, journaux Sysmon EVTX ou XML avec éléments Event et System |
| Linux | /var/log/auth.log, /var/log/secure, /var/log/messages, syslog texte UTF-8 |
| Linux avec systemd | Export produit par `journalctl --output=json --no-pager > journal.jsonl` sur une machine autorisée |

Dans l’Observateur d’événements Windows, sélectionner le journal puis **Enregistrer tous les événements sous…** au format EVTX. Ne pas effacer le journal. Conserver les originaux et la provenance de chaque acquisition séparément.

Sélectionner jusqu’à 16 fichiers dans un même envoi de 200 Mo maximum. Les événements sont regroupés dans une chronologie commune. Pour les horodatages sans fuseau, saisir le décalage en minutes au moment de la collecte des événements. UTC+1 vaut 60. Pour syslog classique, préciser l’année. Séparer les périodes si l’année ou le décalage change. Les horodatages déjà zonés conservent leur propre décalage avant conversion UTC.

## 3. Examiner une VM ou un snapshot

1. Préparer une copie cohérente et fermée. Utiliser de préférence un export OVA ou une copie consolidée du disque correspondant à l’instant recherché. Conserver les originaux intacts.
2. Terminer la copie avant de lancer l’enquête. Pour un disque différentiel, fournir les parents et les segments au même emplacement relatif que dans l’export. Une référence absolue sur l’hyperviseur d’origine peut être inaccessible. Un fichier d’état mémoire seul ne suffit pas.
3. Dans le dépôt, conserver une arborescence distincte par acquisition. Actualiser l’accueil et sélectionner le fichier d’entrée, par exemple `enquete-01/snap.qcow2` ou `machine.ova`. Le collecteur traite une demande à la fois. Garder l’onglet de suivi ou revenir à l’accueil une fois le traitement terminé.
4. Examiner les avertissements, le nombre de sources, les heures et les volumes attendus. Un résultat vide ou partiel ne permet aucune conclusion sur l’absence d’incident.

| Niveau de validation | Formats |
|---|---|
| Tests locaux sur ext4 et petit disque de laboratoire | QCOW2 autonome, snapshot QCOW2 relatif avec parent, VMDK et OVA à un disque |
| Détection proposée selon les pilotes Dissect, sans validation locale de chaque format | RAW, IMG, DD, VHD, VHDX, AVHDX, VDI, VMX, VBOX et OVF |

L’examen extrait les journaux non compressés auth.log, secure, messages, syslog et les canaux EVTX Security, System et Sysmon depuis les systèmes de fichiers reconnus. L’analyse RAM se fait séparément. Pas de restauration de fichiers supprimés, de déchiffrement automatique ou de lecture de journaux systemd binaires. Les limites sont 64 journaux par image, 200 Mo par journal, 250 000 enregistrements parcourus par source et 50 000 événements normalisés par dossier. Les erreurs de lecture, les formats atypiques ou le manque de mémoire peuvent réduire la couverture. Vérifier les journaux techniques avec `docker compose logs collecteur dashboard`.

## Analyser une capture RAM ou réseau

Dans **Nouvelle investigation**, place une copie autorisée dans le dépôt configuré (par défaut `depot/`), clique sur **Actualiser** et sélectionne la capture dans la bonne section. Un fichier RAW ou IMG peut aussi être un disque. Choisis la section selon la provenance du fichier.

Le collecteur Docker travaille hors ligne et lit le dépôt en lecture seule. Après confirmation, le volume Docker des enquêtes conserve le nom, la taille, le SHA-256, les observations et les alertes. La copie originale reste dans le dépôt. Les rapports HTML et JSON peuvent contenir des données sensibles. Évite les dossiers synchronisés pour les preuves réelles. Cette procédure est distincte de la session privée **Mon PC**.

**Mémoire RAM** — Choisis Windows ou Linux puis **Analyser la RAM**. Fournis une capture de mémoire système compatible avec Volatility 3. Les extensions proposées sont RAW, MEM, RAM, DMP, DUMP, VMEM, IMG et LIME. Un minidump de processus ou les seules métadonnées VMSN ne suffisent pas. Pour VMware, conserve les fichiers associés à côté de la copie VMEM.

Le collecteur ne télécharge aucun symbole. Place les [tables de symboles Volatility](https://volatility3.readthedocs.io/en/latest/symbol-tables.html) compatibles dans `symboles/windows/` (hiérarchie PDB et identifiant exact) ou `symboles/linux/` (noyau correspondant exactement à la capture). Utilise des symboles de confiance. Sans les structures du bon noyau, Volatility peut être incapable de retrouver les processus.

Le rapport rapproche les résultats de PsList, NetScan et DllList pour Windows, ou PsList, Sockstat et LibraryList pour Linux. Recherche un PID et vérifie les noms, les chemins et les horaires avant d’attribuer une connexion. Une bibliothèque dans un dossier temporaire mérite vérification. Chaque module est limité à dix minutes et 20 000 lignes. Un module indisponible est signalé. Trace ne capture pas la mémoire en direct.

**Trafic réseau** — Choisis une capture PCAP, PCAPNG ou CAP puis **Analyser le réseau**. Scapy regroupe les paquets par sens, adresses, ports et protocole. Le rapport présente les volumes capturés, les premières et dernières observations en UTC et les questions DNS visibles. Au moins 20 ports TCP distincts ciblés par des SYN sans ACK en 60 secondes entre deux IP déclenchent une alerte à vérifier. La règle suppose des paquets chronologiques. La lecture est limitée à 500 000 paquets, 20 000 flux ou 20 000 questions DNS distinctes. Aucun déchiffrement, aucune écoute du réseau et aucune intervention automatique.

## 4. Lire le rapport

### Examiner une installation de service Windows

Dans **Alertes**, sélectionne une installation et fais défiler sa fiche. **Voir dans la chronologie** mène à l’événement source. Trace présente chaque enregistrement 7045 ou 4697 séparément. Les deux journaux peuvent donc décrire une même installation. Vérifie le nom, le compte d’exécution, le type, le démarrage, le chemin et l’initiateur si celui-ci est connu. Le compte d’exécution ne désigne pas nécessairement l’auteur de l’installation.

Le rapprochement utilise le même hôte et une fenêtre de dix minutes de part et d’autre. Pour Defender et les processus, le chemin doit correspondre. La chronologie peut contenir des événements non rapprochés, notamment si le chemin varie ou si le canal manque. Au plus 500 correspondances par catégorie sont examinées. La fiche présente un extrait des références.

| Gravité de triage | Motifs pour une installation de service |
|---|---|
| Critique | Détection Defender et création de processus associées au même chemin |
| Haute | Détection Defender, incohérence de l’empreinte signée ou exécution depuis un emplacement à risque |
| Moyenne | Informations insuffisantes ou installation qui demande une validation |
| Faible | Image actuelle de confiance, chemin cohérent, sans argument ni autre signal retenu |

Cette échelle sert à prioriser les vérifications. Une exécution et une détection rapprochées ne démontrent pas à elles seules la réussite d’une attaque. Vérifie l’historique de protection, la mise à jour attendue et le compte initiateur. Si un incident est plausible, préserve les preuves et fais valider toute mesure de confinement. Après correction, vérifie la configuration et les nouveaux événements avant clôture.

En session privée Windows, Trace consulte le registre et l’état des services trouvés, puis tente de vérifier le SHA-256 et la signature Authenticode du fichier actuel hors ligne, sans vérifier la révocation en ligne. La lecture est limitée à 32 couples nom/chemin, sur des fichiers locaux EXE ou SYS de 200 Mo au plus. Un changement de version du même paquet WindowsApps est signalé. Une signature actuelle ne prouve pas l’intégrité du fichier historique. Le module ne lance aucun binaire examiné. Les enquêtes importées ou en VM n’utilisent jamais les services de la machine d’analyse.

### Vérifier la couverture

- Commencer par **Sources et intégrité**. Comparer les empreintes SHA-256 avec celles des originaux. Pour les disques, seul le fichier sélectionné et les journaux effectivement extraits sont hachés. Documenter les autres composants de la chaîne séparément.
- Examiner les signaux. Trace recherche les échecs et succès SSH et Windows 4625/4624 sur le même couple hôte/IP, dans une fenêtre glissante de dix minutes. Il signale cinq échecs, trois comptes distincts en échec ou un succès après trois échecs du même compte. Il remonte aussi certains changements de comptes, créations de tâches, installations de services et effacements de journaux.
- Revenir à la chronologie par IP, hôte ou compte. Les signaux sont regroupés et le premier déclenchement de chaque groupe est affiché. Les bornes incluent parfois des événements intercalés. Les détails textuels sont tronqués à 360 caractères. Contrôler les enregistrements d’origine avant d’attribuer une action.
- Exporter le rapport **HTML** ou **JSON**. Ces exports couvrent tout le dossier, indépendamment du filtre. Ils contiennent des données sensibles. Les observations automatiques demandent une validation humaine.

Les uploads sont temporaires. Le volume Docker `mini-dfir_investigations` conserve les événements normalisés, empreintes, résultats et métadonnées en clair. Pas de rétention automatique ni de sauvegarde intégrée. Un hash seul ne constitue pas une chaîne de conservation.

## 5. Réponse à incident avec accord obligatoire

Action disponible sur un hôte actif autorisé avec Python 3.10+ et les privilèges nécessaires — bloquer le trafic entrant d’une IPv4 publique unicast identifiée dans un signal. Les IP privées, les IPv6 et les noms d’hôte différents du nom local sont refusés. L’analyse hors ligne ne modifie jamais la VM. Le tableau de bord ne possède aucun droit d’administration sur la cible.

Vérifier la provenance du JSON et du script, l’identité de la machine et les dépendances réseau, puis utiliser une console locale de confiance sur l’hôte concerné. Le rapport JSON est non signé. L’exemple ci-dessous utilise un nom de fichier et un numéro à remplacer par ceux du rapport.

```powershell
python reponse.py rapport.json 1
```

Cette commande affiche seulement une simulation. Vérifier manuellement la légitimité du signal, l’autorisation et l’accès de secours. Un blocage affecte tous les ports entrants et peut couper une connexion d’administration. Pour demander l’exécution, ajouter `--appliquer`. Le script exige alors de recopier une phrase spécifique incluant l’action, l’IP, l’hôte et le nom de la règle dans un terminal interactif. Toute autre réponse annule l’action. Le consentement est demandé à chaque exécution.

Pour simuler le retrait, ajouter `--retirer` à la simulation. Le retrait réel demande aussi `--appliquer` et une nouvelle confirmation. La règle utilise Windows Defender Firewall ou une table Linux nftables dédiée. Vérifier la politique effective après intervention et conserver le journal opérateur. Les tests ont simulé les commandes, sans validation sur une cible active. Valider le blocage et le retrait dans une VM jetable avant tout usage opérationnel.

## 6. Code et vérification

| Fichier | Responsabilité |
|---|---|
| [mon_pc.py](mon_pc.py) et [etat_local.py](etat_local.py) | Session privée, journaux et mesures du PC |
| [captures.py](traceapp/captures.py) | Analyse des captures RAM et réseau dans le collecteur hors ligne |
| [engine.py](traceapp/engine.py) | Décodage, normalisation, empreintes et règles |
| [worker.py](traceapp/worker.py) et [vm.py](traceapp/vm.py) | Inventaire, file de traitement hors ligne et systèmes de fichiers |
| [web.py](traceapp/web.py) | Imports, recherche, pagination, exports |
| [reponse.py](reponse.py) | Simulation, accord et exécution locale |

Pour les tests unitaires, utilise `python -B -m unittest -q`. Après construction du collecteur, lance les tests des captures dans un conteneur isolé

```sh
docker run --rm --network none --read-only --cap-drop ALL --tmpfs /tmp:size=512m,mode=1777 mini-dfir-collecteur python check_captures.py
```

Ces tests génèrent des fichiers PCAP et PCAPNG, vérifient les exports, interrogent Volatility et testent le rejet d’images invalides. L’extraction RAM réussie est simulée. Une validation sur une vraie capture avec les symboles correspondants reste nécessaire.

Pour les tests d’intégration des journaux et VM après construction du tableau de bord, utilise ces commandes PowerShell. La construction télécharge le [journal public de python-evtx](https://github.com/williballenthin/python-evtx/blob/master/tests/data/system.evtx). Le test compare son SHA-256 et travaille dans un volume éphémère.

```powershell
docker build -f Dockerfile.test -t trace-local-test .
docker run --rm --network none --read-only --cap-drop ALL --tmpfs /tmp --tmpfs /cases:mode=1777 -v "${PWD}/traceapp:/opt/trace:ro" trace-local-test python verification.py
```

Avant toute mise en production partagée, prévoir l’authentification et les rôles, la séparation des dossiers, la protection et la sauvegarde des preuves, un audit infalsifiable des décisions, un circuit d’approbation authentifié, des tests de charge et la validation sur les hyperviseurs et systèmes réellement utilisés.

