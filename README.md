# Trace · Investigations Windows et Linux

Poste de travail DFIR local pour un analyste. Le moteur extrait les événements, les ordonne en UTC, applique des règles de corrélation et produit un rapport consultable hors ligne. Le collecteur lit les disques de VM sans démarrer le système invité. La réponse sur une machine active est une opération séparée qui exige une confirmation locale.

**Périmètre** — Version pilote. L’interface est publiée sur la boucle locale sans authentification. Toute personne ayant accès au service local peut consulter les rapports. Utiliser un poste d’analyse dédié avec des copies autorisées. Pour des fichiers suspects, isoler le laboratoire du réseau et des données de production. Le conteneur web a un réseau Docker, le collecteur VM fonctionne sans réseau.

## 1. Démarrer

Sur Windows avec Python 3.11+, Tk et Docker Desktop en mode Linux, double-clique sur [Ouvrir Trace.cmd](Ouvrir%20Trace.cmd). Le lanceur démarre le tableau de bord si nécessaire puis ouvre Trace dans ton navigateur. Le premier démarrage peut prendre quelques minutes.

**Confidentialité** — Le projet se trouve dans OneDrive sur ce poste. Avant de traiter une VM sensible, choisir un répertoire dédié non synchronisé, accessible à Docker, sur un support protégé. Dans un fichier local `.env` à la racine du projet, renseigner par exemple `TRACE_DEPOT=D:/DFIR/depot` puis relancer la commande de démarrage. Seul le contenu de ce répertoire doit être destiné au collecteur. À défaut, le répertoire est `depot/`. Garder aussi les exports et les journaux originaux hors des espaces synchronisés.

## Examiner mon PC en mémoire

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

L’examen extrait les journaux non compressés auth.log, secure, messages, syslog et les canaux EVTX Security, System et Sysmon depuis les systèmes de fichiers reconnus. Pas d’analyse RAM, de restauration de fichiers supprimés, de déchiffrement automatique ou de lecture de journaux systemd binaires. Les limites sont 64 journaux par image, 200 Mo par journal, 250 000 enregistrements parcourus par source et 50 000 événements normalisés par dossier. Les erreurs de lecture, les formats atypiques ou le manque de mémoire peuvent réduire la couverture. Vérifier les journaux techniques avec `docker compose logs collecteur dashboard`.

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
| [engine.py](traceapp/engine.py) | Décodage, normalisation, empreintes et règles |
| [worker.py](traceapp/worker.py) et [vm.py](traceapp/vm.py) | Inventaire, file de traitement hors ligne et systèmes de fichiers |
| [web.py](traceapp/web.py) | Imports, recherche, pagination, exports |
| [reponse.py](reponse.py) | Simulation, accord et exécution locale |

Pour les tests unitaires, utiliser `python -B -m unittest -q`. Pour les tests d’intégration après construction du dashboard, utiliser ces commandes PowerShell. La construction télécharge le [journal public de python-evtx](https://github.com/williballenthin/python-evtx/blob/master/tests/data/system.evtx). Le test compare son SHA-256 et travaille dans un volume éphémère.

```powershell
docker build -f Dockerfile.test -t trace-local-test .
docker run --rm --network none --read-only --cap-drop ALL --tmpfs /tmp --tmpfs /cases:mode=1777 -v "${PWD}/traceapp:/opt/trace:ro" trace-local-test python verification.py
```

Avant toute mise en production partagée, prévoir l’authentification et les rôles, la séparation des dossiers, la protection et la sauvegarde des preuves, un audit infalsifiable des décisions, un circuit d’approbation authentifié, des tests de charge et la validation sur les hyperviseurs et systèmes réellement utilisés.

