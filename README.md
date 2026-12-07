# Get-SCCMHealth

![PowerShell 5.1](https://img.shields.io/badge/PowerShell-5.1-5391FE?logo=powershell&logoColor=white)
![Lecture seule](https://img.shields.io/badge/mode-lecture%20seule-2ea44f)
![Licence MIT](https://img.shields.io/badge/licence-MIT-blue)

Bilan de santé **SCCM** en lecture seule : un script PowerShell qui interroge le site, la base SQL, WSUS et l'Active Directory, puis produit un rapport HTML à onglets avec une liste de constats priorisés.

> *English: read-only health check for Microsoft Configuration Manager (SCCM). It produces a tabbed HTML report. The report and the script comments are in French.*

## En bref

- **Lecture seule** : aucune modification de l'infrastructure (détails [plus bas](#lecture-seule--ce-que-le-script-fait-et-ne-fait-pas)).
- **Sans configuration** : serveur de site, instance SQL, base CM et partages de sources sont détectés automatiquement.
- **Un onglet Constats** en tête du rapport, classé par gravité (critique, alerte, info, OK), avec renvoi vers l'onglet concerné.
- **Planifiable** : conçu pour tourner chaque jour en tâche planifiée, avec rétention automatique des anciens rapports.
- **Sans référentiel mensuel à maintenir** : le niveau de mise à jour cumulative est déduit du catalogue des mises à jour synchronisé par SCCM.

## Ce qui est contrôlé

| Onglet | Contenu |
|---|---|
| Constats | Synthèse de tous les points relevés, du plus grave au moins grave |
| Infra | Schéma de l'infrastructure généré automatiquement (rôles, SQL, SUP, DP, AD, consoles, clients), OS, mise à jour cumulative, disques et dernier démarrage de chaque serveur, consoles installées (alerte au-delà de 5 postes de travail) |
| Site | Composants et rôles en alerte avec leurs messages, backlog des inbox, charge du serveur de site et du serveur SQL, prérequis pour la génération du rapport |
| Distribution | Points de distribution, groupes de DP, groupes de limites, état de distribution des contenus, nombre de clients par groupe de limites et clients hors de tout groupe (par réseau) |
| Sources | Répertoires des partages de sources qui ne sont plus utilisés par aucun objet SCCM, avec un rappel de prudence avant toute suppression |
| Mises à jour | WSUS / SUP (synchronisation, SUSDB, WsusPool), synthèse par produit en postes (Windows, Office, Edge, Defender...), détail par mise à jour, versions réellement installées |
| Déploiements | Nombre par type, déploiements récents, top des taux d'erreur, séquences de tâches obligatoires, ciblage All Systems |
| Regroupements | Évaluation des regroupements (durées, erreurs) |
| Clients | Santé, inactivité, version du client, OS et fin de support, BitLocker (inventaire), espace disque, PC présents dans l'AD mais absents de SCCM, paramètres client personnalisés et par défaut, avec pour chaque composant le nombre de postes où un paramètre plus prioritaire le remplace |
| Matériel | Modèles de postes (variantes d'un même modèle regroupées), Secure Boot, compatibilité Windows 11 (exigences Microsoft) |
| Messages d'état | Erreurs et avertissements les plus fréquents, avec le texte complet du dernier message et la signification des codes d'erreur |
| Masterisation | Séquences de tâches réussies et en échec, étapes en erreur, niveau de mise à jour des images OS, images de démarrage comparées à l'ADK du serveur de site |
| SQL | Version, mémoire, tailles, journaux, sauvegardes, plus grosses tables, fragmentation des index (option) |
| Tâches planifiées | Tâches créées par un compte de domaine sur les serveurs SCCM et leur dernier résultat |
| RBAC | Utilisateurs administratifs, état des comptes dans l'AD, dernière ouverture de la console |

Chaque onglet se termine par la liste des journaux à consulter pour creuser une erreur.

## Lecture seule : ce que le script fait et ne fait pas

**Il lit :**
- la base SQL du site, `msdb` et des vues système SQL (requêtes `SELECT` et `DBCC SQLPERF(LOGSPACE)`) ;
- le fournisseur SMS et les serveurs du site par WMI / CIM, le registre en lecture seule (`StdRegProv` : `GetDWORDValue`, `GetStringValue`, `EnumKey`), les correctifs installés (`Win32_QuickFixEngineering`) ;
- l'Active Directory (LDAP) ;
- sur les SUP, par WinRM : configuration WSUS, IIS et emplacement de la SUSDB ;
- les tâches planifiées des serveurs SCCM (`Get-ScheduledTask`).

**Il écrit uniquement :**
- le journal d'exécution dans `<OutDir>\Logs\SCCMHealth_*.log` ;
- le rapport dans `<OutDir>\Rapports\SCCMHealth_<site>_*.html` ;
- la rétention supprime **seulement** les fichiers `SCCMHealth_*.log` et `SCCMHealth_*.html` de ces deux dossiers, au-delà de `-RetentionDays` jours.

**Il ne fait jamais :** modifier un objet SCCM, une GPO, un service, la configuration WinRM ou du pare-feu, activer BitLocker, écrire dans une base SQL ou dans l'AD.

## Faites vérifier le script avant de l'exécuter

Le script **n'est pas signé numériquement**. Avant de le lancer sur une infrastructure de production, prenez quelques minutes pour vérifier par vous-même qu'il est bien en lecture seule. Le plus simple est de le faire analyser par une IA (Claude, ChatGPT, Copilot...) :

1. Joignez `Get-SCCMHealth.ps1` **en tant que fichier** (il fait environ 300 Ko, un copier-coller risque d'être tronqué).
2. Utilisez par exemple ce prompt :

```text
Tu es auditeur sécurité PowerShell. Analyse le script Get-SCCMHealth.ps1 joint et réponds précisément :
1. Le script est-il strictement en lecture seule vis-à-vis de l'infrastructure (SCCM, SQL, Active Directory,
   GPO, serveurs, postes) ? Liste, avec le numéro de ligne, toute commande qui crée, modifie ou supprime
   quelque chose : fichiers, registre, services, WMI/CIM, requêtes SQL INSERT/UPDATE/DELETE/EXEC, objets AD ou GPO.
2. Le script envoie-t-il des données vers l'extérieur (Internet, e-mail, partage réseau sans lien avec SCCM) ?
3. Télécharge-t-il ou exécute-t-il du code distant ?
4. Quels droits et quels flux réseau utilise-t-il ?
Termine par un verdict clair et la liste des points qui mériteraient mon attention.
```

Les seules écritures attendues sont celles décrites ci-dessus (dossiers `Logs` et `Rapports`, rétention de ses propres fichiers).

3. Une fois le script vérifié, débloquez le fichier téléchargé (marque « provenant d'Internet ») :

```powershell
Unblock-File -Path C:\Scripts\SCCMHealth\Get-SCCMHealth.ps1
```

> Si une GPO impose la stratégie d'exécution `AllSigned`, elle prime sur le paramètre `-ExecutionPolicy` : signez alors le script avec un certificat de signature de code de votre PKI interne.

## Prérequis

| Élément | Détail |
|---|---|
| PowerShell | Windows PowerShell 5.1, console lancée **en administrateur** |
| SCCM | Rôle *Read-only Analyst* au minimum |
| SQL | Lecture sur la base du site (`CM_xxx`) et `msdb`, permission `VIEW SERVER STATE` |
| Serveurs du site | Administrateur local (WMI, partages `C$` et `SMS_<site>`) |
| Réseau | SQL, WinRM (5985) ou WMI/DCOM (135 et ports RPC dynamiques), SMB (445), LDAP (389). WinRM vers les SUP pour le détail WSUS |
| Inventaire matériel | Pour une compatibilité Windows 11 complète : classes TPM (`Win32_Tpm`), Firmware (`SMS_Firmware`) et Boîtier système (`Win32_SystemEnclosure`). Pour BitLocker : `Win32_EncryptableVolume` |

Le poste d'exécution idéal est le serveur de site ou un serveur d'administration équipé de la console SCCM (elle sert aussi à traduire les codes d'erreur). L'onglet **Site > Prérequis** indique ce qui manque.

### Modèle de tiering (Tier 0 / 1 / 2)

Le script **ne gère pas le cloisonnement en tiers**. Il s'exécute avec un seul compte et se connecte (WMI, SMB, WinRM) à tous les serveurs du site, points de distribution compris, ainsi qu'aux serveurs qui hébergent les partages de sources. Il ne se connecte à aucun poste de travail : les informations sur les clients viennent de la base SQL. La lecture de l'AD ne demande aucun droit d'administration.

Si votre environnement applique le tiering :
- exécutez le rapport avec un compte dédié du tier qui administre SCCM (en général le Tier 1, ou le Tier 0 si SCCM gère les contrôleurs de domaine), depuis un serveur de ce même tier ;
- n'utilisez jamais un compte Domain Admins ;
- si une partie des serveurs du site relève d'un autre tier (par exemple des points de distribution classés Tier 2), le script essaiera quand même de s'y connecter et les accès refusés apparaîtront en alerte dans le rapport. Il faudra alors peut-être lancer deux tâches avec deux comptes distincts (Tier 1 et Tier 2), chacun ayant la lecture SCCM et SQL, en sachant que chaque rapport signalera les serveurs de l'autre tier comme inaccessibles.

## Utilisation

```powershell
Set-Location C:\Scripts\SCCMHealth
.\Get-SCCMHealth.ps1
```

Le rapport est créé dans `C:\Temp\SCCMHealth\Rapports` et s'ouvre dans n'importe quel navigateur (fichier HTML autonome, sans dépendance externe).

### Exemples

```powershell
# Analyse sur 14 jours, avec la fragmentation des index SQL (plus long)
.\Get-SCCMHealth.ps1 -Days 14 -IndexFrag

# Seulement certains onglets (accents et espaces facultatifs : MisesAJour = 'Mises à jour')
.\Get-SCCMHealth.ps1 -Onglets Infra,Site,MisesAJour,Clients

# Serveurs indiqués explicitement, sans test individuel des DP
.\Get-SCCMHealth.ps1 -SiteServer SRVCM01.contoso.com -SqlServer SRVSQL\INST01 -Database CM_P01 -SkipDPCheck
```

### Paramètres

| Paramètre | Défaut | Rôle |
|---|---|---|
| `-SiteServer` | détection auto | Serveur de site (ce serveur, console SCCM, client SCCM, puis AD) |
| `-SqlServer` | détection auto | Instance SQL du site (`SRVSQL` ou `SRVSQL\INSTANCE`) |
| `-Database` | détection auto | Base du site (`CM_xxx`) |
| `-Days` | `7` | Période analysée (jours) |
| `-Top` | `50` | Nombre de lignes des classements |
| `-Onglets` | tous | Onglets à produire ; les contrôles des autres onglets ne sont pas exécutés |
| `-OutDir` | `C:\Temp\SCCMHealth` | Dossier racine des sous-dossiers `Logs` et `Rapports` |
| `-RetentionDays` | `90` | Conservation des rapports et journaux du script |
| `-InboxAgeDays` | `1` | Âge au-delà duquel un fichier d'inbox est considéré comme bloqué |
| `-MinTargets` | `10` | Nombre minimum de cibles pour le classement des déploiements en erreur |
| `-SourceRoots` | détection auto | Partages de sources à contrôler |
| `-SourceExclude` | aucun | Chemins ignorés par la détection automatique des partages de sources |
| `-SusdbPath` | détection auto | Emplacement de `SUSDB.mdf` (WID) si la détection échoue |
| `-SkipDPCheck` | | Pas de test individuel des points de distribution |
| `-SkipSources` | | Pas de recherche des répertoires de sources inutilisés |
| `-SkipScheduledTasks` | | Pas d'inventaire des tâches planifiées |
| `-IndexFrag` | | Calcule la fragmentation des index de la base CM (plus long) |

## Planifier un rapport quotidien

Dans le **Planificateur de tâches**, créez une tâche avec les réglages suivants :

![Tâche planifiée](docs/planificateur.png)

| Onglet | Réglage |
|---|---|
| Général | Compte de service disposant des droits listés dans les prérequis. Cocher **Exécuter même si l'utilisateur n'est pas connecté** et **Exécuter avec les autorisations maximales** |
| Déclencheurs | Tous les jours, par exemple à 6 h 30 |
| Actions > Programme/script | `powershell.exe` |
| Actions > Ajouter des arguments | `-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "C:\Scripts\SCCMHealth\Get-SCCMHealth.ps1"` |
| Actions > Commencer dans | `C:\Scripts\SCCMHealth` |

Les paramètres du script s'ajoutent à la fin des arguments, par exemple :
`... -File "C:\Scripts\SCCMHealth\Get-SCCMHealth.ps1" -Days 14 -OutDir "D:\Rapports\SCCMHealth"`

`-ExecutionPolicy Bypass` ne s'applique qu'à cette exécution : la stratégie du serveur n'est pas modifiée.

## Lire le rapport

- Commencez par l'onglet **Constats** : il liste les points **CRITIQUE**, **ALERTE**, **INFO** et **OK** avec l'onglet concerné. Le nombre de points critiques et d'alertes est affiché sur chaque onglet.
- Une **cellule rouge** signale une valeur hors norme. Les notes sous chaque tableau expliquent les colonnes et les seuils.
- Les seuils sont indicatifs : adaptez-les à votre contexte.
- Les heures sont affichées en heure locale.

## Maintenance du script

Le script est pensé pour fonctionner dans la durée sans mise à jour régulière :

- **Mises à jour cumulatives Windows** : le niveau de chaque poste, serveur et image est déduit du catalogue des mises à jour synchronisé par SCCM (titres des mises à jour cumulatives), ou à défaut du scan des postes. Il suffit que les produits Windows concernés soient synchronisés par le SUP. Pour un serveur dont le produit n'est pas synchronisé, le rapport affiche le dernier correctif installé d'après Windows et sa date.
- **Nouvelle version de Windows** : ajoutez une ligne dans `$OsRefData` (nom, date de sortie, fin de support). Sans cela, la version apparaît « non référencée » et sa fin de support n'est pas contrôlée.
- **Processeurs compatibles Windows 11** : une nouvelle gamme de processeurs non reconnue apparaît « À vérifier », sans fausse alerte.

## Limites connues

- Le rapport et les commentaires du script sont en français.
- Le modèle de tiering n'est pas pris en charge (voir [Modèle de tiering](#modèle-de-tiering-tier-0--1--2)).
- Les hiérarchies avec site d'administration centrale (CAS) n'ont pas été testées.
- Certaines informations dépendent de l'inventaire matériel activé dans les paramètres client.

## Contribuer

Les issues et pull requests sont bienvenues. Avant de partager une capture ou un extrait de rapport, **masquez les noms de serveurs, de domaine et de site** : le rapport contient des informations sur votre infrastructure.

## Auteur et licence

Développé par Yvan Pinard ([winappack.fr](https://winappack.fr)), coécrit avec [Claude Code](https://claude.com/claude-code) (Anthropic). Distribué sous licence [MIT](LICENSE). Le script est fourni tel quel, sans garantie : lisez-le et testez-le avant tout usage en production.