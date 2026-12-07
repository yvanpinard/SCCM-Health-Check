# Get-SCCMHealth.ps1 | version 2.0 du 06/12/2026 | Yvan Pinard (https://winappack.fr) | licence MIT
#requires -Version 5.1
<#
.SYNOPSIS
    Bilan de santé SCCM en lecture seule, avec rapport HTML à onglets.

.DESCRIPTION
    Contrôles réalisés :
      0. Prérequis : compte, élévation, accès administrateur (WMI, partage C$) aux serveurs SCCM
      1. Site, rôles et composants en alerte avec le détail de leurs messages, backlog et fichiers anciens des inbox
      2. Points de distribution (joignabilité, groupes de distribution, groupes de limites et limites) et état de distribution des contenus,
         clients rattachés à chaque groupe de limites et clients hors de tout groupe
      3. Points de gestion (mplist, compression xpress orpheline dans IIS)
         Sources : répertoires (niveau 1, et niveau 2 des répertoires partiellement utilisés) des partages de sources
         qui ne sont plus utilisés par aucun objet SCCM (applications lues par le fournisseur SMS) ; partages déduits des sources
         des applications, packages, pilotes et packages de pilotes si -SourceRoots est vide
      4. WSUS / SUP (source de synchro, base SUSDB avec emplacement et taille, synchro, services, WsusPool, synthèse du scan), synthèse par produit (Windows, Office,
         Edge, Defender...) en postes distincts : ciblés, concernés, à jour, mise à jour récente ; détail par mise à jour déployée, version réellement installée sur les postes
      5. Déploiements (nombre par type et déploiements créés ces 30 derniers jours, hors mises à jour SUP ; top en % d'erreur, TS obligatoires, ciblage All Systems)
      6. Évaluation des regroupements
      7. État des clients (synthèse, seuils d'inactivité et de nettoyage, santé, version du client attendue,
         OS et fin de support, BitLocker d'après l'inventaire, espace libre sur C:, PC de l'AD absents de SCCM),
         paramètres client réellement appliqués par composant (priorités et masquages)
         Parc matériel : modèles de postes (une ligne par RAM, Secure Boot détaillé par état), compatibilité Windows 11
         (exigences Microsoft), postes à vérifier
      8. Messages d'état les plus récurrents (erreurs et avertissements), alerte si une erreur touche plus de 5 % du parc
         ou un avertissement plus de 10 %
      9. Masterisation : séquences de tâches réussies / en échec, étapes en erreur, niveau de mise à jour des images OS
         utilisées par les séquences (KB cumulatives manquantes, maintenance planifiée), images de démarrage comparées à l'ADK du serveur de site
     10. Mises à jour SCCM (Mises à jour et maintenance, avec date de publication)
     11. SQL (version, mémoire, tailles, ratio par poste, journaux, sauvegardes, tables, fragmentation en option)
     12. Charge du serveur de site (et du serveur SQL s'il est distinct) : CPU, RAM, services (onglet Site)
     13. Tâches planifiées créées par un compte de domaine (hors comptes ordinateur) sur les serveurs SCCM, avec leur dernier résultat
     14. RBAC : utilisateurs administratifs, membres des groupes, état AD, dernière connexion AD et dernière ouverture de la console
     15. Infra : schéma de l'infrastructure SCCM complété automatiquement (serveurs par rôle, SQL, SUP, AD, consoles, clients, DP),
         rôles et système de chaque serveur (OS, mise à jour cumulative, disques, dernier démarrage), consoles installées (alerte au-delà de 5 postes)

    Rapport HTML : une cellule rouge signale une valeur hors norme. Les heures sont affichées en heure locale.
    Chaque onglet se termine par la liste des journaux à consulter pour analyser les erreurs.
    Sorties : $OutDir\Logs (transcription de l'exécution) et $OutDir\Rapports (rapport HTML), conservées $RetentionDays jours.
    Seuls les fichiers SCCMHealth_*.log / *.html de ces deux dossiers sont supprimés par la rétention.
    Serveur de site, base SQL et partages de sources : détectés automatiquement si les paramètres sont vides.
    Aucune modification n'est effectuée.

.NOTES
    Version 2.0 du 06/12/2026. Auteur : Yvan Pinard (https://winappack.fr). Licence MIT.
    PowerShell 5.1, à lancer en administrateur.
    Droits : lecture SCCM (Read-only Analyst minimum), lecture sur la base CM et msdb + VIEW SERVER STATE,
             admin local des serveurs de site (C$, SMS_<site>, WMI).
    Les seuils d'alerte sont indicatifs, à ajuster au contexte.
    Niveau de mise à jour cumulative : déduit du catalogue des mises à jour synchronisé par SCCM (titres des mises à jour
    cumulatives, à défaut scan des postes), sans référentiel mensuel à maintenir.
    $OsRefData (noms et fins de support des versions de Windows) : ajouter une ligne à la sortie d'une nouvelle version.
    Source : https://learn.microsoft.com/windows/release-health/
    Parc matériel : activer dans les paramètres client les classes d'inventaire TPM (Win32_Tpm), Firmware (SMS_Firmware)
    et Boîtier système (Win32_SystemEnclosure) pour une compatibilité Windows 11 complète.

.LINK
    https://github.com/yvanpinard/SCCM-Health-Check

.EXAMPLE
    .\Get-SCCMHealth.ps1
.EXAMPLE
    .\Get-SCCMHealth.ps1 -Days 14 -IndexFrag
.EXAMPLE
    .\Get-SCCMHealth.ps1 -Onglets Infra,Site,'Mises à jour',Clients
    Ne produit que ces onglets (et Constats) : les contrôles des autres onglets ne sont pas exécutés. Accents et espaces facultatifs (MisesAJour).
.EXAMPLE
    .\Get-SCCMHealth.ps1 -SiteServer SRVCM01.contoso.com -SqlServer SRVSQL\INST01 -Database CM_P01 -SkipDPCheck
    Serveur de site, SQL et partages de sources sont détectés automatiquement si les paramètres sont vides.
#>
[CmdletBinding()]
param(
    [string]$SiteServer = '',                         # vide = détection automatique (ce serveur, console SCCM, client SCCM, AD)
    [string]$SqlServer  = '',                         # vide = détection automatique (ex : SRVSQL ou SRVSQL\INSTANCE)
    [string]$Database   = '',                         # vide = détection automatique
    [int]$Days = 7,                                   # période analysée
    [int]$Top = 50,                                   # nombre de lignes dans les tops
    [int]$InboxAgeDays = 1,                           # au-delà, un fichier d'inbox est considéré comme bloqué
    [int]$MinTargets = 10,                            # cibles minimum pour le top des déploiements en % d'erreur
    [string[]]$Onglets = @(),                         # onglets à produire, vide = tous (ex. -Onglets Infra,Site,Clients ; accents et espaces facultatifs)
    [string]$OutDir = 'C:\Temp\SCCMHealth',           # dossiers Logs (journaux) et Rapports (HTML)
    [int]$RetentionDays = 90,                         # conservation des rapports et journaux du script
    [switch]$SkipDPCheck,                             # pas de test individuel des DP (ping, ports, disques)
    [string[]]$SourceRoots = @(),                     # partages de sources à contrôler ; vide = déduits des sources (applications, packages, pilotes)
    [string[]]$SourceExclude = @(),                   # chemins ignorés par la détection automatique des partages de sources (SMS_<site> déjà exclu)
    [switch]$SkipSources,                             # pas de recherche des répertoires de sources inutilisés
    [switch]$SkipScheduledTasks,                      # pas d'inventaire des tâches planifiées des serveurs SCCM
    [string]$SusdbPath = '',                          # emplacement de SUSDB.mdf (WID) si la détection automatique échoue, ex. D:\DATABASE\SUSDB.mdf
    [switch]$IndexFrag                                # fragmentation des index de la base CM (plus long)
)

$ErrorActionPreference = 'Stop'
$ScriptVersion = '2.0'

# Onglets : -Onglets vide = tous. Comparaison sans accents, espaces, apostrophes ni casse (« MisesAJour » = « Mises à jour »)
$TabNames = @('Infra', 'Site', 'Distribution', 'Sources', 'Mises à jour', 'Déploiements', 'Regroupements', 'Clients', 'Matériel',
              "Messages d'état", 'Masterisation', 'SQL', 'Tâches planifiées', 'RBAC')
function ConvertTo-TabKey([string]$Text) { ($Text.Normalize([Text.NormalizationForm]::FormD) -replace '\p{Mn}', '' -replace "[\s'’_\-]", '').ToLower() }
$TabSel = $null
if ($Onglets) {
    $tabMap = @{}; foreach ($t in $TabNames) { $tabMap[(ConvertTo-TabKey $t)] = $t }
    $TabSel = @(foreach ($o in ($Onglets -split ',')) {
        $k = ConvertTo-TabKey $o
        if (-not $k) { continue }
        if (-not $tabMap.ContainsKey($k)) { throw "Onglet inconnu : '$($o.Trim())'. Onglets possibles : $($TabNames -join ', ')" }
        $tabMap[$k]
    }) | Select-Object -Unique
    $TabSel = @($TabSel)
}
# Contrôles nécessaires à un autre onglet : exécutés même si leur onglet n'est pas demandé (leurs tableaux restent masqués)
$CheckDeps = @{ 'WSUS / SUP' = @('Infra') }   # source de synchronisation et SUSDB des SUP, utilisées par le schéma Infra
$stamp = Get-Date -Format 'yyyyMMdd_HHmm'
$LogDir    = Join-Path $OutDir 'Logs'
$ReportDir = Join-Path $OutDir 'Rapports'
$null = New-Item -ItemType Directory -Path $LogDir, $ReportDir -Force
Start-Transcript -Path (Join-Path $LogDir "SCCMHealth_${stamp}.log") | Out-Null

# Rétention : suppression des rapports et journaux de ce script plus anciens que $RetentionDays jours (rien d'autre)
$old = @(Get-ChildItem -LiteralPath $LogDir, $ReportDir -File -Filter 'SCCMHealth_*' -ErrorAction SilentlyContinue |
         Where-Object { $_.Extension -in '.log', '.html' -and $_.LastWriteTime -lt (Get-Date).AddDays(-$RetentionDays) })
$old | Remove-Item -Force -ErrorAction SilentlyContinue
Write-Host "Rétention $RetentionDays j : $($old.Count) ancien(s) fichier(s) supprimé(s)" -ForegroundColor DarkGray
trap { Write-Host "ERREUR BLOQUANTE : $_" -ForegroundColor Red; Stop-Transcript | Out-Null; break }

$Sections = New-Object System.Collections.Generic.List[object]
$TabNotice = @{}   # avertissement affiché en tête d'un onglet (titre, texte)
$Findings = New-Object System.Collections.Generic.List[object]

#region Référentiels
# Crédit affiché en haut à droite du rapport. $LogoSvg : logo WinAppack (SVG intégré au rapport ; vide : nom seul)
$AuthorName = 'Yvan Pinard'
$AuthorUrl  = 'https://winappack.fr'
$RepoUrl    = 'https://github.com/yvanpinard/SCCM-Health-Check'
$License    = 'Licence MIT'
$LogoSvg    = @'
<svg width="200" height="173" version="1.1" viewBox="0 0 200 173" xmlns="http://www.w3.org/2000/svg">
<defs>
<linearGradient id="b" x2="1" gradientTransform="matrix(167 0 0 167 623 75)" gradientUnits="userSpaceOnUse">
<stop stop-color="#272f69" offset="0"/>
<stop stop-color="#272f69" offset=".12"/>
<stop stop-color="#263c90" offset=".28"/>
<stop stop-color="#384b9b" offset=".51"/>
<stop stop-color="#263c90" offset=".74"/>
<stop stop-color="#272f69" offset=".89"/>
<stop stop-color="#272f69" offset="1"/>
</linearGradient>
<linearGradient id="a" x2="1" gradientTransform="matrix(61 0 0 61 719 69)" gradientUnits="userSpaceOnUse">
<stop stop-color="#272f69" offset="0"/>
<stop stop-color="#272f69" offset=".12"/>
<stop stop-color="#263c90" offset=".28"/>
<stop stop-color="#384b9b" offset=".51"/>
<stop stop-color="#263c90" offset=".74"/>
<stop stop-color="#272f69" offset=".89"/>
<stop stop-color="#272f69" offset="1"/>
</linearGradient>
</defs>
<g id="c" transform="translate(-623 14)" stroke-width="1.9">
<g fill="#66b32e">
<path d="m749 9.3-7.3 3.1-8.7-20 7.3-3.1z"/>
<path d="m769 8.6-7.9-0.5 1.4-22 7.9 0.5z"/>
<path d="m787 17-6.3-4.7 13-18 6.3 4.7z"/>
<path d="m799 33-3.1-7.3 20-8.7 3.1 7.3z"/>
<path d="m800 51 0.93-7.8 22 2.6-0.93 7.8z"/>
</g>
<path d="m715-8.3 21 21h-92v127h146v19h-167v-167z" fill="url(#b)"/>
<path d="m719 94-6.9 19c-0.43 1.2-1.3 1.8-2.6 1.8h-15c-1.3 0-2.2-0.61-2.6-1.8l-27-72c-0.36-1.1-0.27-2.6 1.8-2.6h19c1.3 0 2.1 0.61 2.5 1.8l14 43 12-43c0.41-1.2 1.2-1.9 2.5-1.9h19c1.7 0 2.3 1.1 1.8 2.6l-7.6 24" fill="#272f69"/>
<path d="m780 22c-42 60-53 68-50 43l-11 29 6.6 19c0.29 0.84 1.1 1.4 2 1.4h16c0.86 0 1.6-0.53 1.9-1.3" fill="url(#a)"/>
</g>
</svg>
'@

# Codes d'erreur fréquents. Les autres sont traduits par SrsResources.dll si la console SCCM est installée sur ce poste.
$ErrText = @{
    '0x80004005' = 'E_FAIL : erreur non spécifiée'
    '0x800703EE' = 'ERROR_FILE_INVALID : le volume du fichier a été modifié de l''extérieur, le fichier ouvert n''est plus valide'
    '0x8007045B' = 'ERROR_SHUTDOWN_IN_PROGRESS : arrêt du système en cours'
    '0x80240438' = 'WU_E_PT_ENDPOINT_UNREACHABLE : aucune route ou connectivité réseau vers le serveur de mises à jour'
    '0x80240439' = 'WU_E_PT_INVALID_FORMAT : les données reçues ne respectent pas le format attendu'
    '0x80240440' = 'WU_E_PT_ENDPOINT_DISCONNECTED : la connexion au serveur de mises à jour a été interrompue'
    '0x80240442' = 'WU_E_PT_OBJECT_FAULTED : objet en état d''erreur suite à une erreur précédente'
    '0x80244007' = 'WU_E_PT_SOAPCLIENT_SOAPFAULT : erreur SOAP renvoyée par le serveur WSUS'
    '0x80244010' = 'WU_E_PT_EXCEEDED_MAX_SERVER_TRIPS : nombre maximal d''allers-retours avec le serveur dépassé'
    '0x8024401C' = 'WU_E_PT_HTTP_STATUS_REQUEST_TIMEOUT : HTTP 408, le serveur a dépassé le délai d''attente'
    '0x8024402C' = 'WU_E_PT_WINHTTP_NAME_NOT_RESOLVED : nom du proxy ou du serveur non résolu (DNS, proxy)'
    '0x87D00602' = 'SCCM : délai dépassé pour la demande d''emplacement de contenu'
    '0x87D00605' = 'SCCM : l''outil d''analyse (scan tool) a été supprimé'
    '0x87D00692' = 'SCCM : conflit de stratégie de groupe (une GPO impose un autre serveur WSUS que le SUP)'
}

# Versions de Windows : build;serveur(1/0);nom;sortie;fin des mises à jour (Entreprise/Éducation, support étendu pour les serveurs).
# Dates fixées par le cycle de vie Microsoft : rien à mettre à jour, sauf pour ajouter une nouvelle version de Windows.
# Une version absente est affichée « Windows 11 (build N, non référencé) », sans contrôle de fin de support.
$OsRefData = @'
26300;0;Windows 11 26H2;2026-09;2029-10-09
28000;0;Windows 11 26H1;2026-02;2029-03-13
26200;0;Windows 11 25H2;2025-09;2028-10-10
26100;0;Windows 11 24H2 / LTSC 2024;2024-10;2027-10-12
22631;0;Windows 11 23H2;2023-10;2026-11-10
22621;0;Windows 11 22H2;2022-09;2025-10-14
22000;0;Windows 11 21H2;2021-10;2024-10-08
19045;0;Windows 10 22H2;2022-10;2025-10-14
19044;0;Windows 10 21H2 / LTSC 2021;2021-11;
19043;0;Windows 10 21H1;2021-05;2022-12-13
19042;0;Windows 10 20H2;2020-10;2023-05-09
19041;0;Windows 10 2004;2020-05;2021-12-14
17763;0;Windows 10 LTSC 2019;2018-11;2029-01-09
14393;0;Windows 10 LTSB 2016;2016-08;2026-10-13
26100;1;Windows Server 2025;2024-11;2034-11-14
20348;1;Windows Server 2022;2021-08;2031-10-14
17763;1;Windows Server 2019;2018-11;2029-01-09
14393;1;Windows Server 2016;2016-08;2027-01-12
9600;1;Windows Server 2012 R2;2013-10;2023-10-10
9600;0;Windows 8.1;2013-10;2023-01-10
7601;1;Windows Server 2008 R2;2011-02;2020-01-14
7601;0;Windows 7 SP1;2011-02;2020-01-14
'@
$OsRef = foreach ($l in ($OsRefData -split "`r?`n" | Where-Object { $_ -match '^\d' })) {
    $f = $l.Split(';')
    [pscustomobject]@{ Build = [int]$f[0]; Serveur = ($f[1] -eq '1'); Nom = $f[2]; Sortie = $f[3]; FinSupport = $f[4] }
}

# Journaux à consulter par onglet : onglet|journal|emplacement|usage
# {SITE} = dossier Logs du serveur de site (partage SMS_<site>), {POSTE} = journaux du client SCCM sur le poste
$LogRefData = @'
Site|smsexec.log|{SITE}|Démarrage, arrêt et plantage des threads de tous les composants du site
Site|sitestat.log|{SITE}|Disponibilité et espace disque des systèmes de site (état des rôles)
Site|compsumm.log|{SITE}|Calcul de l'état des composants (Critique / Alerte)
Site|sitecomp.log|{SITE}|Installation et maintenance des composants sur les systèmes de site
Site|inboxmgr.log|{SITE}|Transferts entre inbox (fichiers bloqués)
Site|SMSProv.log|{SITE} (serveur du fournisseur SMS)|Accès WMI à la base : erreurs de console et de scripts
Site|hman.log|{SITE}|Mises à jour SCCM : synchronisation, applicabilité, états
Site|dmpdownloader.log|{SITE} (point de connexion de service)|Téléchargement des mises à jour SCCM
Site|CMUpdate.log|{SITE}|Installation des mises à jour SCCM
Site|ConfigMgrPrereq.log|Racine C:\ du serveur de site|Vérification des prérequis avant mise à jour
Distribution|distmgr.log|{SITE}|Création et mise à jour des contenus, installation des DP
Distribution|PkgXferMgr.log|{SITE}|Envoi des contenus vers les DP distants
Distribution|smsdpprov.log|DP : SMS_DP$\sms\logs|Extraction des contenus reçus par le DP
Distribution|smsdpmon.log|DP : SMS_DP$\sms\logs|Validation planifiée du contenu du DP
Distribution|PullDP.log|DP d'extraction : C:\Windows\CCM\Logs|Téléchargement des contenus par un DP d'extraction
Distribution|mpcontrol.log|{SITE} ou SMS\Logs du MP distant|Disponibilité du MP, testée toutes les 10 minutes
Distribution|Journaux IIS|C:\inetpub\logs\LogFiles\W3SVC1 du MP ou du DP|Erreurs HTTP (500, 503) reçues par les clients
Mises à jour|wsyncmgr.log|{SITE}|Synchronisation des mises à jour
Mises à jour|WCM.log|{SITE}|Configuration du SUP et connexion à WSUS
Mises à jour|WSUSCtrl.log|{SITE} ou SMS\Logs du SUP distant|Configuration, santé et accès à la base de WSUS
Mises à jour|SUPSetup.log|{SITE} ou SMS\Logs du SUP distant|Installation du rôle SUP
Mises à jour|ruleengine.log|{SITE}|Règles de déploiement automatique (ADR)
Mises à jour|SoftwareDistribution.log|Serveur WSUS : C:\Program Files\Update Services\LogFiles|Synchronisation côté WSUS
Mises à jour|ScanAgent.log|{POSTE}|Demandes de scan et serveur WSUS utilisé
Mises à jour|WUAHandler.log|{POSTE}|Résultat du scan Windows Update, conflit de GPO (0x87D00692)
Mises à jour|UpdatesDeployment.log|{POSTE}|Évaluation des déploiements de mises à jour et échéances
Mises à jour|UpdatesHandler.log|{POSTE}|Téléchargement et installation des mises à jour
Mises à jour|WindowsUpdate.log|Poste : à générer avec Get-WindowsUpdateLog|Détail de l'agent Windows Update
Déploiements|policypv.log|{SITE}|Génération des stratégies après création ou modification d'un déploiement
Déploiements|offermgr.log|{SITE}|Mise à jour des déploiements de packages et de séquences de tâches
Déploiements|PolicyAgent.log|{POSTE}|Réception des stratégies par le poste
Déploiements|AppIntentEval.log|{POSTE}|Applicabilité, exigences et dépendances des applications
Déploiements|AppDiscovery.log|{POSTE}|Détection de l'application (installée ou non)
Déploiements|AppEnforce.log|{POSTE}|Ligne de commande et code retour de l'installation
Déploiements|CAS.log, ContentTransferManager.log, DataTransferService.log|{POSTE}|Recherche et téléchargement du contenu
Déploiements|LocationServices.log|{POSTE}|Choix du MP, du DP et du SUP (groupes de limites)
Déploiements|execmgr.log|{POSTE}|Packages, programmes et lancement des séquences de tâches
Regroupements|colleval.log|{SITE}|Évaluation des regroupements : durées, erreurs de requête
Regroupements|adsysdis.log|{SITE}|Découverte des systèmes AD (attributs utilisés par les requêtes)
Regroupements|adsgdis.log|{SITE}|Découverte des groupes AD (regroupements basés sur des groupes)
Clients|ccmsetup.log|Poste : C:\Windows\ccmsetup\Logs|Installation et mise à niveau du client
Clients|ccm.log|{SITE}|Installation poussée du client
Clients|ClientIDManagerStartup.log|{POSTE}|Inscription et identifiant du client
Clients|ClientLocation.log|{POSTE}|Affectation du client au site
Clients|CcmEval.log|{POSTE}|Évaluation de santé du client
Clients|InventoryAgent.log|{POSTE}|Inventaire matériel et logiciel, découverte par pulsation
Clients|ddm.log|{SITE}|Traitement des données de découverte (pulsations)
Clients|dataldr.log|{SITE}|Chargement des inventaires matériels en base
Messages d'état|statmgr.log|{SITE}|Écriture des messages d'état en base
Messages d'état|statesys.log|{SITE}|Traitement des messages d'état envoyés par les clients (state messages)
Messages d'état|Console SCCM|Surveillance > État du système > État des composants|Clic droit sur un composant > Afficher les messages
Masterisation|smsts.log|WinPE : X:\Windows\Temp\SMSTSLog puis X:\SMSTSLog ; avant le client : C:\_SMSTaskSequence\Logs\Smstslog ; ensuite : C:\Windows\CCM\Logs\SMSTSLog puis C:\Windows\CCM\Logs|Déroulement de la séquence de tâches, étape en échec et code retour
Masterisation|SMSPXE.log|DP PXE|Démarrage PXE et images de démarrage proposées
Masterisation|SMSProv.log|{SITE}|Rechargement et mise à jour des images de démarrage (version de l'ADK utilisée)
Masterisation|TSAgent.log|{POSTE}|Vérification des dépendances avant le lancement de la séquence
Masterisation|setupact.log|Poste : C:\Windows\Panther (installation) ou C:\$WINDOWS.~BT\Sources\Panther (mise à niveau)|Erreurs d'installation de Windows
Masterisation|AppEnforce.log|{POSTE}|Applications installées pendant la séquence
Masterisation|OfflineServicingMgr.log|{SITE}|Maintenance planifiée des images : mises à jour appliquées hors connexion
Sources|distmgr.log|{SITE}|Lecture des sources lors de la mise à jour des contenus (chemin introuvable après un ménage)
Matériel|InventoryAgent.log|{POSTE}|Collecte de l'inventaire matériel sur le poste
Matériel|dataldr.log|{SITE}|Chargement des inventaires matériels en base
Matériel|Paramètres client|Console : Administration > Paramètres client > Inventaire matériel|Classes collectées (TPM, Firmware, Boîtier système, Disque...)
SQL|smsdbmon.log|{SITE}|Déclencheurs et notifications de la base
SQL|smsbkup.log|{SITE}|Tâche de maintenance Backup Site Server
SQL|ERRORLOG|Instance SQL : dossier MSSQL\Log (ou SSMS > Gestion > Journaux SQL Server)|Erreurs SQL, échecs de connexion, manque d'espace
SQL|SQLAGENT.OUT|Instance SQL : dossier MSSQL\Log|Travaux SQL Agent (maintenance, sauvegardes)
Site|Système et Application|Observateur d'événements du serveur|Arrêts de services, erreurs disque et mémoire
Site|compmon.log|{SITE}|Threads de composants surveillés
Tâches planifiées|TaskScheduler / Operational|Serveur : Observateur d'événements > Journaux des applications et des services > Microsoft > Windows > TaskScheduler|Historique d'exécution des tâches (activer l'historique s'il est vide)
RBAC|SMSProv.log|{SITE} (serveur du fournisseur SMS)|Requêtes et modifications faites depuis la console et les scripts
RBAC|Messages d'état d'audit|Console : Surveillance > Requêtes de messages d'état > All Audit Status Messages from a Specific User|Modifications d'objets SCCM par un administrateur
RBAC|Connexions de console|Console : Administration > Sécurité > Connexions de console|Postes et utilisateurs ayant ouvert la console (30 derniers jours)
'@
$LogRef = foreach ($l in ($LogRefData -split "`r?`n" | Where-Object { $_ -match '\|' })) {
    $f = $l.Split('|')
    [pscustomobject]@{ Onglet = $f[0]; Journal = $f[1]; Emplacement = $f[2]; Usage = $f[3] }
}

# Mois du dernier Patch Tuesday (2e mardi)
$m1     = (Get-Date).Date.AddDays(1 - (Get-Date).Day)
$pt     = $m1.AddDays(((2 - [int]$m1.DayOfWeek + 7) % 7) + 7)
$LastPT = if ((Get-Date).Date -ge $pt) { $m1 } else { $m1.AddMonths(-1) }
#endregion

#region Fonctions
$CurrentTab = 'Constats'
$TabOrder   = New-Object System.Collections.Generic.List[string]

function Add-Finding {
    param([ValidateSet('CRITIQUE','ALERTE','INFO','OK')][string]$Level, [string]$Area, [string]$Message)
    $Findings.Add([pscustomobject]@{ Niveau = $Level; Onglet = $script:CurrentTab; Domaine = $Area; Constat = $Message })
    $color = @{ CRITIQUE = 'Red'; ALERTE = 'Yellow'; INFO = 'Gray'; OK = 'Green' }[$Level]
    Write-Host ("  [{0}] {1} : {2}" -f $Level, $Area, $Message) -ForegroundColor $color
}

# -Red : @{ Colonne = { condition sur $_ } } ; les cellules concernées passent en rouge dans le rapport HTML
# -Bold : { condition sur $_ } ; les lignes concernées passent en gras (ligne de total)
function Add-Section {
    param([string]$Title, $Data, [hashtable]$Red = @{}, [string]$Note, [scriptblock]$Bold, [string[]]$Merge = @(), [string[]]$MergeKey = @(), [string]$Before)
    $rows  = @($Data | Where-Object { $_ })
    $marks = foreach ($r in $rows) {
        $ko = @{}
        foreach ($k in $Red.Keys) { try { if ($r | ForEach-Object $Red[$k]) { $ko[$k] = $true } } catch { } }
        if ($Bold) { try { if ($r | ForEach-Object $Bold) { $ko['__total'] = $true } } catch { } }
        $ko
    }
    $sec = [pscustomobject]@{ Tab = $script:CurrentTab; Title = $Title; Data = $rows; Marks = @($marks); Note = $Note; Merge = $Merge; MergeKey = $MergeKey }
    # -Before : placée juste avant la première section de l'onglet dont le titre commence par ce texte (sinon à la fin)
    $pos = -1
    if ($Before) { for ($i = 0; $i -lt $Sections.Count; $i++) { if ($Sections[$i].Tab -eq $script:CurrentTab -and $Sections[$i].Title -like "$Before*") { $pos = $i; break } } }
    if ($pos -ge 0) { $Sections.Insert($pos, $sec) } else { $Sections.Add($sec) }
    Write-Host "`n--- $Title ---" -ForegroundColor Cyan
    if ($rows.Count) { ($rows | Select-Object * -ExcludeProperty _* | Format-Table -AutoSize | Out-String -Width 300) -replace '\*\*', '' | Write-Host }
    else { Write-Host '  (aucune donnée)' }
    if ($Note) { Write-Host "  $Note" -ForegroundColor DarkGray }
}

# Section HTML libre (schéma) dans l'onglet courant
function Add-HtmlSection([string]$Title, [string]$Html, [string]$Note) {
    $Sections.Add([pscustomobject]@{ Tab = $script:CurrentTab; Title = $Title; Data = @(); Marks = @(); Note = $Note; Html = $Html })
    Write-Host "`n--- $Title ---" -ForegroundColor Cyan
}

# Découpe « Libellé : a, b, c » en lignes d'au plus $Max caractères
function Format-WrapList([string]$Label, $Items, [int]$Max = 58) {
    $items = @($Items | Where-Object { $_ })
    if (-not $items.Count) { return }
    $line = "$Label : "; $out = New-Object System.Collections.Generic.List[string]
    for ($i = 0; $i -lt $items.Count; $i++) {
        $add = [string]$items[$i] + $(if ($i -lt $items.Count - 1) { ',' } else { '' })
        if ($line.Length + $add.Length + 1 -gt $Max -and $line.Trim() -notmatch ':$') { $out.Add($line.TrimEnd()); $line = '    ' }
        $line += "$add "
    }
    $out.Add($line.TrimEnd())
    $out
}

# Schéma d'infrastructure en SVG (1740 px) : boîtes dimensionnées selon leur contenu, flèches et ports par défaut
#   Haut : console ; milieu : Internet (à gauche) et serveur de site principal ;
#   dessous : Active Directory, points de distribution, SUP, SQL ; en bas : clients du site central
#   La flèche des clients vers le point de gestion passe au centre, entre les DP et les SUP
#   $Opt.InternetLabel : étiquette de la flèche vers Internet ; $Opt.Pxe : au moins un DP avec PXE
function New-InfraSvg($Box, $Opt = @{}) {
    $lh = 18; $pad = 14; $head = 34; $width = 1740
    $style = @{ gris = @('#f3f4f6', '#6b7280'); bleu = @('#e8f0fb', '#3b6fb6'); orange = @('#fff3e6', '#e08a2e'); vert = @('#e8f5ec', '#3f9a5b') }
    foreach ($k in @($Box.Keys)) { $Box[$k].H = $head + [math]::Max(1, @($Box[$k].Lines).Count) * $lh + $pad }
    $b = $Box
    $b.Console.W = 380; $b.Console.X = [int](($width - 380) / 2); $b.Console.Y = 20
    $b.Central.W = 520; $b.Central.X = [int](($width - 520) / 2); $b.Central.Y = 20 + $b.Console.H + 110
    $b.Internet.X = 20; $b.Internet.W = 360; $b.Internet.Y = $b.Central.Y + 10
    $cb  = [math]::Max($b.Central.Y + $b.Central.H, $b.Internet.Y + $b.Internet.H)
    $bot = $cb + 170
    # Rangée du bas : couloir central de 80 px entre DP et SUP (flèche clients vers MP), 130 px entre SUP et SQL (flèche SUSDB)
    $b.AD.X  = 20;   $b.AD.W  = 340; $b.AD.Y  = $bot
    $b.DP.X  = 440;  $b.DP.W  = 390; $b.DP.Y  = $bot
    $b.SUP.X = 910;  $b.SUP.W = 340; $b.SUP.Y = $bot
    $b.SQL.X = 1380; $b.SQL.W = 340; $b.SQL.Y = $bot
    $rowH = ($b.AD.H, $b.SQL.H, $b.SUP.H, $b.DP.H | Measure-Object -Maximum).Maximum
    $b.Clients.X = 20; $b.Clients.W = $width - 40; $b.Clients.Y = $bot + $rowH + 120
    $height = $b.Clients.Y + $b.Clients.H + 50

    $enc = { param($s) [System.Net.WebUtility]::HtmlEncode([string]$s) }
    $sb  = New-Object System.Text.StringBuilder
    [void]$sb.Append("<svg xmlns=""http://www.w3.org/2000/svg"" viewBox=""0 0 $width $height"" width=""100%"" style=""max-width:$($width)px;font-family:'Segoe UI',Arial,sans-serif"">")
    [void]$sb.Append('<defs><marker id="fl" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="#4b5563"/></marker></defs>')
    $line  = { param($x1, $y1, $x2, $y2) [void]$sb.Append("<line x1=""$([math]::Round($x1))"" y1=""$([math]::Round($y1))"" x2=""$([math]::Round($x2))"" y2=""$([math]::Round($y2))"" stroke=""#4b5563"" stroke-width=""1.6"" marker-end=""url(#fl)""/>") }
    $label = { param($x, $y, $lines, $anchor = 'start')
        $i = 0; foreach ($t in $lines) { [void]$sb.Append("<text x=""$([math]::Round($x))"" y=""$([math]::Round($y + $i * 15))"" font-size=""11.5"" fill=""#4b5563"" text-anchor=""$anchor"">$(& $enc $t)</text>"); $i++ } }
    # Abscisse d'un segment à l'ordonnée $y (pour placer une étiquette à côté de la flèche)
    $xAt = { param($x1, $y1, $x2, $y2, $y) if ($y2 -eq $y1) { $x1 } else { $x1 + ($x2 - $x1) * ($y - $y1) / ($y2 - $y1) } }
    $cx  = { param($k) $b[$k].X + $b[$k].W / 2 }

    $c = $b.Central; $cb = $c.Y + $c.H
    # Console vers serveur de site (verticale)
    $x = & $cx 'Console'
    & $line $x ($b.Console.Y + $b.Console.H) $x ($c.Y - 2)
    & $label ($x + 12) (($b.Console.Y + $b.Console.H + $c.Y) / 2 - 4) @('RPC 135 + ports dynamiques,', 'HTTPS 443 (service d''administration)')
    # Serveur de site vers Internet (horizontale, étiquette au-dessus)
    $iy = $b.Internet.Y + $b.Internet.H / 2
    & $line $c.X $iy ($b.Internet.X + $b.Internet.W + 2) $iy
    $il = @(if ($Opt.InternetLabel) { $Opt.InternetLabel } else { 'Point de connexion de service :', 'HTTPS 443' })
    & $label (($b.Internet.X + $b.Internet.W + $c.X) / 2) ($iy - 8 - ($il.Count - 1) * 15) $il 'middle'
    # Serveur de site vers Active Directory
    $p = @(($c.X + 15), $cb, (& $cx 'AD'), ($b.AD.Y - 2)); & $line @p
    $ly = $cb + 50; & $label ((& $xAt @p $ly) - 14) $ly @('LDAP 389, catalogue global 3268') 'end'
    # Serveur de site vers points de distribution
    $p = @(($c.X + 120), $cb, (& $cx 'DP'), ($b.DP.Y - 2)); & $line @p
    $ly = $cb + 110; & $label ((& $xAt @p $ly) - 12) $ly @('Distribution du contenu :', 'SMB 445, RPC 135 + ports dynamiques') 'end'
    # Serveur de site vers SUP (API WSUS)
    $p = @(($c.X + 400), $cb, (& $cx 'SUP'), ($b.SUP.Y - 2)); & $line @p
    $ly = $cb + 60; & $label ((& $xAt @p $ly) - 12) $ly @('WSUS : 8530/8531') 'end'
    # Serveur de site vers SQL
    $p = @(($c.X + $c.W - 20), $cb, (& $cx 'SQL'), ($b.SQL.Y - 2)); & $line @p
    $ly = $cb + 60; & $label ((& $xAt @p $ly) + 12) $ly @('SQL 1433')
    # SUP vers SQL (SUSDB), horizontale entre les deux boîtes
    $sy = $bot + [math]::Min(70, [math]::Min($b.SQL.H, $b.SUP.H) - 20)
    & $line ($b.SUP.X + $b.SUP.W) $sy ($b.SQL.X - 2) $sy
    $sx = ($b.SUP.X + $b.SUP.W + $b.SQL.X) / 2
    & $label $sx ($sy - 8 - 45) @('SUSDB : SQL 1433,', 'sauf WID (connexion', 'distante impossible)') 'middle'

    # Clients vers AD, DP, MP (verticale au centre, entre DP et SUP) et SUP
    $ct = $b.Clients.Y; $ly = $ct - 34
    $x = & $cx 'AD';  & $line $x $ct $x ($b.AD.Y + $b.AD.H + 2);   & $label ($x + 12) $ly @('Kerberos 88, LDAP 389')
    $x = & $cx 'DP';  & $line $x $ct $x ($b.DP.Y + $b.DP.H + 2);   & $label ($x + 12) $ly @(@('DP : HTTP/HTTPS 80/443') + @(if ($Opt.Pxe) { 'PXE : UDP 67, 68, 69, 4011' }))
    $x = ($b.DP.X + $b.DP.W + $b.SUP.X) / 2
    & $line $x $ct $x ($cb + 2)
    & $label ($x + 12) $ly @('MP : HTTP/HTTPS 80/443,', 'notification client 10123')
    $x = & $cx 'SUP'; & $line $x $ct $x ($b.SUP.Y + $b.SUP.H + 2); & $label ($x + 12) $ly @('SUP : HTTP/HTTPS 8530/8531')

    foreach ($k in 'Internet', 'Console', 'Central', 'AD', 'DP', 'SUP', 'SQL', 'Clients') {
        $x = $b[$k]; $col = $style[$x.Style]
        [void]$sb.Append("<rect x=""$($x.X)"" y=""$($x.Y)"" width=""$($x.W)"" height=""$($x.H)"" rx=""8"" fill=""$($col[0])"" stroke=""$($col[1])"" stroke-width=""1.6""/>")
        [void]$sb.Append("<text x=""$($x.X + 14)"" y=""$($x.Y + 24)"" font-size=""15"" font-weight=""600"" fill=""#111827"">$(& $enc $x.Title)</text>")
        $i = 0
        foreach ($t in @($x.Lines)) {
            $fill = if (([string]$t).StartsWith('    ') -or ([string]$t).StartsWith('...')) { '#4b5563' } else { '#1f2937' }
            [void]$sb.Append("<text x=""$($x.X + 14)"" y=""$($x.Y + $head + 12 + $i * $lh)"" font-size=""12.5"" fill=""$fill"" xml:space=""preserve"">$(& $enc $t)</text>")
            $i++
        }
    }
    [void]$sb.Append("<text x=""20"" y=""$($height - 14)"" font-size=""11"" fill=""#6b7280"">Schéma généré le $((Get-Date).ToString('dd/MM/yyyy HH:mm')) : ports par défaut, à adapter à la configuration en place.</text>")
    [void]$sb.Append('</svg>')
    $sb.ToString()
}

# Compte qui exécute le script
$CurrentUser = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$AdminAccess = @{}   # résultat du contrôle des prérequis par serveur (nom court) : WMI et partage C$

# Erreur d'accès refusé (droits insuffisants sur le serveur interrogé)
function Test-AccessDenied($ErrorRecord) {
    $e = $ErrorRecord.Exception
    $e -is [UnauthorizedAccessException] -or [string]$e.Message -match 'refus|denied|0x80070005|E_ACCESSDENIED'
}

# État d'un chemin réseau sans lever d'erreur : OK, Introuvable ou Accès refusé
function Get-PathState([string]$Path) {
    try { if (Test-Path -LiteralPath $Path -ErrorAction Stop) { 'OK' } else { 'Introuvable' } }
    catch { if (Test-AccessDenied $_) { 'Accès refusé' } else { 'Introuvable' } }
}

function Invoke-Check {
    param([Parameter(Position = 0)][string]$Name, [Parameter(Position = 1)][scriptblock]$Script, [string]$Tab = 'Divers')
    if ($TabSel -and $Tab -notin $TabSel -and -not ($CheckDeps[$Name] | Where-Object { $_ -in $TabSel })) {
        Write-Host "`n##### $Name : ignoré (onglet $Tab non demandé par -Onglets)" -ForegroundColor DarkGray
        return
    }
    $script:CurrentTab = $Tab
    if (-not $TabOrder.Contains($Tab)) { $TabOrder.Add($Tab) }
    Write-Host "`n##### $Name #####" -ForegroundColor Magenta
    try { & $Script }
    catch {
        if (Test-AccessDenied $_) { Add-Finding ALERTE $Name "Accès refusé : le compte $CurrentUser doit être administrateur local du serveur interrogé (voir Site > Prérequis)" }
        else { Add-Finding ALERTE $Name "Contrôle en échec : $($_.Exception.Message)" }
    }
}

function ConvertFrom-Utc($Date) {
    if ($Date -isnot [datetime]) { return $Date }
    [TimeZoneInfo]::ConvertTimeFromUtc([datetime]::SpecifyKind($Date, 'Utc'), [TimeZoneInfo]::Local)
}

# -Utc : colonnes stockées en UTC, converties en heure locale
function Invoke-Sql {
    param([string]$Query, [string]$Db = $Database, [string[]]$Utc = @())
    $cn  = New-Object System.Data.SqlClient.SqlConnection "Server=$SqlServer;Database=$Db;Integrated Security=SSPI;Application Name=SCCMHealth"
    $cmd = New-Object System.Data.SqlClient.SqlCommand($Query, $cn)
    $cmd.CommandTimeout = 600
    $dt  = New-Object System.Data.DataTable
    try { $cn.Open(); $dt.Load($cmd.ExecuteReader()) } finally { $cn.Dispose() }
    foreach ($r in $dt.Rows) {
        $o = [ordered]@{}
        foreach ($c in $dt.Columns) {
            $v = if ($r[$c] -is [DBNull]) { $null } else { $r[$c] }
            if ($Utc -contains $c.ColumnName) { $v = ConvertFrom-Utc $v }
            $o[$c.ColumnName] = $v
        }
        [pscustomobject]$o
    }
}

# Colonne supposée en UTC, sauf si sa valeur la plus récente dépasse l'heure UTC actuelle (elle est alors en heure locale)
function Test-SqlUtc([string]$Table, [string]$Column) {
    try { [bool](Invoke-Sql "SELECT CASE WHEN MAX($Column) > DATEADD(minute, 10, GETUTCDATE()) THEN 0 ELSE 1 END AS U FROM $Table").U }
    catch { $true }
}

function New-RemoteSession([string]$Computer) {
    # WinRM d'abord, DCOM en secours
    try { New-CimSession -ComputerName $Computer -OperationTimeoutSec 20 -ErrorAction Stop }
    catch { New-CimSession -ComputerName $Computer -SessionOption (New-CimSessionOption -Protocol Dcom) -OperationTimeoutSec 20 -ErrorAction Stop }
}

# Serveur de site, quand -SiteServer n'est pas renseigné. Candidats, dans l'ordre :
#   ce poste (fournisseur SMS local), serveurs des dernières connexions de la console SCCM, point de gestion du client SCCM local,
#   points de gestion publiés dans l'AD. Le premier qui expose root\sms donne le fournisseur SMS, qui donne le serveur de site (SMS_Site).
function Find-SiteServer {
    $cand = New-Object System.Collections.Generic.List[object]
    $cand.Add([pscustomobject]@{ Name = '.'; Source = 'ce serveur' })
    try {
        foreach ($k in @(Get-ChildItem 'HKCU:\Software\Microsoft\ConfigMgr10\AdminUI\MRU' -ErrorAction Stop)) {
            $v = [string](Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction Stop).ServerName
            if ($v) { $cand.Add([pscustomobject]@{ Name = $v; Source = 'dernière connexion de la console SCCM' }) }
        }
    } catch { }
    try {
        $mp = [string](Get-CimInstance -Namespace root\ccm -ClassName SMS_Authority -ErrorAction Stop | Select-Object -First 1).CurrentManagementPoint
        if ($mp) { $cand.Add([pscustomobject]@{ Name = $mp; Source = 'point de gestion du client SCCM local' }) }
    } catch { }
    try {
        $dn = [System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain().Name
        $ds = New-Object System.DirectoryServices.DirectorySearcher([adsi]"LDAP://$dn", '(objectClass=mSSMSManagementPoint)', [string[]]('dnshostname', 'mssmsmpname'))
        foreach ($r in $ds.FindAll()) {
            $v = [string](@($r.Properties['dnshostname']) + @($r.Properties['mssmsmpname']) | Where-Object { $_ } | Select-Object -First 1)
            if ($v) { $cand.Add([pscustomobject]@{ Name = $v; Source = 'point de gestion publié dans l''AD' }) }
        }
    } catch { }
    $seen = @{}
    foreach ($c in $cand) {
        $key = $c.Name.Split('.')[0].ToUpper(); if ($c.Name -eq '.') { $key = '.' }
        if ($seen[$key]) { continue }; $seen[$key] = $true
        $s = $null; $s2 = $null
        try {
            $arg = @{ Namespace = 'root\sms'; ClassName = 'SMS_ProviderLocation'; ErrorAction = 'Stop' }
            if ($c.Name -ne '.') { $s = New-RemoteSession $c.Name; $arg.CimSession = $s }
            $p = Get-CimInstance @arg | Where-Object ProviderForLocalSite | Select-Object -First 1
            if (-not $p) { continue }
            $srv = $null
            try {
                $s2 = New-RemoteSession $p.Machine
                $srv = [string](Get-CimInstance -CimSession $s2 -Namespace "root\sms\site_$($p.SiteCode)" -ClassName SMS_Site -Filter "SiteCode='$($p.SiteCode)'" -ErrorAction Stop).ServerName
            } catch { }
            if (-not $srv) { $srv = if ($c.Name -ne '.') { $c.Name } else { [System.Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName } }
            return [pscustomobject]@{ Server = $srv; Source = $c.Source }
        } catch { }
        finally { foreach ($x in @($s, $s2)) { if ($x) { Remove-CimSession $x -ErrorAction SilentlyContinue } } }
    }
    $null
}

# Racines communes d'une liste de chemins UNC de sources. Par partage (\\serveur\partage), on descend dans le sous-dossier
# qui regroupe au moins 90 % des chemins (les rares chemins ailleurs sont ignorés), tant qu'il n'est pas lui-même un dossier de source.
# Un partage utilisé par moins de $Min sources est ignoré, ainsi que les partages propres à SCCM (SMS_<site> : client, USMT et
# autres packages intégrés ; SMSPKG*, SMSSIG$, SCCMContentLib$, REMINST : contenus des DP) et les chemins commençant par $Exclude.
function Find-SourceRoots($Paths, [int]$Min = 3, [string[]]$Exclude = @()) {
    $sysShare = '^(SMS_\w+|SMSPKG\w*\$?|SMSSIG\$|SCCMContentLib\$|REMINST)$'
    $short    = { param($p) $p -replace '^\\\\([^\\.]+)[^\\]*', '\\$1' }
    $exc      = @($Exclude | Where-Object { $_ } | ForEach-Object { (& $short ([string]$_).TrimEnd('\')).ToLower() })
    $unc = @($Paths | Where-Object { $_ -match '^\\\\[^\\]+\\([^\\]+)' -and $Matches[1] -notmatch $sysShare } | Where-Object {
               $p = (& $short $_).ToLower(); -not ($exc | Where-Object { $p -eq $_ -or $p.StartsWith("$_\") }) })
    foreach ($g in @($unc | Group-Object { if ($_ -match '^\\\\([^\\.]+)[^\\]*\\([^\\]+)') { "$($Matches[1])\$($Matches[2])".ToLower() } })) {
        if ($g.Count -lt $Min) { continue }
        # Écriture la plus fréquente du partage
        $share = $g.Group | ForEach-Object { if ($_ -match '^(\\\\[^\\]+\\[^\\]+)') { $Matches[1] } } | Group-Object -CaseSensitive | Sort-Object Count -Descending | Select-Object -First 1 -ExpandProperty Name
        $segs  = @($g.Group | ForEach-Object { [pscustomobject]@{ S = [string[]]@(([regex]::Replace($_, '^\\\\[^\\]+\\[^\\]+\\?', '')).Split('\') | Where-Object { $_ }) } })
        $prefix = New-Object System.Collections.Generic.List[string]
        while ($true) {
            $d    = $prefix.Count
            $deep = @($segs | Where-Object { $_.S.Count -gt $d + 1 })
            if (-not $deep.Count) { break }
            $top = $deep | Group-Object { $_.S[$d].ToLower() } | Sort-Object Count -Descending | Select-Object -First 1
            if ($top.Count / $segs.Count -lt 0.9) { break }
            $prefix.Add(($top.Group | ForEach-Object { $_.S[$d] } | Group-Object -CaseSensitive | Sort-Object Count -Descending | Select-Object -First 1).Name)
            $segs = @($top.Group)
        }
        (@($share) + @($prefix)) -join '\'
    }
}

# Date d'installation d'un correctif (Win32_QuickFixEngineering.InstalledOn : date M/d/yyyy ou FILETIME hexadécimal selon le système)
function ConvertFrom-QfeDate($Value) {
    if ($Value -is [datetime]) { return $Value }
    $t = ([string]$Value).Trim()
    if (-not $t) { return $null }
    if ($t -match '^[0-9A-Fa-f]{15,16}$') { try { return [datetime]::FromFileTime([Convert]::ToInt64($t, 16)) } catch { return $null } }
    $d = [datetime]::MinValue
    foreach ($f in 'M/d/yyyy', 'MM/dd/yyyy', 'yyyyMMdd', 'yyyy-MM-dd') {
        if ([datetime]::TryParseExact($t, $f, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$d)) { return $d }
    }
    $null
}

# ADK et module WinPE installés sur un serveur : programmes installés lus dans le registre par WMI (StdRegProv, lecture seule)
# Résultat : nom affiché > version (ex. « Windows Assessment and Deployment Kit » > 10.1.26100.9457)
function Get-AdkInfo([string]$Computer) {
    $res = @{}
    $s = New-RemoteSession $Computer
    try {
        $reg = { param([string]$Method, [hashtable]$Arg) Invoke-CimMethod -CimSession $s -Namespace root\cimv2 -ClassName StdRegProv -MethodName $Method -Arguments $Arg }
        foreach ($root in 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall', 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall') {
            $keys = @((& $reg EnumKey @{ hDefKey = [uint32]2147483650; sSubKeyName = $root }).sNames)
            foreach ($k in ($keys | Where-Object { $_ })) {
                $dn = (& $reg GetStringValue @{ hDefKey = [uint32]2147483650; sSubKeyName = "$root\$k"; sValueName = 'DisplayName' }).sValue
                if ($dn -like 'Windows Assessment and Deployment Kit*') {
                    $res[[string]$dn] = [string](& $reg GetStringValue @{ hDefKey = [uint32]2147483650; sSubKeyName = "$root\$k"; sValueName = 'DisplayVersion' }).sValue
                }
            }
        }
    } finally { Remove-CimSession $s }
    $res
}

# Disques, OS, révision du build (UBR), dernier démarrage et dernier correctif installé d'un serveur, par WMI (lecture seule)
function Get-ServerSystem([string]$Computer) {
    $o = [pscustomobject]@{ Disques = @(); Os = $null; Ubr = $null; Qfe = $null; Err = $null }
    if (-not ((Test-Port $Computer 5985) -or (Test-Port $Computer 135))) { $o.Err = 'n/d (injoignable)'; return $o }
    try {
        $s = New-RemoteSession $Computer
        try {
            $o.Disques = @(Get-CimInstance -CimSession $s Win32_LogicalDisk -Filter 'DriveType=3' | Where-Object Size | ForEach-Object {
                [pscustomobject]@{ Lettre = $_.DeviceID; LibreGo = $_.FreeSpace / 1GB; TotalGo = $_.Size / 1GB; LibrePct = $_.FreeSpace / $_.Size * 100 } })
            $o.Os = Get-CimInstance -CimSession $s Win32_OperatingSystem -Property Caption, Version, LastBootUpTime
            # Révision du build : registre lu par WMI (StdRegProv, GetDWORDValue)
            try { $o.Ubr = (Invoke-CimMethod -CimSession $s -Namespace root\cimv2 -ClassName StdRegProv -MethodName GetDWORDValue -Arguments @{
                      hDefKey = [uint32]2147483650; sSubKeyName = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'; sValueName = 'UBR' }).uValue } catch { }
            # Dernier correctif installé d'après Windows : repli quand le catalogue SCCM ne connaît pas la version du serveur
            try { $o.Qfe = Get-CimInstance -CimSession $s Win32_QuickFixEngineering -Property HotFixID, InstalledOn |
                      ForEach-Object { [pscustomobject]@{ Kb = ([string]$_.HotFixID).Trim(); Date = ConvertFrom-QfeDate $_.InstalledOn } } |
                      Where-Object { $_.Kb -match '^KB\d+$' -and $_.Date } | Sort-Object Date -Descending | Select-Object -First 1 } catch { }
        } finally { Remove-CimSession $s }
    } catch { $o.Err = if (Test-AccessDenied $_) { 'n/d (accès refusé)' } else { 'n/d (WMI injoignable)' } }
    $o
}

function Get-NalServer([string]$Nal) {
    if ($Nal -match '\\\\([^\\"\]]+)\\') { $Matches[1] } else { $Nal }
}

# Groupes de points de distribution de chaque DP (nom court en majuscules), lus une seule fois
function Get-DpGroups {
    if ($null -eq $script:DpGroups) {
        $script:DpGroups = @{}
        try {
            $names = @{}
            foreach ($g in (Get-CimInstance -CimSession $ProvSession -Namespace $Ns -ClassName SMS_DistributionPointGroup -ErrorAction Stop)) { $names[[string]$g.GroupID] = [string]$g.Name }
            foreach ($m in (Get-CimInstance -CimSession $ProvSession -Namespace $Ns -ClassName SMS_DPGroupMembers -ErrorAction Stop)) {
                $n = $names[[string]$m.GroupID]
                if (-not $n) { continue }
                $k = ([string](Get-NalServer $m.DPNALPath)).Split('.')[0].ToUpper()
                if (-not $script:DpGroups.ContainsKey($k)) { $script:DpGroups[$k] = New-Object System.Collections.Generic.List[string] }
                if (-not $script:DpGroups[$k].Contains($n)) { $script:DpGroups[$k].Add($n) }
            }
        } catch { $script:DpGroupsErr = $_.Exception.Message; Add-Finding INFO 'DP' "Groupes de distribution non lus : $($script:DpGroupsErr)" }
    }
    $script:DpGroups
}

function Test-Port([string]$Computer, [int]$Port, [int]$TimeoutMs = 1500) {
    $c = New-Object System.Net.Sockets.TcpClient
    try { $c.BeginConnect($Computer, $Port, $null, $null).AsyncWaitHandle.WaitOne($TimeoutMs) -and $c.Connected }
    catch { $false }
    finally { $c.Close() }
}

function ConvertTo-Hex($Value) {
    if ($null -eq $Value) { return $null }
    $i = [int64]$Value
    if ($i -lt 0) { $i += 4294967296 }
    '0x{0:X8}' -f $i
}

function Get-ErrorText([string]$Hex) {
    if (-not $Hex -or $Hex -eq '0x00000000') { return $null }
    if ($ErrText.ContainsKey($Hex)) { return $ErrText[$Hex] }
    if ($SrsLoaded) {
        foreach ($lang in 'fr-FR', 'en-US') {
            try {
                $t = [SrsResources.Localization]::GetErrorMessage([Convert]::ToUInt32($Hex.Substring(2), 16), $lang)
                if ($t) { return (($t -replace '\s+', ' ').Trim()) }
            } catch { }
        }
    }
    $null
}

# Texte complet d'un message d'état, lu dans les DLL de messages du serveur de site (srvmsgs.dll, provmsgs.dll, climsgs.dll)
if (-not ('CmMsg' -as [type])) {
    try {
        Add-Type -TypeDefinition @'
using System;
using System.Text;
using System.Runtime.InteropServices;
public static class CmMsg {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr LoadLibraryEx(string lpFileName, IntPtr hFile, uint dwFlags);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern int FormatMessage(uint dwFlags, IntPtr lpSource, uint dwMessageId, uint dwLanguageId, StringBuilder lpBuffer, uint nSize, IntPtr Arguments);
    public static string Get(IntPtr module, uint id) {
        StringBuilder sb = new StringBuilder(16384);
        int n = FormatMessage(0x800 | 0x200, module, id, 0, sb, (uint)sb.Capacity, IntPtr.Zero);
        return n > 0 ? sb.ToString() : null;
    }
}
'@
    } catch { }
}
$MsgModules = @{}

function Get-StatusText([string]$Module, [int64]$Id, [int64]$Severity, [string[]]$Ins) {
    $dll = @{ 'SMS Server' = 'srvmsgs.dll'; 'SMS Provider' = 'provmsgs.dll'; 'SMS Client' = 'climsgs.dll' }[$Module]
    $txt = $null
    if ($dll -and ('CmMsg' -as [type])) {
        if (-not $MsgModules.ContainsKey($dll)) {
            $h = [IntPtr]::Zero
            $p = "\\$SiteServer\SMS_$SiteCode\bin\X64\system32\smsmsgs\$dll"
            if (Test-Path -LiteralPath $p) { $h = [CmMsg]::LoadLibraryEx($p, [IntPtr]::Zero, 2) }   # 2 = LOAD_LIBRARY_AS_DATAFILE
            $MsgModules[$dll] = $h
        }
        if ($MsgModules[$dll] -ne [IntPtr]::Zero) {
            $code = [uint32]((($Severity + 4294967296) % 4294967296) + $Id)   # gravité (bits hauts) + ID du message
            try { $txt = [CmMsg]::Get($MsgModules[$dll], $code) } catch { }
        }
    }
    if ($txt) {
        for ($k = 12; $k -ge 1; $k--) { $txt = $txt.Replace("%$k", $(if ($Ins -and $Ins.Count -ge $k) { [string]$Ins[$k - 1] } else { '' })) }
        return (($txt -replace '%[nrt]', ' ' -replace '%[0-9]+', '' -replace '\s+', ' ').Trim())
    }
    if ($Ins) { 'Paramètres : ' + (($Ins | Where-Object { $_ }) -join ' | ') } else { $null }
}

# Ajoute à un texte la signification des codes d'erreur hexadécimaux qu'il contient (ex. 0x80244022)
function Add-ErrorHint([string]$Text) {
    if (-not $Text) { return $Text }
    $codes = @([regex]::Matches($Text, '0[xX]([0-9A-Fa-f]{8})') | ForEach-Object { '0x' + $_.Groups[1].Value.ToUpper() } | Sort-Object -Unique)
    foreach ($c in $codes) { $e = Get-ErrorText $c; if ($e -and $Text -notlike "*$e*") { $Text += " [$c : $e]" } }
    $Text
}

# Détail des messages d'état (erreurs et avertissements) depuis $SinceUtc, $PerGroup messages maximum par groupe
function Get-StatusDetail([string]$Filter, [datetime]$SinceUtc, [string]$PartitionBy, [int]$PerGroup = 5) {
    $since = $SinceUtc.ToString('yyyy-MM-ddTHH:mm:ss')
    $rows = @(Invoke-Sql @"
;WITH s AS (
    SELECT UPPER(LEFT(MachineName, CHARINDEX('.', MachineName + '.') - 1)) AS Hote, Component, MessageID, Severity, ModuleName, Time, RecordID
    FROM v_StatusMessage
    WHERE Time > '$since' AND Severity IN (-1073741824, -2147483648)),
g AS (
    SELECT Hote, Component, MessageID, Severity, ModuleName, COUNT(*) AS Nb, MAX(Time) AS Dernier, MAX(RecordID) AS LastRec
    FROM s WHERE $Filter
    GROUP BY Hote, Component, MessageID, Severity, ModuleName),
r AS (
    SELECT *, ROW_NUMBER() OVER (PARTITION BY $PartitionBy ORDER BY CASE WHEN Severity = -1073741824 THEN 0 ELSE 1 END, Nb DESC) AS Rang
    FROM g)
SELECT Hote, Component, MessageID, Severity, ModuleName, Nb, Dernier, LastRec
FROM r WHERE Rang <= $PerGroup
ORDER BY Hote, Component, CASE WHEN Severity = -1073741824 THEN 0 ELSE 1 END, Nb DESC
"@ -Utc 'Dernier')
    if (-not $rows.Count) { return }
    $ins = @{}
    foreach ($i in (Invoke-Sql "SELECT RecordID, InsStrIndex, InsStrValue FROM v_StatMsgInsStrings WHERE RecordID IN ($(($rows | ForEach-Object { [int64]$_.LastRec }) -join ',')) ORDER BY RecordID, InsStrIndex")) {
        $k = [int64]$i.RecordID
        if (-not $ins.ContainsKey($k)) { $ins[$k] = New-Object System.Collections.Generic.List[string] }
        while ($ins[$k].Count -lt [int]$i.InsStrIndex) { $ins[$k].Add('') }
        $ins[$k].Add([string]$i.InsStrValue)
    }
    foreach ($r in $rows) {
        $k = [int64]$r.LastRec
        [pscustomobject]@{
            Serveur   = $r.Hote
            Composant = $r.Component
            Gravite   = if ($r.Severity -eq -1073741824) { 'Erreur' } else { 'Avertissement' }
            MessageID = $r.MessageID
            Nb        = $r.Nb
            Dernier   = $r.Dernier
            Detail    = Get-StatusText $r.ModuleName $r.MessageID $r.Severity $(if ($ins.ContainsKey($k)) { $ins[$k].ToArray() } else { @() })
        }
    }
}

function ConvertTo-SqlList($Values) { (@($Values) | ForEach-Object { "'" + ([string]$_).Replace("'", "''") + "'" }) -join ',' }

# Mises à jour cumulatives Windows connues de SCCM (catalogue synchronisé par le SUP), lues une seule fois : aucun référentiel à tenir à jour.
#   1. Titre portant la version obtenue : « 2025-09 Cumulative Update for Windows 11 Version 24H2 for x64-based Systems (KB5065426) (26100.6584) »
#      donne, par build, la correspondance révision (UBR) > KB > mois > date de publication.
#   2. Builds dont les titres ne portent pas la version : correspondance apprise sur le parc, d'après la dernière mise à jour
#      cumulative installée (scan des postes) pour chaque version build.révision.
# Le catalogue ne conserve pas les mises à jour expirées : une révision plus ancienne que la plus ancienne connue est notée « < mois ».
function Test-OsExt {
    if ($null -eq $script:OsHasExt) {
        $script:OsHasExt = [bool](Invoke-Sql "SELECT COUNT(*) AS N FROM sys.columns WHERE object_id = OBJECT_ID('dbo.v_R_System') AND name = 'Build_Ext01'").N
    }
    $script:OsHasExt
}

function Get-CuCatalog {
    if ($null -ne $script:CuCat) { return $script:CuCat }
    $parBuild = @{}; $parVersion = @{}; $cis = @{}; $err = $null
    $q = @"
SELECT t.CI_ID, t.ArticleID, t.Title, t.DatePosted FROM (
    SELECT ui.CI_ID, ui.ArticleID, __T__ AS Title, ui.DatePosted
    FROM v_UpdateInfo ui
    WHERE (ui.Title LIKE '%cumulative%' OR ui.Title IS NULL)
      AND ui.CI_ID NOT IN (SELECT al.CI_ID FROM v_AuthListInfo al)) t
WHERE t.Title LIKE '%cumulative%' AND (t.Title LIKE '%Windows%' OR t.Title LIKE '%server operating system%')
  AND t.Title NOT LIKE '%.NET%' AND t.Title NOT LIKE '%Dynamic%' AND t.Title NOT LIKE '%Internet Explorer%'
  AND t.Title NOT LIKE '%SQL Server%' AND t.Title NOT LIKE '%Exchange%' AND t.Title NOT LIKE '%SharePoint%'
"@
    $rows = $null
    foreach ($tq in @('COALESCE(ui.Title, (SELECT TOP 1 lp.DisplayName FROM v_LocalizedCIProperties lp WHERE lp.CI_ID = ui.CI_ID AND lp.DisplayName IS NOT NULL))', 'ui.Title')) {
        try { $rows = @(Invoke-Sql $q.Replace('__T__', $tq)); $err = $null; break } catch { $err = $_.Exception.Message }
    }
    foreach ($r in @($rows | Where-Object { $_ })) {
        $t  = [string]$r.Title
        $dt = if ($r.DatePosted -is [datetime]) { $r.DatePosted.Date } else { $null }
        $mois = if ($t -match '^\s*(\d{4}-\d{2})\b') { $Matches[1] } elseif ($dt) { $dt.ToString('yyyy-MM') } else { continue }
        $kb = if ($r.ArticleID) { "KB$($r.ArticleID)" } elseif ($t -match '\bKB(\d{6,8})\b') { "KB$($Matches[1])" } else { $null }
        $e  = [pscustomobject]@{ Mois = $mois; Kb = $kb; Date = $dt; Preview = ($t -match 'Preview|Aper[cç]u|Pr[ée]version'); Serveur = ($t -match 'Server'); Ubr = $null }
        $cis[[int]$r.CI_ID] = $e
        if ($t -match '\(KB\d+\)\s*\(([^)]*)\)') {
            foreach ($m in [regex]::Matches($Matches[1], '\b(\d{4,5})\.(\d{1,6})\b')) {
                $b = [int]$m.Groups[1].Value
                if (-not $parBuild.ContainsKey($b)) { $parBuild[$b] = New-Object System.Collections.Generic.List[object] }
                $parBuild[$b].Add([pscustomobject]@{ Mois = $mois; Kb = $kb; Date = $dt; Preview = $e.Preview; Serveur = $e.Serveur; Ubr = [int]$m.Groups[2].Value })
            }
        }
    }
    # Une entrée par révision et par type (poste / serveur), la mise à jour mensuelle avant la préversion
    foreach ($b in @($parBuild.Keys)) {
        $parBuild[$b] = @($parBuild[$b] | Sort-Object Serveur, Ubr, Preview | Group-Object Serveur, Ubr | ForEach-Object { $_.Group[0] } | Sort-Object Ubr)
    }
    # Builds sans version dans les titres : dernière mise à jour cumulative installée, pour chaque version build.révision du parc
    if ($cis.Count) {
        try {
            if (Test-OsExt) {
                # Builds déjà couverts par les titres, par type (poste / serveur) : exclus de la requête
                $known = @(foreach ($srv in 0, 1) {
                    $bl = @($parBuild.Keys | Where-Object { $parBuild[$_] | Where-Object { [int]$_.Serveur -eq $srv } } | ForEach-Object { "'$_'" })
                    if ($bl.Count) { "(CASE WHEN s.Operating_System_Name_and0 LIKE '%Server%' THEN 1 ELSE 0 END = $srv AND PARSENAME(s.Build_Ext01, 2) IN ($($bl -join ',')))" }
                }) -join ' OR '
                $fl = @(Invoke-Sql @"
SELECT s.Build_Ext01 AS Version, cu.CI_ID, COUNT(*) AS Nb
FROM v_R_System s
CROSS APPLY (SELECT TOP 1 cs.CI_ID FROM v_Update_ComplianceStatus cs JOIN v_UpdateInfo ui ON ui.CI_ID = cs.CI_ID
             WHERE cs.ResourceID = s.ResourceID AND cs.Status = 3 AND cs.CI_ID IN ($(($cis.Keys | Sort-Object) -join ','))
             ORDER BY ui.DatePosted DESC) cu
WHERE s.Client0 = 1 AND ISNULL(s.Obsolete0,0) = 0 AND ISNULL(s.Decommissioned0,0) = 0 AND s.Build_Ext01 LIKE '10.0.%.%'
  $(if ($known) { "AND NOT ($known)" })
GROUP BY s.Build_Ext01, cu.CI_ID
"@)
                foreach ($g in ($fl | Group-Object Version)) {
                    $best = $g.Group | Sort-Object { [int]$_.Nb } -Descending | Select-Object -First 1
                    $v = ([string]$g.Name).Split('.')
                    if ($cis.ContainsKey([int]$best.CI_ID) -and $v.Count -ge 4) { $parVersion["$($v[2]).$($v[3])"] = $cis[[int]$best.CI_ID] }
                }
            }
        } catch { $err = $_.Exception.Message }
    }
    $script:CuCat = [pscustomobject]@{ ParBuild = $parBuild; ParVersion = $parVersion; Nb = $cis.Count; Erreur = $err }
    $script:CuCat
}

# Révisions connues d'un build pour les postes ou les serveurs ; -Strict : sans repli sur les révisions de l'autre type
function Get-CuSerie([int]$Build, [bool]$Server, [switch]$Strict) {
    $cat = Get-CuCatalog
    if (-not $cat.ParBuild.ContainsKey($Build)) { return @() }
    $all = @($cat.ParBuild[$Build])
    $sel = @($all | Where-Object { $_.Serveur -eq $Server })
    if ($sel.Count -or $Strict) { $sel } else { $all }
}

# Mise à jour cumulative d'une version « 10.0.build.révision » : Mois (yyyy-MM, « < yyyy-MM » si plus ancienne que le catalogue, n/d),
# KB et date de publication, Exact = la révision correspond exactement (sinon correctif ultérieur installé)
function Get-CuLevel([string]$Version, [bool]$Server) {
    $r = [pscustomobject]@{ Mois = 'n/d'; Kb = $null; Date = $null; Exact = $false }
    $p = $Version.Split('.')
    if ($p.Count -lt 4 -or $p[2] -notmatch '^\d+$' -or $p[3] -notmatch '^\d+$') { return $r }
    $b = [int]$p[2]; $ubr = [int]$p[3]
    $fleet = (Get-CuCatalog).ParVersion
    $serie = @(Get-CuSerie $b $Server -Strict)
    if (-not $serie.Count -and $fleet.ContainsKey("$b.$ubr")) {
        $hit = $fleet["$b.$ubr"]
        $r.Mois = $hit.Mois; $r.Kb = $hit.Kb; $r.Date = $hit.Date; $r.Exact = $true
        return $r
    }
    if (-not $serie.Count) { $serie = @(Get-CuSerie $b $Server) }
    if ($serie.Count) {
        $hit = $serie | Where-Object { $_.Ubr -le $ubr } | Select-Object -Last 1
        if (-not $hit) { $r.Mois = "< $($serie[0].Mois)"; return $r }
        $r.Mois = $hit.Mois; $r.Kb = $hit.Kb; $r.Date = $hit.Date; $r.Exact = ($hit.Ubr -eq $ubr)
    }
    $r
}

function Get-OsInfo([string]$Build, [bool]$Server) {
    $p   = $Build.Split('.')
    $b   = if ($p.Count -ge 3 -and $p[2] -match '^\d+$') { [int]$p[2] } else { 0 }
    $ref = $OsRef | Where-Object { $_.Build -eq $b -and $_.Serveur -eq $Server } | Select-Object -First 1
    [pscustomobject]@{
        OS         = if ($ref) { $ref.Nom }
                     elseif ($Server -and $b) { "Windows Server (build $b, non référencé)" }
                     elseif ($b -ge 22000) { "Windows 11 (build $b, non référencé)" }
                     elseif ($b -ge 10240) { "Windows 10 (build $b, non référencé)" }
                     else { "Inconnu ($Build)" }
        Reference  = [bool]$ref
        NiveauCU   = (Get-CuLevel $Build $Server).Mois
        Sortie     = $ref.Sortie
        FinSupport = $ref.FinSupport
    }
}

function Get-UpdateFamily([string]$Title, [string]$Product, [string]$Groups) {
    if ($Title -match 'Defender|Security Intelligence|antimalware') { return 'Defender' }
    if ($Title -match '\bEdge\b' -or $Product -match '\bEdge\b') { return 'Edge' }
    if ($Title -match '\.NET') { return '.NET Framework' }
    if ($Product -match 'Office|365' -or $Title -match 'Microsoft 365 Apps|Office|Excel|Outlook|PowerPoint|Visio|OneNote|Publisher|Microsoft Word|Microsoft Access|Microsoft Project') { return 'Office' }
    if ($Product -match 'Windows' -or $Title -match 'Windows') { return 'Windows' }
    if ($Product) { return $Product }
    # Ni titre ni produit exploitables : famille déduite du nom des groupes de mises à jour (ex. « Edge - mensuel »)
    if ($Groups) { $f = Get-UpdateFamily $Groups; if ($f -ne 'Autres') { return $f } }
    'Autres'
}

# Clients par OS et niveau de mise à jour (lu une seule fois, utilisé par les onglets Clients et Mises à jour)
function Get-OsData {
    if ($null -eq $script:OsData) {
        $bExpr = if (Test-OsExt) { 'ISNULL(Build_Ext01, Build01)' } else { 'Build01' }
        $script:OsData = @(Invoke-Sql @"
SELECT CASE WHEN Operating_System_Name_and0 LIKE '%Server%' THEN 1 ELSE 0 END AS Srv, $bExpr AS Build, COUNT(*) AS Nb
FROM v_R_System
WHERE Client0 = 1 AND ISNULL(Decommissioned0,0) = 0 AND ISNULL(Obsolete0,0) = 0
GROUP BY CASE WHEN Operating_System_Name_and0 LIKE '%Server%' THEN 1 ELSE 0 END, $bExpr
"@ | ForEach-Object { Get-OsInfo ([string]$_.Build) ([bool]$_.Srv) | Add-Member NoteProperty Nb ([int]$_.Nb) -PassThru | Add-Member NoteProperty Serveur ([bool]$_.Srv) -PassThru })
        $cat = Get-CuCatalog
        if ($cat.Erreur) { Add-Finding INFO 'OS' "Catalogue des mises à jour cumulatives partiellement lu : $($cat.Erreur)" }
    }
    $script:OsData
}

function Get-Manufacturer([string]$Name) {
    switch -Regex ($Name) {
        '^\s*$'             { return 'Inconnu' }
        'lenovo'            { return 'Lenovo' }
        'hewlett|^\s*hp\b'  { return 'HP' }
        'dell'              { return 'Dell' }
        'microsoft'         { return 'Microsoft' }
        'vmware'            { return 'VMware' }
        'asus'              { return 'ASUS' }
        'acer'              { return 'Acer' }
        'fujitsu'           { return 'Fujitsu' }
        'toshiba|dynabook'  { return 'Dynabook' }
    }
    $Name.Trim()
}

function Get-ChassisType($Chassis) {
    if ([string]$Chassis -notmatch '(\d+)') { return 'Inconnu' }
    $c = [int]$Matches[1]
    if ($c -in 8, 9, 10, 11, 12, 14, 18, 21, 31, 32) { 'Portable' }
    elseif ($c -in 3, 4, 5, 6, 7, 13, 15, 16, 35, 36) { 'Fixe' }
    elseif ($c -eq 30) { 'Tablette' }
    else { 'Autre' }
}

function Format-CpuName([string]$Name) {
    if (-not $Name) { return $null }
    (($Name -replace '\(R\)|\(TM\)|®|™' -replace '\s+CPU\s+@.*$|\s+@.*$|\s+with\s+.*$' -replace '\s{2,}', ' ').Trim())
}

# Estimation de la prise en charge du processeur par Windows 11 : $true, $false ou $null (non reconnu)
function Test-W11Cpu([string]$Name) {
    if (-not $Name) { return $null }
    $n = $Name -replace '\(R\)|\(TM\)|®|™', '' -replace '[\u2010-\u2015]', '-'
    if ($n -match 'Core\s*Ultra|Ryzen\s+AI|Snapdragon|Intel\s+(Processor\s+)?N\d{2,3}\b|Core\s+[3579]\s+\d{3}') { return $true }
    if ($n -match 'Core\s*i[3579][\s-]+(\d{4,5})') {
        $num = $Matches[1]
        $gen = if ($num.Length -eq 5 -or $num -match '^1[0-4]\d{2}$') { [int]$num.Substring(0, 2) } else { [int]$num.Substring(0, 1) }
        return ($gen -ge 8)
    }
    if ($n -match 'Core\s*i[3579]\s') { return $false }
    if ($n -match '(Pentium|Celeron)\D*(\d{4})[UY]\b') {
        $v = [int]$Matches[2]
        if ($Matches[1] -eq 'Celeron') { return ($v -ge 4000) }
        return ($v -ge 5000 -or $v -eq 4425)
    }
    if ($n -match '(Pentium|Celeron).*\b([GNJ])(\d{4})') {
        if ($Matches[2] -eq 'G') { return ([int]$Matches[3] -ge 4900) }
        return ([int]$Matches[3] -ge 4000)
    }
    if ($n -match 'Ryzen\s+(?:\d\s+)?(?:PRO\s+)?(\d)(\d{3})([A-Z]*)') {
        $s = [int]$Matches[1]
        if ($s -ge 3) { return $true }
        if ($s -eq 2) { return ($Matches[3] -notmatch '^(G|GE|U|H)') }
        return $false
    }
    if ($n -match 'Athlon\s+(Gold|Silver)\s+3\d{3}|Athlon\s+3000G') { return $true }
    if ($n -match 'Core\s*2|Pentium\s*Dual|Athlon|Phenom|AMD\s+[AE]\d*-\d{4}|Atom') { return $false }
    $null
}

# Taille de RAM standard par excès (la mémoire vue par Windows exclut la mémoire réservée au matériel)
function Get-StandardRam($Go) {
    if ($null -eq $Go -or $Go -le 0) { return $null }
    foreach ($s in 1, 2, 3, 4, 6, 8, 12, 16, 20, 24, 32, 40, 48, 64, 96, 128, 192, 256) { if ($Go -le $s + 0.05) { return $s } }
    [int][math]::Round($Go)
}

# Valeur la plus fréquente, avec le nombre d'autres valeurs
function Get-Majority($Values) {
    $g = @($Values | Where-Object { $null -ne $_ -and "$_" -ne '' } | Group-Object | Sort-Object Count -Descending)
    if (-not $g.Count) { return $null }
    if ($g.Count -eq 1) { return $g[0].Name }
    "$($g[0].Name) (+$($g.Count - 1) autre$(if ($g.Count -gt 2) { 's' }))"
}

function Format-Range($Values, [string]$Unit) {
    $v = @($Values | Where-Object { $null -ne $_ } | ForEach-Object { [double]$_ } | Sort-Object)
    if (-not $v.Count) { return $null }
    if ($v[0] -eq $v[-1]) { "$($v[0]) $Unit" } else { "$($v[0]) à $($v[-1]) $Unit" }
}

# Oui / Non / x/N pour une propriété booléenne (1/0) sur un ensemble de postes
function Format-Share($Values) {
    $k = @($Values | Where-Object { $null -ne $_ -and "$_" -ne '' })
    if (-not $k.Count) { return 'n/d' }
    $y = @($k | Where-Object { [int]$_ -eq 1 }).Count
    if ($y -eq $k.Count) { 'Oui' } elseif ($y -eq 0) { 'Non' } else { "$y/$($k.Count)" }
}

function Test-EndOfSupport([string]$Date) {
    [bool]$Date -and [datetime]::ParseExact($Date, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) -lt (Get-Date).Date
}

# En retard = mise à jour cumulative plus ancienne que le mois précédant le dernier Patch Tuesday
function Test-CuLate([string]$Cu) {
    if ($Cu -like '<*') { return $true }
    if ($Cu -notmatch '^\d{4}-\d{2}$') { return $false }
    [datetime]::ParseExact($Cu, 'yyyy-MM', [Globalization.CultureInfo]::InvariantCulture) -lt $LastPT.AddMonths(-1)
}

# Annuaire Active Directory, lecture seule (LDAP)
$AdCache = @{}
function ConvertTo-LdapValue([string]$Value) { $Value.Replace('\', '\5c').Replace('*', '\2a').Replace('(', '\28').Replace(')', '\29').Replace([string][char]0, '\00') }

function ConvertFrom-AdResult($Result) {
    $p   = $Result.Properties
    $uac = if ($p['useraccountcontrol'].Count) { [int]$p['useraccountcontrol'][0] } else { 0 }
    $llt = if ($p['lastlogontimestamp'].Count) { [datetime]::FromFileTime([int64]$p['lastlogontimestamp'][0]) } else { $null }
    $cls = @($p['objectclass'])
    $grp = $cls -contains 'group'
    [pscustomobject]@{
        Etat              = if ($grp) { 'Groupe' } elseif ($uac -band 2) { 'Désactivé' } else { 'Actif' }
        Sam               = [string]($p['samaccountname'] | Select-Object -First 1)
        Nom               = [string]($p['displayname'] | Select-Object -First 1)
        DN                = [string]($p['distinguishedname'] | Select-Object -First 1)
        Groupe            = $grp
        Ordinateur        = ($cls -contains 'computer') -and -not ($cls -contains 'msDS-GroupManagedServiceAccount' -or $cls -contains 'msDS-ManagedServiceAccount')
        DerniereConnexion = $llt
    }
}

# Compte AD (DOMAINE\compte, compte ou UPN) : Etat Actif / Désactivé / Groupe / Introuvable / AD inaccessible
function Get-AdAccount([string]$Name) {
    if (-not $Name) { return $null }
    if ($AdCache.ContainsKey($Name)) { return $AdCache[$Name] }
    $filter = if ($Name -match '@' -and $Name -notmatch '\\') { "(userPrincipalName=$(ConvertTo-LdapValue $Name))" } else { "(sAMAccountName=$(ConvertTo-LdapValue $Name.Split('\')[-1]))" }
    $res = $null; $fail = 0
    foreach ($gc in $false, $true) {
        try {
            $se = if ($gc) { New-Object DirectoryServices.DirectorySearcher([adsi]"GC://$([System.DirectoryServices.ActiveDirectory.Forest]::GetCurrentForest().Name)", $filter) }
                  else { New-Object DirectoryServices.DirectorySearcher($filter) }
            [void]$se.PropertiesToLoad.AddRange([string[]]@('samaccountname', 'displayname', 'distinguishedname', 'objectclass', 'useraccountcontrol', 'lastlogontimestamp'))
            $res = $se.FindOne()
            if ($res) { break }
        } catch { $fail++ }
    }
    $o = if ($res) { ConvertFrom-AdResult $res }
         else { [pscustomobject]@{ Etat = $(if ($fail -eq 2) { 'AD inaccessible' } else { 'Introuvable' }); Sam = $Name.Split('\')[-1]; Nom = $null; DN = $null; Groupe = $false; DerniereConnexion = $null } }
    $AdCache[$Name] = $o
    $o
}

# Utilisateurs membres d'un groupe AD, groupes imbriqués compris
function Get-AdGroupUsers([string]$GroupDN) {
    $root = [adsi]('LDAP://' + ($GroupDN -replace '^.*?,(DC=.*)$', '$1'))
    $se   = New-Object DirectoryServices.DirectorySearcher($root, "(&(objectCategory=person)(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:=$(ConvertTo-LdapValue $GroupDN)))")
    $se.PageSize = 500
    [void]$se.PropertiesToLoad.AddRange([string[]]@('samaccountname', 'displayname', 'distinguishedname', 'objectclass', 'useraccountcontrol', 'lastlogontimestamp'))
    foreach ($r in $se.FindAll()) { ConvertFrom-AdResult $r }
}

function Format-Cell($Value) {
    if ($null -eq $Value) { return '' }
    if ($Value -is [datetime]) { if ($Value.TimeOfDay.Ticks -eq 0) { return $Value.ToString('dd/MM/yyyy') } else { return $Value.ToString('dd/MM/yyyy') + '&#160;' + $Value.ToString('HH:mm') } }
    if ($Value -is [bool]) { if ($Value) { return 'Oui' } else { return 'Non' } }
    # **texte** : affiché en gras
    [System.Net.WebUtility]::HtmlEncode([string]$Value) -replace "`r?`n", '<br>' -replace '\*\*(.+?)\*\*', '<b>$1</b>'
}

# Colonnes affichées sans retour à la ligne (chemins)
$NoWrapCols = @('FichierSUSDB')

# Propriétés commençant par « _ » : non affichées ; _Tip_<Colonne> : infobulle de la cellule <Colonne> (survol de la souris)
# $Merge : colonnes dont les cellules sont fusionnées sur des lignes consécutives d'un même groupe ; groupe défini par $MergeKey
# (toutes les colonnes de $Merge par défaut). Une cellule ne fusionne que si sa valeur est aussi identique dans le groupe.
function ConvertTo-HtmlTable($Rows, $Marks, [string[]]$Merge = @(), [string[]]$MergeKey = @()) {
    $cols = @($Rows[0].PSObject.Properties | ForEach-Object { $_.Name } | Where-Object { -not $_.StartsWith('_') })
    $Merge = @($Merge | Where-Object { $_ -in $cols })
    if (-not $MergeKey) { $MergeKey = $Merge }
    $spans = @{}; $grp = @{}
    $runs = { param([string[]]$kc)
        $i = 0
        while ($i -lt $Rows.Count) {
            $key = ($kc | ForEach-Object { [string]$Rows[$i].$_ }) -join "`t"
            $j = $i + 1
            while ($j -lt $Rows.Count -and (($kc | ForEach-Object { [string]$Rows[$j].$_ }) -join "`t") -eq $key) { $j++ }
            ,@($i, $j)
            $i = $j
        } }
    if ($Merge) {
        foreach ($r in @(& $runs $MergeKey)) { if ($r[0] -gt 0) { $grp[$r[0]] = $true } }
        foreach ($c in $Merge) {
            foreach ($r in @(& $runs (@($MergeKey) + $c | Select-Object -Unique))) {
                $spans["$c|$($r[0])"] = $r[1] - $r[0]
                for ($k = $r[0] + 1; $k -lt $r[1]; $k++) { $spans["$c|$k"] = 0 }
            }
        }
    }
    $sb   = New-Object System.Text.StringBuilder
    [void]$sb.Append('<table><tr>')
    # En-têtes : coupure possible entre les mots collés (DerniereSynchroOK) et après « _ » si le tableau est trop large
    foreach ($c in $cols) { [void]$sb.Append('<th>' + ((Format-Cell $c) -creplace '(?<=\p{Ll})(?=\p{Lu}[\p{L}\d]{3})', '<wbr>' -replace '_', '_<wbr>') + '</th>') }
    [void]$sb.Append('</tr>')
    for ($i = 0; $i -lt $Rows.Count; $i++) {
        $trc = @($(if ($Marks[$i] -and $Marks[$i]['__total']) { 'total' }), $(if ($grp[$i]) { 'grp' })) | Where-Object { $_ }
        [void]$sb.Append($(if ($trc) { '<tr class="' + ($trc -join ' ') + '">' } else { '<tr>' }))
        foreach ($c in $cols) {
            $rs = ''
            if ($spans.ContainsKey("$c|$i")) {
                $n = $spans["$c|$i"]
                if ($n -eq 0) { continue }
                if ($n -gt 1) { $rs = " rowspan=`"$n`"" }
            }
            $cl  = @($(if ($Marks[$i] -and $Marks[$i][$c]) { 'ko' }), $(if ($c -in $NoWrapCols) { 'nw' }), $(if ($rs) { 'fus' })) | Where-Object { $_ }
            $cls = if ($cl) { ' class="' + ($cl -join ' ') + '"' } else { '' }
            $v   = $Rows[$i].$c
            # Colonnes de pourcentage (nom contenant Pct ou Taux) : valeur suivie de « % »
            $txt = if ($c -match 'Pct|Taux' -and $null -ne $v -and $v -isnot [string] -and $v -isnot [bool]) { '{0:0.#} %' -f [double]$v } else { Format-Cell $v }
            $tp  = $Rows[$i].PSObject.Properties["_Tip_$c"]
            $tip = if ($tp -and $tp.Value) { ' data-tip="' + [System.Net.WebUtility]::HtmlEncode([string]$tp.Value) + '"' } else { '' }
            [void]$sb.Append("<td$rs$cls$tip>" + $txt + '</td>')
        }
        [void]$sb.Append('</tr>')
    }
    [void]$sb.Append('</table>')
    $sb.ToString()
}

function New-HtmlReport([string]$Title, [string]$Meta) {
    $css = @'
:root{--bleu:#1f4e79;--bleu-clair:#e8eff7;--texte:#1d2939;--gris:#667085;--fond:#f4f6f8;--bord:#dfe3e8;--rouge:#b42318;--rouge-fond:#fdecea;--orange:#b54708;--orange-fond:#fef0e1;--vert:#067647;--vert-fond:#e7f6ee;--info:#475467;--info-fond:#eef1f5}
*{box-sizing:border-box}
body{margin:0;background:var(--fond);color:var(--texte);font:13px/1.45 "Segoe UI",Arial,sans-serif}
header{position:sticky;top:0;z-index:10;background:#fff;border-bottom:1px solid var(--bord);padding:16px 28px 0;box-shadow:0 1px 3px rgba(16,24,40,.06)}
h1{margin:0;font-size:20px;font-weight:600;color:var(--bleu)}
.top{display:flex;justify-content:space-between;align-items:flex-start;gap:16px;flex-wrap:wrap}
.credit{display:flex;align-items:center;gap:10px;font-size:12px;color:var(--gris);text-align:right;line-height:1.5}
.credit img{height:30px;width:auto;display:block}.credit a{color:var(--bleu);text-decoration:none}.credit a:hover{text-decoration:underline}.credit b{font-weight:600}
.meta{margin:3px 0 12px;color:var(--gris);font-size:12px}
.tabs{display:flex;flex-wrap:wrap;gap:2px}
.tab{border:0;border-bottom:3px solid transparent;background:none;padding:8px 14px;font:inherit;color:var(--gris);cursor:pointer;border-radius:4px 4px 0 0}
.tab:hover{color:var(--bleu);background:var(--fond)}
.tab.active{color:var(--bleu);border-bottom-color:var(--bleu);font-weight:600}
.badge{display:inline-block;min-width:18px;margin-left:4px;padding:0 6px;border-radius:9px;background:#fdb022;color:#4a2c00;font-size:11px;line-height:18px;text-align:center;font-weight:600}
.badge.crit{background:var(--rouge);color:#fff}
main{padding:20px 24px 40px}
.panel{display:none}.panel.active{display:block}
.card{background:#fff;border:1px solid var(--bord);border-radius:6px;padding:14px 18px;margin-bottom:16px}
.card h2{margin:0 0 10px;font-size:14px;font-weight:600;color:var(--bleu)}
.scroll.hs{overflow-x:auto}
table{border-collapse:collapse;font-size:12.5px}
th{background:var(--bleu-clair);color:var(--bleu);text-align:left;font-weight:600;padding:6px 8px;border-bottom:2px solid #c9d7e8;vertical-align:bottom;
   position:sticky;top:var(--hdr,0px);z-index:2;box-shadow:inset 0 -2px 0 #c9d7e8}
td{padding:5px 8px;border-bottom:1px solid #eef0f3;vertical-align:top}
td.nw{white-space:nowrap}
td[data-tip]{cursor:help;text-decoration:underline dotted #98a2b3;text-underline-offset:3px}
#tip{position:fixed;z-index:50;display:none;max-width:520px;padding:8px 10px;border-radius:6px;background:#1d2939;color:#fff;font-size:12px;line-height:1.45;
     white-space:pre-wrap;box-shadow:0 4px 14px rgba(16,24,40,.25);pointer-events:none}
tr:hover td{background:#f9fafb}
tr.grp td{border-top:2px solid #d0d5dd}td.fus{background:#fff;vertical-align:middle;font-weight:600}tr:hover td.fus{background:#fff}
td.ko,tr:hover td.ko{background:var(--rouge-fond);color:var(--rouge);font-weight:600}
.note{margin:10px 0 0;color:var(--gris);font-size:12px;max-width:1400px}
.avert{background:var(--orange-fond);border-color:#f7c99a}.avert h2{color:var(--orange)}.avert p{margin:0;max-width:1400px}
.vide{margin:0;color:#98a2b3;font-style:italic}
.kpis{display:flex;flex-wrap:wrap;gap:12px;margin-bottom:16px}
.kpi{background:#fff;border:1px solid var(--bord);border-left:4px solid var(--info);border-radius:6px;padding:10px 18px;min-width:140px;color:var(--gris);font-size:12px}
.kpi b{display:block;font-size:24px;color:var(--texte)}
.kpi.CRITIQUE{border-left-color:var(--rouge)}.kpi.ALERTE{border-left-color:var(--orange)}.kpi.OK{border-left-color:var(--vert)}
.niv{display:inline-block;padding:1px 8px;border-radius:4px;font-size:11px;font-weight:600}
.niv.CRITIQUE{background:var(--rouge-fond);color:var(--rouge)}.niv.ALERTE{background:var(--orange-fond);color:var(--orange)}
.niv.INFO{background:var(--info-fond);color:var(--info)}.niv.OK{background:var(--vert-fond);color:var(--vert)}
.journaux{background:#eef7f1;border-color:#cfe6d7}.journaux h2{color:#1e5a36}.journaux th{background:#dcefe3;color:#1e5a36;border-bottom-color:#b9dcc6;box-shadow:inset 0 -2px 0 #b9dcc6}.journaux td{border-bottom-color:#d6eadc}.journaux tr:hover td{background:#e3f2e8}
tr.total td{font-weight:700;border-top:2px solid #c9d7e8;background:#f5f8fb}.journaux td:first-child,.journaux td:nth-child(2){font-family:Consolas,"Courier New",monospace;font-size:12px}
.attention{border-left:4px solid var(--orange)}.attention ul{margin:0;padding-left:0;list-style:none}.attention li{margin:3px 0}
a{color:var(--bleu);text-decoration:none}a:hover{text-decoration:underline}
@media print{header{position:static;box-shadow:none}.tabs{display:none}.panel{display:block!important}th{position:static}}
'@
    $js = @'
(function(){
  var tabs=document.querySelectorAll('.tab'), panels=document.querySelectorAll('.panel');
  // En-tête de tableau figé sous le bandeau pendant le défilement : hauteur du bandeau, et défilement horizontal
  // réservé aux tableaux plus larges que la page (un conteneur défilant empêcherait l'en-tête de rester visible)
  function fit(){
    var hd=document.querySelector('header');
    if(hd){document.documentElement.style.setProperty('--hdr',hd.offsetHeight+'px');}
    var sc=document.querySelectorAll('.panel.active .scroll');
    for(var i=0;i<sc.length;i++){sc[i].classList.remove('hs');if(sc[i].scrollWidth>sc[i].clientWidth+1){sc[i].classList.add('hs');}}
  }
  function show(id){
    for(var i=0;i<tabs.length;i++){tabs[i].classList.toggle('active',tabs[i].getAttribute('data-tab')===id);}
    for(var j=0;j<panels.length;j++){panels[j].classList.toggle('active',panels[j].id===id);}
    if(history.replaceState){history.replaceState(null,'','#'+id);}
    fit();
    window.scrollTo(0,0);
  }
  window.addEventListener('resize',fit);
  // Infobulle des cellules data-tip, affichée à côté du curseur
  var tip=document.createElement('div'); tip.id='tip'; document.body.appendChild(tip);
  function place(e){
    var x=e.clientX+14, y=e.clientY+16, w=tip.offsetWidth, h=tip.offsetHeight;
    if(x+w>window.innerWidth-8){x=Math.max(8,e.clientX-w-14);}
    if(y+h>window.innerHeight-8){y=Math.max(8,e.clientY-h-12);}
    tip.style.left=x+'px'; tip.style.top=y+'px';
  }
  document.addEventListener('mouseover',function(e){var t=e.target.closest?e.target.closest('[data-tip]'):null; if(t){tip.textContent=t.getAttribute('data-tip'); tip.style.display='block'; place(e);}});
  document.addEventListener('mousemove',function(e){if(tip.style.display==='block'){place(e);}});
  document.addEventListener('mouseout',function(e){var t=e.target.closest?e.target.closest('[data-tip]'):null; if(t && !(e.relatedTarget && t.contains(e.relatedTarget))){tip.style.display='none';}});
  for(var i=0;i<tabs.length;i++){tabs[i].addEventListener('click',function(){show(this.getAttribute('data-tab'));});}
  var links=document.querySelectorAll('[data-goto]');
  for(var k=0;k<links.length;k++){links[k].addEventListener('click',function(e){e.preventDefault();show(this.getAttribute('data-goto'));});}
  var h=location.hash.replace('#','');
  show(document.getElementById(h)?h:'t0');
})();
'@
    $order = @{ CRITIQUE = 0; ALERTE = 1; INFO = 2; OK = 3 }
    $tabs  = @('Constats') + @($TabOrder | Where-Object { $t = $_; ($Sections | Where-Object Tab -eq $t) -or ($Findings | Where-Object Onglet -eq $t) })
    $ids   = @{}
    for ($i = 0; $i -lt $tabs.Count; $i++) { $ids[$tabs[$i]] = "t$i" }
    $pill  = { param($f) "<span class=""niv $($f.Niveau)"">$($f.Niveau)</span>" }

    # Onglets, avec une pastille rouge (nombre de constats CRITIQUE) et une pastille orange (nombre de constats ALERTE)
    $nav = foreach ($tb in $tabs) {
        $badge = ''
        if ($tb -ne 'Constats') {
            $nC = @($Findings | Where-Object { $_.Onglet -eq $tb -and $_.Niveau -eq 'CRITIQUE' }).Count
            $nA = @($Findings | Where-Object { $_.Onglet -eq $tb -and $_.Niveau -eq 'ALERTE' }).Count
            if ($nC) { $badge += "<span class=""badge crit"" title=""$nC constat(s) critique(s)"">$nC</span>" }
            if ($nA) { $badge += "<span class=""badge"" title=""$nA alerte(s)"">$nA</span>" }
        }
        "<button class=""tab"" data-tab=""$($ids[$tb])"">$(Format-Cell $tb)$badge</button>"
    }

    $panels = foreach ($tb in $tabs) {
        "<section class=""panel"" id=""$($ids[$tb])"">"
        if ($tb -eq 'Constats') {
            '<div class="kpis">' + ($(foreach ($lvl in 'CRITIQUE', 'ALERTE', 'INFO', 'OK') {
                "<div class=""kpi $lvl""><b>$(@($Findings | Where-Object Niveau -eq $lvl).Count)</b>$lvl</div>" }) -join '') + '</div>'
            $rows = foreach ($f in ($Findings | Sort-Object { $order[$_.Niveau] }, { [array]::IndexOf($tabs, $_.Onglet) })) {
                "<tr><td>$(& $pill $f)</td><td><a href=""#$($ids[$f.Onglet])"" data-goto=""$($ids[$f.Onglet])"">$(Format-Cell $f.Onglet)</a></td><td>$(Format-Cell $f.Domaine)</td><td>$(Format-Cell $f.Constat)</td></tr>"
            }
            '<div class="card"><h2>Constats</h2><div class="scroll"><table><tr><th>Niveau</th><th>Onglet</th><th>Domaine</th><th>Constat</th></tr>' + ($rows -join '') + '</table></div></div>'
        }
        else {
            if ($TabNotice.ContainsKey($tb)) {
                '<div class="card avert"><h2>' + (Format-Cell $TabNotice[$tb][0]) + '</h2><p>' + (Format-Cell $TabNotice[$tb][1]) + '</p></div>'
            }
            $alerts = @($Findings | Where-Object { $_.Onglet -eq $tb -and $_.Niveau -in 'CRITIQUE', 'ALERTE' } | Sort-Object { $order[$_.Niveau] })
            if ($alerts.Count) {
                '<div class="card attention"><h2>Points d''attention</h2><ul>' + (($alerts | ForEach-Object { "<li>$(& $pill $_) $(Format-Cell $_.Constat)</li>" }) -join '') + '</ul></div>'
            }
            foreach ($sec in ($Sections | Where-Object Tab -eq $tb)) {
                '<div class="card"><h2>' + (Format-Cell $sec.Title) + '</h2>'
                if ($sec.Html) { '<div class="scroll">' + $sec.Html + '</div>' }
                elseif ($sec.Data.Count) { '<div class="scroll">' + (ConvertTo-HtmlTable $sec.Data $sec.Marks $sec.Merge $sec.MergeKey) + '</div>' } else { '<p class="vide">Aucune donnée</p>' }
                if ($sec.Note) { '<p class="note">' + ((Format-Cell $sec.Note) -replace "`n", '<br>') + '</p>' }
                '</div>'
            }
            $logs = @($LogRef | Where-Object Onglet -eq $tb | Select-Object Journal,
                @{n = 'Emplacement'; e = { $_.Emplacement.Replace('{SITE}', "\\$SiteServer\SMS_$SiteCode\Logs").Replace('{POSTE}', 'Poste : C:\Windows\CCM\Logs') } }, Usage)
            if ($logs.Count) {
                '<div class="card journaux"><h2>Journaux à consulter</h2><div class="scroll">' + (ConvertTo-HtmlTable $logs @()) + '</div>' +
                '<p class="note">Ouvrir les journaux avec CMTrace ou OneTrace. Emplacements par défaut, à adapter si les dossiers d''installation ont été modifiés.</p></div>'
            }
        }
        '</section>'
    }

    # Crédit : logo (SVG intégré en data URI), auteur, licence et dépôt
    $enc  = { param([string]$T) [System.Net.WebUtility]::HtmlEncode($T) }
    $logo = if ($LogoSvg.Trim()) { "<a href=""$(& $enc $AuthorUrl)"" target=""_blank"" rel=""noopener""><img alt=""WinAppack"" src=""data:image/svg+xml;base64,$([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($LogoSvg.Trim())))""></a>" } else { '' }
    $credit = "<div class=""credit""><div><a href=""$(& $enc $AuthorUrl)"" target=""_blank"" rel=""noopener""><b>Auteur : $(& $enc $AuthorName)</b></a><br>" +
              "$(& $enc $License) &#183; <a href=""$(& $enc $RepoUrl)"" target=""_blank"" rel=""noopener"">Code source sur GitHub</a></div>$logo</div>"
    "<!DOCTYPE html><html lang=""fr""><head><meta charset=""utf-8""><meta name=""viewport"" content=""width=device-width, initial-scale=1"">" +
    "<title>$(Format-Cell $Title)</title><style>$css</style></head><body>" +
    "<header><div class=""top""><div><h1>$(Format-Cell $Title)</h1><p class=""meta"">$(Format-Cell $Meta)</p></div>$credit</div><nav class=""tabs"">$($nav -join '')</nav></header>" +
    "<main>$($panels -join "`n")</main><script>$js</script></body></html>"
}
#endregion

#region Contexte
$SiteServerSource = 'paramètre -SiteServer'
if (-not $SiteServer) {
    $found = Find-SiteServer
    if (-not $found) { throw "Serveur de site introuvable automatiquement (ni fournisseur SMS local, ni console SCCM, ni client SCCM, ni point de gestion dans l'AD) : relancer avec -SiteServer" }
    $SiteServer = $found.Server; $SiteServerSource = "détecté automatiquement ($($found.Source))"
}
Write-Host "Bilan de santé SCCM v$ScriptVersion - $SiteServer ($SiteServerSource) - $(Get-Date -Format 'dd/MM/yyyy HH:mm')" -ForegroundColor White
Write-Host "Onglets : $(if ($TabSel) { $TabSel -join ', ' } else { 'tous' })" -ForegroundColor White
$SiteSession = New-RemoteSession $SiteServer
$prov = Get-CimInstance -CimSession $SiteSession -Namespace root\sms -ClassName SMS_ProviderLocation |
        Where-Object ProviderForLocalSite | Select-Object -First 1
$SiteCode    = $prov.SiteCode
$Ns          = "root\sms\site_$SiteCode"
# Fournisseur SMS lu par DCOM, comme la console : pas de limite de taille de réponse (WinRM : 500 Ko par défaut). Repli WinRM si DCOM échoue.
$ProvProtocol = 'DCOM'
try {
    $ProvSession = New-CimSession -ComputerName $prov.Machine -SessionOption (New-CimSessionOption -Protocol Dcom) -OperationTimeoutSec 300 -ErrorAction Stop
    $null = Get-CimInstance -CimSession $ProvSession -Namespace $Ns -ClassName SMS_ProviderLocation -ErrorAction Stop | Select-Object -First 1
} catch {
    Write-Host "Fournisseur SMS injoignable en DCOM ($($_.Exception.Message)), repli sur WinRM" -ForegroundColor Yellow
    $ProvProtocol = 'WinRM'
    $ProvSession  = if ($prov.Machine.Split('.')[0] -eq $SiteServer.Split('.')[0]) { $SiteSession } else { New-RemoteSession $prov.Machine }
}

$SqlSource = 'paramètres -SqlServer / -Database'
if (-not $SqlServer -or -not $Database) {
    $SqlSource = 'détecté automatiquement (définition du site)'
    try {
        $sd  = Get-CimInstance -CimSession $ProvSession -Namespace $Ns -ClassName SMS_SCI_SiteDefinition -Filter "SiteCode='$SiteCode'"
        $srv = [string]$sd.SQLServerName
        $db  = [string]$sd.SQLDatabaseName
        if ($db -like '*\*') { $srv = "$srv\$($db.Split('\')[0])"; $db = $db.Split('\')[1] }   # instance nommée
        if (-not $SqlServer) { $SqlServer = $srv }
        if (-not $Database)  { $Database  = $db }
    } catch { throw "Détection SQL impossible, relancer avec -SqlServer et -Database. $($_.Exception.Message)" }
}
Write-Host "Site $SiteCode | Provider $($prov.Machine) ($ProvProtocol) | SQL $SqlServer / $Database ($SqlSource)" -ForegroundColor White

# Traduction des codes d'erreur par la console SCCM si elle est installée
$SrsLoaded = $false
$srsPaths  = @("${env:ProgramFiles(x86)}\Microsoft Configuration Manager\AdminConsole\bin\SrsResources.dll")
if ($env:SMS_ADMIN_UI_PATH) { $srsPaths = @(Join-Path (Split-Path $env:SMS_ADMIN_UI_PATH) 'SrsResources.dll') + $srsPaths }
foreach ($p in $srsPaths) {
    if (Test-Path -LiteralPath $p) { try { [void][Reflection.Assembly]::LoadFrom($p); $SrsLoaded = $true; break } catch { } }
}

$Roles = @(Invoke-Sql 'SELECT Role, SiteSystem, Status FROM v_SiteSystemSummarizer' |
           Select-Object Role, Status, @{n = 'Server'; e = { Get-NalServer $_.SiteSystem } })
function Get-RoleServer([string]$Role) { @($Roles | Where-Object Role -eq $Role | Select-Object -ExpandProperty Server -Unique) }
$DPs  = Get-RoleServer 'SMS Distribution Point'
$MPs  = Get-RoleServer 'SMS Management Point'
$SUPs = Get-RoleServer 'SMS Software Update Point'
#endregion

#region 0. Prérequis d'exécution
Invoke-Check "Prérequis d'exécution" -Tab 'Site' {
    # Poste d'exécution
    $elev   = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $env0 = @(
        [pscustomobject]@{ Element = 'Compte';                        Valeur = $CurrentUser; Impact = '' }
        [pscustomobject]@{ Element = 'Poste';                         Valeur = $env:COMPUTERNAME; Impact = '' }
        [pscustomobject]@{ Element = 'PowerShell lancé en administrateur'; Valeur = $(if ($elev) { 'Oui' } else { 'Non' }); Impact = $(if ($elev) { '' } else { 'Accès refusé possible sur ce poste s''il est lui-même serveur SCCM (WMI, partages locaux)' }) }
        [pscustomobject]@{ Element = 'Console SCCM (traduction des codes d''erreur)'; Valeur = $(if ($SrsLoaded) { 'Présente' } else { 'Absente' }); Impact = $(if ($SrsLoaded) { '' } else { 'Codes d''erreur traduits par la table interne du script seulement' }) }
        [pscustomobject]@{ Element = 'Serveur de site';               Valeur = "$SiteServer ($SiteServerSource)"; Impact = '' }
        [pscustomobject]@{ Element = 'Fournisseur SMS';               Valeur = "$($prov.Machine) ($ProvProtocol)"; Impact = '' }
        [pscustomobject]@{ Element = 'Base SQL';                      Valeur = "$SqlServer / $Database ($SqlSource)"; Impact = '' })

    # Serveurs SCCM hors DP seuls (site, fournisseur, SQL, MP, SUP...) : WMI d'administration (root\cimv2) et partage administratif
    $minor = 'SMS Distribution Point', 'SMS Site System', 'SMS Component Server'
    $sqlHost = ($SqlServer -split '[\\,]')[0]
    $byHost = @{}
    foreach ($r in $Roles) { $h = ([string]$r.Server).Split('.')[0].ToUpper(); if (-not $byHost.ContainsKey($h)) { $byHost[$h] = [pscustomobject]@{ Fqdn = [string]$r.Server; Roles = New-Object System.Collections.Generic.List[string] } }; if (-not $byHost[$h].Roles.Contains([string]$r.Role)) { $byHost[$h].Roles.Add([string]$r.Role) } }
    foreach ($h in @(@($SiteServer, ''), @($prov.Machine, 'SMS Provider'), @($sqlHost, 'SQL Server'))) {
        $k = $h[0].Split('.')[0].ToUpper()
        if (-not $byHost.ContainsKey($k)) { $byHost[$k] = [pscustomobject]@{ Fqdn = $h[0]; Roles = New-Object System.Collections.Generic.List[string] } }
        if ($h[1] -and -not $byHost[$k].Roles.Contains($h[1])) { $byHost[$k].Roles.Add($h[1]) }
    }
    $targets = @($byHost.Keys | Where-Object { $k = $_; ($byHost[$k].Roles | Where-Object { $_ -notin $minor }) -or $k -in @($SiteServer, $prov.Machine, $sqlHost | ForEach-Object { $_.Split('.')[0].ToUpper() }) } | Sort-Object)
    $acc = foreach ($k in $targets) {
        $srv = $byHost[$k].Fqdn
        $wsm = Test-Port $srv 5985
        $rpc = Test-Port $srv 135
        $wmi = 'Injoignable'
        if ($wsm -or $rpc) {
            try {
                $s = New-RemoteSession $srv
                $null = Get-CimInstance -CimSession $s Win32_OperatingSystem -Property Caption -ErrorAction Stop
                $wmi = 'OK' + $(if ($s.Protocol) { " ($($s.Protocol))" } else { '' })
                Remove-CimSession $s
            } catch { $wmi = if (Test-AccessDenied $_) { 'Accès refusé' } else { "Échec : $($_.Exception.Message)" } }
        }
        $share = if ($rpc -or (Test-Port $srv 445)) { Get-PathState "\\$srv\C$" } else { 'Injoignable' }
        $AdminAccess[$k] = [pscustomobject]@{ Wmi = $wmi; Partage = $share }
        $impact = @()
        if ($wmi -notlike 'OK*') { $impact += 'charge, services, version OS, tâches planifiées, WsusPool et SUSDB non lus' }
        if ($share -ne 'OK')     { $impact += 'inbox, configuration IIS (WsusPool, xpress) non lues' }
        $ports = if ($wmi -eq 'Injoignable') { " ; ports WinRM 5985 et RPC 135 fermés" } else { '' }
        [pscustomobject]@{
            Element  = "Accès administrateur à $k ($((($byHost[$k].Roles | ForEach-Object { $_ -replace '^SMS ' }) | Sort-Object) -join ', '))"
            Valeur   = "WMI : $wmi ; partage C$ : $share$ports"
            Impact   = $impact -join ' ; '
            _Wmi     = $wmi
            _Partage = $share
            _Srv     = $k
        }
    }
    Add-Section 'Prérequis pour la génération du rapport' (@($env0) + @($acc)) -Red @{ Valeur = { $_.Impact } } `
        -Note ("Lecture seule. Accès administrateur : requête WMI d'administration (root\cimv2) par WinRM puis DCOM, et accès au partage administratif C$, sur les serveurs SCCM hors DP seuls. " +
               "Les deux exigent que le compte $CurrentUser soit administrateur local du serveur. Les données SCCM (fournisseur SMS, base SQL) restent lisibles avec un rôle SCCM et un accès en lecture à la base.`n" +
               "Pour un rapport complet : ajouter le compte (ou un groupe dont il est membre) aux Administrateurs locaux des serveurs concernés, et lancer PowerShell en administrateur si le poste d'exécution est lui-même serveur SCCM.")
    $denied = @($acc | Where-Object { $_._Wmi -notlike 'OK*' -or $_._Partage -ne 'OK' })
    if ($denied.Count) { Add-Finding ALERTE 'Prérequis' "Accès administrateur incomplet pour $CurrentUser sur $(($denied | ForEach-Object { $_._Srv }) -join ', ') : certains contrôles seront partiels (voir Site > Prérequis)" }
    if (-not $elev)  { Add-Finding INFO 'Prérequis' 'PowerShell non lancé en administrateur' }
}
#endregion

#region 1. Site, rôles, composants, inbox
Invoke-Check 'Site et composants' -Tab 'Site' {
    Add-Section 'Site' (Invoke-Sql 'SELECT SiteCode, SiteName, Version, ServerName, dbo.fnCurrentSiteVersion() AS VersionBase FROM v_Site')

    # Rôles en alerte : détail des messages d'erreur et d'avertissement des serveurs concernés sur 24 h
    $bad = @($Roles | Where-Object Status -ne 0 | ForEach-Object {
        [pscustomobject]@{ Server = $_.Server; Hote = ([string]$_.Server).Split('.')[0].ToUpper(); Role = $_.Role; Etat = @('OK', 'Alerte', 'Critique')[[int]$_.Status] } })
    $roleTxt = @{}
    foreach ($b in $bad) { $roleTxt[$b.Hote] = (@(@($roleTxt[$b.Hote]) | Where-Object { $_ }) + "$($b.Role) ($($b.Etat))") -join ', ' }
    $det = @()
    if ($roleTxt.Count) {
        $det = @(Get-StatusDetail -Filter "Hote IN ($(ConvertTo-SqlList @($roleTxt.Keys)))" -SinceUtc (Get-Date).ToUniversalTime().AddHours(-24) -PartitionBy 'Hote' -PerGroup 8)
    }
    $rows = foreach ($h in @($roleTxt.Keys | Sort-Object)) {
        $mine = @($det | Where-Object Serveur -eq $h)
        if ($mine.Count) {
            $mine | Select-Object Serveur, @{n = 'RolesEnAlerte'; e = { $roleTxt[$h] } }, Composant, Gravite, MessageID, Nb, Dernier, Detail
        } else {
            [pscustomobject]@{ Serveur = $h; RolesEnAlerte = $roleTxt[$h]; Composant = $null; Gravite = $null; MessageID = $null; Nb = 0; Dernier = $null
                               Detail = "Aucun message d'erreur ou d'avertissement en 24 h : état lié à la disponibilité ou à l'espace disque du serveur (voir sitestat.log)" }
        }
    }
    Add-Section 'Rôles de site en alerte : détail des erreurs (24 h)' $rows -Red @{ RolesEnAlerte = { $_.RolesEnAlerte -match 'Critique' }; Gravite = { $_.Gravite -eq 'Erreur' } } `
        -Note "Une ligne par message, 8 messages maximum par serveur, erreurs en premier. Detail : texte du dernier message reçu (texte complet si les DLL de messages du serveur de site sont lisibles, sinon ses paramètres)."
    foreach ($b in $bad) {
        $nbErr = ($det | Where-Object { $_.Serveur -eq $b.Hote -and $_.Gravite -eq 'Erreur' } | Measure-Object Nb -Sum).Sum
        Add-Finding $(if ($b.Etat -eq 'Critique') { 'CRITIQUE' } else { 'ALERTE' }) 'Rôles' "$($b.Role) sur $($b.Server) : $($b.Etat) ($([int]$nbErr) erreurs en 24 h)"
    }

    # Composants en alerte : détail des messages depuis minuit
    $comp = @(Invoke-Sql @"
SELECT MachineName, ComponentName, Status, Errors, Warnings
FROM v_ComponentSummarizer
WHERE TallyInterval = N'0001128000100008' AND Status <> 0
ORDER BY Status DESC, Errors DESC
"@)
    $compTxt = @{}
    foreach ($c in $comp) {
        $compTxt["$(([string]$c.MachineName).Split('.')[0].ToUpper())|$($c.ComponentName)"] = "$(if ($c.Status -eq 2) { 'Critique' } else { 'Alerte' }) ($($c.Errors) erreurs, $($c.Warnings) avert.)"
        Add-Finding $(if ($c.Status -eq 2) { 'CRITIQUE' } else { 'ALERTE' }) 'Composants' "$($c.ComponentName) sur $($c.MachineName) : $($c.Errors) erreurs, $($c.Warnings) avertissements"
    }
    $det = @()
    if ($comp.Count) {
        $f = ($comp | ForEach-Object { "(Hote = $(ConvertTo-SqlList (([string]$_.MachineName).Split('.')[0].ToUpper())) AND Component = $(ConvertTo-SqlList $_.ComponentName))" }) -join ' OR '
        $det = @(Get-StatusDetail -Filter "($f)" -SinceUtc (Get-Date).Date.ToUniversalTime() -PartitionBy 'Hote, Component' -PerGroup 5)
    }
    $rows = foreach ($k in $compTxt.Keys) {
        $h, $cn = $k.Split('|')
        $mine = @($det | Where-Object { $_.Serveur -eq $h -and $_.Composant -eq $cn })
        if ($mine.Count) {
            $mine | Select-Object Serveur, Composant, Gravite, Nb, Dernier, Detail
        } else {
            [pscustomobject]@{ Serveur = $h; Composant = $cn; Gravite = $null; Nb = 0; Dernier = $null
                               Detail = "Composant $($compTxt[$k]), aucun message retrouvé depuis minuit (messages filtrés ou déjà purgés)" }
        }
    }
    Add-Section 'Composants en alerte : détail des erreurs (depuis minuit)' ($rows | Sort-Object Serveur, Composant) `
        -Red @{ Composant = { $compTxt["$($_.Serveur)|$($_.Composant)"] -like 'Critique*' }; Gravite = { $_.Gravite -eq 'Erreur' } } `
        -Note 'Une ligne par message, 5 messages maximum par composant, erreurs en premier. Composant en rouge : état Critique.'
    if (-not $bad.Count -and -not $comp.Count) { Add-Finding OK 'Site' 'Rôles et composants sans alerte' }
}

Invoke-Check "Inbox (files d'attente)" -Tab 'Site' {
    $limit = (Get-Date).AddDays(-$InboxAgeDays)
    # Chemins candidats : partage SMS_<site> (FQDN puis nom court), puis partage administratif du dossier d'installation
    $cands = @("\\$SiteServer\SMS_$SiteCode\inboxes", "\\$($SiteServer.Split('.')[0])\SMS_$SiteCode\inboxes")
    try {
        $inst = [string](Invoke-Sql 'SELECT TOP 1 InstallDir FROM v_Site').InstallDir
        if ($inst -match '^([A-Za-z]):\\(.*)$') { $cands += "\\$SiteServer\$($Matches[1])$\$($Matches[2])\inboxes" }
    } catch { }
    $states = [ordered]@{}; foreach ($c in $cands) { $states[$c] = Get-PathState $c }
    $base = @($states.Keys | Where-Object { $states[$_] -eq 'OK' }) | Select-Object -First 1
    if (-not $base) {
        $why = ($states.Keys | ForEach-Object { "$_ : $($states[$_])" }) -join ' ; '
        $lvl = if ($states.Values -contains 'Accès refusé') { 'Le compte doit être administrateur local du serveur de site' } else { 'Vérifier le partage SMS_' + $SiteCode }
        Add-Finding ALERTE 'Inbox' "Dossier inboxes non lu ($why). $lvl."
        return
    }
    $boxes = 'auth\dataldr.box', 'auth\ddm.box', 'auth\sinv.box', 'auth\statesys.box\incoming',
             'colleval.box', 'despoolr.box\receive', 'distmgr.box', 'replmgr.box\incoming', 'policypv.box',
             'bgb.box', 'offermgr.box', 'schedule.box\requests', 'hman.box'
    $res = foreach ($b in $boxes) {
        $p = Join-Path $base $b
        $o = [ordered]@{ Inbox = $b; Etat = 'OK'; Fichiers = $null; FichiersAnciens = $null; PlusAncien = $null }
        $ps = Get-PathState $p
        if ($ps -ne 'OK') { $o.Etat = $ps }
        else {
            try {
                $files = @((New-Object IO.DirectoryInfo $p).GetFiles())
                $o.Fichiers        = $files.Count
                $o.FichiersAnciens = @($files | Where-Object { $_.CreationTime -lt $limit }).Count
                $o.PlusAncien      = ($files | Sort-Object CreationTime | Select-Object -First 1).CreationTime
            } catch { $o.Etat = "Erreur : $($_.Exception.Message)" }
        }
        [pscustomobject]$o
    }
    Add-Section 'Backlog des inbox' ($res | Sort-Object FichiersAnciens, Fichiers -Descending) `
        -Red @{ FichiersAnciens = { $_.FichiersAnciens -gt 30 }; PlusAncien = { $_.FichiersAnciens -gt 30 } } `
        -Note ("Dossier lu : $base. FichiersAnciens : fichiers créés il y a plus de $InboxAgeDays j, rouge au-delà de 30. Une inbox se vide normalement en quelques minutes : " +
               "des fichiers anciens en nombre signalent un traitement bloqué (composant arrêté, fichier verrouillé ou corrompu, droits). Introuvable : inbox absente de cette version de SCCM.")
    foreach ($r in $res) {
        if ($r.Etat -like 'Erreur*')  { Add-Finding ALERTE   'Inbox' "$($r.Inbox) : $($r.Etat)" }
        if ($r.Fichiers -ge 5000)     { Add-Finding CRITIQUE 'Inbox' "$($r.Inbox) : $($r.Fichiers) fichiers en attente" }
        elseif ($r.Fichiers -ge 1000) { Add-Finding ALERTE   'Inbox' "$($r.Inbox) : $($r.Fichiers) fichiers en attente" }
        if ($r.FichiersAnciens -gt 30) { Add-Finding ALERTE   'Inbox' "$($r.Inbox) : $($r.FichiersAnciens) fichiers de plus de $InboxAgeDays j (le plus ancien : $($r.PlusAncien.ToString('dd/MM/yyyy HH:mm')))" }
    }
}
#endregion

#region 2. DP et distribution
Invoke-Check 'Points de distribution' -Tab 'Distribution' {
    Add-Finding INFO 'DP' "$($DPs.Count) DP déclarés"
    # Joignabilité de chaque DP (OS, disques et redémarrage des serveurs : onglet Infra)
    $reach = @{}
    if (-not $SkipDPCheck) {
        $i = 0
        foreach ($dp in $DPs) {
            $i++; Write-Progress -Activity 'Test des DP' -Status $dp -PercentComplete ($i / $DPs.Count * 100)
            $reach[$dp.Split('.')[0]] = [pscustomobject]@{ DP = $dp; Ping = Test-Connection $dp -Count 1 -Quiet; SMB445 = Test-Port $dp 445; HTTP_HTTPS = (Test-Port $dp 80) -or (Test-Port $dp 443) }
        }
        Write-Progress -Activity 'Test des DP' -Completed
        foreach ($r in $reach.Values) {
            if (-not $r.HTTP_HTTPS) { Add-Finding CRITIQUE 'DP' "$($r.DP) : IIS injoignable (80/443)" }
            elseif (-not $r.SMB445) { Add-Finding ALERTE   'DP' "$($r.DP) : SMB 445 injoignable" }
        }
    }

    # Groupes de limites et limites de chaque DP
    $bgs = @{}; foreach ($g in (Get-CimInstance -CimSession $ProvSession -Namespace $Ns -ClassName SMS_BoundaryGroup)) { $bgs[[int]$g.GroupID] = $g }
    $bnd = @{}; foreach ($b in (Get-CimInstance -CimSession $ProvSession -Namespace $Ns -ClassName SMS_Boundary)) { $bnd[[int]$b.BoundaryID] = $b }
    $mem = @(Get-CimInstance -CimSession $ProvSession -Namespace $Ns -ClassName SMS_BoundaryGroupMembers)
    $ssy = @(Get-CimInstance -CimSession $ProvSession -Namespace $Ns -ClassName SMS_BoundaryGroupSiteSystems)
    $bType = @{ 0 = 'Sous-réseau'; 1 = 'Site AD'; 2 = 'Préfixe IPv6'; 3 = 'Plage IP'; 4 = 'VPN' }
    $fmtB  = { param($b, [switch]$WithType) $v = [string]$b.Value; if ($b.DisplayName -and $b.DisplayName -ne $b.Value) { $v += " ($($b.DisplayName))" }; if ($WithType) { "$($bType[[int]$b.BoundaryType]) $v" } else { $v } }
    $fmtL  = { param($list) $l = @($list | Sort-Object); if (-not $l.Count) { return $null }; (($l | Select-Object -First 20) -join ' ; ') + $(if ($l.Count -gt 20) { " ; ... (+$($l.Count - 20))" } else { '' }) }
    $dpGroups = foreach ($dp in ($DPs | Sort-Object)) {
        $short = $dp.Split('.')[0]
        $gids  = @($ssy | Where-Object { (Get-NalServer $_.ServerNALPath).Split('.')[0] -eq $short } | ForEach-Object { [int]$_.GroupID } | Sort-Object -Unique)
        if (-not $gids) { [pscustomobject]@{ DP = $short; Gid = $null; Limites = @() }; continue }
        foreach ($gid in $gids) {
            [pscustomobject]@{ DP = $short; Gid = $gid; Limites = @($mem | Where-Object { [int]$_.GroupID -eq $gid } | ForEach-Object { $bnd[[int]$_.BoundaryID] } | Where-Object { $_ }) }
        }
    }
    # Colonne « Autres limites » (sous-réseaux, IPv6, VPN) seulement si de telles limites existent
    $hasOther = [bool]($dpGroups | ForEach-Object { $_.Limites } | Where-Object { [int]$_.BoundaryType -notin 1, 3 } | Select-Object -First 1)
    $dpGrp = Get-DpGroups

    # Un seul tableau : une ligne par DP et par groupe de limites où il est référencé
    $rows = foreach ($g in $dpGroups) {
        $t = $reach[$g.DP]
        $o = [ordered]@{ DP = $g.DP; GroupesDistribution = $(if ($dpGrp[$g.DP]) { ($dpGrp[$g.DP] | Sort-Object) -join ', ' } else { 'Aucun' }) }
        if (-not $SkipDPCheck) { $o.Ping = [bool]$t.Ping; $o.SMB445 = [bool]$t.SMB445; $o.HTTP_HTTPS = [bool]$t.HTTP_HTTPS }
        $o.GroupeLimites = if ($null -eq $g.Gid) { 'Aucun' } elseif ($bgs.ContainsKey($g.Gid)) { $bgs[$g.Gid].Name } else { "Groupe $($g.Gid)" }
        $o.NbLimites     = $g.Limites.Count
        $o.PlagesIP      = & $fmtL ($g.Limites | Where-Object { [int]$_.BoundaryType -eq 3 } | ForEach-Object { & $fmtB $_ })
        $o.SitesAD       = & $fmtL ($g.Limites | Where-Object { [int]$_.BoundaryType -eq 1 } | ForEach-Object { & $fmtB $_ })
        if ($hasOther) { $o.AutresLimites = & $fmtL ($g.Limites | Where-Object { [int]$_.BoundaryType -notin 1, 3 } | ForEach-Object { & $fmtB $_ -WithType }) }
        [pscustomobject]$o
    }
    $red = @{ GroupeLimites = { $_.GroupeLimites -eq 'Aucun' }; NbLimites = { $_.NbLimites -eq 0 } }
    if (-not $SkipDPCheck) {
        $red.DP         = { -not $_.HTTP_HTTPS -or -not $_.SMB445 }
        $red.Ping       = { -not $_.Ping }
        $red.SMB445     = { -not $_.SMB445 }
        $red.HTTP_HTTPS = { -not $_.HTTP_HTTPS }
    }
    Add-Section 'Points de distribution : joignabilité, groupes de distribution et groupes de limites' ($rows | Sort-Object HTTP_HTTPS, SMB445, DP, GroupeLimites) -Red $red `
        -Note ("Une ligne par DP et par groupe de limites où il est référencé (Administration > Configuration de la hiérarchie > Groupes de limites > Références). " +
               $(if (-not $SkipDPCheck) { "DP en rouge si SMB 445 ou HTTP/HTTPS ne répond pas ; le ping peut être filtré par un pare-feu sans que le DP soit en panne. " } else { 'Joignabilité non testée (-SkipDPCheck). ' }) +
               "GroupesDistribution : groupes de points de distribution dont le DP est membre$(if ($script:DpGroupsErr) { " (lecture impossible : $($script:DpGroupsErr))" }). " +
               "PlagesIP et SitesAD : limites du groupe par type (nom affiché entre parenthèses), 20 premières au maximum" + $(if ($hasOther) { ' ; AutresLimites : sous-réseaux, préfixes IPv6 et VPN' } else { '' }) + ". " +
               "GroupeLimites en rouge : DP dans aucun groupe ; NbLimites en rouge : groupe sans limite (aucun client ne l'utilise en premier choix). " +
               "OS, mise à jour cumulative, disques et redémarrage des DP : onglet Infra, tableau des rôles par serveur.")
    foreach ($r in ($rows | Where-Object GroupeLimites -eq 'Aucun')) { Add-Finding ALERTE 'Limites' "$($r.DP) : DP associé à aucun groupe de limites" }
    foreach ($r in ($rows | Where-Object { $_.GroupeLimites -ne 'Aucun' -and $_.NbLimites -eq 0 })) { Add-Finding ALERTE 'Limites' "$($r.DP) : groupe de limites '$($r.GroupeLimites)' sans limite" }
    $inGrp = @{}; foreach ($m in $mem) { $inGrp[[int]$m.BoundaryID] = $true }
    $orphan = @($bnd.Keys | Where-Object { -not $inGrp[$_] }).Count
    if ($orphan) { Add-Finding INFO 'Limites' "$orphan limites ne sont dans aucun groupe de limites" }
}

# Clients rattachés à chaque groupe de limites : estimation d'après les sous-réseaux, adresses IPv4, préfixes IPv6 et site AD
# des clients connus de SCCM (découverte, pulsation d'inventaire), comparés aux limites de chaque groupe
Invoke-Check 'Groupes de limites' -Tab 'Distribution' {
    $bgs = @{}; foreach ($g in (Get-CimInstance -CimSession $ProvSession -Namespace $Ns -ClassName SMS_BoundaryGroup)) { $bgs[[int]$g.GroupID] = $g }
    $bnd = @{}; foreach ($b in (Get-CimInstance -CimSession $ProvSession -Namespace $Ns -ClassName SMS_Boundary)) { $bnd[[int]$b.BoundaryID] = $b }
    $mem = @(Get-CimInstance -CimSession $ProvSession -Namespace $Ns -ClassName SMS_BoundaryGroupMembers)
    $ssy = @(Get-CimInstance -CimSession $ProvSession -Namespace $Ns -ClassName SMS_BoundaryGroupSiteSystems)

    # Adresse IPv4 en nombre (null si invalide)
    $ipNum = { param([string]$Ip)
        $p = $Ip.Trim().Split('.')
        if ($p.Count -ne 4) { return $null }
        $n = [int64]0
        foreach ($x in $p) { $v = 0; if (-not [int]::TryParse($x, [ref]$v) -or $v -lt 0 -or $v -gt 255) { return $null }; $n = $n * 256 + $v }
        $n }
    # Index des limites : sous-réseau, site AD et préfixe IPv6 par valeur ; plages IP par tranche /16
    $bySub = @{}; $bySite = @{}; $byV6 = @{}; $ranges = @{}; $vpn = 0; $nbLim = @{}
    $addIdx = { param($Idx, [string]$Key, [int]$Gid) $k = $Key.Trim().ToLower(); if (-not $Idx.ContainsKey($k)) { $Idx[$k] = New-Object System.Collections.Generic.HashSet[int] }; [void]$Idx[$k].Add($Gid) }
    foreach ($m in $mem) {
        $b = $bnd[[int]$m.BoundaryID]
        if (-not $b) { continue }
        $gid = [int]$m.GroupID; $v = ([string]$b.Value).Trim()
        $nbLim[$gid] = [int]$nbLim[$gid] + 1
        switch ([int]$b.BoundaryType) {
            0 { & $addIdx $bySub $v $gid }
            1 { & $addIdx $bySite $v $gid }
            2 { & $addIdx $byV6 $v $gid }
            3 {
                $a = $v.Split('-')
                if ($a.Count -ne 2) { break }
                $lo = & $ipNum $a[0]; $hi = & $ipNum $a[1]
                if ($null -eq $lo -or $null -eq $hi -or $hi -lt $lo) { break }
                $r = [pscustomobject]@{ Lo = $lo; Hi = $hi; G = $gid }
                for ($h = $lo -shr 16; $h -le ($hi -shr 16); $h++) {
                    if (-not $ranges.ContainsKey([int]$h)) { $ranges[[int]$h] = New-Object System.Collections.Generic.List[object] }
                    $ranges[[int]$h].Add($r)
                }
            }
            4 { $vpn++ }
        }
    }

    # Clients actifs et leurs informations réseau
    $act = 'JOIN v_R_System s ON s.ResourceID = x.ResourceID AND s.Client0 = 1 AND ISNULL(s.Obsolete0,0) = 0 AND ISNULL(s.Decommissioned0,0) = 0'
    $cli = @(Invoke-Sql "SELECT s.ResourceID, s.Netbios_Name0 AS Nom, s.AD_Site_Name0 AS SiteAD, CASE WHEN s.Operating_System_Name_and0 LIKE '%Server%' THEN 1 ELSE 0 END AS Srv FROM v_R_System s WHERE s.Client0 = 1 AND ISNULL(s.Obsolete0,0) = 0 AND ISNULL(s.Decommissioned0,0) = 0")
    $sub = @(Invoke-Sql "SELECT x.ResourceID, x.IP_Subnets0 AS V FROM v_RA_System_IPSubnets x $act")
    $ips = @(Invoke-Sql "SELECT x.ResourceID, x.IP_Addresses0 AS V FROM v_RA_System_IPAddresses x $act WHERE x.IP_Addresses0 LIKE '%.%.%.%' AND x.IP_Addresses0 NOT LIKE '%:%'")
    $v6  = @(if ($byV6.Count) { try { Invoke-Sql "SELECT x.ResourceID, x.IPv6_Prefixes0 AS V FROM v_RA_System_IPv6Prefixes x $act" } catch { } })

    # Rattachement : un client peut appartenir à plusieurs groupes
    $cg = @{}
    $link = { param([int]$Rid, $Gids) if (-not $cg.ContainsKey($Rid)) { $cg[$Rid] = New-Object System.Collections.Generic.HashSet[int] }; foreach ($g in $Gids) { [void]$cg[$Rid].Add([int]$g) } }
    $subOf = @{}
    foreach ($r in $sub) {
        $rid = [int]$r.ResourceID; $k = ([string]$r.V).Trim().ToLower()
        if (-not $subOf.ContainsKey($rid)) { $subOf[$rid] = New-Object System.Collections.Generic.List[string] }
        $subOf[$rid].Add(([string]$r.V).Trim())
        if ($bySub.ContainsKey($k)) { & $link $rid $bySub[$k] }
    }
    foreach ($c in $cli) { if ($c.SiteAD) { $k = ([string]$c.SiteAD).Trim().ToLower(); if ($bySite.ContainsKey($k)) { & $link ([int]$c.ResourceID) $bySite[$k] } } }
    foreach ($r in $ips) {
        $n = & $ipNum ([string]$r.V)
        if ($null -eq $n -or -not $ranges.ContainsKey([int]($n -shr 16))) { continue }
        foreach ($x in $ranges[[int]($n -shr 16)]) { if ($n -ge $x.Lo -and $n -le $x.Hi) { & $link ([int]$r.ResourceID) @($x.G) } }
    }
    foreach ($r in $v6) { $k = ([string]$r.V).Trim().ToLower(); if ($byV6.ContainsKey($k)) { & $link ([int]$r.ResourceID) $byV6[$k] } }

    # Clients et serveurs par groupe
    $srvOf = @{}; foreach ($c in $cli) { $srvOf[[int]$c.ResourceID] = [bool]$c.Srv }
    $nCli = @{}; $nSrv = @{}
    foreach ($rid in $cg.Keys) { foreach ($g in $cg[$rid]) { $nCli[$g] = [int]$nCli[$g] + 1; if ($srvOf[$rid]) { $nSrv[$g] = [int]$nSrv[$g] + 1 } } }
    $sysOf = @{}
    foreach ($x in $ssy) {
        $g = [int]$x.GroupID
        if (-not $sysOf.ContainsKey($g)) { $sysOf[$g] = New-Object System.Collections.Generic.List[string] }
        $n = (Get-NalServer $x.ServerNALPath).Split('.')[0].ToUpper()
        if (-not $sysOf[$g].Contains($n)) { $sysOf[$g].Add($n) }
    }
    $tot = $cli.Count
    $rows = foreach ($g in $bgs.Keys) {
        $sys = @($sysOf[$g] | Sort-Object)
        [pscustomobject]@{
            GroupeLimites   = [string]$bgs[$g].Name
            Limites         = [int]$nbLim[$g]
            Clients         = [int]$nCli[$g]
            Clients_Pct     = if ($tot) { [math]::Round([int]$nCli[$g] / $tot * 100, 1) } else { $null }
            DontServeurs    = [int]$nSrv[$g]
            ServeursDeSite  = if ($sys.Count) { (($sys | Select-Object -First 8) -join ', ') + $(if ($sys.Count -gt 8) { " ... (+$($sys.Count - 8))" }) } else { 'Aucun' }
            AttributionSite = if ($bgs[$g].DefaultSiteCode) { [string]$bgs[$g].DefaultSiteCode } else { 'Non' }
        }
    }
    $out  = @($cli | Where-Object { -not $cg.ContainsKey([int]$_.ResourceID) })
    $rows = @($rows) + [pscustomobject]@{ GroupeLimites = 'Aucun groupe de limites'; Limites = $null; Clients = $out.Count
                                           Clients_Pct = if ($tot) { [math]::Round($out.Count / $tot * 100, 1) } else { $null }
                                           DontServeurs = @($out | Where-Object Srv).Count; ServeursDeSite = $null; AttributionSite = $null }
    Add-Section 'Groupes de limites : clients rattachés' ($rows | Sort-Object @{ e = { $_.GroupeLimites -eq 'Aucun groupe de limites' } }, @{ e = 'Clients'; Descending = $true }, GroupeLimites) -Red @{
        ServeursDeSite = { $_.ServeursDeSite -eq 'Aucun' -and $_.Clients -gt 0 }
        Clients        = { $_.GroupeLimites -eq 'Aucun groupe de limites' -and $_.Clients -gt 0 }
        Clients_Pct    = { $_.GroupeLimites -eq 'Aucun groupe de limites' -and $_.Clients -gt 0 } } `
        -Bold { $_.GroupeLimites -eq 'Aucun groupe de limites' } `
        -Note ("Estimation pour les $tot clients actifs : sous-réseaux, adresses IPv4, préfixes IPv6 et site AD connus de SCCM (découverte et pulsation d'inventaire), comparés aux limites de chaque groupe. " +
               "Un client peut appartenir à plusieurs groupes. Un portable peut être ailleurs au moment où il contacte le site : la colonne « Groupe(s) de limites » de la console (nœud Appareils) donne sa dernière position réelle. " +
               "ServeursDeSite : DP, SUP, MP... référencés par le groupe, rouge si le groupe a des clients mais aucun serveur. AttributionSite : code du site attribué automatiquement aux nouveaux clients, ou Non." +
               $(if ($vpn) { " $vpn limite(s) VPN non évaluée(s) : le rattachement VPN n'est connu que du client." } else { '' }))
    if ($out.Count) {
        Add-Finding ALERTE 'Limites' ("$($out.Count) clients actifs ($([math]::Round($out.Count / [math]::Max($tot, 1) * 100, 1)) %) ne sont dans aucun groupe de limites d'après leur réseau : " +
                                     "ils se rabattent sur le groupe de limites par défaut du site au lieu des serveurs de leur réseau. Ajouter leurs sous-réseaux ou plages IP à un groupe de limites.")
        $outRows = $out | Group-Object { ((@($subOf[[int]$_.ResourceID]) | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' } | Sort-Object -Unique) -join ', ') + '|' + [string]$_.SiteAD } | ForEach-Object {
            $p = $_.Name.Split('|')
            [pscustomobject]@{
                SousReseaux = if ($p[0]) { $p[0] } else { '(inconnu)' }
                SiteAD      = if ($p[1]) { $p[1] } else { '(inconnu)' }
                Clients     = $_.Count
                Exemples    = (($_.Group | Sort-Object Nom | Select-Object -First 5 | ForEach-Object Nom) -join ', ') + $(if ($_.Count -gt 5) { ', ...' })
            }
        } | Sort-Object Clients -Descending | Select-Object -First $Top
        Add-Section 'Groupes de limites : clients hors de tout groupe, par réseau' $outRows `
            -Note "Regroupés par sous-réseaux IPv4 et site AD connus ($Top premières lignes). Créer une limite (sous-réseau, plage IP ou site AD) correspondant à ces réseaux dans le groupe de limites des serveurs les plus proches."
    }
    foreach ($r in ($rows | Where-Object { $_.ServeursDeSite -eq 'Aucun' -and $_.Clients -gt 0 })) {
        Add-Finding ALERTE 'Limites' "Groupe de limites '$($r.GroupeLimites)' : $($r.Clients) clients mais aucun serveur de site référencé (contenu et mises à jour obtenus uniquement par repli)"
    }
    $empty = @($rows | Where-Object { $_.Limites -gt 0 -and $_.Clients -eq 0 }).Count
    if ($empty) { Add-Finding INFO 'Limites' "$empty groupe(s) de limites avec des limites mais aucun client rattaché (limites obsolètes ou réseau sans client SCCM)" }
}

Invoke-Check 'Distribution des contenus' -Tab 'Distribution' {
    # États de v_PackageStatusDistPointsSumm (SMS_PackageStatusDistPointsSummarizer)
    $stateName = @{ 0 = 'Installé'; 1 = 'Installation en attente'; 2 = 'Installation, nouvelle tentative'; 3 = 'Échec installation'
                    4 = 'Suppression en attente'; 5 = 'Suppression, nouvelle tentative'; 6 = 'Échec suppression'
                    7 = 'Mise à jour du contenu'; 8 = 'Contrôle du contenu' }
    $stateDesc = @{ 0 = 'Contenu présent et à jour sur le DP'
                    1 = 'Envoi au DP demandé, pas encore commencé ou en cours'
                    2 = 'Envoi au DP en échec, nouvelle tentative programmée'
                    3 = 'Envoi au DP abandonné après les tentatives autorisées'
                    4 = 'Retrait du DP demandé, pas encore effectué'
                    5 = 'Retrait du DP en échec, nouvelle tentative programmée'
                    6 = 'Retrait du DP abandonné après les tentatives autorisées'
                    7 = 'Nouvelle version du contenu en cours d''envoi au DP'
                    8 = 'Validation du contenu en cours sur le DP' }
    $utc   = Test-SqlUtc 'v_PackageStatusDistPointsSumm' 'SummaryDate'
    $total = (Invoke-Sql 'SELECT COUNT(*) AS N FROM v_PackageStatusDistPointsSumm').N
    $dist  = Invoke-Sql @"
SELECT ds.PackageID, p.Name AS Contenu, ds.ServerNALPath, ds.State, ds.SummaryDate
FROM v_PackageStatusDistPointsSumm ds
LEFT JOIN v_Package p ON p.PackageID = ds.PackageID
WHERE ds.State <> 0
"@ -Utc @(if ($utc) { 'SummaryDate' }) |
        Select-Object PackageID, Contenu, @{n = 'DP'; e = { Get-NalServer $_.ServerNALPath } }, State,
            @{n = 'Etat'; e = { $st = [int]$_.State; if ($stateName.ContainsKey($st)) { $stateName[$st] } else { "État $st" } } }, SummaryDate

    $failed = @($dist | Where-Object { $_.State -in 3, 6 })
    $stuck  = @($dist | Where-Object { ($_.State -in 1, 2, 4, 5, 7, 8) -and ($_.SummaryDate -lt (Get-Date).AddDays(-2)) })
    Add-Section 'Distribution : synthèse' ([pscustomobject]@{
            ContenusDP_Total = $total
            Installes        = $total - @($dist).Count
            EnCours          = @($dist | Where-Object { $_.State -in 1, 2, 7, 8 }).Count
            Suppressions     = @($dist | Where-Object { $_.State -in 4, 5 }).Count
            Echecs           = $failed.Count
            BloquesPlusDe48h = $stuck.Count }) `
        -Red @{ Echecs = { $_.Echecs -gt 0 }; BloquesPlusDe48h = { $_.BloquesPlusDe48h -gt 0 } } `
        -Note ("Une ligne = un contenu affecté à un DP. Un contenu jamais affecté à un DP n'apparaît pas : ce tableau ne mesure pas le « non distribué ».`n" +
               "Installes : contenu présent et à jour. EnCours : envoi, nouvelle tentative, mise à jour ou validation en cours. Suppressions : retrait du DP demandé. " +
               "Echecs : envoi ou retrait abandonné. BloquesPlusDe48h : en cours ou en suppression sans changement depuis 48 h.")
    Add-Section 'Distribution : répartition des états hors « Installé »' ($dist | Group-Object State | Sort-Object { [int]$_.Name } | ForEach-Object {
            $st = [int]$_.Name
            [pscustomobject]@{ Etat = $(if ($stateName.ContainsKey($st)) { $stateName[$st] } else { "État $st" }); Signification = $stateDesc[$st]; Nb = $_.Count } }) `
        -Red @{ Etat = { $_.Etat -like 'Échec*' }; Nb = { $_.Etat -like 'Échec*' } }
    Add-Section 'Distribution : contenus en échec (100 premiers)' ($failed | Sort-Object Contenu, DP | Select-Object -First 100 PackageID, Contenu, DP, Etat, SummaryDate) `
        -Red @{ Etat = { $true } }
    Add-Section 'Distribution : en cours depuis plus de 48 h (100 premiers)' ($stuck | Sort-Object SummaryDate | Select-Object -First 100 PackageID, Contenu, DP, Etat, SummaryDate) `
        -Red @{ SummaryDate = { $true } }

    if ($failed.Count) { Add-Finding ALERTE 'Distribution' "$($failed.Count) couples contenu/DP en échec sur $total" }
    if ($stuck.Count)  { Add-Finding ALERTE 'Distribution' "$($stuck.Count) couples contenu/DP en cours depuis plus de 48 h" }
    if (-not $failed.Count -and -not $stuck.Count) { Add-Finding OK 'Distribution' "Aucun échec sur $total couples contenu/DP" }
}
#endregion

#region 3. Points de gestion
Invoke-Check 'Points de gestion' -Tab 'Distribution' {
    $res = foreach ($mp in $MPs) {
        $ok = $false; $detail = ''
        foreach ($proto in 'http', 'https') {
            try {
                $r = Invoke-WebRequest "${proto}://$mp/sms_mp/.sms_aut?mplist" -UseBasicParsing -TimeoutSec 15
                if ($r.StatusCode -eq 200 -and $r.Content -match '<MPList') { $ok = $true; $detail = "$proto 200"; break }
            } catch { $detail = $_.Exception.Message }
        }
        # Schéma de compression xpress (suscomp.dll) orphelin après retrait de WSUS : HTTP 500 sur le MP
        $cfg = "\\$mp\C$\Windows\System32\inetsrv\config\applicationHost.config"
        $cs  = Get-PathState $cfg
        $xpress = if ($cs -ne 'OK') { "n/d ($cs)" } else { try { [bool](Select-String -LiteralPath $cfg -Pattern 'name="xpress"' -SimpleMatch -Quiet -ErrorAction Stop) } catch { 'n/d (lecture impossible)' } }
        [pscustomobject]@{ MP = $mp; MPList = $ok; Detail = $detail; Xpress = $xpress; EstSUP = ($mp -in $SUPs) }
    }
    Add-Section 'Points de gestion' $res -Red @{ MP = { -not $_.MPList }; MPList = { -not $_.MPList }; Xpress = { $_.Xpress -eq $true -and -not $_.EstSUP } } `
        -Note 'Xpress en rouge : schéma de compression WSUS présent dans IIS alors que le serveur n''est pas SUP (risque de HTTP 500 sur le MP). n/d : configuration IIS non lisible (partage C$ du MP).'
    foreach ($r in $res) {
        if (-not $r.MPList) { Add-Finding CRITIQUE 'MP' "$($r.MP) : mplist KO ($($r.Detail))" }
        if ($r.Xpress -eq $true -and -not $r.EstSUP) { Add-Finding ALERTE 'MP' "$($r.MP) : schéma de compression xpress présent sans rôle SUP (risque HTTP 500)" }
    }
}
#endregion

#region 3b. Sources des contenus
Invoke-Check 'Sources des contenus' -Tab 'Sources' {
    if ($SkipSources) { Add-Finding INFO 'Sources' 'Contrôle des partages de sources désactivé (-SkipSources)'; return }
    $TabNotice['Sources'] = @('Avant toute suppression',
        ("Les répertoires listés ici ne sont plus référencés par aucun objet SCCM, mais ils peuvent encore servir ailleurs : script, GPO, autre outil de déploiement, " +
         "archive, ancienne version à restaurer. Ne supprimez rien si vous n'êtes pas totalement sûr. En cas de doute, renommez ou déplacez d'abord le répertoire " +
         "dans un dossier d'archive pendant quelques semaines, puis supprimez-le si personne ne l'a réclamé. Le script, lui, ne supprime rien."))

    # Chemin normalisé : barres obliques inverses, sans doublon ni barre finale
    $norm = { param($p)
        $p = ([string]$p).Trim() -replace '/', '\'
        $unc = $p.StartsWith('\\')
        $p = $p.TrimStart('\') -replace '\\{2,}', '\'
        $(if ($unc) { '\\' } else { '' }) + $p.TrimEnd('\')
    }
    # Retiree : $true application retirée, $false active, $null inconnu (compté comme utilisé)
    $refs = New-Object System.Collections.Generic.List[object]
    # Type : Application, Package (package classique, type 0), Pilote, PackagePilotes (type 3) ou Autre ; sert à déduire les partages de sources si -SourceRoots est vide
    $addRef = { param($path, $obj, $ret, $kind = 'Autre') if ($path) { $refs.Add([pscustomobject]@{ Chemin = (& $norm $path); Objet = $obj; Retiree = $ret; Type = $kind }) } }
    $diag = New-Object System.Collections.Generic.List[string]

    # 1. Packages (tous types : packages, pilotes, images, images de démarrage, mises à niveau, mises à jour) et pilotes
    $n = 0
    foreach ($p in (Invoke-Sql "SELECT PackageID, Name, PkgSourcePath, PackageType FROM v_Package WHERE ISNULL(PkgSourcePath, '') <> ''")) {
        & $addRef $p.PkgSourcePath "$($p.Name) ($($p.PackageID))" $false $(switch ([int]$p.PackageType) { 0 { 'Package' } 3 { 'PackagePilotes' } default { 'Autre' } }); $n++
    }
    $diag.Add("packages : $n")
    try {
        $n = 0
        foreach ($d in (Get-CimInstance -CimSession $ProvSession -Namespace $Ns -ClassName SMS_Driver -Property LocalizedDisplayName, ContentSourcePath)) { & $addRef $d.ContentSourcePath "Pilote $($d.LocalizedDisplayName)" $false 'Pilote'; $n++ }
        $diag.Add("pilotes : $n")
    } catch { $diag.Add("pilotes : échec ($($_.Exception.Message))") }

    # 2. Contenus des types de déploiement (installation et désinstallation) : définition complète de chaque application
    #    lue par le fournisseur SMS (même source que la console). Les vues SQL ne donnent pas les emplacements de façon fiable.
    $rxLoc   = '<Location>([^<]+)</Location>'
    $appLocs = 0; $badApps = New-Object System.Collections.Generic.List[object]
    try {
        $apps = @(Get-CimInstance -CimSession $ProvSession -Namespace $Ns -ClassName SMS_Application -Filter 'IsLatest = 1')
        $dcom = $null; $viaDcom = 0
        foreach ($a in $apps) {
            try {
                $xml = $null
                try { $xml = [string](Get-CimInstance -CimSession $ProvSession -InputObject $a -ErrorAction Stop).SDMPackageXML }
                catch {
                    # Cas du repli WinRM (réponse trop grande, MaxEnvelopeSize 500 Ko) ou autre échec : nouvelle lecture par une session DCOM dédiée
                    if (-not $dcom) { $dcom = New-CimSession -ComputerName $prov.Machine -SessionOption (New-CimSessionOption -Protocol Dcom) -OperationTimeoutSec 60 -ErrorAction Stop }
                    $a2  = Get-CimInstance -CimSession $dcom -Namespace $Ns -ClassName SMS_Application -Filter "CI_ID = $([int]$a.CI_ID)" -ErrorAction Stop
                    $xml = [string](Get-CimInstance -CimSession $dcom -InputObject $a2 -ErrorAction Stop).SDMPackageXML
                    $viaDcom++
                }
                if (-not $xml) { throw 'définition vide' }
                foreach ($m in [regex]::Matches($xml, $rxLoc)) { & $addRef ([System.Net.WebUtility]::HtmlDecode($m.Groups[1].Value)) $a.LocalizedDisplayName ([bool]$a.IsExpired) 'Application'; $appLocs++ }
            } catch {
                $badApps.Add([pscustomobject]@{ Application = $a.LocalizedDisplayName; Version = $a.SoftwareVersion; CI_ID = $a.CI_ID; Retiree = [bool]$a.IsExpired; Erreur = $_.Exception.Message })
            }
        }
        if ($dcom) { Remove-CimSession $dcom }
        $diag.Add("applications : $appLocs emplacements ($($apps.Count) applications$(if ($viaDcom) { ", dont $viaDcom relues par DCOM" })$(if ($badApps.Count) { ", $($badApps.Count) illisibles" }))")
    } catch { Add-Finding ALERTE 'Sources' "Applications illisibles par le fournisseur SMS ($($_.Exception.Message)) : contrôle des répertoires inutilisés annulé par sécurité"; return }
    if (-not $appLocs) {
        Add-Finding ALERTE 'Sources' "Aucun emplacement de contenu d'application lu ($($diag -join ' | ')) : contrôle des répertoires inutilisés annulé par sécurité"
        return
    }
    if ($badApps.Count) {
        Add-Section 'Sources : applications illisibles par le fournisseur SMS' $badApps -Red @{ Erreur = { $true } } `
            -Note ("Emplacement du contenu inconnu pour ces applications : le vérifier dans la console (Applications > Types de déploiement > Contenu). " +
                   "Un répertoire non utilisé dont le nom ressemble à l'une d'elles est classé « À vérifier » dans les tableaux suivants.")
        Add-Finding ALERTE 'Sources' "$($badApps.Count) applications illisibles par le fournisseur SMS ($(($badApps.Application | Select-Object -First 5) -join ', ')) : répertoires inutilisés à confirmer avant tout ménage"
    }
    # Partages à contrôler : paramètre -SourceRoots, sinon racines communes des sources des applications, puis des packages
    $roots = @($SourceRoots | Where-Object { $_ })
    $rootsAuto = -not $roots.Count
    if ($rootsAuto) {
        # Racines déduites séparément pour chaque type d'objet, dans l'ordre d'affichage : applications, packages, packages de pilotes, pilotes
        $seenR = @{}
        $roots = @(foreach ($k in 'Application', 'Package', 'PackagePilotes', 'Pilote') {
            foreach ($r in @(Find-SourceRoots @($refs | Where-Object Type -eq $k | ForEach-Object Chemin) -Exclude $SourceExclude)) {
                if ($r -and -not $seenR.ContainsKey($r.ToLower())) { $seenR[$r.ToLower()] = $true; $r }
            }
        })
        if (-not $roots.Count) { Add-Finding INFO 'Sources' 'Aucun partage de sources commun déduit des applications, packages et pilotes (chemins non UNC ou trop dispersés) : préciser -SourceRoots'; return }
        Add-Finding INFO 'Sources' "Partages de sources déduits des applications, packages, packages de pilotes et pilotes : $($roots -join ', ')"
    }

    # Rapprochement par le nom : mots d'au moins 3 caractères communs au répertoire et à une application illisible
    $stop = 'microsoft', 'windows', 'update', 'client', 'version', 'setup', 'application', 'applications', 'install', 'installer', 'package', 'packages',
            'silent', 'french', 'english', '64bit', '32bit', 'x64', 'x86', 'old', 'new', 'pro', 'msi', 'exe', 'app', 'the', 'for', 'and', 'fr-fr', 'en-us'
    $tok  = { param($s) @(([string]$s).ToLower() -split '[^a-z0-9]+' | Where-Object { $_.Length -ge 3 -and $_ -notin $stop }) }
    $badTok  = @($badApps | ForEach-Object { [pscustomobject]@{ Application = $_.Application; Mots = @(& $tok $_.Application) } })
    $suspect = { param($dirName) $t = & $tok $dirName; @($badTok | Where-Object { $_.Mots | Where-Object { $t -contains $_ } } | ForEach-Object Application | Sort-Object -Unique) }

    $size  = { param($b) if ($b -ge 1GB) { '{0:N1} Go' -f ($b / 1GB) } else { '{0:N0} Mo' -f ($b / 1MB) } }
    # Répertoire utilisé par au moins un objet, y compris une application retirée : non affiché
    $state = { param($list) if (-not $list) { 'Non utilisé' } else { $null } }
    $mkRow = { param($dir, $label, $level, $statut)
        $files = @(Get-ChildItem -LiteralPath $dir.FullName -Recurse -File -Force -ErrorAction SilentlyContinue)
        $last  = $files | Sort-Object LastWriteTime -Descending | Select-Object -First 1
        [pscustomobject]@{ Repertoire = $label; Niveau = $level; Statut = $statut; Octets = [double]($files | Measure-Object Length -Sum).Sum
                           Fichiers = $files.Count; DerniereModification = if ($last) { $last.LastWriteTime } else { $dir.LastWriteTime } }
    }
    $add = { param($h, $k, $r) if (-not $h.ContainsKey($k)) { $h[$k] = New-Object System.Collections.Generic.List[object] }; $h[$k].Add($r) }

    foreach ($rootIn in $roots) {
        $root = & $norm $rootIn
        try { $dirs = @(Get-ChildItem -LiteralPath $root -Directory -Force -ErrorAction Stop) }
        catch { Add-Finding ALERTE 'Sources' "$root inaccessible : $($_.Exception.Message)"; continue }

        # Toutes les écritures possibles de la racine : nom court / FQDN du serveur, chemin local, autres partages du serveur (ex. D$, Applications$)
        $aliases = New-Object System.Collections.Generic.List[string]
        $aliases.Add($root)
        if ($root -match '^\\\\([^\\]+)\\([^\\]+)(\\.*)?$') {
            $srv = $Matches[1]; $shr = $Matches[2]; $rest = [string]$Matches[3]
            $short = $srv.Split('.')[0]
            $hosts = @($short) + @($(if ($short -eq $SiteServer.Split('.')[0]) { $SiteServer } elseif ($srv -ne $short) { $srv })) | Where-Object { $_ } | Sort-Object -Unique
            foreach ($h in $hosts) { $aliases.Add("\\$h\$shr$rest") }
            try {
                $cs = if ($short -eq $SiteServer.Split('.')[0]) { $SiteSession } else { New-RemoteSession $srv }
                $shares = @(Get-CimInstance -CimSession $cs -ClassName Win32_Share | Where-Object { $_.Path -match '^[A-Za-z]:\\' })
                $base = ($shares | Where-Object Name -eq $shr | Select-Object -First 1).Path
                if ($base) {
                    $local = & $norm ($base.TrimEnd('\') + $rest)
                    $aliases.Add($local)
                    foreach ($s in $shares) {
                        $sp = $s.Path.TrimEnd('\')
                        if ($local -eq $sp -or $local.StartsWith("$sp\", [StringComparison]::OrdinalIgnoreCase)) {
                            foreach ($h in $hosts) { $aliases.Add((& $norm "\\$h\$($s.Name)$($local.Substring($sp.Length))")) }
                        }
                    }
                }
            } catch { $diag.Add("partages de $srv illisibles") }
        }
        $aliases = @($aliases | Sort-Object -Unique)

        # Références par répertoire de niveau 1 et 2 ; chemins hors alias : comparaison sur le nom du dossier racine (prudent)
        $rxLeaf = '(?i)\\' + [regex]::Escape((Split-Path $root -Leaf)) + '\\([^\\]+)(?:\\([^\\]+))?'
        $u1 = @{}; $u2 = @{}; $whole = @{}; $hits = 0; $rootUsed = $null
        foreach ($r in $refs) {
            $segs = $null
            foreach ($a in $aliases) {
                if ($r.Chemin -eq $a) { $rootUsed = $r; break }
                if ($r.Chemin.StartsWith("$a\", [StringComparison]::OrdinalIgnoreCase)) { $segs = $r.Chemin.Substring($a.Length + 1).Split('\'); break }
            }
            $pairs = New-Object System.Collections.Generic.List[object]
            if ($segs) { $pairs.Add([pscustomobject]@{ L1 = $segs[0]; L2 = $(if ($segs.Count -gt 1) { $segs[1] } else { $null }) }) }
            elseif (-not [object]::ReferenceEquals($rootUsed, $r)) {
                foreach ($m in [regex]::Matches($r.Chemin, $rxLeaf)) { $pairs.Add([pscustomobject]@{ L1 = $m.Groups[1].Value; L2 = $(if ($m.Groups[2].Success) { $m.Groups[2].Value } else { $null }) }) }
            }
            foreach ($pr in $pairs) {
                $k1 = $pr.L1.Trim(); $hits++
                & $add $u1 $k1 $r
                if ($pr.L2) { & $add $u2 "$k1\$($pr.L2.Trim())" $r } else { & $add $whole $k1 $r }
            }
        }
        if ($rootUsed) { Add-Finding INFO 'Sources' "$root : la racine elle-même est la source de $($rootUsed.Objet), contrôle non applicable"; continue }
        if (-not $hits) { Add-Finding ALERTE 'Sources' "$root : aucun chemin source ne pointe vers ce partage (chemins reconnus : $($aliases -join ', ')), contrôle annulé par sécurité"; continue }

        $rows = foreach ($d in $dirs) {
            $st = & $state $u1[$d.Name]
            if ($st -eq 'Non utilisé' -and ($sus = & $suspect $d.Name)) { $st = "À vérifier : peut-être utilisé par l'application illisible $($sus -join ', ')" }
            if ($st) { & $mkRow $d $d.Name 1 $st; continue }
            # Répertoire utilisé : si aucun contenu actif ne pointe sur le répertoire lui-même, contrôle de ses sous-répertoires (niveau 2)
            if ($whole[$d.Name]) { continue }
            foreach ($s in @(Get-ChildItem -LiteralPath $d.FullName -Directory -Force -ErrorAction SilentlyContinue)) {
                $st2 = & $state $u2["$($d.Name)\$($s.Name)"]
                if ($st2 -eq 'Non utilisé' -and ($sus = & $suspect $s.Name)) { $st2 = "À vérifier : peut-être utilisé par l'application illisible $($sus -join ', ')" }
                if ($st2) { & $mkRow $s "$($d.Name)\$($s.Name)" 2 $st2 }
            }
        }
        $rows  = @($rows | Sort-Object Octets -Descending)
        $bytes = [double]($rows | Measure-Object Octets -Sum).Sum
        $total = if ($rows.Count) { [pscustomobject]@{ Repertoire = 'Total'; Niveau = $null; Statut = "$(@($rows | Where-Object Niveau -eq 1).Count) répertoires de niveau 1 sur $($dirs.Count), $(@($rows | Where-Object Niveau -eq 2).Count) de niveau 2"
                                                       Octets = $bytes; Fichiers = [int]($rows | Measure-Object Fichiers -Sum).Sum; DerniereModification = $null } }
        Add-Section "Sources inutilisées : $root" (@($rows) + @($total) | Select-Object Repertoire, Niveau, Statut, @{n = 'Taille'; e = { & $size $_.Octets } }, Fichiers, DerniereModification) -Bold { $_.Repertoire -eq 'Total' } `
            -Note ("Niveau 1 : répertoire dont aucun sous-dossier, à quelque profondeur que ce soit, n'est la source d'un objet SCCM (type de déploiement de la dernière révision des applications, package, " +
                   "package de pilotes, pilote, image OS, image de démarrage, paquet de mise à niveau, package de mises à jour). Niveau 2 : sous-répertoire non utilisé d'un répertoire utilisé, " +
                   "quand aucun contenu ne pointe sur le répertoire de niveau 1 lui-même (exemple : ancienne version d'une application). " +
                   "Les répertoires utilisés uniquement par des applications retirées sont considérés comme utilisés et ne sont pas affichés.`n" +
                   "Racine $(if ($rootsAuto) { 'déduite automatiquement (dossier commun à au moins 90 % des sources des applications, des packages, des pilotes ou des packages de pilotes de ce partage ; partages propres à SCCM comme SMS_' + $SiteCode + ' ignorés)' } else { 'indiquée par -SourceRoots' }). " +
                   "Chemins reconnus pour cette racine : $($aliases -join ' ; '). Autres chemins : comparaison sur le nom du dossier $(Split-Path $root -Leaf), quel que soit le serveur.`n" +
                   "Emplacements lus : $($diag -join ' ; ').`n" +
                   "Avant suppression, vérifier qu'aucun script, GPO ou ancienne révision d'application ne les utilise (archiver plutôt que supprimer). Le script ne supprime rien.")
        if ($rows.Count) { Add-Finding INFO 'Sources' "$root : $($rows.Count) répertoires non utilisés ($(& $size $bytes))" }
        else { Add-Finding OK 'Sources' "$root : tous les répertoires sont utilisés" }
    }
}
#endregion

#region 4. WSUS / SUP
Invoke-Check 'WSUS / SUP' -Tab 'Mises à jour' {
    $sync = @(Get-CimInstance -CimSession $ProvSession -Namespace $Ns -ClassName SMS_SUPSyncStatus)
    # Heures WMI : UTC si elles coïncident avec le dernier message 6702 (messages d'état stockés en UTC), sinon déjà locales
    $syncUtc = $true
    $t6702 = (Invoke-Sql "SELECT MAX(Time) AS T FROM v_StatusMessage WHERE Component = 'SMS_WSUS_SYNC_MANAGER' AND MessageID = 6702").T
    if ($t6702) {
        $gap = ($sync | Where-Object LastSuccessfulSyncTime | ForEach-Object { [math]::Abs(($_.LastSuccessfulSyncTime - $t6702).TotalMinutes) } |
                Measure-Object -Minimum).Minimum
        if ($null -ne $gap -and $gap -ge 30) { $syncUtc = $false }
    }
    $stateTxt = @{ 6702 = 'Succès'; 6703 = 'Échec'; 6704 = 'En cours (WSUS)'; 6705 = 'En cours (base du site)'
                   6706 = 'En cours (WSUS Internet)'; 6707 = 'Contenu WSUS désynchronisé'; 6708 = 'Terminé, licences en attente' }
    $syncByHost = @{}
    foreach ($s in $sync) { $syncByHost[([string]$s.WSUSServerName).Split('.')[0].ToUpper()] = $s }
    $maxCat = ($sync | Measure-Object SyncCatalogVersion -Maximum).Maximum

    # Collecte sur chaque SUP (lecture seule) : état du pool IIS, base SUSDB (registre WSUS), source de synchro (API WSUS locale),
    # emplacement et taille des fichiers de la SUSDB
    $supCollect = {
        param([string]$SusdbPath)
        $o = [ordered]@{ Pool = $null; SqlServerName = $null; SqlDatabase = $null; ContentDir = $null; Wid = $null; SyncMU = $null; Amont = $null; SusdbFiles = @(); SusdbSource = $null; Erreur = @() }
        try { Import-Module WebAdministration -ErrorAction Stop; $o.Pool = [string](Get-WebAppPoolState -Name WsusPool).Value } catch { $o.Pool = 'N/A'; $o.Erreur += "IIS : $($_.Exception.Message)" }
        try {
            $reg = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Update Services\Server\Setup' -ErrorAction Stop
            $o.SqlServerName = $reg.SqlServerName; $o.SqlDatabase = $reg.SqlDatabaseName; $o.ContentDir = $reg.ContentDir
        } catch { $o.Erreur += "Registre WSUS : $($_.Exception.Message)" }
        $w = $null
        try {
            [void][Reflection.Assembly]::LoadWithPartialName('Microsoft.UpdateServices.Administration')
            $w = [Microsoft.UpdateServices.Administration.AdminProxy]::GetUpdateServer()
            $c = $w.GetConfiguration()
            $o.SyncMU  = $c.SyncFromMicrosoftUpdate
            if (-not $c.SyncFromMicrosoftUpdate) { $o.Amont = '{0}:{1}' -f $c.UpstreamWsusServerName, $c.UpstreamWsusServerPortNumber }
            $o.Wid = $w.GetDatabaseConfiguration().IsUsingWindowsInternalDatabase
        } catch { $o.Erreur += "API WSUS : $($_.Exception.Message)" }

        # Fichiers de la SUSDB, dans l'ordre : 1. requête par la connexion de WSUS (WID ou SQL) ; 2. instance WID ;
        # 3. paramètre -SusdbPath ; 4. dossier WID par défaut ; 5. recherche sur les disques fixes (2 niveaux de dossiers)
        $q = 'SELECT type_desc, physical_name, CAST(size AS bigint) * 8192 FROM sys.database_files'
        $dbErr = @()
        $addMdf = { param($mdf)
            $o.SusdbFiles += [pscustomobject]@{ Type = 'ROWS'; Chemin = $mdf; Octets = (Get-Item -LiteralPath $mdf -Force).Length }
            $ldf = Join-Path (Split-Path $mdf) 'SUSDB_log.ldf'
            if (Test-Path -LiteralPath $ldf) { $o.SusdbFiles += [pscustomobject]@{ Type = 'LOG'; Chemin = $ldf; Octets = (Get-Item -LiteralPath $ldf -Force).Length } }
        }
        if ($w) {
            try {
                $db = $w.GetDatabaseConfiguration().CreateConnection()
                $db.Connect()
                $ds = $db.GetDataSet($q, [System.Data.CommandType]::Text)
                foreach ($r in $ds.Tables[0].Rows) { $o.SusdbFiles += [pscustomobject]@{ Type = [string]$r[0]; Chemin = [string]$r[1]; Octets = [int64]$r[2] } }
                try { $db.CloseCommand() } catch { }
                try { $db.Close() } catch { }
                if ($o.SusdbFiles) { $o.SusdbSource = 'WSUS' }
            } catch { $dbErr += "connexion WSUS : $($_.Exception.Message)" }
        }
        $isWid = $o.Wid -or [string]$o.SqlServerName -match '##WID'
        if (-not $o.SusdbFiles -and $isWid) {
            try {
                $cn = New-Object System.Data.SqlClient.SqlConnection 'Server=\\.\pipe\MICROSOFT##WID\tsql\query;Database=SUSDB;Integrated Security=True;Connect Timeout=15'
                $cn.Open()
                $cmd = $cn.CreateCommand(); $cmd.CommandText = $q
                $rd = $cmd.ExecuteReader()
                while ($rd.Read()) { $o.SusdbFiles += [pscustomobject]@{ Type = $rd.GetString(0); Chemin = $rd.GetString(1); Octets = $rd.GetInt64(2) } }
                $cn.Close()
                if ($o.SusdbFiles) { $o.SusdbSource = 'WID' }
            } catch { $dbErr += "WID : $($_.Exception.Message)" }
        }
        if (-not $o.SusdbFiles -and $isWid) {
            $cand = @()
            if ($SusdbPath) { $cand += , @('paramètre', $SusdbPath) }
            $cand += , @('défaut', (Join-Path $env:windir 'WID\Data\SUSDB.mdf'))
            foreach ($cd in $cand) { if (Test-Path -LiteralPath $cd[1]) { & $addMdf $cd[1]; $o.SusdbSource = $cd[0]; break } }
        }
        if (-not $o.SusdbFiles -and $isWid) {
            foreach ($dv in ([System.IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq 'Fixed' -and $_.IsReady })) {
                $r0  = $dv.RootDirectory.FullName
                $hit = Get-ChildItem -Path (Join-Path $r0 '*\SUSDB.mdf'), (Join-Path $r0 '*\*\SUSDB.mdf') -File -Force -ErrorAction SilentlyContinue | Select-Object -First 1
                if ($hit) { & $addMdf $hit.FullName; $o.SusdbSource = 'recherche'; break }
            }
        }
        if (-not $o.SusdbFiles -and $isWid -and $dbErr) { $o.Erreur += $dbErr }
        $o.Erreur = $o.Erreur -join ' | '
        [pscustomobject]$o
    }
    # Une ligne par SUP : source de synchro, base, synchronisation, services et pool IIS
    $susdbGo = @{}
    $hosts = [ordered]@{}
    foreach ($n in (@($SUPs) + @($sync | ForEach-Object { [string]$_.WSUSServerName }))) {
        $h = ([string]$n).Split('.')[0].ToUpper()
        if ($h -and -not $hosts.Contains($h)) { $hosts[$h] = [string]$n }
    }
    $res = foreach ($h in @($hosts.Keys)) {
        $sup = $hosts[$h]
        $s   = $syncByHost[$h]
        # État des services : Absent si le service n'existe pas, n/d si le gestionnaire de services distant refuse l'accès
        $svcState = @{}
        foreach ($sn in 'WsusService', 'W3SVC') {
            $svcState[$sn] = try { [string](Get-Service -ComputerName $sup -Name $sn -ErrorAction Stop).Status }
                             catch { if ($_.FullyQualifiedErrorId -like 'NoServiceFoundForGivenName*') { 'Absent' } else { 'n/d (accès refusé)' } }
        }
        $privMem = $null; $queue = $null
        $cfgPath = "\\$sup\C$\Windows\System32\inetsrv\config\applicationHost.config"
        $cfgState = Get-PathState $cfgPath
        if ($cfgState -eq 'OK') {
            [xml]$cfg = Get-Content -LiteralPath $cfgPath -Raw
            $wp = $cfg.configuration.'system.applicationHost'.applicationPools.add | Where-Object name -eq 'WsusPool'
            if ($wp) {
                # Attribut absent = valeur par défaut IIS (0 et 1000)
                $privMem = if ($wp.recycling.periodicRestart.privateMemory) { [int64]$wp.recycling.periodicRestart.privateMemory } else { [int64]0 }
                $queue   = if ($wp.queueLength) { [int]$wp.queueLength } else { 1000 }
            }
        }
        $info = $null; $infoErr = $null
        try { $info = Invoke-Command -ComputerName $sup -ErrorAction Stop -ScriptBlock $supCollect -ArgumentList $SusdbPath }
        catch { $infoErr = if (Test-AccessDenied $_) { 'accès refusé (administrateur local requis)' } else { $_.Exception.Message } }
        $pool = if ($info) { $info.Pool } else { 'N/A (WinRM)' }
        $sql  = if ($info) { [string]$info.SqlServerName } else { '' }
        $wid  = if ($info -and $null -ne $info.Wid) { [bool]$info.Wid } else { $sql -match '##WID|##SSEE' }
        $mdf  = @(if ($info) { $info.SusdbFiles | Where-Object Type -eq 'ROWS' })
        $short = ([string]$sup).Split('.')[0]
        $susdbGo[$short] = if ($mdf) { [math]::Round(($mdf | Measure-Object Octets -Sum).Sum / 1GB, 1) } else { $null }
        $code = if ($s) { ConvertTo-Hex $s.LastSyncErrorCode } else { $null }
        [pscustomobject]@{
            SUP               = $short
            SourceSynchro     = if ($info) { if ($info.SyncMU) { 'Microsoft Update' } else { [string]$info.Amont -replace '^([^.:]+)\.[^:]*', '$1' } }
                                elseif ($s -and $s.WSUSSourceServer) { ([string]$s.WSUSSourceServer -replace '^https?://' -replace '/.*$') -replace '^([^.:]+)\.[^:]*', '$1' }   # repli : état de synchro SCCM
                                else { $null }
            InstanceSQL       = $sql -replace '^([^.\\,]+)\.[^\\,]*', '$1'
            FichierSUSDB      = if ($mdf) { "$(($mdf.Chemin) -join ', ') ($('{0:N1}' -f $susdbGo[$short]) Go$(if ($info.SusdbSource -eq 'recherche') { ', trouvé par recherche' }))" }
                                elseif ($wid) { 'Introuvable : renseigner -SusdbPath' } else { $null }
            Collecte          = if (-not $info) { "WinRM : $infoErr" } elseif ($info.Erreur) { $info.Erreur } else { 'OK' }
            DerniereSynchroOK = if ($s) { if ($syncUtc) { ConvertFrom-Utc $s.LastSuccessfulSyncTime } else { $s.LastSuccessfulSyncTime } } else { $null }
            EtatSynchro       = if (-not $s) { 'Aucun état' } elseif ($stateTxt.ContainsKey([int]$s.LastSyncState)) { $stateTxt[[int]$s.LastSyncState] } else { [string]$s.LastSyncState }
            CodeErreur        = $code
            Signification     = Get-ErrorText $code
            VersionCatalogue  = if ($s) { $s.SyncCatalogVersion } else { $null }
            WsusService       = $svcState['WsusService']
            W3SVC             = $svcState['W3SVC']
            WsusPool          = [string]$pool
            PoolMemPrivee_Ko  = if ($cfgState -eq 'OK') { $privMem } else { "n/d ($cfgState)" }
            PoolQueueLength   = if ($cfgState -eq 'OK') { $queue } else { "n/d ($cfgState)" }
        }
    }
    $script:SupInfo = @($res | Select-Object SUP, InstanceSQL, SourceSynchro)
    Add-Section 'Serveurs WSUS / SUP' $res -Red @{
        FichierSUSDB      = { $_.FichierSUSDB -like 'Introuvable*' -or $susdbGo[$_.SUP] -gt 50 }
        Collecte          = { $_.Collecte -ne 'OK' }
        SUP               = { -not $_.DerniereSynchroOK -or $_.DerniereSynchroOK -lt (Get-Date).AddDays(-2) -or $_.WsusService -in 'Stopped', 'Absent' -or $_.WsusPool -eq 'Stopped' }
        DerniereSynchroOK = { -not $_.DerniereSynchroOK -or $_.DerniereSynchroOK -lt (Get-Date).AddDays(-2) }
        EtatSynchro       = { $_.EtatSynchro -in 'Échec', 'Contenu WSUS désynchronisé', 'Aucun état' }
        CodeErreur        = { $_.CodeErreur -and $_.CodeErreur -ne '0x00000000' }
        VersionCatalogue  = { $null -ne $_.VersionCatalogue -and $_.VersionCatalogue -lt $maxCat }
        WsusService       = { $_.WsusService -ne 'Running' }
        W3SVC             = { $_.W3SVC -ne 'Running' }
        WsusPool          = { $_.WsusPool -eq 'Stopped' }
        PoolMemPrivee_Ko  = { $_.PoolMemPrivee_Ko -is [int64] -and $_.PoolMemPrivee_Ko -gt 0 -and $_.PoolMemPrivee_Ko -lt 4194304 }
        PoolQueueLength   = { $_.PoolQueueLength -is [int] -and $_.PoolQueueLength -lt 2000 } } `
        -Note ("SourceSynchro : Microsoft Update ou serveur WSUS amont (port), lue sur le SUP ou, à défaut, dans l'état de synchronisation SCCM. InstanceSQL : instance de la SUSDB lue dans le registre WSUS (MICROSOFT##WID = base interne Windows). " +
               "FichierSUSDB : emplacement et taille du fichier de données de la SUSDB, lus par la connexion de WSUS à sa base (chemin sur le serveur SQL si la base est distante). " +
               "En WID, si cette lecture échoue : instance WID, paramètre -SusdbPath, dossier C:\Windows\WID\Data, puis recherche de SUSDB.mdf sur 2 niveaux de dossiers des disques fixes. " +
               "Rouge au-delà de 50 Go (seuil indicatif) : vérifier la maintenance WSUS (options de maintenance du SUP, réindexation de la SUSDB). " +
               "Collecte : lecture à distance par WinRM (registre, API WSUS et instance WID du SUP).`n" +
               "DerniereSynchroOK : dernière synchronisation réussie, rouge si plus ancienne que 48 h. VersionCatalogue : rouge si en retard sur le SUP le plus à jour.`n" +
               "PoolMemPrivee_Ko : plafond de mémoire privée du pool IIS WsusPool, en Ko. Quand il est atteint, IIS recycle le pool et WSUS doit reconstruire son cache de métadonnées : " +
               "les clients reçoivent des erreurs (HTTP 503) pendant ce temps. 0 = illimité (recommandation Microsoft). Valeur posée à l'installation de WSUS : 1 843 200 Ko (1,8 Go). Rouge si non nul et inférieur à 4 Go.`n" +
               "PoolQueueLength : nombre maximal de requêtes en attente pour le pool. Au-delà, IIS répond HTTP 503 aux clients. Défaut 1000, recommandation Microsoft 2000. Rouge si inférieur à 2000.")
    foreach ($g in ($res | Where-Object { $_.InstanceSQL -and $_.InstanceSQL -notmatch '##WID|##SSEE' } | Group-Object InstanceSQL | Where-Object Count -gt 1)) {
        Add-Finding INFO 'WSUS' "SUSDB partagée sur $($g.Name) par $(($g.Group.SUP) -join ', ')"
    }
    foreach ($r in $res) {
        if ($r.Collecte -ne 'OK') { Add-Finding ALERTE 'WSUS' "$($r.SUP) : collecte incomplète ($($r.Collecte))" }
        if ($susdbGo[$r.SUP] -gt 50) { Add-Finding ALERTE 'WSUS' "$($r.SUP) : SUSDB de $($susdbGo[$r.SUP]) Go, vérifier la maintenance WSUS" }
        if ($r.EtatSynchro -eq 'Aucun état') { Add-Finding ALERTE 'SUP' "$($r.SUP) : aucun état de synchronisation remonté" }
        elseif (-not $r.DerniereSynchroOK -or $r.DerniereSynchroOK -lt (Get-Date).AddDays(-2)) { Add-Finding CRITIQUE 'SUP' "$($r.SUP) : dernière synchro réussie le $($r.DerniereSynchroOK)" }
        elseif ($r.CodeErreur -and $r.CodeErreur -ne '0x00000000') { Add-Finding ALERTE 'SUP' "$($r.SUP) : dernière synchro en erreur $($r.CodeErreur)" }
        if ($r.WsusService -in 'Stopped', 'Absent', 'Paused') { Add-Finding CRITIQUE 'WSUS' "$($r.SUP) : WsusService = $($r.WsusService)" }
        if ($r.WsusPool -eq 'Stopped')    { Add-Finding CRITIQUE 'WSUS' "$($r.SUP) : WsusPool arrêté" }
        if ($r.PoolMemPrivee_Ko -is [int64] -and $r.PoolMemPrivee_Ko -gt 0 -and $r.PoolMemPrivee_Ko -lt 4194304) {
            Add-Finding ALERTE 'WSUS' "$($r.SUP) : limite mémoire privée WsusPool à $([math]::Round($r.PoolMemPrivee_Ko / 1MB, 1)) Go (recyclages / plantages possibles)"
        }
        if ($r.PoolQueueLength -is [int] -and $r.PoolQueueLength -lt 2000) { Add-Finding ALERTE 'WSUS' "$($r.SUP) : file d'attente WsusPool à $($r.PoolQueueLength) (recommandé 2000)" }
    }

    $scan = Invoke-Sql @"
SELECT COUNT(*) AS Total,
       SUM(CASE WHEN LastErrorCode <> 0 THEN 1 ELSE 0 END) AS EnErreur,
       SUM(CASE WHEN LastScanTime < DATEADD(day, -$Days, GETUTCDATE()) THEN 1 ELSE 0 END) AS SansScanRecent
FROM v_UpdateScanStatus
"@ | Select-Object Total, EnErreur, @{n = 'EnErreur_Pct'; e = { if ($_.Total) { [math]::Round($_.EnErreur / $_.Total * 100, 1) } } },
        SansScanRecent, @{n = 'SansScanRecent_Pct'; e = { if ($_.Total) { [math]::Round($_.SansScanRecent / $_.Total * 100, 1) } } }
    Add-Section 'Scan des mises à jour : synthèse clients' $scan -Red @{
        EnErreur           = { $_.EnErreur_Pct -gt 5 }
        EnErreur_Pct       = { $_.EnErreur_Pct -gt 5 }
        SansScanRecent     = { $_.SansScanRecent_Pct -gt 5 }
        SansScanRecent_Pct = { $_.SansScanRecent_Pct -gt 5 } } `
        -Note ("EnErreur : postes dont le dernier scan des mises à jour a échoué. SansScanRecent : postes dont le dernier scan (réussi ou non) date de plus de $Days j " +
               "(poste éteint ou inactif, client SCCM ou agent Windows Update bloqué). Rouge au-delà de 5 % des clients.")
    if ($scan.Total -and ($scan.EnErreur / $scan.Total) -gt 0.05) {
        Add-Finding ALERTE 'Scan WSUS' "$($scan.EnErreur) postes sur $($scan.Total) en erreur de scan"
    }
}
Invoke-Check 'Conformité des mises à jour' -Tab 'Mises à jour' {
    # 1. Mises à jour déployées (non remplacées, non expirées) et mises à jour publiées ces 30 derniers jours (y compris remplacées ou non déployées).
    #    v_UpdateInfo contient aussi les groupes de mises à jour eux-mêmes (CIType 9) : ils sont exclus pour ne compter que les mises à jour.
    $q = @"
;WITH u AS (
    SELECT ui.CI_ID, ui.ArticleID, __TITRE__ AS Title, ui.DatePosted,
           CASE WHEN ui.IsDeployed = 1 AND ui.IsSuperseded = 0 THEN 1 ELSE 0 END AS Deployee
    FROM v_UpdateInfo ui
    WHERE ui.IsExpired = 0
      AND ((ui.IsDeployed = 1 AND ui.IsSuperseded = 0) OR ui.DatePosted >= DATEADD(day, -30, GETDATE()))
      AND ui.CI_ID NOT IN (SELECT al.CI_ID FROM v_AuthListInfo al)),
c AS (
    SELECT cs.CI_ID,
           SUM(CASE WHEN cs.Status = 3 THEN 1 ELSE 0 END) AS Installes,
           SUM(CASE WHEN cs.Status = 2 THEN 1 ELSE 0 END) AS Requis
    FROM v_Update_ComplianceStatus cs
    JOIN u ON u.CI_ID = cs.CI_ID AND u.Deployee = 1
    GROUP BY cs.CI_ID)
SELECT u.CI_ID, u.ArticleID, u.Title, u.DatePosted, CAST(u.DatePosted AS date) AS Publication, u.Deployee,
       ISNULL(c.Installes, 0) AS Installes, ISNULL(c.Requis, 0) AS Requis,
       STUFF((SELECT DISTINCT ', ' + al.Title
              FROM v_CIRelation cr JOIN v_AuthListInfo al ON al.CI_ID = cr.FromCIID
              WHERE cr.ToCIID = u.CI_ID
              FOR XML PATH(''), TYPE).value('.', 'nvarchar(max)'), 1, 2, '') AS Groupes
       __PRODUIT__
FROM u
LEFT JOIN c ON c.CI_ID = u.CI_ID
__APPLY__
"@
    # Titre : celui de la langue du site, sinon le premier titre localisé disponible (certaines mises à jour, comme Edge, ne sont publiées qu'en anglais)
    $tCo  = 'COALESCE(ui.Title, (SELECT TOP 1 lp.DisplayName FROM v_LocalizedCIProperties lp WHERE lp.CI_ID = ui.CI_ID AND lp.DisplayName IS NOT NULL))'
    $pSel = ', p.Produit'
    $pApp = "OUTER APPLY (SELECT TOP 1 ci.CategoryInstanceName AS Produit FROM v_CICategoryInfo_All ci WHERE ci.CI_ID = u.CI_ID AND ci.CategoryTypeName = 'Product') p"
    # Replis successifs si une vue ou une colonne manque : titre de la langue du site seul, puis sans catégorie de produit
    $upd = $null; $err = $null
    foreach ($v in @(@($tCo, $pSel, $pApp), @('ui.Title', $pSel, $pApp), @('ui.Title', ', CAST(NULL AS nvarchar(255)) AS Produit', ''))) {
        try { $upd = @(Invoke-Sql ($q.Replace('__TITRE__', $v[0]).Replace('__PRODUIT__', $v[1]).Replace('__APPLY__', $v[2]))); break } catch { $err = $_ }
    }
    if ($null -eq $upd) { throw $err }
    $all = @($upd | ForEach-Object {
        $n = [int]$_.Installes + [int]$_.Requis
        [pscustomobject]@{
            CI_ID           = [int]$_.CI_ID
            Deployee        = [int]$_.Deployee -eq 1
            Date            = if ($_.DatePosted -is [datetime]) { $_.DatePosted } else { $null }
            Famille         = Get-UpdateFamily $_.Title $_.Produit $_.Groupes
            Produit         = $_.Produit
            KB              = if ($_.ArticleID) { "KB$($_.ArticleID)" } else { $null }
            MiseAJour       = $_.Title
            Publication     = $_.Publication
            Groupes         = $_.Groupes
            Statut          = if ([int]$_.Requis -gt 0) { 'En cours' } else { 'Déployée' }
            PostesConcernes = $n
            PostesInstalles = [int]$_.Installes
            Installee_Pct   = if ($n) { [math]::Round([int]$_.Installes / $n * 100, 1) } else { $null }
        } })
    $rows = @($all | Where-Object Deployee)

    $famOrder = 'Windows', 'Office', 'Edge', 'Defender', '.NET Framework'
    $fams = @($rows | ForEach-Object { $_.Famille } | Sort-Object -Unique |
              Sort-Object { $i = [array]::IndexOf($famOrder, $_); if ($i -lt 0) { 99 } else { $i } }, { $_ })
    # Délai d'une mise à jour « récente » : 7 j pour Edge et Defender (publications hebdomadaires ou quotidiennes), 30 j pour les autres
    $seuil = @{}; foreach ($fam in $fams) { $seuil[$fam] = if ($fam -in 'Edge', 'Defender') { 7 } else { 30 } }

    # Synthèse par produit, en postes distincts (une mise à jour = une ligne de v_Update_ComplianceStatus par poste)
    $ci = @($all | Where-Object { $_.Famille -in $fams -and ($_.Deployee -or ($_.Date -and $_.Date -ge (Get-Date).AddDays(-$seuil[$_.Famille]))) })
    $byFam = @{}
    if ($ci.Count) {
        $vals = ($ci | ForEach-Object {
            $rec = [int]($_.Date -and $_.Date -ge (Get-Date).AddDays(-$seuil[$_.Famille]))
            "($($_.CI_ID), N'$(([string]$_.Famille).Replace("'", "''"))', $([int]$_.Deployee), $rec)" }) -join ",`n"
        $qs = @"
;WITH f AS (SELECT CI_ID, Fam, Dep, Rec FROM (VALUES
$vals
) v(CI_ID, Fam, Dep, Rec)),
cli AS (SELECT ResourceID FROM v_R_System WHERE Client0 = 1 AND ISNULL(Obsolete0, 0) = 0 AND ISNULL(Decommissioned0, 0) = 0),
t AS (__CIBLES__),
d AS (
    SELECT cs.ResourceID, f.Fam,
           MAX(CASE WHEN f.Dep = 1 AND cs.Status IN (2, 3) THEN 1 ELSE 0 END) AS Concerne,
           MAX(CASE WHEN f.Dep = 1 AND cs.Status = 2 THEN 1 ELSE 0 END) AS Manque,
           MAX(CASE WHEN f.Rec = 1 AND cs.Status = 3 THEN 1 ELSE 0 END) AS Recent
    FROM v_Update_ComplianceStatus cs
    JOIN f ON f.CI_ID = cs.CI_ID
    JOIN t ON t.ResourceID = cs.ResourceID AND t.Fam = f.Fam
    GROUP BY cs.ResourceID, f.Fam)
SELECT t.Fam,
       COUNT(*) AS Cibles,
       SUM(ISNULL(d.Concerne, 0)) AS Concernes,
       SUM(CASE WHEN d.Concerne = 1 AND d.Manque = 0 THEN 1 ELSE 0 END) AS AJour,
       SUM(CASE WHEN d.Concerne = 1 AND d.Recent = 1 THEN 1 ELSE 0 END) AS Recents
FROM t LEFT JOIN d ON d.ResourceID = t.ResourceID AND d.Fam = t.Fam
GROUP BY t.Fam
"@
        # Postes ciblés : membres des regroupements visés par les déploiements ; repli : postes ayant un état de conformité
        $cibles = @(
            @{ Ok = $true;  Sql = 'SELECT DISTINCT f.Fam, tm.ResourceID FROM v_CIAssignmentToCI atc JOIN f ON f.CI_ID = atc.CI_ID AND f.Dep = 1 JOIN v_CIAssignmentTargetedMachines tm ON tm.AssignmentID = atc.AssignmentID JOIN cli ON cli.ResourceID = tm.ResourceID' },
            @{ Ok = $true;  Sql = 'SELECT DISTINCT f.Fam, fcm.ResourceID FROM v_CIAssignmentToCI atc JOIN f ON f.CI_ID = atc.CI_ID AND f.Dep = 1 JOIN v_CIAssignment a ON a.AssignmentID = atc.AssignmentID JOIN v_FullCollectionMembership fcm ON fcm.CollectionID = a.CollectionID JOIN cli ON cli.ResourceID = fcm.ResourceID' },
            @{ Ok = $false; Sql = 'SELECT DISTINCT f.Fam, cs.ResourceID FROM v_Update_ComplianceStatus cs JOIN f ON f.CI_ID = cs.CI_ID AND f.Dep = 1 JOIN cli ON cli.ResourceID = cs.ResourceID' })
        $ciblesOk = $false; $sErr = $null
        foreach ($c in $cibles) {
            try { foreach ($r in (Invoke-Sql $qs.Replace('__CIBLES__', $c.Sql))) { $byFam[[string]$r.Fam] = $r }; $ciblesOk = $c.Ok; $sErr = $null; break } catch { $sErr = $_.Exception.Message }
        }
        if ($sErr) { Add-Finding INFO 'Mises à jour' "Synthèse par produit indisponible : $sErr" }
    }
    $pct = { param($a, $b) if ([int]$b) { [math]::Round([int]$a / [int]$b * 100, 1) } else { $null } }
    $synth = foreach ($fam in $fams) {
        $fr   = @($rows | Where-Object Famille -eq $fam)
        $r    = $byFam[$fam]
        $last = ($fr | Sort-Object Publication -Descending | Select-Object -First 1).Publication
        $anyRecent = [bool]($ci | Where-Object { $_.Famille -eq $fam -and $_.Date -and $_.Date -ge (Get-Date).AddDays(-$seuil[$fam]) })
        [pscustomobject]@{
            Famille             = $fam
            MisesAJour          = $fr.Count
            DernierePublication = $last
            PostesCibles        = if ($r -and $ciblesOk) { [int]$r.Cibles } else { $null }
            PostesConcernes     = if ($r) { [int]$r.Concernes } else { $null }
            PostesAJour         = if ($r) { [int]$r.AJour } else { $null }
            AJour_Pct           = if ($r) { & $pct $r.AJour $r.Concernes } else { $null }
            Seuil               = "$($seuil[$fam]) j"
            PostesMAJRecente    = if ($r -and $anyRecent) { [int]$r.Recents } else { $null }
            MAJRecente_Pct      = if (-not $r) { $null } elseif ($anyRecent) { & $pct $r.Recents $r.Concernes } else { "aucune publiée depuis $($seuil[$fam]) j" }
        }
    }
    Add-Section 'Mises à jour : synthèse par produit (postes)' $synth -Red @{
        AJour_Pct      = { $_.Famille -ne 'Defender' -and $_.AJour_Pct -is [double] -and $_.AJour_Pct -lt 80 }
        MAJRecente_Pct = { $_.MAJRecente_Pct -is [double] -and $_.MAJRecente_Pct -lt 80 } } `
        -Note ("Comptage en postes distincts (clients actifs). PostesCibles : postes des regroupements visés par les déploiements de la famille" +
               $(if (-not $ciblesOk -and $byFam.Count) { ' (non lus : vues de déploiement indisponibles)' } else { '' }) + ". " +
               "PostesConcernes : postes ciblés sur lesquels au moins une mise à jour déployée de la famille s'applique (installée ou manquante) ; les autres postes ciblés n'ont pas le produit ou n'ont pas encore remonté de scan. " +
               "PostesAJour : postes concernés qui ont toutes les mises à jour déployées de la famille. " +
               "PostesMAJRecente : postes concernés qui ont installé une mise à jour de la famille publiée depuis moins de Seuil (30 j, 7 j pour Edge et Defender), même si elle a été remplacée depuis. " +
               "Pourcentages calculés sur PostesConcernes, rouge sous 80 % (AJour non coloré pour Defender : nouvelles signatures plusieurs fois par jour, se fier à MAJRecente).")
    foreach ($s in $synth) {
        if ($s.MAJRecente_Pct -is [double] -and $s.MAJRecente_Pct -lt 80) {
            Add-Finding ALERTE 'Mises à jour' "$($s.Famille) : $($s.MAJRecente_Pct) % des postes concernés ont une mise à jour de moins de $($s.Seuil) ($($s.PostesMAJRecente) sur $($s.PostesConcernes))"
        }
    }

    # Détail par mise à jour déployée
    $old14 = (Get-Date).AddDays(-14)
    foreach ($fam in $fams) {
        $fr = @($rows | Where-Object Famille -eq $fam | Sort-Object Publication, KB -Descending)
        $cols = @('KB', 'MiseAJour') + @(if ($fam -eq 'Autres') { 'Produit' }) + @('Publication', 'Groupes', 'Statut', 'PostesConcernes', 'PostesInstalles', 'Installee_Pct')
        Add-Section "Mises à jour déployées : $fam" ($fr | Select-Object -First $Top -Property $cols) -Red @{
            Installee_Pct = { $null -ne $_.Installee_Pct -and $_.Installee_Pct -lt 80 -and $_.Publication -lt $old14 } } `
            -Note ("Des plus récentes aux plus anciennes ($Top maximum). Groupes : groupes de mises à jour qui contiennent la mise à jour. " +
                   "PostesConcernes : clients sur lesquels la mise à jour s'applique (installée ou manquante), tous regroupements confondus. Installee_Pct = PostesInstalles / PostesConcernes, " +
                   "rouge sous 80 % pour une mise à jour publiée depuis plus de 14 jours. Statut En cours : au moins un poste concerné ne l'a pas encore." +
                   $(if ($fam -eq 'Autres') { ' Famille non reconnue ni par le titre, ni par le produit, ni par le nom des groupes : la colonne Produit indique la catégorie lue dans SCCM.' } else { '' }))
        $late = @($fr | Where-Object { $null -ne $_.Installee_Pct -and $_.Installee_Pct -lt 80 -and $_.Publication -lt $old14 })
        if ($late.Count) { Add-Finding ALERTE 'Mises à jour' "$fam : $($late.Count) mise(s) à jour publiée(s) depuis plus de 14 j installée(s) sur moins de 80 % des postes concernés" }
    }

    # 2. Version réellement installée sur les postes (référence par produit, utilisée pour colorer les tableaux de détail)
    $prod = New-Object System.Collections.Generic.List[object]
    $dist = [ordered]@{}; $distNote = @{}

    # Windows (postes de travail) : mois de la dernière mise à jour cumulative, déduit du build
    $ptMonth = $LastPT.ToString('yyyy-MM')
    $win = @(Get-OsData | Where-Object { -not $_.Serveur -and $_.OS -like 'Windows*' -and $_.NiveauCU -ne 'n/d' })
    if (-not (Get-CuCatalog).Nb) { Add-Finding INFO 'Mises à jour' 'Aucune mise à jour cumulative Windows dans le catalogue SCCM : niveau de mise à jour des postes non calculé (produits Windows synchronisés par le SUP ?)' }
    if ($win.Count) {
        $tot = ($win | Measure-Object Nb -Sum).Sum
        $d = $win | Group-Object NiveauCU | ForEach-Object {
            $n = [int]($_.Group | Measure-Object Nb -Sum).Sum
            [pscustomobject]@{ Version = $_.Name; Postes = $n; Pct = [math]::Round($n / $tot * 100, 1); AJour = ($_.Name -notlike '<*' -and $_.Name -ge $ptMonth) }
        } | Sort-Object { $_.Version -replace '^< ' }, { $_.Version -notlike '<*' } -Descending
        $dist['Windows (postes de travail) : mois de la dernière mise à jour cumulative installée'] = $d
        $ok = ($d | Where-Object AJour | Measure-Object Postes -Sum).Sum
        $prod.Add([pscustomobject]@{ Produit = 'Windows (postes de travail)'; Reference = "Mise à jour cumulative de $ptMonth (dernier Patch Tuesday)"; Postes = [int]$tot; AJour = [int]$ok; AJour_Pct = [math]::Round($ok / $tot * 100, 1) })
        $distNote['Windows (postes de travail) : mois de la dernière mise à jour cumulative installée'] =
            "Mois déduit de la version (build.révision) et des mises à jour cumulatives du catalogue synchronisé par SCCM (à défaut, du scan des postes). « < mois » : plus ancienne que la plus ancienne mise à jour cumulative encore présente dans le catalogue."
    }

    # Edge et Microsoft 365 Apps : version la plus haute par poste dans Ajout/Suppression de programmes
    $arp = @()
    try {
        $arp = @(Invoke-Sql @"
SELECT arp.ResourceID, arp.DisplayName0 AS Nom, arp.Version0 AS Version
FROM v_Add_Remove_Programs arp
JOIN v_R_System s ON s.ResourceID = arp.ResourceID
WHERE s.Client0 = 1 AND ISNULL(s.Obsolete0,0) = 0
  AND (arp.DisplayName0 = 'Microsoft Edge' OR arp.DisplayName0 LIKE 'Microsoft 365 Apps%' OR arp.DisplayName0 LIKE 'Microsoft Office 365%')
"@)
    } catch { Add-Finding INFO 'Mises à jour' "Inventaire Ajout/Suppression de programmes indisponible : $($_.Exception.Message)" }

    # Date de publication de chaque version d'Edge : toutes les mises à jour Edge du catalogue (y compris remplacées ou expirées)
    # Titre WSUS : « Microsoft Edge-Stable Channel Version 142 Update for x64 based Editions (Build 142.0.3595.157) »
    $edgeDates = @{}
    foreach ($tq in @($tCo, 'ui.Title')) {
        try {
            $er = @(Invoke-Sql @"
SELECT t.Title, MIN(t.DatePosted) AS Publication
FROM (SELECT $tq AS Title, ui.DatePosted FROM v_UpdateInfo ui WHERE ui.Title LIKE '%Edge%' OR ui.Title IS NULL) t
WHERE t.Title LIKE '%Microsoft Edge%Version%' AND t.Title NOT LIKE '%WebView%'
GROUP BY t.Title
"@)
            foreach ($r in $er) {
                if ([string]$r.Title -match '(?:Build|Version) (\d+\.\d+\.\d+\.\d+)' -and $r.Publication -is [datetime]) {
                    $v = $Matches[1]; $dt = $r.Publication.Date
                    if (-not $edgeDates.ContainsKey($v) -or $dt -lt $edgeDates[$v]) { $edgeDates[$v] = $dt }
                }
            }
            break
        } catch { }
    }

    foreach ($p in @(
            @{ Nom = 'Edge'; Filtre = { $_.Nom -eq 'Microsoft Edge' } },
            @{ Nom = 'Microsoft 365 Apps'; Filtre = { $_.Nom -ne 'Microsoft Edge' } })) {
        $vers = @($arp | Where-Object -FilterScript $p.Filtre | Group-Object ResourceID | ForEach-Object {
            $_.Group | ForEach-Object { try { [version]$_.Version } catch { } } | Sort-Object -Descending | Select-Object -First 1 } | Where-Object { $_ })
        if (-not $vers.Count) { continue }
        if ($p.Nom -eq 'Edge') {
            # Référence : version Edge la plus récente déployée par SCCM, sinon la plus récente vue sur le parc
            $ref = $rows | Where-Object Famille -eq 'Edge' | ForEach-Object { if ($_.MiseAJour -match '(?:Build|Version) (\d+\.\d+\.\d+\.\d+)') { [version]$Matches[1] } } |
                   Sort-Object -Descending | Select-Object -First 1
            $refTxt = if ($ref) { "Version $ref (dernière déployée par SCCM)" } else { $ref = $vers | Sort-Object -Descending | Select-Object -First 1; "Version $ref (la plus récente du parc)" }
            $test = { param($v) $v -ge $ref }
        } else {
            # Référence : builds Microsoft 365 Apps déployés par SCCM (un par canal), sinon la plus récente vue sur le parc
            $builds = @($rows | Where-Object Famille -eq 'Office' | ForEach-Object { if ($_.MiseAJour -match 'Build (\d+)\.(\d+)') { [pscustomobject]@{ X = [int]$Matches[1]; Y = [int]$Matches[2] } } })
            if ($builds.Count) {
                $refTxt = 'Builds déployés par SCCM : ' + (($builds | Sort-Object X -Descending | ForEach-Object { "$($_.X).$($_.Y)" }) -join ', ')
                $maxX   = ($builds | Measure-Object X -Maximum).Maximum
                $test   = { param($v) ($v.Build -gt $maxX) -or [bool]($builds | Where-Object { $_.X -eq $v.Build -and $v.Revision -ge $_.Y }) }
            } else {
                $ref    = $vers | Sort-Object -Descending | Select-Object -First 1
                $refTxt = "Version $ref (la plus récente du parc)"
                $test   = { param($v) $v -ge $ref }
            }
        }
        $tot = $vers.Count
        $d = $vers | Group-Object { $_.ToString() } | ForEach-Object {
            $o = [ordered]@{ Version = $_.Name }
            if ($p.Nom -eq 'Edge') { $o.Publication = if ($edgeDates.ContainsKey($_.Name)) { $edgeDates[$_.Name] } else { $null } }
            $o.Postes = $_.Count; $o.Pct = [math]::Round($_.Count / $tot * 100, 1); $o.AJour = [bool](& $test ([version]$_.Name))
            [pscustomobject]$o
        } | Sort-Object { [version]$_.Version } -Descending
        $dist["$($p.Nom) : versions installées"] = $d
        if ($p.Nom -eq 'Edge') {
            $distNote["$($p.Nom) : versions installées"] = "Publication : date de mise à disposition de la version dans le catalogue Microsoft Update synchronisé par SCCM (vide si la version n'y figure pas : canal ou produit non synchronisé, version retirée du catalogue)."
        }
        $ok = ($d | Where-Object AJour | Measure-Object Postes -Sum).Sum
        $prod.Add([pscustomobject]@{ Produit = $p.Nom; Reference = $refTxt; Postes = $tot; AJour = [int]$ok; AJour_Pct = [math]::Round($ok / $tot * 100, 1) })
    }

    # Defender : âge des signatures antivirus (colonnes détectées dans la vue d'état antimalware)
    try {
        $cols = @(Invoke-Sql "SELECT name FROM sys.columns WHERE object_id = OBJECT_ID('dbo.v_GS_AntimalwareHealthStatus')" | ForEach-Object { $_.name })
        $cDate = $cols | Where-Object { $_ -like 'AntivirusSignatureUpdateDateTime*' } | Select-Object -First 1
        $cAge  = $cols | Where-Object { $_ -like 'AntivirusSignatureAge*' } | Select-Object -First 1
        $ageExpr = if ($cDate) { "DATEDIFF(day, ah.[$cDate], GETDATE())" } elseif ($cAge) { "ah.[$cAge]" } else { $null }
        if ($ageExpr) {
            $d = @(Invoke-Sql @"
SELECT Tranche AS Version, COUNT(*) AS Postes
FROM (SELECT CASE WHEN $ageExpr IS NULL THEN 'Inconnu' WHEN $ageExpr <= 1 THEN '0-1 j' WHEN $ageExpr <= 3 THEN '2-3 j' WHEN $ageExpr <= 7 THEN '4-7 j' WHEN $ageExpr <= 30 THEN '8-30 j' ELSE 'Plus de 30 j' END AS Tranche
      FROM v_GS_AntimalwareHealthStatus ah
      JOIN v_R_System s ON s.ResourceID = ah.ResourceID
      WHERE s.Client0 = 1 AND ISNULL(s.Obsolete0,0) = 0) x
GROUP BY Tranche
"@)
            $tot = ($d | Measure-Object Postes -Sum).Sum
            if ($tot) {
                # Ligne principale 0-7 j, détail par tranche, puis plus de 7 j et plus de 30 j (incluse dans plus de 7 j)
                $nb  = @{}; foreach ($r in $d) { $nb[[string]$r.Version] = [int]$r.Postes }
                $get = { param($k) [int](@($k | ForEach-Object { $nb[$_] }) | Measure-Object -Sum).Sum }
                $lines = @(@('0-7 j', @('0-1 j', '2-3 j', '4-7 j')), @('0-1 j', @('0-1 j')), @('2-3 j', @('2-3 j')), @('4-7 j', @('4-7 j')),
                           @('Plus de 7 j', @('8-30 j', 'Plus de 30 j')), @('Plus de 30 j', @('Plus de 30 j')))
                if ($nb['Inconnu']) { $lines += , @('date inconnue', @('Inconnu')) }
                $dist['Defender : âge des signatures antivirus'] = @(foreach ($l in $lines) {
                    $n = & $get $l[1]
                    [pscustomobject]@{ Version = "Signatures : $($l[0])"; Postes = $n; Pct = [math]::Round($n / $tot * 100, 1) } })
                $distNote['Defender : âge des signatures antivirus'] = "Âge des signatures antivirus sur les postes clients actifs. Signatures : 0-7 j regroupe les trois lignes suivantes ; Plus de 30 j est inclus dans Plus de 7 j. Rouge au-delà de 3 jours."
                $ok = $nb['0-1 j']
                $prod.Add([pscustomobject]@{ Produit = 'Defender'; Reference = 'Signatures de moins de 2 jours'; Postes = [int]$tot; AJour = [int]$ok; AJour_Pct = [math]::Round($ok / $tot * 100, 1) })
            }
        } else { Add-Finding INFO 'Mises à jour' "Âge des signatures Defender indisponible (vue v_GS_AntimalwareHealthStatus absente ou vide)" }
    } catch { Add-Finding INFO 'Mises à jour' "Âge des signatures Defender indisponible : $($_.Exception.Message)" }

    # 3. Détail de la version réellement installée, par produit (la synthèse en postes est en haut de l'onglet)
    $src = @{ 'Windows' = "d'après le build remonté par le client"; 'Edge' = "d'après l'inventaire Ajout/Suppression de programmes"
              'Microsoft 365 Apps' = "d'après l'inventaire Ajout/Suppression de programmes"; 'Defender' = "d'après l'état antimalware remonté par le client" }
    foreach ($k in $dist.Keys) {
        $refK = ($prod | Where-Object { $k -like "$($_.Produit) :*" } | Select-Object -First 1).Reference
        $srcK = ($src.Keys | Where-Object { $k -like "$_*" } | ForEach-Object { $src[$_] } | Select-Object -First 1)
        $distNote[$k] = (@("Version installée sur les postes clients actifs, $srcK." + $(if ($refK -and $k -notlike 'Defender*') { " Référence : $refK, version en rouge si antérieure." } else { '' }), $distNote[$k]) | Where-Object { $_ }) -join ' '
        if ($k -like 'Defender*') {
            Add-Section "Postes : $k" $dist[$k] -Red @{ Version = { $_.Version -match ': (4-7 j|Plus de)' } } -Bold { $_.Version -eq 'Signatures : 0-7 j' } -Note $distNote[$k]
        } elseif ($k -like 'Edge*') {
            # Sans colonne AJour : la version en rouge suffit
            $edgeOk = @{}; foreach ($r in $dist[$k]) { $edgeOk[$r.Version] = $r.AJour }
            Add-Section "Postes : $k" ($dist[$k] | Select-Object -First $Top -Property Version, Publication, Postes, Pct) -Red @{ Version = { -not $edgeOk[$_.Version] } } -Note $distNote[$k]
        } else {
            Add-Section "Postes : $k" ($dist[$k] | Select-Object -First $Top) -Red @{ Version = { -not $_.AJour }; AJour = { -not $_.AJour } } -Note $distNote[$k]
        }
    }
}
#endregion

#region 5. Déploiements
Invoke-Check 'Déploiements' -Tab 'Déploiements' {
    $ft = @{ 1 = 'Application'; 2 = 'Package'; 4 = 'Script'; 5 = 'Mise à jour'; 6 = 'Conformité (base de configuration)'; 7 = 'Séquence de tâches'; 11 = 'Stratégie' }
    $dep = Get-CimInstance -CimSession $ProvSession -Namespace $Ns -ClassName SMS_DeploymentSummary |
        Select-Object @{n = 'Logiciel'; e = { if ($_.SoftwareName) { $_.SoftwareName } else { $_.ApplicationName } } },
            CollectionName, CollectionID,
            @{n = 'Type'; e = { $t = [int]$_.FeatureType; if ($ft.ContainsKey($t)) { $ft[$t] } else { "Type $t" } } },
            @{n = 'Intention'; e = { switch ([int]$_.DeploymentIntent) { 1 { 'Obligatoire' } 2 { 'Disponible' } default { [string]$_ } } } },
            NumberTargeted, NumberSuccess, NumberErrors, NumberInProgress, NumberUnknown, CreationTime, DeploymentTime, EnforcementDeadline

    # Synthèse et liste des déploiements récents : hors déploiements de mises à jour logicielles (SUP), suivis dans l'onglet Mises à jour
    $sum = $dep | Where-Object Type -ne 'Mise à jour' | Group-Object Type, Intention | ForEach-Object {
        [pscustomobject]@{ Type = $_.Group[0].Type; Intention = $_.Group[0].Intention; Deploiements = $_.Count }
    } | Sort-Object Type, Intention
    Add-Section 'Déploiements : synthèse par type (hors mises à jour SUP)' $sum

    # Déploiements créés ces 30 derniers jours, du plus récent au plus ancien
    $since30 = (Get-Date).AddDays(-30)
    $recent = @($dep | Where-Object { $_.Type -ne 'Mise à jour' -and $_.CreationTime -is [datetime] -and $_.CreationTime -ge $since30 } | Sort-Object CreationTime -Descending | ForEach-Object {
        $cib = [int]$_.NumberTargeted
        [pscustomobject]@{
            Creation    = $_.CreationTime
            Logiciel    = $_.Logiciel
            Type        = $_.Type
            Intention   = $_.Intention
            Regroupement = $_.CollectionName
            Disponible  = if ($_.DeploymentTime -is [datetime] -and $_.DeploymentTime.Year -gt 2000) { $_.DeploymentTime } else { $null }
            Echeance    = if ($_.EnforcementDeadline -is [datetime] -and $_.EnforcementDeadline.Year -gt 2000) { $_.EnforcementDeadline } else { $null }
            Cibles      = $cib
            Reussis     = [int]$_.NumberSuccess
            EnCours     = [int]$_.NumberInProgress
            Erreurs     = [int]$_.NumberErrors
            Reussis_Pct = if ($cib) { [math]::Round([int]$_.NumberSuccess / $cib * 100, 1) } else { $null }
        } })
    Add-Section 'Déploiements : créés ces 30 derniers jours (hors mises à jour SUP)' $recent -Red @{
        Erreurs = { $_.Cibles -and $_.Erreurs / $_.Cibles -gt 0.1 } } `
        -Note ("Date de création du déploiement (heure locale). Disponible : début de disponibilité ; Echeance : date limite d'installation (déploiements obligatoires). " +
               "Reussis_Pct calculé sur les cibles : bas pour un déploiement Disponible, normal. Erreurs en rouge au-delà de 10 % des cibles. " +
               "Une règle de déploiement automatique qui ajoute les mises à jour à un groupe existant ne crée pas de nouveau déploiement.")
    Add-Finding INFO 'Déploiements' "$($recent.Count) déploiements créés ces 30 derniers jours (hors mises à jour SUP)"

    $err = $dep | Where-Object NumberErrors -gt 0 |
        Select-Object Logiciel, Type, Intention, CollectionName, NumberTargeted, NumberErrors,
            @{n = 'PctErreur'; e = { if ($_.NumberTargeted) { [math]::Round($_.NumberErrors / $_.NumberTargeted * 100, 1) } else { 0 } } }
    Add-Section "Déploiements : top $Top en % d'erreur (min. $MinTargets cibles)" ($err | Where-Object NumberTargeted -ge $MinTargets |
        Sort-Object PctErreur, NumberErrors -Descending | Select-Object -First $Top) -Red @{ PctErreur = { $_.PctErreur -gt 20 } } `
        -Note "Classement relatif : utile pour repérer les petits déploiements très en échec. PctErreur en rouge au-delà de 20 %."

    $highErr = @($err | Where-Object { $_.NumberTargeted -ge $MinTargets -and $_.PctErreur -gt 20 })
    if ($highErr.Count) { Add-Finding ALERTE 'Déploiements' "$($highErr.Count) déploiements avec plus de 20 % d'erreurs (min. $MinTargets cibles)" }

    foreach ($d in ($dep | Where-Object { $_.Type -eq 'Séquence de tâches' -and $_.Intention -eq 'Obligatoire' })) {
        Add-Finding ALERTE 'Déploiements' "TS obligatoire : '$($d.Logiciel)' sur '$($d.CollectionName)' ($($d.NumberTargeted) cibles)"
    }
    foreach ($d in ($dep | Where-Object { $_.CollectionID -in 'SMS00001', 'SMSDM003' })) {
        Add-Finding ALERTE 'Déploiements' "'$($d.Logiciel)' ($($d.Intention)) ciblé sur '$($d.CollectionName)'"
    }
}
#endregion

#region 6. Évaluation des regroupements
Invoke-Check 'Évaluation des regroupements' -Tab 'Regroupements' {
    $colUtc = Test-SqlUtc 'v_Collection' 'LastRefreshTime'
    $c = Invoke-Sql @"
SELECT COUNT(*) AS Total,
       SUM(CASE WHEN RefreshType IN (4,6) THEN 1 ELSE 0 END) AS Incrementales,
       SUM(CASE WHEN RefreshType IN (2,6) THEN 1 ELSE 0 END) AS Planifiees,
       SUM(CASE WHEN RefreshType = 6 THEN 1 ELSE 0 END) AS IncrEtPlanifiees,
       SUM(CASE WHEN CurrentStatus <> 1 THEN 1 ELSE 0 END) AS NonPretes,
       MAX(LastRefreshTime) AS DerniereEvalComplete
FROM v_Collection
"@ -Utc @(if ($colUtc) { 'DerniereEvalComplete' })
    $burst = Invoke-Sql 'SELECT COUNT(*) AS N FROM v_Collection WHERE LastRefreshTime > DATEADD(minute, -60, (SELECT MAX(LastRefreshTime) FROM v_Collection))'
    $c | Add-Member NoteProperty EvalCompletesDerniereHeure $burst.N
    Add-Section 'Regroupements : synthèse' $c -Red @{ Incrementales = { $_.Incrementales -gt 200 }; NonPretes = { $_.NonPretes -gt 0 } } `
        -Note 'Incrementales en rouge au-delà de 200 (recommandation Microsoft). EvalCompletesDerniereHeure : évaluations complètes terminées dans l''heure précédant la plus récente.'

    # Durée approchée = LastRefreshTime - EvaluationStartTime (valeur exacte : Surveillance > Évaluation des regroupements)
    Add-Section "Regroupements : top $Top des évaluations complètes les plus longues (approx.)" (Invoke-Sql @"
SELECT TOP ($Top) CollectionID, Name, MemberCount,
       CASE RefreshType WHEN 1 THEN 'Manuelle' WHEN 2 THEN 'Planifiée' WHEN 4 THEN 'Incrémentale' WHEN 6 THEN 'Planif.+Incr.' ELSE CAST(RefreshType AS varchar(5)) END AS Refresh,
       DATEDIFF(second, EvaluationStartTime, LastRefreshTime) AS DureeApprox_s, LastRefreshTime
FROM v_Collection
WHERE EvaluationStartTime IS NOT NULL AND LastRefreshTime >= EvaluationStartTime
ORDER BY DureeApprox_s DESC
"@ -Utc @(if ($colUtc) { 'LastRefreshTime' })) -Red @{ DureeApprox_s = { $_.DureeApprox_s -gt 20 } } -Note 'Rouge au-delà de 20 s.'

    $cs = @{ 0 = 'Aucun'; 1 = 'Prêt'; 2 = 'Actualisation'; 3 = 'Enregistrement'; 4 = 'Évaluation'; 5 = 'En attente'; 6 = 'Suppression'; 7 = 'Ajout membre'; 8 = 'Requête' }
    Add-Section 'Regroupements : non prêts' (Invoke-Sql "SELECT TOP ($Top) CollectionID, Name, CurrentStatus, LastRefreshTime FROM v_Collection WHERE CurrentStatus <> 1 ORDER BY LastRefreshTime" -Utc @(if ($colUtc) { 'LastRefreshTime' }) |
        Select-Object CollectionID, Name, @{n = 'Etat'; e = { $cs[[int]$_.CurrentStatus] } }, LastRefreshTime) -Red @{ Etat = { $true } }

    if ($c.Incrementales -gt 200) { Add-Finding ALERTE 'Regroupements' "$($c.Incrementales) regroupements en mise à jour incrémentielle (recommandation Microsoft : rester sous ~200)" }
    Add-Finding INFO 'Regroupements' "$($c.EvalCompletesDerniereHeure) évaluations complètes sur la dernière heure d'activité, $($c.NonPretes) regroupements non prêts"
}
#endregion

#region 7. État des clients
Invoke-Check 'État des clients' -Tab 'Clients' {
    $sys = Invoke-Sql @"
SELECT COUNT(*) AS Total,
       SUM(CASE WHEN Client0 = 1 THEN 1 ELSE 0 END) AS AvecClient,
       SUM(CASE WHEN ISNULL(Client0,0) = 0 THEN 1 ELSE 0 END) AS SansClient,
       SUM(CASE WHEN Obsolete0 = 1 THEN 1 ELSE 0 END) AS Obsoletes
FROM v_R_System WHERE ISNULL(Decommissioned0,0) = 0
"@
    $ch = Invoke-Sql @"
SELECT SUM(CASE WHEN ClientActiveStatus = 1 THEN 1 ELSE 0 END) AS Actifs,
       SUM(CASE WHEN ClientActiveStatus = 0 THEN 1 ELSE 0 END) AS Inactifs,
       SUM(CASE WHEN LastPolicyRequest < DATEADD(day, -$Days, GETUTCDATE()) THEN 1 ELSE 0 END) AS SansPolitiquePeriode,
       SUM(CASE WHEN LastHW < DATEADD(day, -$Days, GETDATE()) THEN 1 ELSE 0 END) AS SansInventaireHWPeriode
FROM v_CH_ClientSummary
"@
    # Seuils configurés : activité des clients (paramètres d'état des clients), nettoyage (tâches de maintenance), découverte AD
    $cs = $null
    try {
        $o = Invoke-Sql "SELECT TOP 1 OBJECT_SCHEMA_NAME(c.object_id) AS S, OBJECT_NAME(c.object_id) AS O FROM sys.columns c JOIN sys.objects o ON o.object_id = c.object_id WHERE c.name = 'PolicyInactiveInterval' AND o.type IN ('U', 'V') ORDER BY CASE o.type WHEN 'V' THEN 0 ELSE 1 END"
        if ($o) { $cs = Invoke-Sql "SELECT TOP 1 * FROM [$($o.S)].[$($o.O)]" }
    } catch { }
    if (-not $cs) {
        try {
            $cls = Get-CimClass -CimSession $ProvSession -Namespace $Ns -PropertyName PolicyInactiveInterval -ErrorAction Stop | Select-Object -First 1
            if ($cls) { $cs = Get-CimInstance -CimSession $ProvSession -Namespace $Ns -ClassName $cls.CimClassName | Select-Object -First 1 }
        } catch { }
    }
    $tasks = @{}; $taskDiag = $null
    try {
        $all = @(Get-CimInstance -CimSession $ProvSession -Namespace $Ns -ClassName SMS_SCI_SQLTask -ErrorAction Stop)
        foreach ($k in $all) {
            if ($k.SiteCode -and $k.SiteCode -ne $SiteCode) { continue }
            foreach ($n in @($k.ItemName, $k.TaskName)) { if ($n) { $tasks[([string]$n).Trim()] = [pscustomobject]@{ Enabled = [bool]$k.Enabled; Days = $k.DeleteOlderThan } } }
        }
        $taskDiag = "$($all.Count) tâches lues"
    } catch { $taskDiag = "SMS_SCI_SQLTask : $($_.Exception.Message)" }
    if (-not $tasks.Count) {
        # Repli SQL : table ou vue du contrôle de site qui expose DeleteOlderThan
        try {
            $o = Invoke-Sql "SELECT TOP 1 OBJECT_SCHEMA_NAME(c.object_id) AS S, OBJECT_NAME(c.object_id) AS O FROM sys.columns c JOIN sys.objects ob ON ob.object_id = c.object_id WHERE c.name = 'DeleteOlderThan' AND ob.type IN ('U', 'V') ORDER BY CASE ob.type WHEN 'V' THEN 0 ELSE 1 END"
            if ($o) {
                foreach ($r in (Invoke-Sql "SELECT * FROM [$($o.S)].[$($o.O)]")) {
                    if ($r.PSObject.Properties['SiteCode'] -and $r.SiteCode -and $r.SiteCode -ne $SiteCode) { continue }
                    $nm = @($r.PSObject.Properties | Where-Object { $_.Name -in 'TaskName', 'ItemName', 'Name' -and $_.Value } | ForEach-Object Value) | Select-Object -First 1
                    $en = @($r.PSObject.Properties | Where-Object { $_.Name -in 'Enabled', 'IsEnabled' } | ForEach-Object Value) | Select-Object -First 1
                    if ($nm) { $tasks[([string]$nm).Trim()] = [pscustomobject]@{ Enabled = [bool]$en; Days = $r.DeleteOlderThan } }
                }
                $taskDiag += " ; repli SQL $($o.S).$($o.O)"
            }
        } catch { $taskDiag += " ; repli SQL : $($_.Exception.Message)" }
    }
    $adProps = @{}
    try {
        $ad = Get-CimInstance -CimSession $ProvSession -Namespace $Ns -ClassName SMS_SCI_Component -Filter "SiteCode='$SiteCode' AND ComponentName='SMS_AD_SYSTEM_DISCOVERY_AGENT'" | Select-Object -First 1
        foreach ($pr in $ad.Props) { $adProps[[string]$pr.PropertyName] = $pr }
    } catch { }
    $fmtDays = { param($v) if ($null -ne $v -and "$v" -ne '') { "$v j" } else { 'n/d' } }
    $task  = { param($n) $k = $tasks[$n]; if (-not $k) { "n/d ($taskDiag)" } elseif ($k.Enabled) { "Activée, $($k.Days) j" } else { 'Désactivée' } }
    $adOpt = { param($flag, $val) if (-not $adProps.ContainsKey($flag)) { 'n/d' } elseif ([int]$adProps[$flag].Value) { "Activé, $($adProps[$val].Value) j" } else { 'Désactivé' } }
    $actCols = 'PolicyInactiveInterval', 'DDRInactiveInterval', 'HWInactiveInterval', 'SWInactiveInterval', 'StatusInactiveInterval'
    $actDays = @($actCols | ForEach-Object { if ($cs) { $cs.$_ } } | Where-Object { $null -ne $_ } | Sort-Object -Unique)
    $inactLbl = if ($actDays.Count -eq 1) { "aucune activité depuis $($actDays[0]) j" } elseif ($actDays.Count) { 'aucune activité dans les délais configurés' } else { 'seuils non lus' }
    $delInact = & $task 'Delete Inactive Client Discovery Data'
    $thr = @(
        [pscustomobject]@{ Domaine = 'Client inactif'; Parametre = 'Demande de stratégie';                  Valeur = & $fmtDays $cs.PolicyInactiveInterval; Effet = 'Le client est inactif s''il n''a fait aucune de ces activités dans le délai (Surveillance > État du client > Paramètres)' }
        [pscustomobject]@{ Domaine = 'Client inactif'; Parametre = 'Découverte par pulsations (heartbeat)'; Valeur = & $fmtDays $cs.DDRInactiveInterval;    Effet = '' }
        [pscustomobject]@{ Domaine = 'Client inactif'; Parametre = 'Inventaire matériel';                   Valeur = & $fmtDays $cs.HWInactiveInterval;     Effet = '' }
        [pscustomobject]@{ Domaine = 'Client inactif'; Parametre = 'Inventaire logiciel';                   Valeur = & $fmtDays $cs.SWInactiveInterval;     Effet = '' }
        [pscustomobject]@{ Domaine = 'Client inactif'; Parametre = 'Messages d''état';                       Valeur = & $fmtDays $cs.StatusInactiveInterval; Effet = '' }
        [pscustomobject]@{ Domaine = 'Nettoyage';      Parametre = 'Delete Inactive Client Discovery Data'; Valeur = $delInact; Effet = 'Supprime les clients inactifs depuis ce délai ; s''ils sont encore dans l''AD, la découverte les recrée sans client' }
        [pscustomobject]@{ Domaine = 'Nettoyage';      Parametre = 'Delete Obsolete Client Discovery Data'; Valeur = & $task 'Delete Obsolete Client Discovery Data'; Effet = 'Supprime les enregistrements obsolètes (remplacés par un nouvel enregistrement du même poste)' }
        [pscustomobject]@{ Domaine = 'Nettoyage';      Parametre = 'Delete Aged Discovery Data';            Valeur = & $task 'Delete Aged Discovery Data'; Effet = 'Supprime les ressources, avec ou sans client, qu''aucune découverte n''a mises à jour depuis ce délai' }
        [pscustomobject]@{ Domaine = 'Découverte AD';  Parametre = 'Dernière connexion au domaine';         Valeur = & $adOpt 'Enable Filtering Expired Logon' 'Days Since Last Logon'; Effet = 'Seuls les ordinateurs connectés au domaine dans ce délai sont découverts' }
        [pscustomobject]@{ Domaine = 'Découverte AD';  Parametre = 'Dernier changement du mot de passe';    Valeur = & $adOpt 'Enable Filtering Expired Password' 'Days Since Last Password Set'; Effet = 'Seuls les ordinateurs dont le mot de passe du compte a changé dans ce délai sont découverts' })

    $tot = [int]$sys.Total
    $cli = [int]$sys.AvecClient
    $syn = foreach ($l in @(
            @('Clients SCCM actifs', $ch.Actifs),
            @("Clients SCCM inactifs ($inactLbl)", $ch.Inactifs),
            @("Ressources sans client SCCM (suppression des clients inactifs : $delInact)", $sys.SansClient),
            @('Enregistrements obsolètes', $sys.Obsoletes),
            @("Clients sans demande de stratégie depuis $Days j", $ch.SansPolitiquePeriode),
            @("Clients sans inventaire matériel depuis $Days j", $ch.SansInventaireHWPeriode),
            @('Total des ressources', $tot))) {
        [pscustomobject]@{ Indicateur = $l[0]; Postes = [int]$l[1]; Pct = if ($tot) { [math]::Round([int]$l[1] / $tot * 100, 1) } else { $null } }
    }
    Add-Section 'Clients : synthèse' $syn -Bold { $_.Indicateur -eq 'Total des ressources' } -Red @{
        Postes = { $_.Indicateur -match '^Clients SCCM inactifs|sans demande|sans inventaire' -and $cli -and ($_.Postes / $cli) -gt 0.1 } } `
        -Note "Pourcentages calculés sur le total des ressources (hors mises hors service). Rouge : plus de 10 % des clients SCCM inactifs, sans demande de stratégie ou sans inventaire matériel depuis $Days j. Seuils détaillés dans le tableau suivant."
    Add-Section 'Clients : seuils configurés (inactivité, nettoyage, découverte)' $thr -Red @{ Valeur = { $_.Valeur -like 'n/d*' } } `
        -Note ("Client inactif : paramètres d'état des clients du site. Nettoyage : tâches de maintenance du site. Découverte AD : filtres de la découverte des systèmes Active Directory. " +
               "Une ressource « sans client » est un ordinateur découvert (AD, réseau) sur lequel le client SCCM n'a jamais envoyé de pulsation, ou dont l'enregistrement client a été supprimé puis recréé par la découverte.")
    # État de santé = activité du client (seuils ci-dessus) + résultat de la vérification quotidienne du client (tâche CcmEval)
    $hs  = @(Invoke-Sql "SELECT ISNULL(ClientStateDescription, '') AS Etat, COUNT(*) AS Nb FROM v_CH_ClientSummary GROUP BY ClientStateDescription")
    $hsT = [int]($hs | Measure-Object Nb -Sum).Sum
    $act = @{ Active = 'Actif'; Inactive = 'Inactif' }
    $chk = @{ Pass = 'Réussie'; Fail = 'Échec'; Unknown = 'Pas de résultat' }
    $health = $hs | ForEach-Object {
        $a, $c = ([string]$_.Etat).Split('/')
        [pscustomobject]@{
            Activite           = if ($act.ContainsKey([string]$a)) { $act[$a] } elseif ($a) { $a } else { '(vide)' }
            VerificationClient = if ($chk.ContainsKey([string]$c)) { $chk[$c] } elseif ($c) { $c } else { '(vide)' }
            Clients            = [int]$_.Nb
            Pct                = if ($hsT) { [math]::Round($_.Nb / $hsT * 100, 1) } else { $null }
        }
    } | Sort-Object Activite, @{ e = 'Clients'; Descending = $true }
    Add-Section 'Clients : état de santé (activité et vérification du client)' $health `
        -Note ("Activité : actif si le client a communiqué avec le site dans les délais du tableau des seuils. Vérification client : résultat de la tâche planifiée CcmEval, lancée chaque jour sur le poste. " +
               "Elle contrôle l'installation et les prérequis du client, l'espace disque, le service SMS Agent Host (CcmExec), la base locale du client, WMI (service, intégrité du dépôt, récepteur d'événements), " +
               "les services antimalware, Windows Update, Microsoft Policy Platform, BITS et, s'ils sont activés, contrôle à distance et proxy de mise en éveil. Elle répare ce qu'elle peut. " +
               "Pas de résultat : CcmEval n'a pas remonté d'état (client récent, inactif ou tâche bloquée). Détail par poste : Surveillance > État du client, journal CcmEval.log.")
    $failChk = [int]($health | Where-Object VerificationClient -eq 'Échec' | Measure-Object Clients -Sum).Sum
    if ($hsT -and ($failChk / $hsT) -gt 0.05) { Add-Finding ALERTE 'Clients' "$failChk clients en échec de vérification (CcmEval)" }

    # Version attendue = version du client livrée par la dernière mise à jour SCCM installée (correctifs compris)
    $siteBuild = [int]((Invoke-Sql 'SELECT TOP 1 Version FROM v_Site').Version.Split('.')[2])
    $expected  = $null
    try {
        $expected = Get-CimInstance -CimSession $ProvSession -Namespace $Ns -ClassName SMS_CM_UpdatePackages -Filter 'State = 196612' |
            ForEach-Object { try { [version]$_.ClientVersion } catch { } } | Sort-Object -Descending | Select-Object -First 1
    } catch { }
    $ver = Invoke-Sql 'SELECT Client_Version0 AS VersionClient, COUNT(*) AS Nb FROM v_R_System WHERE Client0 = 1 GROUP BY Client_Version0' |
        Sort-Object { try { [version]$_.VersionClient } catch { [version]'0.0' } } -Descending
    if (-not $expected) {   # repli : version la plus haute observée sur le build du site
        $expected = $ver | ForEach-Object { try { [version]$_.VersionClient } catch { } } | Where-Object { $_.Build -eq $siteBuild } | Sort-Object -Descending | Select-Object -First 1
    }
    $verTot = [int](@($ver) | Measure-Object Nb -Sum).Sum
    $ver = $ver | Select-Object VersionClient, Nb, @{n = 'Pct'; e = { if ($verTot) { [math]::Round([int]$_.Nb / $verTot * 100, 1) } else { $null } } }, @{n = 'Statut'; e = {
        $v = try { [version]$_.VersionClient } catch { $null }
        if (-not $v -or -not $expected) { 'Inconnu' } elseif ($v -eq $expected) { 'Attendue' } elseif ($v -lt $expected) { 'Ancienne' } else { 'Plus récente (pilote ?)' } } }
    $verOk    = [int]($ver | Where-Object { $_.Statut -in 'Attendue', 'Plus récente (pilote ?)' } | Measure-Object Nb -Sum).Sum
    $verOkPct = if ($verTot) { [math]::Round($verOk / $verTot * 100, 1) } else { 0 }
    Add-Section "Clients : versions du client SCCM (attendue : $expected)" $ver -Red @{ VersionClient = { $_.Statut -eq 'Ancienne' -and $verOkPct -lt 80 }; Statut = { $_.Statut -eq 'Ancienne' -and $verOkPct -lt 80 } } `
        -Note ("Version attendue : $expected, version du client fournie par la dernière mise à jour SCCM installée sur le site (correctifs compris). " +
               "Si le pilotage du client (pré-production) est utilisé, cette version n'arrive sur tout le parc qu'après sa promotion en production. " +
               "$verOkPct % des clients ont la version attendue ou plus récente : versions anciennes en rouge et alerte seulement sous 80 %.")

    # OS : version et fin de support (le niveau de mise à jour cumulative est détaillé dans l'onglet Mises à jour)
    $osTab = Get-OsData |
        Group-Object OS | ForEach-Object {
            $f = $_.Group[0]
            [pscustomobject]@{ OS = $f.OS; Sortie = $f.Sortie; FinSupport = $f.FinSupport; Postes = [int]($_.Group | Measure-Object Nb -Sum).Sum }
        } | Sort-Object OS
    Add-Section 'Clients : OS et fin de support' $osTab -Red @{
        OS         = { Test-EndOfSupport $_.FinSupport }
        FinSupport = { Test-EndOfSupport $_.FinSupport } } `
        -Note ("Sortie : mise à disposition de la version. FinSupport : fin des mises à jour Entreprise/Éducation (support étendu pour les serveurs). Rouge si dépassée ; Windows 10 22H2 reste couvert par l'ESU s'il est activé. " +
               "Niveau de mise à jour cumulative des postes : onglet Mises à jour.")

    # BitLocker : lecture de l'inventaire matériel uniquement (classe Win32_EncryptableVolume), aucune action sur les postes
    $blCols = @(Invoke-Sql "SELECT name FROM sys.columns WHERE object_id = OBJECT_ID('dbo.v_GS_ENCRYPTABLE_VOLUME')" | ForEach-Object { $_.name })
    if ($blCols -contains 'ProtectionStatus0' -and $blCols -contains 'DriveLetter0') {
        $bl = Invoke-Sql @"
SELECT COUNT(*) AS Postes,
       SUM(CASE WHEN ev.ProtectionStatus0 = 1 THEN 1 ELSE 0 END) AS Actif,
       SUM(CASE WHEN ev.ProtectionStatus0 = 0 THEN 1 ELSE 0 END) AS Inactif,
       SUM(CASE WHEN ev.ResourceID IS NOT NULL AND ISNULL(ev.ProtectionStatus0, 2) NOT IN (0, 1) THEN 1 ELSE 0 END) AS Inconnu,
       SUM(CASE WHEN ev.ResourceID IS NULL THEN 1 ELSE 0 END) AS NonInventorie
FROM v_R_System s
OUTER APPLY (SELECT TOP 1 v.ResourceID, v.ProtectionStatus0 FROM v_GS_ENCRYPTABLE_VOLUME v WHERE v.ResourceID = s.ResourceID AND v.DriveLetter0 = 'C:') ev
WHERE s.Client0 = 1 AND ISNULL(s.Obsolete0,0) = 0 AND ISNULL(s.Decommissioned0,0) = 0
  AND ISNULL(s.Operating_System_Name_and0,'') NOT LIKE '%Server%'
"@
        $blT = [int]$bl.Postes
        $blRows = foreach ($l in @(@('BitLocker actif (protection activée sur C:)', $bl.Actif), @('BitLocker inactif (protection désactivée ou volume non chiffré)', $bl.Inactif),
                                    @('État inconnu', $bl.Inconnu), @('Volume C: non inventorié', $bl.NonInventorie), @('Postes de travail clients', $blT))) {
            [pscustomobject]@{ Indicateur = $l[0]; Postes = [int]$l[1]; Pct = if ($blT) { [math]::Round([int]$l[1] / $blT * 100, 1) } else { $null } }
        }
        Add-Section 'Clients : BitLocker (volume système C:)' $blRows -Bold { $_.Indicateur -eq 'Postes de travail clients' } -Red @{
            Postes = { $_.Indicateur -like 'Volume C: non inventorié' -and $_.Postes -gt 0 }; Pct = { $_.Indicateur -like 'Volume C: non inventorié' -and $_.Postes -gt 0 } } `
            -Note ("Lecture de l'inventaire matériel (classe Win32_EncryptableVolume, état de protection du volume C:). Le script ne fait que lire la base SCCM : il n'active ni ne modifie BitLocker. " +
                   "Non inventorié : classe pas encore remontée par le poste (inventaire matériel ancien ou absent). " +
                   "L'inventaire ne dépend pas de l'outil qui gère BitLocker : avec des GPO et des clés de récupération sauvegardées dans l'AD, l'état de chiffrement remonte aussi dès que la classe est activée ; seules les données propres à la gestion BitLocker de SCCM (conformité, clés de récupération) sont alors absentes.")
        Add-Finding INFO 'BitLocker' "BitLocker actif sur $([int]$bl.Actif) postes sur $blT"
    } else {
        Add-Section 'Clients : BitLocker (volume système C:)' $null `
            -Note ("Classe d'inventaire Win32_EncryptableVolume non collectée : l'activer dans les paramètres client (Inventaire matériel > BitLocker) pour obtenir l'état. Le script ne fait que lire la base SCCM. " +
                   "L'inventaire ne dépend pas de l'outil qui gère BitLocker : avec des GPO et des clés de récupération sauvegardées dans l'AD, l'état de chiffrement remonte aussi dès que la classe est activée ; seules les données propres à la gestion BitLocker de SCCM (conformité, clés de récupération) sont alors absentes.")
        Add-Finding INFO 'BitLocker' "État BitLocker indisponible : classe d'inventaire Win32_EncryptableVolume non collectée"
    }

    $late = (Get-OsData | Where-Object { Test-CuLate $_.NiveauCU } | Measure-Object Nb -Sum).Sum
    $eos  = ($osTab | Where-Object { Test-EndOfSupport $_.FinSupport } | Measure-Object Postes -Sum).Sum
    if ($late) { Add-Finding ALERTE 'OS' "$late postes avec une mise à jour cumulative antérieure à $($LastPT.AddMonths(-1).ToString('yyyy-MM'))" }
    if ($eos)  { Add-Finding ALERTE 'OS' "$eos postes sur une version de Windows hors support (Windows 10 : vérifier l'ESU)" }
    if (-not (Test-OsExt)) { Add-Finding INFO 'OS' 'Colonne Build_Ext01 absente : niveau de mise à jour non calculé' }
    else {
        $nd = @(Get-OsData | Where-Object { $_.NiveauCU -eq 'n/d' } | Group-Object OS | ForEach-Object { "$($_.Name) ($(($_.Group | Measure-Object Nb -Sum).Sum))" })
        if ($nd.Count) { Add-Finding INFO 'OS' "Niveau de mise à jour cumulative non déterminé (version absente du catalogue SCCM ou sans scan réussi) : $($nd -join ', ')" }
    }

    $oldCli = ($ver | Where-Object Statut -eq 'Ancienne' | Measure-Object Nb -Sum).Sum
    if ($oldCli) { Add-Finding $(if ($verOkPct -lt 80) { 'ALERTE' } else { 'INFO' }) 'Clients' "$oldCli clients sur une version antérieure à la version attendue ($expected) ; $verOkPct % des clients sont à jour" }
    if (($ch.Actifs + $ch.Inactifs) -and ($ch.Inactifs / ($ch.Actifs + $ch.Inactifs)) -gt 0.1) { Add-Finding ALERTE 'Clients' "$($ch.Inactifs) clients inactifs" }
    if ($sys.SansClient) { Add-Finding INFO 'Clients' "$($sys.SansClient) ressources sans client, $($sys.Obsoletes) obsolètes" }
}

Invoke-Check 'Espace disque des postes' -Tab 'Clients' {
    # Espace libre du disque système C: des postes de travail clients, d'après l'inventaire matériel (Win32_LogicalDisk, valeurs en Mo)
    $base = @"
FROM v_R_System s
OUTER APPLY (SELECT TOP 1 ld.FreeSpace0, ld.Size0, ld.TimeStamp FROM v_GS_LOGICAL_DISK ld WHERE ld.ResourceID = s.ResourceID AND ld.DeviceID0 = 'C:' ORDER BY ld.TimeStamp DESC) d
WHERE s.Client0 = 1 AND ISNULL(s.Obsolete0, 0) = 0 AND ISNULL(s.Decommissioned0, 0) = 0
  AND ISNULL(s.Operating_System_Name_and0, '') NOT LIKE '%Server%'
"@
    $c = Invoke-Sql @"
SELECT COUNT(*) AS Postes,
       SUM(CASE WHEN d.FreeSpace0 < 40960 THEN 1 ELSE 0 END) AS Moins40,
       SUM(CASE WHEN d.FreeSpace0 < 20480 THEN 1 ELSE 0 END) AS Moins20,
       SUM(CASE WHEN d.FreeSpace0 < 5120  THEN 1 ELSE 0 END) AS Moins5,
       SUM(CASE WHEN d.FreeSpace0 IS NULL THEN 1 ELSE 0 END) AS NonInventorie
$base
"@
    $tot  = [int]$c.Postes
    $rows = foreach ($l in @(@('Moins de 40 Go libres', $c.Moins40), @('Moins de 20 Go libres', $c.Moins20), @('Moins de 5 Go libres', $c.Moins5),
                             @('Volume C: non inventorié', $c.NonInventorie), @('Postes de travail clients', $tot))) {
        [pscustomobject]@{ Indicateur = $l[0]; Postes = [int]$l[1]; Pct = if ($tot) { [math]::Round([int]$l[1] / $tot * 100, 1) } else { $null } }
    }
    Add-Section 'Clients : espace libre sur le disque système (C:)' $rows -Bold { $_.Indicateur -eq 'Postes de travail clients' } -Red @{
        Postes = { $_.Indicateur -eq 'Moins de 5 Go libres' -and $_.Postes -gt 0 }; Pct = { $_.Indicateur -eq 'Moins de 5 Go libres' -and $_.Postes -gt 0 } } `
        -Note ("Postes de travail clients actifs, espace libre de C: d'après le dernier inventaire matériel (classe Win32_LogicalDisk). Comptages cumulés : un poste à moins de 5 Go est aussi compté à moins de 20 et 40 Go. " +
               "À titre indicatif : sous 20 Go, une mise à niveau de version de Windows risque d'échouer ; sous 5 Go, les mises à jour mensuelles et les installations d'applications aussi.")

    # Liste des postes à moins de 5 Go libres, du plus plein au moins plein
    $low = @(Invoke-Sql @"
SELECT s.Netbios_Name0 AS Nom, s.User_Name0 AS DernierUtilisateur, d.FreeSpace0 AS LibreMo, d.Size0 AS TailleMo, d.TimeStamp AS Inventaire
$base
  AND d.FreeSpace0 < 5120
ORDER BY d.FreeSpace0
"@ | ForEach-Object {
        [pscustomobject]@{
            Poste              = $_.Nom
            Libre_Go           = [math]::Round([double]$_.LibreMo / 1024, 1)
            Taille_Go          = if ($_.TailleMo -is [DBNull]) { $null } else { [math]::Round([double]$_.TailleMo / 1024) }
            Libre_Pct          = if ($_.TailleMo -is [DBNull] -or -not [double]$_.TailleMo) { $null } else { [math]::Round([double]$_.LibreMo / [double]$_.TailleMo * 100, 1) }
            DernierUtilisateur = $_.DernierUtilisateur
            Inventaire         = $_.Inventaire
        } })
    if ($low.Count) {
        Add-Section "Clients : postes avec moins de 5 Go libres sur C: ($($low.Count))" $low -Red @{ Libre_Go = { $true } } `
            -Note 'Inventaire : date du dernier inventaire matériel du disque (la valeur réelle peut avoir changé depuis). DernierUtilisateur : dernier utilisateur connu de SCCM.'
        Add-Finding ALERTE 'Clients' "$($low.Count) postes avec moins de 5 Go libres sur C: (mises à jour et installations compromises)"
    }
    if ([int]$c.Moins20) { Add-Finding INFO 'Clients' "$([int]$c.Moins20) postes avec moins de 20 Go libres sur C:, $([int]$c.Moins40) avec moins de 40 Go" }
}

Invoke-Check "PC de l'AD absents de SCCM" -Tab 'Clients' {
    # Ordinateurs du domaine du compte d'exécution (hors serveurs) sans aucun enregistrement dans SCCM, comparés sur le nom NetBIOS
    $known = @{}
    foreach ($r in (Invoke-Sql "SELECT DISTINCT Netbios_Name0 FROM v_R_System WHERE ISNULL(Netbios_Name0, '') <> ''")) { $known[([string]$r.Netbios_Name0).ToUpper()] = $true }
    $domName = [System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain().Name
    $ds = New-Object System.DirectoryServices.DirectorySearcher([adsi]"LDAP://$domName", '(objectCategory=computer)',
                                                               [string[]]('name', 'distinguishedname', 'lastlogontimestamp', 'operatingsystem', 'useraccountcontrol', 'whencreated'))
    $ds.PageSize = 1000
    # Chemin AD lisible : domaine/OU/sous-OU (sans le nom de l'ordinateur)
    $path = { param($dn)
        $parts = @([regex]::Split($dn, '(?<!\\),') | ForEach-Object { $_.Trim() })
        $dc = @($parts | Where-Object { $_ -match '^DC=' } | ForEach-Object { $_.Substring(3) }) -join '.'
        $ou = @($parts | Select-Object -Skip 1 | Where-Object { $_ -notmatch '^DC=' } | ForEach-Object { ($_ -replace '^(OU|CN)=') -replace '\\(.)', '$1' })
        [array]::Reverse($ou)
        (@($dc) + $ou) -join '/'
    }
    $adTotal = 0; $srvSkip = 0
    $res = $ds.FindAll()
    $pcs = foreach ($r in $res) {
        $adTotal++
        $p  = $r.Properties
        $os = [string]($p['operatingsystem'] | Select-Object -First 1)
        if ($os -like '*Server*') { $srvSkip++; continue }
        $name = [string]($p['name'] | Select-Object -First 1)
        if (-not $name -or $known[$name.ToUpper()]) { continue }
        $llt  = $p['lastlogontimestamp'] | Select-Object -First 1
        $last = if ($llt -and [int64]$llt -gt 0) { [datetime]::FromFileTime([int64]$llt) } else { $null }
        $uac  = [int]($p['useraccountcontrol'] | Select-Object -First 1)
        [pscustomobject]@{
            Nom               = $name
            CheminAD          = & $path ([string]($p['distinguishedname'] | Select-Object -First 1))
            DerniereConnexion = $last
            Jours             = if ($last) { [int][math]::Floor(((Get-Date) - $last).TotalDays) } else { $null }
            Compte            = if ($uac -band 2) { 'Désactivé' } else { 'Actif' }
            OS                = if ($os) { $os } else { 'non renseigné' }
            CreeLe            = $p['whencreated'] | Select-Object -First 1
        }
    }
    $res.Dispose()
    $pcs = @($pcs | Sort-Object Nom)
    $recent = @($pcs | Where-Object { $_.Compte -eq 'Actif' -and $null -ne $_.Jours -and $_.Jours -le 30 })
    Add-Section "Clients : PC présents dans l'AD mais absents de SCCM ($($pcs.Count))" $pcs -Red @{
        Nom = { $_.Compte -eq 'Actif' -and $null -ne $_.Jours -and $_.Jours -le 30 }; Jours = { $_.Compte -eq 'Actif' -and $null -ne $_.Jours -and $_.Jours -le 30 } } `
        -Note ("Ordinateurs du domaine $domName ($adTotal objets lus, $srvSkip serveurs exclus) dont le nom n'existe dans aucun enregistrement SCCM, triés par nom. " +
               "DerniereConnexion : attribut lastLogonTimestamp (répliqué avec jusqu'à 14 jours de retard). Jours : jours depuis cette connexion. " +
               "Rouge : compte actif connecté au domaine depuis moins de 30 jours (poste en service non géré). " +
               "Causes possibles : OU hors du périmètre de la découverte des systèmes AD, filtres de découverte (dernière connexion, mot de passe : tableau des seuils ci-dessus), enregistrement supprimé de SCCM, ordinateur obsolète à nettoyer dans l'AD.")
    if ($recent.Count) { Add-Finding ALERTE 'Clients' "$($recent.Count) PC de l'AD connectés depuis moins de 30 j sont absents de SCCM" }
    Add-Finding INFO 'Clients' "$($pcs.Count) PC de l'AD (domaine $domName) absents de SCCM"
}
#endregion

#region 7a. Paramètres client réellement appliqués
# Pour chaque poste, SCCM retient pour chaque groupe de paramètres (composant) le paramètre client le plus prioritaire
# (numéro le plus petit) qui le configure parmi ceux déployés sur ses regroupements ; à défaut, les paramètres par défaut.
Invoke-Check 'Paramètres client' -Tab 'Clients' {
    $all = @(Get-CimInstance -CimSession $ProvSession -Namespace $Ns -ClassName SMS_ClientSettings -ErrorAction Stop)
    $dev = @($all | Where-Object { [int]$_.Type -eq 1 } | Sort-Object { [int]$_.Priority })
    $nbUser = @($all | Where-Object { [int]$_.Type -eq 2 }).Count
    if (-not $dev.Count) { Add-Finding INFO 'Paramètres client' "Aucun paramètre client personnalisé pour les appareils : les paramètres par défaut s'appliquent à tous les postes"; return }
    $asg = @(Get-CimInstance -CimSession $ProvSession -Namespace $Ns -ClassName SMS_ClientSettingsAssignment)

    # Nom lisible d'un composant d'après sa classe (SMS_*Config) ; classe inconnue : nom de la classe découpé
    $names = @{
        SMS_PolicyAgentConfig = 'Stratégie client'; SMS_ConfigMgrClientAgentConfig = 'Agent ordinateur'; SMS_ClientRestartAgentConfig = "Redémarrage de l'ordinateur"
        SMS_HardwareInventoryAgentConfig = 'Inventaire matériel'; SMS_SoftwareInventoryAgentConfig = 'Inventaire logiciel'; SMS_SoftwareMeteringAgentConfig = 'Contrôle de logiciel'
        SMS_SoftwareUpdatesAgentConfig = 'Mises à jour logicielles'; SMS_RemoteToolsAgentConfig = 'Outils à distance'; SMS_PowerManagementAgentConfig = "Gestion de l'alimentation"
        SMS_EndpointProtectionAgentConfig = 'Endpoint Protection'; SMS_BITS2Config = 'Transfert intelligent en arrière-plan (BITS)'; SMS_ApplicationManagementAgentConfig = 'Déploiement logiciel'
        SMS_TargetingAgentConfig = 'Affinité entre utilisateur et appareil'; SMS_StateSystemConfig = "Messages d'état"; SMS_CloudAgentConfig = 'Services cloud'
        SMS_ClientResourcesConfig = 'Ressources du client'; SMS_BigGreenButtonConfig = 'Notification du client'; SMS_MobileDeviceAgentConfig = 'Inscription'
    }
    $label = { param([string]$Cls)
        if ($names.ContainsKey($Cls)) { return $names[$Cls] }
        switch -Regex ($Cls) {
            'Compliance|ConfigurationManagement|DCM' { return 'Paramètres de compatibilité' }
            'Cache'                                  { return 'Paramètres du cache client' }
            'SoftwareCenter'                         { return 'Centre logiciel' }
            'DeliveryOptimization'                   { return 'Optimisation de la distribution' }
            'Metered|NetworkCost'                    { return "Connexions Internet facturées à l'usage" }
            'Diagnostic|Telemetry|Analytics'         { return 'Données de diagnostic' }
        }
        (($Cls -replace '^SMS_', '' -replace '(Agent)?Config$', '') -creplace '(?<=[a-z])(?=[A-Z])', ' ') }

    # Composants de chaque paramètre (propriété différée AgentConfigurations : relecture de l'instance)
    $set = foreach ($c in $dev) {
        $full = try { Get-CimInstance -InputObject $c -ErrorAction Stop } catch { $c }
        $comp = @($full.AgentConfigurations | Where-Object { $_ } | ForEach-Object { & $label ([string]$_.CimSystemProperties.ClassName) } | Sort-Object -Unique)
        $col  = @($asg | Where-Object { [int]$_.ClientSettingsID -eq [int]$c.SettingsID })
        [pscustomobject]@{ Id = [int]$c.SettingsID; Priorite = [int]$c.Priority; Nom = [string]$c.Name; Comp = $comp
                           Colls = @($col | ForEach-Object { [string]$_.CollectionID }); NomsColl = @($col | ForEach-Object { [string]$_.CollectionName } | Sort-Object) }
    }
    $byId = @{}; foreach ($x in $set) { $byId[$x.Id] = $x }

    # Paramètres déployés sur chaque client actif (via ses regroupements)
    $tot   = [int](Invoke-Sql 'SELECT COUNT(*) AS N FROM v_R_System WHERE Client0 = 1 AND ISNULL(Obsolete0,0) = 0 AND ISNULL(Decommissioned0,0) = 0').N
    $colls = @($set | ForEach-Object { $_.Colls } | Sort-Object -Unique)
    $setOf = @{}
    if ($colls.Count) {
        $sByColl = @{}; foreach ($x in $set) { foreach ($cid in $x.Colls) { if (-not $sByColl.ContainsKey($cid)) { $sByColl[$cid] = @() }; $sByColl[$cid] += $x.Id } }
        foreach ($r in (Invoke-Sql @"
SELECT DISTINCT fcm.CollectionID, fcm.ResourceID FROM v_FullCollectionMembership fcm
JOIN v_R_System s ON s.ResourceID = fcm.ResourceID AND s.Client0 = 1 AND ISNULL(s.Obsolete0,0) = 0 AND ISNULL(s.Decommissioned0,0) = 0
WHERE fcm.CollectionID IN ($(ConvertTo-SqlList $colls))
"@)) {
            $rid = [int]$r.ResourceID
            if (-not $setOf.ContainsKey($rid)) { $setOf[$rid] = New-Object System.Collections.Generic.HashSet[int] }
            foreach ($sid in $sByColl[[string]$r.CollectionID]) { [void]$setOf[$rid].Add($sid) }
        }
    }

    # Paramètre gagnant par composant et par poste ; masquages (paramètre ciblé mais supplanté par un plus prioritaire)
    $comps = @($set | ForEach-Object { $_.Comp } | Sort-Object -Unique)
    $win = @{}; $tgt = @{}; $mask = @{}; $anyWin = @{}
    # Calcul par combinaison de paramètres (peu nombreuses), pondéré par le nombre de postes concernés
    $sigs = @{}
    foreach ($rid in $setOf.Keys) { $k = (@($setOf[$rid]) | Sort-Object) -join ','; $sigs[$k] = [int]$sigs[$k] + 1 }
    foreach ($sig in $sigs.Keys) {
        $cnt  = $sigs[$sig]
        $list = @($sig.Split(',') | ForEach-Object { $byId[[int]$_] } | Sort-Object Priorite)
        foreach ($x in $list) { $tgt[$x.Id] = [int]$tgt[$x.Id] + $cnt }
        $wonHere = @{}
        foreach ($cp in $comps) {
            $w = $list | Where-Object { $_.Comp -contains $cp } | Select-Object -First 1
            $k = "$cp|$(if ($w) { $w.Id } else { 0 })"
            $win[$k] = [int]$win[$k] + $cnt
            if (-not $w) { continue }
            $wonHere[$w.Id] = $true
            foreach ($l in ($list | Where-Object { $_.Comp -contains $cp -and $_.Id -ne $w.Id })) { $mk = "$cp`t$($l.Id)`t$($w.Id)"; $mask[$mk] = [int]$mask[$mk] + $cnt }
        }
        foreach ($id in $wonHere.Keys) { $anyWin[$id] = [int]$anyWin[$id] + $cnt }
    }
    $rest = [math]::Max($tot - $setOf.Count, 0)   # clients sans paramètre personnalisé : tout par défaut
    foreach ($cp in $comps) { $win["$cp|0"] = [int]$win["$cp|0"] + $rest }

    # Liste des paramètres, du plus prioritaire au moins prioritaire, puis les paramètres par défaut
    # Composant en gras ; entre parenthèses, nombre de postes et regroupements du paramètre plus prioritaire qui le remplace
    $collsOf = { param($Ids) $c = New-Object System.Collections.Generic.List[string]; foreach ($i in $Ids) { foreach ($n in $byId[[int]$i].NomsColl) { if (-not $c.Contains($n)) { $c.Add($n) } } }; ,$c }
    $fmtComp = { param([string]$Cp, [int]$N, $Colls)
        if ($N -le 0) { return "**$Cp**" }
        $cl = @($Colls)
        "**$Cp** (ne s'applique pas pour $N poste$(if ($N -gt 1) { 's' }) : " + (($cl | Select-Object -First 3) -join ', ') + $(if ($cl.Count -gt 3) { ', ...' }) + ')' }
    $list = foreach ($x in $set) {
        $txt = foreach ($cp in $x.Comp) {
            $n = 0; $wins = @()
            foreach ($k in $mask.Keys) { if ($k.StartsWith("$cp`t$($x.Id)`t")) { $n += $mask[$k]; $wins += [int]$k.Split("`t")[2] } }
            & $fmtComp $cp $n (& $collsOf $wins)
        }
        [pscustomobject]@{
            Priorite      = $x.Priorite
            Parametre     = $x.Nom
            Regroupements = if ($x.NomsColl.Count) { (($x.NomsColl | Select-Object -First 6) -join "`n") + $(if ($x.NomsColl.Count -gt 6) { "`n... (+$($x.NomsColl.Count - 6))" }) } else { 'Non déployé' }
            PostesCibles  = [int]$tgt[$x.Id]
            Composants    = @($txt) -join "`n"
            _Effet        = [int]$anyWin[$x.Id]
            _Masques      = @($x.Comp | Where-Object { [int]$tgt[$x.Id] -gt 0 -and [int]$win["$_|$($x.Id)"] -eq 0 })
        }
    }
    # Paramètres par défaut : tous les groupes de paramètres de la console (et ceux vus dans les paramètres personnalisés)
    $allComp = @('Affinité entre utilisateur et appareil', 'Agent ordinateur', 'Centre logiciel', "Connexions Internet facturées à l'usage", 'Contrôle de logiciel',
                 'Déploiement logiciel', 'Endpoint Protection', "Gestion de l'alimentation", 'Inscription', 'Inventaire logiciel', 'Inventaire matériel', "Messages d'état",
                 'Mises à jour logicielles', 'Optimisation de la distribution', 'Outils à distance', 'Paramètres de compatibilité', 'Paramètres du cache client',
                 "Redémarrage de l'ordinateur", 'Services cloud', 'Stratégie client', 'Transfert intelligent en arrière-plan (BITS)') + $comps | Sort-Object -Unique
    $defTxt = foreach ($cp in $allComp) {
        $wins = @($set | Where-Object { [int]$win["$cp|$($_.Id)"] -gt 0 } | ForEach-Object { $_.Id })
        $n = if ($comps -contains $cp) { $tot - [int]$win["$cp|0"] } else { 0 }   # composant configuré par aucun paramètre personnalisé : défaut partout
        & $fmtComp $cp $n (& $collsOf $wins)
    }
    $defPrio = try { [int](@(Get-CimInstance -CimSession $ProvSession -Namespace $Ns -ClassName SMS_ClientSettingsDefault -ErrorAction Stop)[0].Priority) } catch { 10000 }
    if (-not $defPrio) { $defPrio = 10000 }
    $list = @($list) + [pscustomobject]@{
        Priorite      = $defPrio
        Parametre     = 'Paramètres client par défaut'
        Regroupements = 'Tous les clients'
        PostesCibles  = $tot
        Composants    = @($defTxt) -join "`n"
        _Effet        = $tot
        _Masques      = @()
    }
    Add-Section 'Clients : paramètres client (appareils)' $list -Before 'Clients : espace libre' -Red @{
        Regroupements = { $_.Regroupements -eq 'Non déployé' }; PostesCibles = { $_.PostesCibles -eq 0 }
        Composants    = { $_.PostesCibles -gt 0 -and $_._Effet -eq 0 } } `
        -Note ("Du plus prioritaire (numéro le plus petit) au moins prioritaire. Pour chaque composant, un poste applique le paramètre le plus prioritaire qui configure ce composant " +
               "parmi ceux déployés sur ses regroupements. Les paramètres par défaut s'appliquent à tous les clients, pour chaque composant qu'aucun paramètre personnalisé déployé sur le poste ne configure. " +
               "« ne s'applique pas pour N postes : regroupements » : postes ciblés sur lesquels un paramètre plus prioritaire, déployé sur ces regroupements, configure le même composant. Composants en rouge : paramètre sans aucun effet. " +
               "PostesCibles : clients actifs ($tot au total) membres d'au moins un regroupement ciblé. Certains réglages se cumulent au lieu de se remplacer (types de fichiers de l'inventaire logiciel). " +
               "Pour un poste précis : console, nœud Appareils, Paramètres client > Paramètres client résultants." +
               $(if ($nbUser) { " $nbUser paramètre(s) client utilisateur non pris en compte ici." } else { '' }))
    foreach ($x in ($list | Where-Object { $_.Parametre -ne 'Paramètres client par défaut' })) {
        if ($x.Regroupements -eq 'Non déployé') { Add-Finding INFO 'Paramètres client' "'$($x.Parametre)' (priorité $($x.Priorite)) n'est déployé sur aucun regroupement" }
        elseif ($x.PostesCibles -gt 0 -and $x._Effet -eq 0) { Add-Finding ALERTE 'Paramètres client' "'$($x.Parametre)' (priorité $($x.Priorite)) ne s'applique sur aucun poste : tous ses composants sont remplacés par des paramètres plus prioritaires" }
        elseif ($x._Masques.Count) { Add-Finding INFO 'Paramètres client' "'$($x.Parametre)' : composant(s) sans effet, remplacés sur tous ses postes par un paramètre plus prioritaire : $($x._Masques -join ', ')" }
    }
}
#endregion

#region 7b. Parc matériel
Invoke-Check 'Parc matériel' -Tab 'Matériel' {
    # Inventaire matériel des postes de travail : seules les classes et colonnes réellement collectées sont interrogées
    # Agg : somme sur toutes les lignes du poste ; Opt : classe facultative, non signalée si absente
    $spec = @(
        @{ A = 'cs';   V = 'v_GS_COMPUTER_SYSTEM';         Cols = [ordered]@{ Constructeur = 'Manufacturer0'; ModeleBrut = 'Model0' } },
        @{ A = 'csp';  V = 'v_GS_COMPUTER_SYSTEM_PRODUCT'; Cols = [ordered]@{ ModeleVersion = 'Version0' } },
        @{ A = 'cpu';  V = 'v_GS_PROCESSOR';               Cols = [ordered]@{ CPU = 'Name0' } },
        @{ A = 'mem';  V = 'v_GS_X86_PC_MEMORY';           Cols = [ordered]@{ RamKo = 'TotalPhysicalMemory0' } },
        @{ A = 'pm';   V = 'v_GS_PHYSICAL_MEMORY';         Cols = [ordered]@{ RamBarrettes = 'Capacity0' }; Agg = $true; Opt = $true },
        @{ A = 'dk';   V = 'v_GS_DISK';                    Cols = [ordered]@{ DisqueMo = 'Size0'; DisqueModele = 'Model0' }; Ordre = 'Index0' },
        @{ A = 'tpm';  V = 'v_GS_TPM';                     Cols = [ordered]@{ TPM = 'SpecVersion0' } },
        @{ A = 'enc';  V = 'v_GS_SYSTEM_ENCLOSURE';        Cols = [ordered]@{ Chassis = 'ChassisTypes0' } },
        @{ A = 'bios'; V = 'v_GS_PC_BIOS';                 Cols = [ordered]@{ BIOS = 'SMBIOSBIOSVersion0' } },
        @{ A = 'fw';   V = 'v_GS_FIRMWARE';                Cols = [ordered]@{ UEFI = 'UEFI0'; SecureBoot = 'SecureBoot0' } },
        @{ A = 'ws';   V = 'v_GS_WORKSTATION_STATUS';      Cols = [ordered]@{ DernierInventaire = 'LastHWScan' } })
    $have = @{}
    $ids  = ($spec | ForEach-Object { "OBJECT_ID('dbo.$($_.V)')" }) -join ', '
    foreach ($r in (Invoke-Sql "SELECT OBJECT_NAME(object_id) AS V, name AS C FROM sys.columns WHERE object_id IN ($ids)")) { $have["$($r.V)|$($r.C)"] = $true }
    $sel = New-Object System.Collections.Generic.List[string]
    $app = New-Object System.Collections.Generic.List[string]
    $missing = New-Object System.Collections.Generic.List[string]
    foreach ($s in $spec) {
        $ok = @($s.Cols.Values | Where-Object { $have["$($s.V)|$_"] })
        if ($ok.Count) {
            if ($s.Agg) { $cols = ($ok | ForEach-Object { "SUM(TRY_CAST([$_] AS float)) AS [$_]" }) -join ', '; $ord = '' }
            else {
                $cols = ($ok | ForEach-Object { "[$_]" }) -join ', '
                $ord  = if ($s.Ordre -and $have["$($s.V)|$($s.Ordre)"]) { "ORDER BY [$($s.Ordre)]" } else { '' }
                $cols = "TOP 1 $cols"
            }
            $app.Add("OUTER APPLY (SELECT $cols FROM $($s.V) WHERE ResourceID = s.ResourceID $ord) $($s.A)")
        }
        foreach ($k in @($s.Cols.Keys)) {
            $c = $s.Cols[$k]
            if ($have["$($s.V)|$c"]) { $sel.Add("$($s.A).[$c] AS $k") } else { $sel.Add("NULL AS $k"); if (-not $s.Opt) { $missing.Add("$($s.V).$c") } }
        }
    }
    $raw = @(Invoke-Sql @"
SELECT s.ResourceID, s.Netbios_Name0 AS Poste, s.Build01 AS Build, $($sel -join ', ')
FROM v_R_System s
$($app -join "`n")
WHERE s.Client0 = 1 AND ISNULL(s.Obsolete0,0) = 0 AND ISNULL(s.Decommissioned0,0) = 0
  AND ISNULL(s.Operating_System_Name_and0,'') NOT LIKE '%Server%'
"@)
    $hasInv       = [bool]$have['v_GS_WORKSTATION_STATUS|LastHWScan']
    $tpmCollected = [bool]($raw | Where-Object { $_.TPM } | Select-Object -First 1)
    $invLimit     = (Get-Date).AddDays(-30)

    # Lenovo : nom commercial (champ Version) par type de machine (4 premiers caractères du modèle), repris pour les postes où il est vide
    $isName = { param($v, $code) $v -and $v -ne $code -and $v -notmatch '^(Lenovo|None|INVALID|Default string|System Version|To be filled.*|0+)$' }
    $lenovoName = @{}
    $raw | Where-Object { (Get-Manufacturer $_.Constructeur) -eq 'Lenovo' -and ([string]$_.ModeleBrut).Trim().Length -ge 4 } |
        Group-Object { ([string]$_.ModeleBrut).Trim().Substring(0, 4).ToUpper() } | ForEach-Object {
            $n = @($_.Group | ForEach-Object { ([string]$_.ModeleVersion).Trim() } | Where-Object { & $isName $_ '' } | Group-Object | Sort-Object Count -Descending)
            if ($n.Count) { $lenovoName[$_.Name] = $n[0].Name }
        }

    # Caractéristiques par poste
    $dev = foreach ($r in $raw) {
        $man  = Get-Manufacturer $r.Constructeur
        $code = ([string]$r.ModeleBrut).Trim()
        $ver  = ([string]$r.ModeleVersion).Trim()
        $mtm  = if ($man -eq 'Lenovo' -and $code.Length -ge 4) { $code.Substring(0, 4).ToUpper() } else { $null }
        $mod  = if ($mtm -and (& $isName $ver $code)) { $ver } elseif ($mtm -and $lenovoName[$mtm]) { $lenovoName[$mtm] } elseif ($code) { $code } else { 'Inconnu' }
        # RAM installée : somme des barrettes si collectée (en Mo), sinon mémoire visible par Windows ramenée à la taille standard
        $ram  = if ($r.RamBarrettes) { $v = [double]$r.RamBarrettes; if ($v -gt 1e7) { $v / 1GB } else { $v / 1024 } } elseif ($r.RamKo) { [double]$r.RamKo / 1MB } else { $null }
        [pscustomobject]@{
            Poste        = $r.Poste
            Cle          = "$man|$mod"
            Constructeur = $man
            Modele       = $mod
            Reference    = $mtm
            Type         = Get-ChassisType $r.Chassis
            CPU          = Format-CpuName $r.CPU
            CpuOk        = Test-W11Cpu $r.CPU
            RamGo        = Get-StandardRam $ram
            DisqueGo     = if ($r.DisqueMo) { [math]::Round([double]$r.DisqueMo * 1MB / 1e9) } else { $null }
            SSD          = [string]$r.DisqueModele -match 'SSD|NVMe|Solid State'
            TPM          = if ([string]$r.TPM -match '^\s*(\d+(\.\d+)?)') { $Matches[1] } else { $null }
            UEFI         = $r.UEFI
            SecureBoot   = Format-Share @($r.SecureBoot)
            BIOS         = $r.BIOS
            W11          = [string]$r.Build -match '^\d+\.\d+\.(\d+)' -and [int]$Matches[1] -ge 22000
            Inventaire   = $r.DernierInventaire
            Compat       = $null
            Raisons      = @()
        }
    }
    $tpm2 = @{}; foreach ($d in $dev) { if ($d.TPM -and [double]$d.TPM -ge 2) { $tpm2[$d.Cle] = $true } }

    # Compatibilité Windows 11 par poste (exigences Microsoft)
    foreach ($d in $dev) {
        $why = New-Object System.Collections.Generic.List[string]
        $unk = New-Object System.Collections.Generic.List[string]
        $oldInv = if (-not $hasInv) { $null } elseif (-not $d.Inventaire) { 'aucun inventaire matériel reçu' } elseif ($d.Inventaire -lt $invLimit) { 'inventaire matériel de plus de 30 j' } else { $null }
        if ($d.CpuOk -eq $false) { $why.Add('CPU non pris en charge') }
        elseif ($null -eq $d.CpuOk) {
            if ($d.CPU) { $unk.Add("CPU non reconnu par le script : $($d.CPU)") }
            elseif ($oldInv) { $unk.Add("CPU inconnu : $oldInv") } else { $unk.Add('CPU absent de l''inventaire') }
        }
        if ($d.TPM) {
            if ([double]$d.TPM -lt 2) {
                $why.Add($(if ($tpm2[$d.Cle]) { 'TPM 1.2 (d''autres postes du modèle sont en 2.0 : mise à jour du firmware TPM possible)' } else { 'TPM 1.2' }))
            }
        }
        elseif (-not $tpmCollected) { $unk.Add('TPM non collecté par l''inventaire') }
        elseif ($oldInv)            { $unk.Add("TPM inconnu : $oldInv") }
        elseif ($tpm2[$d.Cle])      { $unk.Add('TPM non remonté alors que le modèle a un TPM 2.0 : désactivé dans le BIOS ?') }
        else                        { $unk.Add('Aucun TPM remonté : absent ou désactivé dans le BIOS') }
        if ($null -eq $d.RamGo)        { $unk.Add('RAM inconnue') }
        elseif ($d.RamGo -lt 4)        { $why.Add('RAM < 4 Go') }
        if ($null -ne $d.DisqueGo -and $d.DisqueGo -lt 64) { $why.Add('Disque < 64 Go') }
        if ($null -ne $d.UEFI -and -not [int]$d.UEFI) { $unk.Add('Démarrage en BIOS hérité : passer en UEFI (MBR2GPT)') }
        $d.Compat  = if ($d.W11) { 'Oui' } elseif ($why.Count) { 'Non' } elseif ($unk.Count) { 'A vérifier' } else { 'Oui' }
        $d.Raisons = if ($d.W11) { @() } elseif ($why.Count) { @($why) } else { @($unk) }
    }

    # Une ligne par modèle et valeur de RAM ; Secure Boot détaillé dans la cellule quand il diffère entre les postes
    $fmtWhy = { param($list, $prop) (@($list | ForEach-Object { $_.$prop } | Group-Object | Sort-Object Count -Descending | ForEach-Object { "$($_.Name) ($($_.Count))" })) -join ', ' }
    $fmtCompat = { param($g, $state, $reasons)
        $n  = $g.Count
        $ok = @($g | Where-Object $state -eq 'Oui').Count
        $ko = @($g | Where-Object $state -eq 'Non')
        $uk = @($g | Where-Object $state -eq 'A vérifier')
        if ($ok -eq $n) { return 'Oui' }
        if ($ko.Count -eq $n) { return 'Non : ' + (& $fmtWhy $ko $reasons) }
        $parts = @("$ok/$n compatibles")
        if ($ko.Count) { $parts += "$($ko.Count) non compatibles : $(& $fmtWhy $ko $reasons)" }
        if ($uk.Count) { $parts += "$($uk.Count) à vérifier : $(& $fmtWhy $uk $reasons)" }
        $(if ($ko.Count) { 'Partiel : ' } else { 'À vérifier : ' }) + ($parts -join ' ; ')
    }
    $colTech = 'CompatibleW11'
    $modelSize = @{}; $dev | Group-Object Cle | ForEach-Object { $modelSize[$_.Name] = $_.Count }
    $sbOrder = @{ 'Non' = 0; 'Oui' = 1 }
    $models = $dev | Group-Object Cle, RamGo | ForEach-Object {
        $g = @($_.Group); $n = $g.Count
        $ssd = @($g | Where-Object SSD).Count
        $sbG = @($g | Group-Object { if ($_.SecureBoot) { $_.SecureBoot } else { 'n/d' } } | Sort-Object { if ($sbOrder.ContainsKey($_.Name)) { $sbOrder[$_.Name] } else { 2 } })
        [pscustomobject][ordered]@{
            Constructeur  = $g[0].Constructeur
            Modele        = $g[0].Modele
            Reference     = (@($g.Reference | Where-Object { $_ } | Sort-Object -Unique) -join ', ')
            Type          = Get-Majority $g.Type
            Postes        = $n
            CPU           = Get-Majority $g.CPU
            RAM           = if ($null -ne $g[0].RamGo) { "$($g[0].RamGo) Go" } else { 'n/d' }
            Disque        = (@((Format-Range $g.DisqueGo 'Go'), $(if ($ssd -eq $n) { 'SSD' } elseif ($ssd) { "($ssd SSD)" })) | Where-Object { $_ }) -join ' '
            TPM           = (@($g.TPM | Where-Object { $_ } | Sort-Object -Unique) -join ' / ')
            UEFI          = Format-Share $g.UEFI
            SecureBoot    = if ($sbG.Count -eq 1) { $sbG[0].Name } else { ($sbG | ForEach-Object { "SecureBoot = $($_.Name) ($($_.Count) poste$(if ($_.Count -gt 1) { 's' }))" }) -join "`n" }
            BIOS          = Get-Majority $g.BIOS
            EnW11         = @($g | Where-Object W11).Count
            $colTech      = & $fmtCompat $g 'Compat' 'Raisons'
            _Tri          = $modelSize[$g[0].Cle]
            _Ram          = if ($null -ne $g[0].RamGo) { $g[0].RamGo } else { -1 }
        }
    } | Sort-Object @{ e = '_Tri'; Descending = $true }, Constructeur, Modele, _Ram | Select-Object * -ExcludeProperty _Tri, _Ram

    $tot = @($dev).Count
    $nb  = { param($sb) @($dev | Where-Object $sb).Count }
    $syn = foreach ($l in @(
            @('Postes de travail inventoriés', $tot),
            @('Modèles différents', @($dev | Group-Object Cle).Count),
            @('Déjà en Windows 11', (& $nb { $_.W11 })),
            @('Compatibles Windows 11 (estimation)', (& $nb { $_.Compat -eq 'Oui' })),
            @('Non compatibles Windows 11', (& $nb { $_.Compat -eq 'Non' })),
            @('Compatibilité Windows 11 à vérifier', (& $nb { $_.Compat -eq 'A vérifier' })))) {
        [pscustomobject]@{ Indicateur = $l[0]; Postes = [int]$l[1]; Pct = if ($tot -and $l[0] -ne 'Modèles différents') { [math]::Round([int]$l[1] / $tot * 100, 1) } else { $null } }
    }
    Add-Section 'Matériel : synthèse' $syn -Red @{
        Postes = { $_.Indicateur -match '^Non compatibles' -and $_.Postes -gt 0 }
        Pct    = { $_.Indicateur -match '^Non compatibles' -and $_.Postes -gt 0 } }
    $redModel = @{
        TPM        = { $_.TPM -match '^1\.' }
        UEFI       = { $_.UEFI -eq 'Non' }
        SecureBoot = { $_.SecureBoot -match '^Non$|= Non' }
        RAM        = { $_.RAM -match '^(\d+)' -and [int]$Matches[1] -lt 4 } }
    $redModel[$colTech] = [scriptblock]::Create("`$_.'$colTech' -match '^(Non|Partiel)'")
    Add-Section 'Matériel : modèles de postes' $models -Red $redModel -Merge Constructeur, Modele, Reference, Type -MergeKey Constructeur, Modele `
        -Note ("Postes de travail clients actifs, une ligne par modèle et quantité de RAM ; les colonnes Constructeur à Type sont fusionnées pour les variantes d'un même modèle. SecureBoot : état commun aux postes de la ligne, ou nombre de postes par état s'il diffère (rouge si au moins un poste sans Secure Boot). Modèle : nom commercial pour Lenovo (champ Version, repris d'un autre poste du même type de machine s'il est vide), modèle constructeur sinon. " +
               "Reference : types de machine Lenovo regroupés sous ce nom. RAM : mémoire installée (somme des barrettes si la classe Mémoire physique est collectée, sinon mémoire vue par Windows arrondie à la taille standard). " +
               "Disque : plage observée (disque principal, SSD si son modèle l'indique). TPM : versions présentes. UEFI : Oui, Non ou nombre de postes concernés. BIOS : version la plus fréquente.`n" +
               "$colTech : exigences Microsoft (processeur Intel 8e génération ou plus / AMD Ryzen 2000 hors APU ou plus, TPM 2.0, 4 Go de RAM, 64 Go de disque), un poste déjà en Windows 11 est considéré compatible. " +
               "Entre parenthèses : nombre de postes par raison. Estimation à confirmer avec la liste officielle des processeurs pris en charge." +
               $(if ($missing.Count) { "`nColonnes non collectées par l'inventaire (laissées vides) : $($missing -join ', ')." } else { '' }))

    # Détail des postes dont la compatibilité n'a pas pu être établie
    $maxRows = 300
    $chk = @($dev | Where-Object { $_.Compat -eq 'A vérifier' } | Sort-Object Modele, Poste)
    Add-Section 'Matériel : postes à vérifier' ($chk | Select-Object -First $maxRows Poste, Constructeur, Modele, CPU,
            @{n = 'RAM'; e = { if ($null -ne $_.RamGo) { "$($_.RamGo) Go" } } }, TPM,
            @{n = 'UEFI'; e = { if ($null -eq $_.UEFI) { $null } else { [bool][int]$_.UEFI } } }, @{n = 'DernierInventaire'; e = { $_.Inventaire } },
            @{n = 'Raison'; e = { $_.Raisons -join ' ; ' } }) -Red @{
            DernierInventaire = { $hasInv -and (-not $_.DernierInventaire -or $_.DernierInventaire -lt $invLimit) } } `
        -Note ("Postes dont la compatibilité dépend d'une information absente ou à corriger. DernierInventaire : dernier inventaire matériel reçu (en rouge au-delà de 30 j). " +
               "TPM non remonté sur un modèle qui a un TPM 2.0 : vérifier qu'il est activé dans le BIOS (Security Chip / PTT / fTPM), puis relancer un inventaire matériel." +
               $(if ($chk.Count -gt $maxRows) { " Liste limitée à $maxRows postes sur $($chk.Count)." } else { '' }))

    $noW11  = & $nb { $_.Compat -eq 'Non' }
    if ($noW11) { Add-Finding ALERTE 'Matériel' "$noW11 postes non compatibles Windows 11 (exigences Microsoft)" }
    if ($chk.Count) { Add-Finding INFO 'Matériel' "$($chk.Count) postes à vérifier pour Windows 11 (détail dans l'onglet Matériel)" }
    if (-not $tpmCollected) { Add-Finding ALERTE 'Matériel' "Aucun TPM dans l'inventaire : activer la classe Win32_Tpm dans les paramètres client (inventaire matériel)" }
    if ($missing.Count) { Add-Finding INFO 'Matériel' "Classes d'inventaire non collectées : $($missing -join ', ')" }
}
#endregion

#region 8. Messages d'état
Invoke-Check "Messages d'état" -Tab "Messages d'état" {
    $msg = Invoke-Sql @"
;WITH g AS (
    SELECT TOP ($Top) Component, MessageID, Severity, COUNT(*) AS Nb, COUNT(DISTINCT MachineName) AS NbMachines, MAX(Time) AS Dernier,
           MAX(ModuleName) AS ModuleName, MAX(RecordID) AS LastRec
    FROM v_StatusMessage
    WHERE Time > DATEADD(day, -$Days, GETUTCDATE()) AND Severity IN (-1073741824, -2147483648)
    GROUP BY Component, MessageID, Severity
    ORDER BY COUNT(*) DESC)
SELECT g.Component, g.MessageID, g.Severity, g.ModuleName, g.LastRec,
       CASE g.Severity WHEN -1073741824 THEN 'Erreur' ELSE 'Avertissement' END AS Severite,
       g.Nb, g.NbMachines, g.Dernier
FROM g
ORDER BY g.Nb DESC
"@ -Utc 'Dernier'
    # Détails : texte complet du message le plus récent de chaque ligne (paramètres insérés)
    $insBy = @{}
    $recs = @($msg | Where-Object { $_.LastRec } | ForEach-Object { [int64]$_.LastRec })
    if ($recs.Count) {
        Invoke-Sql "SELECT RecordID, InsStrIndex, InsStrValue FROM v_StatMsgInsStrings WHERE RecordID IN ($($recs -join ',')) ORDER BY RecordID, InsStrIndex" | ForEach-Object {
            $k = [int64]$_.RecordID
            if (-not $insBy.ContainsKey($k)) { $insBy[$k] = New-Object System.Collections.Generic.List[string] }
            $insBy[$k].Add([string]$_.InsStrValue)
        }
    }
    foreach ($m in $msg) {
        $ins = if ($m.LastRec -and $insBy.ContainsKey([int64]$m.LastRec)) { $insBy[[int64]$m.LastRec].ToArray() } else { @() }
        $txt = Add-ErrorHint (Get-StatusText $m.ModuleName $m.MessageID $m.Severity $ins)
        if ($txt -and $txt.Length -gt 500) { $txt = $txt.Substring(0, 500) + '...' }
        $m | Add-Member NoteProperty Details $txt -Force
    }
    # Part du parc : postes avec client actif (hors obsolètes et mis hors service)
    $fleet = [int](Invoke-Sql 'SELECT COUNT(*) AS N FROM v_R_System WHERE Client0 = 1 AND ISNULL(Obsolete0,0) = 0 AND ISNULL(Decommissioned0,0) = 0').N
    $msg = @($msg | Select-Object Component, MessageID, Severite, Nb, NbMachines,
        @{n = 'Parc_Pct'; e = { if ($fleet) { [math]::Round($_.NbMachines / $fleet * 100, 1) } } }, Dernier, @{n = 'Détails'; e = { $_.Details } })
    Add-Section "Messages d'état : top $Top erreurs / avertissements sur $Days j" $msg -Red @{
        Severite   = { $_.Severite -eq 'Erreur' }
        NbMachines = { $_.NbMachines -gt 50 }
        Parc_Pct   = { ($_.Severite -eq 'Erreur' -and $_.Parc_Pct -gt 5) -or ($_.Severite -eq 'Avertissement' -and $_.Parc_Pct -gt 10) } } `
        -Note ("NbMachines en rouge au-delà de 50 machines concernées. Parc_Pct : part des $fleet postes clients concernés, en rouge au-delà de 5 % pour une erreur et de 10 % pour un avertissement. " +
               "Détails : texte du message le plus récent, traduit avec les fichiers de messages du serveur de site (sinon, paramètres bruts du message).")
    # Messages présents sur une part importante du parc, même hors du top : erreurs > 5 % (CRITIQUE), avertissements > 10 % (ALERTE)
    if ($fleet) {
        foreach ($lv in @(@(-1073741824, 5, 'CRITIQUE', 'erreur'), @(-2147483648, 10, 'ALERTE', 'avertissement'))) {
            $seuil = [math]::Floor($fleet * $lv[1] / 100)
            $wide = @(Invoke-Sql @"
SELECT Component, MessageID, ModuleName, COUNT(*) AS Nb, COUNT(DISTINCT MachineName) AS NbMachines, MAX(RecordID) AS LastRec
FROM v_StatusMessage
WHERE Time > DATEADD(day, -$Days, GETUTCDATE()) AND Severity = $($lv[0])
GROUP BY Component, MessageID, ModuleName
HAVING COUNT(DISTINCT MachineName) > $seuil
ORDER BY NbMachines DESC
"@)
            foreach ($w in $wide) {
                $ins = @(Invoke-Sql "SELECT InsStrValue FROM v_StatMsgInsStrings WHERE RecordID = $([int64]$w.LastRec) ORDER BY InsStrIndex" | ForEach-Object { [string]$_.InsStrValue })
                $txt = Add-ErrorHint (Get-StatusText $w.ModuleName $w.MessageID $lv[0] $ins)
                if ($txt -and $txt.Length -gt 300) { $txt = $txt.Substring(0, 300) + '...' }
                Add-Finding $lv[2] "Messages d'état" ("$($w.Component) / ID $($w.MessageID) : $($lv[3]) sur $($w.NbMachines) machines ($([math]::Round($w.NbMachines / $fleet * 100, 1)) % du parc) en $Days j" + $(if ($txt) { " : $txt" } else { '' }))
            }
        }
    }
    foreach ($m in ($msg | Where-Object { $_.Severite -eq 'Erreur' -and -not ($_.Parc_Pct -gt 5) } | Select-Object -First 3)) {
        Add-Finding INFO "Messages d'état" "$($m.Component) / ID $($m.MessageID) : $($m.Nb) occurrences sur $($m.NbMachines) machine(s)"
    }
}
#endregion

#region 9. Masterisation
Invoke-Check 'Masterisation (séquences de tâches)' -Tab 'Masterisation' {
    $tsFilter = @"
FROM v_ClientAdvertisementStatus cas
JOIN v_Advertisement a ON a.AdvertisementID = cas.AdvertisementID
JOIN v_Package p ON p.PackageID = a.PackageID AND p.PackageType = 4
WHERE cas.LastStatusTime > DATEADD(day, -$Days, GETUTCDATE())
"@
    $ts = Invoke-Sql @"
SELECT a.AdvertisementID, p.Name AS SequenceTaches, a.CollectionID,
       SUM(CASE WHEN cas.LastStateName = 'Succeeded' THEN 1 ELSE 0 END) AS Reussis,
       SUM(CASE WHEN cas.LastStateName = 'Failed' THEN 1 ELSE 0 END) AS Echecs,
       SUM(CASE WHEN ISNULL(cas.LastStateName,'') NOT IN ('Succeeded','Failed') THEN 1 ELSE 0 END) AS Autres,
       COUNT(*) AS Total
$tsFilter
GROUP BY a.AdvertisementID, p.Name, a.CollectionID
ORDER BY Total DESC
"@ | Select-Object *, @{n = 'TauxReussite_Pct'; e = { if ($_.Reussis + $_.Echecs) { [math]::Round($_.Reussis / ($_.Reussis + $_.Echecs) * 100, 1) } else { $null } } }
    $ok = [int]($ts | Measure-Object Reussis -Sum).Sum
    $ko = [int]($ts | Measure-Object Echecs -Sum).Sum
    $rate = if ($ok + $ko) { [math]::Round($ok / ($ok + $ko) * 100, 1) } else { $null }
    Add-Section "Masterisation : par déploiement de TS sur $Days j" $ts -Red @{ TauxReussite_Pct = { $null -ne $_.TauxReussite_Pct -and $_.TauxReussite_Pct -lt 90 } } `
        -Note "Réussis / Echecs : dernier état connu de chaque poste ciblé, mis à jour dans les $Days derniers jours. Rouge sous 90 % de réussite."

    $steps = Invoke-Sql @"
SELECT TOP ($Top) ActionName AS Etape, ExitCode, COUNT(*) AS Nb, COUNT(DISTINCT ResourceID) AS NbPostes, MAX(ExecutionTime) AS Dernier
FROM v_TaskExecutionStatus
WHERE ExitCode <> 0 AND ExecutionTime > DATEADD(day, -$Days, GETUTCDATE())
GROUP BY ActionName, ExitCode
ORDER BY Nb DESC
"@ -Utc 'Dernier'
    Add-Section "Masterisation : étapes en erreur (inclut 'continuer en cas d'erreur')" ($steps | Select-Object Etape, @{n = 'Code'; e = { ConvertTo-Hex $_.ExitCode } },
        @{n = 'Signification'; e = { Get-ErrorText (ConvertTo-Hex $_.ExitCode) } }, Nb, NbPostes, Dernier)

    if ($null -ne $rate) {
        $lvl = if ($rate -lt 75) { 'CRITIQUE' } elseif ($rate -lt 90) { 'ALERTE' } else { 'OK' }
        Add-Finding $lvl 'Masterisation' "$ok réussies / $ko en échec sur $Days j ($rate %)"
    } else { Add-Finding INFO 'Masterisation' "Aucune exécution de TS sur $Days j" }
}
#endregion

#region 9b. Images OS des masters
Invoke-Check 'Images OS des masters' -Tab 'Masterisation' {
    # Images OS (WIM) et paquets de mise à niveau référencés par au moins une séquence de tâches
    $refs = @(Invoke-Sql @"
SELECT r.RefPackageID AS PackageID, ts.Name AS TS,
       CASE WHEN EXISTS (SELECT 1 FROM v_Advertisement a WHERE a.PackageID = ts.PackageID) THEN 1 ELSE 0 END AS Deployee
FROM v_TaskSequencePackageReferences r
JOIN v_TaskSequencePackage ts ON ts.PackageID = r.PackageID
"@)
    $imgs = @(Get-CimInstance -CimSession $ProvSession -Namespace $Ns -ClassName SMS_ImageInformation -Filter 'ObjectType = 18 OR ObjectType = 14' |
              Group-Object PackageID | ForEach-Object { $_.Group[0] } | Where-Object { $refs.PackageID -contains $_.PackageID })

    # Maintenance planifiée (mises à jour hors connexion) : dernière planification et dernier résultat par image
    $schedOf = @{}; $sched = @{}; $prog = @{}
    try {
        foreach ($s in (Get-CimInstance -CimSession $ProvSession -Namespace $Ns -ClassName SMS_ImageServicingSchedule)) { $sched[[int]$s.ScheduleID] = $s }
        foreach ($si in (Get-CimInstance -CimSession $ProvSession -Namespace $Ns -ClassName SMS_ImageServicingScheduledImage)) {
            if (-not $schedOf.ContainsKey($si.ImagePackageID) -or [int]$si.ScheduleID -gt $schedOf[$si.ImagePackageID]) { $schedOf[$si.ImagePackageID] = [int]$si.ScheduleID }
        }
        foreach ($p in (Get-CimInstance -CimSession $ProvSession -Namespace $Ns -ClassName SMS_ImageServicingProgress | Sort-Object RunDateTime)) { $prog[$p.ImagePackageID] = $p }
    } catch { Add-Finding INFO 'Images' "Planifications de mise à jour des images illisibles : $($_.Exception.Message)" }
    $stateTxt = @{ 0 = 'Aucun'; 1 = 'Planifiée'; 2 = 'En cours'; 3 = 'Réussie'; 4 = 'Échec' }

    $ptMonth = $LastPT.ToString('yyyy-MM')
    $rows = foreach ($im in $imgs) {
        $verStr = @([string]$im.ImageOSVersion, [string]$im.OSVersion) | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+' } | Select-Object -First 1
        if (-not $verStr) { $verStr = [string]$im.ImageOSVersion }
        $p   = $verStr.Split('.')
        $b   = if ($p.Count -ge 3) { [int]$p[2] } else { 0 }
        $ubr = if ($p.Count -ge 4) { [int]$p[3] } else { $null }
        $srv = [string]$im.Name -match 'Server' -or [string]$im.ProductType -match 'Server'
        $info = Get-OsInfo $verStr $srv
        $aJour = $null; $kb = $null; $manq = $null
        # Mises à jour mensuelles (hors préversions) connues du catalogue pour ce build
        $serie = @(Get-CuSerie $b $srv | Where-Object { -not $_.Preview })
        if ($serie.Count -and $null -ne $ubr) {
            $target = $serie | Where-Object { $_.Mois -le $ptMonth } | Select-Object -Last 1
            if (-not $target) { $target = $serie[-1] }
            $aJour  = $ubr -ge $target.Ubr
            if (-not $aJour) {
                $miss = @($serie | Where-Object { $_.Ubr -gt $ubr -and $_.Ubr -le $target.Ubr })
                $kb   = "$($target.Kb) ($($target.Mois))"
                $manq = if ($ubr -lt $serie[0].Ubr) { "Plus de $($miss.Count) (antérieure à $($serie[0].Mois))" }
                        else { "$($miss.Count) : " + (($miss | Sort-Object Ubr -Descending | ForEach-Object { "$($_.Mois) $($_.Kb)" }) -join ', ') }
            }
        } elseif ($info.NiveauCU -match '^\d{4}-\d{2}$') {
            # Build sans version dans les titres : mises à jour cumulatives vues sur les postes du même build
            $aJour = $info.NiveauCU -ge $ptMonth
            if (-not $aJour) {
                $fleet = (Get-CuCatalog).ParVersion
                $seen  = @($fleet.Keys | Where-Object { $_ -like "$b.*" } | ForEach-Object { $fleet[$_] } |
                           Where-Object { $_.Mois -gt $info.NiveauCU -and $_.Mois -le $ptMonth } | Sort-Object Kb -Unique | Sort-Object Mois -Descending)
                if ($seen.Count) {
                    $kb   = "$($seen[0].Kb) ($($seen[0].Mois))"
                    $manq = "$($seen.Count) : " + (($seen | ForEach-Object { "$($_.Mois) $($_.Kb)" }) -join ', ')
                }
            }
        }
        $sid = $schedOf[$im.PackageID]
        $planif = if ($null -eq $sid) { 'Aucune' } else {
            $s = $sched[$sid]
            $txt = if ($s) { $stateTxt[[int]$s.State] } else { 'Planifiée' }
            if ($s -and $s.LastRunDateTime) { $txt += " (dernière exécution le $($s.LastRunDateTime.ToString('dd/MM/yyyy')))" }
            $txt
        }
        $pr = $prog[$im.PackageID]
        if ($pr -and [int]$pr.Status -eq 3) { $planif += " | code $(ConvertTo-Hex $pr.Win32ErrorCode)" }
        [pscustomobject]@{
            Image            = $im.Name
            PackageID        = $im.PackageID
            Type             = if ([int]$im.ObjectType -eq 14) { 'Paquet de mise à niveau' } else { 'Image OS' }
            OS               = $info.OS
            VersionImage     = $verStr
            NiveauCU         = $info.NiveauCU
            AJour            = $aJour
            KBAAppliquer     = $kb
            MisesAJourManquantes = $manq
            Planification    = $planif
            SequencesTaches  = (($refs | Where-Object PackageID -eq $im.PackageID | Sort-Object TS -Unique |
                                 ForEach-Object { if ($_.Deployee) { $_.TS } else { "$($_.TS) (non déployée)" } }) -join ', ')
        }
    }
    Add-Section 'Images OS des masters : niveau de mise à jour' ($rows | Sort-Object OS, Image) -Red @{
        NiveauCU      = { $_.AJour -eq $false }
        AJour         = { $_.AJour -eq $false }
        KBAAppliquer  = { [bool]$_.KBAAppliquer }
        Planification = { $_.Planification -match '^Aucune|Échec|échec' } } `
        -Note ("Images OS et paquets de mise à niveau utilisés par au moins une séquence de tâches. NiveauCU : mois de la mise à jour cumulative intégrée, déduit de la version de l'image. " +
               "À jour si elle contient la mise à jour cumulative du dernier Patch Tuesday ($ptMonth). KBAAppliquer : mise à jour cumulative la plus récente, qui remplace toutes les précédentes. " +
               "Mises à jour lues dans le catalogue synchronisé par SCCM : NiveauCU n/d si le build n'y figure pas. " +
               "Les mises à jour .NET Framework ne sont pas contrôlées. Planification : dernière maintenance planifiée (Planifier les mises à jour) et son résultat.")
    foreach ($r in ($rows | Where-Object { $_.AJour -eq $false })) {
        Add-Finding ALERTE 'Images' "$($r.Image) ($($r.PackageID)) : mise à jour cumulative $($r.NiveauCU), il manque $(if ($r.KBAAppliquer) { $r.KBAAppliquer } else { "la mise à jour cumulative de $ptMonth" })"
    }
    foreach ($r in ($rows | Where-Object { $_.Planification -eq 'Aucune' })) {
        Add-Finding INFO 'Images' "$($r.Image) ($($r.PackageID)) : aucune maintenance planifiée des mises à jour"
    }
    if ($rows -and -not ($rows | Where-Object { $_.AJour -eq $false })) { Add-Finding OK 'Images' 'Images des masters à jour de la dernière mise à jour cumulative' }
}
#endregion

#region 9c. Images de démarrage et ADK
Invoke-Check 'Images de démarrage' -Tab 'Masterisation' {
    $boot = @(Get-CimInstance -CimSession $ProvSession -Namespace $Ns -ClassName SMS_BootImagePackage)
    if (-not $boot.Count) { Add-Finding INFO 'Images de démarrage' 'Aucune image de démarrage'; return }

    # ADK et module WinPE du serveur de site : registre, à défaut inventaire logiciel SCCM
    $adk = @{}; $adkSrc = 'le registre du serveur de site'
    try { $adk = Get-AdkInfo $SiteServer } catch { }
    if (-not $adk.Count) {
        $adkSrc = "l'inventaire logiciel SCCM"
        try {
            foreach ($r in (Invoke-Sql "SELECT DISTINCT arp.DisplayName0 AS N, arp.Version0 AS V FROM v_Add_Remove_Programs arp JOIN v_R_System s ON s.ResourceID = arp.ResourceID WHERE s.Netbios_Name0 = $(ConvertTo-SqlList $SiteServer.Split('.')[0]) AND arp.DisplayName0 LIKE 'Windows Assessment and Deployment Kit%'")) { $adk[[string]$r.N] = [string]$r.V }
        } catch { }
    }
    $bld  = { param([string]$V) if ($V -match '^\d+\.\d+\.(\d+)') { [int]$Matches[1] } else { $null } }
    $kitV = @($adk.Keys | Where-Object { $_ -notmatch 'Preinstallation' } | ForEach-Object { $adk[$_] } | Sort-Object { [version]($_ -replace '[^\d.]', '') } -Descending)[0]
    $peV  = @($adk.Keys | Where-Object { $_ -match 'Preinstallation' } | ForEach-Object { $adk[$_] } | Sort-Object { [version]($_ -replace '[^\d.]', '') } -Descending)[0]
    $peB  = & $bld $(if ($peV) { $peV } else { $kitV })

    # Version de Windows la plus récente parmi les images OS (l'ADK doit lui correspondre)
    $imgB = @(Get-CimInstance -CimSession $ProvSession -Namespace $Ns -ClassName SMS_ImagePackage | ForEach-Object { & $bld ([string]$_.ImageOSVersion) } | Where-Object { $_ } | Sort-Object -Descending)[0]

    # Séquences de tâches utilisant chaque image de démarrage
    $useBy = @{}
    try { foreach ($r in (Invoke-Sql "SELECT BootImageID, COUNT(*) AS N FROM v_TaskSequencePackage WHERE ISNULL(BootImageID,'') <> '' GROUP BY BootImageID")) { $useBy[[string]$r.BootImageID] = [int]$r.N } } catch { }

    $arch = @{ 0 = 'x86'; 5 = 'ARM'; 9 = 'x64'; 12 = 'ARM64' }
    $rows = foreach ($b in ($boot | Sort-Object Name)) {
        $ib = & $bld ([string]$b.ImageOSVersion)
        $a  = $arch[[int]$b.Architecture]
        $cv = @($b.CimInstanceProperties | Where-Object { $_.Name -match 'ClientVersion' -and $_.Value } | ForEach-Object { [string]$_.Value })[0]
        [pscustomobject]@{
            Image               = [string]$b.Name
            PackageID           = [string]$b.PackageID
            Architecture        = $a
            VersionWinPE        = [string]$b.ImageOSVersion
            ClientSCCM          = $cv
            Sequences           = [int]$useBy[[string]$b.PackageID]
            DerniereMiseAJourDP = $b.LastRefreshTime
            _Etat               = if (-not $peB -or -not $ib) { 'n/d' }
                                  elseif ($ib -eq $peB) { 'À jour' }
                                  elseif ($a -eq 'x86') { 'x86 : WinPE 32 bits, non personnalisable' }
                                  elseif ($ib -lt $peB) { "Plus ancienne que l'ADK" }
                                  else { "Plus récente que l'ADK" }
        }
    }
    if (-not ($rows | Where-Object ClientSCCM)) { $rows = @($rows | Select-Object * -ExcludeProperty ClientSCCM) }
    Add-Section 'Masterisation : images de démarrage' $rows -Red @{
        VersionWinPE = { $_._Etat -notin 'À jour', 'n/d' -and $_.Sequences -gt 0 } } `
        -Note ("VersionWinPE : version de Windows PE de l'image, comparée (numéro de build) au module WinPE de l'ADK du serveur de site$(if ($peV) { " ($peV, lu dans $adkSrc)" } elseif ($kitV) { " (module WinPE introuvable, ADK $kitV)" } else { ' (ADK introuvable)' }). " +
               "Toutes les versions 10.1.26100.x de l'ADK livrent le même WinPE 10.0.26100.1 : seul le build est comparé. Sequences : séquences de tâches qui utilisent l'image. VersionWinPE en rouge : image utilisée par une séquence et dont le WinPE ne correspond pas à l'ADK. " +
               "Plus ancienne que l'ADK : recharger l'image (Images de démarrage > Mettre à jour les points de distribution > Recharger cette image de démarrage avec la version actuelle de Windows PE), " +
               "ce qui supprime les personnalisations faites hors de SCCM. Images x86 : le dernier WinPE 32 bits est celui de l'ADK Windows 10 version 2004, utilisable mais non personnalisable depuis la console. " +
               "Mettre à jour l'ADK avant de déployer une nouvelle version de Windows et à chaque mise à jour de SCCM (tableau de prise en charge : https://learn.microsoft.com/intune/configmgr/core/plan-design/configs/support-for-windows-adk), puis recharger les images et mettre à jour les médias.")
    if (-not $kitV -and -not $peV) { Add-Finding INFO 'Images de démarrage' "ADK introuvable sur $SiteServer (registre et inventaire) : comparaison avec les images de démarrage impossible" }
    elseif (-not $peV) { Add-Finding ALERTE 'Images de démarrage' "Module WinPE de l'ADK absent sur $SiteServer : les images de démarrage ne peuvent pas être rechargées ni personnalisées" }
    foreach ($r in ($rows | Where-Object { $_._Etat -notin 'À jour', 'n/d' })) {
        $lvl = if ($r.Sequences -gt 0 -and $r.Architecture -ne 'x86') { 'ALERTE' } else { 'INFO' }
        $msg = if ($r.Architecture -eq 'x86') { "image x86 (WinPE 32 bits $($r.VersionWinPE)), non personnalisable avec l'ADK installé" }
               elseif ($r._Etat -like 'Plus ancienne*') { "WinPE $($r.VersionWinPE) plus ancien que le module WinPE de l'ADK ($peV) : recharger l'image" }
               else { "WinPE $($r.VersionWinPE) plus récent que le module WinPE de l'ADK ($peV)" }
        Add-Finding $lvl 'Images de démarrage' "$($r.Image) ($($r.PackageID)) : $msg ; utilisée par $($r.Sequences) séquence(s)"
    }
    $adkB = & $bld $kitV
    if ($adkB -and $imgB -and $imgB - $adkB -gt 100) {
        Add-Finding ALERTE 'Images de démarrage' "ADK $kitV plus ancien que la version de Windows déployée (build $imgB) : installer l'ADK correspondant à cette version, puis recharger les images de démarrage"
    }
}
#endregion

#region 10. Mises à jour SCCM
Invoke-Check 'Mises à jour SCCM' -Tab 'Site' {
    $map = @{ 2 = 'Activée'; 262145 = 'Téléchargement en cours'; 262146 = 'Prête à installer'; 327679 = 'Échec téléchargement'
              327681 = 'Vérification applicabilité'; 327682 = 'Disponible au téléchargement'; 393215 = 'Échec applicabilité'
              65537 = 'Réplication du contenu'; 65538 = 'Contenu répliqué'; 131071 = 'Échec réplication'
              131073 = 'Prérequis en cours'; 131074 = 'Prérequis OK'; 131075 = 'Prérequis avec avertissements'; 196607 = 'Échec prérequis'
              196612 = 'Installée'; 196613 = 'Installée, redémarrage requis'; 262143 = 'Échec installation'; 262142 = 'Échec installation (CMU)' }
    $failStates  = 327679, 393215, 131071, 196607, 262143, 262142
    $availStates = 262146, 327682
    $siteVer = [version](Invoke-Sql 'SELECT TOP 1 Version FROM v_Site').Version
    $pk = @(Get-CimInstance -CimSession $ProvSession -Namespace $Ns -ClassName SMS_CM_UpdatePackages |
        Group-Object PackageGuid | ForEach-Object { $_.Group[0] } | Where-Object { $_.State -notin 393213, 393214 } |
        Select-Object Name, FullVersion, State, @{n = 'DatePublication'; e = { if ($_.DateReleased) { $_.DateReleased.Date } } },
            @{n = 'Ver'; e = { try { [version]$_.FullVersion } catch { $null } } },
            @{n = 'Etat'; e = { $s = [int]$_.State; if ($map.ContainsKey($s)) { $map[$s] } elseif ($s -ge 196609 -and $s -le 196629) { 'Installation en cours' } else { "État $s" } } })

    # Référence : version du site ou version la plus haute déjà installée (correctifs inclus). Seules les mises à jour plus récentes comptent.
    $base      = @(@($siteVer) + @($pk | Where-Object { $_.State -eq 196612 -and $_.Ver } | ForEach-Object { $_.Ver })) | Sort-Object -Descending | Select-Object -First 1
    $newer     = @($pk | Where-Object { $_.State -notin 196612, 196613 -and $_.Ver -and $_.Ver -gt $base } | Sort-Object Ver -Descending)
    $inst      = @($pk | Where-Object { $_.State -in 196612, 196613 } | Sort-Object Ver -Descending)
    $hidden    = $pk.Count - $newer.Count - $inst.Count
    $rows = @($newer | Select-Object Name, FullVersion, DatePublication, Etat, @{n = 'Statut'; e = { 'Plus récente que le site' } }) +
            @($inst  | Select-Object -First 5 | Select-Object Name, FullVersion, DatePublication, Etat, @{n = 'Statut'; e = { 'Installée' } })
    Add-Section 'Mises à jour et maintenance' $rows -Red @{
        Etat = { $_.Etat -like 'Échec*' -or $_.Etat -in 'Prête à installer', 'Disponible au téléchargement', 'Installée, redémarrage requis' } } `
        -Note "Version du site : $siteVer. Seules les mises à jour plus récentes que la version installée sont listées et signalées ($hidden anciennes masquées), suivies des 5 dernières installées."
    foreach ($u in $newer) {
        if ($u.State -in $failStates)      { Add-Finding CRITIQUE 'MAJ SCCM' "$($u.Name) : $($u.Etat)" }
        elseif ($u.State -in $availStates) { Add-Finding ALERTE 'MAJ SCCM' "$($u.Name) disponible depuis le $(if ($u.DatePublication) { $u.DatePublication.ToString('dd/MM/yyyy') } else { '?' }), non installée ($($u.Etat))" }
        else                               { Add-Finding INFO 'MAJ SCCM' "$($u.Name) : $($u.Etat)" }
    }
    foreach ($u in ($pk | Where-Object State -eq 196613)) { Add-Finding ALERTE 'MAJ SCCM' "$($u.Name) : redémarrage requis" }
    if (-not $newer.Count) { Add-Finding OK 'MAJ SCCM' "Aucune mise à jour plus récente que la version du site ($siteVer)" }
}
#endregion

#region 12. SQL
Invoke-Check 'SQL' -Tab 'SQL' {
    $inst = Invoke-Sql @"
SELECT @@SERVERNAME AS Instance, SERVERPROPERTY('ProductVersion') AS Version, SERVERPROPERTY('ProductLevel') AS Niveau,
       SERVERPROPERTY('ProductUpdateLevel') AS CU, SERVERPROPERTY('Edition') AS Edition,
       (SELECT CAST(value_in_use AS bigint) FROM sys.configurations WHERE name = 'max server memory (MB)') AS MaxMem_MB,
       (SELECT CAST(value_in_use AS bigint) FROM sys.configurations WHERE name = 'min server memory (MB)') AS MinMem_MB,
       (SELECT physical_memory_kb / 1024 FROM sys.dm_os_sys_info) AS RAM_Serveur_MB,
       (SELECT cpu_count FROM sys.dm_os_sys_info) AS CPU,
       (SELECT sqlserver_start_time FROM sys.dm_os_sys_info) AS Demarrage
"@ -Db master
    Add-Section 'SQL : instance' $inst -Red @{ MaxMem_MB = { $_.MaxMem_MB -ge 2147483647 } } -Note 'MaxMem_MB en rouge : mémoire SQL non plafonnée.'
    if ($inst.MaxMem_MB -ge 2147483647) { Add-Finding ALERTE 'SQL' 'Mémoire max SQL non plafonnée' }

    $logs = @{}
    foreach ($l in (Invoke-Sql 'DBCC SQLPERF(LOGSPACE)' -Db master)) { $logs[$l.'Database Name'] = [math]::Round($l.'Log Space Used (%)', 1) }

    # Ratio espace utilisé / poste pour la base CM (Microsoft : 5 à 10 Mo par client)
    $nbClients = [int](Invoke-Sql 'SELECT COUNT(*) AS N FROM v_R_System WHERE Client0 = 1 AND ISNULL(Decommissioned0,0) = 0 AND ISNULL(Obsolete0,0) = 0').N
    $cmUsed    = [double](Invoke-Sql "SELECT SUM(CAST(FILEPROPERTY(name, 'SpaceUsed') AS bigint)) / 128.0 AS U FROM sys.database_files WHERE type = 0").U
    $mbPerPc   = if ($nbClients) { [math]::Round($cmUsed / $nbClients, 1) } else { $null }

    $sysDb = 'master', 'model', 'msdb', 'tempdb'
    $dbs = Invoke-Sql @"
SELECT d.name AS Base, d.state_desc AS Etat, d.recovery_model_desc AS Recuperation, d.log_reuse_wait_desc AS AttenteLog, d.compatibility_level AS Compat,
       CAST(SUM(CASE WHEN mf.type = 0 THEN CAST(mf.size AS bigint) ELSE 0 END) * 8 / 1024.0 AS decimal(12,0)) AS Donnees_MB,
       CAST(SUM(CASE WHEN mf.type = 1 THEN CAST(mf.size AS bigint) ELSE 0 END) * 8 / 1024.0 AS decimal(12,0)) AS Log_MB,
       bk.DerniereComplete, bk.DerniereLog
FROM sys.databases d
JOIN sys.master_files mf ON mf.database_id = d.database_id
OUTER APPLY (SELECT MAX(CASE WHEN b.type = 'D' THEN b.backup_finish_date END) AS DerniereComplete,
                    MAX(CASE WHEN b.type = 'L' THEN b.backup_finish_date END) AS DerniereLog
             FROM msdb.dbo.backupset b WHERE b.database_name = d.name) bk
GROUP BY d.name, d.state_desc, d.recovery_model_desc, d.log_reuse_wait_desc, d.compatibility_level, bk.DerniereComplete, bk.DerniereLog
ORDER BY Donnees_MB DESC
"@ -Db master | Select-Object Base, Etat, Recuperation, AttenteLog, Compat, Donnees_MB,
        @{n = 'Mo_par_poste'; e = { if ($_.Base -eq $Database) { $mbPerPc } } }, Log_MB,
        @{n = 'LogUtilise_Pct'; e = { $logs[$_.Base] } }, DerniereComplete, DerniereLog
    Add-Section 'SQL : bases' $dbs -Red @{
        Etat             = { $_.Etat -ne 'ONLINE' }
        Donnees_MB       = { $_.Mo_par_poste -gt 10 }
        Mo_par_poste     = { $_.Mo_par_poste -gt 10 }
        Log_MB           = { $_.Base -notin $sysDb -and $_.Log_MB -gt $_.Donnees_MB }
        LogUtilise_Pct   = { $_.LogUtilise_Pct -gt 80 }
        AttenteLog       = { $_.AttenteLog -eq 'LOG_BACKUP' }
        DerniereComplete = { $_.Base -eq $Database -and (-not $_.DerniereComplete -or $_.DerniereComplete -lt (Get-Date).AddDays(-7)) }
        DerniereLog      = { $_.Base -notin $sysDb -and $_.Recuperation -eq 'FULL' -and (-not $_.DerniereLog -or $_.DerniereLog -lt (Get-Date).AddDays(-1)) } } `
        -Note ("Donnees_MB / Log_MB : taille allouée des fichiers. Mo_par_poste : espace réellement utilisé par $Database ($([math]::Round($cmUsed)) Mo) / clients actifs ($nbClients). " +
               "Microsoft prévoit 5 à 10 Mo par client, un peu plus sur les petits sites. Rouge au-delà de 10 Mo.`n" +
               "Rouge aussi : journal plus gros que les données, journal utilisé à plus de 80 %, base en FULL sans sauvegarde du journal depuis 24 h, base CM sans sauvegarde complète depuis 7 j.")

    foreach ($d in $dbs) {
        if ($d.Etat -ne 'ONLINE') { Add-Finding CRITIQUE 'SQL' "Base $($d.Base) : $($d.Etat)" }
        if ($d.Base -in $sysDb) { continue }
        if ($d.Recuperation -eq 'FULL' -and (-not $d.DerniereLog -or $d.DerniereLog -lt (Get-Date).AddDays(-1))) {
            Add-Finding ALERTE 'SQL' "Base $($d.Base) en FULL sans sauvegarde du journal récente (journal $($d.Log_MB) Mo, attente : $($d.AttenteLog))"
        }
        if ($d.LogUtilise_Pct -gt 80 -and $d.Log_MB -gt 1024) { Add-Finding ALERTE 'SQL' "Base $($d.Base) : journal utilisé à $($d.LogUtilise_Pct) %" }
    }
    if ($mbPerPc -gt 10) { Add-Finding ALERTE 'SQL' "Base $Database : $mbPerPc Mo utilisés par poste (repère Microsoft : 5 à 10 Mo)" }
    $cmDb = $dbs | Where-Object Base -eq $Database
    if ($cmDb -and (-not $cmDb.DerniereComplete -or $cmDb.DerniereComplete -lt (Get-Date).AddDays(-7))) {
        Add-Finding ALERTE 'SQL' "Base $Database : pas de sauvegarde complète enregistrée dans msdb depuis 7 j (vérifier la tâche Backup Site Server)"
    }

    Add-Section "SQL : fichiers de $Database" (Invoke-Sql @"
SELECT name AS Fichier, type_desc AS Type, CAST(size / 128.0 AS decimal(12,0)) AS Taille_MB,
       CAST(FILEPROPERTY(name, 'SpaceUsed') / 128.0 AS decimal(12,0)) AS Utilise_MB,
       CASE WHEN is_percent_growth = 1 THEN CAST(growth AS varchar(10)) + ' %' ELSE CAST(growth / 128 AS varchar(10)) + ' MB' END AS Croissance,
       physical_name AS Chemin
FROM sys.database_files
"@) -Red @{ Croissance = { $_.Croissance -like '*%' } } -Note 'Croissance en rouge si exprimée en % (paliers de plus en plus gros sur une base volumineuse).'

    Add-Section "SQL : 10 plus grosses tables de $Database" (Invoke-Sql @"
SELECT TOP 10 t.name AS TableName,
       SUM(CASE WHEN i.index_id IN (0,1) THEN p.rows ELSE 0 END) AS Lignes,
       CAST(SUM(a.total_pages) * 8 / 1024.0 AS decimal(12,0)) AS Taille_MB
FROM sys.tables t
JOIN sys.indexes i ON i.object_id = t.object_id
JOIN sys.partitions p ON p.object_id = i.object_id AND p.index_id = i.index_id
JOIN sys.allocation_units a ON a.container_id = p.partition_id
GROUP BY t.name
ORDER BY Taille_MB DESC
"@)

    if ($IndexFrag) {
        $frag = Invoke-Sql @"
SELECT TOP 20 OBJECT_NAME(ips.object_id) AS TableName, i.name AS IndexName,
       CAST(ips.avg_fragmentation_in_percent AS decimal(5,1)) AS Frag_Pct, ips.page_count AS Pages
FROM sys.dm_db_index_physical_stats(DB_ID(), NULL, NULL, NULL, 'LIMITED') ips
JOIN sys.indexes i ON i.object_id = ips.object_id AND i.index_id = ips.index_id
WHERE ips.avg_fragmentation_in_percent > 30 AND ips.page_count > 1000 AND i.name IS NOT NULL
ORDER BY ips.page_count DESC
"@
        Add-Section 'SQL : index fragmentés > 30 % (> 1000 pages)' $frag
        if (@($frag).Count -ge 10) { Add-Finding ALERTE 'SQL' "Au moins $(@($frag).Count) gros index fragmentés à plus de 30 %" }
    }
}
#endregion

#region 13. Charge serveurs
Invoke-Check 'Charge serveurs' -Tab 'Site' {
    # Disques : contrôlés pour tous les serveurs dans l'onglet Infra
    $targets = @($SiteServer)
    $sqlHost = ($SqlServer -split '[\\,]')[0]
    if ($sqlHost.Split('.')[0] -ne $SiteServer.Split('.')[0]) { $targets += $sqlHost }
    $svcNames = 'SMS_EXECUTIVE', 'SMS_SITE_COMPONENT_MANAGER', 'CONFIGURATION_MANAGER_UPDATE', 'SMS_SITE_VSS_WRITER', 'W3SVC', 'WsusService',
                'MSSQLSERVER', 'SQLSERVERAGENT', 'SQLWriter', 'SQLServerReportingServices', 'ReportServer'

    foreach ($srv in $targets) {
      try {
        $s     = if ($srv -eq $SiteServer) { $SiteSession } else { New-RemoteSession $srv }
        $os    = Get-CimInstance -CimSession $s Win32_OperatingSystem -ErrorAction Stop
        $nbCpu = (Get-CimInstance -CimSession $s Win32_ComputerSystem).NumberOfLogicalProcessors
        $cpu   = foreach ($n in 1..6) {
            (Get-CimInstance -CimSession $s Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'").PercentProcessorTime
            Start-Sleep -Seconds 2
        }
        $cpu   = $cpu | Select-Object -Skip 1          # la 1re mesure est souvent à 0
        $mem   = Get-CimInstance -CimSession $s Win32_PerfFormattedData_PerfOS_Memory
        $dsk   = Get-CimInstance -CimSession $s Win32_PerfFormattedData_PerfDisk_PhysicalDisk -Filter "Name='_Total'"
        $load  = [pscustomobject]@{
            Serveur           = $srv
            CoeursLogiques    = $nbCpu
            CPU_Moy_Pct       = [math]::Round(($cpu | Measure-Object -Average).Average, 1)
            CPU_Max_Pct       = ($cpu | Measure-Object -Maximum).Maximum
            RAM_Go            = [math]::Round($os.TotalVisibleMemorySize / 1MB, 1)
            RAM_Utilisee_Pct  = [math]::Round(100 - $os.FreePhysicalMemory / $os.TotalVisibleMemorySize * 100, 1)
            PagesParSec       = $mem.PagesPersec
            FileDisque        = $dsk.CurrentDiskQueueLength
            DisqueInactif_Pct = $dsk.PercentIdleTime
            Uptime_j          = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalDays, 1)
        }
        Add-Section "Charge : $srv (mesure sur 10 s)" $load -Red @{
            CPU_Moy_Pct       = { $_.CPU_Moy_Pct -gt 80 }
            CPU_Max_Pct       = { $_.CPU_Max_Pct -ge 95 }
            RAM_Utilisee_Pct  = { $_.RAM_Utilisee_Pct -gt 95 }
            DisqueInactif_Pct = { $_.DisqueInactif_Pct -lt 10 } } `
            -Note 'Rouge : CPU moyen > 80 %, pic >= 95 %, RAM > 95 % (souvent normal si SQL local sans plafond), disques occupés plus de 90 % du temps.'

        $svc = Get-CimInstance -CimSession $s Win32_Service |
               Where-Object { $_.Name -in $svcNames -or $_.Name -like 'MSSQL$*' -or $_.Name -like 'SQLAgent$*' -or $_.Name -like 'SMS_SITE_SQL_BACKUP*' } |
               Select-Object Name, State, StartMode
        Add-Section "Charge : $srv, services clés" $svc -Red @{ State = { $_.StartMode -eq 'Auto' -and $_.State -ne 'Running' } }

        if ($load.CPU_Moy_Pct -gt 80)      { Add-Finding ALERTE 'Charge' "$srv : CPU moyen $($load.CPU_Moy_Pct) %" }
        if ($load.RAM_Utilisee_Pct -gt 95) { Add-Finding ALERTE 'Charge' "$srv : RAM utilisée à $($load.RAM_Utilisee_Pct) % (normal si SQL local sans plafond)" }
        foreach ($v in ($svc | Where-Object { $_.StartMode -eq 'Auto' -and $_.State -ne 'Running' })) {
            Add-Finding CRITIQUE 'Services' "$srv : $($v.Name) arrêté (démarrage auto)"
        }
        if ($s -ne $SiteSession) { Remove-CimSession $s }
      } catch {
        $why = if (Test-AccessDenied $_) { "accès refusé : le compte $CurrentUser doit être administrateur local de ce serveur" } else { $_.Exception.Message }
        Add-Section "Charge : $srv" $null -Note "Mesure impossible ($why)."
        Add-Finding ALERTE 'Charge' "$srv : charge non mesurée ($why)"
      }
    }
}
#endregion

#region 14. Tâches planifiées
Invoke-Check 'Tâches planifiées' -Tab 'Tâches planifiées' {
    if ($SkipScheduledTasks) { Add-Finding INFO 'Tâches' 'Contrôle des tâches planifiées désactivé (-SkipScheduledTasks)'; return }
    # Serveurs ayant au moins un rôle SCCM ; tâches créées par un compte de domaine (Auteur DOMAINE\compte ou UPN), hors dossier \Microsoft\
    $servers = @($Roles | ForEach-Object { [string]$_.Server } | Where-Object { $_ } | Sort-Object -Unique)
    $shorts  = @($servers | ForEach-Object { $_.Split('.')[0] })
    $sysDom  = 'NT AUTHORITY', 'AUTORITE NT', 'BUILTIN', 'NT SERVICE', 'IIS APPPOOL', 'Window Manager', 'Font Driver Host'
    $taskTxt = @{ '0x00000000' = 'Succès'; '0x00041300' = 'Prête'; '0x00041301' = 'En cours'; '0x00041302' = 'Désactivée'; '0x00041303' = 'Jamais exécutée'
                  '0x00041304' = 'Plus d''exécution planifiée'; '0x00041306' = 'Arrêtée (utilisateur ou délai dépassé)'; '0x8004131F' = 'Instance précédente encore en cours'
                  '0x800710E0' = 'Refusée (opérateur ou administrateur)'; '0x00000001' = 'Code retour 1 : erreur du programme ou du script'; '0x00000002' = 'Code retour 2 : fichier introuvable' }
    $okCodes = '0x00000000', '0x00041300', '0x00041301', '0x00041303', '0x00041304'
    $etat    = @{ Ready = 'Prête'; Disabled = 'Désactivée'; Running = 'En cours'; Queued = 'En file d''attente' }
    $rows = New-Object System.Collections.Generic.List[object]
    $ko   = New-Object System.Collections.Generic.List[string]
    $i = 0
    foreach ($srv in $servers) {
        $i++; Write-Progress -Activity 'Tâches planifiées' -Status $srv -PercentComplete ($i / $servers.Count * 100)
        $short = $srv.Split('.')[0]
        if (-not ((Test-Port $srv 5985) -or (Test-Port $srv 135))) { $ko.Add("$short (injoignable)"); continue }
        try {
            $s = New-RemoteSession $srv
            $before = $rows.Count
            foreach ($t in @(Get-ScheduledTask -CimSession $s -ErrorAction Stop | Where-Object { $_.TaskPath -notlike '\Microsoft\*' })) {
                $a   = ([string]$t.Author).Trim()
                $dom = if ($a -match '^([^\\]+)\\.+$') { $Matches[1] } elseif ($a -match '^[^@\s\\]+@[^@\s]+\.[^@\s]+$') { 'UPN' } else { $null }
                # Exclus : auteur non renseigné ou texte de ressource ($(@...)), compte local d'un serveur, compte système, compte ordinateur (DOMAINE\SERVEUR$)
                if (-not $dom -or $dom -notmatch '^[\w\-. ]{1,15}$' -or $dom -in $shorts -or $dom -eq $short -or $dom -in $sysDom) { continue }
                if ($a -match '\$$') {
                    # Compte ordinateur d'un serveur du site, ou de toute autre machine d'après l'AD (les comptes de service gérés gMSA restent affichés)
                    $base = $a.Split('\')[-1].TrimEnd('$')
                    if ($base -in $shorts -or $base -eq $short -or (Get-AdAccount $a).Ordinateur) { continue }
                }
                $info = $null
                try { $info = Get-ScheduledTaskInfo -CimSession $s -TaskPath $t.TaskPath -TaskName $t.TaskName -ErrorAction Stop } catch { }
                $code = if ($info) { ConvertTo-Hex $info.LastTaskResult } else { $null }
                $act  = (@($t.Actions | ForEach-Object { (@([string]$_.Execute, [string]$_.Arguments) | Where-Object { $_ }) -join ' ' }) -join ' | ')
                $rows.Add([pscustomobject]@{
                    Serveur            = $short
                    Tache              = "$($t.TaskPath)$($t.TaskName)"
                    Auteur             = $a
                    ExecuteeEnTantQue  = if ($t.Principal.UserId) { [string]$t.Principal.UserId } else { [string]$t.Principal.GroupId }
                    Etat               = if ($etat.ContainsKey([string]$t.State)) { $etat[[string]$t.State] } else { [string]$t.State }
                    DerniereExecution  = if ($info -and $info.LastRunTime -and $info.LastRunTime.Year -gt 2000) { $info.LastRunTime } else { $null }
                    Resultat           = $code
                    Signification      = if (-not $code) { $null } elseif ($taskTxt.ContainsKey($code)) { $taskTxt[$code] } else { Get-ErrorText $code }
                    ProchaineExecution = if ($info -and $info.NextRunTime -and $info.NextRunTime.Year -gt 2000) { $info.NextRunTime } else { $null }
                    Action             = if ($act.Length -gt 150) { $act.Substring(0, 150) + '...' } else { $act }
                    _Tip_Tache         = if (([string]$t.Description).Trim()) { ([string]$t.Description).Trim() } else { 'Aucune description' }
                })
            }
            if ($rows.Count -eq $before) { $rows.Add([pscustomobject]@{ Serveur = $short; Tache = 'Aucune tâche planifiée créée par un compte de domaine'; Auteur = $null
                                                                        ExecuteeEnTantQue = $null; Etat = $null; DerniereExecution = $null; Resultat = $null; Signification = $null; ProchaineExecution = $null; Action = $null }) }
            Remove-CimSession $s
        } catch { $ko.Add("$short ($(if (Test-AccessDenied $_) { 'accès refusé : administrateur local requis' } else { $_.Exception.Message }))") }
    }
    Write-Progress -Activity 'Tâches planifiées' -Completed
    Add-Section "Tâches planifiées créées par un compte de domaine ($($servers.Count) serveurs SCCM)" ($rows | Sort-Object Serveur, Tache) -Red @{
        Resultat = { $_.Resultat -and $_.Resultat -notin $okCodes -and $_.Etat -ne 'Désactivée' } } `
        -Note ("Serveurs ayant au moins un rôle SCCM. Tâches dont l'auteur est un compte de domaine (DOMAINE\compte ou UPN), hors dossier \Microsoft\ : " +
               "les tâches créées par Windows, un logiciel, un compte système ou un compte ordinateur (DOMAINE\SERVEUR$) sont exclues. " +
               "ExecuteeEnTantQue : compte d'exécution (mot de passe enregistré s'il s'agit d'un compte de domaine). Resultat : dernier code retour, rouge en cas d'échec d'une tâche active. " +
               "Survoler le nom d'une tâche affiche sa description.")
    if ($ko.Count) { Add-Section 'Tâches planifiées : serveurs non interrogés' ($ko | ForEach-Object { [pscustomobject]@{ Serveur = $_ } }) -Red @{ Serveur = { $true } } }
    $fail = @($rows | Where-Object { $_.Resultat -and $_.Resultat -notin $okCodes -and $_.Etat -ne 'Désactivée' })
    if ($fail.Count) { Add-Finding ALERTE 'Tâches' "$($fail.Count) tâches planifiées en échec : $(($fail | Select-Object -First 5 | ForEach-Object { "$($_.Serveur) $($_.Tache)" }) -join ', ')" }
    if ($ko.Count) { Add-Finding INFO 'Tâches' "$($ko.Count) serveurs non interrogés" }
    Add-Finding INFO 'Tâches' "$(@($rows | Where-Object Auteur).Count) tâches planifiées créées par un compte de domaine sur $($servers.Count - $ko.Count) serveurs"
}
#endregion

#region 15. RBAC
Invoke-Check 'RBAC' -Tab 'RBAC' {
    $inactDays = 90
    $typ = @{ 0 = 'Utilisateur'; 1 = 'Groupe'; 2 = 'Ordinateur'; 128 = 'Utilisateur (non vérifié)'; 129 = 'Groupe (non vérifié)'; 130 = 'Ordinateur (non vérifié)' }
    $admins = @(Get-CimInstance -CimSession $ProvSession -Namespace $Ns -ClassName SMS_Admin)
    $localPfx = @($Roles | ForEach-Object { ([string]$_.Server).Split('.')[0] } | Sort-Object -Unique)

    # Dernière ouverture de la console par utilisateur (Administration > Sécurité > Connexions de console, 30 j conservés)
    $console = @{}; $consoleNote = $null
    try {
        foreach ($c in (Get-CimInstance -CimSession $ProvSession -Namespace $Ns -ClassName SMS_ConsoleAdminsData -ErrorAction Stop)) {
            $u = @($c.CimInstanceProperties | Where-Object { $_.Name -match 'User' -and $_.Value } | ForEach-Object { [string]$_.Value }) | Select-Object -First 1
            $d = @($c.CimInstanceProperties | Where-Object { $_.Value -is [datetime] -and $_.Name -match 'Connect|Heartbeat' } | ForEach-Object Value | Sort-Object -Descending) | Select-Object -First 1
            $k = ([string]$u).Split('\')[-1]
            if ($k -and $d -and (-not $console.ContainsKey($k) -or $console[$k] -lt $d)) { $console[$k] = $d }
        }
    } catch { $consoleNote = "connexions de console non lues ($($_.Exception.Message))" }

    $eff = @{}
    $addEff = { param($ad, $label, $src, $roles)
        $k = if ($ad.Sam) { $ad.Sam } else { $label }
        if (-not $eff.ContainsKey($k)) {
            $eff[$k] = [pscustomobject]@{ Compte = $k; Nom = $ad.Nom; Source = New-Object System.Collections.Generic.List[string]; Roles = New-Object System.Collections.Generic.List[string]
                                          CompteAD = $ad.Etat; DerniereConnexionAD = $ad.DerniereConnexion }
        }
        $eff[$k].Source.Add($src)
        foreach ($r in $roles) { if ($r -and -not $eff[$k].Roles.Contains($r)) { $eff[$k].Roles.Add($r) } }
    }
    $adminRows = foreach ($a in ($admins | Sort-Object LogonName)) {
        $logon = [string]$a.LogonName
        $pfx   = if ($logon -match '\\') { $logon.Split('\')[0] } else { '' }
        $local = $pfx -and $pfx -in $localPfx
        $roles = @($a.RoleNames)
        $colls = @($a.CollectionNames | Sort-Object)
        $nbMem = $null
        $ad = if ($local) { [pscustomobject]@{ Etat = 'Compte local'; Sam = $logon; Nom = $null; DN = $null; Groupe = $false; DerniereConnexion = $null } } else { Get-AdAccount $logon }
        if ([int]$a.AccountType -in 1, 129 -and $ad.DN) {
            try {
                $members = @(Get-AdGroupUsers $ad.DN)
                $nbMem = $members.Count
                foreach ($m in $members) { & $addEff $m $m.Sam "Groupe $logon" $roles }
            } catch { $nbMem = "Erreur : $($_.Exception.Message)" }
        } elseif ([int]$a.AccountType -in 0, 128) { & $addEff $ad $logon 'Direct' $roles }
        [pscustomobject]@{
            Compte          = $logon
            Type            = if ($typ.ContainsKey([int]$a.AccountType)) { $typ[[int]$a.AccountType] } else { [string]$a.AccountType }
            EtatAD          = if ($a.IsDeleted) { 'Supprimé de l''AD' } else { $ad.Etat }
            Membres         = $nbMem
            Roles           = ($roles | Sort-Object) -join ', '
            Etendues        = (@($a.CategoryNames) | Sort-Object) -join ', '
            Regroupements   = (($colls | Select-Object -First 5) -join ', ') + $(if ($colls.Count -gt 5) { " ... (+$($colls.Count - 5))" } else { '' })
            CreePar         = $a.CreatedBy
            CreeLe          = $a.CreatedDate
            ModifieLe       = $a.LastModifiedDate
        }
    }

    $limit = (Get-Date).AddDays(-$inactDays)
    $effRows = foreach ($e in ($eff.Values | Sort-Object Compte)) {
        [pscustomobject]@{
            Compte                   = $e.Compte
            Nom                      = $e.Nom
            Source                   = ($e.Source | Sort-Object -Unique) -join ', '
            Roles                    = ($e.Roles | Sort-Object) -join ', '
            CompteAD                 = $e.CompteAD
            DerniereConnexionAD      = $e.DerniereConnexionAD
            DerniereOuvertureConsole = if ($console.ContainsKey($e.Compte)) { $console[$e.Compte] } else { $null }
        }
    }
    Add-Section 'RBAC : comptes ayant accès à la console (revue des accès)' $effRows -Red @{
        CompteAD            = { $_.CompteAD -in 'Désactivé', 'Introuvable' }
        DerniereConnexionAD = { $_.CompteAD -eq 'Actif' -and (-not $_.DerniereConnexionAD -or $_.DerniereConnexionAD -lt $limit) } } `
        -Note ("Utilisateurs déclarés directement dans Administration > Sécurité > Utilisateurs administratifs, ou membres (y compris imbriqués) d'un groupe déclaré, avec l'union de leurs rôles. " +
               "DerniereConnexionAD : attribut lastLogonTimestamp (précision d'environ 14 jours), rouge au-delà de $inactDays j ou jamais connecté. " +
               "DerniereOuvertureConsole : dernière ouverture de la console SCCM (historique de 30 jours, vide = pas d'ouverture récente)" +
               $(if ($consoleNote) { " ; $consoleNote" } else { '' }) + '.')
    $off = @($effRows | Where-Object { $_.CompteAD -in 'Désactivé', 'Introuvable' })
    $old = @($effRows | Where-Object { $_.CompteAD -eq 'Actif' -and (-not $_.DerniereConnexionAD -or $_.DerniereConnexionAD -lt $limit) })
    $full = @($effRows | Where-Object { $_.Roles -match 'Full Administrator|Administrateur complet' })
    if ($off.Count) { Add-Finding ALERTE 'RBAC' "$($off.Count) comptes désactivés ou introuvables ont encore des droits SCCM : $(($off.Compte | Select-Object -First 8) -join ', ')" }
    if ($old.Count) { Add-Finding ALERTE 'RBAC' "$($old.Count) comptes avec droits SCCM sans connexion au domaine depuis $inactDays j : $(($old.Compte | Select-Object -First 8) -join ', ')" }
    foreach ($a in ($adminRows | Where-Object EtatAD -eq 'Supprimé de l''AD')) { Add-Finding ALERTE 'RBAC' "$($a.Compte) : supprimé de l'AD mais toujours utilisateur administratif" }
    Add-Finding INFO 'RBAC' "$($effRows.Count) comptes ont accès à la console, dont $($full.Count) administrateurs complets"
}
#endregion

#region 16. Infra
Invoke-Check 'Infra' -Tab 'Infra' {
    # Onglet placé juste après les constats
    [void]$TabOrder.Remove('Infra'); $TabOrder.Insert(0, 'Infra')

    # Rôles du serveur de site principal, dans l'ordre d'affichage (SUP et DP dans leur propre bulle)
    $roleTxt = [ordered]@{
        'SMS Site Server' = 'Serveur de site'; 'SMS Provider' = 'Fournisseur SMS'; 'SMS Management Point' = 'Point de gestion (MP)'
        'SMS Dmp Connector' = 'Point de connexion de service'; 'SMS SRS Reporting Point' = 'Point de reporting (SSRS)'
        'SMS Fallback Status Point' = 'Point d''état de secours'; 'SMS Application Web Service' = 'Service web du catalogue'
        'SMS Portal Web Site' = 'Site web du catalogue'; 'SMS State Migration Point' = 'Point de migration d''état'
        'SMS Endpoint Protection Point' = 'Point Endpoint Protection'; 'SMS Certificate Registration Point' = 'Point d''enregistrement de certificats'
        'SMS Cloud Proxy Connector' = 'Point de connexion CMG'; 'AI Update Service Point' = 'Point de synchronisation Asset Intelligence'
        'SMS Data Warehouse Service Point' = 'Point de service de l''entrepôt de données'
        'SMS Software Update Point' = 'Point de mise à jour (SUP / WSUS)' }
    $allTxt = @{ 'SMS Distribution Point' = 'Point de distribution (DP)'; 'SMS SQL Server' = 'Base de données du site' }
    foreach ($k in $roleTxt.Keys) { $allTxt[$k] = $roleTxt[$k] }
    $minor  = 'SMS Site System', 'SMS Component Server'
    $short  = { param($n) ([string]$n).Split('.')[0].ToUpper() }

    $srvRoles = [ordered]@{}
    foreach ($r in ($Roles | Sort-Object Server)) {
        $k = & $short $r.Server
        if (-not $srvRoles.Contains($k)) { $srvRoles[$k] = New-Object System.Collections.Generic.List[string] }
        if ($r.Role -notin $minor -and -not $srvRoles[$k].Contains([string]$r.Role)) { $srvRoles[$k].Add([string]$r.Role) }
    }
    $pk = & $short $prov.Machine
    if (-not $srvRoles.Contains($pk)) { $srvRoles[$pk] = New-Object System.Collections.Generic.List[string] }
    if (-not $srvRoles[$pk].Contains('SMS Provider')) { $srvRoles[$pk].Add('SMS Provider') }
    $dpSrv = @($srvRoles.Keys | Where-Object { $srvRoles[$_].Contains('SMS Distribution Point') } | Sort-Object)
    $pxe = @{}
    try { foreach ($d in (Get-CimInstance -CimSession $ProvSession -Namespace $Ns -ClassName SMS_DistributionPointInfo)) { if ($d.IsPXE) { $pxe[(& $short $d.ServerName)] = $true } } } catch { }
    $withPxe = { param($n) if ($pxe[$n]) { "$n (PXE)" } else { $n } }

    # Serveur de site principal
    $central = New-Object System.Collections.Generic.List[string]
    $ordered = @($roleTxt.Keys | Where-Object { $_ -ne 'SMS Software Update Point' })
    foreach ($role in $ordered) { foreach ($l in (Format-WrapList $roleTxt[$role] @($srvRoles.Keys | Where-Object { $srvRoles[$_].Contains($role) } | Sort-Object) 72)) { $central.Add($l) } }
    $others = @($srvRoles.Keys | ForEach-Object { $srvRoles[$_] } | Where-Object { -not $allTxt.Contains($_) } | Sort-Object -Unique)
    foreach ($o in $others) { foreach ($l in (Format-WrapList ($o -replace '^SMS ') @($srvRoles.Keys | Where-Object { $srvRoles[$_].Contains($o) }) 72)) { $central.Add($l) } }
    $central.Add("Bibliothèque de contenu : $(& $short $SiteServer)")

    # Serveur(s) SUP : primaire (synchronisé depuis Microsoft Update ou un WSUS amont) puis secondaires (synchronisés depuis le primaire)
    $supSrc = @{}; foreach ($s in @($script:SupInfo)) { if ($s.SUP) { $supSrc[(& $short $s.SUP)] = [string]$s.SourceSynchro } }
    $supAll = @(@($srvRoles.Keys | Where-Object { $srvRoles[$_].Contains('SMS Software Update Point') }) + @($supSrc.Keys) | Sort-Object -Unique)
    $isSec  = { param($n) $h = @([string]$supSrc[$n] -split ':')[0]; $src = & $short $h; $src -and $src -ne 'MICROSOFT UPDATE' -and $src -ne $n -and $src -in $supAll }
    $supSec = @($supAll | Where-Object { & $isSec $_ })
    $supPri = @($supAll | Where-Object { $supSrc[$_] -and $_ -notin $supSec })
    $supUnk = @($supAll | Where-Object { -not $supSrc[$_] })
    $supLines = @()
    if ($supPri.Count -or $supSec.Count) {
        if ($supPri.Count) { foreach ($p in $supPri) { $supLines += "SUP primaire : $p"; $supLines += "    source : $($supSrc[$p])" } } else { $supLines += 'SUP primaire : non identifié' }
        if ($supSec.Count) { $supLines += 'SUP secondaires :'; foreach ($n in $supSec) { $supLines += "    $n" } } else { $supLines += 'SUP secondaires : aucun' }
        if ($supUnk.Count) { $supLines += 'Source de synchro non lue :'; foreach ($n in $supUnk) { $supLines += "    $n" } }
    } elseif ($supAll.Count) { foreach ($n in $supAll) { $supLines += $n } }
    else { $supLines += 'Aucun point de mise à jour' }
    # Flèche vers Internet : le point de connexion de service, et le SUP primaire s'il est sur le serveur de site
    $inetLbl = if ((& $short $SiteServer) -in $supPri) { @('Point de connexion de service', 'et SUP primaire (synchro) :', 'HTTP/HTTPS 80/443') } else { @('Point de connexion de service :', 'HTTPS 443') }

    # Serveur(s) SQL : bases sur une instance SQL Server, puis bases WID (base interne Windows, locale à chaque SUP)
    $sqlHost  = & $short (($SqlServer -split '[\\,]')[0])
    $sqlInst  = $SqlServer -replace '^([^.\\,]+)\.[^\\,]*', '$1'
    $supDb    = @($script:SupInfo | Where-Object { $_.SUP } | Sort-Object SUP)
    $sqlLines = @('Bases SQL :', "    $Database (site) : $sqlInst",
                  "        $(if ($sqlHost -eq (& $short $SiteServer)) { 'locale au serveur de site' } else { 'distante du serveur de site' })")
    foreach ($s in ($supDb | Where-Object { $_.InstanceSQL -and $_.InstanceSQL -notmatch '##WID|##SSEE' })) { $sqlLines += "    SUSDB ($($s.SUP)) : $($s.InstanceSQL)" }
    $wid = @($supDb | Where-Object { $_.InstanceSQL -match '##WID|##SSEE' })
    $sqlLines += '' ; $sqlLines += 'Bases WID (locales aux SUP) :'
    if ($wid.Count) { foreach ($s in $wid) { $sqlLines += "    SUSDB ($($s.SUP))" } } else { $sqlLines += '    aucune' }
    $nr = @($supDb | Where-Object { -not $_.InstanceSQL })
    if ($nr.Count) { $sqlLines += ''; $sqlLines += 'SUSDB non lue :'; foreach ($s in $nr) { $sqlLines += "    $($s.SUP)" } }
    if (-not $supDb.Count) { $sqlLines += ''; $sqlLines += 'SUSDB : non lue' }

    # Active Directory : contrôleurs du domaine, primaire (maître PDC) en premier
    $adLines = @()
    try {
        $dom = [System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain()
        $pdc = [string]$dom.PdcRoleOwner.Name
        $dcs = @($dom.DomainControllers | Sort-Object @{ e = { $_.Name -ne $pdc } }, Name)
        $multiSite = @($dcs | ForEach-Object { $_.SiteName } | Sort-Object -Unique).Count -gt 1
        $adLines += "Domaine : $($dom.Name)"
        foreach ($dc in $dcs) { $adLines += "$(& $short $dc.Name) : $(if ($dc.Name -eq $pdc) { 'primaire (maître PDC)' } else { 'secondaire' })$(if ($multiSite) { ", site $($dc.SiteName)" })" }
    } catch { $adLines += "Annuaire non joignable ($($_.Exception.Message))" }

    # Console : inventaire (programmes et logiciels installés) et connexions de console des 30 derniers jours, hors serveur de site
    $consoles = [ordered]@{}
    $addCon = { param($name, $ver, $os, $src)
        $n = & $short $name
        if (-not $n) { return }
        if (-not $consoles.Contains($n)) { $consoles[$n] = [pscustomobject]@{ Nom = $n; Version = $null; OS = $null; Sources = New-Object System.Collections.Generic.List[string] } }
        if ($ver -and -not $consoles[$n].Version) { $consoles[$n].Version = [string]$ver }
        if ($os) { $consoles[$n].OS = [string]$os }
        if (-not $consoles[$n].Sources.Contains($src)) { $consoles[$n].Sources.Add($src) }
    }
    $flt = "LIKE '%Configuration Manager%Console%' OR {0} LIKE '%ConfigMgr%Console%' OR {0} LIKE '%SCCM%Console%'"
    foreach ($q in @(
        "SELECT s.Netbios_Name0 AS Nom, arp.Version0 AS Version, s.Operating_System_Name_and0 AS OS FROM v_Add_Remove_Programs arp JOIN v_R_System s ON s.ResourceID = arp.ResourceID WHERE (arp.DisplayName0 $($flt -f 'arp.DisplayName0')) AND ISNULL(s.Obsolete0,0) = 0 AND ISNULL(s.Decommissioned0,0) = 0",
        "SELECT s.Netbios_Name0 AS Nom, isw.ProductVersion0 AS Version, s.Operating_System_Name_and0 AS OS FROM v_GS_INSTALLED_SOFTWARE isw JOIN v_R_System s ON s.ResourceID = isw.ResourceID WHERE (isw.ProductName0 $($flt -f 'isw.ProductName0')) AND ISNULL(s.Obsolete0,0) = 0 AND ISNULL(s.Decommissioned0,0) = 0")) {
        try { foreach ($r in (Invoke-Sql $q)) { & $addCon $r.Nom $r.Version $r.OS 'inventaire' } } catch { }
    }
    try {
        foreach ($c in (Get-CimInstance -CimSession $ProvSession -Namespace $Ns -ClassName SMS_ConsoleAdminsData -ErrorAction Stop)) {
            $m = @($c.CimInstanceProperties | Where-Object { $_.Name -match 'Machine' -and $_.Value } | ForEach-Object { [string]$_.Value }) | Select-Object -First 1
            $v = @($c.CimInstanceProperties | Where-Object { $_.Name -match 'Version' -and $_.Value } | ForEach-Object { [string]$_.Value }) | Select-Object -First 1
            if ($m) { & $addCon $m $v $null 'connexion' }
        }
    } catch { }
    try {
        $o = Invoke-Sql @"
SELECT TOP 1 OBJECT_SCHEMA_NAME(c.object_id) AS S, OBJECT_NAME(c.object_id) AS O FROM sys.columns c JOIN sys.objects ob ON ob.object_id = c.object_id
WHERE c.name = 'ConsoleVersion' AND ob.type IN ('U', 'V') AND EXISTS (SELECT 1 FROM sys.columns c2 WHERE c2.object_id = c.object_id AND c2.name = 'MachineName')
ORDER BY CASE ob.type WHEN 'V' THEN 0 ELSE 1 END
"@
        if ($o) { foreach ($r in (Invoke-Sql "SELECT MachineName, MAX(ConsoleVersion) AS Version FROM [$($o.S)].[$($o.O)] GROUP BY MachineName")) { & $addCon $r.MachineName $r.Version $null 'connexion' } }
    } catch { }
    # Type des machines vues uniquement par les connexions de console
    $noOs = @($consoles.Values | Where-Object { -not $_.OS } | ForEach-Object Nom)
    if ($noOs.Count) {
        try { foreach ($r in (Invoke-Sql "SELECT Netbios_Name0 AS Nom, MAX(Operating_System_Name_and0) AS OS FROM v_R_System WHERE Netbios_Name0 IN ($(ConvertTo-SqlList $noOs)) GROUP BY Netbios_Name0")) { if ($consoles.Contains((& $short $r.Nom))) { $consoles[(& $short $r.Nom)].OS = [string]$r.OS } } } catch { }
    }
    $conList = @($consoles.Values | Where-Object { $_.Nom -ne (& $short $SiteServer) } |
                 Sort-Object @{ e = { if ($_.OS -like '*Server*') { 0 } elseif ($_.OS) { 1 } else { 2 } } }, Nom)
    $conLines = @()
    foreach ($c in ($conList | Select-Object -First 12)) {
        $type = if ($c.OS -like '*Server*') { 'serveur' } elseif ($c.OS) { 'poste' } else { 'type inconnu' }
        $conLines += "$($c.Nom) : $type$(if ($c.Version) { ", console $($c.Version)" })"
    }
    if ($conList.Count -gt 12) { $conLines += "... et $($conList.Count - 12) autres" }
    if (-not $conList.Count) { $conLines += 'Aucune console trouvée hors serveur de site' }

    # Clients du site central : nombre de postes par famille d'OS
    $os  = @(Get-OsData)
    $n10 = [int](($os | Where-Object { -not $_.Serveur -and $_.OS -like 'Windows 10*' } | Measure-Object Nb -Sum).Sum)
    $n11 = [int](($os | Where-Object { -not $_.Serveur -and $_.OS -like 'Windows 11*' } | Measure-Object Nb -Sum).Sum)
    $nSv = [int](($os | Where-Object { $_.Serveur } | Measure-Object Nb -Sum).Sum)
    $cliLines = @("Windows 11 : $n11 postes", "Windows 10 : $n10 postes", "Windows Server : $nSv serveurs")

    # Points de distribution : un par ligne, regroupés par groupe de distribution (un DP membre de plusieurs groupes apparaît dans chacun)
    $siteLines = @()
    if ($dpSrv.Count) {
        $siteLines += "Total : $($dpSrv.Count) (dont $(@($dpSrv | Where-Object { $pxe[$_] }).Count) avec PXE)"
        try {
            $bgIds = @(Get-CimInstance -CimSession $ProvSession -Namespace $Ns -ClassName SMS_BoundaryGroupSiteSystems | Where-Object { (& $short (Get-NalServer $_.ServerNALPath)) -in $dpSrv } | ForEach-Object GroupID | Sort-Object -Unique)
            $siteLines += "Groupes de limites associés : $($bgIds.Count)"
        } catch { }
        $dpGrp = Get-DpGroups
        $none  = '|aucun|'
        $byGrp = @{}
        foreach ($d in $dpSrv) {
            foreach ($g in @(if ($dpGrp[$d]) { $dpGrp[$d] } else { $none })) {
                if (-not $byGrp.ContainsKey($g)) { $byGrp[$g] = New-Object System.Collections.Generic.List[string] }
                $byGrp[$g].Add($d)
            }
        }
        if ($script:DpGroupsErr) { $siteLines += 'Groupes de distribution non lus (voir onglet Distribution)' }
        foreach ($g in @($byGrp.Keys | Sort-Object @{ e = { $_ -eq $none } }, { $_ })) {
            $siteLines += ''
            $siteLines += if ($g -eq $none) { "Sans groupe de distribution ($($byGrp[$g].Count)) :" } else { "Groupe de distribution $g ($($byGrp[$g].Count)) :" }
            foreach ($d in ($byGrp[$g] | Sort-Object)) { $siteLines += "    $(& $withPxe $d)" }
        }
    } else { $siteLines += 'Aucun point de distribution' }

    $box = [ordered]@{
        Internet = @{ Title = 'Internet'; Style = 'gris'; Lines = @('Microsoft Update (catalogue des mises à jour)', 'Services cloud Microsoft (mises à jour du site)') }
        Console  = @{ Title = 'Console'; Style = 'gris'; Lines = $conLines }
        Central  = @{ Title = "Serveur de site principal ($SiteCode)"; Style = 'bleu'; Lines = @($central) }
        AD       = @{ Title = 'Active Directory'; Style = 'gris'; Lines = $adLines }
        SQL      = @{ Title = 'Serveur(s) SQL'; Style = 'orange'; Lines = $sqlLines }
        SUP      = @{ Title = 'Serveur(s) SUP'; Style = 'bleu'; Lines = $supLines }
        DP       = @{ Title = 'Points de distribution'; Style = 'vert'; Lines = $siteLines }
        Clients  = @{ Title = 'Clients du site central'; Style = 'vert'; Lines = $cliLines }
    }
    Add-HtmlSection "Infrastructure SCCM du site $SiteCode" (New-InfraSvg $box @{ InternetLabel = $inetLbl; Pxe = [bool]($dpSrv | Where-Object { $pxe[$_] }) }) `
        -Note ("Schéma complété automatiquement. Serveur de site principal : rôles SCCM et serveurs qui les portent (hors SUP et points de distribution, qui ont leur propre bulle). " +
               "Console : machines où la console SCCM est installée (inventaire des programmes et logiciels installés) ou d'où elle a été ouverte ces 30 derniers jours (connexions de console), hors serveur de site. " +
               "Active Directory : contrôleurs du domaine du compte d'exécution. Clients : postes clients actifs (hors obsolètes). " +
               "SUP primaire : synchronisé depuis Microsoft Update (ou un WSUS amont) ; SUP secondaires : synchronisés depuis le primaire. " +
               "Points de distribution : regroupés par groupe de distribution (un DP membre de plusieurs groupes apparaît dans chacun). " +
               "Flèches : sens de la connexion (de l'initiateur vers le serveur) ; la flèche des clients vers le serveur de site représente le point de gestion.")

    # Système de chaque serveur : OS, mise à jour cumulative, disques, dernier démarrage (WMI, lecture seule)
    $fqdn = @{}; foreach ($r in $Roles) { $fqdn[(& $short $r.Server)] = [string]$r.Server }
    if (-not $fqdn[$pk]) { $fqdn[$pk] = [string]$prov.Machine }
    $srvList = @($srvRoles.Keys | Sort-Object)
    $sys = @{}; $i = 0
    foreach ($k in $srvList) {
        $i++; Write-Progress -Activity 'Infra : système des serveurs' -Status $k -PercentComplete ($i / $srvList.Count * 100)
        # -SkipDPCheck : pas d'interrogation des serveurs qui ne portent qu'un DP
        if ($SkipDPCheck -and -not @($srvRoles[$k] | Where-Object { $_ -ne 'SMS Distribution Point' }).Count) { continue }
        $sys[$k] = Get-ServerSystem $(if ($fqdn[$k]) { $fqdn[$k] } else { $k })
    }
    Write-Progress -Activity 'Infra : système des serveurs' -Completed

    $letters = @($sys.Values | ForEach-Object { $_.Disques } | ForEach-Object { $_.Lettre } | Sort-Object -Unique)
    $cuLate = @{}; $eosSoon = @{}
    $pm     = $LastPT.AddMonths(-1)
    $ptPrev = $pm.AddDays(((2 - [int]$pm.DayOfWeek + 7) % 7) + 7)   # Patch Tuesday du mois précédent
    $rows = foreach ($k in $srvList) {
        $r = $sys[$k]
        $o = [ordered]@{
            Serveur = $k
            Roles   = (@($srvRoles[$k] | ForEach-Object { if ($allTxt.Contains($_)) { $allTxt[$_] } else { $_ -replace '^SMS ' } }) | Sort-Object) -join ', '
            PXE     = [bool]$pxe[$k]
            OS      = if (-not $r) { 'non testé (-SkipDPCheck)' } else { $r.Err }
            Version = $null; MiseAJour = $null
        }
        foreach ($l in $letters) {
            $d = $r.Disques | Where-Object Lettre -eq $l | Select-Object -First 1
            $o["Disque $l espace libre / total"] = if ($d) { "{0:N0}/{1:N0} Go`n{2:N0}%" -f $d.LibreGo, $d.TotalGo, $d.LibrePct } else { $null }
        }
        $o.DernierDemarrage = $null; $o.UpTime_J = $null
        if ($r.Os) {
            $srvOs = [string]$r.Os.Caption -like '*Server*'
            $ver   = if ($null -ne $r.Ubr) { "$($r.Os.Version).$($r.Ubr)" } else { [string]$r.Os.Version }
            $info  = Get-OsInfo $ver $srvOs
            $cu    = Get-CuLevel $ver $srvOs
            $boot  = $r.Os.LastBootUpTime
            $cuLate[$k]         = Test-CuLate $cu.Mois
            $o.OS               = if (-not $info.Reference) { ([string]$r.Os.Caption -replace '^Microsoft ', '') } else { $info.OS }
            $o.Version          = $ver
            $o.MiseAJour        = if ($cu.Kb -and $cu.Date) { "$($cu.Kb) du $($cu.Date.ToString('dd/MM/yyyy'))$(if (-not $cu.Exact) { ' + correctif ultérieur' })" } else { $cu.Mois }
            if ($cu.Mois -eq 'n/d' -and $r.Qfe) {
                # Version absente du catalogue (produit non synchronisé par le SUP) : dernier correctif installé, en retard s'il précède le Patch Tuesday du mois précédent
                $o.MiseAJour = "$($r.Qfe.Kb) installé le $($r.Qfe.Date.ToString('dd/MM/yyyy')) (dernier correctif)"
                $cuLate[$k]  = $r.Qfe.Date -lt $ptPrev
            }
            $o.DernierDemarrage = $boot
            $o.UpTime_J         = if ($boot) { [int][math]::Floor(((Get-Date) - $boot).TotalDays) } else { $null }
            if ($info.FinSupport) {
                $eos  = [datetime]::ParseExact($info.FinSupport, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
                $left = [int][math]::Floor(($eos - (Get-Date).Date).TotalDays)
                if ($left -lt 365) { $o.OS = "$($o.OS) (fin de support le $($eos.ToString('dd/MM/yyyy')))" }
                if ($left -lt 0)       { $eosSoon[$k] = $true; Add-Finding CRITIQUE 'Serveurs' "$k : $($info.OS) hors support depuis le $($eos.ToString('dd/MM/yyyy'))" }
                elseif ($left -lt 365) { $eosSoon[$k] = $true; Add-Finding ALERTE 'Serveurs' "$k : $($info.OS), fin de support le $($eos.ToString('dd/MM/yyyy')) (dans $left j)" }
            }
            if ($cuLate[$k])        { Add-Finding ALERTE 'Serveurs' "$k : mise à jour cumulative en retard ($($o.MiseAJour))" }
            if ($o.UpTime_J -gt 40) { Add-Finding ALERTE 'Serveurs' "$k : pas de redémarrage depuis $($o.UpTime_J) j" }
        }
        foreach ($d in @($r.Disques | Where-Object { $_.LibrePct -lt 10 })) {
            Add-Finding $(if ($d.LibrePct -lt 5) { 'CRITIQUE' } else { 'ALERTE' }) 'Serveurs' ("{0} : disque {1} à {2:N0} % libre ({3:N1} Go)" -f $k, $d.Lettre, $d.LibrePct, $d.LibreGo)
        }
        [pscustomobject]$o
    }
    $red = @{
        OS        = { $eosSoon[$_.Serveur] -or [string]$_.OS -like 'n/d*' }
        MiseAJour = { $cuLate[$_.Serveur] }
        UpTime_J  = { $_.UpTime_J -gt 40 } }
    foreach ($l in $letters) {
        $red["Disque $l espace libre / total"] = [scriptblock]::Create("`$v = [string]`$_.'Disque $l espace libre / total'; `$v -match '(\d+)%' -and [int]`$Matches[1] -lt 10")
    }
    Add-Section 'Infra : rôles et système par serveur' $rows -Red $red `
        -Note ("Tous les serveurs portant un rôle SCCM. OS : version de Windows, avec la date de fin du support étendu seulement si elle est dépassée ou à moins d'un an (en rouge) ; n/d : serveur non interrogeable (WMI). " +
               "Version : numéro de build complet (révision lue dans le registre). MiseAJour : mise à jour cumulative correspondant à cette révision et sa date de publication, lues dans le catalogue synchronisé par SCCM, " +
               "« + correctif ultérieur » si la révision est plus récente (correctif hors cycle), « < mois » si plus ancienne que le catalogue ; rouge si plus d'un mois de retard sur le dernier Patch Tuesday. " +
               "Si la version est absente du catalogue (produit Windows Server non synchronisé par le SUP) : dernier correctif installé d'après Windows (Win32_QuickFixEngineering) et sa date d'installation, " +
               "rouge s'il est antérieur au Patch Tuesday du mois précédent. " +
               "Colonnes Disque : espace libre / taille totale en Go, puis pourcentage libre, rouge sous 10 %. UpTime_J : jours depuis le dernier démarrage, rouge au-delà de 40 j (mises à jour mensuelles non finalisées).")
    $conWks = @($conList | Where-Object { $_.OS -and $_.OS -notlike '*Server*' })
    Add-Section 'Infra : consoles SCCM détectées' ($conList | Select-Object Nom, @{ n = 'Type'; e = { if ($_.OS -like '*Server*') { 'Serveur' } elseif ($_.OS) { 'Poste' } else { 'Inconnu' } } }, OS, Version,
                                                    @{ n = 'Source'; e = { ($_.Sources | ForEach-Object { if ($_ -eq 'inventaire') { 'Installée (inventaire logiciel)' } else { 'Ouverte depuis ce poste (30 derniers jours)' } }) -join ', ' } }) `
        -Red @{ Type = { $conWks.Count -gt 5 -and $_.Type -eq 'Poste' } } `
        -Note ("Hors serveur de site. Source : « Installée » = la console figure dans les programmes installés (inventaire logiciel du client SCCM) ; « Ouverte depuis ce poste » = " +
               "la console s'est connectée au site depuis cette machine (Administration > Sécurité > Connexions de console, SCCM n'en garde que les 30 derniers jours). " +
               "Une machine sans client SCCM n'apparaît donc que si la console y a été ouverte dans les 30 derniers jours. " +
               "Type en rouge : console installée sur plus de 5 postes de travail. Chaque console ouvre l'accès au fournisseur SMS avec les droits de la personne connectée : " +
               "plus elle est répandue, plus la surface d'attaque augmente (poste non durci, session volée) et plus il y a de consoles à mettre à jour après chaque version de SCCM.")
    if ($conWks.Count -gt 5) {
        Add-Finding ALERTE 'Consoles' ("Console SCCM installée sur $($conWks.Count) postes de travail (au-delà de 5). Recommandation : la réserver à quelques postes d'administration dédiés " +
                                       "ou à un serveur de rebond (bureau à distance ou RemoteApp), la désinstaller des autres postes et limiter les droits de chacun avec le RBAC.")
    }
}
#endregion

#region Rapport
$counts = ($Findings | Group-Object Niveau | ForEach-Object { "$($_.Name) : $($_.Count)" }) -join ' | '
# Onglet Site : tableaux des prérequis affichés en dernier
foreach ($x in @($Sections | Where-Object { $_.Tab -eq 'Site' -and $_.Title -like 'Prérequis*' })) { [void]$Sections.Remove($x); $Sections.Add($x) }
# -Onglets : tableaux et constats des contrôles exécutés seulement par dépendance retirés du rapport
if ($TabSel) {
    foreach ($x in @($Sections | Where-Object { $_.Tab -notin $TabSel })) { [void]$Sections.Remove($x) }
    foreach ($x in @($Findings | Where-Object { $_.Onglet -ne 'Constats' -and $_.Onglet -notin $TabSel })) { [void]$Findings.Remove($x) }
}
$html = New-HtmlReport -Title "Bilan de santé SCCM | site $SiteCode ($SiteServer)" `
    -Meta "Script v$ScriptVersion$(if ($TabSel) { ' | Onglets : ' + ($TabSel -join ', ') }) | Généré le $(Get-Date -Format 'dd/MM/yyyy HH:mm') | Période : $Days j | SQL : $SqlServer / $Database | Heures locales"
$htmlPath = Join-Path $ReportDir "SCCMHealth_${SiteCode}_${stamp}.html"
$html | Out-File -FilePath $htmlPath -Encoding utf8

Get-CimSession | Remove-CimSession
Write-Host "`nTerminé. $counts" -ForegroundColor White
Write-Host "Rapport : $htmlPath" -ForegroundColor White
Write-Host "Journal : $(Join-Path $LogDir "SCCMHealth_${stamp}.log")" -ForegroundColor White
Stop-Transcript | Out-Null
#endregion