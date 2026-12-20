"""Actions Windows déclenchées depuis la fenêtre privée uniquement."""
import os
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path

SECURITY = "Autoriser l’accès à Security"
SYSMON = "Installer et configurer Sysmon"
READ_SYSMON = "Actualiser Sysmon"
SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
CONFIGURE = "Activer le profil Sysmon étendu"
NOTICES = {
    CONFIGURE: (
        "Remplacer la configuration Sysmon actuelle sur ce PC ?\n\n"
        "Ce profil remplace les règles et exclusions existantes sans sauvegarde. Refuse si le PC est géré "
        "ou si tu souhaites conserver des règles personnalisées.\n\n"
        "Windows enregistrera durablement les processus, connexions réseau, créations de fichiers et "
        "changements du registre. Ces journaux sensibles peuvent être volumineux. Aucun historique recréé. "
        "Windows demandera ensuite ton accord administrateur. Continuer ?"
    ),
    READ_SYSMON: (
        "Autoriser une lecture ponctuelle de Sysmon du début de cet examen jusqu’à maintenant ?\n\n"
        "Windows demandera une autorisation pour Windows PowerShell. Jusqu’à 5 000 événements "
        "peuvent contenir des comptes, chemins et commandes. Ils seront traités en mémoire. "
        "Les autres journaux conserveront leur période initiale. Aucun droit permanent ne sera ajouté."
    ),
    SECURITY: (
        "Autoriser une lecture unique du journal Security sur la période de cette enquête ?\n\n"
        "Windows pourra demander une élévation pour Windows PowerShell. Tous les événements disponibles "
        "seront analysés en mémoire. Une longue période peut demander beaucoup de mémoire. Ils peuvent contenir des comptes et des IP.\n\n"
        "Aucun droit permanent ne sera ajouté. Fermer la session efface le rapport de Trace."
    ),
    SYSMON: (
        "Installer Microsoft Sysmon et son pilote sur ce PC Windows x64 ?\n\n"
        "Windows demandera une autorisation pour Windows PowerShell. Trace activera la fonctionnalité Sysmon "
        "intégrée si elle existe, sans redémarrage automatique. Windows Update pourra télécharger des composants. "
        "Uniquement si cette fonctionnalité est absente, Trace téléchargera Sysmon depuis live.sysinternals.com "
        "et vérifiera sa signature Microsoft. Le service démarre avec Windows. "
        "La configuration active les créations de processus avec SHA-256, les connexions réseau, les créations de fichiers et les changements du registre. Le volume peut être important.\n\n"
        "Windows conservera les nouveaux événements, y compris des lignes de commande potentiellement sensibles, "
        "même après la fermeture de Trace. Aucun historique antérieur ne pourra être recréé. "
        "Une installation déjà détectée ne sera pas reconfigurée.\n\n"
        "La licence Microsoft pourra être présentée avant installation. Continuer ?"
    )
}

# Le processus élevé ne reçoit que du code fixe, deux dates ISO et un identifiant aléatoire.
# Les données des journaux ne figurent jamais dans une ligne de commande.
READER = r"""
$ErrorActionPreference = 'Stop'
try {
    $pipe = [IO.Pipes.NamedPipeClientStream]::new('.', 'PIPE_NAME', 'Out', 'None', 'Identification')
    $pipe.Connect(10000)
    $quote = [char]39
    $filter = '*[System[TimeCreated[@SystemTime>=' + $quote + 'TIME_START' + $quote + ' and @SystemTime<=' + $quote + 'TIME_END' + $quote + ']]]'
    $query = [Diagnostics.Eventing.Reader.EventLogQuery]::new('CHANNEL_NAME', 'LogName', $filter)
    $query.ReverseDirection = $true
    $reader = [Diagnostics.Eventing.Reader.EventLogReader]::new($query)
    $out = [IO.StreamWriter]::new($pipe, [Text.UTF8Encoding]::new($false))
    $out.Write('<Events>')
    for ($i=0; READ_CONDITION; $i++) {
        $item = $reader.ReadEvent()
        if ($null -eq $item) { break }
        try { $out.Write($item.ToXml()) } finally { $item.Dispose() }
    }
    $out.Write('</Events>')
    $out.Dispose()
    $reader.Dispose()
    exit 0
} catch { exit 21 }
"""

VERIFY_SYSMON = r"""
$env:PSModulePath = $PSHOME + '\Modules'
Import-Module Microsoft.PowerShell.Security -ErrorAction Stop
$sig = Get-AuthenticodeSignature -LiteralPath $binary
if ($sig.Status -ne 'Valid' -or $null -eq $sig.SignerCertificate) { exit 33 }
$cert = $sig.SignerCertificate
$publisher = $cert.GetNameInfo('SimpleName',$false)
if ($publisher -notin @('Microsoft Corporation','Microsoft Windows Publisher') -or
    $cert.Subject -notmatch '(?:^|,\s*)O=Microsoft Corporation(?:,|$)') { exit 36 }
$product = [Diagnostics.FileVersionInfo]::GetVersionInfo($binary)
if ($product.OriginalFilename -ine 'Sysmon64.exe' -or
    $product.ProductName -ine 'Sysinternals Sysmon') { exit 37 }
"""

PROFILE_XML = """$profile = '<Sysmon schemaversion=~4.82~><HashAlgorithms>SHA256</HashAlgorithms><EventFiltering><ProcessCreate onmatch=~exclude~ /><NetworkConnect onmatch=~exclude~ /><FileCreate onmatch=~exclude~ /><RegistryEvent onmatch=~exclude~ /></EventFiltering></Sysmon>'"""

CONFIGURATOR = r"""
$ErrorActionPreference = 'Stop'
$env:PSModulePath = $PSHOME + '\Modules'
try {
    if (Get-Service -Name Sysmon -ErrorAction SilentlyContinue) {
        $binary = Join-Path ([Environment]::SystemDirectory) 'Sysmon.exe'
        $sig = Get-AuthenticodeSignature -LiteralPath $binary
        if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch '(?:^|,\s*)O=Microsoft Corporation(?:,|$)') { exit 33 }
    } elseif (Get-Service -Name Sysmon64 -ErrorAction SilentlyContinue) {
        $binary = Join-Path ([Environment]::GetFolderPath('Windows')) 'Sysmon64.exe'
        VERIFY_SYSMON
    } else { exit 44 }
    $folder = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) ('TraceSetup-' + [guid]::NewGuid().ToString('N'))
    $null = New-Item -Path $folder -ItemType Directory -ErrorAction Stop
    try {
        $config = Join-Path $folder 'trace.xml'
        PROFILE_XML
        [IO.File]::WriteAllText($config,$profile.Replace([char]126,[char]34),[Text.Encoding]::ASCII)
        & $binary -c $config | Out-Null
        if ($LASTEXITCODE -ne 0) { exit 44 }
    } finally {
        [IO.File]::Delete($config)
        [IO.Directory]::Delete($folder,$false)
    }
    exit 0
} catch { exit 44 }
"""

INSTALLER = r"""
$ErrorActionPreference = 'Stop'
$env:PSModulePath = $PSHOME + '\Modules'
$channel = 'Microsoft-Windows-Sysmon/Operational'
function Test-SysmonPresent {
    if (Get-Service -Name Sysmon,Sysmon64,Sysmon64a -ErrorAction SilentlyContinue) { return $true }
    if (Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\SysmonDrv') { return $true }
    if ([Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession.GetLogNames() -contains $channel) { return $true }
    return $false
}
if ($env:PROCESSOR_ARCHITECTURE -ne 'AMD64') { exit 30 }
if (Test-SysmonPresent) { exit 31 }
$stage = 39
$download = $null
$config = $null
$folder = $null
$nativeCode = 0
try {
    $feature = Get-WindowsOptionalFeature -Online -ErrorAction Stop | Where-Object FeatureName -eq 'Sysmon'
    if ($feature) {
        $stage = 40
        if ($feature.State -in @('EnablePending','DisablePending')) { exit 41 }
        if ($feature.State -ne 'Enabled') {
            $result = Enable-WindowsOptionalFeature -Online -FeatureName Sysmon -NoRestart -ErrorAction Stop
            if ($result.RestartNeeded) { exit 41 }
        }
        $stage = 42
        $binary = Join-Path ([Environment]::SystemDirectory) 'Sysmon.exe'
        if (-not [IO.File]::Exists($binary)) { exit 42 }
        $sig = Get-AuthenticodeSignature -LiteralPath $binary
        if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch '(?:^|,\s*)O=Microsoft Corporation(?:,|$)') { exit 33 }
    }
    $stage = 32
    $folder = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) ('TraceSetup-' + [guid]::NewGuid().ToString('N'))
    $null = New-Item -Path $folder -ItemType Directory -ErrorAction Stop
    $config = Join-Path $folder 'trace.xml'
    if (-not $feature) {
        $download = Join-Path $folder 'Sysmon64.exe'
        $binary = $download
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -UseBasicParsing -Uri 'https://live.sysinternals.com/Sysmon64.exe' -OutFile $binary -MaximumRedirection 0 -TimeoutSec 90
        $stage = 33
        VERIFY_SYSMON
    }
    $stage = 38
    PROFILE_XML
    [IO.File]::WriteAllText($config,$profile.Replace([char]126,[char]34),[Text.Encoding]::ASCII)
    if (Get-Service -Name Sysmon,Sysmon64,Sysmon64a -ErrorAction SilentlyContinue) { exit 31 }
    if (-not $feature -and (Test-SysmonPresent)) { exit 31 }
    $stage = 34
    Set-Location -LiteralPath $folder
    $setup = [Diagnostics.ProcessStartInfo]::new()
    $setup.FileName = $binary
    $setup.WorkingDirectory = $folder
    $setup.UseShellExecute = $true
    $setup.WindowStyle = 'Normal'
    $setup.Arguments = '-i ' + [char]34 + $config + [char]34
    $installer = [Diagnostics.Process]::Start($setup)
    $installer.WaitForExit()
    $nativeCode = $installer.ExitCode
    $stage = 35
    for ($i=0; $i -lt 10; $i++) {
        $service = Get-Service -Name Sysmon64,Sysmon -ErrorAction SilentlyContinue
        $log = Get-WinEvent -ListLog $channel -ErrorAction SilentlyContinue
        if ($log.IsEnabled -and $service.Status -contains 'Running') { exit 0 }
        Start-Sleep -Seconds 1
    }
    if ($nativeCode -ne 0) {
        if ($nativeCode -ge -99999 -and $nativeCode -le 99999) { exit (200000 + $nativeCode) }
        exit 43
    }
    exit 35
} catch { exit $stage }
finally {
    Set-Location -LiteralPath ([Environment]::SystemDirectory)
    foreach ($file in @($download,$config)) {
        if ($file -and [IO.File]::Exists($file)) { [IO.File]::Delete($file) }
    }
    if ($folder -and [IO.Directory]::Exists($folder)) { [IO.Directory]::Delete($folder,$false) }
}
"""

# Un canal Windows privé à instance unique relie le lecteur au processus non élevé.
# Le seul flux de retour est le XML des événements Security, jamais un fichier.
BROKER = r"""
$ErrorActionPreference = 'Stop'
$env:PSModulePath = $PSHOME + '\Modules'
$script = @'
CHILD_SCRIPT
'@
$read = READ_SECURITY
try {
    if ($read) {
        $name = 'Trace-' + [guid]::NewGuid().ToString('N')
        $pipe = [IO.Pipes.NamedPipeServerStream]::new($name,'In',1,'Byte','Asynchronous')
        $connect = $pipe.BeginWaitForConnection($null,$null)
        $script = $script.Replace('PIPE_NAME',$name)
    }
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
    $start.WorkingDirectory = [Environment]::SystemDirectory
    $start.UseShellExecute = $true
    $start.Verb = 'runas'
    $start.WindowStyle = 'Hidden'
    $start.Arguments = '-NoLogo -NoProfile -NonInteractive -Command ' + $script
    $p = [Diagnostics.Process]::Start($start)
    if ($read) {
        while (!$connect.AsyncWaitHandle.WaitOne(200)) {
            if ($p.HasExited) { exit 21 }
        }
        $pipe.EndWaitForConnection($connect)
        $pipe.CopyTo([Console]::OpenStandardOutput())
    }
    $p.WaitForExit()
    exit $p.ExitCode
} catch {
    if ($_.Exception.GetBaseException().NativeErrorCode -eq 1223) { exit 20 }
    exit 22
} finally {
    if ($pipe) { $pipe.Dispose() }
}
"""

MESSAGES = {
    20:"Autorisation Windows refusée. Opération annulée.",
    21:"Lecture de Security impossible. Vérifie les droits du compte choisi.",
    22:"Windows n’a pas pu ouvrir la demande d’autorisation.",
    30:"Ce programme d’installation nécessite Windows x64.",
    31:"Un composant Sysmon existe déjà. Sa configuration a été préservée.",
    32:"Préparation ou téléchargement Microsoft impossible. Vérifie la connexion.",
    33:"Windows n’a pas validé la signature numérique du fichier. Installation bloquée (33).",
    34:"Impossible de démarrer ou de suivre le programme d’installation Sysmon (34).",
    35:"Le service ou le canal Sysmon n’a pas été confirmé. Vérifie son état dans Windows.",
    36:"Le certificat ne correspond pas à un éditeur Microsoft attendu. Installation bloquée (36).",
    37:"Le produit signé ne correspond pas à Sysmon64. Installation bloquée (37).",
    38:"Impossible de préparer ou de vérifier la configuration Sysmon. Installation interrompue (38).",
    39:"Windows n’a pas pu vérifier ses fonctionnalités facultatives (39). Installation interrompue.",
    40:"Windows n’a pas pu activer la fonctionnalité intégrée Sysmon (40). Vérifie Windows Update et la stratégie de ce PC.",
    41:"Windows demande un redémarrage. Redémarre quand tu le souhaites, puis relance l’examen.",
    42:"Fonctionnalité détectée, mais le binaire Sysmon de Windows est introuvable ou inaccessible (42).",
    44:"Profil non confirmé. Vérifie le service, sa version et les stratégies Windows.",
    43:"Sysmon a signalé un échec. Le service et le journal n’ont pas été confirmés (43).",
}


def script_for(action,start,end):
    if action in (SECURITY,READ_SYSMON):
        if not all(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z",d,re.ASCII) for d in (start,end)):
            raise ValueError("Dates incorrectes")
        channel="Security" if action==SECURITY else SYSMON_CHANNEL
        script=READER.replace("TIME_START",start).replace("TIME_END",end).replace("CHANNEL_NAME",channel)
        script=script.replace("READ_CONDITION","$true" if action==SECURITY else "$i -lt 5000")
    elif action in (SYSMON,CONFIGURE):
        script=(INSTALLER if action==SYSMON else CONFIGURATOR).replace("PROFILE_XML",PROFILE_XML).replace("VERIFY_SYSMON",VERIFY_SYSMON)
    else:
        raise ValueError("Action inconnue")
    return BROKER.replace("CHILD_SCRIPT",script).replace("READ_SECURITY","$false" if action in (SYSMON,CONFIGURE) else "$true")


def stream_security(args):
    from xml.etree import ElementTree as ET
    from traceapp.engine import windows
    items=[]
    skipped=0
    root=None
    with subprocess.Popen(args,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                          creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0)) as proc:
        try:
            for stage,node in ET.iterparse(proc.stdout,events=("start","end")):
                if root is None:
                    root=node
                    if root.tag!="Events":
                        raise ET.ParseError("Format Security inattendu")
                if stage=="end" and node.tag.split("}")[-1]=="Event":
                    try:
                        item=windows(node,len(items)+skipped+1)
                        if item["channel"]!="Security":
                            raise ValueError()
                        item["source"]="Security"
                        items.append(item)
                    except (ValueError,TypeError,AttributeError,KeyError,OverflowError):
                        skipped+=1
                    root.clear()
        except ET.ParseError:
            proc.stdout.close()
            if proc.wait()==0 and root is not None:
                raise RuntimeError("Lecture Security incomplète.")
        code=proc.wait()
    return subprocess.CompletedProcess(args,code,(items,skipped))


def execute(action,start,end):
    exe=Path(os.environ["SystemRoot"])/"System32/WindowsPowerShell/v1.0/powershell.exe"
    args=[str(exe),"-NoProfile","-NonInteractive","-Command",script_for(action,start,end)]
    result=stream_security(args) if action==SECURITY else subprocess.run(
        args,capture_output=True,creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0))
    if result.returncode:
        if action==READ_SYSMON and result.returncode==21:
            raise RuntimeError("Sysmon inaccessible même après la demande Windows. Vérifie les droits et le canal.")
        if action==SYSMON and 100001<=result.returncode<=299999:
            raise RuntimeError(f"Sysmon a renvoyé le code {result.returncode-200000}. Le service et le journal n’ont pas été confirmés.")
        raise RuntimeError(MESSAGES.get(result.returncode,"Échec de l’opération Windows. Vérifie les autorisations."))
    if action==SECURITY:
        return result.stdout
    return result.stdout.decode("utf8") if action==READ_SYSMON else None


def approve(action,ask):
    return ask(action,NOTICES[action],default="no",icon="warning") is True


def buttons(root,frame,data,refresh,include_security,include_sysmon=None):
    from tkinter import messagebox,ttk
    import threading
    from queue import Queue

    controls={}
    done=set()
    status=ttk.Label(frame,text="Accord requis pour chaque action.")

    def enabled():
        for name,button in controls.items():
            button.configure(state="disabled" if name in done else "normal")

    def clicked(name):
        if not approve(name,lambda *a,**kw:messagebox.askyesno(*a,parent=root,**kw)):
            status.configure(text="Annulé. Aucun changement.")
            return
        for button in controls.values():
            button.configure(state="disabled")
        status.configure(text="Demande Windows en cours…")
        reply=Queue()
        end=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ") if name==READ_SYSMON else data["end"]

        def run():
            try:
                reply.put((execute(name,data["start"],end),None))
            except RuntimeError as exc:
                reply.put((None,str(exc)))
            except Exception:
                reply.put((None,"Opération interrompue. Vérifie les autorisations et la disponibilité de Windows PowerShell."))

        def finish():
            if reply.empty():
                root.after(200,finish)
                return
            result,error=reply.get()
            try:
                if error:
                    status.configure(text="Opération non confirmée.")
                    messagebox.showwarning("Trace",error,parent=root)
                    return
                if name==CONFIGURE:
                    done.add(name)
                    status.configure(text="Profil appliqué. Actualise Sysmon après quelques minutes.")
                    return
                if name in (SECURITY,READ_SYSMON):
                    try:
                        if name==READ_SYSMON:
                            include_sysmon(data,result,end)
                        else:
                            include_security(data,result)
                    except Exception:
                        status.configure(text="Lecture incomplète. Rapport préservé.")
                        return
                    refresh()
                    if name==READ_SYSMON:
                        status.configure(text=f"Sysmon actualisé · {data['sources']['Sysmon']} événements.")
                        return
                    status.configure(text="Security lu pour cet examen uniquement.")
                else:
                    data["sysmon_state"]="installed"
                    data["warnings"]=[w for w in data["warnings"] if not w.startswith("Sysmon —")]
                    data["warnings"].append("Sysmon — Installé après la collecte. Clique sur Actualiser Sysmon pour lire les nouveaux événements.")
                    refresh()
                    status.configure(text="Sysmon installé et vérifié.")
                done.add(name)
                if name==SYSMON:
                    controls[name].pack_forget()
                    add_reader()
            finally:
                enabled()
        threading.Thread(target=run,daemon=True).start()
        root.after(200,finish)

    def add_reader():
        if include_sysmon and READ_SYSMON not in controls:
            controls[READ_SYSMON]=ttk.Button(frame,text=READ_SYSMON,command=lambda:clicked(READ_SYSMON))
            controls[READ_SYSMON].pack(side="left",padx=5,pady=5)
            if SYSMON not in done:
                controls[CONFIGURE]=ttk.Button(frame,text=CONFIGURE,command=lambda:clicked(CONFIGURE))
                controls[CONFIGURE].pack(side="left",padx=5,pady=5)

    for action,channel in ((SECURITY,"Security"),(SYSMON,"Sysmon")):
        if action==SYSMON and data.get("sysmon_state")!="absent":
            continue
        if channel in data["sources"] and (data["sources"][channel] or any(
                w.startswith(channel+" — Aucun événement") for w in data["warnings"])):
            done.add(action)
        controls[action]=ttk.Button(frame,text=action,command=lambda a=action:clicked(a))
        controls[action].pack(side="left",padx=5,pady=5)
    if data.get("sysmon_state") in ("authorized","installed","declined","denied"):
        add_reader()
    status.pack(side="left",padx=8)
    enabled()

