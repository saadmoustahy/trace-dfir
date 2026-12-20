import unittest
from unittest.mock import Mock,patch

import actions_windows as actions
from mon_pc import include_security,include_sysmon,query

STAMP="2026-12-14T10:00:00.000000Z"
PROCESS="""<Events><Event><System><EventID>1</EventID><Provider Name="Microsoft-Windows-Sysmon"/>
<Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>test</Computer>
<TimeCreated SystemTime="2026-12-14T09:47:00Z"/></System><EventData>
<Data Name="Image">sample.exe</Data><Data Name="User">lab</Data></EventData></Event></Events>"""
SAMPLE="""<Events><Event><System><EventID>4625</EventID><Channel>Security</Channel>
<Computer>test</Computer><TimeCreated SystemTime="2026-12-14T09:45:00Z"/></System>
<EventData><Data Name="IpAddress">192.0.2.10</Data></EventData></Event></Events>"""


def fixture():
    return dict(events=[],sources={"Security":0,"Sysmon":0},sysmon_state="absent",
                warnings=["Security — Accès refusé (5)","Sysmon — Canal introuvable"],
                start=STAMP,end=STAMP)


class WindowsActions(unittest.TestCase):
    def test_security_stream(self):
        import sys
        for encoding in ("utf8","utf-16-le"):
            batch=actions.stream_security([sys.executable,"-B","-c",
                f"import sys;sys.stdout.buffer.write(('<Events>'+{SAMPLE[8:-9]!r}*5002+'</Events>').encode('{encoding}'))"])
            data=fixture()
            include_security(data,batch.stdout)
            self.assertEqual(data["sources"]["Security"],5002)
            self.assertFalse(any(w.startswith("Security") for w in data["warnings"]))
        self.assertNotIn("5000",actions.script_for(actions.SECURITY,STAMP,STAMP))

    def test_extended(self):
        data=fixture()
        for code,key,value in [(3,"DestinationIp","8.8.8.8"),(11,"TargetFilename",r"C:\Startup\test.exe"),
                               (12,"TargetObject",r"HKLM\CurrentVersion\Run\test"),
                               (13,"TargetObject",r"HKLM\CurrentVersion\Run\test"),
                               (14,"TargetObject",r"HKLM\CurrentVersion\Run\test")]:
            xml=PROCESS.replace(">1<",f">{code}<").replace("sample.exe",r"C:\Temp\sample.exe").replace(
                "</EventData>",f'<Data Name="Initiated">true</Data><Data Name="{key}">{value}</Data></EventData>')
            include_sysmon(data,xml,STAMP)
            self.assertIn(value,data["events"][0]["detail"])
            self.assertEqual(len(data["alerts"]),1)
        for action in (actions.SYSMON,actions.CONFIGURE):
            script=actions.script_for(action,STAMP,STAMP)
            for tag in ("NetworkConnect","FileCreate","ProcessCreate","RegistryEvent"):
                self.assertIn(tag,script)

    def test_sysmon_refresh(self):
        data=fixture()
        include_security(data,SAMPLE)
        include_sysmon(data,PROCESS,STAMP)
        include_sysmon(data,PROCESS,STAMP)
        self.assertEqual(data["sources"],{"Sysmon":1,"Security":1})
        self.assertEqual(data["counts"]["Processus créé"],1)
        self.assertFalse(data["warnings"])
        with self.assertRaises(ValueError):
            include_sysmon(data,SAMPLE,STAMP)
        self.assertEqual(len(data["events"]),2)

    @patch.dict("os.environ",{"SystemRoot":"Windows"})
    @patch("actions_windows.execute",return_value=PROCESS)
    @patch("mon_pc.subprocess.run")
    def test_sysmon_refus_standard(self,run,execute):
        run.return_value.returncode=5
        self.assertIsNone(query("Sysmon",STAMP,STAMP)[0])
        execute.assert_not_called()
        self.assertEqual(query("Sysmon",STAMP,STAMP,allow_elevation=True)[0],PROCESS)
        execute.assert_called_once_with(actions.READ_SYSMON,STAMP,STAMP)
        script=actions.script_for(actions.READ_SYSMON,STAMP,STAMP)
        self.assertIn("Microsoft-Windows-Sysmon/Operational",script)
        self.assertNotIn("Enable-WindowsOptionalFeature",script)
        self.assertNotIn("Invoke-WebRequest",script)

    @patch("tkinter.ttk.Label")
    @patch("tkinter.ttk.Button")
    def test_installation_uniquement_si_absent(self,button,label):
        for state in ("absent","declined","partial","authorized","unknown","denied","disabled","excluded"):
            button.reset_mock()
            data=fixture()
            data["sysmon_state"]=state
            actions.buttons(Mock(),Mock(),data,Mock(),include_security)
            texts=[call.kwargs["text"] for call in button.call_args_list]
            self.assertEqual(actions.SYSMON in texts,state=="absent")

    def test_approval(self):
        for answer in (False,None,"yes"):
            ask=Mock(return_value=answer)
            self.assertFalse(actions.approve(actions.SECURITY,ask))
            self.assertEqual(ask.call_args.kwargs["default"],"no")

    def test_refresh(self):
        data=fixture()
        include_security(data,SAMPLE)
        include_security(data,SAMPLE)
        self.assertEqual(data["counts"]["Échec"],1)
        self.assertEqual(data["sources"]["Security"],1)
        self.assertEqual(len(data["warnings"]),1)
        self.assertIn("Sysmon",data["warnings"][0])
        with self.assertRaises(ValueError):
            include_security(data,SAMPLE.replace("Security","System"))
        self.assertEqual(data["sources"]["Security"],1)

    def test_separation(self):
        read=actions.script_for(actions.SECURITY,STAMP,STAMP)
        install=actions.script_for(actions.SYSMON,STAMP,STAMP)
        self.assertNotIn("Invoke-WebRequest",read)
        self.assertNotIn("EventLogReader",install)
        self.assertIn("Get-AuthenticodeSignature",install)
        self.assertNotIn("-accepteula",install.lower())
        self.assertIn(actions.VERIFY_SYSMON,install)
        self.assertLess(install.index(actions.VERIFY_SYSMON),install.index("$setup.FileName = $binary"))
        self.assertIn("-FeatureName Sysmon -NoRestart",install)
        self.assertIn("foreach ($file in @($download,$config))",install)
        self.assertNotIn("@($binary,$config)",install)
        with self.assertRaises(ValueError):
            actions.script_for(actions.SECURITY,"invalid",STAMP)
        with self.assertRaises(ValueError):
            actions.script_for("other",STAMP,STAMP)

    @unittest.skipUnless(actions.os.name=="nt","Windows PowerShell")
    def test_identite_sysmon(self):
        # Seules les métadonnées simulées passent dans les conditions réelles.
        check=actions.VERIFY_SYSMON
        check=check.replace("$sig = Get-AuthenticodeSignature -LiteralPath $binary","")
        check=check.replace("$publisher = $cert.GetNameInfo('SimpleName',$false)","")
        check=check.replace("$product = [Diagnostics.FileVersionInfo]::GetVersionInfo($binary)","")
        fixture="""$ErrorActionPreference='Stop'
$sig=@{Status='Valid';SignerCertificate=@{Subject='CN=Microsoft Windows Publisher, O=Microsoft Corporation, C=US'}}
$publisher='Microsoft Windows Publisher'
$product=@{OriginalFilename='sysmon64.exe';ProductName='Sysinternals Sysmon'}
"""
        for change,expected in [
            ("",0),("$publisher='Microsoft Corporation'",0),("$sig.Status='HashMismatch'",33),
            ("$publisher='Autre'",36),("$sig.SignerCertificate.Subject='O=Autre'",36),
            ("$product.ProductName='Autre'",37),("$product.OriginalFilename='autre.exe'",37)]:
            with self.subTest(change=change):
                result=actions.subprocess.run(["powershell.exe","-NoProfile","-NonInteractive",
                    "-Command",fixture+change+check],capture_output=True,timeout=15)
                self.assertEqual(result.returncode,expected,result.stderr)

    @patch.dict("os.environ",{"SystemRoot":"Windows"})
    @patch("actions_windows.subprocess.run")
    def test_diagnostic_sysmon(self,run):
        for code,reason in [(41,"redémarrage"),(199999,"code -1"),(200005,"code 5"),(40,"activer")]:
            run.return_value.returncode=code
            with self.assertRaisesRegex(RuntimeError,reason):
                actions.execute(actions.SYSMON,STAMP,STAMP)

    @unittest.skipUnless(actions.os.name=="nt","Windows PowerShell")
    def test_syntaxe_installateur(self):
        # Analyse syntaxique uniquement, sans appel du programme d’installation.
        parse="$src=[Console]::In.ReadToEnd(); $t=$null; $e=$null; $null=[System.Management.Automation.Language.Parser]::ParseInput($src,[ref]$t,[ref]$e); if ($e.Count) { $e.Message; exit 1 }"
        for src in [actions.script_for(actions.SYSMON,STAMP,STAMP),
                    actions.CONFIGURATOR.replace("PROFILE_XML",actions.PROFILE_XML).replace("VERIFY_SYSMON",actions.VERIFY_SYSMON),
                    actions.script_for(actions.SECURITY,STAMP,STAMP),
                    actions.INSTALLER.replace("VERIFY_SYSMON",actions.VERIFY_SYSMON)]:
            result=actions.subprocess.run(["powershell.exe","-NoProfile","-NonInteractive","-Command",parse],
                                          input=src.encode(),capture_output=True,timeout=15)
            self.assertEqual(result.returncode,0,result.stdout)

    @patch.dict("os.environ",{"SystemRoot":"Windows"})
    @patch("actions_windows.subprocess.run")
    @patch("actions_windows.stream_security")
    def test_elevation_refused(self,stream,run):
        stream.return_value.returncode=20
        run.return_value.returncode=20
        for action in actions.NOTICES:
            with self.assertRaisesRegex(RuntimeError,"refusée"):
                actions.execute(action,STAMP,STAMP)

    @patch("tkinter.messagebox.askyesno",side_effect=[False,True,False])
    @patch("actions_windows.execute",return_value=SAMPLE)
    @patch("threading.Thread")
    @patch("tkinter.ttk.Label")
    @patch("tkinter.ttk.Button")
    def test_buttons(self,button,label,thread,execute,ask):
        root=Mock()
        root.after.side_effect=lambda delay,fn:fn()
        thread.side_effect=lambda target,daemon:Mock(start=target)
        data=fixture()
        actions.buttons(root,Mock(),data,Mock(),include_security)
        read,install=[call.kwargs["command"] for call in button.call_args_list]
        read()
        execute.assert_not_called()
        read()
        self.assertEqual(data["sources"]["Security"],1)
        install()
        self.assertEqual(ask.call_count,3)
        execute.assert_called_once_with(actions.SECURITY,STAMP,STAMP)

