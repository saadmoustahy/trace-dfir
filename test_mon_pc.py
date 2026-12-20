import unittest
from unittest.mock import patch
from pathlib import Path

import mon_pc


class TestPoste(unittest.TestCase):
    @patch.dict("os.environ",{"SystemRoot":"Windows"})
    @patch("mon_pc.sysmon_components")
    @patch("mon_pc.subprocess.run")
    def test_detection_sans_lecture(self,run,components):
        for code,exists,expected in [(15007,False,"absent"),(15007,True,"partial"),
                                      (5,False,"denied"),(123,False,"unknown")]:
            run.return_value.returncode=code
            components.return_value=exists
            self.assertEqual(mon_pc.sysmon_status(),expected)
        for enabled,expected in [("true","available"),("false","disabled")]:
            run.return_value.returncode=0
            run.return_value.stdout=f'<channel enabled="{enabled}"/>'.encode("utf-16")
            self.assertEqual(mon_pc.sysmon_status(),expected)
        self.assertTrue(all(call.args[0][1]=="gl" for call in run.call_args_list))

    @patch("mon_pc.query",return_value=(None,"Aucun événement"))
    @patch("mon_pc.ask_sysmon")
    @patch("mon_pc.sysmon_status")
    def test_indisponible(self,status,ask,read):
        for state in ("absent","partial","denied","unknown","disabled"):
            status.return_value=state
            data=mon_pc.collect(["System","Sysmon"],24)
            self.assertEqual(data["sysmon_state"],state)
            self.assertEqual(read.call_args.args[0],"System")
            self.assertEqual(data["sources"]["Sysmon"],0)
        self.assertEqual(read.call_count,5)
        ask.assert_not_called()

    @patch("mon_pc.sysmon_status",return_value="available")
    @patch("mon_pc.ask_sysmon",side_effect=[True,False,None])
    @patch("mon_pc.query")
    def test_autorisation_par_examen(self,read,ask,status):
        xml="""<Events><Event><System><Provider Name="Microsoft-Windows-Sysmon"/>
        <EventID>1</EventID><Channel>Microsoft-Windows-Sysmon/Operational</Channel>
        <Computer>lab</Computer><TimeCreated SystemTime="2026-01-01T11:10:00Z"/>
        </System></Event></Events>"""
        read.return_value=(xml,"")
        data=mon_pc.collect(["Sysmon","Sysmon"],24)
        self.assertEqual(data["counts"]["Processus créé"],1)
        self.assertEqual(data["sources"]["Sysmon"],1)
        for _ in range(2):
            data=mon_pc.collect(["Sysmon"],24)
            self.assertEqual(data["sysmon_state"],"declined")
            self.assertFalse(data["events"])
        self.assertEqual(ask.call_count,3)
        read.assert_called_once()

    @patch.dict("os.environ", {"SystemRoot":"Windows"})
    @patch("mon_pc.subprocess.run")
    @patch("actions_windows.stream_security")
    def test_canaux_windows(self, stream,run):
        stream.return_value.returncode=5
        for name,code,reason in [("Security",5,"Accès refusé"),("Sysmon",15007,"Canal introuvable")]:
            run.return_value.returncode=code
            data,message=mon_pc.query(name,"debut","fin")
            self.assertIsNone(data)
            self.assertIn(reason,message)

    @patch("mon_pc.collect")
    def test_apercu(self, collect):
        with patch("sys.argv",["mon_pc.py","--apercu"]):
            mon_pc.main()
        collect.assert_not_called()

    @patch("mon_pc.display")
    @patch("mon_pc.collect")
    def test_lancement_direct(self,collect,display):
        with patch("sys.argv",["mon_pc.py"]), patch("builtins.input",side_effect=AssertionError):
            mon_pc.main()
        collect.assert_called_once()
        display.assert_called_once()
        self.assertIs(display.call_args.args[0],collect.return_value)

    def test_windows_prive(self):
        xml="""<Events><Event><System><EventID>7045</EventID><Channel>System</Channel>
        <Computer>lab</Computer><TimeCreated SystemTime="2026-01-01T11:10:00Z"/>
        </System></Event></Events>"""
        with patch("mon_pc.query",side_effect=[(xml,""),PermissionError()]), \
             patch("traceapp.engine.save",side_effect=AssertionError), \
             patch.object(Path,"open",side_effect=AssertionError), \
             patch("mon_pc.subprocess.run",side_effect=AssertionError):
            data=mon_pc.collect(["System","Security"],24)
        self.assertEqual(data["sources"],{"System":1,"Security":0})
        self.assertEqual(data["alerts"][0]["title"],"Service installé")
        self.assertIn("Security",data["warnings"][0])

    def test_linux(self):
        line='{"__REALTIME_TIMESTAMP":"1700000000000000","_HOSTNAME":"lab","SYSLOG_IDENTIFIER":"sshd","MESSAGE":"Failed password for user from 192.0.2.2"}'
        with patch("mon_pc.journal",return_value=([line]*5,"")):
            data=mon_pc.collect(["journalctl"],24)
        self.assertEqual(data["counts"]["Échec"],5)
        self.assertEqual(len(data["alerts"]),1)
