import unittest
from unittest.mock import patch
import reponse


@patch("reponse.socket.gethostname",return_value="lab")
@patch("reponse.platform.system",return_value="Linux")
@patch("reponse.subprocess.run")
class Approval(unittest.TestCase):
    def setUp(self):
        self.case={"id":"a"*32,"alerts":[{"host":"lab","ip":"8.8.8.8"}]}

    def test_no_execution(self,run,*_):
        self.assertEqual(reponse.execute(self.case,1),"simulation")
        with patch("sys.stdin.isatty",return_value=True), patch("sys.stdout.isatty",return_value=True), patch("builtins.input",return_value="OK"):
            self.assertEqual(reponse.execute(self.case,1,True),"refus")
        run.assert_not_called()

    def test_approved_and_undo(self,run,*_):
        ip,name=reponse.proposal(self.case,1,"lab")
        for undo,verb in [(False,"BLOQUER"),(True,"RETIRER")]:
            with patch("sys.stdin.isatty",return_value=True), patch("sys.stdout.isatty",return_value=True), patch("builtins.input",return_value=f"OK {verb} {ip} lab {name}"):
                reponse.execute(self.case,1,True,undo)
        self.assertEqual(run.call_count,2)
        self.assertIn("delete",run.call_args.args[0])

    def test_invalid(self,run,*_):
        for ip in ["127.0.0.1","10.0.0.1","8.8.8.8;echo","224.0.0.1"]:
            self.case["alerts"][0]["ip"]=ip
            with self.assertRaises(ValueError):
                reponse.execute(self.case,1,True)
        run.assert_not_called()

