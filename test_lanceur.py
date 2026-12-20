import http.client
import json
import threading
import unittest
from unittest.mock import patch

from lanceur import HOME, LocalServer


class TestLanceur(unittest.TestCase):
    def setUp(self):
        self.server=LocalServer(("127.0.0.1",0))
        threading.Thread(target=self.server.serve_forever,args=(0.05,),daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def request(self,path="/status",token=None,origin=HOME):
        conn=http.client.HTTPConnection("127.0.0.1",self.server.server_port,timeout=2)
        headers={"Origin":origin}
        if token is not None:
            headers["X-Trace-Session"]=token
        conn.request("GET" if token is None else "POST",path,headers=headers)
        resp=conn.getresponse()
        body=resp.read()
        conn.close()
        return resp.status,json.loads(body) if resp.status<400 else None

    @patch("lanceur.launch")
    def test_refus(self,launch):
        self.assertEqual(self.request(origin="https://example.org")[0],403)
        token=self.request()[1]["token"]
        self.assertEqual(self.request("/examine/24","bad")[0],403)
        self.assertEqual(self.request("/examine/24",token,"http://localhost:8000")[0],403)
        self.assertEqual(self.request("/examine/999",token)[0],403)
        launch.assert_not_called()

    @patch("lanceur.launch")
    def test_examen_unique(self,launch):
        launch.return_value.poll.return_value=None
        token=self.request()[1]["token"]
        code,state=self.request("/examine/24",token)
        self.assertEqual(code,202)
        self.assertEqual(set(state),{"busy","ready","failed","token"})
        self.assertFalse(state["ready"])
        self.assertTrue(state["busy"])
        self.assertEqual(self.request("/examine/24",token)[0],403)
        self.assertEqual(self.request("/examine/1",state["token"])[0],409)
        launch.assert_called_once_with("24")
        self.assertEqual(self.request("/show",state["token"])[0],409)
        launch.return_value.ready=True
        self.assertTrue(self.request()[1]["ready"])
        self.assertEqual(self.request("/show",state["token"])[0],200)
        launch.return_value.show.assert_called_once()
        launch.return_value.poll.return_value=0
        self.assertFalse(self.request()[1]["busy"])
        self.assertEqual(self.request("/show",self.request()[1]["token"])[0],409)
