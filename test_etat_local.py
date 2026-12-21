import socket
import unittest
from types import SimpleNamespace as Obj
from unittest.mock import Mock, patch
from etat_local import snapshot, process_detail, external


def fixture():
    api=Mock(Error=RuntimeError)
    api.virtual_memory.return_value=Obj(total=1024**3,available=512*1024**2,percent=50)
    api.disk_partitions.return_value=[Obj(opts="rw",mountpoint="C:",fstype="NTFS")]
    api.disk_usage.return_value=Obj(total=1000,free=400,percent=60)
    api.process_iter.return_value=[Obj(info=dict(pid=42,ppid=7,name="demo.exe",exe=r"C:\Temp\demo.exe",
                                                create_time=1700000000,memory_info=Obj(rss=1048576)))]
    api.net_connections.return_value=[Obj(type=socket.SOCK_STREAM,pid=42,status="ESTABLISHED",
                                         laddr=("10.0.0.2",54321),raddr=("1.1.1.1",443))]
    return api


class TestEtat(unittest.TestCase):
    def test_correlation(self):
        api=fixture()
        api.net_connections.return_value*=2
        with patch("builtins.open",side_effect=AssertionError):
            s=snapshot(api)
        self.assertEqual(len(s["signals"]),1)
        self.assertEqual(s["network"][0][-1],"demo.exe")
        self.assertIn("1.1.1.1:443",process_detail(s["signals"][0],s))
        self.assertEqual(s["ram"][2][1],512*1024**2)
        self.assertEqual(s["disks"][0][-1],"60 %")

    def test_context(self):
        self.assertFalse(external(("::ffff:127.0.0.1",80)))
        for status,ip in [("LISTEN","1.1.1.1"),("ESTABLISHED","10.0.0.1")]:
            api=fixture()
            sock=api.net_connections.return_value[0]
            sock.status=status
            sock.raddr=(ip,443)
            self.assertFalse(snapshot(api)["signals"])
        sock.pid=None
        self.assertEqual(snapshot(api)["network"][0][-1],"Inconnu")

    def test_partial(self):
        api=fixture()
        api.net_connections.side_effect=PermissionError
        api.disk_partitions.side_effect=OSError
        s=snapshot(api)
        self.assertEqual(len(s["warnings"]),2)
        self.assertIn(42,s["processes"])
        self.assertFalse(s["signals"])
