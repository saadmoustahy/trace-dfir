import unittest

from agent import DOSSIER
from analyse import analyser


class TestEnquete(unittest.TestCase):
    def test_scenario(self):
        sessions = analyser((DOSSIER / "scenario.csv").read_bytes())["sessions"]
        self.assertEqual(len(sessions), 8)
        self.assertEqual(sum(bool(s["motifs"]) for s in sessions), 4)
        self.assertEqual([s["id"] for s in sessions if s["priorite"] == "Haute"], ["B"])
        amal = next(s for s in sessions if s["id"] == "D")
        self.assertEqual(amal["vote"], "habituel")
        self.assertEqual(amal["priorite"], "À vérifier")

    def test_ancien_format(self):
        contenu = b"heure,session,compte,appareil,resultat\n09:45,A,sara,connu,succes\n09:43,A,sara,connu,echec"
        session = analyser(contenu)["sessions"][0]
        self.assertEqual(session["priorite"], "Habituel")
        self.assertEqual(session["evenements"][0]["heure"], "09:43")

    def test_comptes_distincts(self):
        contenu = (DOSSIER / "scenario.csv").read_bytes().replace(b",omar,", b",amal,")
        sessions = analyser(contenu)["sessions"]
        self.assertTrue(all(not s["motifs"] for s in sessions if s["compte"] == "amal"))

    def test_incoherences(self):
        base = b"heure,session,compte,appareil,resultat,ip\n10:00,A,sara,connu,echec,192.0.2.1\n"
        for champ, valeur in [(b"10:00", b"25:00"), (b"sara", b"ines"),
                              (b"192.0.2.1", b"invalide"), (b"echec", b"absent")]:
            with self.subTest(champ=champ), self.assertRaises(ValueError):
                analyser(base + base.splitlines()[1].replace(champ, valeur))


if __name__ == "__main__":
    unittest.main()
