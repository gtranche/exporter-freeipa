#!/usr/bin/env python3
# Copyright (C) 2026 gtranche
# SPDX-License-Identifier: GPL-3.0-or-later
"""L archive livree aux serveurs IdM : son contenu, ses droits, ses empreintes.

Chaque cas joue dans une copie jetable du depot, commitee a part : l etat de
travail du vrai depot n y entre pas, et un arbre modifie s y fabrique sans
risque.
"""

import hashlib
import importlib.util
import io
import os
import shutil
import subprocess
import tarfile
import tempfile
import unittest

ICI = os.path.dirname(os.path.abspath(__file__))
DEPOT = os.path.dirname(ICI)
SCRIPT = os.path.join(DEPOT, "construire-livrable.py")

spec = importlib.util.spec_from_file_location("construire_livrable", SCRIPT)
livrable = importlib.util.module_from_spec(spec)
spec.loader.exec_module(livrable)


def git(racine, *arguments):
    environnement = dict(os.environ, GIT_AUTHOR_NAME="essai", GIT_AUTHOR_EMAIL="essai@exemple.test",
                         GIT_COMMITTER_NAME="essai", GIT_COMMITTER_EMAIL="essai@exemple.test",
                         GIT_AUTHOR_DATE="2026-01-01T00:00:00Z",
                         GIT_COMMITTER_DATE="2026-01-01T00:00:00Z")
    subprocess.run(["git", "-C", racine] + list(arguments), check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=environnement)


class DepotJetable(unittest.TestCase):
    """Une copie des fichiers livrables, dans son propre depot git, un commit."""

    def setUp(self):
        self.atelier = tempfile.mkdtemp()
        self.racine = os.path.join(self.atelier, "depot")
        for chemin, _ in livrable.CONTENU + (("VERSION", False),):
            cible = os.path.join(self.racine, chemin)
            os.makedirs(os.path.dirname(cible), exist_ok=True)
            shutil.copyfile(os.path.join(DEPOT, chemin), cible)
        git(self.racine, "init", "-q")
        git(self.racine, "add", ".")
        git(self.racine, "commit", "-q", "-m", "essai")
        self.depot = livrable.Depot(self.racine)

    def tearDown(self):
        shutil.rmtree(self.atelier)

    def ouvrir(self, archive):
        return tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz")

    def construire(self, brouillon=False):
        return livrable.Livrable(self.depot, brouillon)

    def membres(self, archive):
        with self.ouvrir(archive) as tar:
            return {m.name: m for m in tar.getmembers()}

    def contenu(self, archive, nom):
        with self.ouvrir(archive) as tar:
            return tar.extractfile(nom).read()


class Contenu(DepotJetable):

    def test_l_archive_contient_exactement_ce_qu_un_serveur_idm_emploie_sous_un_repertoire_versionne(self):
        l = self.construire()
        racine = "exporter-freeipa-" + self.depot.version()
        attendus = {racine + "/" + c for c, _ in livrable.CONTENU}
        attendus |= {racine, racine + "/systemd", racine + "/grafana",
                     racine + "/VERSION", racine + "/SHA256SUMS"}
        self.assertEqual(set(self.membres(l.archive())), attendus)

    def test_les_scripts_sont_executables_dans_l_archive_et_les_documents_ne_le_sont_pas(self):
        membres = self.membres(self.construire().archive())
        for nom, m in membres.items():
            if m.isdir():
                continue
            executable = nom.endswith((".py", ".sh"))
            self.assertEqual(m.mode, 0o755 if executable else 0o644, nom)

    def test_tout_appartient_a_root_pour_qu_une_extraction_en_root_ne_cede_rien_a_un_compte(self):
        for nom, m in self.membres(self.construire().archive()).items():
            self.assertEqual((m.uid, m.gid, m.uname, m.gname), (0, 0, "root", "root"), nom)

    def test_aucun_fichier_appledouble_ne_part_dans_l_archive(self):
        for nom in self.membres(self.construire().archive()):
            self.assertFalse(os.path.basename(nom).startswith("._"), nom)

    def test_chaque_fichier_correspond_a_son_empreinte_dans_sha256sums(self):
        l = self.construire()
        archive = l.archive()
        sommes = self.contenu(archive, l.nom + "/SHA256SUMS").decode().splitlines()
        self.assertEqual(len(sommes), len(livrable.CONTENU) + 1)
        for ligne in sommes:
            somme, chemin = ligne.split("  ", 1)
            octets = self.contenu(archive, l.nom + "/" + chemin)
            self.assertEqual(hashlib.sha256(octets).hexdigest(), somme, chemin)

    def test_les_fichiers_de_l_archive_sont_ceux_du_commit_octet_pour_octet(self):
        l = self.construire()
        archive = l.archive()
        for chemin, _ in livrable.CONTENU:
            with open(os.path.join(self.racine, chemin), "rb") as f:
                self.assertEqual(self.contenu(archive, l.nom + "/" + chemin), f.read(), chemin)

    def test_version_nomme_le_commit_dont_l_archive_est_tiree(self):
        l = self.construire()
        texte = self.contenu(l.archive(), l.nom + "/VERSION").decode()
        self.assertEqual(texte, "{}\ncommit {}\n".format(self.depot.version(), self.depot.commit()))


class Reproductibilite(DepotJetable):

    def test_deux_constructions_du_meme_commit_sont_identiques_a_l_octet(self):
        self.assertEqual(self.construire().archive(), self.construire().archive())

    def test_les_dates_de_l_archive_sont_celle_du_commit_et_non_l_heure_de_construction(self):
        for nom, m in self.membres(self.construire().archive()).items():
            self.assertEqual(m.mtime, self.depot.date(), nom)

    def test_le_fichier_sha256_ecrit_a_cote_verifie_l_archive(self):
        sortie = os.path.join(self.atelier, "dist")
        chemin = self.construire().ecrire(sortie)
        with open(chemin, "rb") as f:
            somme = hashlib.sha256(f.read()).hexdigest()
        with open(chemin + ".sha256") as f:
            self.assertEqual(f.read(), "{}  {}\n".format(somme, os.path.basename(chemin)))


class ArbreModifie(DepotJetable):

    def modifier(self):
        with open(os.path.join(self.racine, "installer.sh"), "a") as f:
            f.write("# modifie\n")

    def test_un_arbre_modifie_est_refuse_pour_qu_une_archive_nomme_toujours_un_commit_reel(self):
        self.modifier()
        with self.assertRaises(SystemExit):
            self.construire()

    def test_un_brouillon_accepte_l_arbre_modifie_et_le_dit_dans_sa_version(self):
        self.modifier()
        l = self.construire(brouillon=True)
        self.assertEqual(l.nom, "exporter-freeipa-{}+brouillon".format(self.depot.version()))
        self.assertTrue(self.contenu(l.archive(), l.nom + "/installer.sh").endswith(b"# modifie\n"))

    def test_un_fichier_livrable_absent_du_commit_est_refuse_hors_brouillon(self):
        git(self.racine, "rm", "-q", "--cached", "INSTALLATION.md")
        git(self.racine, "commit", "-q", "-m", "sans le guide")
        with self.assertRaises(SystemExit) as refus:
            self.construire()
        self.assertIn("INSTALLATION.md", str(refus.exception))
        self.construire(brouillon=True)

    def test_un_fichier_non_suivi_ne_rend_pas_l_arbre_modifie(self):
        with open(os.path.join(self.racine, "NOTES.md"), "w") as f:
            f.write("notes\n")
        self.assertFalse(self.depot.modifie())


class Installation(DepotJetable):
    """L archive extraite, telle qu elle arrive sur le serveur."""

    def extraire(self):
        l = self.construire()
        destination = os.path.join(self.atelier, "serveur")
        with self.ouvrir(l.archive()) as tar:
            if hasattr(tarfile, "data_filter"):
                tar.extractall(destination, filter="data")
            else:
                tar.extractall(destination)
        return os.path.join(destination, l.nom)

    def installer(self, paquet, *arguments):
        return subprocess.run([os.path.join(paquet, "installer.sh"),
                               "--racine", os.path.join(self.atelier, "cible")] + list(arguments),
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              universal_newlines=True)

    def test_une_archive_intacte_se_pose_et_le_dit(self):
        r = self.installer(self.extraire())
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("paquet integre", r.stdout)

    def test_un_paquet_altere_est_refuse_avant_que_rien_ne_soit_pose(self):
        paquet = self.extraire()
        with open(os.path.join(paquet, "exporter-freeipa.py"), "a") as f:
            f.write("# ajoute en route\n")
        r = self.installer(paquet)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("paquet altere", r.stdout)
        self.assertFalse(os.path.exists(os.path.join(self.atelier, "cible")))

    def test_un_fichier_manquant_au_paquet_est_un_paquet_altere(self):
        paquet = self.extraire()
        os.remove(os.path.join(paquet, "systemd", "exporter-freeipa.timer"))
        r = self.installer(paquet)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("paquet altere", r.stdout)


if __name__ == "__main__":
    unittest.main()
