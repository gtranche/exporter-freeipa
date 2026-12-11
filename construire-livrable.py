#!/usr/bin/env python3
# Copyright (C) 2026 gtranche
# SPDX-License-Identifier: GPL-3.0-or-later
"""Construit l archive a porter sur les serveurs IdM, sans acces au reseau.

    ./construire-livrable.py [--sortie REP] [--brouillon]

L archive ne contient que ce qu un serveur IdM emploie, et une empreinte par
fichier que installer.sh verifie avant de rien poser. Deux constructions du
meme commit donnent une archive identique a l octet : son empreinte suffit a
dire que la copie portee sur la machine est la bonne.
"""

import argparse
import gzip
import hashlib
import io
import os
import subprocess
import sys
import tarfile

ICI = os.path.dirname(os.path.abspath(__file__))

# Chemin dans le depot, et s il s execute : tout le reste est en 644.
CONTENU = (
    ("exporter-freeipa.py", True),
    ("installer.sh", True),
    ("systemd/exporter-freeipa.service", False),
    ("systemd/exporter-freeipa.timer", False),
    ("grafana/tableau-freeipa.json", False),
    ("INSTALLATION.md", False),
    ("INSTALLATION.en.md", False),
    ("LICENSE", False),
)
EMPREINTES = "SHA256SUMS"


class Depot:
    """Ce que git dit du depot : la version a nommer et l etat de l arbre."""

    def __init__(self, racine):
        self.racine = racine

    def _git(self, *arguments):
        r = subprocess.run(["git", "-C", self.racine] + list(arguments),
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           universal_newlines=True, check=True)
        return r.stdout.strip()

    def commit(self):
        return self._git("rev-parse", "HEAD")

    def date(self):
        return int(self._git("log", "-1", "--format=%ct"))

    def modifie(self):
        # Les fichiers non suivis ne partent pas dans l archive : seuls comptent les suivis.
        return bool(self._git("status", "--porcelain", "--untracked-files=no"))

    def non_suivis(self, chemins):
        suivis = set(self._git("ls-files", "--", *chemins).splitlines())
        return [c for c in chemins if c not in suivis]

    def version(self):
        with open(os.path.join(self.racine, "VERSION")) as f:
            return f.read().strip()


class Livrable:
    """Une archive tar.gz reproductible, et le fichier d empreinte qui l accompagne."""

    def __init__(self, depot, brouillon=False):
        if not brouillon:
            if depot.modifie():
                raise SystemExit("des fichiers suivis sont modifies : commiter d abord, "
                                 "ou --brouillon pour une archive d essai")
            absents = depot.non_suivis([c for c, _ in CONTENU] + ["VERSION"])
            if absents:
                raise SystemExit("hors du commit : " + ", ".join(absents) +
                                 " ; commiter d abord, ou --brouillon")
        self.depot = depot
        self.version = depot.version() + ("+brouillon" if brouillon else "")
        self.nom = "exporter-freeipa-" + self.version
        self.date = depot.date()

    def _fichiers(self):
        """Rend (chemin dans l archive, octets, executable), empreintes comprises."""
        fichiers = []
        for chemin, executable in CONTENU:
            with open(os.path.join(self.depot.racine, chemin), "rb") as f:
                fichiers.append((chemin, f.read(), executable))
        version = "{}\ncommit {}\n".format(self.version, self.depot.commit()).encode()
        fichiers.append(("VERSION", version, False))
        sommes = "".join("{}  {}\n".format(hashlib.sha256(octets).hexdigest(), chemin)
                         for chemin, octets, _ in sorted(fichiers))
        fichiers.append((EMPREINTES, sommes.encode(), False))
        return fichiers

    def _entree(self, chemin, taille, mode, genre=tarfile.REGTYPE):
        info = tarfile.TarInfo(self.nom + ("/" + chemin if chemin else ""))
        info.type, info.size, info.mode = genre, taille, mode
        info.mtime, info.uid, info.gid, info.uname, info.gname = self.date, 0, 0, "root", "root"
        return info

    def archive(self):
        """Rend les octets de l archive ; gzip sans date ni nom, pour qu elle soit reproductible."""
        tampon = io.BytesIO()
        with tarfile.open(fileobj=tampon, mode="w", format=tarfile.GNU_FORMAT) as tar:
            tar.addfile(self._entree("", 0, 0o755, tarfile.DIRTYPE))
            repertoires = {""}
            for chemin, octets, executable in self._fichiers():
                parent = os.path.dirname(chemin)
                if parent not in repertoires:
                    tar.addfile(self._entree(parent, 0, 0o755, tarfile.DIRTYPE))
                    repertoires.add(parent)
                tar.addfile(self._entree(chemin, len(octets), 0o755 if executable else 0o644),
                            io.BytesIO(octets))
        compresse = io.BytesIO()
        with gzip.GzipFile(filename="", mode="wb", fileobj=compresse, mtime=0) as gz:
            gz.write(tampon.getvalue())
        return compresse.getvalue()

    def ecrire(self, sortie):
        os.makedirs(sortie, exist_ok=True)
        archive = self.archive()
        chemin = os.path.join(sortie, self.nom + ".tar.gz")
        with open(chemin, "wb") as f:
            f.write(archive)
        with open(chemin + ".sha256", "w") as f:
            f.write("{}  {}\n".format(hashlib.sha256(archive).hexdigest(), os.path.basename(chemin)))
        return chemin


def main(arguments=None):
    lecteur = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    lecteur.add_argument("--sortie", default=os.path.join(ICI, "dist"),
                         help="repertoire ou deposer l archive (defaut : dist/)")
    lecteur.add_argument("--brouillon", action="store_true",
                         help="accepte un arbre modifie ; la version le dit")
    options = lecteur.parse_args(arguments)
    chemin = Livrable(Depot(ICI), options.brouillon).ecrire(options.sortie)
    print(chemin)
    print(chemin + ".sha256")
    return 0


if __name__ == "__main__":
    sys.exit(main())
