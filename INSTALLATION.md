# Installer exporter-freeipa en production

Marche à suivre pour poser l'exportateur sur les serveurs IdM d'un domaine
FreeIPA, à partir de l'archive livrée. Rien n'est téléchargé sur les serveurs :
l'archive se porte sur clé ou par copie, et se vérifie avant d'être employée.

English version: [INSTALLATION.en.md](INSTALLATION.en.md).

## Où l'installer : sur chaque serveur IdM

L'exportateur tourne **sur chacun des serveurs IdM**, pas sur une machine à part
qui interrogerait l'annuaire par Kerberos. Cinq des douze sondes ne peuvent
s'exercer que sur place :

| sonde | ce qu'elle lit |
|---|---|
| `services` | `ipactl status` |
| `kerberos` | le journal du KDC, désigné par `[logging]` de `/etc/krb5.conf` |
| `audit` | le journal d'audit de 389-DS, sur le disque du serveur |
| `certificats` | `/var/lib/ipa/certs/httpd.crt` et `/etc/ipa/ca.crt` |
| `temps_de_reponse` | `https://localhost/ipa/…` et le socket local de l'annuaire |

Les autres passent par le socket local `ldapi` avec l'authentification
`EXTERNAL` de root : **aucun mot de passe, aucun keytab, aucun secret** n'est
stocké ni transmis. Et chaque serveur publiant ses propres séries sous sa propre
étiquette `instance`, le tableau et les alertes comparent les serveurs entre eux
— c'est ainsi que se voient un retard de réplication ou un domaine divergent.

## Ce que contient l'archive

`exporter-freeipa-<version>.tar.gz`, accompagnée de son `.sha256` :

| fichier | rôle |
|---|---|
| `exporter-freeipa.py` | l'exportateur, posé dans `/usr/local/bin` |
| `installer.sh` | pose, vérification préalable, retrait |
| `systemd/exporter-freeipa.service`, `.timer` | collecte chaque minute |
| `grafana/tableau-freeipa.json` | le tableau, à importer dans Grafana |
| `INSTALLATION.md`, `INSTALLATION.en.md` | ce document |
| `VERSION` | la version et le commit dont elle est tirée |
| `SHA256SUMS` | l'empreinte de chaque fichier, vérifiée par `installer.sh` |
| `LICENSE` | GPL-3.0 |

## Prérequis sur chaque serveur

- RHEL 8 ou plus récent, ou équivalent : **Python 3.6** au moins ;
- `openldap-clients` (`ldapsearch`) et `procps-ng` (`pgrep`) — indispensables ;
- `curl`, `openssl` — sans eux, la sonde concernée publie un échec ;
- `python3-ldap` — facultatif : il sépare liaison et recherche dans la mesure
  du temps de réponse LDAP ;
- **`node_exporter` lancé avec `--collector.textfile.directory`**, par root,
  `node_exporter` ou `prometheus`. Sans ce drapeau, le fichier de métriques
  serait écrit et personne ne le lirait.

Un `node_exporter` déjà en place est le cas prévu : rien ne le remplace, rien
ne touche à son unité ni à son port. S'il tourne sans le drapeau,
`--verifier` dit où l'ajouter, lu sur la machine : la variable de son
`EnvironmentFile` que lit son `ExecStart` et le fichier qui la définit, sinon
la surcharge `systemctl edit` qui reprend sa commande en cours. Le drapeau ne
touche pas `--web.listen-address` : le port reste celui d'aujourd'hui, 9100
d'ordinaire.

Rien n'écoute sur le réseau : seul le port déjà ouvert de `node_exporter` sert.

## 1. Construire l'archive (poste de travail)

Depuis un clone du dépôt, à un commit propre :

    ./construire-livrable.py

Le résultat est dans `dist/` : `exporter-freeipa-<version>.tar.gz` et son
`.sha256`. Deux constructions du même commit donnent la même archive à l'octet.
Le script refuse un arbre modifié ; `--brouillon` l'accepte pour un essai, et la
version le dit (`1.0.4+brouillon`).

## 2. Porter et vérifier l'archive (sur le serveur)

Copier les deux fichiers sur le serveur, puis :

    sha256sum -c exporter-freeipa-1.0.4.tar.gz.sha256
    tar xzf exporter-freeipa-1.0.4.tar.gz
    cd exporter-freeipa-1.0.4

`installer.sh` revérifie ensuite chaque fichier contre `SHA256SUMS`, et refuse
de rien poser si l'un d'eux a changé.

## 3. Vérification préalable — ne modifie rien

    sudo ./installer.sh --verifier

Chaque point rend `PASS`, `WARN` ou `FAIL`, avec le remède à côté : intégrité du
paquet, serveur FreeIPA, outils présents, socket de l'annuaire, **liaison
`EXTERNAL` réelle de root**, `node_exporter` et son répertoire servi, lisibilité
du journal du KDC, cohérence de `/etc/sysconfig/exporter-freeipa`, version déjà
posée.

Le rapport est écrit d'office dans
`/var/tmp/exporter-freeipa-verification-<machine>-<date>.txt` (lisible de root
seul) ; `--rapport FICHIER` en choisit un autre. **Le rapport reste sur la
machine** : il n'a pas à en sortir, tout ce qu'il faut pour agir y est écrit.

Sortie 0 : rien de bloquant. Sortie 1 : au moins un `FAIL`, à corriger avant de
poser. Les `WARN` signalent une sonde qui publiera un échec ou une vérification
qui demande root ; ils n'empêchent pas la pose.

## 4. Poser — un serveur à la fois

    sudo ./installer.sh

Le script pose l'exportateur, ses deux unités et le répertoire de métriques,
arme le minuteur, joue une première collecte et annonce combien de séries en
sont sorties. Rejoué sans changement, il ne réécrit rien.

| sortie | sens |
|---|---|
| 0 | tout est en place |
| 1 | refus : paquet altéré, machine qui n'est pas un serveur FreeIPA, outil manquant, pas root |
| 2 | pose faite, mais `node_exporter` ne servira pas le fichier : le message dit où ajouter le drapeau |

Poser un serveur, contrôler (étape 5), puis passer au suivant.

## 5. Contrôler sur place

    systemctl list-timers exporter-freeipa.timer
    journalctl -u exporter-freeipa.service -n 20
    grep -E '^freeipa_collecte_(reussie|sonde_reussie)' /var/lib/node_exporter/textfile_collector/freeipa.prom

`freeipa_collecte_reussie 1` et `freeipa_collecte_sonde_reussie{sonde="…"} 1`
pour chaque sonde. Une sonde à 0 est nommée dans le journal :
`sonde <nom> : <erreur>`.

Depuis un poste qui a le dépôt au **même commit** et un accès ssh,
`./verifier-deploiement.sh <cible-ssh>` confronte en plus l'empreinte du script
déployé à celle du dépôt.

## 6. Prometheus et Grafana

- **Prometheus** : `./rendre.sh kubernetes/supervision.yaml.modele` sur le poste
  de travail produit la cible, le `ServiceMonitor` et les vingt alertes, à
  remettre à qui exploite Prometheus. Voir le README, « La supervision ».
- **Grafana** : **Dashboards → New → Import**, téléverser
  `grafana/tableau-freeipa.json` ou coller son contenu, puis **Import**. Le
  tableau garde l'uid `freeipa` : réimporter une version suivante met le même
  tableau à jour. La source Prometheus se choisit ensuite dans la liste
  **Source de données** du tableau.

## Mettre à jour

Nouvelle archive, mêmes étapes 2 à 5. L'exportateur en place est remplacé, les
unités aussi si elles ont changé ; `/etc/sysconfig/exporter-freeipa` et l'état
des compteurs (`/var/lib/node_exporter/etat-freeipa.json`) sont gardés.

## Retirer

    sudo ./installer.sh --desinstaller

Demande de taper `OUI`, puis retire l'exportateur, ses unités et le fichier de
métriques. `/etc/sysconfig/exporter-freeipa` reste. `--yes` saute la question,
pour un retrait scripté.

## Réglages

Dans `/etc/sysconfig/exporter-freeipa`, lu par le service, tous facultatifs :

| variable | défaut |
|---|---|
| `FICHIER_METRIQUES` | `<répertoire servi>/freeipa.prom`, inscrit par la pose s'il diffère du défaut |
| `INSTANCE_DIRSRV` | cherchée dans `/run/slapd-*.socket` |
| `BASE_LDAP` | lue dans le `rootDSE` |
| `JOURNAL_KDC` | déduit de `/etc/krb5.conf`, voir ci-dessous |
| `JOURNAL_AUDIT` | lu dans `cn=config` |

Le journal du KDC se lit dans `[logging]` de `/etc/krb5.conf`, comme MIT le
choisit : `kdc =`, à défaut `default =`. Une destination `FILE:` donne son
fichier (`/var/log/krb5kdc.log` dans la configuration de FreeIPA). Une
destination `SYSLOG`, quelle que soit la gravité écrite, donne
`/var/log/messages` : le KDC y envoie ses requêtes en `INFO`, et c'est là que
la règle par défaut de rsyslog sur RHEL les range. Seules les lignes de
`krb5kdc` y sont comptées. Un journal lu pour la première fois n'est pas
compté depuis son début : les compteurs partent de ce qui arrive ensuite. Si
rsyslog range ailleurs, ou s'il est absent, `JOURNAL_KDC` désigne le bon
fichier ; `--verifier` dit quel journal sera lu et d'où vient ce choix.

Chaque refus du KDC est compté sous un motif, lu dans le statut de sa ligne :

| motif | statut du KDC | ce que c'est le plus souvent |
|---|---|---|
| `mot_de_passe` | `PREAUTH_FAILED` | mauvais mot de passe, keytab périmé, horloge décalée |
| `inconnu` | `CLIENT_NOT_FOUND` | faute de frappe, machine supprimée qui tourne encore, recherche de noms |
| `verrouille` | `LOCKED_OUT`, `CLIENT LOCKED OUT` | compte verrouillé après trop d'échecs, ou désactivé |
| `autre` | tout autre refus | mot de passe expiré, service inconnu demandé en TGS… |

`NEEDED_PREAUTH`, première étape normale de chaque connexion, et `REFERRAL`,
renvoi vers un royaume approuvé, ne sont pas des refus. Un compte verrouillé
change de motif sans que l'essai cesse : `mot_de_passe` retombe, `verrouille`
monte. L'alerte `FreeipaEchecsKerberos` compte les trois premiers motifs et
laisse `autre`, bruit de fond sans rapport avec une attaque. Les métriques ne
portent ni nom ni adresse ; pour trouver la source, sur le serveur en cause,
dans le journal que `--verifier` annonce :

    grep 'krb5kdc\[' /var/log/messages \
      | grep -E '_REQ .*: (PREAUTH_FAILED|CLIENT_NOT_FOUND|LOCKED_OUT|CLIENT LOCKED OUT):' \
      | sed -E 's/.*\}\) ([^ ]+): ([A-Z_ ]+): ([^ ]+) for .*/\1 \2 \3/' \
      | sort | uniq -c | sort -rn | head -20

Chaque ligne donne un nombre, l'adresse, le statut et le compte.

En passant de la 1.0.3 à la 1.0.4, l'ancien total sans motif disparaît et les
compteurs par motif partent de zéro : l'ancien mêlait les motifs, il ne peut
être réparti.

## En cas d'échec d'une sonde

| sonde à 0 | à regarder |
|---|---|
| `services` | `ipactl status` en root |
| `annuaire`, `etat_annuaire`, `connexions`, `replication`, `inventaire`, `machines`, `modifications` | `dirsrv` tourne-t-il ? `sudo ./installer.sh --verifier`, ligne « liaison EXTERNAL » |
| `kerberos` | le chemin du journal du KDC, `JOURNAL_KDC` |
| `temps_de_reponse` | `curl` présent, `httpd` répond sur `localhost` |
| `certificats` | `openssl` présent, les deux certificats lisibles |
| `audit` | journal d'audit activé et lisible ; `JOURNAL_AUDIT` |
