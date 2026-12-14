# Installing exporter-freeipa in production

How to put the exporter on the IdM servers of a FreeIPA domain, from the
delivered archive. Nothing is downloaded on the servers: the archive travels by
USB key or copy, and is checked before use.

Version française : [INSTALLATION.md](INSTALLATION.md).

## Where to install it: on every IdM server

The exporter runs **on each IdM server**, not on a separate machine querying the
directory over Kerberos. Five of the twelve probes can only run locally:

| probe | what it reads |
|---|---|
| `services` | `ipactl status` |
| `kerberos` | the KDC log, named by `[logging]` in `/etc/krb5.conf` |
| `audit` | the 389-DS audit log, on the server's disk |
| `certificats` | `/var/lib/ipa/certs/httpd.crt` and `/etc/ipa/ca.crt` |
| `temps_de_reponse` | `https://localhost/ipa/…` and the directory's local socket |

The others go through the local `ldapi` socket with root's `EXTERNAL`
authentication: **no password, no keytab, no secret** is stored or sent. And
since each server publishes its own series under its own `instance` label, the
dashboard and alerts compare servers with each other — which is how a
replication lag or a diverging domain shows.

## What the archive holds

`exporter-freeipa-<version>.tar.gz`, with its `.sha256`:

| file | role |
|---|---|
| `exporter-freeipa.py` | the exporter, installed in `/usr/local/bin` |
| `installer.sh` | install, preflight check, removal |
| `systemd/exporter-freeipa.service`, `.timer` | one collection a minute |
| `grafana/tableau-freeipa.json` | the dashboard, to import into Grafana |
| `INSTALLATION.md`, `INSTALLATION.en.md` | this document |
| `VERSION` | the version and the commit it was built from |
| `SHA256SUMS` | each file's checksum, verified by `installer.sh` |
| `LICENSE` | GPL-3.0 |

## Prerequisites on each server

- RHEL 8 or later, or equivalent: **Python 3.6** at least;
- `openldap-clients` (`ldapsearch`) and `procps-ng` (`pgrep`) — required;
- `curl`, `openssl` — without them, the matching probe publishes a failure;
- `python3-ldap` — optional: it separates bind and search in the LDAP response
  time;
- **`node_exporter` started with `--collector.textfile.directory`**, by root,
  `node_exporter` or `prometheus`. Without that flag the metrics file would be
  written and never read.

A `node_exporter` already in place is the expected case: nothing replaces it,
nothing touches its unit or its port. If it runs without the flag, `--verifier`
says where to add it, read on the machine: the variable of its
`EnvironmentFile` that its `ExecStart` reads and the file that defines it,
otherwise the `systemctl edit` override that repeats its running command. The
flag does not touch `--web.listen-address`: the port stays today's, usually
9100.

Nothing listens on the network: only `node_exporter`'s already open port is used.

## 1. Build the archive (workstation)

From a clone of the repository, at a clean commit:

    ./construire-livrable.py

The result lands in `dist/`: `exporter-freeipa-<version>.tar.gz` and its
`.sha256`. Two builds of the same commit are byte-identical. The script refuses
a modified tree; `--brouillon` accepts one for a trial, and the version says so
(`1.0.4+brouillon`).

## 2. Carry and check the archive (on the server)

Copy both files to the server, then:

    sha256sum -c exporter-freeipa-1.0.4.tar.gz.sha256
    tar xzf exporter-freeipa-1.0.4.tar.gz
    cd exporter-freeipa-1.0.4

`installer.sh` then checks every file against `SHA256SUMS` again, and installs
nothing if any of them changed.

## 3. Preflight check — changes nothing

    sudo ./installer.sh --verifier

Each point gives `PASS`, `WARN` or `FAIL`, with the remedy next to it: package
integrity, FreeIPA server, tools present, directory socket, **an actual root
`EXTERNAL` bind**, `node_exporter` and its served directory, KDC log readable,
`/etc/sysconfig/exporter-freeipa` consistent, version already installed.

The report is written automatically to
`/var/tmp/exporter-freeipa-verification-<host>-<date>.txt` (readable by root
only); `--rapport FILE` picks another. **The report stays on the machine**: it
has no reason to leave it, everything needed to act is written in it.

Exit 0: nothing blocking. Exit 1: at least one `FAIL`, to fix before installing.
`WARN` lines flag a probe that will publish a failure or a check that needs
root; they do not prevent the install.

## 4. Install — one server at a time

    sudo ./installer.sh

The script installs the exporter, its two units and the metrics directory, arms
the timer, runs a first collection and reports how many series came out. Run
again with nothing changed, it rewrites nothing.

| exit | meaning |
|---|---|
| 0 | everything is in place |
| 1 | refused: altered package, not a FreeIPA server, missing tool, not root |
| 2 | installed, but `node_exporter` will not serve the file: the message says where to add the flag |

Install one server, check it (step 5), then move to the next.

## 5. Check on the server

    systemctl list-timers exporter-freeipa.timer
    journalctl -u exporter-freeipa.service -n 20
    grep -E '^freeipa_collecte_(reussie|sonde_reussie)' /var/lib/node_exporter/textfile_collector/freeipa.prom

`freeipa_collecte_reussie 1`, and `freeipa_collecte_sonde_reussie{sonde="…"} 1`
for each probe. A probe at 0 is named in the journal: `sonde <name> : <error>`.

From a workstation holding the repository at the **same commit** with ssh
access, `./verifier-deploiement.sh <ssh-target>` also compares the deployed
script's checksum with the repository's.

## 6. Prometheus and Grafana

- **Prometheus**: `./rendre.sh kubernetes/supervision.yaml.modele` on the
  workstation produces the target, the `ServiceMonitor` and the twenty alerts,
  to hand to whoever runs Prometheus. See the README, "The monitoring: a file to hand over".
- **Grafana**: **Dashboards → New → Import**, upload
  `grafana/tableau-freeipa.json` or paste its content, then **Import**. The
  dashboard keeps the uid `freeipa`: importing a later version updates the same
  dashboard.
  The Prometheus data source is then picked in the dashboard's own
  **Source de données** list.

## Upgrade

New archive, same steps 2 to 5. The installed exporter is replaced, and the
units too if they changed; `/etc/sysconfig/exporter-freeipa` and the counter
state (`/var/lib/node_exporter/etat-freeipa.json`) are kept.

## Remove

    sudo ./installer.sh --desinstaller

Asks to type `OUI`, then removes the exporter, its units and the metrics file.
`/etc/sysconfig/exporter-freeipa` stays. `--yes` skips the question, for a
scripted removal.

## Settings

In `/etc/sysconfig/exporter-freeipa`, read by the service, all optional:

| variable | default |
|---|---|
| `FICHIER_METRIQUES` | `<served directory>/freeipa.prom`, written by the install if it differs from the default |
| `INSTANCE_DIRSRV` | found in `/run/slapd-*.socket` |
| `BASE_LDAP` | read from the `rootDSE` |
| `JOURNAL_KDC` | derived from `/etc/krb5.conf`, see below |
| `JOURNAL_AUDIT` | read from `cn=config` |

The KDC log is read from `[logging]` in `/etc/krb5.conf`, the way MIT picks it:
`kdc =`, else `default =`. A `FILE:` destination gives its file
(`/var/log/krb5kdc.log` in FreeIPA's configuration). A `SYSLOG` destination,
whatever severity it names, gives `/var/log/messages`: the KDC sends its
requests there at `INFO`, and RHEL's default rsyslog rule files them there.
Only `krb5kdc` lines are counted. A log read for the first time is not counted
from its beginning: the counters start from what arrives next. If rsyslog files
them elsewhere, or is absent, `JOURNAL_KDC` names the right file; `--verifier`
says which log will be read and where that choice comes from.

Each KDC refusal is counted under a reason, read from the status on its line:

| reason | KDC status | what it most often is |
|---|---|---|
| `mot_de_passe` | `PREAUTH_FAILED` | wrong password, stale keytab, clock skew |
| `inconnu` | `CLIENT_NOT_FOUND` | typo, deleted machine still running, name probing |
| `verrouille` | `LOCKED_OUT`, `CLIENT LOCKED OUT` | account locked after too many failures, or disabled |
| `autre` | any other refusal | expired password, unknown service asked for in TGS… |

`NEEDED_PREAUTH`, the normal first step of every login, and `REFERRAL`, a
referral to a trusted realm, are not refusals. A locked account changes reason
without the attempts stopping: `mot_de_passe` falls, `verrouille` rises. The
`FreeipaEchecsKerberos` alert counts the first three reasons and leaves out
`autre`, background noise unrelated to an attack. The metrics carry neither
name nor address; to find the source, on the server concerned, in the log
`--verifier` announces:

    grep 'krb5kdc\[' /var/log/messages \
      | grep -E '_REQ .*: (PREAUTH_FAILED|CLIENT_NOT_FOUND|LOCKED_OUT|CLIENT LOCKED OUT):' \
      | sed -E 's/.*\}\) ([^ ]+): ([A-Z_ ]+): ([^ ]+) for .*/\1 \2 \3/' \
      | sort | uniq -c | sort -rn | head -20

Each line gives a count, the address, the status and the account.

Going from 1.0.3 to 1.0.4, the old total without a reason disappears and the
per-reason counters start from zero: the old one mixed the reasons and cannot
be split.

## When a probe fails

| probe at 0 | where to look |
|---|---|
| `services` | `ipactl status` as root |
| `annuaire`, `etat_annuaire`, `connexions`, `replication`, `inventaire`, `machines`, `modifications` | is `dirsrv` running? `sudo ./installer.sh --verifier`, "liaison EXTERNAL" line |
| `kerberos` | the KDC log path, `JOURNAL_KDC` |
| `temps_de_reponse` | `curl` present, `httpd` answers on `localhost` |
| `certificats` | `openssl` present, both certificates readable |
| `audit` | audit log enabled and readable; `JOURNAL_AUDIT` |
