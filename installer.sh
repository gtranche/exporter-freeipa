#!/usr/bin/env bash
# Copyright (C) 2026 gtranche
# SPDX-License-Identifier: GPL-3.0-or-later
# Pose l exportateur sur un serveur FreeIPA existant, ou le retire.
#
# L installation ne sert a rien si node_exporter ne tourne pas avec
# --collector.textfile.directory : le fichier serait ecrit et personne ne le
# lirait. Le script le verifie, en deduit le repertoire a employer, et le dit.
#
# Usage : sudo ./installer.sh [--racine REP]
#         sudo ./installer.sh --verifier [--rapport FICHIER]   # lecture seule
#         sudo ./installer.sh --desinstaller [--yes]
#         ./installer.sh --repertoire-servi   # ce que node_exporter sert, sans rien poser
#
# Sorties : 0 tout est en place ; 1 refus ou erreur ; 2 pose faite mais
# node_exporter ne servira pas le fichier. --verifier : 1 des qu un point est FAIL.
set -euo pipefail

ICI="$(cd "$(dirname "$0")" && pwd)"
RACINE=""
ACTION=poser
CONFIRME=0
RAPPORT=""

BIN=/usr/local/bin/exporter-freeipa.py
UNITES=/etc/systemd/system
SYSCONFIG=/etc/sysconfig/exporter-freeipa
TEXTFILE_DEFAUT=/var/lib/node_exporter/textfile_collector

while [ $# -gt 0 ]; do
    case "$1" in
        --racine) RACINE="${2:?--racine attend un repertoire}"; shift 2 ;;
        --racine=*) RACINE="${1#*=}"; shift ;;
        --desinstaller) ACTION=retirer; shift ;;
        --repertoire-servi) ACTION=diagnostic; shift ;;
        --verifier) ACTION=verifier; shift ;;
        --rapport) RAPPORT="${2:?--rapport attend un fichier}"; shift 2 ;;
        --rapport=*) RAPPORT="${1#*=}"; shift ;;
        --yes) CONFIRME=1; shift ;;
        -h|--help) awk 'NR>3 && /^#/ {sub(/^# ?/, ""); print; next} NR>3 {exit}' "$0"; exit 0 ;;
        *) echo "argument inconnu : $1" >&2; exit 1 ;;
    esac
done

# En mode --racine on prepare une arborescence (image, paquet, essai) : pas de
# machine a interroger, donc pas de systemd ni de collecte.
EN_PLACE=1
[ -n "$RACINE" ] && EN_PLACE=0

dit() { printf '%s\n' "$*"; }
refus() { printf '%s\n' "$*" >&2; exit 1; }

serveur_freeipa() {
    [ -f "$RACINE/etc/ipa/default.conf" ] && { dit "serveur FreeIPA : /etc/ipa/default.conf"; return 0; }
    for c in "$RACINE"/etc/dirsrv/slapd-*; do
        [ -d "$c" ] && { dit "instance 389-DS : ${c#"$RACINE"}"; return 0; }
    done
    for s in "$RACINE"/run/slapd-*.socket; do
        [ -S "$s" ] && { dit "annuaire a l ecoute : ${s#"$RACINE"}"; return 0; }
    done
    return 1
}

# coreutils seul : cmp (diffutils) manque a une installation minimale.
somme() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$@"; else shasum -a 256 "$@"; fi
}
identiques() { [ "$(somme < "$1")" = "$(somme < "$2")" ]; }

# Une copie abimee sur la cle ne doit rien poser : SHA256SUMS vient avec le paquet.
paquet_integre() {
    [ -f "$ICI/SHA256SUMS" ] || return 2
    (cd "$ICI" && somme --status -c SHA256SUMS) 2>/dev/null
}

outils_presents() {
    manquants=""
    for outil in python3 ldapsearch pgrep; do
        command -v "$outil" >/dev/null 2>&1 || manquants="$manquants $outil"
    done
    [ -z "$manquants" ] || refus "outils absents :$manquants (paquets python3, openldap-clients, procps-ng)"

    # curl et openssl ne servent qu a deux sondes : leur absence coute ces deux
    # mesures, pas la collecte.
    for outil in curl openssl ipactl; do
        command -v "$outil" >/dev/null 2>&1 \
            || dit "$outil absent : la sonde qui s en sert publiera un echec, les autres non."
    done
}

# Le repertoire que node_exporter sert vraiment, lu dans sa ligne de commande :
# l unite peut dire autre chose que le processus en cours.
COMPTES_SERVIS="root node_exporter node-exporter prometheus"

# Le nom exact ne suffit pas : empaquete, node_exporter s appelle
# « prometheus-node-exporter », que le noyau tronque a « prometheus-node » —
# « pgrep -x node_exporter » ne le voyait pas (mesure du 2026-11-01 sur freeipa).
MOTIF_NODE_EXPORTER='(^|/)(prometheus-)?node[-_]exporter( |$)'
RACINE_PROC="${RACINE_PROC:-/proc}"

# Juge par l executable, argv[0] : « vi /etc/sysconfig/node_exporter » n en est pas un.
pids_node_exporter() {
    local pid executable
    for pid in $(pgrep -f "$MOTIF_NODE_EXPORTER" 2>/dev/null || true); do
        executable=$(tr '\0' '\n' 2>/dev/null < "$RACINE_PROC/$pid/cmdline" | head -1)
        case "${executable##*/}" in
            node_exporter|node-exporter|prometheus-node-exporter|prometheus-node_exporter) printf '%s\n' "$pid" ;;
        esac
    done
}

# Sans ce filtre, tout usager pourrait nommer un processus node_exporter, et
# designer le repertoire ou root ecrira ou la commande qu on lui conseille.
pids_privilegies() {
    local pid proprietaire
    for pid in $(pids_node_exporter); do
        proprietaire=$(stat -c %U "$RACINE_PROC/$pid" 2>/dev/null || echo inconnu)
        case " $COMPTES_SERVIS " in
            *" $proprietaire "*) printf '%s\n' "$pid" ;;
            *) dit "node_exporter de $proprietaire ignore : compte non privilegie." >&2 ;;
        esac
    done
}

repertoire_servi() {
    local pid attendu mot
    for pid in $(pids_privilegies); do
        attendu=0
        while IFS= read -r mot; do
            if [ "$attendu" = 1 ]; then printf '%s\n' "$mot"; return 0; fi
            case "$mot" in
                --collector.textfile.directory=*) printf '%s\n' "${mot#*=}"; return 0 ;;
                --collector.textfile.directory) attendu=1 ;;
            esac
        done < <(tr '\0' '\n' < "$RACINE_PROC/$pid/cmdline")
    done
    return 1
}

node_exporter_tourne() { [ -n "$(pids_node_exporter)" ]; }

# Ou ajouter le drapeau au node_exporter en service, sans toucher a son port :
# la variable que lit son ExecStart si un EnvironmentFile la definit, sinon une
# surcharge systemd qui reprend sa commande en cours.
conseil_textfile() {
    local pid unite commande ecoute argv variable fichier f
    local drapeau="--collector.textfile.directory=$TEXTFILE_DEFAUT"
    pid=$(pids_privilegies 2>/dev/null | head -1)
    [ -n "$pid" ] || return 1
    commande=$(tr '\0' ' ' < "$RACINE_PROC/$pid/cmdline")
    commande=${commande% }
    ecoute=$(printf '%s\n' "$commande" | tr ' ' '\n' | sed -n 's/^--web\.listen-address=//p' | head -1)
    unite=$(sed -n 's#^.*/\([^/]*\.service\)$#\1#p' "$RACINE_PROC/$pid/cgroup" 2>/dev/null | head -1)

    if [ -z "$unite" ] || ! present systemctl; then
        dit "ajouter $drapeau a la commande de node_exporter, puis le relancer :"
        dit "  $commande $drapeau"
    else
        argv=$(systemctl show -p ExecStart "$unite" 2>/dev/null | sed -n 's/^.*argv\[\]=\([^;]*\) ;.*$/\1/p' | head -1)
        variable=$(printf '%s\n' "$argv" | grep -oE '\$\{?[A-Za-z_][A-Za-z0-9_]*' | head -1 | tr -d '${')
        fichier=""
        if [ -n "$variable" ]; then
            for f in $(systemctl show -p EnvironmentFiles "$unite" 2>/dev/null \
                       | sed -n 's/^EnvironmentFiles=\([^ ]*\).*$/\1/p'); do
                grep -qE "^[[:space:]]*(export[[:space:]]+)?$variable=" "$RACINE$f" 2>/dev/null && { fichier=$f; break; }
            done
        fi
        if [ -n "$fichier" ]; then
            dit "node_exporter est l unite $unite ; son ExecStart lit \$$variable, defini dans $fichier."
            dit "ajouter $drapeau a $variable= dans $fichier, puis : systemctl restart $unite"
        else
            dit "node_exporter est l unite $unite. systemctl edit $unite, et y ecrire :"
            dit "  [Service]"
            dit "  ExecStart="
            dit "  ExecStart=$commande $drapeau"
            dit "puis : systemctl restart $unite"
        fi
    fi
    dit "le port ne change pas (${ecoute:-:9100, le defaut}) : le drapeau ne touche pas --web.listen-address."
}

poser_fichier() {
    local source=$1 cible=$2 mode=$3
    [ -d "$(dirname "$cible")" ] || install -d -m 755 "$(dirname "$cible")"
    if [ -f "$cible" ] && identiques "$source" "$cible"; then
        dit "deja a jour : ${cible#"$RACINE"}"
        return 0
    fi
    install -m "$mode" "$source" "$cible"
    dit "pose : ${cible#"$RACINE"}"
}

poser() {
    local textfile=$TEXTFILE_DEFAUT

    if paquet_integre; then
        dit "paquet integre : $(head -1 "$ICI/VERSION" 2>/dev/null || echo SHA256SUMS)"
    elif [ $? = 1 ]; then
        refus "paquet altere : un fichier ne correspond plus a SHA256SUMS. Recopier l archive et verifier son .sha256. Rien n a ete pose."
    fi

    if [ "$EN_PLACE" = 1 ]; then
        serveur_freeipa || refus "ce n est pas un serveur FreeIPA : ni /etc/ipa/default.conf, ni instance 389-DS, ni socket dans /run. Rien n a ete pose."
        [ "$(id -u)" = 0 ] || refus "a jouer en root : l exportateur, les unites et le repertoire de metriques sont hors de portee d un usager."
        outils_presents
        if servi=$(repertoire_servi); then
            textfile=$servi
            dit "node_exporter sert : $textfile"
        fi
    fi

    poser_fichier "$ICI/exporter-freeipa.py" "$RACINE$BIN" 755
    poser_fichier "$ICI/systemd/exporter-freeipa.service" "$RACINE$UNITES/exporter-freeipa.service" 644
    poser_fichier "$ICI/systemd/exporter-freeipa.timer" "$RACINE$UNITES/exporter-freeipa.timer" 644
    [ -d "$RACINE$textfile" ] || install -d -m 755 "$RACINE$textfile"
    dit "repertoire de metriques : $textfile"

    # Le fichier de surcharge appartient a l administrateur : on ne l ecrase
    # jamais, meme si le repertoire servi a change.
    if [ "$textfile" != "$TEXTFILE_DEFAUT" ]; then
        if [ -f "$RACINE$SYSCONFIG" ]; then
            dit "$SYSCONFIG existe : laisse tel quel, verifier FICHIER_METRIQUES=$textfile/freeipa.prom"
        else
            [ -d "$RACINE$(dirname "$SYSCONFIG")" ] || install -d -m 755 "$RACINE$(dirname "$SYSCONFIG")"
            printf 'FICHIER_METRIQUES=%s/freeipa.prom\n' "$textfile" > "$RACINE$SYSCONFIG"
            chmod 644 "$RACINE$SYSCONFIG"
            dit "ecrit : $SYSCONFIG"
        fi
    fi

    if [ "$EN_PLACE" = 0 ]; then
        dit "arborescence prete sous $RACINE ; ni systemd ni collecte en mode --racine."
        return 0
    fi

    systemctl daemon-reload
    systemctl enable --now exporter-freeipa.timer
    dit "minuteur : $(systemctl is-enabled exporter-freeipa.timer), $(systemctl is-active exporter-freeipa.timer)"

    collecter "$textfile"
}

collecter() {
    local textfile=$1 fichier series reussie surcharge
    fichier="$textfile/freeipa.prom"
    if [ -f "$RACINE$SYSCONFIG" ]; then
        surcharge=$(sed -n 's/^[[:space:]]*FICHIER_METRIQUES=//p' "$RACINE$SYSCONFIG" | tail -1)
        [ -n "$surcharge" ] && fichier=$surcharge
    fi

    dit "== premiere collecte =="
    systemctl start exporter-freeipa.service || dit "la collecte a rendu une erreur ; le fichier dit laquelle."
    if [ ! -f "$fichier" ]; then
        refus "aucun fichier $fichier : journalctl -u exporter-freeipa.service"
    fi
    series=$(grep -cv '^#' "$fichier" || true)
    reussie=$(awk '$1 == "freeipa_collecte_reussie" {print $2}' "$fichier")
    dit "$series series dans $fichier, freeipa_collecte_reussie=${reussie:-absent}"
    if [ "${reussie:-0}" != 1 ]; then
        dit "une sonde au moins a echoue ; celles qui ont abouti ont tout de meme publie :"
        awk '$1 ~ /^freeipa_collecte_sonde_reussie/ && $2 == 0 {print "  en echec : " $1}' "$fichier"
    fi

    if ! node_exporter_tourne; then
        dit "ATTENTION : node_exporter ne tourne pas ici. Le fichier est ecrit, personne ne le lit."
        exit 2
    fi
    if ! repertoire_servi >/dev/null; then
        dit "ATTENTION : node_exporter tourne sans --collector.textfile.directory. Le fichier est ecrit, personne ne le lit."
        conseil_textfile || true
        exit 2
    fi
    dit "en place : node_exporter servira ces series a son prochain scrape."
}

retirer() {
    if [ "$EN_PLACE" = 1 ]; then
        if [ "$CONFIRME" != 1 ]; then
            printf 'Retirer l exportateur, ses unites et le fichier de metriques ? Taper OUI : '
            read -r reponse || reponse=""
            [ "$reponse" = OUI ] || refus "rien n a ete retire."
        fi
        [ "$(id -u)" = 0 ] || refus "a jouer en root."
        systemctl disable --now exporter-freeipa.timer 2>/dev/null || true
    fi
    for f in "$RACINE$UNITES/exporter-freeipa.timer" "$RACINE$UNITES/exporter-freeipa.service" "$RACINE$BIN"; do
        [ -e "$f" ] && { rm -f "$f"; dit "retire : ${f#"$RACINE"}"; }
    done
    [ "$EN_PLACE" = 1 ] && systemctl daemon-reload

    # Un fichier laisse en place serait servi indefiniment : node_exporter ne
    # sait pas qu il est perime, et le tableau montrerait un etat fige.
    local textfile=$TEXTFILE_DEFAUT
    if servi=$(repertoire_servi 2>/dev/null); then textfile=$servi; fi
    for f in "$RACINE$textfile/freeipa.prom" "$RACINE$TEXTFILE_DEFAUT/freeipa.prom"; do
        [ -e "$f" ] && { rm -f "$f"; dit "retire : ${f#"$RACINE"}"; }
    done
    [ -f "$RACINE$SYSCONFIG" ] && dit "$SYSCONFIG laisse en place : il est a vous."
    dit "retire. node_exporter et l annuaire n ont pas ete touches."
}

# Lecture seule : chaque point rend PASS, WARN ou FAIL, avec le remede a cote.
# Le rapport est ecrit d office : rien n a a quitter la machine pour etre lu.
ECHECS=0
AVERTISSEMENTS=0
verdict() {
    local niveau=$1 point=$2 detail=$3 remede=${4:-}
    case "$niveau" in
        FAIL) ECHECS=$((ECHECS + 1)) ;;
        WARN) AVERTISSEMENTS=$((AVERTISSEMENTS + 1)) ;;
    esac
    printf '%-4s  %-34s %s\n' "$niveau" "$point" "$detail" | tee -a "$RAPPORT"
    [ -z "$remede" ] || printf '      -> %s\n' "$remede" | tee -a "$RAPPORT"
}

present() { command -v "$1" >/dev/null 2>&1; }

verifier() {
    local socket="" servi="" ligne sonde trouve
    if [ -z "$RAPPORT" ]; then
        RAPPORT="$RACINE/var/tmp/exporter-freeipa-verification-${HOSTNAME%%.*}-$(date +%Y%m%d-%H%M%S).txt"
    fi
    [ -d "$(dirname "$RAPPORT")" ] || refus "repertoire du rapport absent : $(dirname "$RAPPORT")"
    # noclobber : jamais d ecriture a travers un lien pose d avance dans /var/tmp.
    ( set -C; umask 077; : > "$RAPPORT" ) 2>/dev/null \
        || refus "rapport deja present ou impossible a creer : $RAPPORT"
    printf 'exporter-freeipa %s -- verification du %s\n\n' \
        "$(head -1 "$ICI/VERSION" 2>/dev/null || echo "(copie de travail)")" "$(date '+%Y-%m-%d %H:%M:%S')" \
        | tee -a "$RAPPORT"

    if paquet_integre; then
        verdict PASS "paquet integre" "chaque fichier correspond a SHA256SUMS"
    elif [ $? = 2 ]; then
        verdict WARN "paquet integre" "pas de SHA256SUMS : copie de travail, non verifiee" \
            "poser depuis l archive construite par construire-livrable.py"
    else
        verdict FAIL "paquet integre" "un fichier ne correspond plus a SHA256SUMS" \
            "recopier l archive, puis : sha256sum -c exporter-freeipa-*.tar.gz.sha256"
    fi

    if trouve=$(serveur_freeipa); then
        verdict PASS "serveur FreeIPA" "$trouve"
    else
        verdict FAIL "serveur FreeIPA" "ni /etc/ipa/default.conf, ni instance 389-DS, ni socket" \
            "a jouer sur chaque serveur IdM, pas sur un client ni sur un serveur a part"
    fi

    if [ "$(id -u)" = 0 ]; then
        verdict PASS "compte root" "oui"
    else
        verdict WARN "compte root" "non : la liaison a l annuaire et le journal du KDC ne sont pas verifies" \
            "relancer avec sudo pour un verdict complet ; la pose l exige"
    fi

    present systemctl \
        && verdict PASS "systemd" "systemctl present" \
        || verdict FAIL "systemd" "systemctl absent" "l exportateur est arme par un minuteur systemd"

    if ! present python3; then
        verdict FAIL "python3" "absent" "dnf install python3"
    elif python3 -c 'import sys; sys.exit(sys.version_info < (3, 6))' 2>/dev/null; then
        verdict PASS "python3" "$(python3 -c 'import platform; print(platform.python_version())')"
    else
        verdict FAIL "python3" "$(python3 -c 'import platform; print(platform.python_version())' 2>/dev/null) : 3.6 au moins" \
            "installer un python3 plus recent"
    fi

    present ldapsearch \
        && verdict PASS "ldapsearch" "present" \
        || verdict FAIL "ldapsearch" "absent" "dnf install openldap-clients"
    present pgrep \
        && verdict PASS "pgrep" "present" \
        || verdict FAIL "pgrep" "absent" "dnf install procps-ng"
    for ligne in "ipactl:services:ipa-server" "curl:temps_de_reponse (api, interface):curl" \
                 "openssl:certificats:openssl"; do
        present "${ligne%%:*}" \
            && verdict PASS "${ligne%%:*}" "present" \
            || { sonde=${ligne#*:}; verdict WARN "${ligne%%:*}" "absent : la sonde ${sonde%:*} publiera un echec" \
                     "dnf install ${ligne##*:}"; }
    done
    if present python3 && python3 -c 'import ldap' 2>/dev/null; then
        verdict PASS "python-ldap" "present : liaison et recherche mesurees a part"
    else
        verdict WARN "python-ldap" "absent : temps de reponse LDAP mesure grossierement" "dnf install python3-ldap"
    fi

    for ligne in "$RACINE"/run/slapd-*.socket; do
        [ -S "$ligne" ] && { socket=$ligne; break; }
    done
    if [ -z "$socket" ]; then
        verdict FAIL "socket de l annuaire" "aucun /run/slapd-*.socket" \
            "dirsrv arrete ? ipactl status ; ou INSTANCE_DIRSRV dans $SYSCONFIG"
    else
        verdict PASS "socket de l annuaire" "${socket#"$RACINE"}"
        if [ "$(id -u)" != 0 ] || ! present ldapsearch; then
            verdict WARN "liaison EXTERNAL" "non verifiee : root et ldapsearch requis"
        elif ldapsearch -LLL -Y EXTERNAL -H "ldapi://$(printf '%s' "$socket" | sed 's#/#%2F#g')" \
                -s base -b "" namingContexts 2>/dev/null | grep -qi '^namingContexts:'; then
            verdict PASS "liaison EXTERNAL" "root lit le rootDSE par le socket"
        else
            verdict FAIL "liaison EXTERNAL" "root n obtient pas le rootDSE par le socket" \
                "verifier que dirsrv tourne et que root est mappe (autobind) : ldapsearch -Y EXTERNAL -H ldapi://..."
        fi
    fi

    if ! present pgrep || ! node_exporter_tourne; then
        verdict FAIL "node_exporter" "ne tourne pas" \
            "l installer et le lancer avec --collector.textfile.directory=$TEXTFILE_DEFAUT"
    elif servi=$(repertoire_servi 2>/dev/null); then
        verdict PASS "node_exporter" "sert $servi"
    elif ligne=$(conseil_textfile); then
        verdict FAIL "node_exporter" "tourne sans --collector.textfile.directory : le fichier ne serait pas lu"
        printf '%s\n' "$ligne" | sed 's/^/      -> /' | tee -a "$RAPPORT"
    else
        verdict FAIL "node_exporter" "ne tourne que sous un compte non privilegie" \
            "le lancer sous root, node_exporter, node-exporter ou prometheus"
    fi
    servi=${servi:-$TEXTFILE_DEFAUT}
    [ -d "$RACINE$servi" ] \
        && verdict PASS "repertoire de metriques" "$servi" \
        || verdict WARN "repertoire de metriques" "$servi absent" "la pose le creera"

    if [ -f "$RACINE$SYSCONFIG" ]; then
        ligne=$(sed -n 's/^[[:space:]]*FICHIER_METRIQUES=//p' "$RACINE$SYSCONFIG" | tail -1)
        if [ -n "$ligne" ] && [ "$(dirname "$ligne")" != "$servi" ]; then
            verdict WARN "surcharge $SYSCONFIG" "FICHIER_METRIQUES=$ligne, hors de $servi" \
                "y ecrire FICHIER_METRIQUES=$servi/freeipa.prom"
        else
            verdict PASS "surcharge $SYSCONFIG" "coherente"
        fi
    fi

    ligne=""
    if [ -f "$RACINE$SYSCONFIG" ]; then
        ligne=$(sed -n 's/^[[:space:]]*JOURNAL_KDC=//p' "$RACINE$SYSCONFIG" | tail -1)
    fi
    if [ -n "$ligne" ]; then
        origine="JOURNAL_KDC de $SYSCONFIG"
    elif present python3 && ligne=$(KRB5_CONFIG="$RACINE/etc/krb5.conf" JOURNAL_KDC="" \
            python3 "$ICI/exporter-freeipa.py" --journal-kdc 2>/dev/null) && [ -n "$ligne" ]; then
        origine="d apres $RACINE/etc/krb5.conf"
    else
        ligne=/var/log/krb5kdc.log
        origine="par defaut"
    fi
    if [ "$(id -u)" != 0 ]; then
        verdict WARN "journal du KDC" "$ligne ($origine), non verifie : root requis"
    elif [ -r "$RACINE$ligne" ]; then
        verdict PASS "journal du KDC" "$ligne lisible ($origine)"
    else
        verdict WARN "journal du KDC" "$ligne illisible ($origine) : la sonde kerberos publiera un echec" \
            "JOURNAL_KDC=<chemin> dans $SYSCONFIG"
    fi

    if [ ! -f "$RACINE$BIN" ]; then
        verdict PASS "exportateur en place" "aucun : premiere pose"
    elif identiques "$ICI/exporter-freeipa.py" "$RACINE$BIN"; then
        verdict PASS "exportateur en place" "identique a ce paquet"
    else
        verdict WARN "exportateur en place" "une autre version" "la pose la remplacera ; l etat des compteurs est garde"
    fi

    printf '\n%s FAIL, %s WARN. Rapport : %s\n' "$ECHECS" "$AVERTISSEMENTS" "$RAPPORT" | tee -a "$RAPPORT"
    [ "$ECHECS" -eq 0 ] || exit 1
    printf 'Rien de bloquant : sudo ./installer.sh\n' | tee -a "$RAPPORT"
}

case "$ACTION" in
    poser) poser ;;
    verifier) verifier ;;
    retirer) retirer ;;
    diagnostic)
        command -v pgrep >/dev/null || refus "pgrep absent (paquet procps-ng) : rien ne peut etre deduit de node_exporter."
        repertoire_servi || refus "aucun node_exporter privilegie ne sert de repertoire textfile." ;;
esac
