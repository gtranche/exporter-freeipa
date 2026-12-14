#!/bin/sh
# Copyright (C) 2026 gtranche
# SPDX-License-Identifier: GPL-3.0-or-later
# Verifie la pose et le retrait sans toucher a la machine : tout se joue dans
# une racine jetable, celle que --racine sert a preparer.
set -eu

ici="$(cd "$(dirname "$0")" && pwd)"
racine="$(cd "$ici/.." && pwd)"
atelier="$(mktemp -d)"
trap 'rm -rf "$atelier"' EXIT INT TERM
. "$ici/cas.sh"

cible="$atelier/racine"
installer() { "$racine/installer.sh" --racine "$cible" "$@"; }

enonce "une pose prepare l exportateur, ses deux unites et le repertoire servi"
rm -rf "$cible"
if installer > "$atelier/pose" 2>&1 \
   && [ -f "$cible/usr/local/bin/exporter-freeipa.py" ] \
   && [ -f "$cible/etc/systemd/system/exporter-freeipa.service" ] \
   && [ -f "$cible/etc/systemd/system/exporter-freeipa.timer" ] \
   && [ -d "$cible/var/lib/node_exporter/textfile_collector" ]; then
    reussi
else
    echoue "$(cat "$atelier/pose")"
fi

enonce "l exportateur est executable, les unites ne le sont pas"
if [ -x "$cible/usr/local/bin/exporter-freeipa.py" ] \
   && [ ! -x "$cible/etc/systemd/system/exporter-freeipa.service" ] \
   && [ ! -x "$cible/etc/systemd/system/exporter-freeipa.timer" ]; then
    reussi
else
    echoue "modes inattendus : $(ls -l "$cible/usr/local/bin/exporter-freeipa.py" "$cible/etc/systemd/system/")"
fi

enonce "l exportateur pose est bien celui du depot, octet pour octet"
if cmp -s "$racine/exporter-freeipa.py" "$cible/usr/local/bin/exporter-freeipa.py"; then
    reussi
else
    echoue "le fichier pose differe de la source"
fi

enonce "une seconde pose ne reecrit rien et le dit"
if installer > "$atelier/repose" 2>&1 \
   && [ "$(grep -c 'deja a jour' "$atelier/repose")" = 3 ]; then
    reussi
else
    echoue "$(cat "$atelier/repose")"
fi

enonce "une version plus recente de l exportateur remplace celle qui est posee"
echo "# modifie" >> "$cible/usr/local/bin/exporter-freeipa.py"
if installer > "$atelier/maj" 2>&1 \
   && cmp -s "$racine/exporter-freeipa.py" "$cible/usr/local/bin/exporter-freeipa.py" \
   && grep -q 'pose : /usr/local/bin/exporter-freeipa.py' "$atelier/maj"; then
    reussi
else
    echoue "$(cat "$atelier/maj")"
fi

enonce "le retrait enleve l exportateur et ses unites"
if installer --desinstaller > "$atelier/retrait" 2>&1 \
   && [ ! -e "$cible/usr/local/bin/exporter-freeipa.py" ] \
   && [ ! -e "$cible/etc/systemd/system/exporter-freeipa.service" ] \
   && [ ! -e "$cible/etc/systemd/system/exporter-freeipa.timer" ]; then
    reussi
else
    echoue "$(cat "$atelier/retrait")"
fi

enonce "le retrait emporte le fichier de metriques, que personne ne saurait perime"
rm -rf "$cible"
installer > /dev/null 2>&1
echo 'freeipa_collecte_reussie 1' > "$cible/var/lib/node_exporter/textfile_collector/freeipa.prom"
if installer --desinstaller > "$atelier/retrait2" 2>&1 \
   && [ ! -e "$cible/var/lib/node_exporter/textfile_collector/freeipa.prom" ]; then
    reussi
else
    echoue "$(cat "$atelier/retrait2")"
fi

enonce "le fichier de surcharge de l administrateur survit a la pose et au retrait"
rm -rf "$cible"
mkdir -p "$cible/etc/sysconfig"
printf 'INSTANCE_DIRSRV=IMPOSE\n' > "$cible/etc/sysconfig/exporter-freeipa"
installer > /dev/null 2>&1
installer --desinstaller > /dev/null 2>&1
if [ "$(cat "$cible/etc/sysconfig/exporter-freeipa")" = "INSTANCE_DIRSRV=IMPOSE" ]; then
    reussi
else
    echoue "le fichier a ete reecrit : $(cat "$cible/etc/sysconfig/exporter-freeipa")"
fi

enonce "un retrait sur une racine vierge n echoue pas"
rm -rf "$cible"
mkdir -p "$cible"
if installer --desinstaller > "$atelier/vierge" 2>&1; then
    reussi
else
    echoue "$(cat "$atelier/vierge")"
fi

enonce "une machine qui n est pas un serveur FreeIPA est refusee avant toute ecriture"
if "$racine/installer.sh" > "$atelier/hors" 2>&1; then
    echoue "la pose a ete acceptee hors d un serveur FreeIPA"
elif grep -q "n est pas un serveur FreeIPA" "$atelier/hors"; then
    reussi
else
    echoue "$(cat "$atelier/hors")"
fi

enonce "le diagnostic ne pose rien, quel que soit son verdict"
rm -rf "$cible"
installer --repertoire-servi > "$atelier/diag" 2>&1 || true
if [ ! -e "$cible" ]; then
    reussi
else
    echoue "le diagnostic a ecrit : $(find "$cible" | head -3)"
fi

enonce "un argument inconnu arrete le script au lieu d etre ignore"
if installer --colleteur-textfile > "$atelier/inconnu" 2>&1; then
    echoue "l argument a ete ignore"
elif grep -q "argument inconnu" "$atelier/inconnu"; then
    reussi
else
    echoue "$(cat "$atelier/inconnu")"
fi

# La detection de node_exporter, jouee sur un faux /proc : la machine qui joue
# le banc n a ni /proc ni « stat -c ». Le faux pgrep applique le motif recu a
# la ligne de commande simulee, exactement comme « pgrep -f » : c est donc bien
# le motif de l installeur qui est eprouve, et non une imitation complaisante.
decor="$atelier/detection"
mkdir -p "$decor/bin"
cat > "$decor/bin/pgrep" <<'EOF'
#!/bin/sh
[ "$1" = "-f" ] || exit 2
printf '%s\n' "$CMDLINE_SIMULEE" | grep -Eq -- "$2" || exit 1
echo 4242
EOF
cat > "$decor/bin/stat" <<'EOF'
#!/bin/sh
printf '%s\n' "$PROPRIETAIRE_SIMULE"
EOF
chmod +x "$decor/bin/pgrep" "$decor/bin/stat"

# Le vrai /proc separe les arguments par des octets nuls ET en pose un apres le
# dernier : sans lui, « read » perd l argument de queue, qui est le drapeau.
diagnostiquer() {
    rm -rf "$decor/proc"
    mkdir -p "$decor/proc/4242"
    printf '%s ' "$1" | tr ' ' '\0' > "$decor/proc/4242/cmdline"
    CMDLINE_SIMULEE="$1" PROPRIETAIRE_SIMULE="$2" RACINE_PROC="$decor/proc" \
        PATH="$decor/bin:$PATH" "$racine/installer.sh" --racine "$cible" --repertoire-servi
}

enonce "le repertoire servi est trouve bien que le binaire porte le nom du paquet"
# Mesure du 2026-11-01 sur freeipa : le processus s appelle
# prometheus-node-exporter, tronque a prometheus-node, et l ancien
# « pgrep -x node_exporter » ne rendait rien.
if obtenu=$(diagnostiquer \
      "/usr/bin/prometheus-node-exporter --collector.textfile.directory=/var/lib/node_exporter/textfile_collector" \
      root 2>&1) \
   && [ "${obtenu##*
}" = /var/lib/node_exporter/textfile_collector ]; then
    reussi
else
    echoue "${obtenu:-aucun repertoire rendu}"
fi

enonce "le binaire pose a la main, nomme node_exporter, est trouve aussi"
if obtenu=$(diagnostiquer \
      "/usr/local/bin/node_exporter --collector.textfile.directory=/srv/textfile" root 2>&1) \
   && [ "${obtenu##*
}" = /srv/textfile ]; then
    reussi
else
    echoue "${obtenu:-aucun repertoire rendu}"
fi

enonce "le drapeau separe de sa valeur est lu comme celui qui porte un egal"
if obtenu=$(diagnostiquer \
      "/usr/bin/node_exporter --collector.textfile.directory /srv/ailleurs" root 2>&1) \
   && [ "${obtenu##*
}" = /srv/ailleurs ]; then
    reussi
else
    echoue "${obtenu:-aucun repertoire rendu}"
fi

enonce "un node_exporter d un compte non privilegie ne designe aucun repertoire"
if obtenu=$(diagnostiquer \
      "/tmp/node_exporter --collector.textfile.directory=/tmp/a_moi" mallory 2>&1); then
    echoue "le repertoire de mallory a ete retenu : $obtenu"
elif printf '%s' "$obtenu" | grep -q "compte non privilegie"; then
    reussi
else
    echoue "$obtenu"
fi

enonce "un nom qui ressemble sans en etre un n est pas pris pour node_exporter"
if obtenu=$(diagnostiquer \
      "/usr/local/bin/node_exporter_bidon --collector.textfile.directory=/tmp/bidon" root 2>&1); then
    echoue "le faux a ete retenu : $obtenu"
else
    reussi
fi

enonce "un node_exporter sans le drapeau ne fait pas croire que le fichier sera lu"
if obtenu=$(diagnostiquer "/usr/bin/node_exporter --web.listen-address=:9100" root 2>&1); then
    echoue "un repertoire a ete rendu : $obtenu"
elif printf '%s' "$obtenu" | grep -q "aucun node_exporter"; then
    reussi
else
    echoue "$obtenu"
fi

enonce "sans aucun node_exporter, le diagnostic refuse au lieu de rendre un defaut"
if obtenu=$(diagnostiquer "/usr/sbin/sshd -D" root 2>&1); then
    echoue "un repertoire a ete rendu : $obtenu"
elif printf '%s' "$obtenu" | grep -q "aucun node_exporter"; then
    reussi
else
    echoue "$obtenu"
fi

# Le conseil quand le drapeau manque : un faux systemctl rend ExecStart et
# EnvironmentFiles au format de « systemctl show », le faux /proc le cgroup.
cat > "$decor/bin/systemctl" <<'EOF'
#!/bin/sh
[ "$1" = show ] || exit 0
case "$3" in
    ExecStart) printf 'ExecStart={ path=/usr/bin/node_exporter ; argv[]=%s ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\n' "$ARGV_SIMULE" ;;
    EnvironmentFiles) [ -z "${ENV_SIMULE:-}" ] || printf 'EnvironmentFiles=%s (ignore_errors=yes)\n' "$ENV_SIMULE" ;;
esac
EOF
chmod +x "$decor/bin/systemctl"
conseil="$decor/racine"

conseiller() {
    rm -rf "$decor/proc" "$conseil"
    mkdir -p "$decor/proc/4242" "$conseil/etc/sysconfig"
    printf '%s ' "$1" | tr ' ' '\0' > "$decor/proc/4242/cmdline"
    printf '0::/system.slice/node_exporter.service\n' > "$decor/proc/4242/cgroup"
    printf 'OPTIONS="--web.listen-address=:9100"\n' > "$conseil/etc/sysconfig/node_exporter"
    CMDLINE_SIMULEE="$1" PROPRIETAIRE_SIMULE="$2" ARGV_SIMULE="$3" ENV_SIMULE="${4:-}" \
        RACINE_PROC="$decor/proc" PATH="$decor/bin:$PATH" \
        "$racine/installer.sh" --racine "$conseil" --verifier --rapport "$decor/rapport-$$-$RANDOM.txt" 2>&1 || true
}

enonce "sans le drapeau, la verification nomme la variable et le fichier a completer"
obtenu=$(conseiller "/usr/bin/node_exporter --web.listen-address=:9100" node_exporter \
    '/usr/bin/node_exporter $OPTIONS' /etc/sysconfig/node_exporter)
if printf '%s' "$obtenu" | grep -q 'OPTIONS= dans /etc/sysconfig/node_exporter, puis : systemctl restart node_exporter.service'; then
    reussi
else
    echoue "$obtenu"
fi

enonce "sans variable, la verification donne la surcharge qui reprend la commande en cours"
obtenu=$(conseiller "/usr/bin/node_exporter --web.listen-address=:9100" node_exporter \
    '/usr/bin/node_exporter --web.listen-address=:9100')
if printf '%s' "$obtenu" | grep -q 'systemctl edit node_exporter.service' \
   && printf '%s' "$obtenu" | grep -qxF '      ->   ExecStart=/usr/bin/node_exporter --web.listen-address=:9100 --collector.textfile.directory=/var/lib/node_exporter/textfile_collector'; then
    reussi
else
    echoue "$obtenu"
fi

enonce "une variable qu aucun fichier ne definit mene a la surcharge, pas a un fichier inexistant"
obtenu=$(conseiller "/usr/bin/node_exporter" node_exporter '/usr/bin/node_exporter $ARGS' /etc/default/absent)
if printf '%s' "$obtenu" | grep -q 'systemctl edit node_exporter.service' \
   && ! printf '%s' "$obtenu" | grep -q '/etc/default/absent'; then
    reussi
else
    echoue "$obtenu"
fi

enonce "le conseil dit que le port en service ne change pas"
obtenu=$(conseiller "/usr/bin/node_exporter --web.listen-address=:9100" root '/usr/bin/node_exporter $OPTIONS' /etc/sysconfig/node_exporter)
if printf '%s' "$obtenu" | grep -q 'le port ne change pas (:9100)'; then
    reussi
else
    echoue "$obtenu"
fi

enonce "un shell root dont la commande nomme node_exporter n est pas pris pour lui"
obtenu=$(conseiller "vi /etc/sysconfig/node_exporter" root '/usr/bin/node_exporter $OPTIONS' /etc/sysconfig/node_exporter)
if printf '%s' "$obtenu" | grep -q 'node_exporter  .*ne tourne pas' \
   && ! printf '%s' "$obtenu" | grep -q 'vi /etc/sysconfig/node_exporter --collector'; then
    reussi
else
    echoue "$obtenu"
fi

enonce "un node_exporter d un compte non privilegie ne dicte aucun conseil"
obtenu=$(conseiller "/home/mallory/node_exporter" mallory '/home/mallory/node_exporter')
if printf '%s' "$obtenu" | grep -q 'ne tourne que sous un compte non privilegie' \
   && ! printf '%s' "$obtenu" | grep -q 'mallory/node_exporter --collector'; then
    reussi
else
    echoue "$obtenu"
fi

# La verification prealable, jouee sur une racine qui imite un serveur FreeIPA.
serveur="$atelier/serveur"
verifier() { "$racine/installer.sh" --racine "$serveur" --verifier "$@"; }
rm -rf "$serveur"
mkdir -p "$serveur/etc/ipa" "$serveur/var/tmp"
: > "$serveur/etc/ipa/default.conf"

enonce "la verification ecrit son rapport sur la machine et ne pose rien"
verifier > "$atelier/verif" 2>&1 || true
rapport=$(ls "$serveur"/var/tmp/exporter-freeipa-verification-*.txt 2>/dev/null | head -1)
if [ -n "$rapport" ] && [ ! -e "$serveur/usr" ] && [ ! -e "$serveur/var/lib" ] \
   && grep -q '^PASS  serveur FreeIPA' "$rapport"; then
    reussi
else
    echoue "$(cat "$atelier/verif")"
fi

enonce "le rapport de verification n est lisible que de root"
if [ -n "$rapport" ] && [ "$(ls -l "$rapport" | cut -c1-10)" = "-rw-------" ]; then
    reussi
else
    echoue "droits : $(ls -l "$rapport" 2>&1)"
fi

enonce "le rapport porte, ligne pour ligne, ce que la verification a affiche"
if [ -n "$rapport" ] && cmp -s "$rapport" "$atelier/verif"; then
    reussi
else
    echoue "$(diff "$rapport" "$atelier/verif" 2>&1 | head -5)"
fi

enonce "une machine qui n est pas un serveur FreeIPA est un FAIL et la verification sort en 1"
rm -rf "$serveur/etc/ipa"
if verifier --rapport "$atelier/hors-ipa.txt" > "$atelier/verif2" 2>&1; then
    echoue "la verification est sortie en 0"
elif grep -q '^FAIL  serveur FreeIPA' "$atelier/hors-ipa.txt" \
     && grep -q 'a jouer sur chaque serveur IdM' "$atelier/hors-ipa.txt"; then
    reussi
else
    echoue "$(cat "$atelier/verif2")"
fi

enonce "un rapport existant n est jamais ecrase, pas meme a travers un lien"
echo precieux > "$atelier/precieux"
ln -s "$atelier/precieux" "$atelier/piege.txt"
if verifier --rapport "$atelier/piege.txt" > "$atelier/verif3" 2>&1; then
    echoue "la verification a ecrit a travers le lien"
elif [ "$(cat "$atelier/precieux")" = precieux ] && grep -q 'rapport deja present' "$atelier/verif3"; then
    reussi
else
    echoue "$(cat "$atelier/verif3")"
fi

enonce "une copie de travail sans SHA256SUMS est signalee comme non verifiee"
if grep -q '^WARN  paquet integre' "$atelier/hors-ipa.txt"; then
    reussi
else
    echoue "$(grep 'paquet integre' "$atelier/hors-ipa.txt")"
fi

enonce "un KDC qui journalise vers syslog fait annoncer les messages du systeme comme journal"
mkdir -p "$serveur/etc/ipa"
printf '[logging]\n kdc = SYSLOG:LOG_CRIT:DAEMON\n' > "$serveur/etc/krb5.conf"
verifier --rapport "$atelier/kdc-syslog.txt" > /dev/null 2>&1 || true
if grep -q 'journal du KDC.*/var/log/messages .*d apres .*/etc/krb5.conf' "$atelier/kdc-syslog.txt"; then
    reussi
else
    echoue "$(grep 'journal du KDC' "$atelier/kdc-syslog.txt")"
fi

enonce "JOURNAL_KDC pose dans la surcharge prime sur krb5.conf"
mkdir -p "$serveur/etc/sysconfig"
printf 'JOURNAL_KDC=/srv/kdc.log\n' > "$serveur/etc/sysconfig/exporter-freeipa"
verifier --rapport "$atelier/kdc-impose.txt" > /dev/null 2>&1 || true
if grep -q 'journal du KDC.*/srv/kdc.log .*JOURNAL_KDC de' "$atelier/kdc-impose.txt"; then
    reussi
else
    echoue "$(grep 'journal du KDC' "$atelier/kdc-impose.txt")"
fi
rm -f "$serveur/etc/sysconfig/exporter-freeipa" "$serveur/etc/krb5.conf"

# Sur la machine meme, le retrait demande confirmation avant d exiger root : un
# usager suffit a l eprouver, et root le jouerait pour de vrai.
if [ "$(id -u)" != 0 ]; then
    enonce "le retrait sur la machine ne retire rien sans OUI tape"
    if printf 'non\n' | "$racine/installer.sh" --desinstaller > "$atelier/non" 2>&1; then
        echoue "le retrait est sorti en 0"
    elif grep -q 'rien n a ete retire' "$atelier/non"; then
        reussi
    else
        echoue "$(cat "$atelier/non")"
    fi

    enonce "le retrait sans terminal ni reponse ne retire rien"
    if "$racine/installer.sh" --desinstaller < /dev/null > "$atelier/vide" 2>&1; then
        echoue "le retrait est sorti en 0"
    elif grep -q 'rien n a ete retire' "$atelier/vide"; then
        reussi
    else
        echoue "$(cat "$atelier/vide")"
    fi

    enonce "OUI tape laisse le retrait se poursuivre"
    printf 'OUI\n' | "$racine/installer.sh" --desinstaller > "$atelier/oui" 2>&1 || true
    if grep -q 'a jouer en root' "$atelier/oui" && ! grep -q 'rien n a ete retire' "$atelier/oui"; then
        reussi
    else
        echoue "$(cat "$atelier/oui")"
    fi

    enonce "--yes tient lieu de confirmation pour un retrait scripte"
    "$racine/installer.sh" --desinstaller --yes < /dev/null > "$atelier/yes" 2>&1 || true
    if grep -q 'a jouer en root' "$atelier/yes" && ! grep -q 'Taper OUI' "$atelier/yes"; then
        reussi
    else
        echoue "$(cat "$atelier/yes")"
    fi
fi

bilan
