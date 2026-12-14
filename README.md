# Exportateur FreeIPA

Expose l'état de FreeIPA à Prometheus, et le présente dans un tableau Grafana.

Rien n'écoute sur le réseau : le script écrit un fichier que le collecteur
textfile du `node_exporter` déjà présent sur la machine sert avec ses propres
métriques. Il n'y a donc **qu'un port à ouvrir**, celui du `node_exporter` déjà
en place, et qu'une cible à déclarer dans Prometheus. Tout passe par le socket local de l'annuaire, qui authentifie root
sans mot de passe — aucun secret n'est stocké ni manipulé.

Aucune valeur propre à un site n'est inscrite dans le dépôt. Les deux
grandeurs que FreeIPA connaît lui-même — l'instance dirsrv et le suffixe du
domaine — sont déduites de la machine ; le reste tient dans un fichier de
configuration. Une suite de tests le vérifie à chaque passage.

Documentation en anglais : [README.en.md](README.en.md).

## Ce qui est mesuré

68 séries, sous le préfixe `freeipa_` :

| domaine | séries |
|---|---|
| services | `freeipa_service_actif`, `freeipa_services_actifs`, `freeipa_services_total` |
| annuaire | connexions, fils, opérations, octets, liens par mode, recherches par portée, erreurs |
| caches | taux, occupation, plafond, entrées, accès et succès, pour chaque base et chaque cache |
| réplication | `freeipa_replication_accord_etat`, `_ruv_timestamp`, `_conflits`, `_accords`, `_suffixes`, `_changements`, et cinq autres |
| Kerberos | `freeipa_kerberos_requetes_total` par type, `freeipa_kerberos_echecs_total` par motif |
| temps de réponse | `freeipa_temps_reponse_secondes` par interface : `ldap`, `ldap_liaison`, `ldap_premiere`, `api`, `interface` |
| contenu | utilisateurs par état, groupes, machines, groupes de machines, services, règles HBAC et sudo, zones DNS |
| machines | `freeipa_machine`, une série par machine enrôlée |
| certificats | `freeipa_certificat_expiration_timestamp` |
| écritures | `freeipa_entrees_suivies`, `_modifiees`, `_creees`, `freeipa_derniere_modification_timestamp`, `freeipa_modification_recente_timestamp`, et huit séries du journal d'audit |
| collecte | `freeipa_collecte_reussie`, `_timestamp`, `_duree_secondes`, `_sonde_reussie` |

Quatre mesures méritent un mot.

`freeipa_temps_reponse_secondes{interface="ldap_premiere"}` existe parce que la
**première** recherche d'une connexion neuve coûte parfois 250 ms, par fenêtres
de plusieurs minutes. Relevé : le serveur annonce `wtime` au plus 0,045 s sur
300 opérations et `etime` 0,0001 s, tandis que le client attend dans `poll()` en
consommant 0,12 ms de processeur. L'annuaire n'est donc pas lent : c'est un coût
d'établissement, que l'alerte prenait pour de la lenteur. La mesure est publiée
à part, et le filtre de `FreeipaLdapLent` est ancré pour ne pas la reprendre.

`freeipa_ldap_cache_occupation_octets` face à `_plafond_octets` : un taux de
succès bas ne signale rien tant que le cache n'est pas plein — il veut seulement
dire que la base est peu lue. Ce qui compte est la conjonction, cache rempli
**et** lectures qui le manquent.

`freeipa_collecte_sonde_reussie{sonde="..."}` nomme la sonde qui est tombée. Les
douze collecteurs sont joués un à un : une panne de l'un ne prive plus des
onze autres. Mesuré sur un banc où `ipactl` était absent : 9 lignes publiées avant,
75 après, et la sonde fautive désignée.

`freeipa_audit_*` et `freeipa_entrees_*` répondent à « qui a modifié quoi », par
deux sources dont aucune ne remplace l'autre. Les attributs opérationnels de
l'annuaire — `modifiersName`, `creatorsName` — sont là sans qu'on ait rien à
allumer, mais ils ne gardent que la **dernière** écriture par entrée et ne
disent pas quel attribut a changé. Le journal d'audit de 389-DS donne les deux,
et **il est éteint par défaut** : relevé sur un serveur en service, le fichier
faisait 0 octet et datait de deux ans. Pour l'allumer, sur la machine :

```sh
sudo dsconf slapd-EXEMPLE-TEST config replace nsslapd-auditlog-logging-enabled=on
```

La recherche des auteurs, elle, coûte : 389-DS n'indexe pas `modifiersName`,
donc elle parcourt tout le suffixe. Relevé le 2026-11-01 sur 550 entrées,
12,7 ms et `notes=U, Partially Unindexed Filter` — un coût qui suit la taille de
l'annuaire, pas le nombre d'écritures. Elle est donc rejouée au plus toutes les
`PERIODE_MODIFICATIONS` secondes (900 par défaut) et ses séries sont republiées
entre-temps depuis l'état : une série qui disparaîtrait ferait battre les
alertes posées sur elle.

L'exportateur relit le chemin du journal dans `cn=config` à chaque collecte :
rien à renseigner de ce côté. `freeipa_audit_journal_actif` dit l'état de
l'interrupteur, et `freeipa_audit_format_reconnu` vaut 0 quand le fichier porte
des octets que l'analyseur ne sait pas lire — sans quoi un journal illisible
rendrait zéro, ce qui ressemble à « rien ne bouge ».

**Aucune valeur n'est publiée, sauf celles d'une liste blanche de seize
attributs d'appartenance** — `member`, `memberOf`, `memberUser`, `memberHost`,
`ipaSudoRunAs`... Ce sont des identités, jamais un secret, et c'est le seul
moyen de répondre à « qui a ajouté **quel** utilisateur dans ce groupe ». Tout
le reste ne sort que par son *nom* d'attribut, pour qu'un secret journalisé ne
puisse pas ressortir en métrique. Une liste blanche, et non un motif : un motif
laisserait passer ce qui s'y conforme par accident. Au-delà de cinq identités,
l'étiquette est tronquée avec un suffixe `+N` qui nomme ce qui manque.

`freeipa_audit_ecriture_recente_timestamp` porte les vingt derniers gestes et
nomme, pour chacun, l'auteur, le **genre d'objet** touché — utilisateur,
groupe, machine, règle HBAC, règle sudo... déduit du conteneur du DN, car tous
vivent sous `cn=accounts` —, l'entrée, l'opération, les attributs et les
identités concernées.

## Plusieurs serveurs IdM, en actif-actif

Un domaine FreeIPA porte souvent plusieurs serveurs IdM, tous inscriptibles.
L'exportateur se pose sur chacun, et tout — tableau comme alertes — est écrit
pour cela.

Trois détections indépendantes de la réplication, parce qu'aucune ne voit ce que
les autres voient :

- **l'état des accords**, `freeipa_replication_accord_etat`, côté émetteur.
  2 sain, 1 indéterminé, 0 en échec. Un état illisible vaut 1 et non 0 : une
  alerte fausse coûte plus cher qu'une alerte absente.
- **le retard de convergence**, entre serveurs. Un serveur ne connaît que ce
  qu'il a reçu : son RUV ne dit rien de son propre retard. L'écart ne se voit
  qu'en comparant la même série ailleurs, d'où le
  `max by (suffixe, replica) (...) - on(suffixe, replica) group_right() ...`
  du tableau et de `FreeipaReplicationEnRetard`.
- **la divergence du domaine**, `FreeipaDomaineDivergent` : le même compte
  d'utilisateurs lu sur chaque serveur ne devrait pas différer.

Mesuré sur deux 389-DS répliqués dont la liaison avait été cassée : les deux
serveurs restaient `Up`, 4 utilisateurs d'un côté, 3 de l'autre, 290 s de retard
réel. Une panne que `up` ne voit pas.

Les grandeurs du domaine — utilisateurs, groupes, machines, règles, zones — sont
publiées par chaque serveur et donc identiques. Le tableau les montre une fois,
par `max by (job)`, et se sert de l'écart entre serveurs comme signal.

## Configuration

    cp configuration.env.exemple configuration.env

Puis ajuster. Le fichier est ignoré par git : ses valeurs ne quittent pas la
machine. Les valeurs fournies en exemple appartiennent aux plages réservées à la
documentation (RFC 5737, RFC 2606) et ne joignent rien.

Ses blocs sont rangés par **qui en a besoin**, parce que ce n'est pas forcément
la même personne : la cible ssh et les chemins système de l'hôte FreeIPA — qui
varient d'une distribution à l'autre — puis les valeurs du fichier à remettre à
qui gère Prometheus, puis celles qui ne servent qu'à appliquer le manifeste
soi-même, puis celles qui ne servent qu'aux tests. Grafana n'y figure pas du
tout : le tableau s'importe à la main.

Chaque script n'exige que les valeurs **qu'il emploie** et se fait nommer celle
qui manque. Si vous ne gérez que des hôtes FreeIPA, les deux premiers blocs
suffisent : `installer.sh` et `verifier-deploiement.sh` ne demandent rien du
cluster.

Ce qui n'y figure pas, et n'a pas à y figurer : l'instance dirsrv, cherchée dans
`/run`, et le suffixe du domaine, lu dans le `rootDSE`. Pour les imposer malgré
tout, `INSTANCE_DIRSRV` et `BASE_LDAP` dans
`/etc/sysconfig/exporter-freeipa` sur la machine.

## Poser l'exportateur sur la machine FreeIPA

En production, partir de l'archive livrée et suivre
[INSTALLATION.md](INSTALLATION.md) : construction, transfert, vérification
préalable (`--verifier`), pose serveur par serveur, contrôle et retrait.

    sudo ./installer.sh

Sur chaque serveur IdM du domaine. Le script refuse une machine qui n'est pas un
serveur FreeIPA, vérifie `python3` et `ldapsearch`, pose l'exportateur, ses deux
unités et le répertoire de métriques, arme le minuteur, joue une première
collecte et annonce combien de séries en sont sorties.

Surtout, il lit la ligne de commande de `node_exporter` pour savoir **s'il
tourne avec `--collector.textfile.directory`**, et dans quel répertoire : sans
ce drapeau le fichier serait écrit et personne ne le lirait, et il dit alors où
l'ajouter sans toucher au port. Le répertoire qu'il
y trouve est celui qu'il emploie, inscrit dans `/etc/sysconfig/exporter-freeipa`
s'il diffère du défaut — et ce fichier n'est jamais écrasé s'il existe déjà.

Seul un `node_exporter` lancé par root, `node_exporter` ou `prometheus` est
écouté : sans ce filtre, n'importe quel usager de la machine pourrait nommer un
processus `node_exporter` et désigner ainsi le répertoire où root va écrire.

Il sort en 0 si tout est en place, en 1 s'il refuse, et en **2** si la pose est
faite mais que `node_exporter` ne servira pas le fichier.

| option | effet |
|---|---|
| `--racine REP` | prépare l'arborescence sous `REP`, sans systemd ni collecte : pour une image, un paquet ou un essai |
| `--verifier` | vérification préalable en lecture seule : `PASS`/`WARN`/`FAIL` par point avec le remède, rapport écrit dans `/var/tmp` (ou `--rapport FICHIER`) ; sort en 1 au premier `FAIL` |
| `--desinstaller` | retire l'exportateur, ses unités et le fichier de métriques — que personne ne saurait périmé — et laisse `/etc/sysconfig/exporter-freeipa` ; demande de taper `OUI`, sauf `--yes` |
| `--repertoire-servi` | dit quel répertoire il retiendrait, et s'arrête là : rien n'est posé |

Rejouer `./installer.sh` est sans effet si rien n'a changé : il le dit et ne
réécrit rien.

Il a besoin de `ldapsearch` (paquet `openldap-clients`), `openssl`, `curl` et
Python 3.6 ou plus. `python-ldap`, s'il est là, sert à décomposer liaison et
recherche ; sinon le script retombe sur une mesure grossière plutôt que de ne
rien publier. Il tourne en root : le lien EXTERNAL sur le socket de l'annuaire
et la lecture du journal du KDC l'exigent.

Le minuteur n'est **pas** `Persistent=true` : au démarrage, le rattrapage des
collectes manquées entrerait en concurrence avec `dirsrv` au moment où il a
besoin de la machine.

## La supervision : un fichier à remettre

Prometheus et Grafana ne sont pas forcément à vous. Ce dépôt produit donc un
**fichier**, et l'applique seulement si vous le lui demandez :

    ./rendre.sh kubernetes/supervision.yaml.modele > supervision-freeipa.yaml

Le résultat est complet et autonome : `Service`, `Endpoints`, `ServiceMonitor` et
vingt alertes, dont six sur la réplication et cinq sur les écritures. C'est ce fichier que vous remettez à
qui exploite Prometheus — ou que vous versez dans un dépôt GitOps. Les valeurs
qu'il demande sont groupées dans `configuration.env` sous « le fichier à remettre
à qui gère Prometheus » ; les autres blocs ne sont pas lus pour le produire.

Un marqueur sans valeur fait **échouer** le rendu : un manifeste à moitié
substitué s'appliquerait sans erreur et superviserait la mauvaise machine.

Si vous avez vous-même un accès `kubectl` au cluster, la voie courte existe :

    ./poser-supervision.sh      # rend le modèle et l'applique, idempotent

Les `Endpoints` sont écrits à la main et non en `EndpointSlice` :
prometheus-operator lit les `Endpoints`, un slice seul lui serait invisible. Pour
plusieurs serveurs IdM, ajouter une adresse par serveur dans le même `Endpoints`
suffit : les alertes et le tableau les distinguent par `instance`.

## Poser le tableau Grafana

Rien à installer, rien à configurer : `grafana/tableau-freeipa.json` s'importe
tel quel dans l'interface.

1. **Dashboards** → **New** → **Import** ;
2. coller le contenu de `grafana/tableau-freeipa.json`, ou téléverser le
   fichier, puis **Load** ;
3. le formulaire ne demande que trois choses — **Name**, **Folder**, **UID** —
   et aucune source de données ; **Import**.

Le tableau s'ouvre alors sur sa propre liste **Source de données**, en haut à
gauche, déjà positionnée sur le Prometheus par défaut de votre Grafana. C'est
là que la source se choisit, pas à l'import. *(Mesuré sur Grafana 12.4.0, avec
une source de données nommée `metriques-du-collegue` pour vérifier qu'aucun nom
n'est attendu : le formulaire n'a rien demandé, et le tableau s'est ouvert sur
elle.)*

Les 41 panneaux et les deux variables visent tous `${source}`, une variable de
type `datasource` : aucun nom de source n'est figé dans le fichier. Le fichier
ne porte **ni** `__inputs` à résoudre — d'où l'absence de question à l'import —
**ni** `id` numérique, un `id` hérité du Grafana d'origine désignant un autre
tableau sur le Grafana d'arrivée, que l'import écraserait. Son `uid` est
`freeipa` : réimporter la version suivante met le même tableau à jour au lieu
d'en créer un second (trois imports de suite laissent bien un seul tableau).

La seconde variable, `serveur`, se remplit depuis les données
(`label_values(freeipa_collecte_reussie, instance)`) : elle est multiple et vaut
*All* par défaut, donc un domaine à un seul serveur IdM n'a rien à y faire.

Quatre tests protègent cette propriété, parce qu'elle casse en silence : un nom
de source figé rend des panneaux vides chez qui n'appelle pas son Prometheus
« prometheus », et personne ne voit le message.

## Vérifier

    ./verifier-deploiement.sh [cible-ssh]

Confronte l'empreinte du script déployé, les directives des deux unités, l'état
du minuteur, la fraîcheur du fichier de métriques et le succès de la dernière
collecte. Ne modifie rien, et sort en 1 s'il y a le moindre écart.

## Tests

    ./tester.sh

Huit suites. Les sept premières ne demandent rien d'autre que Python 3, git et
un shell ; `SANS_ALERTES=1` saute la septième.

`tests/test-exporter-freeipa.py` — 210 cas, sans annuaire ni parc ni
identifiant : format exposé et échappement, lecture des attributs y compris en
base64, détection du suffixe du domaine, identités lisibles, agrégation des
connexions ouvertes, compteurs Kerberos y compris la rotation du journal et le
motif des refus, état des accords de réplication et lecture des RUV, isolation
des sondes, écriture atomique, état des services, caches, inventaire, machines,
chemins système, et le cas où la collecte échoue entièrement.

`tests/test-tableau.py` — 23 cas : ce qui casse en silence dans un tableau. Une
source de données figée, qui rend des panneaux vides chez qui ne nomme pas la
sienne comme l'auteur ; une mise en page qui déborde des 24 colonnes ; deux
panneaux qui se recouvrent ; et tout ce qu'un second serveur IdM révèle — une
série agrégée qui fond trois serveurs en un, une légende qui ne dit pas lequel,
une table jointe sur une clé qui se répète d'un serveur à l'autre. Et ce qui
rendrait l'import impossible ou destructeur : une entrée `__inputs` à résoudre,
un `id` numérique qui désignerait un autre tableau.

`tests/test-installer.sh` — 37 cas, joués dans une racine jetable : ce qui est
posé et avec quels droits, l'idempotence, le remplacement d'une version plus
ancienne, le retrait — fichier de métriques périmé compris — la survie du
fichier de surcharge de l'administrateur, et le refus d'une machine qui n'est
pas un serveur FreeIPA avant toute écriture. La vérification préalable écrit un
rapport lisible de root seul et ne pose rien, n'écrit jamais à travers un
fichier ou un lien existant, et un retrait sur la machine ne retire rien sans
`OUI` tapé ou `--yes`.

`tests/test-livrable.py` — 17 cas sur l'archive livrée, construite dans un
dépôt git jetable : exactement les fichiers qu'emploie un serveur IdM, sous un
répertoire versionné, à root, scripts en 755 et documents en 644 ; chaque
fichier conforme à `SHA256SUMS` ; deux constructions d'un même commit
identiques à l'octet ; un arbre modifié ou un fichier hors du commit refusé, sauf brouillon qui le dit ; et,
une fois extraite, une archive altérée ou incomplète refusée par `installer.sh`
avant toute pose.

`tests/test-depot-public.py` — aucune adresse, aucun nom de domaine, aucun
suffixe d'annuaire et aucun royaume Kerberos appartenant à une infrastructure
réelle. Le contrôle se fait par liste blanche : une liste de choses interdites
laisserait passer tout ce qu'on n'a pas imaginé.

`tests/test-commun.sh` — 13 cas : la citation des arguments qui traversent un
shell distant, et les valeurs exigées. Chaque script ne réclame que celles qu'il
emploie : `verifier-deploiement.sh` n'a que faire d'un namespace, et le lui
demander arrêterait qui ne gère pas Prometheus.

`tests/test-rendu.sh` — 7 cas : le rendu des modèles, qui doit échouer plutôt que
de laisser un trou.

`tests/test-alertes-freeipa.yaml.modele` — 39 cas joués par `promtool` sur les
règles **rendues**, celles qui seront appliquées. Les cas ajoutés pour la
réplication portent deux ou trois instances : c'est la seule façon de voir les
défauts d'appariement et d'agrégation d'un domaine actif-actif. `promtool` ne se
distribue pas seul : il est emprunté à une image Prometheus dans un conteneur
jetable — l'image exacte du cluster par défaut, pour que l'outil soit la version
qui évaluera vraiment ces règles, ou celle de `IMAGE_PROMETHEUS` pour jouer les
tests sans cluster.

Les expressions et le code ont été mutés pour vérifier que ces tests les
retiennent : 18 mutations de l'exportateur, 12 du tableau, 20 des alertes, 8 du
chargement de la configuration et des propriétés d'import, 58 vues sur 58.

Deux pièges de rédaction, pour qui ajoutera des cas. Une assertion
`exp_alerts: []` évaluée avant le `for` de l'alerte visée constate l'attente et
non la règle : elle passe même si l'expression est cassée. Et un appariement
`on(...)` ne se distingue d'un appariement vide que s'il y a **deux** séries du
côté droit — avec une seule, les deux formes rendent le même résultat.

## Licence

GNU General Public License, version 3 ou ultérieure. Le texte est dans
[LICENSE](LICENSE).
