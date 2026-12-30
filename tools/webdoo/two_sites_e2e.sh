#!/bin/sh
# Part of Webdoo, based on Odoo. See LICENSE file for full copyright and licensing details.
#
# Real test of two sites on one server: what happens to one (a module installed from a
# zip, an update, a broken update, a restore) must never reach the other.
#
#   tools/webdoo/two_sites_e2e.sh A PORT_A B PORT_B FROM TO BROKEN LAST MODULES [systemd]
#
# Both sites run FROM. TO, BROKEN (cannot start) and LAST are releases as in
# orchestrator_e2e.sh, FROM < TO < BROKEN < LAST. MODULES is a folder with the
# packages site_a_only-*.zip and site_b_only-*.zip (see the workflows).
# It writes in both deployments: only for throwaway sites.
set -eu
A="$1" PORT_A="$2" B="$3" PORT_B="$4" FROM="$5" TO="$6" BROKEN="$7" LAST="$8" MODULES="$9"
shift 9
MODE="${1:-docker}"

port() { if [ "$1" = "$A" ]; then echo "$PORT_A"; else echo "$PORT_B"; fi; }
if [ "$MODE" = systemd ]; then
    logs() { journalctl --no-pager -n 60 -u "webdoo-orchestrator@$1" -u "webdoo@$1" -u "webdoo-db@$1"; }
    version() { basename "$(readlink "/opt/webdoo/$1/current")"; }
    started() { systemctl show -p MainPID -p ExecMainStartTimestampMonotonic "webdoo@$1" "webdoo-db@$1" | tr '\n' ' '; }
    python() {
        site="$1"; shift
        WEBDOO_ORCHESTRATOR_CONFIG="/etc/webdoo/$site/orchestrator.toml" \
            PYTHONPATH="/opt/webdoo/$site/current/orchestrator" "/opt/webdoo/$site/current/venv/bin/python" "$@"
    }
    outbox() { cat > "/var/lib/webdoo/$1/outbox/$2"; }
else
    logs() { docker logs --tail 60 "webdoo-$1-orchestrator"; docker logs --tail 40 "webdoo-$1-web"; }
    version() { docker inspect -f '{{.Config.Image}}' "webdoo-$1-web" | sed 's/@.*//; s/.*://'; }
    started() { docker inspect -f '{{.Id}} {{.State.StartedAt}}' "webdoo-$1-web" "webdoo-$1-db" | tr '\n' ' '; }
    python() { site="$1"; shift; docker exec -i "webdoo-$site-orchestrator" python3 "$@"; }
    outbox() { docker exec -i "webdoo-$1-web" sh -c 'cat > "/var/lib/webdoo/outbox/$1"' sh "$2"; }
fi
fail() { echo "FAILED: $*" >&2; logs "$A" >&2; echo "-----" >&2; logs "$B" >&2; exit 1; }
orch() { site="$1"; shift; python "$site" -m webdoo_orchestrator "$@"; }
healthy() {
    curl -fsS -o /dev/null "http://127.0.0.1:$(port "$1")/web/health" \
        && curl -fsS -o /dev/null "http://127.0.0.1:$(port "$1")/web/login"
}
query() {
    python "$1" - "$2" <<'PY'
import sys
from webdoo_orchestrator import config
from webdoo_orchestrator.storage import Postgres
print('\n'.join('|'.join(map(str, row)) for row in Postgres(config.load()).query(sys.argv[1])))
PY
}
modules() { query "$1" "SELECT name FROM ir_module_module WHERE name LIKE 'site_%_only' AND state = 'installed' ORDER BY name" | tr '\n' ' '; }
files() { python "$1" -c "
import os
from webdoo_orchestrator import config
folder = config.load().modules_dir + '/current'
print(*sorted(n for n in os.listdir(folder) if n.startswith('site_')))"; }
backups() { orch "$1" status | python3 -c "import json, sys; print(*(b['id'] for b in json.load(sys.stdin)['backups']))"; }
known() {
    site="$1"; shift
    python "$site" - "$@" <<'PY'
import json, os, sys, time
from webdoo_orchestrator import config
from webdoo_orchestrator.storage import Postgres
cfg = config.load()
modules = dict(Postgres(cfg).installed_modules(), web_tour='changed')
releases = [{'format': 'webdoo-release', 'version': v, 'series': cfg.series, 'modules': modules} for v in sys.argv[1:]]
with open(os.path.join(cfg.state_dir, 'updates.json'), 'w') as f:
    json.dump({'checked': int(time.time()), 'latest': sys.argv[-1], 'releases': releases, 'major': {}}, f)
PY
}
install() {   # install SITE MODULE
    file="$(ls "$MODULES/$2"-*.zip)"
    sha="$(sha256sum "$file" | cut -d' ' -f1)"
    outbox "$1" "$sha.zip" < "$file"
    plan="$(orch "$1" plan "$sha" | python3 -c "import json, sys; print(json.load(sys.stdin)['id'])")"
    orch "$1" apply "$plan" > /dev/null
}
# Runs a command on one site and checks that the other one did not notice.
untouched() {   # untouched OTHER command...
    other="$1"; shift
    before="$(started "$other") $(version "$other") $(modules "$other") $(files "$other") $(backups "$other")"
    status=0; "$@" || status=$?
    after="$(started "$other") $(version "$other") $(modules "$other") $(files "$other") $(backups "$other")"
    [ "$before" = "$after" ] || fail "'$*' changed the other site $other: $before -> $after"
    healthy "$other" || fail "'$*' took the other site $other down"
    return $status
}

for site in "$A" "$B"; do healthy "$site" || fail "$site is not running"; done
# A new site makes its first scheduled backup on its own a minute or so after it starts:
# wait for it, or it would look like a change that came from the other site.
for site in "$A" "$B"; do
    tries=0
    until backups "$site" | grep -q scheduled; do
        tries=$((tries + 1)); [ "$tries" -le 60 ] || fail "$site made no scheduled backup"
        sleep 5
    done
done
sleep 5     # the scheduler goes on with its other tasks right after the backup

echo "== each site has its own identity, secrets and database"
[ "$(query "$A" "SELECT value FROM ir_config_parameter WHERE key = 'database.uuid'")" != \
  "$(query "$B" "SELECT value FROM ir_config_parameter WHERE key = 'database.uuid'")" ] || fail "same database"
secret() { python "$1" -c "from webdoo_orchestrator import config; print(config.load().secret())"; }
[ "$(secret "$A")" != "$(secret "$B")" ] || fail "same orchestrator secret"

echo "== neither site reaches the other"
if [ "$MODE" = systemd ]; then
    for path in "/var/lib/webdoo/$B/modules/current/" "/var/lib/webdoo/$B/data/" "/var/lib/webdoo/$B/outbox/" \
                "/etc/webdoo/$B/" "/run/webdoo-$B/" "/var/lib/webdoo-orchestrator/$B/"; do
        if runuser -u "webdoo-$A" -- ls "$path" > /dev/null 2>&1; then fail "$A can read $path"; fi
    done
    # Each one answers its own websocket: they do not share a port.
    for site in "$A" "$B"; do
        port="$(sed -n 's/^gevent_port = //p' "/etc/webdoo/$site/odoo.conf")"
        owner="$(ps -o user:40= -p "$(ss -ltnpH "sport = :${port:-8072}" | sed -n 's/.*pid=\([0-9]*\).*/\1/p' | head -1)")"
        [ "$(echo $owner)" = "webdoo-$site" ] || fail "the websocket port ${port:-8072} of $site belongs to '$owner'"
    done
else
    for target in db:5432 orchestrator:8070 web:8069; do
        ip="$(docker inspect -f '{{(index .NetworkSettings.Networks "webdoo-'"$B"'_internal").IPAddress}}' "webdoo-$B-${target%:*}")"
        [ -n "$ip" ] || fail "no address for ${target%:*} of $B"
        if docker exec "webdoo-$A-web" python3 -c \
            "import socket, sys; socket.create_connection((sys.argv[1], int(sys.argv[2])), 3)" "$ip" "${target#*:}" 2> /dev/null; then
            fail "$A reaches $target of $B"
        fi
    done
fi

echo "== a module installed in one site does not exist in the other"
untouched "$B" install "$A" site_a_only || fail "install site_a_only in $A"
untouched "$A" install "$B" site_b_only || fail "install site_b_only in $B"
[ "$(modules "$A")" = "site_a_only " ] && [ "$(files "$A")" = site_a_only ] || fail "$A has $(modules "$A")/ $(files "$A")"
[ "$(modules "$B")" = "site_b_only " ] && [ "$(files "$B")" = site_b_only ] || fail "$B has $(modules "$B")/ $(files "$B")"

echo "== each site updates on its own"
known "$A" "$TO" "$BROKEN" "$LAST"
untouched "$B" orch "$A" update "$TO" > /dev/null || fail "update $A"
[ "$(version "$A")" = "$TO" ] && [ "$(version "$B")" = "$FROM" ] || fail "$A runs $(version "$A"), $B runs $(version "$B")"
if untouched "$B" orch "$A" update "$BROKEN" > /dev/null; then fail "a broken release was accepted"; fi
[ "$(version "$A")" = "$TO" ] && healthy "$A" || fail "$A was not rolled back"

echo "== removing old releases for one site keeps those the other one runs"
untouched "$B" orch "$A" update "$LAST" > /dev/null || fail "update $A to $LAST"
if [ "$MODE" = docker ]; then
    docker image inspect "ghcr.io/issen-software-group/webdoo:$FROM" > /dev/null || fail "the image of $B was removed"
    docker restart "webdoo-$B-web" > /dev/null
else
    [ -x "/opt/webdoo/$B/releases/$FROM/odoo-bin" ] || fail "the release of $B was removed"
    systemctl restart "webdoo@$B"
fi
i=0; until healthy "$B" 2> /dev/null; do i=$((i + 1)); [ $i -gt 60 ] && fail "$B does not start again"; sleep 2; done

echo "== restoring one site leaves the data of the other"
query_company="SELECT name FROM res_company ORDER BY id LIMIT 1"
set_company() { python "$1" - "$2" <<'PY'
import sys
from webdoo_orchestrator import config
from webdoo_orchestrator.storage import Postgres
Postgres(config.load()).query("UPDATE res_company SET name = '%s' WHERE id = (SELECT min(id) FROM res_company) RETURNING id" % sys.argv[1])
PY
}
set_company "$A" before; set_company "$B" before
backup="$(orch "$A" backup | python3 -c "import json, sys; j = json.load(sys.stdin); print((j.get('result') or j).get('id') or (j.get('result') or j)['backup'])")"
set_company "$A" after; set_company "$B" after
untouched "$B" orch "$A" rollback "$backup" > /dev/null || fail "restore $A"
[ "$(query "$A" "$query_company")" = before ] || fail "$A was not restored"
[ "$(query "$B" "$query_company")" = after ] || fail "restoring $A changed $B"
[ "$(modules "$A")" = "site_a_only " ] || fail "$A lost its module"
if orch "$B" rollback "$backup" > /dev/null 2>&1; then fail "$B restored a backup of $A"; fi

echo "== both sites change at the same time"
known "$B" "$TO" "$BROKEN" "$LAST"
orch "$B" update "$LAST" > /dev/null & pid=$!
orch "$A" rollback "$backup" > /dev/null || fail "restore $A while $B updates"
wait $pid || fail "update $B while $A restores"
healthy "$A" && healthy "$B" || fail "a site is down"
[ "$(version "$B")" = "$LAST" ] && [ "$(modules "$B")" = "site_b_only " ] || fail "$B runs $(version "$B")"
echo "two sites: modules, updates, backups and data stay apart"
