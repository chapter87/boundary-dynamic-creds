#!/bin/bash
# Gate helper for the dynamic-credentials build. Each sub-command checks ONE outcome, prints
# one decisive token on success (and a reason on failure), and cleans up what it created:
# sessions are cancelled, leases revoked, test roles dropped, settings restored.
#
#   health | ttl | wiring | forwarder | tests | restart | regress        plumbing
#   broker | lifecycle | dblog                                            the security properties
#   wz-brokered | wz-renewed                                              normal life reaches the SIEM
#   wz-outofband | wz-forged | wz-forged-blind | wz-tamper | wz-tamper-blind | wz-gap | wz-survivor
#                                                                         each anomaly, exercised for real
#   no-secrets                                                            nothing secret left the box
#
# The anomaly checks are positive controls: they perform the thing the rule is meant to
# catch (against this lab's own throwaway database) and then require the alert.
set -uo pipefail
D="$(cd "$(dirname "$0")" && pwd)"
set -a; . "$D/.env"; [ -f "$D/.ids" ] && . "$D/.ids"; set +a
BOUNDARY_DIR="${BOUNDARY_DIR:-$D/../boundary}"
set -a; [ -f "$BOUNDARY_DIR/.admin.env" ] && . "$BOUNDARY_DIR/.admin.env"; set +a
BOUNDARY_API="${BOUNDARY_API:-http://127.0.0.1:18087}"
NET="${NET:-iamlab-boundary-net}"
PG_IMG="${PG_IMG:-docker.io/library/postgres:16-alpine}"
VCTR=iamlab-boundary-vault
PGCTR=iamlab-vault-pg
BCTR=iamlab-boundary
ADDR=http://127.0.0.1:9200
API="http://127.0.0.1:${VAULT_PORT:-18090}"
SIEM_EXEC="${SIEM_EXEC:-ssh wazuh-manager}"                 # how to run a command on the SIEM host
ALERTS="${SIEM_ALERTS:-/var/ossec/logs/alerts/alerts.json}"
FWD_UNIT="${FWD_UNIT:-iam-dyncred-forward}"
export BAO_TOKEN="${VAULT_ROOT:-}"                          # handed to the container by name, never in argv

jget(){ python3 -c '
import sys, json
d = json.load(sys.stdin)
for k in sys.argv[1].split("."):
    d = d[int(k)] if isinstance(d, list) else d[k]
print(d)' "$1" 2>/dev/null; }
rnd(){ python3 -c 'import secrets, string; print("".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(20)))'; }
bao(){ podman exec -e BAO_ADDR=http://127.0.0.1:8200 -e BAO_TOKEN "$VCTR" bao "$@"; }
# database administrator over the local socket (what a DBA, or an attacker who became one, has)
psqla(){ podman exec -i -e PGOPTIONS='-c client_min_messages=warning' "$PGCTR" psql -U vaultadmin -d appdb -v ON_ERROR_STOP=1 -X -q -tA "$@"; }
# an ordinary client: one statement over the network, from a throwaway container
client(){ PGPASSWORD="$2" podman run --rm --network "$NET" -e PGPASSWORD -e PGCONNECT_TIMEOUT=6 "$PG_IMG" \
            psql -h "$PGCTR" -U "$1" -d appdb -X -tAc "$3" 2>&1; }

blogin(){ [ -n "${BT:-}" ] && return 0
  BT=$(BPW="$BADMIN_PASS" podman exec -e BPW "$BCTR" boundary authenticate password -auth-method-id "$BADMIN_AMID" \
       -login-name "$BADMIN_LOGIN" -password env://BPW -addr "$ADDR" -keyring-type=none -format json 2>/dev/null | jget item.attributes.token)
  export BT; [ -n "$BT" ]; }
bc(){ podman exec -e BT "$BCTR" boundary "$@" -addr "$ADDR" -token env://BT -format json 2>/dev/null; }
authorize(){ # asks Boundary for a session on the database target; sets SID USR PW
  SID=; USR=; PW=
  blogin || return 1
  set -- $(bc targets authorize-session -id "$DTGT" | python3 -c '
import sys, json
i = json.load(sys.stdin)["item"]; c = i["credentials"][0]["secret"]["decoded"]
print(i["session_id"], c["username"], c["password"])' 2>/dev/null)
  SID=${1:-}; USR=${2:-}; PW=${3:-}
  [ -n "$SID" ] && [ -n "$USR" ] && [ -n "$PW" ]; }
cancel(){ [ -n "${1:-}" ] && bc sessions cancel -id "$1" >/dev/null; return 0; }
lease_of(){ # username -> its lease id, from the secrets engine's audit log
  podman exec "$VCTR" grep -F -- "\"$1\"" /openbao/logs/audit.log 2>/dev/null | python3 -c '
import sys, json
for l in sys.stdin:
    try:
        d = json.loads(l)
    except ValueError:
        continue
    s = (d.get("response") or {}).get("secret") or {}
    if s.get("lease_id"):
        print(s["lease_id"]); break'; }
revoke_user(){ local l; l=$(lease_of "$1"); [ -n "$l" ] && bao lease revoke "$l" >/dev/null 2>&1; return 0; }
finish(){ cancel "${SID:-}"; [ -n "${USR:-}" ] && revoke_user "$USR"; return 0; }   # end the session and its credential now

safe(){ case "${1:-}" in ''|*[!A-Za-z0-9_.-]*) return 1;; esac; }
siem(){ $SIEM_EXEC "sh -c '$1'" 2>/dev/null; }
alert_line(){ # <needle> <rule id> -> the newest alert that carries both (needle is one of our own role names)
  safe "$1" && safe "$2" || return 1
  siem "grep -F -- $1 $ALERTS | grep id.:.$2. | tail -n 1"; }
wait_alert(){ # <needle> <rule id> [seconds] -> prints the alert line once it exists
  local t=${3:-60} i=0 l
  while [ "$i" -lt "$t" ]; do
    l=$(alert_line "$1" "$2"); [ -n "$l" ] && { printf '%s\n' "$l"; return 0; }
    sleep 4; i=$((i + 4))
  done; return 1; }
field(){ python3 -c 'import sys, json; print((json.loads(sys.stdin.readline()).get("data") or {}).get(sys.argv[1], ""))' "$1" 2>/dev/null; }
twice(){ "$@" && return 0; sleep 6; "$@"; }                 # one retry: the SIEM may be restarting under us
no(){ printf '%s\n' "$*"; return 1; }

c_broker(){
  authorize || { no "BROKER_FAIL authorize-session returned no brokered credential"; return 1; }
  local s1=$SID u1=$USR p1=$PW out ttl s2 u2
  out=$(client "$u1" "$p1" "select 'rows='||count(*) from app.orders")
  [ "$out" = "rows=3" ] || { finish; no "BROKER_FAIL brokered credential could not read: $out"; return 1; }
  out=$(client "$u1" "not-$p1" "select 1")                  # negative control: the password is really checked
  printf '%s' "$out" | grep -q 'password authentication failed' || { finish; no "BROKER_FAIL wrong password was not rejected: $out"; return 1; }
  out=$(client "$u1" "$p1" "insert into app.orders values (99, 'x')")
  printf '%s' "$out" | grep -q 'permission denied' || { finish; no "BROKER_FAIL credential is not read-only: $out"; return 1; }
  ttl=$(psqla -c "select (extract(epoch from rolvaliduntil) - extract(epoch from now()))::int from pg_roles where rolname = '$u1'")
  { [ "${ttl:-0}" -gt 0 ] && [ "$ttl" -le 310 ]; } || { finish; no "BROKER_FAIL validity window is ${ttl:-?}s, expected 1..310"; return 1; }
  authorize || { cancel "$s1"; revoke_user "$u1"; no "BROKER_FAIL second authorize-session failed"; return 1; }
  s2=$SID; u2=$USR
  cancel "$s1"; cancel "$s2"; revoke_user "$u1"; revoke_user "$u2"
  [ "$u1" != "$u2" ] || { no "BROKER_FAIL two sessions were handed the same credential"; return 1; }
  out=$(client "$u1" "$p1" "select 1")                      # once revoked it is not a credential any more
  printf '%s' "$out" | grep -q -E 'password authentication failed|does not exist' || { no "BROKER_FAIL revoked credential still logs in: $out"; return 1; }
  echo "BROKER_OK read=ok wrong_password=rejected write=denied validity=${ttl}s unique_per_session=yes after_revoke=rejected"
}

c_lifecycle(){
  authorize || { no "LIFECYCLE_FAIL authorize-session failed"; return 1; }
  local hold n t0 t1 v lastv=0 gone=0
  hold=$(mktemp)
  ( client "$USR" "$PW" "select pg_sleep(340)" >"$hold" 2>&1 ) &    # somebody holding a connection open
  sleep 5
  n=$(psqla -c "select count(*) from pg_stat_activity where usename = '$USR'")
  [ "$n" = 1 ] || { finish; wait; rm -f "$hold"; no "LIFECYCLE_FAIL could not hold a connection open (backends=$n)"; return 1; }
  t0=$(date +%s); cancel "$SID"                                     # the session ends; nothing else is done
  while [ $(( $(date +%s) - t0 )) -lt 335 ]; do
    v=$(psqla -c "select extract(epoch from rolvaliduntil)::bigint from pg_roles where rolname = '$USR'")
    [ -z "$v" ] && { gone=1; break; }
    lastv=$v; sleep 5
  done
  t1=$(date +%s)
  [ "$gone" = 1 ] || { revoke_user "$USR"; wait; rm -f "$hold"; no "LIFECYCLE_FAIL credential still exists $((t1 - t0))s after its session ended"; return 1; }
  wait
  grep -q -E 'terminating connection|server closed the connection|connection to server was lost' "$hold" \
    || { n=$(head -c 200 "$hold"); rm -f "$hold"; no "LIFECYCLE_FAIL the open connection was not cut: $n"; return 1; }
  rm -f "$hold"
  wait_alert "$USR" 100753 48 >/dev/null || { no "LIFECYCLE_FAIL no revoked alert (100753) for $USR"; return 1; }
  echo "LIFECYCLE_OK credential_gone_after=$((t1 - t0))s validity_left=$((lastv - t1))s open_connection=cut siem=100753"
}

c_brokered(){
  authorize || { no "authorize-session failed"; return 1; }
  local l rc; l=$(wait_alert "$USR" 100751 48); rc=$?; finish
  [ $rc = 0 ] || { no "WZ_BROKERED_FAIL no alert 100751 for $USR"; return 1; }
  [ "$(printf '%s' "$l" | field nhi_from)" = token-boundary ] || { no "WZ_BROKERED_FAIL wrong attribution: $(printf '%s' "$l" | field nhi_from)"; return 1; }
  echo "WZ_BROKERED_OK rule=100751 attributed_to=token-boundary"
}

c_renewed(){
  authorize || { no "authorize-session failed"; return 1; }
  local lease rc; lease=$(lease_of "$USR")
  [ -n "$lease" ] || { finish; no "WZ_RENEWED_FAIL no lease found for $USR"; return 1; }
  bao lease renew "$lease" >/dev/null 2>&1
  wait_alert "$USR" 100752 48 >/dev/null; rc=$?; finish
  [ $rc = 0 ] || { no "WZ_RENEWED_FAIL no alert 100752 for $USR"; return 1; }
  echo "WZ_RENEWED_OK rule=100752"
}

c_outofband(){ # a token that looks exactly like the broker's, used from this host instead of from the broker
  local tj tok acc j usr lease l rc
  tj=$(bao token create -policy=boundary-dyncred -display-name=boundary -ttl=3m -format=json 2>/dev/null) || { no "token create failed"; return 1; }
  tok=$(printf '%s' "$tj" | jget auth.client_token); acc=$(printf '%s' "$tj" | jget auth.accessor)
  j=$(printf 'url = "%s/v1/database/creds/app"\nheader = "X-Vault-Token: %s"\n' "$API" "$tok" | curl -s -m 10 -K -)
  usr=$(printf '%s' "$j" | jget data.username); lease=$(printf '%s' "$j" | jget lease_id)
  [ -n "$usr" ] || { bao token revoke -accessor "$acc" >/dev/null 2>&1; no "WZ_OUTOFBAND_FAIL direct mint failed"; return 1; }
  l=$(wait_alert "$usr" 100754 48); rc=$?
  bao lease revoke "$lease" >/dev/null 2>&1; bao token revoke -accessor "$acc" >/dev/null 2>&1
  [ $rc = 0 ] || { no "WZ_OUTOFBAND_FAIL no alert 100754 for $usr"; return 1; }
  echo "WZ_OUTOFBAND_OK rule=100754 same_token_name_other_address=detected"
}

c_forged(){ # $1 = logged | blind.  A login role named exactly like a dynamic credential, made by hand.
  local mode=$1 name until pre="" l rc from
  name="v-token-boundary-app-$(rnd)-$(date +%s)"
  until=$(date -u -d '+10 minutes' '+%Y-%m-%d %H:%M:%S+00')
  [ "$mode" = blind ] && pre="SET log_statement = 'none';"          # a superuser can silence their own session
  # no password and no CONNECT privilege: the control proves detection, it does not open a door
  printf "%s\nCREATE ROLE \"%s\" WITH LOGIN VALID UNTIL '%s';\n" "$pre" "$name" "$until" | psqla >/dev/null \
    || { no "could not create the test role"; return 1; }
  l=$(wait_alert "$name" 100755 96); rc=$?
  psqla -c "DROP ROLE IF EXISTS \"$name\"" >/dev/null
  [ $rc = 0 ] || { no "WZ_FORGED_FAIL no alert 100755 for $name ($mode)"; return 1; }
  from=$(printf '%s' "$l" | field nhi_from)
  if [ "$mode" = blind ]; then
    [ "$from" = sweep ] || { no "WZ_FORGED_FAIL expected the catalogue sweep to find it, got from=$from"; return 1; }
    echo "WZ_FORGED_BLIND_OK rule=100755 found_by=sweep"
  else
    { [ -n "$from" ] && [ "$from" != sweep ]; } || { no "WZ_FORGED_FAIL expected the DDL log to show it, got from=$from"; return 1; }
    echo "WZ_FORGED_OK rule=100755 found_by=ddl-log actor=$from"
  fi
}

c_tamper(){ # $1 = logged | blind.  A real brokered credential, bent by a database administrator.
  local mode=$1 want where l rc why at
  authorize || { no "authorize-session failed"; return 1; }
  if [ "$mode" = blind ]; then
    want=createrole; where=sweep
    printf "SET log_statement = 'none';\nALTER ROLE \"%s\" CREATEROLE;\n" "$USR" | psqla >/dev/null
  else
    want=lifetime-extended; where='[local]'
    psqla -c "ALTER ROLE \"$USR\" VALID UNTIL 'infinity'" >/dev/null
  fi
  l=$(wait_alert "$USR" 100756 96); rc=$?; finish
  [ $rc = 0 ] || { no "WZ_TAMPER_FAIL no alert 100756 for $USR ($mode)"; return 1; }
  why=$(printf '%s' "$l" | field nhi_from); at=$(printf '%s' "$l" | field srcip)
  { [ "$why" = "$want" ] && [ "$at" = "$where" ]; } || { no "WZ_TAMPER_FAIL expected $want seen at $where, got $why at $at"; return 1; }
  if [ "$mode" = blind ]; then echo "WZ_TAMPER_BLIND_OK rule=100756 reason=$why found_by=sweep"
  else echo "WZ_TAMPER_OK rule=100756 reason=$why found_by=ddl-log"; fi
}

c_survivor(){ # a revocation the database refuses to carry out must never be reported as a revocation
  local lease l rc why at early out left
  authorize || { no "authorize-session failed"; return 1; }
  lease=$(lease_of "$USR")
  [ -n "$lease" ] || { finish; no "WZ_SURVIVOR_FAIL no lease found for $USR"; return 1; }
  # One object-level grant from outside the role template, made with the session's logging
  # silenced. Neither the DDL log nor the role catalogue shows it - but the role now has a
  # dependency the engine's revocation does not know about, so its DROP ROLE will fail.
  printf "SET log_statement = 'none';\nGRANT USAGE ON SCHEMA public TO \"%s\";\n" "$USR" | psqla >/dev/null \
    || { finish; no "could not place the obstacle"; return 1; }
  cancel "$SID"
  bao lease revoke "$lease" >/dev/null 2>&1                          # the engine tries; the database refuses
  out=$(client "$USR" "$PW" "select 'rows='||count(*) from app.orders")   # ...and the password still works
  l=$(wait_alert "$USR" 100756 60); rc=$?
  early=$(alert_line "$USR" 100753)                                  # nobody may have called it revoked
  # clean up: clear the obstacle, let the engine finish its own job, make sure nothing is left
  psqla -c "REVOKE USAGE ON SCHEMA public FROM \"$USR\"" >/dev/null 2>&1
  bao lease revoke "$lease" >/dev/null 2>&1
  left=$(psqla -c "select count(*) from pg_roles where rolname = '$USR'")
  if [ "$left" != 0 ]; then
    psqla -c "DROP OWNED BY \"$USR\"; DROP ROLE IF EXISTS \"$USR\"" >/dev/null 2>&1
    bao lease revoke -force -prefix "$lease" >/dev/null 2>&1
    left=$(psqla -c "select count(*) from pg_roles where rolname = '$USR'")
  fi
  [ "$left" = 0 ] || { no "WZ_SURVIVOR_FAIL CLEANUP FAILED: role $USR is still in the database"; return 1; }
  [ "$out" = "rows=3" ] || { no "WZ_SURVIVOR_FAIL the control did not reproduce a failed revocation (login after revoke: $out)"; return 1; }
  [ $rc = 0 ] || { no "WZ_SURVIVOR_FAIL no alert 100756 for $USR"; return 1; }
  why=$(printf '%s' "$l" | field nhi_from); at=$(printf '%s' "$l" | field srcip)
  { [ "$why" = survived-revocation ] && [ "$at" = sweep ]; } || { no "WZ_SURVIVOR_FAIL expected survived-revocation seen at sweep, got $why at $at"; return 1; }
  [ -z "$early" ] || { no "WZ_SURVIVOR_FAIL it was reported as revoked while it still existed"; return 1; }
  wait_alert "$USR" 100753 60 >/dev/null || { no "WZ_SURVIVOR_FAIL the real revocation (after cleanup) was not reported"; return 1; }
  echo "WZ_SURVIVOR_OK rule=100756 reason=survived-revocation still_usable_after_failed_revocation=yes reported_revoked_only_when_gone=yes"
}

gap_restore(){ psqla -c "ALTER DATABASE appdb RESET log_statement" >/dev/null 2>&1; bao write -f database/reset/labpg >/dev/null 2>&1; }
c_gap(){ # statement logging is switched off for the database; the next issuance must be noticed as unlogged
  local rc=1 left u2 s2
  trap gap_restore EXIT; trap 'gap_restore; exit 1' INT TERM       # never leave the database log switched off
  psqla -c "ALTER DATABASE appdb SET log_statement = 'none'" >/dev/null || { trap - EXIT INT TERM; no "could not change log_statement"; return 1; }
  bao write -f database/reset/labpg >/dev/null 2>&1                 # the engine reconnects and inherits the setting
  if authorize; then wait_alert "$USR" 100757 48 >/dev/null; rc=$?; fi
  gap_restore; trap - EXIT INT TERM
  finish
  left=$(psqla -c "select count(*) from pg_db_role_setting s join pg_database d on d.oid = s.setdatabase where d.datname = 'appdb' and array_to_string(s.setconfig, ',') like '%log_statement%'")
  [ "$left" = 0 ] || { no "WZ_GAP_FAIL RESTORE FAILED: the database still overrides log_statement"; return 1; }
  [ $rc = 0 ] || { no "WZ_GAP_FAIL no alert 100757"; return 1; }
  # the log must see again: a fresh issuance raises the normal alert and no gap
  authorize || { no "WZ_GAP_FAIL authorize-session failed after restore"; return 1; }
  u2=$USR; s2=$SID
  wait_alert "$u2" 100751 48 >/dev/null; rc=$?
  sleep 8
  left=$(alert_line "$u2" 100757)
  cancel "$s2"; revoke_user "$u2"
  { [ $rc = 0 ] && [ -z "$left" ]; } || { no "WZ_GAP_FAIL logging not verified as restored (created=$rc gap_alert=${left:+yes})"; return 1; }
  echo "WZ_GAP_OK rule=100757 logging_restored=verified"
}

c_nosecrets(){ # a live credential's password, and anything that looks like key material, must never reach the SIEM
  local p n s hit
  authorize || { no "authorize-session failed"; return 1; }
  p=$PW
  wait_alert "$USR" 100751 48 >/dev/null || { finish; no "NO_SECRETS_FAIL no alert to inspect"; return 1; }
  finish                                                             # dead before it is used as a search term
  safe "$p" || { no "NO_SECRETS_FAIL unexpected password alphabet"; return 1; }
  n=$(siem "grep -c nhi_src.:.dyncred $ALERTS")                      # positive control: there is something to search
  hit=$(siem "grep -c -F -- $p $ALERTS")
  s=$(siem "grep nhi_src.:.dyncred $ALERTS | grep -c -e SCRAM-SHA -e PASSWORD -e hmac-sha256 -e BEGIN")
  { [ "${n:-0}" -ge 1 ] && [ "${hit:-1}" = 0 ] && [ "${s:-1}" = 0 ]; } \
    || { no "NO_SECRETS_FAIL alerts=${n:-?} password_hits=${hit:-?} key_material_hits=${s:-?}"; return 1; }
  echo "NO_SECRETS_OK dyncred_alerts_searched=yes password_hits=0 key_material_hits=0"
}

case "${1:-}" in
  health)
    code=$(curl -s -o /dev/null -w '%{http_code}' -m 5 "$API/v1/sys/health")
    pg=$(podman inspect -f '{{.State.Health.Status}}' "$PGCTR" 2>/dev/null)
    aud=$(bao audit list 2>/dev/null | grep -c '^dyncred/')
    { [ "$code" = 200 ] && [ "$pg" = healthy ] && [ "$aud" = 1 ]; } && echo "DYNCRED_HEALTH_OK" \
      || echo "DYNCRED_HEALTH_FAIL engine=$code database=$pg audit_devices=$aud" ;;
  ttl)
    j=$(bao read -format=json database/roles/app 2>/dev/null)
    d=$(printf '%s' "$j" | jget data.default_ttl); m=$(printf '%s' "$j" | jget data.max_ttl)
    { [ "${d:-0}" -ge 1 ] && [ "$d" -le 300 ] && [ "${m:-0}" -le 1800 ]; } && echo "ROLE_TTL_OK default=${d}s max=${m}s" \
      || echo "ROLE_TTL_FAIL default=${d:-?} max=${m:-?}" ;;
  wiring)
    blogin || { echo "WIRING_FAIL boundary login"; exit 1; }
    j=$(bc targets read -id "$DTGT")
    printf '%s' "$j" | python3 -c '
import sys, json
i = json.load(sys.stdin)["item"]; lib = sys.argv[1]
ok = lib in (i.get("brokered_credential_source_ids") or []) and i.get("session_max_seconds") == 1800
print("WIRING_OK target brokers the dynamic library, session_max=1800s" if ok else
      "WIRING_FAIL brokered=%s session_max=%s" % (i.get("brokered_credential_source_ids"), i.get("session_max_seconds")))' "$DLIB" ;;
  forwarder)
    a=$(systemctl --user is-active "$FWD_UNIT" 2>/dev/null)
    mp=$(systemctl --user show -p MainPID --value "$FWD_UNIT" 2>/dev/null); k=0
    for pat in 'podman exec .*tail -n [0-9]+ -F /openbao/logs/audit.log' 'podman logs -f --tail 0 iamlab-vault-pg' 'podman exec -i iamlab-vault-pg psql .*--csv'; do
      [ "${mp:-0}" -gt 1 ] && pgrep -P "$mp" -f "$pat" >/dev/null 2>&1 && k=$((k + 1))
    done
    { [ "$a" = active ] && [ "$k" = 3 ]; } && echo "FORWARDER_OK three_witnesses_attached" || echo "FORWARDER_FAIL unit=$a witnesses_attached=$k/3" ;;
  tests)
    out=$(cd "$D" && python3 -m unittest test_dyncred_forward 2>&1 | tail -3)
    n=$(printf '%s' "$out" | grep -oE 'Ran [0-9]+ tests' | grep -oE '[0-9]+')
    printf '%s' "$out" | grep -q '^OK' && [ "${n:-0}" -ge 50 ] && echo "TESTS_OK ran=$n" || echo "TESTS_FAIL $(printf '%s' "$out" | tail -1)" ;;
  restart)
    podman restart "$PGCTR" "$VCTR" >/dev/null 2>&1
    sealed=; for i in $(seq 1 20); do sealed=$(curl -s -m 3 "$API/v1/sys/seal-status" | jget sealed); [ -n "$sealed" ] && break; sleep 1; done
    # a restart leaves the engine sealed: nothing can be issued until the bring-up unseals it
    out=$(bash "$D/up.sh" 2>&1 | tail -1); sleep 8
    code=$(curl -s -o /dev/null -w '%{http_code}' -m 5 "$API/v1/sys/health")
    { [ "$sealed" = True ] && [ "$out" = DYNCRED_UP_DONE ] && [ "$code" = 200 ]; } && echo "RESTART_OK sealed_after_restart=yes unsealed_by_up=yes" \
      || echo "RESTART_FAIL sealed_after_restart=$sealed up=$out health=$code" ;;
  regress)
    b=$(curl -s -o /dev/null -w '%{http_code}' -m 5 "$BOUNDARY_API/health")
    s=$(curl -sk -o /dev/null -w '%{http_code}' -m 5 https://127.0.0.1:18089/health)
    f1=$(systemctl --user is-active iam-boundary-forward 2>/dev/null); f2=$(systemctl --user is-active iam-stepca-forward 2>/dev/null)
    k=$(bash "$BOUNDARY_DIR/bchk.sh" session 2>/dev/null)
    { [ "$b" = 200 ] && [ "$s" = 200 ] && [ "$f1" = active ] && [ "$f2" = active ] && [ "$k" = SESSION_OK ]; } && echo "NO_REGRESSION" \
      || echo "REGRESSION boundary=$b stepca=$s boundary_fwd=$f1 stepca_fwd=$f2 first_target=$k" ;;
  dblog)   # the database log must hold password verifiers only, never a plaintext password of a dynamic role
    v=$(podman logs "$PGCTR" 2>&1 | grep -E 'CREATE ROLE "v-' | grep -c "PASSWORD 'SCRAM-SHA-256\\$")
    p=$(podman logs "$PGCTR" 2>&1 | grep -E 'CREATE ROLE "v-' | grep "PASSWORD '" | grep -vc "PASSWORD 'SCRAM-SHA-256\\$")
    { [ "${v:-0}" -ge 1 ] && [ "${p:-1}" = 0 ]; } && echo "DBLOG_VERIFIERS_ONLY_OK" || echo "DBLOG_FAIL verifiers=${v:-?} plaintext=${p:-?}" ;;
  broker)          c_broker ;;
  lifecycle)       c_lifecycle ;;
  wz-brokered)     twice c_brokered ;;
  wz-renewed)      twice c_renewed ;;
  wz-outofband)    twice c_outofband ;;
  wz-forged)       twice c_forged logged ;;
  wz-forged-blind) twice c_forged blind ;;
  wz-tamper)       twice c_tamper logged ;;
  wz-tamper-blind) twice c_tamper blind ;;
  wz-gap)          c_gap ;;
  wz-survivor)     c_survivor ;;
  no-secrets)      twice c_nosecrets ;;
  *) sed -n 2,14p "$0"; exit 2 ;;
esac
