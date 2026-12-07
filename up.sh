#!/bin/bash
# Idempotent bring-up for the dynamic-credentials build on rootless Podman:
#
#   a protected PostgreSQL          logs every role change (DDL) with who ran it and from where
#   an OpenBao secrets engine       mints a five-minute role on that database per request,
#                                   audits every request to a file (declared in its config)
#   the Boundary wiring             credential store -> library -> target, so an authorized
#                                   session is handed one such role and nothing else
#
# Safe to re-run: creates what is missing, starts what is stopped, initializes once,
# unseals, re-applies the configuration, and hands Boundary a fresh token every time
# (a periodic token lapses if the lab stays powered off for longer than its period).
#
# Needs the Boundary lab from the previous build to be up (BOUNDARY_DIR holds its
# .admin.env and .ids). No root required.
set -uo pipefail
D="$(cd "$(dirname "$0")" && pwd)"
BOUNDARY_DIR="${BOUNDARY_DIR:-$D/../boundary}"
BOUNDARY_API="${BOUNDARY_API:-http://127.0.0.1:18087}"   # Boundary API as published on this host
NET="${NET:-iamlab-boundary-net}"
PG_IMG="${PG_IMG:-docker.io/library/postgres:16-alpine}"
BAO_IMG="${BAO_IMG:-docker.io/openbao/openbao:2.7.2}"
CRED_TTL="${CRED_TTL:-5m}"
CRED_MAX_TTL="${CRED_MAX_TTL:-30m}"
VCTR=iamlab-boundary-vault
PGCTR=iamlab-vault-pg
BCTR=iamlab-boundary
ADDR=http://127.0.0.1:9200                               # Boundary API from inside its own container
say(){ printf '  %s\n' "$*"; }
die(){ printf '  FAILED: %s\n' "$*" >&2; exit 1; }
jget(){ python3 -c '
import sys, json
d = json.load(sys.stdin)
for k in sys.argv[1].split("."):
    d = d[int(k)] if isinstance(d, list) else d[k]
print(d)' "$1" 2>/dev/null; }

umask 077
[ -f "$D/.env" ] || printf 'VAULT_PORT=18090\nVPG_PASS=%s\n' "$(openssl rand -hex 18)" > "$D/.env"
set -a; . "$D/.env"; set +a
PORT="${VAULT_PORT:-18090}"
API="http://127.0.0.1:${PORT}"
setenv(){ # key value -> replace-or-append in .env, never leaving a world-readable copy
  local tmp; tmp=$(mktemp "$D/.env.XXXXXX")
  grep -v "^$1=" "$D/.env" > "$tmp" || true
  printf '%s=%s\n' "$1" "$2" >> "$tmp"; mv "$tmp" "$D/.env"; }

podman network exists "$NET" 2>/dev/null || { podman network create "$NET" >/dev/null && say "network created"; }

# --- the protected database ------------------------------------------------------------
# log_statement=ddl records every CREATE/ALTER/DROP ROLE, GRANT and REVOKE; the prefix adds
# the database user and client address so an alert can say who did it and from where.
# The server is only reachable on the container network: no port is published.
if ! podman container exists "$PGCTR"; then
  POSTGRES_PASSWORD="$VPG_PASS" podman run -d --name "$PGCTR" --network "$NET" \
    -e POSTGRES_USER=vaultadmin -e POSTGRES_PASSWORD -e POSTGRES_DB=appdb \
    -v iamlab-vaultpg-data:/var/lib/postgresql/data \
    --health-cmd 'pg_isready -U vaultadmin -d appdb' --health-interval 5s --health-retries 12 --health-start-period 10s \
    "$PG_IMG" -c log_statement=ddl -c log_connections=off \
    -c "log_line_prefix=%m [%p] user=%u db=%d client=%h " >/dev/null && say "database created"
else
  podman start "$PGCTR" >/dev/null 2>&1 && say "database started"
fi
for i in $(seq 1 40); do [ "$(podman inspect -f '{{.State.Health.Status}}' "$PGCTR" 2>/dev/null)" = healthy ] && break; sleep 2; done
[ "$(podman inspect -f '{{.State.Health.Status}}' "$PGCTR" 2>/dev/null)" = healthy ] || die "database not healthy"
podman exec -i -e PGOPTIONS='-c client_min_messages=warning' "$PGCTR" psql -U vaultadmin -d appdb -v ON_ERROR_STOP=1 -X -q \
  < "$D/sql/bootstrap.sql" >/dev/null || die "database bootstrap"
say "database healthy, bootstrap applied"

# --- the secrets engine ----------------------------------------------------------------
chmod 644 "$D/vault-config/config.hcl"                   # read by an unprivileged user in the container
if ! podman container exists "$VCTR"; then
  # Two named volumes: the engine's storage, and its audit log. The audit log is evidence
  # (and the first of the three witnesses), so it must outlive the container too.
  # A new named volume is owned by root; the server runs as uid 100.
  for v in iamlab-vaultbao-data iamlab-vaultbao-logs; do
    podman volume exists "$v" 2>/dev/null || podman volume create "$v" >/dev/null
    podman run --rm --user 0:0 --entrypoint chown -v "$v:/data" "$BAO_IMG" -R 100:1000 /data || die "volume ownership ($v)"
  done
  # `bao` is started directly: the image's wrapper entrypoint loads the config directory a
  # second time and tries to chown a read-only mount
  podman run -d --name "$VCTR" --network "$NET" -p "127.0.0.1:${PORT}:8200" --entrypoint bao \
    -v "$D/vault-config/config.hcl:/openbao/config/config.hcl:ro,z" \
    -v iamlab-vaultbao-data:/openbao/file -v iamlab-vaultbao-logs:/openbao/logs \
    "$BAO_IMG" server -config=/openbao/config/config.hcl >/dev/null && say "secrets engine created"
else
  podman start "$VCTR" >/dev/null 2>&1 && say "secrets engine started"
fi
seal(){ curl -s -m4 "$API/v1/sys/seal-status" 2>/dev/null; }
for i in $(seq 1 30); do st=$(seal); [ -n "$st" ] && break; sleep 1; done
[ -n "${st:-}" ] || die "secrets engine not answering on $API"
if [ "$(printf '%s' "$st" | jget initialized)" != True ]; then
  init=$(podman exec -e BAO_ADDR=http://127.0.0.1:8200 "$VCTR" bao operator init -key-shares=1 -key-threshold=1 -format=json 2>/dev/null) || die "init"
  setenv VAULT_UNSEAL "$(printf '%s' "$init" | jget unseal_keys_b64.0)"
  setenv VAULT_ROOT "$(printf '%s' "$init" | jget root_token)"
  unset init; set -a; . "$D/.env"; set +a
  say "initialized (one key share; unseal key and root token kept in .env, mode 600)"
fi
[ -n "${VAULT_UNSEAL:-}" ] && [ -n "${VAULT_ROOT:-}" ] || die "already initialized, but .env holds no unseal key / root token"
if [ "$(seal | jget sealed)" = True ]; then
  printf '{"key":"%s"}' "$VAULT_UNSEAL" | curl -s -m10 -X PUT --data @- "$API/v1/sys/unseal" >/dev/null   # key on stdin, not argv
  say "unsealed"
fi
for i in $(seq 1 30); do [ "$(curl -s -o /dev/null -w '%{http_code}' -m3 "$API/v1/sys/health")" = 200 ] && break; sleep 1; done
[ "$(curl -s -o /dev/null -w '%{http_code}' -m3 "$API/v1/sys/health")" = 200 ] || die "secrets engine not active"

export BAO_TOKEN="$VAULT_ROOT"                           # passed to the container by name, never on a command line
bao(){ podman exec -e BAO_ADDR=http://127.0.0.1:8200 -e BAO_TOKEN "$VCTR" bao "$@"; }
baoi(){ podman exec -i -e BAO_ADDR=http://127.0.0.1:8200 -e BAO_TOKEN "$VCTR" bao "$@"; }

# Detection depends on the audit device; refuse to continue without it rather than run blind.
bao audit list 2>/dev/null | grep -q '^dyncred/' || die "audit device 'dyncred/' is not active (declare it in vault-config/config.hcl)"
bao secrets list 2>/dev/null | grep -q '^database/' || bao secrets enable database >/dev/null || die "enable database engine"
# Show the issued username in audit responses (it is not a secret); the password stays HMAC'd.
bao secrets tune -audit-non-hmac-response-keys=username database/ >/dev/null || die "tune database mount"
# password_authentication=scram-sha-256: the engine hashes the password itself, so the
# database (and its DDL log) only ever sees a SCRAM verifier, never the plaintext.
# username_template: keep enough of the requesting token's display name to attribute it.
printf '%s' "$VPG_PASS" | baoi write database/config/labpg plugin_name=postgresql-database-plugin allowed_roles=app \
  connection_url="postgresql://{{username}}:{{password}}@${PGCTR}:5432/appdb?sslmode=disable" \
  username=vaultadmin password=- password_authentication=scram-sha-256 \
  username_template='{{ printf "v-%s-%s-%s-%s" (.DisplayName | truncate 16) (.RoleName | truncate 8) (random 20) (unix_time) | truncate 63 }}' \
  >/dev/null || die "database connection config"
for f in sql/role.sql sql/revoke.sql policies/boundary-controller.hcl policies/boundary-dyncred.hcl; do
  podman exec -i "$VCTR" sh -c "cat > /tmp/$(basename "$f")" < "$D/$f" || die "copy $f"
done
bao write database/roles/app db_name=labpg creation_statements=@/tmp/role.sql revocation_statements=@/tmp/revoke.sql \
  default_ttl="$CRED_TTL" max_ttl="$CRED_MAX_TTL" >/dev/null || die "database role"
bao policy write boundary-controller /tmp/boundary-controller.hcl >/dev/null || die "policy boundary-controller"
bao policy write boundary-dyncred /tmp/boundary-dyncred.hcl >/dev/null || die "policy boundary-dyncred"
say "secrets engine active: audit device on, role 'app' ttl=$CRED_TTL max=$CRED_MAX_TTL"

# --- Boundary: credential store -> library -> target -----------------------------------
[ "$(curl -s -o /dev/null -w '%{http_code}' -m5 "$BOUNDARY_API/health")" = 200 ] || die "Boundary is not up at $BOUNDARY_API (bring it up first)"
[ -f "$BOUNDARY_DIR/.admin.env" ] && [ -f "$BOUNDARY_DIR/.ids" ] || die "Boundary .admin.env/.ids not found in $BOUNDARY_DIR"
set -a; . "$BOUNDARY_DIR/.admin.env"; set +a
PROJ=$(grep '^PROJ=' "$BOUNDARY_DIR/.ids" | cut -d= -f2)
export BPW="$BADMIN_PASS"
BT=$(podman exec -e BPW "$BCTR" boundary authenticate password -auth-method-id "$BADMIN_AMID" -login-name "$BADMIN_LOGIN" \
     -password env://BPW -addr "$ADDR" -keyring-type=none -format json 2>/dev/null | jget item.attributes.token)
unset BPW; [ -n "${BT:-}" ] || die "Boundary admin authentication"
export BT
bc(){ podman exec -e BT "$BCTR" boundary "$@" -addr "$ADDR" -token env://BT -format json 2>/dev/null; }
byname(){ # <resource> <name> <list args...> -> id of the item with that name, or nothing
  local res=$1 name=$2; shift 2
  bc "$res" list "$@" | python3 -c '
import sys, json
print(next((i["id"] for i in (json.load(sys.stdin).get("items") or []) if i.get("name") == sys.argv[1]), ""))' "$name" 2>/dev/null; }

# Boundary's own token: periodic (it renews it for as long as it runs), orphan (not tied to
# the root token), and named so the audit log attributes its requests.
VT=$(bao token create -policy=boundary-controller -policy=boundary-dyncred -period=20m -renewable=true -orphan \
     -display-name=boundary -field=token 2>/dev/null); [ -n "${VT:-}" ] || die "token for Boundary"
export VT
CS=$(byname credential-stores dyncred-vault -scope-id "$PROJ")
if [ -z "$CS" ]; then
  # the CLI takes the token as a flag value only, so it is expanded inside the container
  CS=$(podman exec -e BT -e VT "$BCTR" sh -c 'boundary credential-stores create vault -scope-id "$1" -vault-address "$2" \
        -vault-token "$VT" -name dyncred-vault -addr "$3" -token env://BT -format json' _ "$PROJ" "http://${VCTR}:8200" "$ADDR" 2>/dev/null | jget item.id)
  [ -n "$CS" ] || die "credential store"
  say "credential store created"
else
  podman exec -e BT -e VT "$BCTR" sh -c 'boundary credential-stores update vault -id "$1" -vault-token "$VT" \
        -addr "$2" -token env://BT -format json' _ "$CS" "$ADDR" >/dev/null 2>&1 || die "broker token rotation"
  say "credential store present: broker token rotated"
fi
unset VT
LIB=$(byname credential-libraries dyn-db -credential-store-id "$CS")
[ -n "$LIB" ] || LIB=$(bc credential-libraries create vault-generic -credential-store-id "$CS" -vault-path database/creds/app -name dyn-db | jget item.id)
HC=$(byname host-catalogs dyncred-hosts -scope-id "$PROJ")
[ -n "$HC" ] || HC=$(bc host-catalogs create static -scope-id "$PROJ" -name dyncred-hosts | jget item.id)
H=$(byname hosts vault-pg -host-catalog-id "$HC")
[ -n "$H" ] || H=$(bc hosts create static -host-catalog-id "$HC" -name vault-pg -address "$PGCTR" | jget item.id)
HS=$(byname host-sets vault-pg-set -host-catalog-id "$HC")
[ -n "$HS" ] || HS=$(bc host-sets create static -host-catalog-id "$HC" -name vault-pg-set | jget item.id)
TGT=$(byname targets dyncred-db -scope-id "$PROJ")
[ -n "$TGT" ] || TGT=$(bc targets create tcp -scope-id "$PROJ" -name dyncred-db -default-port 5432 | jget item.id)
[ -n "$LIB" ] && [ -n "$HC" ] && [ -n "$H" ] && [ -n "$HS" ] && [ -n "$TGT" ] || die "Boundary resources (lib=$LIB hc=$HC host=$H set=$HS target=$TGT)"
bc host-sets set-hosts -id "$HS" -host "$H" >/dev/null || die "host set membership"
bc targets set-host-sources -id "$TGT" -host-source "$HS" >/dev/null || die "target host source"
bc targets set-credential-sources -id "$TGT" -brokered-credential-source "$LIB" >/dev/null || die "target credential source"
# a session may not outlive the longest life its credential can have
bc targets update tcp -id "$TGT" -session-max-seconds 1800 >/dev/null || die "target session limit"
printf 'DCS=%s\nDLIB=%s\nDHC=%s\nDTGT=%s\n' "$CS" "$LIB" "$HC" "$TGT" > "$D/.ids"
say "Boundary target dyncred-db brokers library dyn-db ($TGT)"
echo "DYNCRED_UP_DONE"
