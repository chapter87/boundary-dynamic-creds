# boundary-dynamic-creds

[HashiCorp Boundary](https://developer.hashicorp.com/boundary) hands each session a
PostgreSQL credential that [OpenBao](https://openbao.org/) mints for that session alone:
unique, read-only, five minutes long, gone when the session ends. Nobody holds a database
password, because there isn't one to hold.

That part is an afternoon. The rest of this repository is the question that comes after it:
**how would I know if somebody went around it?** The answer here is a small forwarder that
watches the arrangement from three independent places and tells Wazuh when they disagree,
plus a check script that proves every alert by actually doing the thing it is meant to catch.

It is the follow-up to [boundary-ztna-lab](https://github.com/chapter87/boundary-ztna-lab)
(the broker) and sits next to [stepca-workload-pki](https://github.com/chapter87/stepca-workload-pki)
(short-lived certificates). Single node, rootless Podman, one idempotent bring-up script,
24 acceptance gates.

## Shape

```
 user ── authorize-session ──▶ Boundary (broker)
                                  │  read database/creds/app
                                  ▼
                               OpenBao (engine) ─────────────▶ A  audit log: who asked, from which address
                                  │  CREATE ROLE … VALID UNTIL +5m
                                  ▼
                               PostgreSQL (protected) ───────▶ B  DDL log: what was run, by whom
                                                      ───────▶ C  role catalogue: what exists right now

 A + B + C ──▶ dyncred_forward.py ── syslog/UDP, key=value, no SQL text ──▶ Wazuh rules 100751 … 100757
```

## Why three witnesses

Each one is easy to fool on its own.

- **A, the engine's audit log**, knows who asked for a credential and from which address. It
  knows nothing about what is in the database.
- **B, the database's DDL log**, knows which statements were sent and by whom. But it is
  history written by the thing being watched. A superuser can run
  `SET log_statement = 'none'` and their session disappears from it. And a statement is
  logged *before* it runs, so the log will happily show a `DROP ROLE` that then failed.
- **C, the role catalogue**, is state rather than history. It has no memory and no
  attribution, but no logging setting can hide a role from it.

The correlator makes them check each other, with three rules that turned out to matter:

1. **A role is brokered only if the audit log says so.** The broker's token, from the
   broker's address. A role that is merely *named* like a dynamic credential proves nothing.
2. **The DDL log is believed for speed and for attribution**, never for the final word.
3. **Only the catalogue can close a case.** "Revoked" is reported once the role is gone
   from the database, not when somebody was seen asking for it to be dropped.

## What it reports

| event | rule | level | meaning | proven by |
|-------|------|-------|---------|-----------|
| `dyncred-created` | 100751 | 3 | the broker's token minted a credential from the broker's address | `chk.sh wz-brokered` |
| `dyncred-renewed` | 100752 | 3 | the lease was renewed; the session is still alive | `chk.sh wz-renewed` |
| `dyncred-revoked` | 100753 | 3 | the role is gone from the catalogue | `chk.sh lifecycle` |
| `dyncred-outofband` | 100754 | 10 | the engine minted a credential for somebody who is not the broker, including a token with the broker's own display name used from another address | `chk.sh wz-outofband` |
| `role-unbrokered` | 100755 | 12 | a login role exists that the engine never issued, even if it is named exactly like one | `chk.sh wz-forged`, `wz-forged-blind` |
| `dyncred-tampered` | 100756 | 12 | a brokered credential was given more privilege or lifetime, was renamed, outlived the maximum TTL, or is still there after its revocation ran | `chk.sh wz-tamper`, `wz-tamper-blind`, `wz-survivor` |
| `witness-gap` | 100757 | 10 | the engine issued a credential the database log never showed: statement logging has been switched off | `chk.sh wz-gap` |

The `-blind` checks repeat the anomaly with `SET log_statement = 'none'` in the same
session, so witness B sees nothing. They pass only because witness C does.

Only event names, role names, addresses and token display names leave the box. SQL text is
never forwarded (it carries password verifiers), and since role names are attacker-chosen
input, every field is reduced to a safe character set first.

## One full run, as the SIEM stored it

`alerts.json` on the Wazuh manager during one complete pass of `chk.sh` (UTC; role names cut
down to their random part; addresses removed):

```
time      rule    level  event              role       seen by, or why
19:54:57  100751    3    dyncred-created    jncwVd1e…  the broker's token
20:00:03  100753    3    dyncred-revoked    jncwVd1e…  session cancelled at 19:55, lease ran out
20:00:07  100754   10    dyncred-outofband  eGBbp0ym…  broker's token name, wrong address
20:00:19  100755   12    role-unbrokered    N5r0Xda7…  vaultadmin@[local], in the log
20:00:33  100755   12    role-unbrokered    xaXNCum8…  sweep (logging silenced)
20:00:37  100756   12    dyncred-tampered   zjfRoEQj…  lifetime-extended, in the log
20:00:43  100756   12    dyncred-tampered   IqsU9WWK…  createrole, sweep (logging silenced)
20:00:52  100757   10    witness-gap        fRuC5PdU…  issued, never logged
20:01:13  100756   12    dyncred-tampered   Eo4YjIUd…  survived-revocation, sweep
20:01:23  100753    3    dyncred-revoked    Eo4YjIUd…  after the check cleared the obstacle
```

The stored alert for the second-to-last line, minus the fields that identify the lab's hosts:

```json
{
  "timestamp": "2026-12-07T20:01:13.625+0000",
  "rule": {
    "id": "100756",
    "level": 12,
    "description": "Dynamic DB credential v-token-boundary-app-Eo4YjIUdeLEGdphItS6p-1796673665 TAMPERED with: survived-revocation (seen at sweep) - short-lived credential being made privileged or permanent",
    "mitre": { "id": ["T1098"], "technique": ["Account Manipulation"] }
  },
  "data": {
    "nhi_event": "dyncred-tampered",
    "nhi_path": "v-token-boundary-app-Eo4YjIUdeLEGdphItS6p-1796673665",
    "srcip": "sweep",
    "nhi_from": "survived-revocation"
  }
}
```

## The one I didn't plan for: a revocation that fails

The first version reported `dyncred-revoked` when it saw the engine's `DROP ROLE` in the
database log. That looked obviously right, and it passed every test I had written.

Then I gave a live credential one privilege from outside the role template:

```sql
SET log_statement = 'none';
GRANT USAGE ON SCHEMA public TO "v-token-boundary-app-…";
```

Nothing sees that. The session is silenced, and an object-level grant does not show up in
`pg_roles`. But the role now has a dependency the engine's revocation statements do not know
about, so when the session ended this is what the database logged:

```
LOG:  statement: DROP ROLE IF EXISTS "v-token-boundary-app-1NGruWV0h8JvrMCZ2Fzi-1796673078"
ERROR:  role "v-token-boundary-app-1NGruWV0h8JvrMCZ2Fzi-1796673078" cannot be dropped because some objects depend on it
DETAIL:  privileges for schema public
```

The revocation runs in one transaction, so the failed `DROP` rolled back the `REVOKE`s in
front of it as well. The role kept every privilege, and its password kept working until its
validity ran out. A detector that trusts the log reports "revoked" at exactly the moment
the credential stopped being revocable.

So the forwarder no longer believes a `DROP` until a sweep confirms the role is gone. What
it sent for that run:

```
19:51:18  event=dyncred-created   path=v-token-boundary-app-1NGruWV0h8JvrMCZ2Fzi-1796673078  from=token-boundary
19:51:33  event=dyncred-tampered  path=v-token-boundary-app-1NGruWV0h8JvrMCZ2Fzi-1796673078  remote=sweep  from=survived-revocation
19:51:43  event=dyncred-revoked   path=v-token-boundary-app-1NGruWV0h8JvrMCZ2Fzi-1796673078  from=token-boundary
```

The third line only appears after the check removes the obstacle and lets the engine finish
the job. `chk.sh wz-survivor` reproduces the whole thing, confirms the "revoked" credential
still logs in, and fails if the word *revoked* reaches the SIEM while the role exists.

## Run it

Prerequisites: `podman` (rootless is fine), `curl`, `python3`, `openssl`; the Boundary lab
from [boundary-ztna-lab](https://github.com/chapter87/boundary-ztna-lab) running, with
`BOUNDARY_DIR` pointing at its directory; a Wazuh manager with `wazuh/dyncred_decoder.xml`
and `wazuh/dyncred_rules.xml` installed (the rules file as `etc/rules/zz_dyncred_rules.xml`,
so it loads after the base rule).

```bash
./up.sh                                   # prints DYNCRED_UP_DONE; creates .env; safe to re-run
$EDITOR .env                              # add the SIEM lines from .env.example
systemd-run --user --unit=iam-dyncred-forward -p Restart=on-failure \
    python3 "$PWD/dyncred_forward.py"

python3 -m unittest test_dyncred_forward  # 53 offline tests: no containers, no network
./chk.sh broker                           # the security property itself
./chk.sh wz-forged-blind                  # one of the positive controls
```

What `./chk.sh broker` printed here:

```
BROKER_OK read=ok wrong_password=rejected write=denied validity=304s unique_per_session=yes after_revoke=rejected
```

and `./chk.sh lifecycle`, which holds a connection open with a brokered credential, ends
the session, and waits:

```
LIFECYCLE_OK credential_gone_after=298s validity_left=1s open_connection=cut siem=100753
```

`chk.sh` with no argument lists every sub-command. Each prints one decisive token and
cleans up after itself (sessions cancelled, leases revoked, test roles dropped, logging
restored). The anomaly checks raise real level-10 and level-12 alerts every time they run;
that is the point of them, but warn whoever watches your SIEM.

## Things that cost me time

- **OpenBao 2.7 refuses to enable an audit device over the API.** It has to be declared in
  the server config, with two labels and an `options` block:
  `audit "file" "dyncred" { options { file_path = "…" } }`. `up.sh` refuses to continue if
  the device is missing, because without it there is no witness A.
- **`storage "file"` is gone**; use `raft`, and start `bao` directly rather than through the
  image's entrypoint wrapper, which loads the config directory a second time.
- **`bao operator unseal -` does not read standard input.** The unseal key goes to the HTTP
  API on stdin instead, so it never appears on a command line.
- **Boundary's CLI takes the Vault token as a flag value only** (`env://` is sent
  literally), so it is expanded inside the container.
- **`password_authentication=scram-sha-256` on the database config** makes the engine hash
  the password itself. Without it the plaintext password of every credential lands in the
  database's statement log.
- **The default username template throws away who asked.** The one in `up.sh` keeps sixteen
  characters of the token's display name, and the mount is tuned so the issued username is
  readable in the audit log while the password stays HMAC'd.
- **`psql` to loopback inside the Postgres container is trust-authenticated.** My first
  wrong-password test "logged in". Password checks have to come from another container.
- **Boundary revokes on its own schedule.** After a session was cancelled the role went
  away either at the broker's next clean-up run (about three minutes) or when the lease ran
  out, whichever came first. The honest claim is "within one lease period", so that is what
  the gate measures.
- **The audit log is read by polling a file, so it trails the database log by up to a
  second.** A positive control that tampered with a credential 150 ms after it was issued
  was silently dropped, because the role was "not ours yet". Statements about a role that is
  still waiting for the audit witness are now kept and judged when it arrives.

## What it does not do

- The engine has one key share, and its unseal key and root token sit in a mode-600 `.env`
  file so the lab can restart unattended. That is a lab trade. Anything real wants
  auto-unseal or split shares, and no root token kept at all.
- The engine talks to the database with `sslmode=disable` on a private container network.
- The broker's token is visible in the Boundary container's process table for the length of
  one CLI call.
- The sweep connects as the database superuser over the local socket. `pg_roles` is
  readable by any role, so a real deployment would give it a login with nothing else.
- An object-level grant made in a silenced session is not seen when it happens. It surfaces
  only if it makes the revocation fail, as above. Grants on tables in the application schema
  are removed by the revocation statements and never surface.
- `witness-gap` fires on the next issuance after logging is switched off, not at the moment
  it is switched off.
- Anything running inside the broker's container with the broker's token *is* the broker,
  as far as this can tell.
- The DDL log is plain text, and a role or database name can be chosen so that a line reads
  as something else. Whatever the log is tricked into saying, it cannot vouch for an
  issuance (only the audit log can) and cannot close a case (only the catalogue can).
- A dynamic role renamed in a silenced session is reported as a revocation plus an
  unbrokered role under the new name, which is accurate but not obvious.
- The forwarder is one process holding its state in memory. If it stops, nothing is
  reported; when it starts it relearns live credentials from the tail of the audit log.
  Nothing rotates that log.

## Layout

```
up.sh                     idempotent bring-up: database, engine (init, unseal, config), Boundary wiring
chk.sh                    gate helper: one sub-command per outcome, each a positive or negative control
dyncred_forward.py        the correlator (pure, no I/O) and the thin shell that feeds it
test_dyncred_forward.py   53 offline tests for the correlator
sql/
  bootstrap.sql           the protected schema
  role.sql                what a dynamic role is created with; its GRANTs are the detector's allow-list
  revoke.sql              how a dynamic role is removed
policies/                 the two engine policies the broker's token carries
vault-config/config.hcl   engine config, including the declarative audit device
wazuh/
  dyncred_decoder.xml     the key=value decoder and base rule (skip if you already have them)
  dyncred_rules.xml       rules 100750 … 100757
GATES.md                  the 24 acceptance gates
.env.example              template (the real .env is created by up.sh and never committed)
```

## License

MIT, see [LICENSE](./LICENSE).
