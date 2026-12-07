#!/usr/bin/env python3
"""Detect misuse of dynamic database credentials by making three witnesses agree.

An access broker (HashiCorp Boundary) asks a secrets engine (OpenBao) for a database
credential that lives for a few minutes, hands it to one session, and revokes it when the
session ends. This forwarder watches that arrangement from three independent places and
ships a small key=value syslog line to a SIEM whenever they agree or disagree:

  witness A  the secrets engine's audit log   who asked for a credential, from where
  witness B  the database's DDL log           which roles were created, altered, dropped
  witness C  the database's role catalogue    what actually exists right now (a sweep)

Events (field `event=`):

  dyncred-created    the broker identity minted a credential from the broker's address
  dyncred-renewed    its lease was renewed while the session was still alive
  dyncred-revoked    the role is gone from the catalogue (session ended, or the lease ran
                     out). Reported only once the catalogue agrees: a DROP in the log is
                     written before the statement runs, and a DROP can fail
  dyncred-outofband  the secrets engine minted a credential for somebody who is not the
                     broker - or for the broker's token used from another address
  role-unbrokered    a login role exists that the secrets engine never issued, even if it
                     is named exactly like a dynamic one (a standing / backdoor credential)
  dyncred-tampered   a dynamic credential was given more privilege or more lifetime than
                     the engine grants, was renamed, outlived the maximum TTL, or is still
                     there after the log showed it being dropped
  witness-gap        the engine issued a credential the database log never showed
                     (the database's statement logging has been turned off)
  role-dropped       an unbrokered role that was reported earlier is gone from the catalogue

A log can be blinded by whoever controls the thing that writes it (a database superuser
can switch statement logging off for their own session), which is why witness C exists:
the sweep reads state, not history, and reports what the log did not.

Only event names, role names, addresses and token display names leave the box. The SQL
text is never forwarded: it carries password verifiers. Role names are attacker-controlled
input, so every field is reduced to a safe character set before it is sent.

Env (all optional; a sibling .env file is read for anything not already set):
  WAZUH_HOST      (127.0.0.1)              SIEM syslog destination
  WAZUH_PORT      (514)
  SYSLOG_HOST     (iam-lab)                hostname placed in the syslog line
  VAULT_CTR       (iamlab-boundary-vault)  container running the secrets engine
  AUDIT_FILE      (/openbao/logs/audit.log)
  CRED_PATH_RE    (^database/creds/)       audit request paths that mint credentials
  PG_CTR          (iamlab-vault-pg)        container running the protected database
  PG_ADMIN        (vaultadmin)             role used for the read-only sweep
  PG_DB           (appdb)
  BASELINE_ROLES  (vaultadmin)             login roles that are allowed to stand
  BROKER_DISPLAY  (token-boundary)         display name of the broker's token
  BROKER_CTR      (iamlab-boundary)        container whose addresses count as "the broker"
  BROKER_ADDRS    ()                       static address list instead of BROKER_CTR
  ROLE_SQL        (sql/role.sql)           the role template; its GRANTs are the allow-list
  EXPECTED_GRANTS ()                       explicit regex instead of deriving it from ROLE_SQL
  GRACE           (5)     seconds to wait for the other witness before deciding
  SWEEP_SEC       (10)    seconds between catalogue sweeps
  MAX_TTL_MIN     (30)    the role's max_ttl; nothing dynamic may live longer
  REPLAY_LINES    (5000)  audit lines re-read at start to relearn live credentials
"""
import calendar
import csv
import io
import json
import os
import queue
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
from collections import OrderedDict, namedtuple

Event = namedtuple("Event", "event path remote who")
RoleState = namedtuple("RoleState",
                       "name superuser createrole createdb replication bypassrls valid_until members")
PgLine = namedtuple("PgLine", "ts user client sql")

PAD = 120          # seconds of slack on lifetime comparisons (clock skew, renewal padding)
INF = float("inf")

_IDENT = r'(?:"((?:[^"]|"")+)"|([A-Za-z_][A-Za-z0-9_$]*))'
_PG = re.compile(
    r"^(?P<ts>\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)(?P<frac>\.\d+)? (?P<tz>\S+) \[\d+\] "
    r"(?:user=(?P<user>.*?) db=.*? client=(?P<client>\S*) )?"
    r"LOG:\s+(?:statement|execute [^:]+):\s+(?P<sql>.*)$")
_CREATE = re.compile(r"^\s*CREATE\s+(?:ROLE|USER)\s+" + _IDENT, re.I)
_ALTER = re.compile(r"^\s*ALTER\s+(?:ROLE|USER)\s+" + _IDENT + r"\s*(?P<rest>.*?);?\s*$", re.I)
_DROP = re.compile(r"^\s*DROP\s+(?:ROLE|USER)\s+(?:IF\s+EXISTS\s+)?(?P<list>.+?);?\s*$", re.I)
_GRANT = re.compile(r"^\s*GRANT\s+.+?\s+TO\s+(?P<grantees>.+?);?\s*$", re.I)
_RENEWAL = re.compile(r"^(?:WITH\s+)?VALID\s+UNTIL\s+'([^']*)'$", re.I)
_UNTIL = re.compile(r"VALID\s+UNTIL\s+'([^']*)'", re.I)
_LITERAL = re.compile(r"'(?:[^']|'')*'")
_STAMP = re.compile(r"^(\d{4}-\d\d-\d\d)[ T](\d\d:\d\d:\d\d)(\.\d+)?\s*(Z|[+-]\d\d(?::?\d\d)?)?$")
_ATTRS = ("SUPERUSER", "CREATEROLE", "CREATEDB", "REPLICATION", "BYPASSRLS")
DEFAULT_EXPECTED_GRANTS = r"^\s*GRANT\s+CONNECT\s+ON\s+DATABASE\s+\S+\s+TO\s+"


def _idents(text):
    return [(a.replace('""', '"') if a else b) for a, b in re.findall(_IDENT, text)]


def parse_stamp(text):
    """'2027-01-15 08:05:05+0000' / RFC 3339 with nanoseconds -> epoch seconds, else None."""
    m = _STAMP.match(text.strip())
    if not m:
        return None
    try:
        base = calendar.timegm(time.strptime(m.group(1) + " " + m.group(2), "%Y-%m-%d %H:%M:%S"))
    except ValueError:
        return None
    frac = float(m.group(3)) if m.group(3) else 0.0
    off = 0
    z = m.group(4)
    if z and z != "Z":
        digits = z[1:].replace(":", "")
        off = int(digits[:2]) * 3600 + (int(digits[2:4]) * 60 if len(digits) >= 4 else 0)
        if z[0] == "-":
            off = -off
    return base + frac - off


def parse_pg_line(line):
    """One PostgreSQL log line -> PgLine, or None when it is not a logged statement.

    Continuation lines of a multi-line statement start with a tab, so text an attacker
    places after a newline inside a statement can never be mistaken for a line of its own.
    """
    m = _PG.match(line)
    if not m:
        return None
    ts = None
    if m.group("tz") in ("UTC", "GMT"):
        ts = parse_stamp(m.group("ts") + (m.group("frac") or "") + "Z")
    return PgLine(ts, m.group("user") or "", m.group("client") or "", m.group("sql"))


def parse_audit(line, path_re=re.compile(r"^database/creds/")):
    """One audit line -> the successful credential issuance it records, or None."""
    try:
        d = json.loads(line)
    except (ValueError, TypeError):
        return None
    if not isinstance(d, dict) or d.get("type") != "response" or d.get("error"):
        return None
    req = d.get("request") or {}
    path = req.get("path") or ""
    if not path_re.search(path):
        return None
    username = ((d.get("response") or {}).get("data") or {}).get("username")
    if not isinstance(username, str) or not username:
        return None
    auth = d.get("auth") or {}
    return {"ts": parse_stamp(d.get("time") or ""), "rid": req.get("id") or "",
            "username": username, "display": auth.get("display_name") or "-",
            "remote": req.get("remote_address") or "-", "path": path}


def grants_regex_from_template(sql_text):
    """Turn the GRANT statements of a role template into one regex.

    Whatever the template grants is expected at creation; any other grant to a dynamic
    credential is tampering. Deriving the allow-list from the template itself means the
    detector cannot drift away from what the secrets engine is actually configured to do.
    """
    alts = []
    for stmt in sql_text.split(";"):
        stmt = " ".join(stmt.split())
        if not re.match(r"(?i)^GRANT\b", stmt) or "{{name}}" not in stmt:
            continue
        pat = r"\s+".join(re.escape(tok) for tok in stmt.split(" "))
        pat = pat.replace(re.escape('"{{name}}"'), '"[^"]+"').replace(re.escape("{{name}}"), r"\S+")
        alts.append(pat)
    return r"^\s*(?:" + "|".join(alts) + r")\s*;?\s*$" if alts else None


class _Issue:
    __slots__ = ("ts", "display", "remote", "brokered", "learned")

    def __init__(self, ts, display, remote, brokered, learned):
        self.ts, self.display, self.remote, self.brokered, self.learned = ts, display, remote, brokered, learned


class Correlator:
    """Pure decision logic: feed it lines and sweeps, get events back. No I/O, no clock."""

    def __init__(self, is_broker, grace=5, max_ttl=1800, baseline=("vaultadmin",),
                 path_re=r"^database/creds/", expected_grants=DEFAULT_EXPECTED_GRANTS,
                 live_since=None):
        self.is_broker = is_broker
        self.grace = grace
        self.max_ttl = max_ttl
        self.baseline = set(baseline)
        self.path_re = re.compile(path_re)
        self.expected_grants = re.compile(expected_grants, re.I)
        self.live_since = live_since
        self.issued = {}                # role -> _Issue   (what the secrets engine says exists)
        self.create_seen = {}           # role -> time the database log showed its creation
        self.gap_pending = {}           # role -> deadline for the database log to show it
        self.pending = OrderedDict()    # role -> (deadline, db user, client) awaiting the audit witness
        self.deferred = {}              # role -> statements seen while it was still awaiting that witness
        self.first_seen = {}            # role -> first time the sweep saw it without an issuance
        self.alerted = set()            # roles already reported as unbrokered
        self.tampered = set()           # (role, reason) already reported
        self.dropping = {}              # role -> (time, client, actor) of a logged DROP the catalogue has not confirmed
        self.ddl_since = None           # when the DDL-log reader last (re)attached
        self._rids = OrderedDict()      # audit request ids already processed (replay protection)

    # ---- witness A: the secrets engine's audit log -------------------------------------
    def on_audit(self, line, now, learn=None):
        a = parse_audit(line, self.path_re)
        if not a:
            return []
        if a["rid"]:
            if a["rid"] in self._rids:
                return []
            self._rids[a["rid"]] = 1
            while len(self._rids) > 20000:
                self._rids.popitem(last=False)
        ts = a["ts"] if a["ts"] is not None else now
        if learn is None:
            learn = self.live_since is not None and ts < self.live_since
        if learn and now - ts > self.max_ttl + PAD:
            return []                   # too old to be alive: if it still exists the sweep reports it
        name = a["username"]
        brokered = bool(self.is_broker(a["display"], a["remote"]))
        self.issued[name] = _Issue(ts, a["display"], a["remote"], brokered, learn)
        self.first_seen.pop(name, None)
        self.pending.pop(name, None)
        self.alerted.discard(name)       # a witness that was merely slow withdraws the accusation
        kept = self.deferred.pop(name, [])
        if learn:
            return []
        if name not in self.create_seen:
            self.gap_pending[name] = now + self.grace
        out = [Event("dyncred-created" if brokered else "dyncred-outofband", name, a["remote"], a["display"])]
        for stmt in kept:                # judge what was said about the role before we knew it was ours
            out += self._statement(stmt, now)
        return out

    # ---- witness B: the database's DDL log ---------------------------------------------
    def on_pg(self, line, now):
        p = parse_pg_line(line)
        return self._statement(p, now) if p else []

    def _keep(self, name, p):
        """The audit witness trails the database log (it is read by polling a file), so a
        statement can name a role we have seen created but not yet seen issued. Keep it."""
        if name in self.pending:
            kept = self.deferred.setdefault(name, [])
            if len(kept) < 64 and p not in kept:
                kept.append(p)

    def _statement(self, p, now):
        sql = p.sql
        client = p.client or "-"
        actor = f"{p.user or '-'}@{client}"
        m = _CREATE.match(sql)
        if m:
            name = m.group(1).replace('""', '"') if m.group(1) is not None else m.group(2)
            self.create_seen[name] = now
            self.gap_pending.pop(name, None)
            if name not in self.issued and name not in self.baseline and name not in self.alerted:
                self.pending.setdefault(name, (now + self.grace, p.user or "-", client))
            return []
        m = _ALTER.match(sql)
        if m:
            name = m.group(1).replace('""', '"') if m.group(1) is not None else m.group(2)
            iss = self.issued.get(name)
            if iss is None:
                self._keep(name, p)
                return []
            return self._altered(name, iss, m.group("rest"), client)
        m = _DROP.match(sql)
        if m:
            # The line is written before the statement runs, and a DROP can fail. So it
            # closes nothing: it is remembered, and the catalogue sweep decides.
            for name in _idents(m.group("list")):
                if name in self.issued or name in self.alerted:
                    self.dropping[name] = (now, client, actor)
                else:
                    self._keep(name, p)
            return []
        m = _GRANT.match(sql)
        if m and not self.expected_grants.search(sql):
            out = []
            for name in _idents(m.group("grantees")):
                if name in self.issued:
                    out += self._tamper(name, "grant", client)
                else:
                    self._keep(name, p)
            return out
        return []

    def _altered(self, name, iss, rest, client):
        rest = rest.strip()
        m = _RENEWAL.match(rest)
        if m:
            until = INF if m.group(1).strip().lower() == "infinity" else parse_stamp(m.group(1))
            if until is not None and until <= iss.ts + self.max_ttl + PAD:
                return [Event("dyncred-renewed", name, "-", iss.display)]
            return self._tamper(name, "lifetime-extended", client)
        bare = _LITERAL.sub("''", rest).upper()
        words = set(re.findall(r"[A-Z_]+", bare))
        if re.match(r"^(?:IN\s+DATABASE\s+\S+\s+)?(?:SET|RESET)\b", bare):
            reason = "role-setting"
        elif "RENAME" in words:
            reason = "rename"
        else:
            reason = next((a.lower() for a in _ATTRS if a in words), None)
            if reason is None and "PASSWORD" in words:
                reason = "password-change"
            if reason is None:
                u = _UNTIL.search(rest)
                if u:
                    until = INF if u.group(1).strip().lower() == "infinity" else parse_stamp(u.group(1))
                    if until is None or until > iss.ts + self.max_ttl + PAD:
                        reason = "lifetime-extended"
            if reason is None:
                reason = "altered"
        return self._tamper(name, reason, client)

    def _tamper(self, name, reason, where):
        if (name, reason) in self.tampered:
            return []
        self.tampered.add((name, reason))
        return [Event("dyncred-tampered", name, where, reason)]

    def _forget(self, name):
        self.tampered = {t for t in self.tampered if t[0] != name}
        self.dropping.pop(name, None)
        self.gap_pending.pop(name, None)
        self.create_seen.pop(name, None)
        self.first_seen.pop(name, None)

    # ---- witness C: the database's role catalogue --------------------------------------
    def on_sweep(self, rows, snap_ts, now):
        out = []
        present = {r.name: r for r in rows}
        for name, iss in list(self.issued.items()):
            r = present.get(name)
            drop = self.dropping.get(name)
            if r is None:
                if snap_ts > iss.ts + 2:            # a snapshot older than the mint proves nothing
                    del self.issued[name]
                    self._forget(name)
                    if drop is not None:            # the log showed the DROP and the catalogue agrees
                        out.append(Event("dyncred-revoked", name, "-", iss.display))
                    elif not iss.learned:           # gone without a logged DROP
                        out.append(Event("dyncred-revoked", name, "-", "sweep"))
                continue
            iss.learned = False                      # seen alive: its end is now worth reporting
            reasons = [a.lower() for a, on in zip(_ATTRS, (r.superuser, r.createrole, r.createdb,
                                                           r.replication, r.bypassrls)) if on]
            if r.valid_until is None or r.valid_until > iss.ts + self.max_ttl + PAD:
                reasons.append("lifetime-extended")
            if r.members:
                reasons.append("role-membership")
            if now > iss.ts + self.max_ttl + PAD:
                reasons.append("outlived-max-ttl")
            if drop is not None and snap_ts > drop[0] + self.grace:
                del self.dropping[name]              # logged as dropped, still here: the DROP failed
                reasons.append("survived-revocation")
            for reason in reasons:
                out += self._tamper(name, reason, "sweep")
        for name in present:
            if name in self.baseline or name in self.issued or name in self.alerted:
                continue
            first = self.first_seen.setdefault(name, now)
            if now - first >= self.grace:
                self.alerted.add(name)
                self.pending.pop(name, None)
                self.deferred.pop(name, None)
                out.append(Event("role-unbrokered", name, "-", "sweep"))
        for name in [n for n in self.alerted if n not in present]:
            self.alerted.discard(name)
            drop = self.dropping.pop(name, None)     # credit whoever the log showed dropping it
            out.append(Event("role-dropped", name, drop[1], drop[2]) if drop
                       else Event("role-dropped", name, "-", "sweep"))
        for name in [n for n, d in self.dropping.items()
                     if n in self.alerted and snap_ts > d[0] + self.grace]:
            del self.dropping[name]                  # that DROP evidently failed: it is still here
        for name in [n for n in self.first_seen if n not in present]:
            del self.first_seen[name]
        return out

    def ddl_attached(self, ts):
        """The DDL-log reader (re)attached at `ts`; it cannot vouch for anything earlier."""
        self.ddl_since = ts

    # ---- deadlines ---------------------------------------------------------------------
    def tick(self, now):
        out = []
        for name in [n for n, (deadline, _, _) in self.pending.items() if now >= deadline]:
            _, user, client = self.pending.pop(name)
            self.deferred.pop(name, None)
            if name in self.issued or name in self.alerted or name in self.baseline:
                continue
            self.alerted.add(name)
            out.append(Event("role-unbrokered", name, client, f"{user}@{client}"))
        for name in [n for n, deadline in self.gap_pending.items() if now >= deadline]:
            del self.gap_pending[name]
            iss = self.issued.get(name)
            if iss is not None and self.ddl_since is not None and iss.ts < self.ddl_since + 2:
                continue                             # minted while the log reader was re-attaching
            out.append(Event("witness-gap", name, iss.remote if iss else "-", iss.display if iss else "-"))
        for name in [n for n, t in self.create_seen.items() if now - t > 600]:
            del self.create_seen[name]
        for name in [n for n, d in self.dropping.items() if now - d[0] > 600]:
            del self.dropping[name]                  # no sweep came to confirm it; stop waiting
        return out


def sani(value, limit):
    """Reduce a field to a safe token: no whitespace, no '=', bounded length."""
    return re.sub(r"[^A-Za-z0-9_.:@\[\]/+-]", "_", str(value))[:limit] or "-"


def format_event(e, host):
    ts = time.strftime("%b %e %H:%M:%S")
    return (f"<14>{ts} {sani(host, 48)} nhilab: src=dyncred event={sani(e.event, 32)} "
            f"path={sani(e.path, 80)} remote={sani(e.remote, 48)} from={sani(e.who, 48)}")


# =============================== I/O shell ==========================================

def _load_env():
    envf = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
    if os.path.exists(envf):
        for line in open(envf):
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def _reader(cmd, tag, q, merge_stderr):
    while True:
        try:
            p = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT if merge_stderr else subprocess.DEVNULL,
                                 text=True, errors="replace")
            q.put((tag + "-attached", time.time(), None))
            for line in p.stdout:
                q.put((tag, time.time(), line.rstrip("\r\n")))
            p.wait()
        except Exception as e:                      # keep the thread alive whatever happens
            print(f"{tag} reader: {e}", flush=True)
        time.sleep(3)


SWEEP_SQL = ("select r.rolname, r.rolsuper, r.rolcreaterole, r.rolcreatedb, r.rolreplication, r.rolbypassrls, "
             "coalesce(extract(epoch from r.rolvaliduntil)::text, ''), "
             "(select count(*) from pg_auth_members m where m.member = r.oid) "
             "from pg_roles r where r.rolcanlogin")


def parse_sweep(text):
    rows = []
    for rec in csv.reader(io.StringIO(text)):
        if len(rec) != 8:
            continue
        until = None
        if rec[6]:
            try:
                until = float(rec[6])
            except ValueError:
                until = None
        rows.append(RoleState(rec[0], rec[1] == "t", rec[2] == "t", rec[3] == "t", rec[4] == "t",
                              rec[5] == "t", until, int(rec[7] or 0)))
    return rows


def _sweeper(q, ctr, admin, db, every):
    """Read the role catalogue every `every` seconds over one long-lived psql session.

    The end of each answer is marked with a fresh random token: role names are
    attacker-controlled and may contain newlines, so a fixed marker could be forged inside
    a name to cut the answer short and hide the rows after it.
    """
    time.sleep(8)                                    # let the audit history be learned first
    p = None
    while True:
        try:
            if p is None or p.poll() is not None:
                p = subprocess.Popen(["podman", "exec", "-i", ctr, "psql", "-U", admin, "-d", db,
                                      "--csv", "-t", "-q", "-X"],
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, text=True, errors="replace")
            marker = "end-" + secrets.token_hex(16)
            snap = time.time()
            p.stdin.write(f"{SWEEP_SQL};\n\\echo {marker}\n")
            p.stdin.flush()
            buf = []
            for line in p.stdout:
                if line.rstrip("\r\n") == marker:
                    break
                buf.append(line)
            else:
                raise RuntimeError("psql session ended")
            q.put(("sweep", snap, parse_sweep("".join(buf))))
        except Exception as e:
            print(f"sweep: {e}", flush=True)
            try:
                if p is not None:
                    p.kill()
            except OSError:
                pass
            p = None
        time.sleep(every)


def main():
    _load_env()
    env = os.environ.get
    wazuh = (env("WAZUH_HOST", "127.0.0.1"), int(env("WAZUH_PORT", "514")))
    host = env("SYSLOG_HOST", "iam-lab")
    vault_ctr, audit_file = env("VAULT_CTR", "iamlab-boundary-vault"), env("AUDIT_FILE", "/openbao/logs/audit.log")
    pg_ctr, pg_admin, pg_db = env("PG_CTR", "iamlab-vault-pg"), env("PG_ADMIN", "vaultadmin"), env("PG_DB", "appdb")
    broker_display, broker_ctr = env("BROKER_DISPLAY", "token-boundary"), env("BROKER_CTR", "iamlab-boundary")
    static = {x.strip() for x in env("BROKER_ADDRS", "").split(",") if x.strip()}
    cache = {"t": 0.0, "ips": set()}

    def broker_addrs():
        if static:
            return static
        if time.time() - cache["t"] > 30:
            try:
                out = subprocess.run(["podman", "inspect", "-f",
                                      "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}", broker_ctr],
                                     capture_output=True, text=True, timeout=10).stdout.split()
                if out:
                    cache.update(t=time.time(), ips=set(out))
            except Exception as e:
                print(f"broker address lookup: {e}", flush=True)
        return cache["ips"]                          # unknown address set => nothing is "the broker"

    expected = env("EXPECTED_GRANTS")
    role_sql = env("ROLE_SQL", os.path.join(os.path.dirname(os.path.abspath(__file__)), "sql", "role.sql"))
    if not expected and os.path.exists(role_sql):
        expected = grants_regex_from_template(open(role_sql).read())
    expected = expected or DEFAULT_EXPECTED_GRANTS

    c = Correlator(is_broker=lambda display, addr: display == broker_display and addr in broker_addrs(),
                   grace=float(env("GRACE", "5")), max_ttl=int(env("MAX_TTL_MIN", "30")) * 60,
                   baseline={x.strip() for x in env("BASELINE_ROLES", "vaultadmin").split(",") if x.strip()},
                   path_re=env("CRED_PATH_RE", r"^database/creds/"),
                   expected_grants=expected,
                   live_since=time.time() - 1.0)
    q = queue.Queue()
    jobs = [
        (_reader, (["podman", "exec", vault_ctr, "tail", "-n", env("REPLAY_LINES", "5000"), "-F", audit_file], "audit", q, False)),
        (_reader, (["podman", "logs", "-f", "--tail", "0", pg_ctr], "pg", q, True)),
        (_sweeper, (q, pg_ctr, pg_admin, pg_db, float(env("SWEEP_SEC", "10")))),
    ]
    for fn, args in jobs:
        threading.Thread(target=fn, args=args, daemon=True).start()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    print(f"dyncred forwarder up: audit={vault_ctr}:{audit_file} db={pg_ctr} broker={broker_display}", flush=True)
    while True:
        try:
            tag, ts, payload = q.get(timeout=0.5)
        except queue.Empty:
            tag = None
        now = time.time()
        evs = []
        try:
            if tag == "audit":
                evs = c.on_audit(payload, now)
            elif tag == "pg":
                evs = c.on_pg(payload, now)
            elif tag == "pg-attached":
                c.ddl_attached(ts)
            elif tag == "sweep":
                evs = c.on_sweep(payload, ts, now)
            evs += c.tick(now)
        except Exception as e:                      # one malformed line must not stop detection
            print(f"correlate: {type(e).__name__}: {e}", flush=True)
        for e in evs:
            msg = format_event(e, host)
            try:
                sock.sendto(msg.encode(), wazuh)
            except OSError as err:
                print(f"send: {err}", flush=True)
            print(msg, flush=True)


if __name__ == "__main__":
    sys.exit(main())
