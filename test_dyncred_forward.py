#!/usr/bin/env python3
"""Offline tests for the dynamic-credential correlator (no containers, no network).

Run:  python3 -m unittest -v test_dyncred_forward
"""
import json
import re
import time
import unittest

import dyncred_forward as F

T0 = 1_800_000_000.0
BROKER_IP = "10.0.0.9"
VAULT_IP = "10.0.0.7"
U = "v-token-boundary-app-AAAAAAAAAAAAAAAAAAAA-1800000000"
DECODER = re.compile(r"src=(\S+) event=(\S+) path=(\S+) remote=(\S+) from=(\S+)$")


def iso(ts):
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(ts)) + ".%09dZ" % int((ts % 1) * 1e9)


def audit(username=U, display="token-boundary", remote=BROKER_IP, path="database/creds/app",
          ts=T0, rid="req-1", typ="response", error=None):
    d = {"time": iso(ts), "type": typ,
         "auth": {"display_name": display, "policies": ["boundary-dyncred", "default"],
                  "accessor": "hmac-sha256:aaaa"},
         "request": {"id": rid, "path": path, "operation": "read", "remote_address": remote},
         "response": {"data": {"username": username, "password": "hmac-sha256:deadbeef"},
                      "secret": {"lease_id": "database/creds/app/xyz"}}}
    if error:
        d["error"] = error
    return json.dumps(d)


def pg(sql, ts=T0, user="vaultadmin", client=VAULT_IP, kind="statement", prefix=True):
    stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(ts)) + ".%03d UTC" % int((ts % 1) * 1000)
    ctx = f"user={user} db=appdb client={client} " if prefix else ""
    return f"{stamp} [106] {ctx}LOG:  {kind}: {sql}"


def create_sql(name=U):
    return (f'CREATE ROLE "{name}" WITH LOGIN PASSWORD '
            f"'SCRAM-SHA-256$4096:c2FsdA==$c3RvcmVk:c2VydmVy' VALID UNTIL '2027-01-15 08:05:05+0000'")


def row(name, sup=False, crole=False, cdb=False, repl=False, bypass=False, until=T0 + 305, members=0):
    return F.RoleState(name, sup, crole, cdb, repl, bypass, until, members)


def new():
    return F.Correlator(is_broker=lambda disp, addr: disp == "token-boundary" and addr == BROKER_IP,
                        grace=5, max_ttl=1800, baseline={"vaultadmin"})


def names(evs):
    return [e.event for e in evs]


class Issuance(unittest.TestCase):
    def test_brokered_mint_both_witnesses_agree(self):
        c = new()
        evs = c.on_audit(audit(), T0)
        self.assertEqual(names(evs), ["dyncred-created"])
        self.assertEqual((evs[0].path, evs[0].remote, evs[0].who), (U, BROKER_IP, "token-boundary"))
        self.assertEqual(c.on_pg(pg(create_sql()), T0 + 0.1), [])
        self.assertEqual(c.tick(T0 + 30), [])

    def test_database_witness_may_arrive_first(self):
        c = new()
        self.assertEqual(c.on_pg(pg(create_sql()), T0), [])
        self.assertEqual(names(c.on_audit(audit(), T0 + 1)), ["dyncred-created"])
        self.assertEqual(c.tick(T0 + 30), [])

    def test_mint_by_another_identity_is_out_of_band(self):
        c = new()
        evs = c.on_audit(audit(display="token-ci-runner"), T0)
        self.assertEqual(names(evs), ["dyncred-outofband"])
        self.assertEqual(evs[0].who, "token-ci-runner")

    def test_broker_token_replayed_from_another_address_is_out_of_band(self):
        c = new()
        evs = c.on_audit(audit(remote="10.0.0.66"), T0)
        self.assertEqual(names(evs), ["dyncred-outofband"])
        self.assertEqual(evs[0].remote, "10.0.0.66")

    def test_root_token_mint_is_out_of_band(self):
        c = new()
        self.assertEqual(names(c.on_audit(audit(display="root", remote="127.0.0.1"), T0)), ["dyncred-outofband"])

    def test_ignored_audit_entries(self):
        c = new()
        self.assertEqual(c.on_audit(audit(typ="request"), T0), [])
        self.assertEqual(c.on_audit(audit(path="sys/leases/renew"), T0), [])
        self.assertEqual(c.on_audit(audit(error="permission denied"), T0), [])
        self.assertEqual(c.on_audit(audit(username=""), T0), [])
        self.assertEqual(c.on_audit("not json at all", T0), [])
        self.assertEqual(c.on_audit('{"type":"response"}', T0), [])

    def test_replayed_audit_line_is_not_double_counted(self):
        c = new()
        self.assertEqual(len(c.on_audit(audit(rid="same"), T0)), 1)
        self.assertEqual(c.on_audit(audit(rid="same"), T0 + 1), [])

    def test_history_is_learned_silently(self):
        c = new()
        self.assertEqual(c.on_audit(audit(), T0, learn=True), [])
        self.assertEqual(c.tick(T0 + 30), [])                      # no witness-gap for history
        self.assertEqual(c.on_sweep([row(U)], T0 + 40, T0 + 40), [])  # and it is known to the sweep
        self.assertEqual(c.on_sweep([row(U)], T0 + 60, T0 + 60), [])


class Unbrokered(unittest.TestCase):
    def test_look_alike_role_without_broker_issuance(self):
        c = new()
        forged = "v-token-boundary-app-BBBBBBBBBBBBBBBBBBBB-1800000001"
        self.assertEqual(c.on_pg(pg(create_sql(forged), client="[local]"), T0), [])
        self.assertEqual(c.tick(T0 + 4), [])                       # still inside the grace window
        evs = c.tick(T0 + 6)
        self.assertEqual(names(evs), ["role-unbrokered"])
        self.assertEqual((evs[0].path, evs[0].who), (forged, "vaultadmin@[local]"))
        self.assertEqual(c.tick(T0 + 20), [])                      # once

    def test_create_user_and_unquoted_identifier(self):
        c = new()
        c.on_pg(pg("CREATE USER backdoor WITH PASSWORD 'x'"), T0)
        evs = c.tick(T0 + 6)
        self.assertEqual([(e.event, e.path) for e in evs], [("role-unbrokered", "backdoor")])

    def test_default_log_prefix_is_still_parsed(self):
        c = new()
        c.on_pg(pg('CREATE ROLE "x1" LOGIN', prefix=False), T0)
        evs = c.tick(T0 + 6)
        self.assertEqual([(e.event, e.path, e.who) for e in evs], [("role-unbrokered", "x1", "-@-")])

    def test_blinded_session_is_caught_by_the_state_sweep(self):
        c = new()
        self.assertEqual(c.on_sweep([row("vaultadmin", sup=True, until=None), row("ghost")], T0, T0), [])
        evs = c.on_sweep([row("vaultadmin", sup=True, until=None), row("ghost")], T0 + 20, T0 + 20)
        self.assertEqual([(e.event, e.path, e.who) for e in evs], [("role-unbrokered", "ghost", "sweep")])
        self.assertEqual(c.on_sweep([row("ghost")], T0 + 40, T0 + 40), [])       # once
        self.assertEqual(names(c.on_sweep([], T0 + 60, T0 + 60)), ["role-dropped"])
        # ...and if it comes back it alerts again
        c.on_sweep([row("ghost")], T0 + 80, T0 + 80)
        self.assertEqual(names(c.on_sweep([row("ghost")], T0 + 100, T0 + 100)), ["role-unbrokered"])

    def test_log_and_sweep_do_not_double_alert(self):
        c = new()
        c.on_pg(pg('CREATE ROLE "dup" LOGIN'), T0)
        self.assertEqual(names(c.tick(T0 + 6)), ["role-unbrokered"])
        self.assertEqual(c.on_sweep([row("dup")], T0 + 20, T0 + 20), [])
        self.assertEqual(c.on_sweep([row("dup")], T0 + 40, T0 + 40), [])

    def test_sweep_waits_for_the_audit_witness_before_accusing(self):
        c = new()
        self.assertEqual(c.on_sweep([row(U)], T0, T0), [])          # role visible, audit line not read yet
        c.on_audit(audit(ts=T0), T0 + 1)
        self.assertEqual(c.on_sweep([row(U)], T0 + 20, T0 + 20), [])


class WitnessGap(unittest.TestCase):
    def test_issuance_the_database_log_never_showed(self):
        c = new()
        c.on_audit(audit(), T0)
        self.assertEqual(c.tick(T0 + 4), [])
        evs = c.tick(T0 + 6)
        self.assertEqual([(e.event, e.path, e.who) for e in evs], [("witness-gap", U, "token-boundary")])
        self.assertEqual(c.tick(T0 + 30), [])


class Lifecycle(unittest.TestCase):
    def issued(self):
        c = new()
        c.on_audit(audit(), T0)
        c.on_pg(pg(create_sql()), T0)
        c.on_pg(pg(f'GRANT CONNECT ON DATABASE appdb TO "{U}"'), T0)
        return c

    def until(self, ts):
        return time.strftime("%Y-%m-%d %H:%M:%S+0000", time.gmtime(ts))

    def test_creation_grant_is_expected(self):
        c = new()
        c.on_audit(audit(), T0)
        self.assertEqual(c.on_pg(pg(f'GRANT CONNECT ON DATABASE appdb TO "{U}"'), T0), [])

    def test_renewal(self):
        c = self.issued()
        evs = c.on_pg(pg(f"ALTER ROLE \"{U}\" VALID UNTIL '{self.until(T0 + 485)}'"), T0 + 180)
        self.assertEqual([(e.event, e.path) for e in evs], [("dyncred-renewed", U)])

    def test_revocation_is_reported_once_the_catalogue_agrees(self):
        c = self.issued()
        self.assertEqual(c.on_pg(pg(f'REVOKE CONNECT ON DATABASE "appdb" FROM "{U}";'), T0 + 300), [])
        # the engine drops the role with a prepared statement; the log line alone closes nothing
        self.assertEqual(c.on_pg(pg(f'DROP ROLE IF EXISTS "{U}";', kind="execute stmt_ab12"), T0 + 300), [])
        evs = c.on_sweep([], T0 + 310, T0 + 310)
        self.assertEqual([(e.event, e.path, e.who) for e in evs], [("dyncred-revoked", U, "token-boundary")])
        self.assertEqual(c.on_pg(pg(f'ALTER ROLE "{U}" SUPERUSER'), T0 + 311), [])   # no longer ours
        self.assertEqual(c.on_sweep([], T0 + 320, T0 + 320), [])

    def test_drop_of_several_roles(self):
        c = self.issued()
        self.assertEqual(c.on_pg(pg(f'DROP ROLE "{U}", other_role'), T0 + 10), [])
        self.assertEqual(names(c.on_sweep([], T0 + 20, T0 + 20)), ["dyncred-revoked"])

    def test_revocation_seen_only_by_the_sweep(self):
        c = self.issued()
        self.assertEqual(c.on_sweep([row(U)], T0 + 20, T0 + 20), [])
        evs = c.on_sweep([], T0 + 40, T0 + 40)
        self.assertEqual([(e.event, e.path, e.who) for e in evs], [("dyncred-revoked", U, "sweep")])
        self.assertEqual(c.on_pg(pg(f'DROP ROLE IF EXISTS "{U}";'), T0 + 41), [])

    def test_sweep_snapshot_older_than_the_issuance_proves_nothing(self):
        c = new()
        c.on_audit(audit(ts=T0 + 10), T0 + 10)
        c.on_pg(pg(create_sql(), ts=T0 + 10), T0 + 10)
        self.assertEqual(c.on_sweep([], T0 + 9, T0 + 11), [])       # snapshot taken before the mint


class Tamper(unittest.TestCase):
    def issued(self):
        c = new()
        c.on_audit(audit(), T0)
        c.on_pg(pg(create_sql()), T0)
        return c

    def reason(self, sql):
        evs = self.issued().on_pg(pg(sql, client="[local]"), T0 + 30)
        self.assertEqual(names(evs), ["dyncred-tampered"], sql)
        self.assertEqual(evs[0].path, U)
        self.assertEqual(evs[0].remote, "[local]")
        return evs[0].who

    def test_ddl_tamper_reasons(self):
        self.assertEqual(self.reason(f"ALTER ROLE \"{U}\" VALID UNTIL 'infinity'"), "lifetime-extended")
        self.assertEqual(self.reason(f"ALTER ROLE \"{U}\" VALID UNTIL '2031-01-01 00:00:00+0000'"), "lifetime-extended")
        self.assertEqual(self.reason(f'ALTER ROLE "{U}" SUPERUSER'), "superuser")
        self.assertEqual(self.reason(f'alter role "{U}" with createrole createdb'), "createrole")
        self.assertEqual(self.reason(f'ALTER ROLE "{U}" REPLICATION'), "replication")
        self.assertEqual(self.reason(f'ALTER ROLE "{U}" BYPASSRLS'), "bypassrls")
        self.assertEqual(self.reason(f'ALTER ROLE "{U}" RENAME TO "svc_backup"'), "rename")
        self.assertEqual(self.reason(f"ALTER USER \"{U}\" WITH PASSWORD 'hunter2'"), "password-change")
        self.assertEqual(self.reason(f'ALTER ROLE "{U}" NOSUPERUSER'), "altered")
        self.assertEqual(self.reason(f'ALTER ROLE "{U}" SET log_statement = none'), "role-setting")
        self.assertEqual(self.reason(f'GRANT pg_read_all_data TO "{U}"'), "grant")
        self.assertEqual(self.reason(f'GRANT ALL ON ALL TABLES IN SCHEMA public TO "{U}"'), "grant")

    def test_alter_of_roles_the_broker_did_not_issue_is_not_our_event(self):
        c = new()
        self.assertEqual(c.on_pg(pg("ALTER ROLE vaultadmin VALID UNTIL 'infinity'"), T0), [])

    def test_state_tamper_seen_only_by_the_sweep(self):
        for kw, why in (({"sup": True}, "superuser"), ({"crole": True}, "createrole"), ({"cdb": True}, "createdb"),
                        ({"repl": True}, "replication"), ({"bypass": True}, "bypassrls"),
                        ({"until": None}, "lifetime-extended"), ({"until": float("inf")}, "lifetime-extended"),
                        ({"until": T0 + 9000}, "lifetime-extended"), ({"members": 1}, "role-membership")):
            c = self.issued()
            evs = c.on_sweep([row(U, **kw)], T0 + 20, T0 + 20)
            self.assertEqual([(e.event, e.path, e.who, e.remote) for e in evs],
                             [("dyncred-tampered", U, why, "sweep")], kw)
            self.assertEqual(c.on_sweep([row(U, **kw)], T0 + 40, T0 + 40), [], kw)   # once per reason

    def test_log_and_sweep_do_not_double_alert_the_same_reason(self):
        c = self.issued()
        self.assertEqual(names(c.on_pg(pg(f'ALTER ROLE "{U}" SUPERUSER'), T0 + 5)), ["dyncred-tampered"])
        self.assertEqual(c.on_sweep([row(U, sup=True)], T0 + 20, T0 + 20), [])

    def test_untampered_role_is_quiet(self):
        c = self.issued()
        self.assertEqual(c.on_sweep([row(U)], T0 + 20, T0 + 20), [])
        self.assertEqual(c.on_sweep([row(U, until=T0 + 1800)], T0 + 1500, T0 + 1500), [])

    def test_credential_that_outlives_the_maximum_ttl(self):
        c = self.issued()
        evs = c.on_sweep([row(U, until=T0 + 1805)], T0 + 2000, T0 + 2000)
        self.assertEqual([(e.event, e.who) for e in evs], [("dyncred-tampered", "outlived-max-ttl")])


class WitnessLag(unittest.TestCase):
    """The audit witness is read by polling a file, so it can trail the database log by a
    second. Statements about a role that is still waiting for that witness must be kept
    and judged once it arrives - not dropped because the role is 'not ours yet'."""

    def test_tamper_racing_the_audit_witness_is_not_lost(self):
        c = new()
        self.assertEqual(c.on_pg(pg(create_sql()), T0), [])
        self.assertEqual(c.on_pg(pg(f'ALTER ROLE "{U}" SUPERUSER', client="[local]"), T0 + 0.1), [])
        evs = c.on_audit(audit(), T0 + 0.9)
        self.assertEqual([(e.event, e.who, e.remote) for e in evs],
                         [("dyncred-created", "token-boundary", BROKER_IP), ("dyncred-tampered", "superuser", "[local]")])
        self.assertEqual(c.tick(T0 + 30), [])

    def test_expected_grants_racing_the_audit_witness_stay_quiet(self):
        c = new()
        c.on_pg(pg(create_sql()), T0)
        self.assertEqual(c.on_pg(pg(f'GRANT CONNECT ON DATABASE appdb TO "{U}"'), T0), [])
        self.assertEqual(names(c.on_audit(audit(), T0 + 0.9)), ["dyncred-created"])

    def test_unexpected_grant_racing_the_audit_witness(self):
        c = new()
        c.on_pg(pg(create_sql()), T0)
        c.on_pg(pg(f'GRANT pg_read_all_data TO "{U}"', client="[local]"), T0 + 0.2)
        self.assertEqual(names(c.on_audit(audit(), T0 + 0.9)), ["dyncred-created", "dyncred-tampered"])

    def test_drop_racing_the_audit_witness(self):
        c = new()
        c.on_pg(pg(create_sql()), T0)
        self.assertEqual(c.on_pg(pg(f'DROP ROLE IF EXISTS "{U}";'), T0 + 0.3), [])
        self.assertEqual(names(c.on_audit(audit(), T0 + 0.9)), ["dyncred-created"])
        evs = c.on_sweep([], T0 + 20, T0 + 20)
        self.assertEqual([(e.event, e.who) for e in evs], [("dyncred-revoked", "token-boundary")])

    def test_kept_statements_of_a_role_that_turns_out_unbrokered_are_discarded(self):
        c = new()
        c.on_pg(pg('CREATE ROLE "x9" LOGIN'), T0)
        c.on_pg(pg('ALTER ROLE "x9" SUPERUSER'), T0 + 1)
        self.assertEqual(names(c.tick(T0 + 6)), ["role-unbrokered"])
        self.assertEqual(c.deferred, {})

    def test_kept_statements_are_bounded(self):
        c = new()
        c.on_pg(pg(create_sql()), T0)
        for i in range(500):
            c.on_pg(pg(f'ALTER ROLE "{U}" SET work_mem = {i}'), T0 + 0.1)
        self.assertLessEqual(len(c.deferred[U]), 64)

    def test_audit_witness_arriving_after_the_accusation_withdraws_it(self):
        c = new()
        c.on_pg(pg(create_sql()), T0)
        self.assertEqual(names(c.tick(T0 + 6)), ["role-unbrokered"])       # witness was too slow
        self.assertEqual(names(c.on_audit(audit(), T0 + 7)), ["dyncred-created"])
        self.assertEqual(c.on_sweep([row(U)], T0 + 20, T0 + 20), [])      # known now: no second accusation
        self.assertEqual(names(c.on_sweep([], T0 + 40, T0 + 40)), ["dyncred-revoked"])   # and not "role-dropped"


class DistrustTheLog(unittest.TestCase):
    """The DDL log is history written by the thing being watched. It is believed for
    speed and attribution, and checked against state wherever it claims something ended."""

    def test_revocation_the_database_did_not_carry_out(self):
        c = new()
        c.on_audit(audit(), T0); c.on_pg(pg(create_sql()), T0)
        drop = f'DROP ROLE IF EXISTS "{U}";'
        self.assertEqual(c.on_pg(pg(drop, kind="execute stmt_1"), T0 + 60), [])
        evs = c.on_sweep([row(U)], T0 + 70, T0 + 70)          # the log said dropped; the catalogue disagrees
        self.assertEqual([(e.event, e.who, e.remote) for e in evs],
                         [("dyncred-tampered", "survived-revocation", "sweep")])
        self.assertEqual(c.on_sweep([row(U)], T0 + 80, T0 + 80), [])            # reported once
        # the engine retries: a second failed DROP is not a second alert, and never a "revoked"
        self.assertEqual(c.on_pg(pg(drop, kind="execute stmt_2"), T0 + 90), [])
        self.assertEqual(c.on_sweep([row(U)], T0 + 100, T0 + 100), [])
        # the obstacle is cleared and the next attempt works: only now is it revoked
        c.on_pg(pg(drop, kind="execute stmt_3"), T0 + 150)
        evs = c.on_sweep([], T0 + 160, T0 + 160)
        self.assertEqual([(e.event, e.who) for e in evs], [("dyncred-revoked", "token-boundary")])

    def test_bookkeeping_is_released_when_the_catalogue_confirms(self):
        c = new()
        c.on_audit(audit(), T0); c.on_pg(pg(create_sql()), T0)
        c.on_pg(pg(f'DROP ROLE IF EXISTS "{U}";'), T0 + 60)
        self.assertEqual(names(c.on_sweep([], T0 + 70, T0 + 70)), ["dyncred-revoked"])
        self.assertEqual((c.dropping, c.issued, c.tampered), ({}, {}, set()))

    def test_snapshot_taken_while_the_drop_is_still_committing_proves_nothing(self):
        c = new()
        c.on_audit(audit(), T0); c.on_pg(pg(create_sql()), T0)
        c.on_pg(pg(f'DROP ROLE IF EXISTS "{U}";'), T0 + 60)
        self.assertEqual(c.on_sweep([row(U)], T0 + 61, T0 + 62), [])            # not yet: no accusation
        self.assertEqual(names(c.on_sweep([], T0 + 71, T0 + 71)), ["dyncred-revoked"])

    def test_role_being_dropped_is_not_mistaken_for_an_unbrokered_one(self):
        c = new()
        c.on_audit(audit(), T0); c.on_pg(pg(create_sql()), T0)
        c.on_pg(pg(f'DROP ROLE IF EXISTS "{U}";'), T0 + 60)
        self.assertEqual(c.on_sweep([row(U)], T0 + 60.1, T0 + 60.1), [])
        self.assertEqual(c.on_sweep([row(U)], T0 + 64.9, T0 + 65.2), [])    # settle time not over: say nothing
        self.assertEqual(names(c.on_sweep([row(U)], T0 + 70, T0 + 70)), ["dyncred-tampered"])

    def test_drop_of_a_reported_role_is_believed_only_when_the_catalogue_agrees(self):
        c = new()
        c.on_pg(pg('CREATE ROLE "x1" LOGIN', user="mallory", client="[local]"), T0)
        self.assertEqual(names(c.tick(T0 + 6)), ["role-unbrokered"])
        self.assertEqual(c.on_pg(pg('DROP ROLE "x1"', user="dba", client="10.0.0.5"), T0 + 30), [])
        self.assertEqual(c.on_sweep([row("x1")], T0 + 31, T0 + 31), [])         # still there: no "dropped"
        evs = c.on_sweep([], T0 + 41, T0 + 41)
        self.assertEqual([(e.event, e.remote, e.who) for e in evs], [("role-dropped", "10.0.0.5", "dba@10.0.0.5")])

    def test_failed_drop_of_a_reported_role_is_not_credited_later(self):
        c = new()
        c.on_pg(pg('CREATE ROLE "x1" LOGIN'), T0); c.tick(T0 + 6)
        c.on_pg(pg('DROP ROLE "x1"', user="dba", client="10.0.0.5"), T0 + 30)
        self.assertEqual(c.on_sweep([row("x1")], T0 + 40, T0 + 40), [])         # that DROP evidently failed
        evs = c.on_sweep([], T0 + 400, T0 + 400)                                # gone much later, by other means
        self.assertEqual([(e.event, e.who) for e in evs], [("role-dropped", "sweep")])

    def test_drop_nobody_confirmed_is_eventually_forgotten(self):
        c = new()
        c.on_audit(audit(), T0); c.on_pg(pg(create_sql()), T0)
        c.on_pg(pg(f'DROP ROLE IF EXISTS "{U}";'), T0 + 60)
        c.tick(T0 + 700)                                                        # no sweep ever came
        self.assertEqual(c.dropping, {})

    def test_statement_by_a_database_user_whose_name_contains_spaces(self):
        c = new()
        c.on_audit(audit(), T0); c.on_pg(pg(create_sql()), T0)
        evs = c.on_pg(pg(f'ALTER ROLE "{U}" SUPERUSER', user="night shift", client="[local]"), T0 + 1)
        self.assertEqual([(e.event, e.who, e.remote) for e in evs], [("dyncred-tampered", "superuser", "[local]")])
        c.on_pg(pg('CREATE ROLE "x1" LOGIN', user="night shift", client="[local]"), T0 + 2)
        evs = c.tick(T0 + 8)
        self.assertEqual(names(evs), ["role-unbrokered"])
        self.assertIn("from=night_shift@[local]", F.format_event(evs[0], "h"))

    def test_gap_is_not_raised_for_an_issuance_the_log_reader_was_not_attached_for(self):
        c = new()
        c.on_audit(audit(), T0)                    # minted while the DDL-log reader was re-attaching
        c.ddl_attached(T0 + 1)
        self.assertEqual(c.tick(T0 + 6), [])

    def test_gap_is_raised_when_the_log_reader_was_attached_all_along(self):
        c = new()
        c.ddl_attached(T0 - 60)
        c.on_audit(audit(), T0)
        self.assertEqual(names(c.tick(T0 + 6)), ["witness-gap"])


class Template(unittest.TestCase):
    TEMPLATE = """CREATE ROLE "{{name}}" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}';
GRANT CONNECT ON DATABASE appdb TO "{{name}}";
GRANT USAGE ON SCHEMA app TO "{{name}}";
GRANT SELECT ON ALL TABLES IN SCHEMA app TO "{{name}}";
"""

    def issued(self):
        c = F.Correlator(is_broker=lambda d, a: True,
                         expected_grants=F.grants_regex_from_template(self.TEMPLATE))
        c.on_audit(audit(), T0)
        return c

    def test_what_the_role_template_grants_is_expected(self):
        for ok in (f'GRANT CONNECT ON DATABASE appdb TO "{U}"', f'GRANT USAGE ON SCHEMA app TO "{U}"',
                   f'grant select  on all tables in schema app to "{U}";'):
            self.assertEqual(self.issued().on_pg(pg(ok), T0), [], ok)

    def test_any_other_grant_to_a_dynamic_credential_is_tampering(self):
        for bad in (f'GRANT SELECT ON ALL TABLES IN SCHEMA secrets TO "{U}"', f'GRANT ALL ON SCHEMA app TO "{U}"',
                    f'GRANT CONNECT ON DATABASE postgres TO "{U}"', f'GRANT pg_read_all_data TO "{U}"',
                    f'GRANT USAGE ON SCHEMA app TO "{U}" WITH GRANT OPTION'):
            evs = self.issued().on_pg(pg(bad), T0)
            self.assertEqual([(e.event, e.who) for e in evs], [("dyncred-tampered", "grant")], bad)

    def test_template_without_grants_yields_no_pattern(self):
        self.assertIsNone(F.grants_regex_from_template('CREATE ROLE "{{name}}" LOGIN;'))


class Hygiene(unittest.TestCase):
    def test_no_secret_material_and_no_field_injection(self):
        c = new()
        evil = 'x event=dyncred-created path=y remote=1.2.3.4 from=z'
        out = []
        out += c.on_audit(audit(), T0)
        out += c.on_pg(pg(create_sql()), T0)
        out += c.on_pg(pg(f"CREATE ROLE \"{evil}\" LOGIN PASSWORD 'SCRAM-SHA-256$4096:AAAA$BBBB:CCCC'"), T0)
        out += c.on_pg(pg(f"ALTER ROLE \"{U}\" WITH PASSWORD 'plaintext-hunter2'"), T0 + 1)
        out += c.tick(T0 + 10)
        self.assertEqual(sorted(names(out)), ["dyncred-created", "dyncred-tampered", "role-unbrokered"])
        for e in out:
            line = F.format_event(e, "lab-host")
            self.assertNotIn("SCRAM", line)
            self.assertNotIn("hunter2", line)
            self.assertNotIn("hmac-", line)
            self.assertNotIn("\n", line)
            m = DECODER.search(line)
            self.assertIsNotNone(m, line)
            self.assertEqual(m.group(1), "dyncred")
            self.assertEqual(m.group(2), e.event)                  # a hostile role name cannot spoof the event
            self.assertEqual(line.count(" event="), 1)
            fields = line.split(" nhilab: ", 1)[1].split(" ")
            self.assertEqual([f.split("=", 1)[0] for f in fields], ["src", "event", "path", "remote", "from"])
            for f in fields:                                        # a value never carries a second key=
                self.assertNotIn("=", f.split("=", 1)[1], line)

    def test_noise_is_ignored(self):
        c = new()
        for line in ("", "\tcontinuation of a multi-line statement",
                     "2027-01-15 08:00:00.000 UTC [1] LOG:  database system is ready to accept connections",
                     pg("SELECT 1"), pg("CREATE TABLE t(i int)"), pg('REVOKE ALL ON SCHEMA public FROM "nobody"'),
                     "\t2027-01-15 08:00:00.000 UTC [9] user=a db=b client=c LOG:  statement: CREATE ROLE forged_line LOGIN"):
            self.assertEqual(c.on_pg(line, T0), [], line)
        self.assertEqual(c.tick(T0 + 30), [])

    def test_field_values_are_bounded(self):
        e = F.Event("role-unbrokered", "r" * 500, "-", "sweep")
        self.assertLess(len(F.format_event(e, "h")), 300)

    def test_sweep_names_with_control_characters_are_neutralised(self):
        c = new()
        nasty = 'a\nb\tc=d"e event=x'
        rows = F.parse_sweep('"a\nb\tc=d""e event=x",f,f,f,f,f,1800000300.5,0\nvaultadmin,t,t,t,t,t,,0\n')
        self.assertEqual([r.name for r in rows], [nasty, "vaultadmin"])
        self.assertEqual((rows[0].valid_until, rows[1].valid_until, rows[1].superuser), (1800000300.5, None, True))
        c.on_sweep(rows, T0, T0)
        evs = c.on_sweep(rows, T0 + 20, T0 + 20)
        self.assertEqual([(e.event, e.path) for e in evs], [("role-unbrokered", nasty)])
        line = F.format_event(evs[0], "h")
        self.assertIsNotNone(DECODER.search(line), line)
        self.assertEqual(len(line.split(" nhilab: ", 1)[1].split(" ")), 5)
        self.assertNotIn("\n", line)
        self.assertNotIn("\t", line)

    def test_infinite_validity_from_the_catalogue(self):
        rows = F.parse_sweep("x,f,f,f,f,f,Infinity,2\n")
        self.assertEqual((rows[0].valid_until, rows[0].members), (float("inf"), 2))

    def test_log_timestamps_are_parsed(self):
        p = F.parse_pg_line(pg("DROP ROLE x", ts=T0 + 0.25))
        self.assertAlmostEqual(p.ts, T0 + 0.25, places=2)
        self.assertEqual((p.user, p.client, p.sql), ("vaultadmin", VAULT_IP, "DROP ROLE x"))
        self.assertAlmostEqual(F.parse_audit(audit(ts=T0 + 0.5))["ts"], T0 + 0.5, places=3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
