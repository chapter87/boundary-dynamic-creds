# Acceptance gates: dynamic database credentials, watched by three witnesses

Every gate is a command whose output has to contain a success token that only a passing run
prints (exit 0 **and** the expected text). No hand-ticked boxes. **24/24 met**, each with a
signed receipt in the lab's own ledger; the table below is that ledger with the lab paths
taken out.

The anomaly gates are positive controls. They do the thing the rule is meant to catch,
against this lab's own throwaway database, and then require the alert. A detection that has
never been seen to fire proves nothing, so none of them is taken on trust.

| # | Outcome | Check | Success token |
|---|---------|-------|---------------|
| G0 | the ledger itself states outcomes that can fail | `gate-lint GATES.md` | `LINT OK` |
| G1 | after both containers restart the engine is sealed, and the bring-up alone unseals and re-wires it | `./chk.sh restart` | `RESTART_OK sealed_after_restart=yes unsealed_by_up=yes` |
| G2 | engine active, database healthy, audit device on | `./chk.sh health` | `DYNCRED_HEALTH_OK` |
| G3 | the role issues credentials for at most 5 minutes, renewable to at most 30 | `./chk.sh ttl` | `ROLE_TTL_OK default=300s max=1800s` |
| G4 | the Boundary target brokers the dynamic library and caps a session at the credential's maximum life | `./chk.sh wiring` | `WIRING_OK …` |
| G5 | the correlator's decision logic passes its offline tests | `./chk.sh tests` | `TESTS_OK ran=53` |
| G6 | the forwarder runs with all three witnesses attached | `./chk.sh forwarder` | `FORWARDER_OK three_witnesses_attached` |
| G7 | a session's credential logs in, is read-only, is unique to the session, expires within 5 minutes, and is refused once revoked (a wrong password is refused too) | `./chk.sh broker` | `BROKER_OK read=ok wrong_password=rejected write=denied validity=…s unique_per_session=yes after_revoke=rejected` |
| G8 | the database log holds password verifiers only, never a plaintext password | `./chk.sh dblog` | `DBLOG_VERIFIERS_ONLY_OK` |
| G9 | a brokered issuance raises rule 100751, attributed to the broker's token | `./chk.sh wz-brokered` | `WZ_BROKERED_OK rule=100751 attributed_to=token-boundary` |
| G10 | a lease renewal raises rule 100752 | `./chk.sh wz-renewed` | `WZ_RENEWED_OK rule=100752` |
| G11 | when a session ends its credential is gone within one lease period, a connection held open with it is cut, and rule 100753 fires | `./chk.sh lifecycle` | `LIFECYCLE_OK credential_gone_after=…s validity_left=…s open_connection=cut siem=100753` |
| G12 | a credential minted with a token named like the broker's, from another address, raises rule 100754 | `./chk.sh wz-outofband` | `WZ_OUTOFBAND_OK rule=100754 same_token_name_other_address=detected` |
| G13 | a hand-made login role named exactly like a dynamic credential raises rule 100755 from the DDL log | `./chk.sh wz-forged` | `WZ_FORGED_OK rule=100755 found_by=ddl-log` |
| G14 | the same role made with statement logging silenced is still found, by the catalogue sweep | `./chk.sh wz-forged-blind` | `WZ_FORGED_BLIND_OK rule=100755 found_by=sweep` |
| G15 | a brokered credential whose expiry is set to never raises rule 100756 from the DDL log | `./chk.sh wz-tamper` | `WZ_TAMPER_OK rule=100756 reason=lifetime-extended found_by=ddl-log` |
| G16 | a brokered credential given CREATEROLE with logging silenced is still found, by the sweep | `./chk.sh wz-tamper-blind` | `WZ_TAMPER_BLIND_OK rule=100756 reason=createrole found_by=sweep` |
| G17 | with the database's statement logging switched off, the next issuance raises rule 100757, and logging is verified restored afterwards | `./chk.sh wz-gap` | `WZ_GAP_OK rule=100757 logging_restored=verified` |
| G18 | a revocation the database refuses leaves a credential that still logs in; it raises rule 100756 and is never reported as revoked until the role is really gone | `./chk.sh wz-survivor` | `WZ_SURVIVOR_OK rule=100756 reason=survived-revocation still_usable_after_failed_revocation=yes reported_revoked_only_when_gone=yes` |
| G19 | no credential password and no key material reaches the SIEM (searched for a real, already-revoked password) | `./chk.sh no-secrets` | `NO_SECRETS_OK dyncred_alerts_searched=yes password_hits=0 key_material_hits=0` |
| G20 | the lab's fire-up script starts the build, reports its three components and re-runs this ledger | grep of the fire-up script | `DYNCRED_IN_FIREUP` |
| G21 | the earlier builds are untouched (broker and CA healthy, their feeds running, the first Boundary target still authorizes) | `./chk.sh regress` | `NO_REGRESSION` |
| G22 | this repository is public and a fresh anonymous clone carries none of the lab's private markers, in files or history | opsec search of a fresh clone | `REPO_OPSEC_CLEAN … history_hits=0 secret_files_tracked=0` |
| G23 | the write-up is live and its source carries none of the lab's private markers | opsec search + HTTP check | `BLOG_LIVE_CLEAN … http=200` |

## Notes on the ones that matter

**G7** is the security property the whole build exists for. It includes a negative control:
the same login is attempted with a wrong password and has to be refused. Without that, a
database that trusts every connection would pass the test. (Mine did, the first time: `psql`
to the loopback address inside the database container is trust-authenticated. The check now
connects from a separate container over the network.)

**G14 and G16** repeat an anomaly with `SET log_statement = 'none'` in the same session, so
the database log shows nothing at all. They can only pass if the catalogue sweep works.

**G17** switches statement logging off for the whole database, then checks three things: the
alert, that the override is really gone afterwards, and that a fresh issuance is logged
again and raises no gap. A check that blinded the detector and forgot to un-blind it would
be worse than no check.

**G18** exists because a positive control found a design flaw. The first version of the
forwarder reported `dyncred-revoked` when it saw `DROP ROLE` in the database log. The log
line is written before the statement runs. Give the role one privilege the revocation
statements do not know about and the `DROP` fails, the whole revocation rolls back, and the
"revoked" credential still logs in. The forwarder now reports a revocation only once the
role is gone from the catalogue, and reports the survivor instead.

**G19** searches the SIEM for the actual password of a credential that was issued and
revoked seconds earlier, after first confirming there are alerts to search.

**G22 and G23** first run their search against a planted sample that contains one marker of
every class they look for, and fail unless every class is caught. Then they run it against
text that looks similar and is fine to publish, and fail if anything is flagged.
