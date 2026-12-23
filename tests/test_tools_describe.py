"""describe_call: what a protected call acts on, for casa's approval card.

casa calls the tool itself, in a server process of its own, while it writes the
card of a protected call, and shows the lines it answers first on that card.
What casa accepts is restated here (`casa_lines`) because this suite depends on
nothing outside the repository: the whole result text is one JSON object with a
`lines` list; a line is a `label` of 1 to 32 characters and a `value` of 1 to
120, both strings, counted after line breaks are folded into one space; a line
outside those limits is dropped whole, and the first three that fit are kept.
"""
import collections
import datetime
import fcntl
import hashlib
import json
import os
import pathlib
import random
import re
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "plugins/bank-feed/server"))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import apply  # noqa: E402
import backups  # noqa: E402
import bank_feed_server  # noqa: E402
import ebmode  # noqa: E402
import store  # noqa: E402
import tools_auth  # noqa: E402
import tools_backup  # noqa: E402,F401  (registration side effect)
import tools_describe  # noqa: E402
import tools_destructive  # noqa: E402,F401  (registration side effect)
import tools_read  # noqa: E402
import tools_refresh  # noqa: E402,F401  (registration side effect)
from _toolbase import LINKED_IBAN, OTHER_IBAN, SESSION_ID, OTHER_SESSION_ID  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[1]
SERVER = ROOT / "plugins/bank-feed/server/bank_feed_server.py"
PLUGIN_JSON = ROOT / "plugins/bank-feed/.claude-plugin/plugin.json"

LABEL_MAX, VALUE_MAX, LINES_MAX = 32, 120, 3
_BREAKS = re.compile(r"[\r\n]+")


def _shown(text):
    return " ".join(p.strip() for p in _BREAKS.split(text) if p.strip())


def casa_lines(text):
    """The lines casa would show for this result text, as `(label, value)`
    pairs; None when casa could not read the answer at all."""
    try:
        answer = json.loads(text)
    except ValueError:
        return None
    rows = answer.get("lines") if isinstance(answer, dict) else None
    if not isinstance(rows, list):
        return None
    kept = []
    for row in rows:
        if len(kept) == LINES_MAX:
            break
        if not isinstance(row, dict):
            continue
        label, value = row.get("label"), row.get("value")
        if not isinstance(label, str) or not isinstance(value, str):
            continue
        label, value = _shown(label), _shown(value)
        if 1 <= len(label) <= LABEL_MAX and 1 <= len(value) <= VALUE_MAX:
            kept.append((label, value))
    return kept


#: SQLite's two side files of a ledger in WAL mode: the write-ahead log and
#: the shared-memory index every connection to such a ledger maps, a reader
#: too. A reader creates both beside a ledger no other process has open and
#: leaves them there, and it marks its place in `-shm`, so their bytes are
#: not the ledger's content and are not compared as such. What is asserted
#: of them instead is said where they are left out.
SIDE_FILES = ("-wal", "-shm")


def _side(name):
    return name.endswith(SIDE_FILES)


def _files(data):
    """Every file under the data directory, side files too, with the digest
    of its bytes."""
    out = {}
    for path in sorted(pathlib.Path(data).rglob("*")):
        if path.is_file():
            out[str(path.relative_to(data))] = hashlib.sha256(
                path.read_bytes()).hexdigest()
    return out


def _files_seen_from_outside(data):
    """`_files`, taken by a process of its own, for a test that has the
    ledger open. A process that closes any descriptor of a file gives up
    every lock it holds on that file, so reading the ledger or a side file
    here would take the open connection's locks away, and the next
    connection to close would take itself for the last one."""
    out = subprocess.run(
        [sys.executable, "-c", "import json, sys, test_tools_describe as t\n"
                               "print(json.dumps(t._files(sys.argv[1])))", data],
        cwd=str(pathlib.Path(__file__).resolve().parent), capture_output=True,
        text=True, check=True)
    return json.loads(out.stdout)


class Base(unittest.TestCase):
    """A ledger opened the way the server opens it, in a data directory of its
    own. The fixtures write through `self.conn`; `describe` asks through the
    real dispatcher."""

    MODE = ""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.data = self.dir.name
        env = mock.patch.dict(os.environ, {"CLAUDE_PLUGIN_DATA": self.data,
                                           ebmode.ENV_MODE_VAR: self.MODE})
        env.start()
        self.addCleanup(env.stop)
        ebmode._reset()
        self.addCleanup(ebmode._reset)
        self.conn = store.open_ledger(self.data)
        tools_read.CONN = self.conn
        self.addCleanup(self.close)

    def close(self):
        """Let go of the ledger, as a server that has exited has."""
        if tools_read.CONN is not None:
            tools_read.CONN = None
            self.conn.close()

    # --- fixtures -------------------------------------------------------
    def bank(self, sid=SESSION_ID, name="Rabobank",
             authorized="2026-08-01T09:14:22Z", closed=None):
        self.conn.execute(
            "INSERT INTO sessions(session_id, aspsp_name, country, psu_type,"
            " status, authorized_at, closed_at) VALUES (?,?,?,?,?,?,?)",
            (sid, name, "NL", "personal", "AUTHORIZED", authorized, closed))
        return tools_auth._consent_ref(sid)

    def account(self, aid, masked="NL01…6789", bank="Rabobank", label=None,
                sid=SESSION_ID, currency="EUR", name="Betaalrekening"):
        self.conn.execute(
            "INSERT INTO accounts(account_id, uid, session_id, iban_masked,"
            " name, currency, label, aspsp, category, included)"
            " VALUES (?,?,?,?,?,?,?,?,?,1)",
            (aid, "uid-" + aid, sid, masked, name, currency, label, bank,
             "personal"))
        return aid

    def tx(self, aid, ik, booking_date):
        self.conn.execute(
            "INSERT INTO transactions(account_id, identity_key, occurrence,"
            " booking_date, amount_minor, currency, direction, status, state)"
            " VALUES (?,?,0,?,100,'EUR','DBIT','BOOK','active')",
            (aid, ik, booking_date))

    def backup(self, reason="manual"):
        out = bank_feed_server.TOOLS["backup"]["fn"]({"reason": reason})
        return re.search(r"Backup ([0-9a-f]{16}) written", out).group(1)

    def index(self):
        return backups.paths_for(tools_read.ledger_path(self.conn)).index

    def rewrite(self, backup_id, ts=None, reason=None):
        """Give a backup's records another time or reason, as the index
        would hold them had it been taken then, or for that."""
        lines = []
        for line in self.index().read_text().splitlines():
            parts = line.split(" ")
            if parts[1:3] == ["backup", backup_id]:
                if ts:
                    parts[0] = ts
                if reason and parts[-1].startswith("reason="):
                    parts[-1] = "reason=" + reason
            lines.append(" ".join(parts) + "\n")
        self.index().write_text("".join(lines))

    def at_noon(self):
        """The clock stands at noon UTC on 23 Dec 2026."""
        clock = mock.patch.object(tools_read, "_now", return_value=datetime.datetime(
            2026, 12, 23, 12, 0, tzinfo=datetime.timezone.utc))
        clock.start()
        self.addCleanup(clock.stop)

    # --- the call -------------------------------------------------------
    def result(self, tool, arguments):
        """The MCP result of one describe call through the dispatcher."""
        resp = bank_feed_server.handle({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "describe_call",
                       "arguments": {"tool": tool, "arguments": arguments}}})
        return resp["result"]

    def describe(self, tool, **arguments):
        result = self.result(tool, arguments)
        self.assertNotIn("isError", result)
        text = result["content"][0]["text"]
        lines = casa_lines(text)
        self.assertIsNotNone(lines, "casa could not read: %r" % text)
        # Nothing the tool answered was dropped by casa's limits.
        self.assertEqual(len(lines), len(json.loads(text)["lines"]), text)
        return lines


class TestAccountCalls(Base):
    def test_a_labelled_account_is_named_with_its_bank_and_masked_iban(self):
        self.bank()
        self.account("acc1", label="Savings")
        for tool in ("forget_local_account", "label_account"):
            self.assertEqual(
                self.describe(tool, account_id="acc1"),
                [("Account", "Savings, Rabobank, NL01 … 6789")], tool)

    def test_an_account_without_a_label_is_named_by_bank_and_masked_iban(self):
        self.bank()
        self.account("acc1")
        self.assertEqual(self.describe("forget_local_account", account_id="acc1"),
                         [("Account", "Rabobank, NL01 … 6789")])

    def test_the_other_arguments_of_label_account_change_nothing(self):
        self.bank()
        self.account("acc1", label="Savings")
        self.assertEqual(
            self.describe("label_account", account_id="acc1", label="Other",
                          category="company", included=False),
            [("Account", "Savings, Rabobank, NL01 … 6789")])

    def test_the_bank_is_the_consent_s_when_the_account_row_has_none(self):
        self.bank(name="ABN AMRO")
        self.account("acc1", bank="")
        self.assertEqual(self.describe("forget_local_account", account_id="acc1"),
                         [("Account", "ABN AMRO, NL01 … 6789")])

    def test_the_masked_iban_is_the_one_the_ledger_s_writer_stores(self):
        self.bank()
        aid, _ = apply.upsert_account(
            self.conn, {"uid": "u1", "iban": LINKED_IBAN, "currency": "EUR",
                        "name": "Betaalrekening", "aspsp": "Rabobank"},
            SESSION_ID, store.local_secret(self.conn))
        (line,) = self.describe("forget_local_account", account_id=aid)
        self.assertEqual(line, ("Account", "Rabobank, %s … %s"
                                % (LINKED_IBAN[:4], LINKED_IBAN[-4:])))
        self.assertNotIn(LINKED_IBAN, line[1])

    def test_an_identifier_stored_unmasked_is_never_shown(self):
        # The writer stores a value of eight characters or fewer whole.
        self.bank()
        self.account("acc1", masked="12345678", label="Savings")
        (line,) = self.describe("forget_local_account", account_id="acc1")
        self.assertEqual(line, ("Account", "Savings, Rabobank"))
        for stored in ("1234…678", "12345…789", "…23456789", "NL01RABO0", "",
                       "1234…56789", "12 4…6789", "1234…67 9", "1234-6789"):
            self.conn.execute("UPDATE accounts SET iban_masked=?", (stored,))
            (line,) = self.describe("forget_local_account", account_id="acc1")
            self.assertEqual(line, ("Account", "Savings, Rabobank"), stored)

    def test_a_label_is_never_shown_alone(self):
        # `rename_account` needs no approval, so the label is whatever the
        # agent last wrote. With no fact beside it that the agent cannot
        # change, the card says nothing about the account.
        self.account("acc1", masked=None, bank="", label="Savings", sid=None,
                     currency=None, name=None)
        self.assertEqual(self.describe("forget_local_account", account_id="acc1"), [])
        self.assertEqual(self.describe("label_account", account_id="acc1"), [])

    def test_with_no_bank_and_no_iban_the_bank_s_own_facts_stand_in(self):
        self.account("acc1", masked=None, bank="", label="Savings", sid=None)
        self.assertEqual(self.describe("forget_local_account", account_id="acc1"),
                         [("Account", "Savings, EUR")])

    def test_two_accounts_with_one_label_are_told_apart(self):
        self.bank()
        self.account("acc1", masked="NL01…6789", label="Savings")
        self.account("acc2", masked="NL02…4321", label="Savings")
        one = self.describe("forget_local_account", account_id="acc1")
        two = self.describe("forget_local_account", account_id="acc2")
        self.assertEqual(one, [("Account", "Savings, Rabobank, NL01 … 6789")])
        self.assertEqual(two, [("Account", "Savings, Rabobank, NL02 … 4321")])

    def test_one_iban_in_two_currencies_is_told_apart_by_the_currency(self):
        self.bank()
        self.account("acc1", label="Travel", currency="EUR")
        self.account("acc2", label="Travel", currency="USD")
        self.account("acc3", masked="NL02…4321", label="Travel")
        self.assertEqual(self.describe("forget_local_account", account_id="acc1"),
                         [("Account", "Travel, Rabobank, NL01 … 6789, EUR")])
        self.assertEqual(self.describe("forget_local_account", account_id="acc2"),
                         [("Account", "Travel, Rabobank, NL01 … 6789, USD")])
        # An account nothing is mistaken for carries no more than it needs.
        self.assertEqual(self.describe("forget_local_account", account_id="acc3"),
                         [("Account", "Travel, Rabobank, NL02 … 4321")])

    def test_the_bank_s_own_account_name_is_the_last_fact_to_tell_apart(self):
        self.bank()
        self.account("acc1", name="Betaalrekening")
        self.account("acc2", name="Spaarrekening")
        self.assertEqual(self.describe("forget_local_account", account_id="acc2"),
                         [("Account", "Rabobank, NL01 … 6789, EUR, Spaarrekening")])

    def test_account_names_that_differ_at_their_end_are_shown_whole(self):
        # Two accounts at one bank whose identifiers mask to the same eight
        # characters, in one currency: the bank's own names tell them apart,
        # and they differ in their last letter.
        for tool in ("forget_local_account", "label_account"):
            self.account("acc1" + tool, sid=None,
                         name="Joint household savings account A")
            self.account("acc2" + tool, sid=None,
                         name="Joint household savings account B")
            self.assertEqual(
                self.describe(tool, account_id="acc1" + tool),
                [("Account", "Rabobank, NL01 … 6789, EUR, "
                             "Joint household savings account A")], tool)
            self.assertEqual(
                self.describe(tool, account_id="acc2" + tool),
                [("Account", "Rabobank, NL01 … 6789, EUR, "
                             "Joint household savings account B")], tool)
            self.conn.execute("DELETE FROM accounts")

    def test_a_label_and_a_bank_name_that_join_to_the_same_text(self):
        # "Home" + "Rabobank" and "Home, Rabobank" are one text once joined.
        # What is compared is the line as printed, so both get more facts.
        self.account("acc1", sid=None, label="Home",
                     name="Joint household savings account A")
        self.account("acc2", sid=None, bank="Home, Rabobank",
                     name="Joint household savings account B")
        one = self.describe("forget_local_account", account_id="acc1")
        two = self.describe("forget_local_account", account_id="acc2")
        self.assertEqual(one, [("Account", "Home, Rabobank, NL01 … 6789, EUR, "
                                           "Joint household savings account A")])
        self.assertEqual(two, [("Account", "Home, Rabobank, NL01 … 6789, EUR, "
                                           "Joint household savings account B")])

    def test_accounts_that_no_fact_tells_apart_say_so(self):
        # Every fact a line can carry is the same; the two differ only in
        # what the ledger does not show (here the bank's product).
        self.account("acc1", sid=None, name="Current")
        self.account("acc2", sid=None, name="Current")
        self.conn.execute("UPDATE accounts SET product='Current' WHERE account_id='acc1'")
        self.conn.execute("UPDATE accounts SET product='Savings' WHERE account_id='acc2'")
        for aid in ("acc1", "acc2"):
            self.assertEqual(
                self.describe("forget_local_account", account_id=aid),
                [("Account", "Rabobank, NL01 … 6789, EUR, Current "
                             "(another account reads like this)")], aid)
        self.account("acc3", sid=None, name="Current", label="Third")
        self.assertEqual(
            self.describe("forget_local_account", account_id="acc3"),
            [("Account", "Third, Rabobank, NL01 … 6789, EUR, Current "
                         "(another account reads like this)")])
        # An account that does read differently is not marked.
        self.account("acc4", sid=None, masked="NL02…4321", name="Current")
        self.assertEqual(self.describe("forget_local_account", account_id="acc4"),
                         [("Account", "Rabobank, NL02 … 4321")])

    def test_a_label_alone_never_tells_two_accounts_apart(self):
        # The label is the agent's to change without approval. Two accounts
        # whose facts read the same get more facts whatever their labels say.
        self.account("acc1", sid=None, label="Travel one", currency="EUR")
        self.account("acc2", sid=None, label="Travel two", currency="USD")
        self.assertEqual(self.describe("forget_local_account", account_id="acc1"),
                         [("Account", "Travel one, Rabobank, NL01 … 6789, EUR")])
        self.assertEqual(self.describe("forget_local_account", account_id="acc2"),
                         [("Account", "Travel two, Rabobank, NL01 … 6789, USD")])
        self.conn.execute("UPDATE accounts SET currency='EUR'")
        self.assertEqual(
            self.describe("forget_local_account", account_id="acc1"),
            [("Account", "Travel one, Rabobank, NL01 … 6789, EUR, Betaalrekening "
                         "(another account reads like this)")])

    def written(self, n, bank, currency, iban=None, name=None, sid=SESSION_ID):
        """An account as the ledger's own writer stores it. An identifier of
        eight characters or fewer is stored whole, and so never shown."""
        aid, _ = apply.upsert_account(
            self.conn, {"uid": str(n), "iban": iban or "short%d" % n,
                        "currency": currency, "aspsp": bank, "name": name},
            sid, store.local_secret(self.conn))
        return aid

    def test_accounts_that_stop_at_different_detail_do_not_read_the_same(self):
        # Two accounts at the bank "X" need their currency, and "X, EUR" is
        # also all a third account says, at a bank named "X, EUR". The third
        # is compared with the first as each is printed, not detail by detail.
        self.bank()
        ids = [self.written(n, bank, currency) for n, (bank, currency) in
               enumerate((("X", "EUR"), ("X", "USD"), ("X, EUR", "GBP")))]
        for tool in ("forget_local_account", "label_account"):
            self.assertEqual(
                [self.describe(tool, account_id=aid) for aid in ids],
                [[("Account", "X, EUR")], [("Account", "X, USD")],
                 [("Account", "X, EUR, GBP")]], tool)

    def test_a_bank_s_name_that_reads_like_another_account_s_currency(self):
        # The same, with a name for each account and a consent for each bank.
        self.bank(name="Bank")
        self.bank(sid=OTHER_SESSION_ID, name="Bank, EUR")
        ids = [self.written(0, "Bank", "EUR", iban="A", name="Main"),
               self.written(1, "Bank", "USD", iban="B", name="Main"),
               self.written(2, "Bank, EUR", "EUR", iban="C", name="Main",
                            sid=OTHER_SESSION_ID)]
        for tool in ("forget_local_account", "label_account"):
            self.assertEqual(
                [self.describe(tool, account_id=aid) for aid in ids],
                [[("Account", "Bank, EUR, Main")], [("Account", "Bank, USD")],
                 [("Account", "Bank, EUR, EUR")]], tool)

    def test_an_id_that_matches_nothing_says_so_and_is_not_an_error(self):
        self.bank()
        self.account("acc1")
        for tool in ("forget_local_account", "label_account"):
            self.assertEqual(self.describe(tool, account_id="nope"),
                             [("Account", "no account with this id")], tool)

    def test_a_missing_or_malformed_id_names_nothing(self):
        self.account("acc1")
        self.assertEqual(self.describe("forget_local_account"), [])
        for bad in (None, 7, ["acc1"], {"id": "acc1"}, ""):
            self.assertEqual(
                self.describe("forget_local_account", account_id=bad), [], bad)


class TestUnlinkBank(Base):
    def test_the_bank_and_the_accounts_on_that_consent(self):
        ref = self.bank()
        self.account("acc1", masked="NL01…6789", label="Savings")
        self.account("acc2", masked="NL02…4321")
        self.assertEqual(self.describe("unlink_bank", consent_ref=ref), [
            ("Bank", "Rabobank, consent of 1 Aug 2026"),
            ("Accounts", "Savings (NL01 … 6789), NL02 … 4321")])

    def test_two_consents_at_one_bank_are_told_apart(self):
        old = self.bank(sid=OTHER_SESSION_ID, authorized="2026-02-03T08:00:00Z")
        new = self.bank()
        self.account("acc1", label="Savings")
        self.assertEqual(self.describe("unlink_bank", consent_ref=old), [
            ("Bank", "Rabobank, consent of 3 Feb 2026"),
            ("Accounts", "none linked to this consent")])
        self.assertEqual(self.describe("unlink_bank", consent_ref=new), [
            ("Bank", "Rabobank, consent of 1 Aug 2026"),
            ("Accounts", "Savings (NL01 … 6789)")])

    def test_two_consents_of_one_day_are_told_apart_by_the_time(self):
        for first, second, shown in (
                ("2026-08-01T09:14:22Z", "2026-08-01T10:14:22Z", ("09:14", "10:14")),
                ("2026-08-01T09:00:00Z", "2026-08-01T17:00:00Z", ("09:00", "17:00"))):
            one = self.bank(authorized=first)
            two = self.bank(sid=OTHER_SESSION_ID, authorized=second)
            self.assertEqual(self.describe("unlink_bank", consent_ref=one), [
                ("Bank", "Rabobank, consent of 1 Aug 2026 %s UTC" % shown[0]),
                ("Accounts", "none linked to this consent")])
            self.assertEqual(self.describe("unlink_bank", consent_ref=two), [
                ("Bank", "Rabobank, consent of 1 Aug 2026 %s UTC" % shown[1]),
                ("Accounts", "none linked to this consent")])
            self.conn.execute("DELETE FROM sessions")

    def test_the_time_of_a_consent_is_shown_in_utc(self):
        one = self.bank(authorized="2026-08-01T00:30:00+02:00")
        self.bank(sid=OTHER_SESSION_ID, authorized="2026-07-31T09:00:00Z")
        self.assertEqual(self.describe("unlink_bank", consent_ref=one)[0],
                         ("Bank", "Rabobank, consent of 31 Jul 2026 22:30 UTC"))

    def test_consents_given_at_the_same_moment_say_so(self):
        one = self.bank()
        two = self.bank(sid=OTHER_SESSION_ID)
        for ref in (one, two):
            self.assertEqual(self.describe("unlink_bank", consent_ref=ref), [
                ("Bank", "Rabobank, consent of 1 Aug 2026 09:14 UTC "
                         "(another consent reads like this)"),
                ("Accounts", "none linked to this consent")])
        # A closed consent reads differently, and neither is marked.
        self.conn.execute("UPDATE sessions SET closed_at='2026-09-01T10:00:00Z'"
                          " WHERE session_id=?", (OTHER_SESSION_ID,))
        self.assertEqual(self.describe("unlink_bank", consent_ref=one)[0],
                         ("Bank", "Rabobank, consent of 1 Aug 2026"))
        self.assertEqual(self.describe("unlink_bank", consent_ref=two)[0],
                         ("Bank", "Rabobank, consent of 1 Aug 2026, already closed"))

    def test_a_long_bank_name_is_shown_whole_while_it_fits(self):
        east = self.bank(name="International Cooperative Savings Bank East")
        west = self.bank(sid=OTHER_SESSION_ID,
                         name="International Cooperative Savings Bank West")
        self.assertEqual(self.describe("unlink_bank", consent_ref=east), [
            ("Bank", "International Cooperative Savings Bank East, "
                     "consent of 1 Aug 2026"),
            ("Accounts", "none linked to this consent")])
        self.assertEqual(self.describe("unlink_bank", consent_ref=west), [
            ("Bank", "International Cooperative Savings Bank West, "
                     "consent of 1 Aug 2026"),
            ("Accounts", "none linked to this consent")])

    def test_one_iban_in_two_currencies_is_listed_with_its_currency(self):
        # Two consents of the same moment, each with one account, and the
        # two accounts are one IBAN in two currencies.
        one = self.bank()
        two = self.bank(sid=OTHER_SESSION_ID)
        self.account("acc1", currency="EUR", name="Current")
        self.account("acc2", currency="USD", name="Current", sid=OTHER_SESSION_ID)
        bank = ("Bank", "Rabobank, consent of 1 Aug 2026 09:14 UTC "
                        "(another consent reads like this)")
        self.assertEqual(self.describe("unlink_bank", consent_ref=one),
                         [bank, ("Accounts", "NL01 … 6789 EUR")])
        self.assertEqual(self.describe("unlink_bank", consent_ref=two),
                         [bank, ("Accounts", "NL01 … 6789 USD")])
        # On one consent, and labelled, the same.
        self.conn.execute("UPDATE accounts SET session_id=?, label='Travel'",
                          (SESSION_ID,))
        self.assertEqual(
            self.describe("unlink_bank", consent_ref=one)[1],
            ("Accounts", "Travel (NL01 … 6789 EUR), Travel (NL01 … 6789 USD)"))

    def test_listed_accounts_that_nothing_tells_apart_say_so(self):
        ref = self.bank()
        self.account("acc1")
        self.account("acc2", sid=None)
        self.assertEqual(
            self.describe("unlink_bank", consent_ref=ref)[1],
            ("Accounts", "NL01 … 6789 EUR (another account reads like this)"))

    def test_a_listed_account_without_a_currency_has_no_gap_in_its_place(self):
        # The same masked IBAN on another consent, so the list would say the
        # currency, and this account has none on record.
        ref = self.bank()
        self.bank(sid=OTHER_SESSION_ID, name="Other")
        self.account("acc1", label="Travel", currency=None)
        self.account("acc2", label="Travel", currency="USD", sid=OTHER_SESSION_ID)
        self.assertEqual(self.describe("unlink_bank", consent_ref=ref)[1],
                         ("Accounts", "Travel (NL01 … 6789)"))

    def test_a_currency_that_is_not_three_ascii_letters_is_not_shown(self):
        # The other consent's account has the same masked IBAN and a currency
        # of its own, so the list would say this one's currency if it had one.
        ref = self.bank()
        self.bank(sid=OTHER_SESSION_ID, name="Other")
        self.account("acc1")
        self.account("acc2", currency="EUR", sid=OTHER_SESSION_ID)
        for stored in ("éur",       # a letter, and not an ASCII one
                       "E-R",       # not a letter
                       "EU"):       # two letters
            with self.subTest(currency=stored):
                self.conn.execute("UPDATE accounts SET currency=?"
                                  " WHERE account_id='acc1'", (stored,))
                self.assertEqual(self.describe("unlink_bank", consent_ref=ref)[1],
                                 ("Accounts", "NL01 … 6789"))

    def test_a_consent_whose_bank_has_no_name_says_so(self):
        ref = self.bank(name="")
        self.assertEqual(self.describe("unlink_bank", consent_ref=ref), [
            ("Bank", "a bank whose name is not on record, consent of 1 Aug 2026"),
            ("Accounts", "none linked to this consent")])

    def test_a_consent_with_no_authorization_time_is_named_by_its_bank(self):
        ref = self.bank(authorized=None)
        self.assertEqual(self.describe("unlink_bank", consent_ref=ref), [
            ("Bank", "Rabobank"),
            ("Accounts", "none linked to this consent")])

    def test_a_label_in_the_list_is_whole_while_the_line_fits(self):
        ref = self.bank()
        self.account("acc1", masked="NL01…6789",
                     label="Household account for the groceries")
        self.account("acc2", masked="NL02…4321", label="Holiday savings, long term")
        self.assertEqual(
            self.describe("unlink_bank", consent_ref=ref)[1],
            ("Accounts", "Household account for the groceries (NL01 … 6789), "
                         "Holiday savings, long term (NL02 … 4321)"))

    def test_labels_in_the_list_give_way_before_any_account_does(self):
        ref = self.bank()
        for n in range(4):
            self.account("acc%d" % n, masked="NL0%d…000%d" % (n, n),
                         label="Label %d " % n + "x" * 40)
        (label, value) = self.describe("unlink_bank", consent_ref=ref)[1]
        self.assertLessEqual(len(value), VALUE_MAX)
        # Every account is still there, each under the start of its label.
        self.assertEqual(
            re.findall(r"Label (\d) x+… \((NL0\d … 000\d)\)", value),
            [(str(n), "NL0%d … 000%d" % (n, n)) for n in range(4)], value)
        self.assertNotIn("more", value)
        # With no room for labels, the accounts stay and the labels go.
        for n in range(4, 9):
            self.account("acc%d" % n, masked="NL0%d…000%d" % (n, n),
                         label="Label %d " % n + "x" * 40)
        (label, value) = self.describe("unlink_bank", consent_ref=ref)[1]
        self.assertEqual(value, ", ".join("NL0%d … 000%d" % (n, n)
                                          for n in range(9)))

    def test_with_too_little_room_for_every_label_none_is_shown(self):
        # Seven accounts leave each label room for one character. The label
        # "A" would fit in it and the others would not, and one account named
        # among six that are not reads as if only that one had a label.
        ref = self.bank()
        for n in range(7):
            self.account("acc%d" % n, masked="NL0%d…000%d" % (n, n),
                         label="Long" if n else "A")
        self.assertEqual(
            self.describe("unlink_bank", consent_ref=ref)[1],
            ("Accounts", "NL00 … 0000, NL01 … 0001, NL02 … 0002, NL03 … 0003, "
                         "NL04 … 0004, NL05 … 0005, NL06 … 0006"))

    def test_a_consent_already_closed_says_so(self):
        ref = self.bank(closed="2026-09-01T10:00:00Z")
        self.assertEqual(self.describe("unlink_bank", consent_ref=ref)[0],
                         ("Bank", "Rabobank, consent of 1 Aug 2026, already closed"))

    def test_withdrawn_at_bank_changes_nothing(self):
        ref = self.bank()
        self.assertEqual(
            self.describe("unlink_bank", consent_ref=ref, withdrawn_at_bank=True),
            self.describe("unlink_bank", consent_ref=ref))

    def test_a_label_on_the_accounts_line_stands_beside_its_masked_iban(self):
        ref = self.bank()
        self.account("acc1", masked=None, label="Savings")
        self.account("acc2", masked="12345678", label="Daily")
        self.assertEqual(self.describe("unlink_bank", consent_ref=ref)[1],
                         ("Accounts", "2 accounts"))
        self.account("acc3", masked="NL02…4321", label="Travel")
        self.assertEqual(self.describe("unlink_bank", consent_ref=ref)[1],
                         ("Accounts", "Travel (NL02 … 4321) and 2 more"))

    def test_a_reference_that_matches_nothing_says_so(self):
        self.bank()
        self.assertEqual(self.describe("unlink_bank", consent_ref="c0000000"),
                         [("Bank", "no consent with this reference")])

    def test_a_missing_or_malformed_reference_names_nothing(self):
        self.bank()
        self.assertEqual(self.describe("unlink_bank"), [])
        for bad in (None, 7, ["c1"], ""):
            self.assertEqual(self.describe("unlink_bank", consent_ref=bad), [], bad)

    def test_no_session_identifier_is_ever_shown(self):
        ref = self.bank()
        self.account("acc1")
        text = self.result("unlink_bank", {"consent_ref": ref})["content"][0]["text"]
        self.assertNotIn(SESSION_ID, text)


class TestRestoreBackup(Base):
    def stamp(self, backup_id):
        ts = backups.peek(backups.paths_for(
            tools_read.ledger_path(self.conn))).backups[backup_id]["ts"]
        when = datetime.datetime.strptime(ts, "%Y%m%dT%H%M%SZ")
        return "%d %s %s UTC" % (when.day, when.strftime("%b %Y"),
                                 when.strftime("%H:%M"))

    def test_two_backups_of_one_minute_are_told_apart_by_the_seconds(self):
        self.at_noon()
        self.account("acc1")
        one, two = self.backup(), self.backup()
        self.rewrite(one, ts="20261223T110001Z")
        self.rewrite(two, ts="20261223T110059Z")
        self.assertEqual(self.describe("restore_backup", backup_id=one), [(
            "Backup", "manual backup, 23 Dec 2026 11:00:01 UTC "
                      "(less than a day ago), 209 kB")])
        self.assertEqual(self.describe("restore_backup", backup_id=two), [(
            "Backup", "manual backup, 23 Dec 2026 11:00:59 UTC "
                      "(less than a day ago), 209 kB")])
        # A backup of another minute carries no seconds.
        other = self.backup()
        self.rewrite(other, ts="20261223T110500Z")
        self.assertEqual(self.describe("restore_backup", backup_id=other), [(
            "Backup", "manual backup, 23 Dec 2026 11:05 UTC "
                      "(less than a day ago), 209 kB")])

    def test_two_backups_of_one_second_say_so(self):
        self.at_noon()
        self.account("acc1", label="Alpha")
        one = self.backup()
        self.conn.execute("UPDATE accounts SET label='Bravo'")
        two = self.backup()
        for backup_id in (one, two):
            self.rewrite(backup_id, ts="20261223T111304Z")
            self.assertEqual(backups.peek(backups.paths_for(tools_read.ledger_path(
                self.conn))).backups[backup_id]["size"], 208896)
        for backup_id in (one, two):
            self.assertEqual(self.describe("restore_backup", backup_id=backup_id), [(
                "Backup", "manual backup, 23 Dec 2026 11:13:04 UTC "
                          "(less than a day ago), 209 kB "
                          "(another backup reads like this)")])

    def test_the_clock_is_read_once_for_an_answer(self):
        # Two backups a second apart, and the card is written as their first
        # day ends. Read at one instant both are less than a day old, read
        # the same, and get their seconds. A clock read again for each of
        # them could put one on each side of the day, so that the two lines
        # differ while they are compared and are the same once printed.
        self.account("acc1")
        one, two = self.backup(), self.backup()
        self.rewrite(one, ts="20261222T110001Z")
        self.rewrite(two, ts="20261222T110002Z")

        def at(second):
            return datetime.datetime(2026, 12, 23, 11, 0, second,
                                     tzinfo=datetime.timezone.utc)

        for backup_id, seconds in ((one, "01"), (two, "02")):
            with mock.patch.object(tools_read, "_now",
                                   side_effect=[at(0)] + [at(3)] * 40) as clock:
                self.assertEqual(self.describe("restore_backup", backup_id=backup_id), [(
                    "Backup", "manual backup, 22 Dec 2026 11:00:%s UTC "
                              "(less than a day ago), 209 kB" % seconds)])
            self.assertEqual(clock.call_count, 1)

    def test_a_long_workflow_name_is_shown_whole(self):
        self.at_noon()
        self.account("acc1")
        delta, gamma = self.backup(), self.backup()
        name = "monthly-reconciliation@vvvvvvvvvvvvvvvvvvvvv"
        self.rewrite(delta, ts="20261223T111304Z", reason="install:" + name + "Delta")
        self.rewrite(gamma, ts="20261223T111304Z", reason="install:" + name + "Gamma")
        self.assertEqual(self.describe("restore_backup", backup_id=delta), [(
            "Backup", "restore point of " + name + "Delta, 23 Dec 2026 11:13 UTC "
                      "(less than a day ago), 209 kB")])
        self.assertEqual(self.describe("restore_backup", backup_id=gamma), [(
            "Backup", "restore point of " + name + "Gamma, 23 Dec 2026 11:13 UTC "
                      "(less than a day ago), 209 kB")])

    def test_the_age_gives_way_before_the_workflow_name_is_cut(self):
        # The longest name a workflow can register under, and the longest
        # things a line says after it.
        self.at_noon()
        name = "a" * 24 + "@" + "1" * 31
        self.assertTrue(backups.reason_is_valid("install:" + name + "x"))
        one, two = self.backup(), self.backup()
        for backup_id, last in ((one, "x"), (two, "y")):
            self.rewrite(backup_id, ts="20261214T031000Z",
                         reason="install:" + name + last)
            backups.paths_for(tools_read.ledger_path(self.conn)).backup_file(
                backup_id).unlink()
        self.assertEqual(self.describe("restore_backup", backup_id=one), [(
            "Backup", "restore point of " + name + "x, 14 Dec 2026 03:10 UTC, "
                      "its file is gone")])
        self.assertEqual(self.describe("restore_backup", backup_id=two), [(
            "Backup", "restore point of " + name + "y, 14 Dec 2026 03:10 UTC, "
                      "its file is gone")])

    def test_when_the_backup_was_taken_why_and_how_large_it_is(self):
        self.account("acc1")
        backup_id = self.backup("manual")
        ((label, value),) = self.describe("restore_backup", backup_id=backup_id)
        self.assertEqual(label, "Backup")
        self.assertRegex(value, r"^manual backup, %s \(less than a day ago\), \d+ kB$"
                         % re.escape(self.stamp(backup_id)))

    def test_each_reason_is_said_in_words(self):
        weekly = self.backup("weekly")
        self.assertTrue(self.describe("restore_backup", backup_id=weekly)[0][1]
                        .startswith("weekly backup, "))
        self.account("acc1")
        bank_feed_server.TOOLS["forget_local_account"]["fn"]({"account_id": "acc1"})
        state = backups.peek(backups.paths_for(tools_read.ledger_path(self.conn)))
        (erasure,) = [op for op, b in state.backups.items()
                      if b["reason"] == backups.ERASURE_REASON]
        self.assertTrue(self.describe("restore_backup", backup_id=erasure)[0][1]
                        .startswith("backup taken before an erasure, "))

    def test_an_older_backup_says_how_old_it_is(self):
        backup_id = self.backup()
        index = backups.paths_for(tools_read.ledger_path(self.conn)).index
        old = (datetime.datetime.now(datetime.timezone.utc)
               - datetime.timedelta(days=9, hours=1))
        text = index.read_text()
        ts = backups.peek(backups.paths_for(
            tools_read.ledger_path(self.conn))).backups[backup_id]["ts"]
        index.write_text(text.replace(ts, old.strftime("%Y%m%dT%H%M%SZ")))
        value = self.describe("restore_backup", backup_id=backup_id)[0][1]
        self.assertIn(" (9 days ago), ", value)
        self.assertIn(old.strftime("%H:%M UTC"), value)

    def test_a_backup_dated_after_the_clock_says_no_age(self):
        self.at_noon()
        self.account("acc1")
        backup_id = self.backup()
        self.rewrite(backup_id, ts="20261224T110000Z")
        self.assertEqual(
            self.describe("restore_backup", backup_id=backup_id),
            [("Backup", "manual backup, 24 Dec 2026 11:00 UTC, 209 kB")])

    def test_a_backup_whose_size_is_unknown_keeps_its_reason_and_time(self):
        # A copy whose file could not be looked at is there as far as anyone
        # knows, with a size nobody could read.
        self.at_noon()
        backup_id = self.backup()
        self.rewrite(backup_id, ts="20261223T110000Z")
        with mock.patch.object(backups, "_presence", return_value=(True, None)):
            self.assertEqual(
                self.describe("restore_backup", backup_id=backup_id),
                [("Backup", "manual backup, 23 Dec 2026 11:00 UTC "
                            "(less than a day ago)")])

    def test_a_backup_whose_file_is_gone_says_so(self):
        backup_id = self.backup()
        backups.paths_for(tools_read.ledger_path(self.conn)).backup_file(
            backup_id).unlink()
        value = self.describe("restore_backup", backup_id=backup_id)[0][1]
        self.assertTrue(value.endswith(", its file is gone"), value)
        self.assertNotIn("kB", value)

    def test_a_backup_is_described_by_its_file_as_the_restore_goes_by_it(self):
        # Retention removes a copy and then records that it did, so a record
        # of a removal beside a file that is there is not something the
        # plugin writes. The restore goes by the file, and so does the line.
        backup_id = self.backup()
        with self.index().open("a") as handle:
            handle.write("%s prune %s done\n" % (backups.now_ts(), backup_id))
        state = backups.peek(backups.paths_for(tools_read.ledger_path(self.conn)))
        self.assertTrue(state.backups[backup_id]["pruned"])
        self.assertTrue(state.backups[backup_id]["present"])
        value = self.describe("restore_backup", backup_id=backup_id)[0][1]
        self.assertRegex(value, r", \d+ kB$")

    def test_a_workflow_s_restore_point_names_the_workflow(self):
        backup_id = self.backup()
        index = backups.paths_for(tools_read.ledger_path(self.conn)).index
        index.write_text(index.read_text().replace(
            "reason=manual", "reason=install:acct@1.0.0"))
        self.assertTrue(self.describe("restore_backup", backup_id=backup_id)[0][1]
                        .startswith("restore point of acct@1.0.0, "))

    def test_while_every_copy_is_being_erased_no_backup_is_described(self):
        backup_id = self.backup()
        index = backups.paths_for(tools_read.ledger_path(self.conn)).index
        with index.open("a") as handle:
            handle.write("%s erase %s pending\n"
                         % (backups.now_ts(), backups.new_op_id()))
        self.assertEqual(self.describe("restore_backup", backup_id=backup_id), [])

    def test_a_backup_taken_after_a_completed_erasure_is_described(self):
        self.at_noon()
        self.account("acc1")
        self.backup()
        erasure = backups.new_op_id()
        with self.index().open("a") as handle:
            for state in ("pending", "committed"):
                handle.write("%s erase %s %s\n" % (backups.now_ts(), erasure, state))
        backup_id = self.backup()
        self.rewrite(backup_id, ts="20261223T110000Z")
        # The erasure is still on record, and it is over.
        state = backups.peek(backups.paths_for(tools_read.ledger_path(self.conn)))
        self.assertEqual([(e["op_id"], e["state"]) for e in state.erasures],
                         [(erasure, "committed")])
        self.assertEqual(
            self.describe("restore_backup", backup_id=backup_id),
            [("Backup", "manual backup, 23 Dec 2026 11:00 UTC "
                        "(less than a day ago), 209 kB")])

    def test_an_id_that_matches_nothing_says_so(self):
        self.backup()
        for unknown in ("0123456789abcdef", "nope", "../../etc/passwd"):
            self.assertEqual(self.describe("restore_backup", backup_id=unknown),
                             [("Backup", "no backup with this id")], unknown)

    def test_with_no_backup_index_an_id_matches_nothing(self):
        self.assertEqual(
            self.describe("restore_backup", backup_id="0123456789abcdef"),
            [("Backup", "no backup with this id")])

    def test_an_unreadable_index_names_nothing(self):
        backup_id = self.backup()
        index = backups.paths_for(tools_read.ledger_path(self.conn)).index
        index.write_text("not an index\n")
        self.assertEqual(self.describe("restore_backup", backup_id=backup_id), [])

    def test_a_symlink_in_place_of_the_index_is_not_followed(self):
        backup_id = self.backup()
        elsewhere = tempfile.TemporaryDirectory()
        self.addCleanup(elsewhere.cleanup)
        moved = pathlib.Path(elsewhere.name, "index")
        self.index().rename(moved)
        self.index().symlink_to(moved)
        # The link leads to the whole index, and the backup is in it.
        self.assertIn(" backup %s committed\n" % backup_id, self.index().read_text())
        self.assertEqual(self.describe("restore_backup", backup_id=backup_id), [])
        self.assertTrue(self.index().is_symlink())

    def test_a_missing_or_malformed_id_names_nothing(self):
        self.assertEqual(self.describe("restore_backup"), [])
        for bad in (None, 7, ["x"], ""):
            self.assertEqual(self.describe("restore_backup", backup_id=bad), [], bad)

    def test_the_index_is_opened_for_reading_only(self):
        # An index this process may not write is still read.
        backup_id = self.backup()
        opened = []
        real = os.open

        def spy(path, flags, *more, **kw):
            if str(path) == str(self.index()):
                opened.append(flags)
            return real(path, flags, *more, **kw)

        os.chmod(self.index(), 0o400)
        with mock.patch.object(backups.os, "open", spy):
            value = self.describe("restore_backup", backup_id=backup_id)[0][1]
        self.assertTrue(value.startswith("manual backup, "), value)
        self.assertEqual([flags & os.O_ACCMODE for flags in opened], [os.O_RDONLY])
        self.assertEqual(self.index().stat().st_mode & 0o777, 0o400)

    def test_the_index_is_read_while_another_call_holds_its_lock(self):
        # A backup, a restore or a listing holds the index lock exclusively
        # while it works. The description neither waits for it nor takes it.
        backup_id = self.backup()
        index = self.index()
        self.close()            # the worker below opens the ledger itself
        before = index.read_bytes()
        held = os.open(index, os.O_RDWR)
        self.addCleanup(os.close, held)
        fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
        answered = []
        worker = threading.Thread(daemon=True, target=lambda: answered.append(
            self.result("restore_backup", {"backup_id": backup_id})))
        worker.start()
        worker.join(5)
        waiting = worker.is_alive()
        fcntl.flock(held, fcntl.LOCK_UN)
        worker.join(15)
        self.assertFalse(waiting, "the description waited on the index lock")
        ((label, value),) = casa_lines(answered[0]["content"][0]["text"])
        self.assertTrue(value.startswith("manual backup, "), value)
        self.assertEqual(index.read_bytes(), before)
        # ... and the holder could have taken it again at once: nothing of
        # the description is left on the lock.
        fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_a_torn_last_record_leaves_the_complete_records_readable(self):
        # A record whose line never got its end is not a record. The complete
        # ones before it are answered as they stand, and nothing is cut.
        one = self.backup()
        whole = self.index().read_text()
        lines = whole.splitlines(keepends=True)
        self.assertIn(" backup %s committed" % one, lines[-1])
        pending = lines[-2]
        self.assertIn(" backup %s pending reason=manual" % one, pending)
        other = "0123456789abcdef"
        for torn, expected_one in (
                # the terminal record of the backup itself, half written
                ("".join(lines[:-1]) + lines[-1][:9], "manual backup, "),
                # a whole second record, short of its line end only
                (whole + pending.replace(one, other).rstrip("\n"), "manual backup, "),
                # a few bytes of anything
                (whole + "2026", "manual backup, ")):
            self.index().write_text(torn)
            value = self.describe("restore_backup", backup_id=one)[0][1]
            self.assertTrue(value.startswith(expected_one), (torn, value))
            self.assertEqual(self.describe("restore_backup", backup_id=other),
                             [("Backup", "no backup with this id")], torn)
            self.assertEqual(self.index().read_text(), torn)
        # The first record torn: the index holds no record at all.
        header = lines[0]
        self.index().write_text(header + pending.rstrip("\n"))
        self.assertEqual(self.describe("restore_backup", backup_id=one),
                         [("Backup", "no backup with this id")])

    def test_an_index_with_a_complete_line_that_does_not_parse_names_nothing(self):
        backup_id = self.backup()
        whole = self.index().read_text()
        for broken in (whole + "not a record\n",
                       whole + whole.splitlines(keepends=True)[-1],
                       whole.replace("reason=manual", "reason=")):
            self.index().write_text(broken)
            self.assertEqual(self.describe("restore_backup", backup_id=backup_id),
                             [], broken)
            self.assertEqual(self.index().read_text(), broken)

    def test_describing_a_backup_settles_nothing(self):
        # A backup whose record is still `pending` is settled by the next
        # call that uses the index. This one only looks.
        backup_id = self.backup()
        index = backups.paths_for(tools_read.ledger_path(self.conn)).index
        lines = index.read_text().splitlines(keepends=True)
        self.assertIn(" committed", lines[-1])
        index.write_text("".join(lines[:-1]))
        before = index.read_bytes()
        value = self.describe("restore_backup", backup_id=backup_id)[0][1]
        self.assertTrue(value.startswith("manual backup, "), value)
        self.assertEqual(index.read_bytes(), before)


class TestPurge(Base):
    def setUp(self):
        super().setUp()
        self.account("acc1")
        for n, day in enumerate(("2023-12-31", "2024-01-01", "2024-06-30",
                                 "2025-03-01")):
            self.tx("acc1", "ik%d" % n, day)

    def test_a_dated_purge_says_how_much_of_the_ledger_is_before_the_date(self):
        self.assertEqual(
            self.describe("purge", before_date="2024-07-01", user_work="keep"),
            [("Transactions", "3 of 4 booked before 2024-07-01")])
        # The date itself is not before the date, as in the purge.
        self.assertEqual(
            self.describe("purge", before_date="2024-01-01", user_work="erase"),
            [("Transactions", "1 of 4 booked before 2024-01-01")])

    def test_both_counts_are_of_one_state_of_the_ledger(self):
        # The agent's own server books a transaction while the line is
        # written: before every statement the lookup runs after its first.
        # The line is how the ledger stood at one moment, not "5 of 4".
        test, opened = self, tools_describe._ledger

        class Between:
            def __init__(self):
                self.conn, self.statements = opened(), 0

            def execute(self, sql, *parameters):
                if self.statements:
                    test.tx("acc1", "late%d" % self.statements, "2023-01-01")
                self.statements += 1
                return self.conn.execute(sql, *parameters)

            def close(self):
                self.conn.close()

        with mock.patch.object(tools_describe, "_ledger", Between):
            self.assertEqual(
                self.describe("purge", before_date="2026-01-01", user_work="keep"),
                [("Transactions", "4 of 4 booked before 2026-01-01")])

    def test_a_date_before_everything_says_none(self):
        self.assertEqual(
            self.describe("purge", before_date="2019-01-01", user_work="keep"),
            [("Transactions", "none of 4 booked before 2019-01-01")])

    def test_the_whole_ledger_says_how_many(self):
        self.assertEqual(self.describe("purge", before_date="all", user_work="keep"),
                         [("Transactions", "all 4 in the ledger")])

    def test_large_counts_are_grouped(self):
        self.conn.execute("BEGIN")
        for n in range(1300):
            self.tx("acc1", "bulk%d" % n, "2022-05-05")
        self.conn.execute("COMMIT")
        self.assertEqual(
            self.describe("purge", before_date="2023-01-01", user_work="keep"),
            [("Transactions", "1,300 of 1,304 booked before 2023-01-01")])

    def test_a_date_the_purge_refuses_names_nothing(self):
        for bad in ("2024-07-01T00:00:00Z", "20240701", "2024-13-40", "", None,
                    7, "ALL"):
            self.assertEqual(
                self.describe("purge", before_date=bad, user_work="keep"), [], bad)

    def test_an_empty_ledger_names_nothing(self):
        self.conn.execute("DELETE FROM transactions")
        self.assertEqual(
            self.describe("purge", before_date="all", user_work="keep"), [])


class TestCallsWithNothingToName(Base):
    def test_the_calls_that_take_no_record(self):
        self.bank()
        self.account("acc1", label="Savings")
        for tool in ("delete_all_data", "delete_data_keep_signins",
                     "accept_app_reregistration"):
            self.assertEqual(self.describe(tool), [], tool)

    def test_a_tool_it_does_not_know(self):
        self.account("acc1")
        for tool in ("list_accounts", "rename_account", "describe_call",
                     "no_such_tool", "", "FORGET_LOCAL_ACCOUNT"):
            self.assertEqual(self.describe(tool, account_id="acc1"), [], tool)

    def test_arguments_of_another_shape(self):
        self.account("acc1")
        for arguments in ({}, {"tool": "forget_local_account"},
                          {"tool": "forget_local_account", "arguments": None},
                          {"tool": "forget_local_account", "arguments": "acc1"},
                          {"tool": "forget_local_account", "arguments": ["acc1"]},
                          {"tool": 7, "arguments": {"account_id": "acc1"}},
                          {"tool": ["forget_local_account"],
                           "arguments": {"account_id": "acc1"}},
                          {"arguments": {"account_id": "acc1"}}):
            resp = bank_feed_server.handle({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "describe_call", "arguments": arguments}})
            self.assertEqual(casa_lines(resp["result"]["content"][0]["text"]),
                             [], arguments)

    def test_every_protected_tool_of_the_manifest_is_decided(self):
        # casa asks about every protected call, so a tool added to the
        # manifest has to be given lines or listed as having none.
        manifest = json.loads(PLUGIN_JSON.read_text())
        protected = {p["name"] for p in manifest["casa"]["protectedTools"]}
        self.assertEqual(
            set(tools_describe.DESCRIBERS) | tools_describe.NOTHING_TO_NAME,
            protected)
        self.assertEqual(
            set(tools_describe.DESCRIBERS) & tools_describe.NOTHING_TO_NAME, set())


class TestLimits(Base):
    """casa drops a line over its limits whole, so the tool shortens, and
    keeps the part that tells the record apart."""

    def test_a_long_label_is_cut_and_the_bank_and_iban_stay_whole(self):
        self.bank()
        self.account("acc1", label="L" * 250)
        ((label, value),) = self.describe("forget_local_account", account_id="acc1")
        self.assertLessEqual(len(value), VALUE_MAX)
        self.assertTrue(value.endswith("…, Rabobank, NL01 … 6789"), value)
        self.assertTrue(value.startswith("LLLL"))

    def test_nothing_is_cut_while_the_whole_value_fits(self):
        bank = "International Cooperative Savings Bank East"
        name = "Joint household savings account, quarterly"
        self.account("acc1", sid=None, bank=bank, name=name, label="Home")
        self.account("acc2", sid=None, bank=bank, name="Other")
        ((label, value),) = self.describe("forget_local_account", account_id="acc1")
        self.assertEqual(value, "Home, %s, NL01 … 6789, EUR, %s" % (bank, name))
        self.assertLessEqual(len(value), VALUE_MAX)

    def test_the_label_goes_before_any_fact_is_cut(self):
        bank = "International Cooperative Savings Bank East"
        name = "Joint household savings account, quarterly"
        self.account("acc1", sid=None, bank=bank, name=name,
                     label="The account we opened together")
        self.account("acc2", sid=None, bank=bank, name="Other")
        self.assertEqual(len("The account we opened together, %s, NL01 … 6789, "
                             "EUR, %s" % (bank, name)), 137)
        ((label, value),) = self.describe("forget_local_account", account_id="acc1")
        self.assertEqual(value, "The account…, %s, NL01 … 6789, EUR, %s"
                         % (bank, name))
        self.assertLessEqual(len(value), VALUE_MAX)

    def test_long_facts_are_cut_the_longest_first_and_the_iban_stays_whole(self):
        self.bank(name="B" * 300)
        self.account("acc1", bank="B" * 300, label="L" * 250, name="N" * 200)
        self.account("acc2", bank="B" * 300, label="L" * 250, name="M" * 200)
        for aid, initial in (("acc1", "N"), ("acc2", "M")):
            ((label, value),) = self.describe("forget_local_account", account_id=aid)
            self.assertEqual(value, "%s…, NL01 … 6789, EUR, %s…"
                             % ("B" * 49, initial * 49))
            self.assertEqual(len(value), VALUE_MAX)
        # A fact that is not the longest is not touched.
        self.conn.execute("UPDATE accounts SET name='Spaarrekening'"
                          " WHERE account_id='acc2'")
        ((label, value),) = self.describe("forget_local_account", account_id="acc2")
        self.assertEqual(value, "%s…, NL01 … 6789, EUR, Spaarrekening" % ("B" * 86))
        self.assertEqual(len(value), VALUE_MAX)

    def test_what_is_compared_is_the_text_after_it_was_shortened(self):
        # The two names differ in their last letter, and a cut that makes
        # the value fit takes that letter away: the lines read the same, and
        # say so.
        for aid, last in (("acc1", "A"), ("acc2", "B")):
            self.account(aid, sid=None, bank="B" * 80, name="N" * 80 + last)
        values = [self.describe("forget_local_account", account_id=aid)[0][1]
                  for aid in ("acc1", "acc2")]
        self.assertEqual(values[0], values[1])
        self.assertEqual(values[0], "%s…, NL01 … 6789, EUR, %s… "
                         "(another account reads like this)"
                         % ("B" * 32, "N" * 32))
        self.assertEqual(len(values[0]), VALUE_MAX)

    def test_four_long_names_that_shorten_to_one_text_all_say_so(self):
        # Four accounts whose names differ in their last letter, two and
        # two. Whole, each line reads like one other; with the room the
        # note takes, the letter is cut and all four read the same. The note
        # is as true of four as of two.
        self.bank(name="Bank")
        secret = store.local_secret(self.conn)
        ids = []
        for n, last in enumerate("AABB"):
            aid, _ = apply.upsert_account(
                self.conn, {"uid": "u%d" % n, "iban": "NL01%d6789" % n,
                            "currency": "EUR", "aspsp": "Bank",
                            "name": "N" * 70 + last}, SESSION_ID, secret)
            ids.append(aid)
        for tool in ("forget_local_account", "label_account"):
            for aid in ids:
                ((label, value),) = self.describe(tool, account_id=aid)
                self.assertEqual(value, "Bank, NL01 … 6789, EUR, %s… "
                                 "(another account reads like this)" % ("N" * 61))
                self.assertEqual(len(value), VALUE_MAX)

    def test_four_long_bank_names_that_shorten_to_one_text_all_say_so(self):
        refs = [self.bank(sid=str(n), name="B" * 62 + last)
                for n, last in enumerate("AABB")]
        for ref in refs:
            bank = self.describe("unlink_bank", consent_ref=ref)[0]
            self.assertEqual(bank, ("Bank", "%s…, consent of 1 Aug 2026 09:14 UTC "
                                            "(another consent reads like this)"
                                    % ("B" * 52)))
            self.assertEqual(len(bank[1]), VALUE_MAX)

    def test_many_accounts_on_a_consent_are_counted_past_what_fits(self):
        ref = self.bank(name="B" * 300)
        for n in range(40):
            self.account("acc%02d" % n, masked="NL%02d…%04d" % (n, n),
                         label="Label %d " % n + "x" * 60)
        bank, accounts = self.describe("unlink_bank", consent_ref=ref)
        self.assertEqual(bank[1], "B" * 96 + "…, consent of 1 Aug 2026")
        self.assertEqual(len(bank[1]), VALUE_MAX)
        # The labels went first, then the accounts that do not fit.
        self.assertEqual(accounts[1], ", ".join(
            "NL%02d … %04d" % (n, n) for n in range(8)) + " and 32 more")
        self.assertLessEqual(len(accounts[1]), VALUE_MAX)

    def test_a_value_over_the_limit_is_cut_whatever_built_it(self):
        line = tools_describe._line("Account", "v" * 300)
        self.assertEqual(line, {"label": "Account", "value": "v" * 119 + "…"})
        self.assertEqual(tools_describe._line("Account", "v" * 120)["value"],
                         "v" * 120)

    def test_every_answer_is_within_casa_s_limits_as_answered(self):
        ref = self.bank(name="B" * 300)
        for n in range(12):
            self.account("acc%02d" % n, masked="NL%02d…%04d" % (n, n),
                         bank="B" * 300, label="L" * 250, name="N" * 250)
        backup_id = self.backup()
        calls = [("forget_local_account", {"account_id": "acc00"}),
                 ("label_account", {"account_id": "acc00"}),
                 ("unlink_bank", {"consent_ref": ref}),
                 ("restore_backup", {"backup_id": backup_id}),
                 ("purge", {"before_date": "all", "user_work": "keep"})]
        for tool, arguments in calls:
            text = self.result(tool, arguments)["content"][0]["text"]
            rows = json.loads(text)["lines"]
            self.assertLessEqual(len(rows), LINES_MAX, tool)
            for row in rows:
                self.assertEqual(sorted(row), ["label", "value"], tool)
                self.assertTrue(1 <= len(row["label"]) <= LABEL_MAX, row)
                self.assertTrue(1 <= len(row["value"]) <= VALUE_MAX, row)

    def test_values_are_one_line_of_plain_text(self):
        # A bank's text is whatever the bank sent. casa spells out a control
        # or direction character as six characters, which could push a
        # value past the limit, so none is answered.
        hostile = "Ra\u202ebo\x00ba\nnk\u2028 \t N.V.\x7f\u200f"
        ref = self.bank(name=hostile)
        self.account("acc1", bank=hostile, label="Sav\ning\u202es", name="x\ry")
        self.account("acc2", bank=hostile, label="Sav\ning\u202es", name="x\rz")
        for tool, arguments in (("forget_local_account", {"account_id": "acc1"}),
                                ("unlink_bank", {"consent_ref": ref})):
            text = self.result(tool, arguments)["content"][0]["text"]
            for row in json.loads(text)["lines"]:
                for part in (row["label"], row["value"]):
                    self.assertTrue(part.isprintable(), part)
                    self.assertEqual(part, " ".join(part.split()), part)
        self.assertEqual(
            self.describe("forget_local_account", account_id="acc1"),
            [("Account", "Sav ing s, Ra bo ba nk N.V., NL01 … 6789, EUR, x y")])


class TestNoTwoRecordsReadAlikeUnremarked(Base):
    """The property the lines are built to have, held over generated sets of
    records instead of the cases somebody thought of: of all the records of
    one kind in the store, two whose lines print the same value both end
    with the note that says another record reads like it. The value is the
    one casa shows, after cleaning, fitting and the note.

    A set is three to five records. A field is built from a few pieces: the
    separators the lines themselves are built with, text a line could be
    mistaken for, nothing at all, and long runs that end near and past what
    a value holds and differ in their last character. Most fields are drawn
    from two texts the set shares, and most records are made from an
    earlier record of the set with one thing changed, so that records are
    equal and nearly equal far more often than chance would make them. One
    of the changes folds a fact into the field before it, as a bank named
    "X, EUR" reads like the bank "X" followed by the currency: such a record
    says at its first level what the other says at a later one."""

    SEED = 20261223
    SETS = 300

    NOTE = {kind: " (another %s reads like this)" % kind
            for kind in ("account", "consent", "backup")}

    PIECES = ("X", "X", "Y", "x", ", ", ", ", " (", ")", "…", " ", "EUR", "USD",
              "NL01 … 6789", "consent of 1 Aug 2026", "09:14 UTC", "already closed",
              "(another account reads like this)",
              "(another consent reads like this)")

    #: An identifier as the bank gives it (`%d` keeps two accounts from being
    #: one), and what a line shows of it. The writer masks an identifier of
    #: nine characters or more and stores a shorter one whole, never shown.
    IDENTIFIERS = {"NL01%d6789": "NL01 … 6789", "NL02%d4321": "NL02 … 4321",
                   "s%d": ""}

    #: When a consent was given, and what a line says of it at its second
    #: level.
    GIVEN = {"2026-08-01T09:14:22Z": "consent of 1 Aug 2026 09:14 UTC",
             "2026-08-01T09:14:50Z": "consent of 1 Aug 2026 09:14 UTC",
             "2026-08-01T17:00:00Z": "consent of 1 Aug 2026 17:00 UTC",
             "2026-08-02T09:14:22Z": "consent of 2 Aug 2026 09:14 UTC",
             None: ""}

    CURRENCIES = ("EUR", "EUR", "USD", "eur", "", "EU")

    def text(self, rng):
        roll = rng.random()
        if roll < 0.15:
            return ""
        if roll < 0.35:
            return (rng.choice("BN") * rng.choice((40, 85, 86, 87, 119, 120, 121, 130))
                    + rng.choice(("", "A", "B")))
        return "".join(rng.choice(self.PIECES) for _ in range(rng.randint(1, 3)))

    def drawn(self, rng, shared):
        return rng.choice(shared) if rng.random() < 0.7 else self.text(rng)

    def fresh(self, rng, shared):
        return {"consent_bank": self.drawn(rng, shared),
                "authorized": rng.choice(list(self.GIVEN)),
                "closed": rng.choice((None, None, "2026-09-01T10:00:00Z")),
                "identifier": rng.choice(list(self.IDENTIFIERS)),
                "currency": rng.choice(self.CURRENCIES),
                "bank": self.drawn(rng, shared),
                "name": self.drawn(rng, shared),
                "label": self.drawn(rng, shared)}

    def varied(self, rng, earlier, shared):
        """An earlier record of the set with one thing about its account
        changed and one thing about its consent."""
        record = dict(earlier)
        change = rng.choice(("nothing", "currency", "currency", "label", "name",
                             "identifier", "fold", "fold"))
        if change == "currency":
            record["currency"] = rng.choice(self.CURRENCIES)
        elif change == "label":
            record["label"] = self.drawn(rng, shared)
        elif change == "name":
            record["name"] = record["name"][:-1] + rng.choice("AB")
        elif change == "identifier":
            record["identifier"] = rng.choice(list(self.IDENTIFIERS))
        elif change == "fold":
            # The bank's name takes in what the earlier record's line says
            # after it: the masked IBAN, the currency, the account's name.
            facts = [record["bank"].strip() or record["consent_bank"],
                     self.IDENTIFIERS[record["identifier"]],
                     record["currency"].upper(), record["name"]]
            taken = rng.randint(2, 4)
            record["bank"] = ", ".join(fact for fact in facts[:taken] if fact)
            record["identifier"] = "s%d"
            if taken > 2:
                record["currency"] = rng.choice(self.CURRENCIES) if taken == 3 else ""
            if taken > 3:
                record["name"] = self.drawn(rng, shared)
        change = rng.choice(("nothing", "nothing", "time", "closed", "fold", "fold"))
        if change == "time":
            record["authorized"] = rng.choice(list(self.GIVEN))
        elif change == "closed":
            record["closed"] = rng.choice((None, "2026-09-01T10:00:00Z"))
        elif change == "fold" and record["authorized"]:
            said = self.GIVEN[record["authorized"]]
            record["consent_bank"] += ", " + rng.choice((said, said[:-10]))
            record["authorized"] = None
        return record

    def alike(self, kind, values, why):
        """`values` are the printed values of the records of one kind, None
        for a record that got no line."""
        records = collections.defaultdict(list)
        for n, value in enumerate(values):
            if value is not None:
                records[value].append(n)
        for value, same in records.items():
            if len(same) > 1:
                self.assertTrue(
                    value.endswith(self.NOTE[kind]),
                    "records %s print %r with no note. %s" % (same, value, why))

    def same_facts(self, kind, values, facts, why):
        """A label is the agent's word: records whose facts are the same
        carry the note whatever their labels say."""
        records = collections.defaultdict(list)
        for n, value in enumerate(values):
            if value is not None:
                records[facts[n]].append(n)
        for same in records.values():
            for n in same if len(same) > 1 else ():
                self.assertTrue(
                    values[n].endswith(self.NOTE[kind]),
                    "record %d of %s differs from the others by its label alone "
                    "and prints %r. %s" % (n, same, values[n], why))

    def test_accounts_consents_and_the_accounts_listed_on_a_consent(self):
        rng = random.Random(self.SEED)
        secret = store.local_secret(self.conn)
        for number in range(self.SETS):
            shared = [self.text(rng) for _ in range(2)]
            records = []
            for n in range(rng.randint(3, 5)):
                if records and rng.random() < 0.65:
                    records.append(self.varied(rng, rng.choice(records), shared))
                else:
                    records.append(self.fresh(rng, shared))
            self.conn.execute("BEGIN")
            self.conn.execute("DELETE FROM accounts")
            self.conn.execute("DELETE FROM sessions")
            for n, record in enumerate(records):
                # One consent for each account, so that the list of a
                # consent's accounts is that account's entry.
                record["sid"] = "consent-%d" % n
                record["ref"] = self.bank(
                    sid=record["sid"], name=record["consent_bank"],
                    authorized=record["authorized"], closed=record["closed"])
                record["id"], _ = apply.upsert_account(
                    self.conn, {"uid": "uid-%d" % n,
                                "iban": record["identifier"] % n,
                                "currency": record["currency"],
                                "name": record["name"], "aspsp": record["bank"]},
                    record["sid"], secret)
                if record["label"]:
                    bank_feed_server.TOOLS["rename_account"]["fn"](
                        {"account_id": record["id"], "label": record["label"]})
            self.conn.execute("COMMIT")
            why = "seed %d, set %d: %r" % (self.SEED, number, records)

            accounts, banks, entries = [], [], []
            for record in records:
                lines = self.describe("forget_local_account", account_id=record["id"])
                self.assertIn([label for label, _ in lines], ([], ["Account"]), why)
                accounts.append(lines[0][1] if lines else None)
                lines = self.describe("unlink_bank", consent_ref=record["ref"])
                self.assertEqual([label for label, _ in lines],
                                 ["Bank", "Accounts"], why)
                banks.append(lines[0][1])
                masked = bool(self.IDENTIFIERS[record["identifier"]])
                self.assertEqual(lines[1][1] != "1 account", masked, why)
                entries.append(lines[1][1] if masked else None)
            self.alike("account", accounts, why)
            self.alike("consent", banks, why)
            self.alike("account", entries, why)
            self.same_facts("account", accounts, [
                (r["bank"].strip() or r["consent_bank"], r["identifier"],
                 r["currency"], r["name"]) for r in records], why)
            self.same_facts("account", entries, [
                (r["identifier"], r["currency"]) for r in records], why)

            # All of them on one consent: one line that lists them, and it
            # fits (`describe` holds that casa dropped nothing).
            self.conn.execute("UPDATE accounts SET session_id=?", (records[0]["sid"],))
            lines = self.describe("unlink_bank", consent_ref=records[0]["ref"])
            self.assertEqual([label for label, _ in lines], ["Bank", "Accounts"], why)

    def test_backups(self):
        rng = random.Random(self.SEED)
        self.at_noon()
        paths = backups.paths_for(tools_read.ledger_path(self.conn))
        taken = [self.backup() for _ in range(5)]
        header = self.index().read_text().splitlines(keepends=True)[0]
        workflow = "a" * 24 + "@" + "1" * 31
        self.assertTrue(backups.reason_is_valid("install:" + workflow + "x"))
        for number in range(self.SETS):
            index, records = [header], []
            for backup_id in rng.sample(taken, rng.randint(3, 5)):
                record = {
                    "id": backup_id,
                    # One second, one minute, one hour, and either side of
                    # a day before the clock.
                    "ts": rng.choice((
                        "20261223T110001Z", "20261223T110001Z", "20261223T110059Z",
                        "20261223T110500Z", "20261222T130001Z", "20261222T110001Z")),
                    "reason": rng.choice((
                        "manual", "manual", "weekly", backups.ERASURE_REASON,
                        "install:acct@1.0.0", "install:" + workflow + "x",
                        "install:" + workflow + "x", "install:" + workflow + "y")),
                    # None: the file is gone. Two of the sizes are one
                    # number of kilobytes once printed.
                    "size": rng.choice((None, 0, 999, 208896, 208896, 209000, 1500000)),
                }
                index += ["%(ts)s backup %(id)s pending reason=%(reason)s\n" % record,
                          "%(ts)s backup %(id)s committed\n" % record]
                # Nothing opens a backup to describe it, so any file of
                # that size stands for one.
                paths.backup_file(backup_id).unlink(missing_ok=True)
                if record["size"] is not None:
                    with paths.backup_file(backup_id).open("wb") as copy:
                        copy.truncate(record["size"])
                records.append(record)
            self.index().write_text("".join(index))
            why = "seed %d, set %d: %r" % (self.SEED, number, records)
            values = []
            for record in records:
                lines = self.describe("restore_backup", backup_id=record["id"])
                self.assertEqual([label for label, _ in lines], ["Backup"], why)
                values.append(lines[0][1])
            self.alike("backup", values, why)


class TestItOnlyReads(Base):
    def populate(self):
        ref = self.bank()
        self.account("acc1", label="Savings")
        self.tx("acc1", "ik1", "2024-01-01")
        backup_id = self.backup()
        return [("forget_local_account", {"account_id": "acc1"}),
                ("label_account", {"account_id": "acc1", "included": False}),
                ("unlink_bank", {"consent_ref": ref}),
                ("restore_backup", {"backup_id": backup_id}),
                ("purge", {"before_date": "all", "user_work": "erase"}),
                ("delete_all_data", {}),
                ("delete_data_keep_signins", {}),
                ("accept_app_reregistration", {}),
                ("forget_local_account", {"account_id": "nope"})]

    def test_the_ledger_and_the_backup_index_keep_their_bytes(self):
        calls = self.populate()
        index = backups.paths_for(tools_read.ledger_path(self.conn)).index.name
        self.close()
        ledger = store.db_filename()
        sides = {ledger + suffix for suffix in SIDE_FILES}
        before = _files(self.data)
        # A ledger its last process closed has no side file beside it.
        self.assertEqual([name for name in before if _side(name)], [])
        self.assertTrue(any(".backups/" in name for name in before), before)
        for tool, arguments in calls:
            self.assertIsNotNone(
                casa_lines(self.result(tool, arguments)["content"][0]["text"]))
            after = _files(self.data)
            self.assertEqual(after[ledger], before[ledger], tool)
            self.assertEqual(after[index], before[index], tool)
            # No other file changed, appeared or went. The two side files
            # are left out of that comparison (`SIDE_FILES` says why): they
            # may come and go, and nothing else may.
            self.assertEqual({name: digest for name, digest in after.items()
                              if name not in sides}, before, tool)
            for name in sides & set(after):
                path = pathlib.Path(self.data, name)
                # As private as the ledger, and the log holds no page: a
                # reader has nothing to put in it.
                self.assertEqual(path.stat().st_mode & 0o777, 0o600, name)
                if name.endswith("-wal"):
                    self.assertEqual(path.stat().st_size, 0, tool)

    def test_the_ledger_is_opened_so_that_it_cannot_be_written(self):
        self.account("acc1")
        conn = tools_describe._ledger()
        self.addCleanup(conn.close)
        self.assertEqual(
            conn.execute("SELECT COUNT(*) FROM accounts").fetchone()[0], 1)
        for statement in ("UPDATE accounts SET label='x'",
                          "DELETE FROM accounts",
                          "INSERT INTO meta(key, value) VALUES ('k', 'v')",
                          "CREATE TABLE t(a)"):
            with self.assertRaises(sqlite3.OperationalError, msg=statement):
                conn.execute(statement)

    def test_with_no_ledger_nothing_is_created(self):
        self.close()
        with tempfile.TemporaryDirectory() as empty:
            with mock.patch.dict(os.environ, {"CLAUDE_PLUGIN_DATA": empty}):
                for tool, arguments in (
                        ("forget_local_account", {"account_id": "acc1"}),
                        ("unlink_bank", {"consent_ref": "c0000000"}),
                        ("restore_backup", {"backup_id": "0123456789abcdef"}),
                        ("purge", {"before_date": "all", "user_work": "keep"}),
                        ("delete_all_data", {})):
                    self.assertEqual(self.describe(tool, **arguments), [], tool)
            self.assertEqual(os.listdir(empty), [])

    def test_a_symlink_in_place_of_the_ledger_is_not_followed(self):
        self.account("acc1", label="Savings")
        self.close()
        elsewhere = tempfile.TemporaryDirectory()
        self.addCleanup(elsewhere.cleanup)
        ledger = pathlib.Path(self.data, store.db_filename())
        moved = pathlib.Path(elsewhere.name, "ledger")
        ledger.rename(moved)
        ledger.symlink_to(moved)
        # The link leads to the whole ledger, and the account is in it.
        check = sqlite3.connect(str(ledger))
        self.addCleanup(check.close)
        self.assertEqual(check.execute("SELECT account_id FROM accounts").fetchall(),
                         [("acc1",)])
        check.close()
        self.assertEqual(self.describe("forget_local_account", account_id="acc1"), [])
        self.assertTrue(ledger.is_symlink())

    def test_the_housekeeping_of_an_ordinary_open_is_left_undone(self):
        # An ordinary open brings an older ledger up to date, after copying
        # it, and gives a ledger without an instance id its id. Both are for
        # the next call that works on the ledger.
        calls = self.populate()
        self.conn.execute("DELETE FROM meta WHERE key=?",
                          (store.LEDGER_INSTANCE_KEY,))
        self.conn.execute("UPDATE meta SET value=? WHERE key='schema_version'",
                          (str(store.SCHEMA_VERSION - 1),))
        self.close()
        names = sorted(os.listdir(self.data))
        self.assertEqual(self.describe(*calls[0][:1], **calls[0][1]),
                         [("Account", "Savings, Rabobank, NL01 … 6789")])
        check = sqlite3.connect(os.path.join(self.data, store.db_filename()))
        self.addCleanup(check.close)
        meta = dict(check.execute("SELECT key, value FROM meta"))
        self.assertNotIn(store.LEDGER_INSTANCE_KEY, meta)
        self.assertEqual(meta["schema_version"], str(store.SCHEMA_VERSION - 1))
        # No copy was taken for a migration and no file was added, the
        # ledger's two side files apart (`SIDE_FILES`).
        self.assertEqual(
            [n for n in sorted(os.listdir(self.data)) if not _side(n)], names)

    def test_a_ledger_it_cannot_read_names_nothing(self):
        self.close()
        pathlib.Path(self.data, store.db_filename()).write_bytes(b"not a database")
        tool = bank_feed_server.TOOLS["describe_call"]["fn"]
        for name, arguments in (
                ("forget_local_account", {"account_id": "acc1"}),
                ("unlink_bank", {"consent_ref": "c0000000"}),
                ("purge", {"before_date": "all", "user_work": "keep"})):
            self.assertEqual(tool({"tool": name, "arguments": arguments}),
                             {"lines": []}, name)
        # The dispatcher reads such a ledger before any tool runs and says
        # so in its own words: no error flag, and nothing casa takes for a
        # line, so the card is the one it would have been.
        result = self.result("forget_local_account", {"account_id": "acc1"})
        self.assertNotIn("isError", result)
        self.assertIsNone(casa_lines(result["content"][0]["text"]))

    def test_a_ledger_older_than_this_code_names_nothing(self):
        self.account("acc1")
        self.conn.execute("ALTER TABLE accounts RENAME COLUMN aspsp TO bank_name")
        self.assertEqual(self.describe("forget_local_account", account_id="acc1"), [])

    def test_a_ledger_sqlite_keeps_readers_out_of_names_nothing_after_the_wait(self):
        # A writer does not keep a reader of a WAL ledger out. A connection
        # that holds the ledger in exclusive locking mode does.
        self.account("acc1", label="Savings")
        self.close()
        other = sqlite3.connect(os.path.join(self.data, store.db_filename()),
                                isolation_level=None)
        self.addCleanup(other.close)
        other.execute("PRAGMA locking_mode=EXCLUSIVE")
        other.execute("UPDATE accounts SET label='Held'")
        tool = bank_feed_server.TOOLS["describe_call"]["fn"]
        started = time.monotonic()
        answer = tool({"tool": "forget_local_account",
                       "arguments": {"account_id": "acc1"}})
        elapsed = time.monotonic() - started
        self.assertEqual(answer, {"lines": []})
        self.assertGreaterEqual(elapsed, tools_describe.BUSY_S - 0.1)
        self.assertLess(elapsed, tools_describe.BUSY_S + 1.0)

    def test_no_provider_and_no_vault_is_reached(self):
        calls = self.populate()
        boom = mock.Mock(side_effect=AssertionError("reached outside the store"))
        with mock.patch.object(tools_auth, "_ais", boom), \
                mock.patch.object(tools_auth, "_admin", boom), \
                mock.patch("subprocess.run", boom), \
                mock.patch("subprocess.Popen", boom), \
                mock.patch("urllib.request.urlopen", boom):
            for tool, arguments in calls:
                self.describe(tool, **arguments)
        boom.assert_not_called()


class Server:
    """The plugin's server as casa starts it: its own process, spoken to over
    stdio."""

    def __init__(self, data, mode=""):
        env = dict(os.environ, CLAUDE_PLUGIN_DATA=data)
        env[ebmode.ENV_MODE_VAR] = mode
        self.proc = subprocess.Popen(
            [sys.executable, str(SERVER)], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, text=True, env=env, cwd=str(SERVER.parent))
        self.n = 0

    def rpc(self, method, params=None):
        self.n += 1
        self.proc.stdin.write(json.dumps(
            {"jsonrpc": "2.0", "id": self.n, "method": method,
             "params": params or {}}) + "\n")
        self.proc.stdin.flush()
        return json.loads(self.proc.stdout.readline())["result"]

    def lookup(self, tool, arguments):
        """What casa does: initialize, list the tools, call the one it was
        told about. -> the result of the call."""
        self.rpc("initialize")
        served = {t["name"] for t in self.rpc("tools/list")["tools"]}
        assert "describe_call" in served, served
        return self.rpc("tools/call", {
            "name": "describe_call",
            "arguments": {"tool": tool, "arguments": arguments}})

    def close(self):
        self.proc.stdin.close()
        self.proc.stdout.close()
        self.proc.wait(timeout=10)


class TestTheRealServerOverStdio(Base):
    def lookup(self, tool, arguments, mode=""):
        server = Server(self.data, mode)
        self.addCleanup(server.close)
        result = server.lookup(tool, arguments)
        self.assertNotIn("isError", result)
        (content,) = result["content"]
        self.assertEqual(content["type"], "text")
        return content["text"]

    def test_casa_can_read_every_answer(self):
        ref = self.bank()
        self.account("acc1", label="Savings")
        self.tx("acc1", "ik1", "2024-01-01")
        backup_id = self.backup()
        expected = {
            "forget_local_account": ({"account_id": "acc1"},
                                     [("Account", "Savings, Rabobank, NL01 … 6789")]),
            "label_account": ({"account_id": "acc1", "included": False},
                              [("Account", "Savings, Rabobank, NL01 … 6789")]),
            "unlink_bank": ({"consent_ref": ref},
                            [("Bank", "Rabobank, consent of 1 Aug 2026"),
                             ("Accounts", "Savings (NL01 … 6789)")]),
            "purge": ({"before_date": "all", "user_work": "keep"},
                      [("Transactions", "all 1 in the ledger")]),
            "delete_all_data": ({}, []),
            "delete_data_keep_signins": ({}, []),
            "accept_app_reregistration": ({}, []),
            "no_such_tool": ({"x": 1}, []),
        }
        for tool, (arguments, lines) in expected.items():
            self.assertEqual(casa_lines(self.lookup(tool, arguments)), lines, tool)
        ((label, value),) = casa_lines(
            self.lookup("restore_backup", {"backup_id": backup_id}))
        self.assertEqual(label, "Backup")
        self.assertTrue(value.startswith("manual backup, "), value)
        self.assertEqual(
            casa_lines(self.lookup("forget_local_account", {"account_id": "nope"})),
            [("Account", "no account with this id")])

    def test_it_answers_beside_a_server_that_is_working_on_the_ledger(self):
        # The agent's own server holds the directory's lock as every tool
        # call does (shared), keeps the ledger open and is in the middle of
        # a write.
        self.bank()
        self.account("acc1", label="Savings")
        held = os.open(self.data, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, held)
        fcntl.flock(held, fcntl.LOCK_SH | fcntl.LOCK_NB)
        self.conn.execute("BEGIN IMMEDIATE")
        self.conn.execute("UPDATE accounts SET label='Mid-write'")
        try:
            started = time.monotonic()
            text = self.lookup("forget_local_account", {"account_id": "acc1"})
            elapsed = time.monotonic() - started
        finally:
            self.conn.execute("ROLLBACK")
        self.assertEqual(casa_lines(text),
                         [("Account", "Savings, Rabobank, NL01 … 6789")])
        self.assertLess(elapsed, 2.0)
        # ... and the working server was not disturbed by it.
        self.conn.execute("UPDATE accounts SET label='Done'")
        self.assertFalse(self.conn.in_transaction)

    def test_beside_an_open_ledger_it_reads_the_log_and_writes_no_page(self):
        # The agent's own server has the ledger open, and its last change is
        # committed but still in the write-ahead log. The lookup, in a
        # process of its own, answers from that change, and leaves the
        # ledger, the log, the backup index and every backup byte for byte
        # as they were.
        self.bank()
        self.account("acc1", label="Savings")
        backup_id = self.backup()
        self.conn.execute("UPDATE accounts SET label='Renamed'")
        ledger = store.db_filename()
        before = _files_seen_from_outside(self.data)
        self.assertGreater(
            os.path.getsize(os.path.join(self.data, ledger + "-wal")), 0)
        self.assertEqual(
            casa_lines(self.lookup("forget_local_account", {"account_id": "acc1"})),
            [("Account", "Renamed, Rabobank, NL01 … 6789")])
        ((label, value),) = casa_lines(
            self.lookup("restore_backup", {"backup_id": backup_id}))
        self.assertTrue(value.startswith("manual backup, "), value)
        after = _files_seen_from_outside(self.data)
        # The one file left out is the shared-memory index, where a reader
        # marks its place (`SIDE_FILES`); it is still there, and private.
        shm = ledger + "-shm"
        self.assertEqual({name: digest for name, digest in after.items()
                          if name != shm},
                         {name: digest for name, digest in before.items()
                          if name != shm})
        self.assertIn(shm, after)
        self.assertEqual(
            pathlib.Path(self.data, shm).stat().st_mode & 0o777, 0o600)
        # ... and the server that had the ledger open still has its change.
        self.assertEqual(self.conn.execute(
            "SELECT label FROM accounts").fetchone()[0], "Renamed")

    def test_a_cold_start_and_one_call_fit_casa_s_budget_with_room(self):
        # casa allows four seconds for the server's start, its tool listing
        # and the answer together.
        self.bank()
        self.account("acc1", label="Savings")
        self.conn.execute("BEGIN")
        for n in range(20000):
            self.tx("acc1", "ik%d" % n, "2024-01-01")
        self.conn.execute("COMMIT")
        self.close()
        started = time.monotonic()
        server = Server(self.data)
        try:
            result = server.lookup("forget_local_account", {"account_id": "acc1"})
        finally:
            server.close()
        elapsed = time.monotonic() - started
        self.assertEqual(casa_lines(result["content"][0]["text"]),
                         [("Account", "Savings, Rabobank, NL01 … 6789")])
        self.assertLess(elapsed, 2.0, "cold start plus one call took %.2fs" % elapsed)


class TestSandboxOverStdio(Base):
    MODE = "sandbox"

    def test_the_sandbox_banner_stays_inside_the_one_json_object(self):
        # The dispatcher puts its banner in front of a text reply. casa reads
        # the whole result text as one JSON object, so here the banner has to
        # travel in a key of that object.
        self.bank()
        self.account("acc1", label="Savings")
        self.assertEqual(store.db_filename(), "bank_feed.sandbox.sqlite")
        server = Server(self.data, "sandbox")
        self.addCleanup(server.close)
        text = server.lookup("forget_local_account",
                             {"account_id": "acc1"})["content"][0]["text"]
        answer = json.loads(text)
        self.assertEqual(answer["text"].split("\n")[0], bank_feed_server.SANDBOX_BANNER)
        self.assertEqual(casa_lines(text),
                         [("Account", "Savings, Rabobank, NL01 … 6789")])
        empty = server.rpc("tools/call", {
            "name": "describe_call",
            "arguments": {"tool": "delete_all_data", "arguments": {}}})
        self.assertEqual(casa_lines(empty["content"][0]["text"]), [])


class TestManifest(unittest.TestCase):
    """What casa requires of a `casa.describeTool` declaration, restated: a
    tool name, listed in the result contract under that exact spelling as a
    `safe` tool that consumes nothing and does not call casa, and none of the
    plugin's protected, setup or erase tools. casa ignores a declaration that
    fails any of it, without a word to the operator."""

    def setUp(self):
        self.casa = json.loads(PLUGIN_JSON.read_text())["casa"]

    def test_the_declaration_names_the_tool(self):
        self.assertEqual(self.casa["describeTool"], "describe_call")
        self.assertRegex(self.casa["describeTool"], r"^[A-Za-z_][A-Za-z0-9_]*$")
        self.assertIn("describe_call", bank_feed_server.TOOLS)

    def test_its_contract_entry_is_safe_and_nothing_else(self):
        self.assertEqual(self.casa["resultContract"]["tools"]["describe_call"],
                         {"result": "safe"})

    def test_it_is_no_protected_setup_or_erase_tool(self):
        others = [p["name"] for p in self.casa["protectedTools"]]
        others += [self.casa[key] for key in
                   ("setupTool", "eraseTool", "eraseDataOnlyTool")]
        self.assertEqual(len(others), 11)
        self.assertNotIn("describe_call", others)

    def test_it_is_an_ordinary_tool_of_the_server(self):
        # casa calls it only after the server has listed it, and the tools
        # the server lists are the ones the manifest says it provides.
        self.assertIn("mcp__plugin_bank-feed_bank-feed__describe_call",
                      self.casa["provides_tools"])

    def test_its_description_tells_the_model_it_is_not_for_conversation(self):
        description = bank_feed_server.TOOLS["describe_call"]["description"]
        self.assertIn("casa calls this", description)
        self.assertIn("writes nothing to it", description)


if __name__ == "__main__":
    unittest.main()
