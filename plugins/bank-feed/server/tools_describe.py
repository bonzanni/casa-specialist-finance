# plugins/bank-feed/server/tools_describe.py
"""describe_call: which record a protected call acts on, for casa's approval card.

A protected tool takes a record's id, and a card written from the call can
show no more than that id. The manifest therefore names this tool as
`casa.describeTool`. While casa (0.399.0 and later) writes the card of a
protected call, it starts this server in a process of its own, calls this
tool once with `{"tool": <the protected tool>, "arguments": <the call's
arguments>}`, and shows the lines of the answer first on the card:

    {"lines": [{"label": "Account", "value": "Savings, Rabobank, NL01 … 6789"}]}

WHAT CASA ACCEPTS. The whole result text is that one JSON object; other keys
are ignored, which is where the dispatcher's sandbox banner travels (`text`).
At most three lines; a label of 1 to 32 characters and a value of 1 to 120. A
line over a limit is dropped whole, never cut, so every value is made to fit
HERE (`_fit`). casa spells a control or direction character out as six
characters, which could push a value over the limit, so `_plain` leaves none.
`{"lines": []}` is the ordinary answer for a call with nothing to name, and
an id that matches nothing gets a line saying so, never an error.

IT ONLY READS. The arguments are the agent's and no operator has approved
anything yet. The ledger is opened read-only (`_ledger`), not through
`tools_read.conn()`: an ordinary open creates a missing ledger, commits the
install marker, migrates an older schema after copying it, mints a missing
instance id and settles the backup index, and what a settlement did is
reported once, in the reply of the call that ran it. casa reads only `lines`,
so a settlement run from here would be reported to nobody. The backup index
is read without its lock for the same reason (`backups.peek`). No provider
and no vault is reached, so the answer never waits on a network.

What this module leaves unwritten: every row and every byte of the ledger
file, the backup index, and every backup. With no ledger file none is
created, and a data directory that exists and is empty stays empty. What
that does not mean: SQLite's two side files of a WAL ledger are used as any
reader uses them. Beside a ledger no process has open, the read creates the
write-ahead log (`-wal`, empty: a reader puts no page in it) and the
shared-memory index (`-shm`) with the ledger's own mode and leaves them;
beside a ledger another process has open, the one file whose bytes may
change is `-shm`, where a reader marks its place. Committed pages still in
the log are read, so the answer is the ledger as its last commit left it.

Before any tool runs, this one too, the dispatcher creates a data directory
that does not exist (`bank_feed_server._lifecycle_lock`) and reads the
uninstall fence through an ordinary connection (`store.uninstall_fence_at`).
When no other process has the ledger open, that connection removes the two
side files as it closes; if the last process to write was killed with
committed pages still in the log, it first moves those pages into the
ledger file: the rows are the same after as before, the file's bytes are
not, and that is the dispatcher's step before every call.

IT RUNS BESIDE THE AGENT'S OWN SERVER. The dispatcher gives it the shared
lifecycle lock every call takes, so it waits only on the calls that take
that lock exclusively (the two erasers, `unlink_bank` and `daily_sync`), and
one of those that arrives while it runs waits for its answer. A reader of a
WAL ledger does not wait on a writer. Where SQLite keeps a reader out all
the same (a connection that holds the ledger in exclusive locking mode
does), the read gives up after `BUSY_S` and the card goes without its lines.

WHAT A LINE MAY SAY. `rename_account` needs no approval, so an account's
label is whatever the agent last wrote. It is shown only beside a fact the
agent cannot change (the bank, the masked IBAN, the currency, the bank's own
name for the account) and never alone; an account that has none of them gets
no line. `accounts.iban_masked` holds a value of eight characters or fewer
WHOLE (`apply.upsert_account`), so only the exact shape its writer gives a
masked value is shown (`_masked`).

TWO RECORDS, ONE LINE. Of all the records of one kind in the store, two
whose values print the same both end with a note that says so: "Rabobank,
NL01 … 6789, EUR, Betaalrekening (another account reads like this)". An
account, a consent and a backup get that from one rule (`_told_apart`),
which decides every record of the kind together and not the one the call
names against the rest. Each record has its levels of detail in a fixed
order: for an account the bank and the masked IBAN, then the currency, then
the bank's own name for it; for a consent the day and then the time of day;
for an account in the list of a consent's accounts the masked IBAN and then
the currency; for a backup the minute and then the seconds. After its last
level comes one more step, the last level again followed by the note, its
text fitted to the room the note leaves. Every record starts at its first
level. A record whose value, as it would be printed where it stands, is also
the value of another record where that one stands, at whatever level, moves
on one step, and this is repeated until no record moves. Two records that
still print the same have then both run out of steps, and the last step is
the one with the note. What is compared is what is printed, after cleaning,
fitting and the note, so nothing done to a value afterwards can make two
alike. The note names no number and no id.

A label does not count. A record is read twice, as printed and with its
label left out, and it moves on when either reading is also a reading of
another record: two accounts that differ by their labels alone get every
fact and then the note. In the list of a consent's accounts the label is no
part of what is compared at all: an entry is decided from the masked IBAN
and the currency, whose shape is fixed, and the label is put in front of it
(`_listed`), so two entries that print the same were compared as the same.

NOTHING IS CUT WHILE IT FITS. A value that fits in 120 characters is shown
whole. When it does not fit, the part that tells least goes first: the label
before any fact, then the longest fact (`_fit`); how long ago a backup was
taken before its workflow's name; in the list of a consent's accounts the
labels before any account, and then the accounts that do not fit are
counted. Only a value that carries the note gives room up to it.

ONE ANSWER, ONE MOMENT. The clock is read once for an answer, so every
backup's age is measured from the same instant, and the two counts of a
purge come from one statement.

A line says what the record was when the card was written. The approval
covers the call's arguments, as before.
"""
from __future__ import annotations

import collections
import datetime as _dt
import os
import sqlite3
from pathlib import Path

import backups
import store
import tools_auth
import tools_destructive
import tools_read
from tools_read import register

#: casa's limits.
LINES_MAX = 3
LABEL_MAX = 32
VALUE_MAX = 120

#: Seconds a read waits on a lock SQLite will not let a reader pass. casa
#: allows four for the server's start, its tool listing and the answer.
BUSY_S = 1.5

#: The protected tools whose calls name no record. They take no argument, so
#: no call can be aimed at the wrong thing, and their summaries on the card
#: already say everything is erased or re-registered. `describe_call` answers
#: them, like a tool it has never heard of, with no lines.
NOTHING_TO_NAME = frozenset({"delete_all_data", "delete_data_keep_signins",
                             "accept_app_reregistration"})

_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun",
           "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")

_REASONS = {"weekly": "weekly backup", "manual": "manual backup",
            backups.ERASURE_REASON: "backup taken before an erasure"}


# --------------------------------------------------------------------------
# text
# --------------------------------------------------------------------------

def _plain(text) -> str:
    """One line of plain text: every character that does not print (a line
    break, a control or direction character, a zero-width mark) becomes a
    space, and runs of whitespace become one space."""
    if text is None:
        return ""
    return " ".join("".join(ch if ch.isprintable() else " "
                            for ch in str(text)).split())


def _short(text: str, limit: int) -> str:
    """`text` within `limit` characters, cut at the end and marked."""
    if len(text) <= limit:
        return text
    return text[:limit - 1].rstrip() + "…" if limit > 1 else ""


def _line(label: str, value: str) -> dict:
    return {"label": label, "value": _short(_plain(value), VALUE_MAX)}


def _fit(label: str, facts: list, room: int) -> str:
    """`label, fact, fact` within `room` characters; `label` may be "".
    Nothing is cut while the whole fits. When it does not, the part that
    tells least goes first: the label, which is the agent's word, and then
    the longest fact, a character at a time, so that two long facts end
    equally long. A short fact (a masked IBAN, a date) would be cut only
    once every other fact is as short, which no value built here comes to."""
    facts = [_short(fact, room) for fact in facts if fact]

    def text() -> str:
        return ", ".join(part for part in [label] + facts if part)

    over = len(text()) - room
    if over > 0 and label:
        label = _short(label, len(label) - over)
    while len(text()) > room:
        longest = max(range(len(facts)), key=lambda n: len(facts[n]))
        facts[longest] = _short(facts[longest], len(facts[longest]) - 1)
    return text()


def _told_apart(noun: str, records: list, levels: int, render) -> list:
    """What names each of `records`, which are ALL the records of one kind
    in the store: the one rule for accounts, consents and backups. -> for
    each record `(text, note)`. The value printed is the two joined; both
    are "" for a record with nothing to show.

    `render(record, level, room)` is the text of a record at a level of
    detail, as it would be printed, within `room` characters, or "" when
    the record has nothing to show at that level.

    A record has `levels` + 1 steps: its text at each level, within the
    whole value, and last its text at the last level within the room the
    note leaves, followed by the note. Every record starts at the first
    step. A record moves on one step when the value it would print where it
    stands is also the value another record would print where THAT one
    stands, or when it has nothing to show there; this is repeated until no
    record moves. Steps only go forward, so it ends.

    Where it ends, two records that print the same value are both on the
    last step, because either would have moved on otherwise: both carry the
    note. The value compared is the value returned, note included, so that
    holds of what is printed and not of a text on the way to it.

    A label is the agent's word and never counts as a difference. A record
    is read twice, as printed and with its label left out, and moves on
    when either reading is also a reading of another record."""
    note = " (another %s reads like this)" % noun
    step = [0] * len(records)
    read: dict = {}

    def at(n: int) -> tuple:
        """Record `n` where it stands: its text, its note, its readings."""
        if (n, step[n]) not in read:
            noted = step[n] == levels
            level = levels - 1 if noted else step[n]
            room = VALUE_MAX - len(note) if noted else VALUE_MAX
            text = render(records[n], level, room)
            bare = (render(dict(records[n], label=None), level, room)
                    if records[n].get("label") else text)
            mark = note if noted and text else ""
            read[n, step[n]] = (text, mark,
                                {part + mark for part in (text, bare) if part})
        return read[n, step[n]]

    moving = True
    while moving:
        seen = collections.Counter(
            reading for n in range(len(records)) for reading in at(n)[2])
        moving = [n for n in range(len(records)) if step[n] < levels
                  and (not at(n)[0] or any(seen[reading] > 1 for reading in at(n)[2]))]
        for n in moving:
            step[n] += 1
    return [at(n)[:2] for n in range(len(records))]


def _masked(stored) -> str:
    """The masked IBAN as the card shows it, or "" for anything but the
    shape `apply.upsert_account` gives a value it masked: four characters,
    the ellipsis, four characters. A shorter value is stored whole, and a
    whole account identifier is never shown."""
    text = "" if stored is None else str(stored)
    head, mark, tail = text[:4], text[4:5], text[5:]
    if mark == "…" and len(tail) == 4 and head.isalnum() and tail.isalnum():
        return "%s … %s" % (head, tail)
    return ""


def _currency(code) -> str:
    text = "" if code is None else str(code)
    return text.upper() if len(text) == 3 and text.isascii() and text.isalpha() else ""


def _count(n: int) -> str:
    return format(n, ",")


def _day(when: _dt.datetime) -> str:
    return "%d %s %d" % (when.day, _MONTHS[when.month - 1], when.year)


def _ago(when: _dt.datetime, now: _dt.datetime) -> str:
    days = int((now - when).total_seconds() // 86400)
    if days < 0:
        return ""
    if days == 0:
        return " (less than a day ago)"
    return " (%d day%s ago)" % (days, "" if days == 1 else "s")


def _size(size: int) -> str:
    if size < 1000:
        return "%d B" % size
    if size < 1000 * 1000:
        return "%d kB" % round(size / 1000)
    return "%.1f MB" % (size / 1e6)


# --------------------------------------------------------------------------
# the ledger, read-only
# --------------------------------------------------------------------------

def _ledger_path() -> Path | None:
    """The ledger this process's tools already use, else the mode's ledger
    in the data directory; the file name is `tools_read.conn()`'s own."""
    if tools_read.CONN is not None:
        return Path(tools_read.ledger_path(tools_read.CONN))
    data = os.environ.get("CLAUDE_PLUGIN_DATA") or ""
    return Path(os.path.join(data, store.db_filename())) if data else None


def _ledger() -> sqlite3.Connection | None:
    """A connection that cannot write, or None when there is no ledger: a
    ledger that does not exist is not created, and a symlink in its place
    is not followed (`store` refuses one too). `mode=ro` and nothing more:
    an `immutable` open would not read the committed pages still in the
    write-ahead log, and would answer from an older ledger."""
    path = _ledger_path()
    if path is None or path.is_symlink() or not path.is_file():
        return None
    conn = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True,
                           timeout=BUSY_S)
    conn.row_factory = sqlite3.Row
    return conn


# --------------------------------------------------------------------------
# accounts
# --------------------------------------------------------------------------

#: `aspsp` is the bank's name as the account's session reported it; an
#: account recorded without one takes the name of the consent it is bound to.
_ACCOUNTS = ("SELECT a.account_id, a.session_id, a.label, a.name, a.iban_masked,"
             " a.currency, COALESCE(NULLIF(a.aspsp, ''), s.aspsp_name) AS bank"
             " FROM accounts a LEFT JOIN sessions s"
             " ON s.session_id = a.session_id ORDER BY a.account_id")


def _account_text(account: dict, level: int, room: int) -> str:
    """`label, bank, masked IBAN`, at the second level the currency (one
    IBAN can hold several) and at the third the bank's own name for the
    account. "" when there is no fact to show: the label alone would be the
    agent's word and nothing else."""
    facts = [_plain(account["bank"]), _masked(account["iban_masked"])]
    if level >= 1:
        facts.append(_currency(account["currency"]))
    if level >= 2:
        facts.append(_plain(account["name"]))
    if not any(facts):
        return ""
    return _fit(_plain(account["label"]), facts, room)


def _accounts(conn) -> list:
    """Every account of the ledger, from one statement."""
    return [dict(row) for row in conn.execute(_ACCOUNTS)]


def _account(conn, arguments: dict) -> list:
    account_id = arguments.get("account_id")
    if not isinstance(account_id, str) or not account_id:
        return []
    accounts = _accounts(conn)
    ids = [account["account_id"] for account in accounts]
    if account_id not in ids:
        return [_line("Account", "no account with this id")]
    value = "".join(_told_apart("account", accounts, 3, _account_text)[
        ids.index(account_id)])
    return [_line("Account", value)] if value else []


# --------------------------------------------------------------------------
# a bank consent
# --------------------------------------------------------------------------

def _entry_text(account: dict, level: int, room: int) -> str:
    """What tells an account apart in the list of a consent's accounts: the
    masked IBAN, with the currency at the second level. "" for an account
    without a masked IBAN: its label would stand alone. The label is put in
    front afterwards (`_listed`) and is no part of this."""
    fact = _masked(account["iban_masked"])
    if fact and level >= 1 and _currency(account["currency"]):
        fact += " " + _currency(account["currency"])
    return fact


def _listed(accounts: list, everyone: list) -> str:
    """The accounts on a consent, `accounts`, each told apart from every
    other account of the ledger, `everyone`, which holds them. Labels are
    whole while the line fits; when it does not, they share what room the
    accounts leave, and go altogether before any account does. Accounts
    that still do not fit are counted, as is an account without a masked
    IBAN."""
    total = len(accounts)
    if not total:
        return "none linked to this consent"
    told = dict(zip((a["account_id"] for a in everyone),
                    _told_apart("account", everyone, 2, _entry_text)))
    shown = [a for a in accounts if told[a["account_id"]][0]]

    def entries(width: int) -> list:
        """Each account's entry, its label within `width` characters."""
        items = []
        for account in shown:
            fact, note = told[account["account_id"]]
            label = _short(_plain(account["label"]), width)
            items.append(("%s (%s)" % (label, fact) if label else fact) + note)
        return items

    def joined(items: list) -> str:
        if not items:
            return "%d account%s" % (total, "" if total == 1 else "s")
        rest = total - len(items)
        return ", ".join(items) + (" and %d more" % rest if rest else "")

    bare = entries(0)
    labelled = sum(1 for a in shown if _plain(a["label"]))
    share = (VALUE_MAX - len(joined(bare))) // labelled - 3 if labelled else 0
    for width in (VALUE_MAX, share):
        text = joined(entries(width)) if width > 1 else ""
        if text and len(text) <= VALUE_MAX:
            return text
    while len(joined(bare)) > VALUE_MAX:
        bare.pop()
    return joined(bare)


def _consent_text(consent: dict, level: int, room: int) -> str:
    """The bank and the day the consent was given, and at the second level
    the time of day; "already closed" when it is."""
    facts = [_plain(consent["aspsp_name"]) or "a bank whose name is not on record"]
    given = tools_read._parse_ts(consent["authorized_at"])
    if given is not None:
        given = given.astimezone(_dt.timezone.utc)
        facts.append("consent of %s%s" % (_day(given), " %02d:%02d UTC" % (
            given.hour, given.minute) if level >= 1 else ""))
    if consent["closed_at"]:
        facts.append("already closed")
    return _fit("", facts, room)


def _consent(conn, arguments: dict) -> list:
    ref = arguments.get("consent_ref")
    if not isinstance(ref, str) or not ref:
        return []
    consents = [dict(row) for row in conn.execute(
        "SELECT session_id, aspsp_name, authorized_at, closed_at FROM sessions"
        " ORDER BY session_id")]
    refs = [tools_auth._consent_ref(c["session_id"]) for c in consents]
    if ref not in refs:
        return [_line("Bank", "no consent with this reference")]
    bank = "".join(_told_apart("consent", consents, 2, _consent_text)[
        refs.index(ref)])
    everyone = _accounts(conn)
    accounts = [a for a in everyone
                if a["session_id"] == consents[refs.index(ref)]["session_id"]]
    return [_line("Bank", bank), _line("Accounts", _listed(accounts, everyone))]


# --------------------------------------------------------------------------
# a backup
# --------------------------------------------------------------------------

def _backup_text(now: _dt.datetime):
    """Why and when a backup was taken, to the minute and at the second
    level to the second, how long ago at `now`, and its size or that its
    file is gone. How long ago is the first thing to go when the room is
    short: the date already says it. "" for a record whose time does not
    read."""
    def render(backup: dict, level: int, room: int) -> str:
        try:
            when = _dt.datetime.strptime(backup["ts"], "%Y%m%dT%H%M%SZ").replace(
                tzinfo=_dt.timezone.utc)
        except ValueError:
            return ""
        reason = backup["reason"]
        if reason.startswith(backups.INSTALL_PREFIX):
            why = "restore point of " + _plain(reason[len(backups.INSTALL_PREFIX):])
        else:
            why = _REASONS.get(reason, "backup")
        taken = "%s %02d:%02d%s UTC" % (_day(when), when.hour, when.minute,
                                        ":%02d" % when.second if level >= 1 else "")
        # The file decides, as it does for the restore (`backups.restore`).
        # Retention records a removal only once the file is gone.
        if not backup["present"]:
            kept = "its file is gone"
        else:
            kept = "" if backup["size"] is None else _size(backup["size"])
        aged = ", ".join(part for part in (why, taken + _ago(when, now), kept) if part)
        return aged if len(aged) <= room else _fit("", [why, taken, kept], room)
    return render


def _backup(conn, arguments: dict) -> list:
    """What the index and the directory know of a backup without opening
    it."""
    backup_id = arguments.get("backup_id")
    if not isinstance(backup_id, str) or not backup_id:
        return []
    state = backups.peek(backups.paths_for(_ledger_path()))
    if state is not None and any(e["state"] == "pending" for e in state.erasures):
        # An erasure of every copy is under way; no copy can be vouched for.
        return []
    if state is None or backup_id not in state.backups:
        return [_line("Backup", "no backup with this id")]
    ids = list(state.backups)
    # The clock is read here and nowhere else, so that every backup of this
    # answer is as old as it was at one instant.
    told = _told_apart("backup", [state.backups[op] for op in ids], 2,
                       _backup_text(tools_read._now()))
    value = "".join(told[ids.index(backup_id)])
    return [_line("Backup", value)] if value else []


# --------------------------------------------------------------------------
# a purge
# --------------------------------------------------------------------------

def _purge(conn, arguments: dict) -> list:
    """How much of the ledger lies before the date: a year mistyped shows as
    a count nobody expected. Counted by booking date exactly as the purge
    compares it; the purge itself may keep a few of those rows (a pending row
    and the row that replaced it go together), so this says what is booked
    before the date and not what will be deleted."""
    raw = arguments.get("before_date")
    whole = raw == "all"
    before = None if whole else tools_destructive._cutoff(raw)
    if not whole and before is None:
        return []                       # the purge refuses this date
    # Both counts from one statement: two would be two moments of a ledger
    # another call is writing, and could say "5 of 4".
    total, older = conn.execute(
        "SELECT COUNT(*), COUNT(CASE WHEN booking_date < ? THEN 1 END)"
        " FROM transactions", (before,)).fetchone()
    if not total:
        return []
    if whole:
        return [_line("Transactions", "all %s in the ledger" % _count(total))]
    return [_line("Transactions", "%s of %s booked before %s"
                  % (_count(older) if older else "none", _count(total), before))]


#: Every protected tool of the manifest is here or in `NOTHING_TO_NAME`
#: (pinned by a test): casa asks about each of them.
DESCRIBERS = {
    "forget_local_account": _account,
    "label_account": _account,
    "unlink_bank": _consent,
    "restore_backup": _backup,
    "purge": _purge,
}


@register("describe_call",
          "For casa's approval cards: casa calls this itself before it asks "
          "the operator to approve a protected call, and there is nothing "
          "in it for a conversation. Says which record that call would act "
          "on (the account, the bank consent or the backup behind the id "
          "in its arguments). Reads the local ledger and writes nothing "
          "to it.",
          {"type": "object",
           "properties": {"tool": {"type": "string"},
                          "arguments": {"type": "object"}},
           "required": ["tool", "arguments"]})
def describe_call(args: dict) -> dict:
    tool, arguments = args.get("tool"), args.get("arguments")
    describer = DESCRIBERS.get(tool) if isinstance(tool, str) else None
    if describer is None or not isinstance(arguments, dict):
        return {"lines": []}
    lines: list = []
    try:
        conn = _ledger()
        if conn is not None:
            try:
                lines = describer(conn, arguments)
            finally:
                conn.close()
    except (sqlite3.Error, backups.BackupError, OSError):
        # A ledger that is busy, older than this code or unreadable, or a
        # backup index that does not parse: the card goes without lines.
        lines = []
    return {"lines": lines[:LINES_MAX]}
