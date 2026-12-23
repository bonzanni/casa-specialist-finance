# What an approval card says a call acts on

> Code is the source of truth. This file is a map; when it and the code disagree, the code wins.

A protected tool takes a record's id, and a card written from the call can show no more
than that id: "Erases account 3f9c0a7d…". The operator is asked to approve without
being able to tell which account, consent or backup it is. So the plugin manifest names
one tool as `casa.describeTool`, and casa v0.399.0 and later asks it. This document is
that tool, `describe_call`: what it answers for each protected tool, what a line may
say, and how it stays out of the way of the ledger and of the agent's own server. Which
tools are protected, and why, is
[`reference/tool-surface.md`](../reference/tool-surface.md).

## The call and the answer

While casa writes the card of a protected call, it starts the plugin's server in a
process of its own, lists its tools, and calls `describe_call` once with the protected
tool's name and the call's arguments:

```json
{"tool": "forget_local_account", "arguments": {"account_id": "3f9c0a7d…"}}
```

The answer is the whole result text, one JSON object:

```json
{"lines": [{"label": "Account", "value": "Savings, Rabobank, NL01 … 6789"}]}
```

casa shows each line as `Label: value`, first on the card, under its summary. It keeps
at most three lines, a label of 1 to 32 characters and a value of 1 to 120, and drops a
line outside those limits whole. It ignores other keys, which is where the dispatcher's
sandbox banner travels: a tool that returns a dict gets the banner in the object's
`text` key (`bank_feed_server.handle`), never in front of the JSON. casa allows four
seconds for the server's start, its tool listing and the answer together; past that, or
on an answer it cannot read, the card is the one it would have been.

The three limits are restated in `tools_describe` and in its tests. They are not rows of
the table in [`reference/casa-compatibility.md`](../reference/casa-compatibility.md):
that table is compared with the oldest casa the component supports, which has no card
lookup to compare with.

## What each protected tool gets

| Call | Lines |
|---|---|
| `forget_local_account`, `label_account` | `Account`: the label if the account has one, the bank, the masked IBAN. "Savings, Rabobank, NL01 … 6789" |
| `unlink_bank` | `Bank`: the bank of that consent and the day the consent was given, and "already closed" when it is. "Rabobank, consent of 1 Aug 2026". Then `Accounts`: the accounts bound to it, "Savings (NL01 … 6789), NL02 … 4321", or "none linked to this consent" |
| `restore_backup` | `Backup`: why and when it was taken, how long ago, and its size, or that its file is gone. "weekly backup, 14 Dec 2026 03:00 UTC (9 days ago), 1.2 MB". A workflow's restore point names the workflow: "restore point of acct@1.0.0, …" |
| `purge` | `Transactions`: how much of the ledger is booked before the date. "3,512 of 3,880 booked before 2024-01-01", or "all 3,880 in the ledger" |
| `delete_all_data`, `delete_data_keep_signins`, `accept_app_reregistration` | none |

An id that matches nothing gets a line saying so ("no account with this id", "no consent
with this reference", "no backup with this id"), never an error: the operator is about to
approve a call that will do nothing, and that is worth seeing. A tool `describe_call` has
never heard of, arguments of another shape, a missing id, and a date `purge` itself
refuses all answer `{"lines": []}`.

The three tools without lines take no argument, so no call to them can be aimed at the
wrong record, and their summaries on the card already say that everything is erased or
re-registered. They are listed in `tools_describe.NOTHING_TO_NAME`, and a test holds that
every protected tool of the manifest is either described or listed there: casa asks
about each of them, so a protected tool added later has to be decided.

**A backup is described from the index and the directory alone**: the reason and the
time on its record, and the size of its file. Nothing opens the copy to count what is in
it. Whether the file is there is asked of the directory, as the restore asks it. While
an erasure of every copy is recorded as under way, no backup is described. The clock is
read once for an answer, so the age of every backup in it is measured from one instant.

**The purge line counts booking dates, as the purge compares them.** A year mistyped in
`before_date` then shows as a count nobody expected. The purge itself may keep a few of
those rows (a pending row and the row that replaced it are deleted together or not at
all), so the line says what is booked before the date, not what will be deleted. Both
numbers come from one statement, so they are of one state of the ledger even while the
agent's own server is writing to it.

## What a line may say

**A label is the agent's word.** `rename_account` needs no approval, so an account's
label is whatever the agent last wrote. It is shown only beside a fact the agent cannot
change — the bank, the masked IBAN, the currency, the bank's own name for the account —
and never alone. An account with none of those gets no line, and in the list of a
consent's accounts an account without a masked IBAN is only counted.

**Two records never share a line unremarked.** Of all the accounts in the ledger, two
whose lines print the same value both end with a note that says so, and the same holds
of the consents, of the accounts listed on consents, and of the backups: "Rabobank, NL01
… 6789, EUR, Betaalrekening (another account reads like this)", "Rabobank, consent of 1
Aug 2026 09:14 UTC (another consent reads like this)". The note has one wording for each
kind and names no number. No record id is put on a line.

One rule gives that, `tools_describe._told_apart`, and it decides every record of a kind
together, not the record the call names against the rest. Each record has its levels of
detail, in a fixed order:

| Record | First | Then |
|---|---|---|
| an account | the bank, the masked IBAN | the currency (one IBAN can hold several, each its own account); then the bank's own name for the account |
| a consent | the bank, the day it was given | the time of day, in UTC: "Rabobank, consent of 1 Aug 2026 09:14 UTC" |
| an account in the list of a consent's accounts | the masked IBAN | the currency: "Savings (NL01 … 6789 EUR)" |
| a backup | the reason, the time to the minute, how long ago, and the size or that the file is gone | the seconds: "manual backup, 23 Dec 2026 11:00:59 UTC (less than a day ago), 209 kB" |

After a record's last level comes one more step: the last level again, fitted to the
room the note leaves, followed by the note. Every record starts at its first level. A
record moves on one step when the value it would print where it stands is also the value
another record would print where that one stands, whatever level that is, and this is
repeated until no record moves. Two accounts at the bank "X" in two currencies come to
read "X, EUR" and "X, USD"; a third account, at a bank named "X, EUR", reads "X, EUR"
at its first level, so it and the first both move on. Two records that still print the
same have both run out of steps, and the last step is the one with the note. What is
compared is the value as it is printed, after cleaning, fitting and the note, so nothing
done to a value afterwards can make two alike.

A record nothing is mistaken for stays at the first column, unless it has nothing to
show there (an account with no bank and no masked IBAN on record). A label does not
count as detail: a record is read twice, as printed and with its label left out, and
moves on when either reading is also a reading of another record. Two accounts that
differ by their labels alone therefore get every fact and then the note, and a label
that joins with a bank's name into another account's text ("Home" beside "Rabobank", and
a bank named "Home, Rabobank") is caught because the comparison is made on the printed
line. In the list of a consent's accounts the label is no part of the comparison: an
entry is decided from the masked IBAN and the currency, whose shape is fixed, and the
label is put in front of what was decided, so two entries that print the same were
compared as the same.

Two identifiers that mask to the same eight characters at one bank, in one currency and
under one name, read alike to the end and carry the note; so do two backups taken for
the same reason in the same second with the same size.

**No account identifier is shown whole.** `accounts.iban_masked` holds a value of eight
characters or fewer unmasked (`apply.upsert_account`). `tools_describe._masked` shows
only the exact shape that writer gives a value it masked: four characters, the
ellipsis, four characters. No session identifier is put on a line.

**Nothing is cut while the whole value fits.** casa would drop a line over 120
characters whole, so a longer value is shortened here, and the part that tells least
goes first (`tools_describe._fit`): the label before any fact, then the longest fact, a
character at a time. A short fact, a masked IBAN or a date, would be cut only once
every other fact is as short, which no value built here comes to. A backup's "(9 days
ago)" goes before its workflow's name is cut. In the list of a consent's accounts the
labels share what room the accounts leave and go altogether before any account does;
accounts that still do not fit are counted ("and 3 more"), as is an account without a
masked IBAN. The comparison above is made on the text that results, so two values that
a cut made equal say that they read alike. Only a value that carries the note gives
room up to it.

**One line of plain text.** A bank's text is whatever the bank sent. casa spells a
control or direction character out as six characters, which could push a value past the
limit, so every character that does not print becomes a space before anything is
measured.

**A line binds nothing.** It says what the record was when the card was written. The
approval covers the call's arguments, as before, and the tool runs on the record that
id names when it runs.

## It only reads

The arguments are the agent's, and no operator has approved anything yet.

`tools_describe._ledger` opens the ledger read-only, so no statement through it can
write, and it does not go through `tools_read.conn()`. The ordinary open creates a
missing ledger and commits the install marker, copies and migrates an older schema,
mints a missing instance id, and settles the backup index. A settlement is reported
once, in the reply of the call that ran it, and casa reads only `lines` — run from here,
it would be reported to nobody. So:

- **No ledger is created.** With no ledger file the answer is no lines, and a data
  directory that exists and is empty stays empty.
- **An older ledger is read as it is.** Nothing is copied or migrated. It gets its lines
  when it has the tables and columns the lookup reads, and no line when it does not.
- **`describe_call` writes no byte of the ledger file, of the backup index or of a
  backup.** A pending backup record stays pending: `backups.peek` opens the index for reading
  only, takes no lock on it and writes nothing, where `backups.settle` would cut a torn
  tail and append. A last record that never got its line end is passed over and the
  complete records before it are answered; an index with a complete line that does not
  parse gets no line.

**SQLite's side files are used as any reader uses them.** The ledger is in WAL mode, and
a reader of such a ledger maps its shared-memory index. Beside a ledger no process has
open, the lookup creates the write-ahead log (`-wal`, empty: a reader puts no page in
it) and the shared-memory index (`-shm`), with the ledger's own mode, and leaves them.
Beside a ledger another process has open, the one file whose bytes may change is
`-shm`, where a reader marks its place. Committed pages still in the log are read, so
the answer is the ledger as its last commit left it; an open that ignored the log would
answer from an older one.

**What the dispatcher does before any tool, it does before this one.** It creates a data
directory that does not exist (`bank_feed_server._lifecycle_lock`). It reads the
uninstall fence through an ordinary connection (`store.uninstall_fence_at`); when no
other process has the ledger open, that connection removes the two side files as it
closes, and if the last process to write was killed with committed pages still in the
log, it first moves those pages into the ledger file. The rows are the same after as
before; the file's bytes are not, and that is the dispatcher's step before every call,
not this tool's.

No provider and no vault is reached, so the answer never waits on a network.

## Beside the agent's own server

The protected call itself has been refused when casa asks, but the agent's turn goes on
and may be calling other tools of the same server. `describe_call` takes the shared
lifecycle lock every call takes
([`architecture/backups-erasure.md`](../architecture/backups-erasure.md#the-clean-slate)),
so it waits only on the calls that hold it exclusively: the two erasers, `unlink_bank`
and `daily_sync`. One of those that arrives while a lookup runs waits until it has
answered, as it waits for any other call. A reader of a WAL ledger does not wait on a
writer. Where SQLite keeps a reader out all the same, as a connection that holds the
ledger in exclusive locking mode does, the read gives up after `BUSY_S` and answers no
lines.

What the dispatcher refuses before any tool runs, it refuses here too, in its own
words: a lifecycle lock that stayed busy, the uninstall fence, a ledger it cannot read.
Such a reply is prose, not the JSON object, and carries no error flag; casa finds no
lines in it and posts the card as it would have been.

## Invariants

**INV-CARD-001**: describe_call opens the ledger so that it cannot be written and the backup index for reading only, and creates no ledger, migrates, mints and settles nothing.

**INV-CARD-002**: an account's label is shown only beside a fact the agent cannot change, and never alone.

**INV-CARD-003**: an account identifier is shown only in the shape its writer masks it to.

**INV-CARD-004**: every line answered is within casa's limits as answered, so casa drops none.

**INV-CARD-005**: every protected tool of the manifest is either described or listed as naming nothing.

**INV-CARD-006**: of all the records of one kind in the store, two that get the same line both end with the note that another record reads like it.

**INV-CARD-007**: a label is never what tells two records apart.

## Source & test map

<!-- BEGIN SOURCEMAP -->
<!-- generated by scripts/verify_docs.py --write-nav; do not hand-edit -->

**Source**
- `plugins/bank-feed/server/tools_describe.py`
- `plugins/bank-feed/server/backups.py::peek`
- `plugins/bank-feed/.claude-plugin/plugin.json`

**Tests**
- `tests/test_tools_describe.py`

**Related**
- [`reference/tool-surface.md`](../reference/tool-surface.md)
- [`reference/casa-compatibility.md`](../reference/casa-compatibility.md)
- [`architecture/backups-and-restore.md`](../architecture/backups-and-restore.md)
- [`architecture/backups-erasure.md`](../architecture/backups-erasure.md)
<!-- END SOURCEMAP -->
