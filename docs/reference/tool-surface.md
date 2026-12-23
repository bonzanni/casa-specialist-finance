# The tool surface

> Code is the source of truth. This file is a map; when it and the code disagree, the code wins.

Thirty-eight MCP tools, all served by `bank-feed`. `tx-classifier` adds none — it is a
skill and calls these.

Regenerate the list this table describes with:

```
python3 scripts/coverage_ledger.py enumerate . | grep -E '^(tool|protected|role):'
```

## Four lists that must stay in step

A tool is only usable if it appears in all four of:

1. **The server's own `tools/list` answer** — what it actually serves. Every tool below
   gets there through a `@register(...)` decorator in a `tools_*.py` module, but that is
   how this code registers them, not what makes them served: anything in the registry
   when the server answers is a tool.
2. **`provides_tools`** in `plugins/bank-feed/.claude-plugin/plugin.json` — what the
   plugin advertises to casa.
3. **`tools.allowed`** in `role/role.yaml` — what the specialist is permitted to call.
4. **`casa.resultContract.tools`** in the same plugin manifest — the plugin's declaration,
   required by casa v0.290.0 and later, of what each tool's result carries. A non-setup
   tool absent from it is refused by casa **before it runs**; a plugin with no
   declaration at all has every tool but its setup tool refused. Every bank-feed entry but
   two is `{"result": "safe"}`: no tool returns a credential that another bank-feed tool
   could redeem through casa's escrow. `link_bank` is a `capability` that `delivers` its
   one slot, `approval_link`, as an `operator_link` (casa v0.318.0 and later): the link
   the operator must open is handed to casa, which posts it in their chat, and the result
   carries only casa's reference. `daily_sync` is a `capability` that `delivers` its one
   slot, `notice`, as an `operator_message`. `register(..., capability=True)` marks the
   same two tools in the registry, and the dispatcher then reports anything but its JSON object as a tool
   error. `reference/casa-compatibility.md` has the protocol.

A tool missing from the third is unreachable; a name in the third that nothing registers
reads as authoritative and grants nothing. Three checks keep them in step, and none
alone is enough:

- `tests/test_component.py` matches the manifest against the role, **both directions** —
  every advertised tool is allowed, and the allow-list names no plugin tool the manifest
  does not advertise.
- The coverage ledger runs the command `.mcp.json` declares and asks it `tools/list`,
  and reads the protected declarations and the role allow-list, so a tool added without
  a document is a failing gate — and no way of registering one can hide from it, because
  the answer comes from the same process casa talks to.
- `tests/test_server_smoke.py` holds the result contract to the live `tools/list` of a
  launched server: exactly the served tools minus the setup tool, `version` 1, no other
  member, every entry safe. A tool registered and advertised but left out of the
  contract is the one failure casa reports only as a refusal to the model, which is why
  it is checked here.

## Reading

| Tool | Does |
|---|---|
| `list_accounts` | Cached accounts with label, category and include flag. |
| `get_balances` | Cached balances, one selected type per account, with cache age. |
| `balance_total` | Sum of the selected balance per account, grouped by currency. Never converted. |
| `list_transactions` | Cached transactions for included accounts, filtered and bounded. |
| `get_transaction` | One transaction in full, minus the raw provider payload, with tags and the latest notes. A cancelled pending payment says so, and why (the bank stopped listing it, or reported it cancelled). A foreign-currency payment also shows the provider's exchange rate and instructed amount (see below). First/last seen and note times are printed in UTC. |
| `list_tags` | Every tag in use with its transaction count. |
| `spend_by_tag` | Signed spend per tag and currency, plus an untagged bucket. A lens, not a ledger — groups overlap. |
| `list_rules` | The auto-tagging rulebook, one line per rule. |
| `consent_status` | Per-bank consent expiry, days remaining, in-flight authorizations, restore detection, and every bound account whose routine transaction sync keeps failing, with the HTTP status. |
| `list_banks` | Banks available in a country, with their consent ceiling. |

## Writing, and refreshing

| Tool | Does |
|---|---|
| `tag_transaction` / `untag_transaction` | Attach or remove tags on up to 100 rows. |
| `add_note` | Append one note to each listed row. Notes are append-only. |
| `rename_tag` / `delete_tag` | Vocabulary edits: every row carrying the tag, superseded history included. |
| `add_rule` / `replace_rule` / `remove_rule` | Maintain the rulebook. Replace is the only edit — there is no partial rule update. A rule may be scoped to one `account` or one `account_category`, never both. |
| `apply_rules` | Re-run the whole rulebook over stored rows. Additive and idempotent. |
| `rename_account` | Set an account's display label. Display-only and reversible, so deliberately not protected; category and include-flag changes stay on `label_account`. |
| `sync` | Force a refresh now, regardless of cache age. Goes through the one rate-controlled funnel. Says how many pending payments the run marked cancelled. |
| `daily_sync` | The daily sync, the one call of the turn a schedule addressed to finance starts (skill `daily-sync`). Refreshes both resources of every included account bound to an open consent, as `sync` does, holding the lifecycle lock exclusively for its run. Then, unless a bank authorization is in progress, it hands casa ONE `operator_message` (slot `notice`) only when a bank needs the operator: its consent was reported gone (a gone status or error code) or its recorded validity passed — re-link — or its routine sync has failed without a break for 3 days. A deferral or a younger failure is retried by the next run, silently. The notice carries casa's delivery `key`, the same for the same findings, so casa posts it once (casa remembers a key 30 days). With nothing to say it returns the no-post shape (`notice: null`). |
| `export_history` | Write the whole local ledger into Casa's file handoff folder (kept 7 days), where another plugin can take it; the reply names the ledger instance id, and no file is written when that id cannot be recorded. Every row ends with `tags` (sorted, comma-joined in CSV, a list in JSONL) `tag_revision`, which changes whenever the row's tags do, and `note_revision`, which changes whenever the row's notes do — see `architecture/annotations-and-rules.md`. Then the four exchange-rate fields below, empty (CSV) or null (JSONL) on a row without them. |
| `backup` | Take a consistent copy of the whole ledger. `reason` is `weekly` or `manual`; retention keeps the 8 most recent of each. |
| `list_backups` | The ledger instance id (a workflow's `expected_ledger`), every backup with its time, size, reason and state; the registered workflow strings; the restore events; and the restore generation. Settles any pending backup or restore first, which can append to the index — why this sits under Writing rather than Reading. |

### Tags another workflow owns

A tag written `owner::name` belongs to another workflow (a plugin that mirrors
accounting decisions, say). It is never a classification: a row that carries only such
tags stays in the classification queue, `spend_by_tag` neither groups by them nor
counts them as tagged unless they are named in `tags`, and `list_tags` lists them apart.
They have their own per-row budget — 16 per owner, 64 in all — so neither side can
fill a row the other needs. `rename_tag` refuses them on either side, and rules cannot
mint them, because a workflow that maintains a fixed vocabulary would otherwise keep
asserting a tag it had retracted under its old name. `delete_tag` is allowed; the owner
reasserts whatever it still holds. They follow their transaction through a supersession,
as notes do, and are erased with it. A single `:` is not a separator and is refused.

Writing one of these tags — or a note attributed to a workflow — needs that workflow's
own `workflow` string and the `expected_generation` `list_backups` last showed, on
`tag_transaction`, `untag_transaction` and `add_note`. The first write of a new
`workflow` string mints that workflow's own restore point before the write lands; see
`architecture/backups-and-restore.md`. Any of the three writes may also carry
`expected_ledger`, the ledger instance id on the `Ledger instance:` line of a `list_backups` listing (and
`export_history` names), and is then refused on any other ledger.

## Setup and authorization

| Tool | Does |
|---|---|
| `setup_bank_feed` | The reconcile ladder: callback routing, signing key, control-panel credential, application registration, redirect URI. **Argument-free** by casa's setup-tool contract. |
| `bank_feed_signin` | The one human step: the account email, the pasted sign-in link, or a request for a fresh one. Then the same ladder. |
| `link_bank` | Start a bank authorization. The link to open (the whitelist page, then the bank's approval) is handed to casa, which posts it in the operator's chat; the result carries casa's reference, never the URL. Call it again after whitelisting to continue. |
| `collect_authorization` | Collect and exchange an authorization result casa has published. |

`collect_authorization` is deliberately **never protected**: casa's nudge turns have no
operator sender, so a protected call would be denied and every authorization would
strand.

`setup_bank_feed` and `bank_feed_signin` are not protected either. The ladder's writes
are broad, but it is dispatched unprompted by casa after the install consent settles —
there is no approval round in which an operator could be asked, and a schema advertising
arguments would only invite an agent to invent values for them.

## For casa's approval cards

| Tool | Does |
|---|---|
| `describe_call` | Says which record a protected call would act on: the account, the bank consent or the backup behind the id in its arguments, or how much of the ledger a purge's date covers. Reads only. |

The agent has no use for it. The manifest names it as `casa.describeTool`, and casa
v0.399.0 and later calls it itself, in a server process of its own, while it writes the
approval card of a protected call; the lines it answers come first on the card. It is
in all four lists above like any other tool, because casa calls it only after the
server has listed it and the four are held equal: the role's allow-list is the same
list, and casa grants a specialist every tool of a plugin it resolves in any case.
[`architecture/approval-card-lines.md`](../architecture/approval-card-lines.md) has what
it answers for each protected tool and why it only reads.

## Protected — casa demands an operator grant

These eight are declared in `casa.protectedTools`. casa's fail-closed hook demands a grant
**bound to the exact arguments** before the call reaches this process, and the summary
the operator sees is the one in the plugin manifest. Under casa v0.399.0 and later the
card also says what the call acts on, in `describe_call`'s words (above). No tool takes a
`confirm` argument: a model-supplied boolean is inference satisfying itself.

| Tool | Irreversible effect |
|---|---|
| `unlink_bank` | Revokes a bank consent. Refresh stops for that bank until it is re-linked; local history stays. A withdrawal refused with `EXPIRED_SESSION`, `REVOKED_SESSION` or `CLOSED_SESSION` settles as gone; any other 400/401/403 asks the provider for the session's status once, and EXPIRED, REVOKED or CLOSED settles it as gone. With `withdrawn_at_bank=true`, a consent whose withdrawal already failed and that the provider still will not confirm is recorded as withdrawn by the operator (status `WITHDRAWN_BY_OPERATOR`), never as provider-confirmed. |
| `purge` | Deletes every transaction booked before a date — or the whole ledger with `before_date=all` — with its notes and tags, trims or drops the proven-coverage intervals to match, then reclaims the space. A dated purge deletes a supersession chain (a pending row and the rows that replaced it) whole or not at all: a chain with any row on or after the date is kept, and the reply counts the rows before the date it kept. `user_work` is required: `keep` keeps rules and account labels, categories and include flags; `erase` deletes all of them and every note and tag, on surviving rows too. A whole-ledger purge also resets balances, occurrence marks and sync state (history marked partial). A `pre-erasure` backup is taken first; `restore_backup` undoes it. |
| `forget_local_account` | Erases one account's local history and drops the account. Revokes nothing — this does not disconnect the bank. A `pre-erasure` backup is taken first; `restore_backup` brings the history back. |
| `delete_all_data` | The clean slate. Erases the entire local ledger for every account, **then attempts to withdraw every open bank consent**. Consents it cannot prove withdrawn keep their handles so they can be revoked by hand. Once none is held, it also removes the published exports, the 1Password items bank-feed recorded creating, the backup index and every leftover file, and resets the ledger to what a first start creates. It is the plugin's `casa.eraseTool`: run to the end, it answers `{"erasure": "complete" \| "incomplete", "report": …}`, `complete` only when nothing is left and every withdrawal was confirmed (see below). |
| `delete_data_keep_signins` | Uninstall's "Erase data, keep sign-ins". Erases every transaction, note, tag, rule, balance, coverage interval and reference measurement, every backup copy and snapshot, and the published exports, but **keeps** the bank sessions, the accounts bound to them (their labels, categories and include flags reset), the setup state and the local `account_id` secret, so a reinstall syncs again without re-approving any bank. It asks no bank anything. It is the plugin's `casa.eraseDataOnlyTool` and answers `{"erasure", "report"}` like `delete_all_data`. |
| `label_account` | Changes an account's label, category or inclusion. Excluding it removes the account from every total shown. |
| `accept_app_reregistration` | Authorizes registering a **replacement** Enable Banking application. Every bank must be re-linked afterwards. |
| `restore_backup` | Replaces every ordinary table's rows in place from a backup: transactions, tags, notes, rules, registrations. Bank links are kept live, never taken from the backup; an account in the backup but not linked live comes back needing a re-link. |

`delete_all_data` is also the eraser casa runs when the operator uninstalls the
finance specialist and chooses to erase its data (`casa.eraseTool` in the plugin
manifest). casa removes the plugin only on `"erasure": "complete"`, because removing it
destroys the one tool that can finish an erasure, so the call claims `complete` only
when no consent was kept or left unaccounted for, no session handle stayed behind, the
backup sweep settled every copy, the clean slate removed the exports, the vault items
bank-feed recorded creating and every leftover file, and the reclaim finished (an unfinished
`VACUUM` leaves erased rows readable in the free pages and the write-ahead log).
[`architecture/backups-erasure.md`](../architecture/backups-erasure.md#the-clean-slate)
has the clean slate and the lock that keeps every other call out while it runs. Everything
else is `incomplete`, and `report` is the account the operator is shown. A refusal
before the erasure ran returns prose, which casa reads as not complete. An item under
bank-feed's vault titles that nothing records it creating is never deleted and does not
block `complete`; when the vault shows one, or cannot be asked, the result also carries
`unrecorded_vault_items`, a list of `{"title", "found"}` with `found` true (present) or
null (unchecked), so casa can tell that `complete` apart from one that left nothing.

`delete_data_keep_signins` is the other uninstall choice, "Erase data, keep sign-ins"
(`casa.eraseDataOnlyTool`). It runs `delete_all_data`'s row erasure and backup sweep,
with the same crash protocol, but keeps what a reinstall needs to carry on:
- the `sessions` rows;
- the account bindings;
- the attempts that already exchanged their code;
- the Retry-After holds;
- the `setup.*` and renewal-handoff metadata;
- each kept consent's last failed withdrawal (`revoke_failure|*`), and each account's
  routine-sync record (`sync_health|*`) while it names that account's current binding;
- the `account_id` secret. Every account id is derived from it, and only a masked IBAN is
  stored, so the ids could not be re-keyed.

It cancels any authorization that has not exchanged its code, and refuses while one is
completing. It claims `complete` only when the backup sweep settled every copy, the
exports and leftover files went, and the reclaim finished. After it, **the uninstall
fence** holds: every call except the two erasers, `setup_bank_feed`, `bank_feed_signin`,
`consent_status` and `unlink_bank` refuses until `setup_bank_feed` runs. Casa runs that
tool after every install, including a reinstall. Without the fence a sync waiting on the
lifecycle lock would refill the erased ledger before casa removes the plugin.
[`architecture/backups-erasure.md`](../architecture/backups-erasure.md#the-data-only-erasure)
has the detail.

`label_account` is protected despite not deleting anything: silently excluding an
account changes every number the specialist reports afterwards, which is
indistinguishable from data loss to whoever reads the answer. The reversible half is
split out: a label is display-only, so `rename_account` edits it without a grant, and
any change touching `category` or `included` still goes through this gate.

The in-process check is a tripwire, not the boundary — a tool that finds itself
undeclared refuses, so removing a declaration disables the tool rather than ungating it.

## What else the role grants

The allow-list is not only this plugin's tools. Nine of its entries come from casa or
the harness, and each is there for a named reason:

| Grant | Why |
|---|---|
| `Read` | the skills read their own material |
| `Skill` | the specialist invokes its two skills |
| `WebSearch` | the classifier's evidence ladder, for counterparty lookups only |
| `mcp__casa-framework__search_memory` | the classifier's evidence ladder, one rung before the web: one search of the saved conversation for a counterparty |
| `mcp__casa-framework__open_memory`, `…__browse_memory_day` | casa's other two memory reads, granted beside search: an entry the served memory lists can be opened in place of the search; the classifier has no use for a day's browse |
| `mcp__casa-framework__ask_user` | the one question the classifier cannot answer alone |
| `mcp__casa-framework__get_schedule`, `…__send_media` | reporting: when to report, and sending a rendered answer |

`Bash`, `Write` and `Edit` are explicitly disallowed, and a test pins that.

The role denies no Gmail tool. Finance's Gmail access is read-only only when casa's
assignment of Gmail to finance carries the read profile. Finance can then search and read
mail and download attachments, and casa denies it the tools that send, change or erase mail
or set up the sign-in. An assignment without a profile gives finance every Gmail tool, as
it would any agent.

The read profile needs the Gmail plugin 0.11.0 or later. Casa sets a profile only on a
new assignment, so an assignment made without one is changed by unassigning Gmail from
finance and assigning it again with the profile read; check that the assignment shows the
read profile for finance. Long work runs as a helper of finance's own chat session, and a
helper's Gmail access is the access finance's own session has at that moment, so the same
profile decides it. (Releases 0.24.0 and 0.24.1 denied the Gmail writers in the role
itself, as a stopgap; the profile replaced that.)

## Output discipline, on every read

- Numeric limits and clipped fields; a truncation notice **only** when something was
  truncated.
- Provider text inside an explicit untrusted delimiter, neutralised before wrapping so a
  value cannot forge its own fence.
- No raw provider payload ever leaves the process. The one exception is named and
  validated: the exchange rate below.

## The exchange rate of a foreign-currency payment

A card payment in another currency carries the provider's `exchange_rate` block in the
stored payload (issue #91). `ingest.exchange_rate` reads four fields from it and nothing
else: `exchange_rate`, the rate, `exchange_unit_currency`, its ISO 4217 unit currency,
and `instructed_amount` and `instructed_currency`. The rate and the amount are the
provider's own strings, carried verbatim once they match an unsigned decimal of at most
15 integer and 20 fractional digits (the rate also nonzero); they never pass through
decimal arithmetic, which would round a long fraction to a different value. They come in two pairs, each exposed only
when both halves validate: a rate without its unit currency does not say which way it
converts. A payload without the block, or with a pair that does not validate, exposes
nothing for that pair. `get_transaction` prints an `exchange rate` and an `instructed
amount` line only when there is something to print; `export_history` always carries the
four columns, last.
- Freshness and excluded-account notes on aggregate reads, so a total is never quietly
  partial.

## Source & test map

<!-- BEGIN SOURCEMAP -->
<!-- generated by scripts/verify_docs.py --write-nav; do not hand-edit -->

**Source**
- `plugins/bank-feed/.claude-plugin/plugin.json`
- `role/role.yaml`
- `plugins/bank-feed/server/tools_read.py`
- `plugins/bank-feed/server/tools_auth.py`
- `plugins/bank-feed/server/tools_destructive.py`
- `plugins/bank-feed/server/tools_refresh.py`
- `plugins/bank-feed/server/ingest.py::exchange_rate`

**Tests**
- `tests/test_component.py`
- `tests/test_tools_read.py`
- `tests/test_exchange_rate.py`
- `tests/test_tools_destructive.py`
- `tests/test_server_smoke.py`

**Related**
- [`architecture/overview.md`](../architecture/overview.md)
- [`reference/configuration.md`](../reference/configuration.md)
- [`architecture/approval-card-lines.md`](../architecture/approval-card-lines.md)
<!-- END SOURCEMAP -->
