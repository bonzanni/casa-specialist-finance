---
name: daily-sync
description: "The daily bank sync's procedure, for the finance specialist: for a turn that a schedule started and that asks for the daily bank sync. A question about the banks or a request to sync now is not it; use the bank-accounts skill and its sync tool."
---

# The daily bank sync

**Only for a turn a schedule started that asks for the daily bank sync.** Otherwise, load
the bank-accounts skill.

This runs once a day, started by a schedule and unseen. The turn calls `daily_sync`
exactly once; the tool decides whether the operator needs to hear anything and hands that
notice to Casa itself. The turn ends silently on either normal answer and on any other
error, and sends one short line only when Casa refused the notice.

1. Call `daily_sync` once, with no arguments.
2. Then end by its answer. It answers in one of four ways:
   - nothing needs the operator (`notice` is null): end the turn without writing anything;
   - a notice was handed to Casa: end the turn without writing anything, because Casa
     posts the notice itself;
   - an error saying a bank needs the operator but Casa did not accept the notice: send
     the operator one short line saying a bank needs their attention and its notice
     could not be delivered. Send it as a message: what you reply in this turn is not
     shown to them. Then end the turn.
   - any other error, for example "Refused, nothing was done: another bank-feed call is
     running": do not call it again, even if the error says to try again; end the turn
     without writing anything. Tomorrow's run is the retry.

Do not retry the sync, call `sync`, start a re-link or write anything else: a failed sync
is retried by tomorrow's run, and on the two normal answers a bank that needs the
operator is already in the notice `daily_sync` handed to Casa. No helper is needed for it.
