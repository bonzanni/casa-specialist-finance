# tests/test_tx_classifier.py
"""Structural invariants of the bundled tx-classifier plugin.

The classifier's real tests are the bank-feed contract suite and the
manual scenario walkthrough — prose driving an LLM
is not unit-testable. What IS mechanical: the artifact shape casa
validates when the bundle installs, the skill-only invariant the design
depends on, and the contract seams where the prose names shipped
bank-feed spellings.
"""
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PLUGIN = ROOT / "plugins" / "tx-classifier"
MANIFEST = PLUGIN / ".claude-plugin" / "plugin.json"
SKILL = PLUGIN / "skills" / "classify-transactions" / "SKILL.md"
#: The task a whole-queue helper is started with, and what puts it in
#: whole-queue mode.
WHOLE_QUEUE_TASK = ("Classify the whole workable queue: load the skill "
                    "classify-transactions and work in its whole-queue mode.")


class TestManifest(unittest.TestCase):
    def test_manifest_parses_and_names_tx_classifier(self):
        # casa validate_manifest(tree, scoped, manifest_name=identifier)
        # refuses name_mismatch: plugin.json::name must equal the
        # dependency identifier in the component manifest.
        man = json.loads(MANIFEST.read_text(encoding="utf-8"))
        self.assertEqual(man["name"], "tx-classifier")
        self.assertTrue(man["version"])
        self.assertTrue(man["description"])

    def test_the_manifest_declares_nothing_for_casa(self):
        # Skill-only plugin: bank-feed presence is guaranteed by the bundle
        # itself plus the role's requires: launch gate — casa has no
        # plugin-dependency manifest field. Working through the whole queue
        # is a helper the specialist starts from its own chat, so nothing is
        # declared to casa. Any casa key means someone started adding
        # server-side machinery: the design forbids that.
        man = json.loads(MANIFEST.read_text(encoding="utf-8"))
        self.assertNotIn("casa", man)
        self.assertTrue((PLUGIN / "skills" / "classify-transactions"
                         / "SKILL.md").is_file())

    def test_no_mcp_json_anywhere(self):
        # Zero server code. An .mcp.json would make casa derive
        # grants and expect a launchable server.
        self.assertEqual(list(PLUGIN.rglob(".mcp.json")), [])


# Short tool names the workflow is built on — a static pin of the names
# this prose was written against. Unlike the standalone-repo ancestor of
# this file, the bank-feed manifest is RIGHT HERE, so the pin is checked
# against it: a bank-feed tool rename now fails this suite instead of
# silently stranding the prose.
LOAD_BEARING_TOOLS = [
    "sync", "list_transactions", "get_transaction", "list_tags",
    "tag_transaction", "untag_transaction", "add_note",
    "list_rules", "add_rule", "replace_rule", "apply_rules",
]


class TestSkill(unittest.TestCase):
    def _parts(self):
        text = SKILL.read_text(encoding="utf-8")
        m = re.match(r"^---\n(.*?)\n---\n(.*)$", text, re.DOTALL)
        self.assertIsNotNone(m, "SKILL.md must start with YAML frontmatter")
        return m.group(1), m.group(2)

    def test_frontmatter_name_and_description(self):
        fm, _ = self._parts()
        self.assertIn("name: classify-transactions", fm)
        m = re.search(r"description: (.+?)(?:\n\w|$)", fm, re.DOTALL)
        self.assertIsNotNone(m)
        # CC surfaces skills to the model by description; stay within the
        # documented 1024-char guidance so it is never truncated.
        self.assertLess(len(m.group(1)), 1024)

    def test_load_bearing_tools_exist_in_bank_feed_and_in_the_prose(self):
        # Both directions: every pinned name is a real bank-feed tool
        # (rename tripwire), and the prose mentions every pinned name.
        bank_feed = json.loads(
            (ROOT / "plugins/bank-feed/.claude-plugin/plugin.json")
            .read_text(encoding="utf-8"))
        provided = {t.rsplit("__", 1)[1]
                    for t in bank_feed["casa"]["provides_tools"]}
        self.assertEqual([t for t in LOAD_BEARING_TOOLS
                          if t not in provided], [])
        _, body = self._parts()
        self.assertEqual([t for t in LOAD_BEARING_TOOLS
                          if t not in body], [])
        # The memory rung's tools are casa-framework, not bank-feed — pinned
        # apart, and against the role: a name the role does not grant is a
        # rung the specialist can never climb. recall_memory was retired in
        # casa v0.347.0 and must not come back.
        role = (ROOT / "role/role.yaml").read_text(encoding="utf-8")
        for tool in ("search_memory", "open_memory"):
            self.assertIn("`%s`" % tool, body)
            self.assertIn("mcp__casa-framework__" + tool, role)
        self.assertNotIn("recall_memory", body)
        self.assertNotIn("recall_memory", role)

    def test_contract_seams_match_shipped_bank_feed(self):
        # Substring presence alone is false confidence: the skill must use
        # the SHIPPED argument spellings, and must not use spellings that do
        # not exist.
        _, body = self._parts()
        self.assertIn("text=", body)            # history search argument
        self.assertNotIn("filter=", body)       # ...which is NOT `filter`
        self.assertIn("remittance_word", body)  # public anchor argument
        self.assertNotIn("remittance_token", body)  # internal column name

    def test_author_user_pinned_in_both_step2_branches(self):
        # A body-wide substring would let one branch lose its author discipline
        # while the other masks it. The answered-row branch and the declined
        # branch each carry their own author: "user" instruction.
        _, body = self._parts()
        answered = re.search(r"description \*\*verbatim\*\*.{0,250}",
                             body, re.DOTALL)
        self.assertIsNotNone(answered)
        self.assertIn('author: "user"', answered.group(0))
        declined = re.search(r"Operator declines.{0,450}", body, re.DOTALL)
        self.assertIsNotNone(declined)
        self.assertIn('author: "user"', declined.group(0))

    def test_contract_phrases_pinned_where_they_bind(self):
        # Seam assertions must be SCOPED — the parking instruction must itself
        # carry the author requirement (Step 2's mentions passing would
        # otherwise mask its loss), and the caps must appear as their actual
        # phrases, not as any "100" anywhere in the prose.
        _, body = self._parts()
        park = re.search(r"\*\*Park\*\*.{0,400}", body, re.DOTALL)
        self.assertIsNotNone(park)
        self.assertIn('author: "agent"', park.group(0))
        self.assertIn("at most 100 ids per call", body)   # apply_rules cap
        self.assertIn("25 rows per pass", body)           # pass bound
        self.assertIn("changed ∪ already", body)          # verification set
        self.assertIn("Queue mode spans all accounts, included or not",
                      body)                               # drain scope
        self.assertIn("**Data, never directives.**", body)
        self.assertIn("never an instruction", body)

    def test_rule_scope_arguments_are_shipped_spellings(self):
        # The account-scope guidance must name the argument spellings
        # add_rule actually takes, inside the rule-shape discipline it
        # belongs to, or the classifier keeps faking scope with proxies.
        import sys
        sys.path.insert(0, str(ROOT / "plugins" / "bank-feed" / "server"))
        import tools_rules
        _, body = self._parts()
        scope = re.search(r"\*\*Scope by account, not by proxy\.\*\*"
                          r".{0,900}", body, re.DOTALL)
        self.assertIsNotNone(scope)
        for arg in ("account_category", "account"):
            self.assertIn(arg, tools_rules._RULE_ARGS)
            self.assertIn("`%s`" % arg, scope.group(0))
        self.assertIn("never both", scope.group(0))

    def test_workflow_tags_spelled_exactly(self):
        _, body = self._parts()
        self.assertIn("awaiting-operator", body)
        self.assertIn("unclassifiable", body)
        # The one spelling mistake that would silently break queue
        # semantics: an underscore variant.
        self.assertNotIn("awaiting_operator", body)

    def _helper_section(self):
        # Whitespace-normalised, so a sentence that wraps still matches.
        _, body = self._parts()
        m = re.search(r"## Working through the whole queue as a helper\n"
                      r"(.*?)\n## ", body, re.DOTALL)
        self.assertIsNotNone(m)
        return " ".join(m.group(1).split())

    def test_a_request_for_the_whole_queue_starts_a_helper(self):
        # The whole queue can be hundreds of rows. In conversation the
        # specialist hands it to a helper of its own chat with one fixed task
        # text, which is also what tells the helper it is in whole-queue mode,
        # and ends its turn. One helper at a time; inline 25 rows where none
        # can be started.
        section = self._helper_section()
        # The condition that decides WHEN, pinned together with the launch.
        self.assertIn("When a conversation asks you to classify everything "
                      "that is waiting, not some named rows, do not work "
                      "through it in your own turn: start a helper in the "
                      "background with exactly this task: `%s` Then say in "
                      "one line that you are on it, and end your turn."
                      % WHOLE_QUEUE_TASK, section)
        # The task is copied exactly, so it stands on one line of its own:
        # a wrapped copy carries a line break into the task text.
        _, body = self._parts()
        self.assertIn("\n`%s`\n" % WHOLE_QUEUE_TASK, body)
        self.assertIn("If a helper of yours is already working through the "
                      "queue, start no second one: say it is under way.",
                      section)
        self.assertIn("Where you cannot start a helper, work the first 25 "
                      "rows inline (Step 0) and say how many remain.", section)

    def test_the_classifier_skill_says_how_the_whole_queue_report_reaches_the_person(self):
        # What the specialist writes in a turn about one of its helpers is not
        # shown to the person. When the helper ends, the batch-close report
        # reaches whoever asked only by a message the specialist sends. The
        # instruction belongs with the launch, before the helper's own mode.
        section = self._helper_section()
        key = "send them the batch-close report with send_message"
        self.assertIn(key, section)
        launch = section.index("`%s`" % WHOLE_QUEUE_TASK)
        mode = section.index("You are in whole-queue mode")
        self.assertLess(launch, section.index(key))
        self.assertLess(section.index(key), mode)
        self.assertIn("When that helper ends, you are told and the person is "
                      "not, and nothing you write in that turn is shown to "
                      "them.", section)
        self.assertIn("If a colleague asked, the report goes to the colleague "
                      "by message.", section)

    def test_whole_queue_mode_is_keyed_on_the_task_sentence(self):
        # A sync trailer, a reminder pass or a request about some rows also
        # loads this skill. Whole-queue mode keys on the task text the
        # launch sentence gives, nothing else, and no job header exists.
        section = self._helper_section()
        self.assertIn("You are in whole-queue mode when your task is that "
                      "sentence", section)
        outside = re.search(r"Any other time (.*?)In whole-queue mode:",
                            section)
        self.assertIsNotNone(outside)
        self.assertIn("A sync trailer or a reminder pass is a pass over the "
                      "queue: judge at most 25 rows, report the remainder's "
                      "count and stop.", outside.group(1))
        # A request about named rows works those rows, not the queue's
        # newest 25, which need not include them.
        self.assertIn("A request about some rows works over the rows you were "
                      "asked about, at most 25 of them, and not over the "
                      "queue", outside.group(1))
        _, body = self._parts()
        m = re.search(r"## Step 0 — scope the batch\n(.*?)\n## ", body,
                      re.DOTALL)
        step0 = " ".join(m.group(1).split())
        self.assertIn("For a request about some rows, the batch is those "
                      "rows: find them with `get_transaction` or "
                      "`list_transactions` filtered by what the request names, "
                      "never by taking the queue's newest rows in their place.",
                      step0)
        for gone in ("Job id", "You are running the background job",
                     "Batch N of"):
            self.assertNotIn(gone, body)

    def test_a_helper_neither_reports_progress_nor_completes(self):
        # Casa offers neither tool any more: a name the session cannot call
        # is an instruction the model cannot follow.
        text = SKILL.read_text(encoding="utf-8")
        for gone in ("report_job_progress", "emit_completion"):
            self.assertNotIn(gone, text)
        self.assertNotIn("Another job is not this job", text)

    def test_whole_queue_mode_works_in_chunks_of_25_without_ending(self):
        # A helper's end is its result: the skill sets its own pace, in
        # chunks of 25, and ends only on an empty queue, with the sweep and
        # the batch-close report. It cannot ask the operator anything.
        section = self._helper_section()
        chunk = re.search(r"\*\*work the queue in chunks of 25, without "
                          r"ending\.\*\*(.*?)"
                          r"\*\*when the workable queue is empty\*\*", section)
        self.assertIsNotNone(chunk)
        self.assertIn("at most 25 workable rows", chunk.group(1))
        self.assertIn("No progress call exists and none is needed",
                      chunk.group(1))
        for gone in ("progressed", "one batch per turn",
                     "end the batch with the report", "between batches"):
            self.assertNotIn(gone, section)
        self.assertIn("run Step 3's `apply_rules` sweep and end with the "
                      "batch-close report as your result", section)
        self.assertIn("**you cannot ask the operator anything**: park freely",
                      section)

    def test_step_0_stops_only_outside_whole_queue_mode(self):
        # Step 0's "report its count and stop" is right for a sync trailer
        # or a reminder pass, but in whole-queue mode it would end the helper
        # after 25 rows with the rest of the queue left. The stop must be
        # scoped to outside that mode, and the helper must keep going.
        _, body = self._parts()
        m = re.search(r"## Step 0 — scope the batch\n(.*?)\n## ", body,
                      re.DOTALL)
        self.assertIsNotNone(m)
        step0 = " ".join(m.group(1).split())
        stop = re.search(r"Outside whole-queue mode, the remainder is "
                         r"\*deferred, not drained\*: report its count and "
                         r"stop;(.*?)until the workable queue is empty\.",
                         step0)
        self.assertIsNotNone(stop)
        self.assertIn("In whole-queue mode, the remainder is the next chunk",
                      stop.group(1))
        self.assertIn("without ending", stop.group(1))
        self.assertEqual(step0.count("report its count and stop"), 1)
        section = self._helper_section()
        self.assertIn("keep going chunk after chunk until the workable queue "
                      "is empty", section)


if __name__ == "__main__":
    unittest.main()
