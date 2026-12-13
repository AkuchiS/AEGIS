"""Apply fixes with undo: the nine agreed rules, each tested."""
import io
import json
import os
import stat
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from unittest import mock

from aegis import cli
from aegis.core import report, store
from aegis.host import fix

SUPPORTED = fix.supported()


def mode(p):
    return stat.S_IMODE(os.lstat(p).st_mode)


class _Home(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = os.path.realpath(os.path.join(self.tmp.name, "home"))
        os.makedirs(os.path.join(self.home, ".ssh"))
        os.makedirs(os.path.join(self.home, "proj"))
        self.key = os.path.join(self.home, ".ssh", "id_rsa")
        self.env_file = os.path.join(self.home, "proj", ".env")
        self.script = os.path.join(self.home, "run.sh")
        for p, text, m in ((self.key, "not a real key\n", 0o644), (self.env_file, "X=1\n", 0o644),
                           (self.script, "echo hi\n", 0o666)):
            with open(p, "w") as fh:
                fh.write(text)
            os.chmod(p, m)
        os.chmod(os.path.join(self.home, ".ssh"), 0o755)
        os.chmod(self.home, 0o755)
        self.patches = [mock.patch.dict(os.environ, {"AEGIS_HOME": os.path.join(self.tmp.name, "store"),
                                                     "HOME": self.home})]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        self.tmp.cleanup()

    def _run(self, argv, typed=None, tty=True):
        out = io.StringIO()
        stdin = mock.Mock()
        stdin.isatty.return_value = tty
        answers = mock.Mock(side_effect=[typed] if typed is not None else EOFError)
        with redirect_stdout(out), mock.patch("sys.stdin", stdin), mock.patch("builtins.input", answers):
            code = cli.main(argv)
        return code, out.getvalue()

    def _modes(self):
        return {p: mode(p) for p in (self.key, self.env_file, self.script, os.path.join(self.home, ".ssh"))}

    def _n(self, path):
        plan = store.load_doc("apply-plan.json")
        return str(next(i["n"] for i in plan["items"] if i["path"] == path))



@unittest.skipUnless(SUPPORTED, "apply needs a Unix-like system")
class TestApply(_Home):
    # read-only unless asked / preview first
    def test_preview_lists_and_changes_nothing(self):
        before = self._modes()
        code, out = self._run(["apply"])
        self.assertEqual(code, 0)
        self.assertEqual(self._modes(), before)
        self.assertIn("Nothing has been changed yet", out)
        self.assertIn("~/.ssh/id_rsa", out)
        self.assertIn("-rw-r--r-- → -rw-------", out)
        self.assertIn("~/run.sh", out)
        self.assertIn("does not change system settings", out)

    def test_check_still_changes_nothing(self):
        before = self._modes()
        self._run(["check"])
        self.assertEqual(self._modes(), before)

    # consent per change
    def test_only_the_picked_item_changes_after_yes(self):
        self._run(["apply"])
        before = self._modes()
        code, out = self._run(["apply", self._n(self.key)], typed="yes")
        self.assertEqual(code, 0, out)
        self.assertEqual(mode(self.key), 0o600)
        for p, m in before.items():
            if p != self.key:
                self.assertEqual(mode(p), m, p)
        self.assertIn("1 of 1 changed", out)
        self.assertIn("other accounts can no longer read it", out)

    def test_no_change_without_typed_yes_or_keyboard(self):
        self._run(["apply"])
        before = self._modes()
        for kw in ({"typed": "no"}, {"typed": "y"}, {"typed": None}, {"typed": "yes", "tty": False}):
            code, out = self._run(["apply", "all"], **kw)
            self.assertNotEqual(code, 0)
            self.assertIn("Nothing was changed", out)
            self.assertEqual(self._modes(), before)
        self.assertIsNone(store.load_doc("apply-runs.json"))

    def test_low_risk_takes_only_low_risk_items(self):
        self._run(["apply"])
        env_before, script_before = mode(self.env_file), mode(self.script)
        code, out = self._run(["apply", "low-risk"], typed="yes")
        self.assertEqual(code, 0, out)
        self.assertEqual(mode(self.key), 0o600)
        self.assertEqual(mode(os.path.join(self.home, ".ssh")), 0o700)
        self.assertEqual(mode(self.env_file), env_before)
        self.assertEqual(mode(self.script), script_before)

    def test_bad_picks_and_old_preview_are_refused(self):
        code, out = self._run(["apply", "1"])
        self.assertEqual(code, 2)
        self.assertIn("Run `aegis apply` first", out)
        self._run(["apply"])
        for picks in (["99"], ["x"], ["3-1"]):
            code, out = self._run(["apply"] + picks, typed="yes")
            self.assertEqual(code, 2, picks)
        plan = store.load_doc("apply-plan.json")
        plan["made_ts"] = time.time() - 2 * 3600
        store.save_doc("apply-plan.json", plan)
        before = self._modes()
        code, out = self._run(["apply", "all"], typed="yes")
        self.assertEqual(code, 2)
        self.assertIn("minutes old", out)
        self.assertEqual(self._modes(), before)

    # backup before change
    def test_backup_saved_before_and_no_backup_no_change(self):
        self._run(["apply"])
        before = self._modes()
        with mock.patch.object(store, "save_doc", side_effect=OSError("disk full")):
            code, out = self._run(["apply", "all"], typed="yes")
        self.assertEqual(code, 2)
        self.assertIn("could not save its backup record", out)
        self.assertEqual(self._modes(), before)

        seen = []
        real_save = store.save_doc

        def watch_save(name, doc):
            seen.append((name, json.loads(json.dumps(doc)), mode(self.key)))
            return real_save(name, doc)
        with mock.patch.object(store, "save_doc", side_effect=watch_save):
            self._run(["apply", self._n(self.key)], typed="yes")
        name, doc, key_mode_then = seen[0]
        self.assertEqual(name, "apply-runs.json")
        self.assertEqual(key_mode_then, 0o644)  # saved while the file was still as it was
        self.assertEqual(doc["runs"][-1]["items"][0]["old"], 0o644)
        self.assertEqual(mode(os.path.join(self.tmp.name, "store", "apply-runs.json")), 0o600)

    # undo
    def test_undo_puts_back_exactly(self):
        before = self._modes()
        self._run(["apply"])
        self._run(["apply", "all"], typed="yes")
        self.assertNotEqual(self._modes(), before)
        code, out = self._run(["undo"], typed="yes")
        self.assertEqual(code, 0, out)
        self.assertEqual(self._modes(), before)
        code, out = self._run(["undo"])
        self.assertIn("Nothing to undo", out)
        code, out = self._run(["undo", "--list"])
        self.assertIn("undone", out)

    def test_undo_needs_yes(self):
        self._run(["apply"])
        self._run(["apply", self._n(self.key)], typed="yes")
        code, out = self._run(["undo"], typed="no")
        self.assertEqual(code, 1)
        self.assertEqual(mode(self.key), 0o600)

    def test_undo_leaves_alone_what_changed_since(self):
        self._run(["apply"])
        self._run(["apply", self._n(self.key), self._n(self.script)], typed="yes")
        os.chmod(self.key, 0o400)  # the person changed it again afterwards
        code, out = self._run(["undo"], typed="yes")
        self.assertEqual(mode(self.key), 0o400)
        self.assertEqual(mode(self.script), 0o666)
        self.assertIn("left alone", out)

    def test_undo_after_a_crash_mid_run(self):
        self._run(["apply"])
        real = fix._change
        calls = []

        def crash_after_first(*a):
            if calls:
                raise KeyboardInterrupt
            calls.append(1)
            return real(*a)
        with mock.patch.object(fix, "_change", side_effect=crash_after_first):
            with self.assertRaises(KeyboardInterrupt):
                self._run(["apply", "all"], typed="yes")
        code, out = self._run(["undo"], typed="yes")
        self.assertEqual(code, 0, out)
        self.assertEqual(mode(os.path.join(self.home, ".ssh")), 0o755)
        self.assertEqual(mode(self.key), 0o644)
        self.assertEqual(mode(self.script), 0o666)

    # nothing outside the list is touched, even if the file is swapped
    def test_swapped_file_or_link_is_not_touched(self):
        self._run(["apply"])
        outside = os.path.join(self.tmp.name, "outside.txt")
        with open(outside, "w") as fh:
            fh.write("x")
        os.chmod(outside, 0o644)
        os.remove(self.key)
        os.symlink(outside, self.key)
        with open(self.env_file + ".new", "w") as fh:
            fh.write("Y=2\n")
        os.chmod(self.env_file + ".new", 0o644)
        os.replace(self.env_file + ".new", self.env_file)
        code, out = self._run(["apply", self._n(self.key), self._n(self.env_file)], typed="yes")
        self.assertEqual(mode(outside), 0o644)
        self.assertEqual(mode(self.env_file), 0o644)
        self.assertIn("0 of 2 changed", out)
        self.assertEqual(code, 2)

    def test_links_and_folders_outside_home_are_not_offered(self):
        outside = os.path.join(self.tmp.name, "creds")
        with open(outside, "w") as fh:
            fh.write("x")
        os.chmod(outside, 0o644)
        os.makedirs(os.path.join(self.home, ".aws"))
        os.symlink(outside, os.path.join(self.home, ".aws", "credentials"))
        plan, skipped, _ = fix.preview(self.home)
        self.assertNotIn(os.path.join(self.home, ".aws", "credentials"), [i["path"] for i in plan["items"]])
        self.assertIn(os.path.join(self.home, ".aws", "credentials"), [p for p, _ in skipped])

    # lock-out guard: only ever takes access away from others
    def test_engine_refuses_any_other_kind_of_change(self):
        self.assertTrue(fix.safe_change(0o644, 0o600))
        self.assertTrue(fix.safe_change(0o666, 0o664))
        self.assertFalse(fix.safe_change(0o600, 0o644))   # adds access
        self.assertFalse(fix.safe_change(0o644, 0o400))   # changes the owner's own access
        self.assertFalse(fix.safe_change(0o4755, 0o0700))  # drops setuid
        self.assertFalse(fix.safe_change(0o600, 0o600))
        self._run(["apply"])
        plan = store.load_doc("apply-plan.json")
        plan["items"][0]["new"] = 0o777
        store.save_doc("apply-plan.json", plan)
        before = self._modes()
        code, out = self._run(["apply", "all"], typed="yes")
        self.assertEqual(code, 2)
        self.assertIn("Refused", out)
        self.assertEqual(self._modes(), before)

    def test_item_outside_home_in_a_tampered_preview_is_refused(self):
        outside = os.path.join(self.tmp.name, "outside.txt")
        with open(outside, "w") as fh:
            fh.write("x")
        os.chmod(outside, 0o644)
        self._run(["apply"])
        plan = store.load_doc("apply-plan.json")
        st = os.stat(outside)
        plan["items"][0].update(path=outside, dev=st.st_dev, ino=st.st_ino, is_dir=False, old=0o644, new=0o600)
        store.save_doc("apply-plan.json", plan)
        code, out = self._run(["apply", "1"], typed="yes")
        self.assertEqual(code, 2)
        self.assertEqual(mode(outside), 0o644)

    def test_one_run_at_a_time(self):
        self._run(["apply"])
        with store.apply_lock():
            code, out = self._run(["apply", "all"], typed="yes")
        self.assertEqual(code, 2)
        self.assertIn("another `aegis apply`", out)
        self.assertEqual(mode(self.key), 0o644)

    # never touch secrets
    def test_making_changes_never_reads_files(self):
        self._run(["apply"])
        plan = store.load_doc("apply-plan.json")
        items = plan["items"]
        with mock.patch("os.read", side_effect=AssertionError("read a file")), \
                mock.patch("builtins.open", side_effect=AssertionError("opened a file with open()")):
            code = fix.apply(items, self.home, lambda *a: None)
        self.assertEqual(code, 0)
        self.assertEqual(mode(self.key), 0o600)

    # plain log
    def test_change_log_says_what_why_and_how_to_undo(self):
        self._run(["apply"])
        self._run(["apply", self._n(self.key)], typed="yes")
        self._run(["undo"], typed="yes")
        with open(os.path.join(self.tmp.name, "store", "changes.log")) as fh:
            log = fh.read()
        self.assertIn(self.key, log)
        self.assertIn("-rw-r--r-- → -rw-------", log)
        self.assertIn("why: key or password file", log)
        self.assertIn("chmod 644", log)
        self.assertIn("put back", log)
        self.assertNotIn("not a real key", log)
        self.assertEqual(mode(os.path.join(self.tmp.name, "store", "changes.log")), 0o600)

    def test_plan_points_to_apply(self):
        self._run(["check"])
        code, out = self._run(["plan"])
        self.assertIn("aegis apply", out)


@unittest.skipUnless(SUPPORTED, "apply needs a Unix-like system")
class TestApplyEdges(_Home):
    """Problems found in review: links part-way, hard links, crashes, retries, the log file itself."""

    def test_folder_swapped_for_a_link_after_preview(self):
        self._run(["apply"])
        away = os.path.join(self.tmp.name, "away")
        os.rename(os.path.join(self.home, "proj"), away)
        os.symlink(away, os.path.join(self.home, "proj"))
        code, out = self._run(["apply", self._n(self.env_file)], typed="yes")
        self.assertEqual(mode(os.path.join(away, ".env")), 0o644)
        self.assertIn("could not open it safely", out)

    def test_hard_linked_file_is_not_offered_or_changed(self):
        other = os.path.join(self.tmp.name, "other-name")
        os.link(self.env_file, other)
        plan, skipped, _ = fix.preview(self.home)
        self.assertNotIn(self.env_file, [i["path"] for i in plan["items"]])
        self.assertIn("hard link", dict(skipped)[self.env_file])
        os.remove(other)
        plan, _, _ = fix.preview(self.home)
        os.link(self.env_file, other)  # linked after the preview
        it = next(i for i in plan["items"] if i["path"] == self.env_file)
        fix.apply([it], self.home, lambda *a: None)
        self.assertEqual(mode(other), 0o644)

    def test_preview_never_opens_a_file(self):
        real_open = os.open

        def only_folders(path, flags, *a, **k):
            if not flags & getattr(os, "O_DIRECTORY", 0) and "store" not in str(path) and \
                    not str(path).startswith("."):
                raise AssertionError("opened %s" % path)
            return real_open(path, flags, *a, **k)
        with mock.patch("builtins.open", side_effect=AssertionError("open()")), \
                mock.patch("os.open", side_effect=only_folders):
            items, _, _ = fix.candidates(self.home)
        self.assertTrue(items)

    def test_crash_does_not_let_undo_open_what_aegis_never_closed(self):
        self._run(["apply"])
        os.chmod(self.key, 0o600)  # someone else tightened it after the preview
        real = fix._change
        calls = []

        def crash_on_second(*a):
            calls.append(1)
            if len(calls) == 3:
                raise KeyboardInterrupt
            return real(*a)
        with mock.patch.object(fix, "_change", side_effect=crash_on_second):
            with self.assertRaises(KeyboardInterrupt):
                self._run(["apply", "all"], typed="yes")
        self._run(["undo"], typed="yes")
        self.assertEqual(mode(self.key), 0o600)

    def test_undo_retries_what_it_could_not_reach(self):
        self._run(["apply"])
        self._run(["apply", self._n(self.key)], typed="yes")
        with mock.patch.object(fix, "_open_in_home", side_effect=OSError(13, "Permission denied")):
            code, out = self._run(["undo"], typed="yes")
        self.assertEqual(code, 1)
        self.assertIn("again to retry", out)
        self.assertEqual(mode(self.key), 0o600)
        code, out = self._run(["undo"], typed="yes")
        self.assertEqual(code, 0, out)
        self.assertEqual(mode(self.key), 0o644)

    def test_runs_with_changes_in_place_are_never_dropped(self):
        self._run(["apply"])
        self._run(["apply", self._n(self.key)], typed="yes")
        first = fix._load_runs()["runs"][0]["id"]
        runs = fix._load_runs()
        runs["runs"] += [{"id": "x%d" % i, "when": "w", "home": self.home, "items": []} for i in range(60)]
        store.save_doc("apply-runs.json", runs)
        self._run(["apply"])
        self._run(["apply", self._n(self.script)], typed="yes")
        ids = [r["id"] for r in fix._load_runs()["runs"]]
        self.assertIn(first, ids)
        self.assertLessEqual(len(ids), 51)

    def test_hard_linked_change_log_is_refused(self):
        os.makedirs(os.path.join(self.tmp.name, "store"), mode=0o700, exist_ok=True)
        victim = os.path.join(self.tmp.name, "victim.txt")
        with open(victim, "w") as fh:
            fh.write("keep\n")
        os.link(victim, os.path.join(self.tmp.name, "store", "changes.log"))
        with self.assertRaises(OSError):
            store.append_log("x", name="changes.log")
        with open(victim) as fh:
            self.assertEqual(fh.read(), "keep\n")

    def test_folder_others_can_change_is_refused(self):
        self._run(["apply"])
        os.chmod(os.path.join(self.home, "proj"), 0o777)
        self._run(["apply", self._n(self.env_file)], typed="yes")
        self.assertEqual(mode(self.env_file), 0o644)
        os.chmod(os.path.join(self.home, "proj"), 0o755)

    def test_undo_leaves_an_edited_file_alone(self):
        self._run(["apply"])
        self._run(["apply", self._n(self.env_file)], typed="yes")
        time.sleep(0.01)
        with open(self.env_file, "a") as fh:
            fh.write("NEW=1\n")
        code, out = self._run(["undo"], typed="yes")
        self.assertEqual(mode(self.env_file), 0o600)
        self.assertIn("left alone", out)

    def test_unsure_undo_stays_open(self):
        self._run(["apply"])
        self._run(["apply", self._n(self.key)], typed="yes")
        with mock.patch.object(fix, "_change", return_value=(fix.UNSURE, None)):
            code, out = self._run(["undo"], typed="yes")
        self.assertEqual(code, 1)
        self.assertNotIn("✓", out)
        self.assertTrue(fix._open_items(fix._load_runs()["runs"][-1]))

    def test_missing_log_lines_are_written_next_time(self):
        self._run(["apply"])
        with mock.patch.object(fix, "_note", return_value=False):
            self._run(["apply", self._n(self.key)], typed="yes")
        self._run(["undo", "--list"])
        self._run(["apply"])
        self._run(["apply", self._n(self.script)], typed="yes")
        with open(os.path.join(self.tmp.name, "store", "changes.log")) as fh:
            log = fh.read()
        self.assertIn(self.key, log)
        self.assertIn("written late", log)

    def test_new_run_is_kept_even_when_fifty_are_open(self):
        self._run(["apply"])
        runs = {"runs": [{"id": "old%d" % i, "when": "w", "home": self.home,
                          "items": [{"result": fix.DONE, "logged": True}]} for i in range(50)]}
        store.save_doc("apply-runs.json", runs)
        self._run(["apply", self._n(self.key)], typed="yes")
        last = fix._load_runs()["runs"][-1]
        self.assertEqual(last["items"][0]["path"], self.key)

    def test_undo_puts_files_back_before_their_folder(self):
        os.chmod(os.path.join(self.home, ".ssh"), 0o777)
        self._run(["apply"])
        self._run(["apply", "low-risk"], typed="yes")
        code, out = self._run(["undo"], typed="yes")
        self.assertEqual(code, 0, out)
        self.assertEqual(mode(os.path.join(self.home, ".ssh")), 0o777)
        self.assertEqual(mode(self.key), 0o644)
        os.chmod(os.path.join(self.home, ".ssh"), 0o755)

    def test_unsure_apply_is_not_opened_up_by_undo(self):
        self._run(["apply"])
        real = fix._change

        def crash_after_mark(it, home, frm, to, strict, before):
            before()
            raise KeyboardInterrupt
        with mock.patch.object(fix, "_change", side_effect=crash_after_mark):
            with self.assertRaises(KeyboardInterrupt):
                self._run(["apply", self._n(self.key)], typed="yes")
        os.chmod(self.key, 0o600)  # something else tightened it meanwhile
        code, out = self._run(["undo"], typed="yes")
        self.assertEqual(mode(self.key), 0o600)
        self.assertIn("cannot tell", out)
        self.assertIn("chmod 644", out)
        del real

    def test_crash_during_undo_is_finished_and_logged_next_time(self):
        self._run(["apply"])
        self._run(["apply", self._n(self.key)], typed="yes")
        real = fix._change

        def crash_after_change(it, home, frm, to, strict, before):
            r = real(it, home, frm, to, strict, before)
            raise KeyboardInterrupt
        with mock.patch.object(fix, "_change", side_effect=crash_after_change):
            with self.assertRaises(KeyboardInterrupt):
                self._run(["undo"], typed="yes")
        self.assertEqual(mode(self.key), 0o644)
        with mock.patch.object(fix, "_open_in_home", side_effect=OSError(13, "Permission denied")):
            code, out = self._run(["undo"], typed="yes")  # a retry that cannot reach it keeps the marker
        self.assertEqual(code, 1)
        code, out = self._run(["undo"], typed="yes")
        self.assertEqual(code, 0, out)
        with open(os.path.join(self.tmp.name, "store", "changes.log")) as fh:
            self.assertIn("put back", fh.read())
        self.assertFalse(fix._open_items(fix._load_runs()["runs"][-1]))

    def test_interrupted_undo_retry_does_not_open_up_after_other_changes(self):
        self._run(["apply"])
        self._run(["apply", self._n(self.key)], typed="yes")

        def crash_after_mark(it, home, frm, to, strict, before):
            before()
            raise KeyboardInterrupt
        with mock.patch.object(fix, "_change", side_effect=crash_after_mark):
            with self.assertRaises(KeyboardInterrupt):
                self._run(["undo"], typed="yes")
        os.chmod(self.key, 0o400)
        os.chmod(self.key, 0o600)  # something else touched it meanwhile
        self._run(["undo"], typed="yes")
        self.assertEqual(mode(self.key), 0o600)

    def test_look_only_failure_keeps_an_interrupted_undo_open(self):
        self._run(["apply"])
        self._run(["apply", self._n(self.key)], typed="yes")
        real = fix._change

        def crash_after_change(it, home, frm, to, strict, before):
            real(it, home, frm, to, strict, before)
            raise KeyboardInterrupt
        with mock.patch.object(fix, "_change", side_effect=crash_after_change):
            with self.assertRaises(KeyboardInterrupt):
                self._run(["undo"], typed="yes")
        calls = []

        def second_call_fails(*a):
            calls.append(1)
            if len(calls) == 2:
                return "not changed: AEGIS could not open it safely (busy)", None
            return real(*a)
        with mock.patch.object(fix, "_change", side_effect=second_call_fails):
            code, _ = self._run(["undo"], typed="yes")
        self.assertEqual(code, 1)
        code, out = self._run(["undo"], typed="yes")
        self.assertEqual(code, 0, out)
        with open(os.path.join(self.tmp.name, "store", "changes.log")) as fh:
            self.assertIn("put back", fh.read())

    def test_unreachable_is_not_mistaken_for_gone(self):
        self._run(["apply"])
        self._run(["apply", self._n(self.env_file)], typed="yes")
        proj = os.path.join(self.home, "proj")
        os.chmod(proj, 0o000)
        try:
            code, out = self._run(["undo"], typed="yes")
        finally:
            os.chmod(proj, 0o755)
        if os.getuid() != 0:
            self.assertEqual(code, 1, out)
            self.assertNotIn("gone", out)
            code, out = self._run(["undo"], typed="yes")
            self.assertEqual(code, 0, out)
            self.assertEqual(mode(self.env_file), 0o644)

    def test_log_undo_command_names_the_exact_file(self):
        self.assertEqual(fix._shell_path("/h/a b"), "'/h/a b'")
        self.assertEqual(fix._shell_path("/h/a\nb'c"), "$'/h/a\\x0ab\\x27c'")

    def test_odd_file_names_cannot_forge_lines(self):
        self.assertEqual(fix.safe_text("a\nb\x1b[2J"), "a\\x0ab\\x1b[2J")


class TestApplyUnsupported(unittest.TestCase):
    def test_clear_message_where_not_supported(self):
        out = io.StringIO()
        with redirect_stdout(out), mock.patch.object(fix, "supported", return_value=False):
            self.assertEqual(cli.main(["apply"]), 2)
            self.assertEqual(cli.main(["undo"]), 2)
        self.assertIn("not supported", out.getvalue())
        self.assertIn("Nothing was changed", out.getvalue())

    def test_plan_hint_only_for_fixable_host_findings(self):
        from aegis.core.findings import finding
        r = {"part": "host", "target": "t", "when": "w", "score": 50,
             "findings": [finding("mac.firewall", "host", "Firewall", "medium", "fail", "Off.")]}
        self.assertNotIn("aegis apply", report.plan(r))
        r["findings"].append(finding("files.keyperms", "host", "Keys", "high", "fail", "1 file"))
        self.assertIn("aegis apply", report.plan(r))


if __name__ == "__main__":
    unittest.main()
