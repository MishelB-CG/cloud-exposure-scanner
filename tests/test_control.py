import io
import threading
import unittest
from contextlib import redirect_stderr

from ces import cli
from ces.core import menu, prompt, runner
from ces.core.control import Control, SkipModule, StopScan
from ces.core.module import Module

from .fakes import context


def module(name, body):
    return type(name, (Module,), {"name": f"t.{name}", "run": lambda self, ctx: body(ctx)})


class Checkpoints(unittest.TestCase):
    def test_pause_blocks_until_resumed(self):
        control, passed = Control(), threading.Event()
        control.pause()
        thread = threading.Thread(target=lambda: (control.checkpoint(), passed.set()))
        thread.start()
        self.assertFalse(passed.wait(0.1))
        control.resume()
        self.assertTrue(passed.wait(2))
        thread.join()

    def test_cleanup_goes_through_when_stopping(self):
        control = Control()
        control.stop()
        with control.shield():
            control.checkpoint()
        with self.assertRaises(StopScan):
            control.checkpoint()


class Runner(unittest.TestCase):
    def setUp(self):
        self.ran = []
        self.ctx = context()

    def work(self, name, before=None):
        def body(ctx):
            if before:
                before(ctx)

            def item(number):
                ctx.throttle("t")
                self.ran.append(name)

            ctx.map(item, range(20), workers=2)

        return module(name, body)

    def test_skip_moves_on_to_the_next_module(self):
        runner.run(self.ctx, [self.work("one", lambda c: c.control.skip()), self.work("two")])
        self.assertEqual(set(self.ran), {"two"})
        self.assertEqual(self.ctx.control.skipped, {"t.one"})

    def test_deselected_modules_do_not_run(self):
        first = self.work("one", lambda c: c.control.disabled.add("t.two"))
        runner.run(self.ctx, [first, self.work("two"), self.work("three")])
        self.assertEqual(set(self.ran), {"one", "three"})

    def test_stop_ends_the_scan(self):
        with self.assertRaises(StopScan) as raised:
            runner.run(self.ctx, [self.work("one", lambda c: c.control.stop(checkpoint=True)), self.work("two")])
        self.assertEqual((raised.exception.checkpoint, self.ran), (True, []))


class Menu(unittest.TestCase):
    def setUp(self):
        self.ctx = context()
        self.ctx.console.stream = io.StringIO()
        control = self.ctx.control
        control.planned = ["t.done", "t.now", "t.later"]
        control.finished, control.active = {"t.done"}, "t.now"

    def test_active_and_finished_modules_are_locked(self):
        labels, checked, locked = menu.module_choices(self.ctx.control)
        self.assertEqual((checked, locked), ({0, 1, 2}, {0, 1}))
        self.assertIn("ACTIVE", labels[1])

    def test_deselect_then_skip(self):
        answers = iter([menu.SELECT, menu.SKIP])
        menu.show(self.ctx, 0, select=lambda *a, **k: next(answers), multiselect=lambda *a, **k: {0, 1})
        self.assertEqual(self.ctx.control.disabled, {"t.later"})
        with self.assertRaises(SkipModule):
            self.ctx.control.checkpoint()

    def test_checkboxes(self):
        keys = iter([" ", prompt.DOWN, " ", prompt.ENTER])
        kept = prompt.multiselect("t", ["a", "b"], {0, 1}, {0}, key=lambda: next(keys), stream=io.StringIO(),
                                  ansi=True)
        self.assertEqual(kept, {0})


class Resume(unittest.TestCase):
    def test_command_adds_resume_once(self):
        self.assertEqual(cli.resume_command(["aws", "-a", "1", "--resume"]), "ces aws -a 1 --resume")
