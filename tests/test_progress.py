import io
import unittest

from ces.core.models import Finding
from ces.core.progress import Console, duration

from .fakes import context


class Progress(unittest.TestCase):
    def test_live_line_counts_and_is_erased_around_log_messages(self):
        stream = io.StringIO()
        console = Console(stream, live=True, interval=60, color=False, verbose=True)
        with console.task("aws.s3", 4) as task:
            task.advance()
            task.advance(error=True)
            console.found()
            console.log("a finding")
        out = stream.getvalue()
        self.assertIn("[aws.s3] [##########----------]  50%  2/4  1 found  1 errors", out)
        self.assertIn("\ra finding\n", out)  # the bar was wiped before the message
        self.assertIn("2/4 done", out)

    def test_redirected_output_has_no_control_characters(self):
        stream = io.StringIO()
        with Console(stream, live=False).task("m", 1200) as task:
            for _ in range(1200):
                task.advance()
        self.assertNotIn("\r", stream.getvalue())
        self.assertEqual(stream.getvalue().splitlines(), ["    m: 500/1200", "    m: 1000/1200"])

    def test_result_lines_are_colored_and_cannot_inject_control_codes(self):
        finding = Finding("aws", "s3-bucket", "a\x1b[2Jb", access="public")
        line = Console(io.StringIO(), color=True).finding(finding)
        self.assertIn("\x1b[1;31mPUBLIC", line)
        self.assertNotIn("\x1b[2J", line)
        self.assertNotIn("\x1b", Console(io.StringIO(), color=False).finding(finding))

    def test_only_new_or_changed_results_are_printed_and_never_mismatches(self):
        ctx, lines = context(), []
        ctx.log = lines.append
        ctx.add(Finding("aws", "s3-bucket", "a"))
        ctx.add(Finding("aws", "s3-bucket", "a"))
        ctx.add(Finding("aws", "s3-bucket", "a", access="public"))
        ctx.add(Finding("aws", "s3-bucket", "b", attribution="mismatch"))
        ctx.note("quiet note")
        self.assertEqual(len(lines), 2)
        self.assertEqual(len(ctx.notes), 1)

    def test_duration(self):
        self.assertEqual([duration(s) for s in (5, 130, 3700)], ["5s", "2m10s", "1h01m"])


if __name__ == "__main__":
    unittest.main()
