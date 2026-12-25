import unittest

from bench_search import block, regression, validate


class SearchBenchTests(unittest.TestCase):
    def test_issue_286_log_counts(self):
        chunk = block(6000, 0)
        self.assertEqual(len(chunk), 6000 * 90)
        self.assertEqual(chunk.count(b"status=500"), 1000)
        for hits in (74, 75):
            header = block(4000, hits)
            self.assertEqual(len(header) + 166 * len(chunk), 90_000_000)
            self.assertEqual(header.count(b"X" * 30), hits)
            self.assertEqual(header.count(b"status=500"), 666)

    def test_validate_checks_all_jobs_counts_and_execution_route(self):
        expected = ["logs/a.log:1", "logs/b.log:2"]
        text = "=== [1] ===\n./logs/b.log:2\n[2ms · built-in]\nlogs/a.log:1\n[1ms · built-in]"
        validate({"content": [{"text": text}]}, expected, 2)
        for bad in (text.replace("log:1", "log:2"), text + "\nlogs/a.log:1",
                    text.replace("built-in", "external"), text.splitlines()[1]):
            with self.assertRaises(RuntimeError):
                validate({"content": [{"text": bad}]}, expected, 2)

    def test_warning_requires_absolute_and_relative_slowdown(self):
        self.assertFalse(regression(1, 25))
        self.assertFalse(regression(100, 150))
        self.assertTrue(regression(100, 151))


if __name__ == "__main__":
    unittest.main()
