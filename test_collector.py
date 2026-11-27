import unittest

import collector


class ParseTests(unittest.TestCase):
    def test_header_and_separator_ignored(self):
        self.assertIsNone(collector.parse_line("TIMESTAMP_MS PID      UID        SYSCALL          PATH"))
        self.assertIsNone(collector.parse_line("-" * 64))

    def test_normal_line(self):
        line = "1714829142   1234     1000       openat           /etc/passwd\n"
        self.assertEqual(collector.parse_line(line),
                         (1714829142, 1234, 1000, "openat", "/etc/passwd"))

    def test_path_with_spaces(self):
        line = "1714829142   1234     1000       openat           /home/u/My Docs/a b.txt"
        self.assertEqual(collector.parse_line(line)[4], "/home/u/My Docs/a b.txt")

    def test_garbage_ignored(self):
        self.assertIsNone(collector.parse_line("12 abc 1000 openat /x"))
        self.assertIsNone(collector.parse_line(""))


class IngestTests(unittest.TestCase):
    LINES = [
        "100 1 1000 openat /etc/passwd\n",
        "101 1 1000 execve /usr/bin/ls\n",
        "102 99 1000 openat /proc/syscall_monitor\n",  # the collector itself
    ]

    def test_idempotent(self):
        conn = collector.connect(":memory:")
        self.assertEqual(collector.ingest(conn, self.LINES, skip_pid=99), (3, 2, 2))
        self.assertEqual(collector.ingest(conn, self.LINES, skip_pid=99), (3, 2, 0))
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM events").fetchone()[0], 2)

    def test_category_longest_prefix(self):
        conn = collector.connect(":memory:")
        collector.ingest(conn, ["1 1 1 openat /dev/shm/x\n", "2 1 1 openat /etc/shadow\n",
                                "3 1 1 openat /etc/hosts\n", "4 1 1 openat /home/a/.ssh/id\n"])
        cats = dict(conn.execute("SELECT path, category FROM event_enriched"))
        self.assertEqual(cats["/dev/shm/x"], "temp")
        self.assertEqual(cats["/etc/shadow"], "sensitive")
        self.assertEqual(cats["/etc/hosts"], "config")
        self.assertEqual(cats["/home/a/.ssh/id"], "sensitive")


if __name__ == "__main__":
    unittest.main()
