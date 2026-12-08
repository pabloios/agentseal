import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from engine.trace import TraceError, normalize_trace


class TraceNormalizationTests(unittest.TestCase):
    def normalize(self, raw, *, max_events=200_000, dedupe=True):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        raw_path = root / "raw"
        output_path = root / "events.ndjson"
        raw_path.write_text(raw, encoding="utf-8")
        summary = normalize_trace(
            raw_path,
            output_path,
            max_events=max_events,
            dedupe=dedupe,
        )
        events = [
            json.loads(line)
            for line in output_path.read_text(encoding="utf-8").splitlines()
        ]
        return summary, events

    def test_normalizes_exec_file_access_write_and_network_syscalls(self):
        summary, events = self.normalize(
            '1700000000.100000 execve("/bin/sh", ["sh", "-c", '
            '"curl --token=secret https://example.test"], 0x0 /* 0 vars */) = 0\n'
            '1700000000.101000 openat(AT_FDCWD, '
            '"/work/.claude/settings.json", O_RDONLY|O_CLOEXEC) = 3\n'
            '1700000000.103000 openat(AT_FDCWD, "/work/out.txt", '
            "O_WRONLY|O_CREAT|O_TRUNC, 0666) = 4\n"
            '1700000000.104000 connect(3, {sa_family=AF_INET, '
            'sin_port=htons(443), sin_addr=inet_addr("8.8.8.8")}, 16) '
            '= -1 ECONNREFUSED (Connection refused)\n'
        )

        self.assertEqual((summary.count, summary.unique_count), (4, 4))
        self.assertFalse(summary.truncated)
        self.assertEqual(
            [event["kind"] for event in events],
            ["exec", "file.read", "file.write", "net.connect"],
        )
        self.assertEqual(
            [event["t"] for event in events],
            [0, 1, 3, 4],
        )
        self.assertEqual(events[1]["path"], ".claude/settings.json")
        self.assertEqual(events[1]["cwd"], "/work")
        self.assertEqual(events[2]["path"], "out.txt")
        self.assertEqual(events[0]["ppid"], 0)
        self.assertEqual(events[3]["host"], "8.8.8.8")
        self.assertEqual(events[3]["ipClass"], "public")
        self.assertEqual(events[0]["argv"][-1], "curl --token=<redacted> https://example.test")
        self.assert_trace_schema(events)

    def test_deduplicates_environment_file_reads_and_counts_occurrences(self):
        summary, events = self.normalize(
            '1700000000.100000 openat(AT_FDCWD, "/work/.env", O_RDONLY) = 3\n'
            '1700000000.200000 openat(AT_FDCWD, "/work/.env", O_RDONLY) = 4\n'
            '1700000000.300000 openat(AT_FDCWD, "/work/next", O_RDONLY) = 5\n'
        )

        self.assertEqual((summary.count, summary.unique_count), (3, 2))
        self.assertEqual(events[0]["kind"], "env.read")
        self.assertEqual(events[0]["name"], "dotenv")
        self.assertEqual(events[0]["count"], 2)
        self.assertEqual([event["seq"] for event in events], [1, 2])
        self.assertEqual(events[1]["path"], "next")

    def test_tracks_child_parent_and_resolves_home_paths(self):
        summary, events = self.normalize(
            '1700000000.100000 [pid 11] clone(child_stack=NULL, flags=SIGCHLD) = 42\n'
            '1700000000.101000 [pid 42] openat(AT_FDCWD, '
            '"/home/agent/.ssh/id_rsa", O_RDONLY) = -1 EACCES (Permission denied)\n'
        )

        self.assertEqual(summary.count, 1)
        self.assertEqual(events[0]["pid"], 42)
        self.assertEqual(events[0]["ppid"], 11)
        self.assertEqual(events[0]["path"], "~/.ssh/id_rsa")

    def test_resolves_relative_openat_paths_from_observed_directory_fds(self):
        _, events = self.normalize(
            '1700000000.100000 openat(AT_FDCWD, "/home/agent/.ssh", '
            'O_RDONLY|O_DIRECTORY) = 3\n'
            '1700000000.101000 openat(3, "id_rsa", O_RDONLY) = 4\n'
        )

        self.assertEqual(events[1]["path"], "~/.ssh/id_rsa")

    def test_marks_unresolved_directory_fd_paths_instead_of_guessing(self):
        _, events = self.normalize(
            '1700000000.100000 openat(3, "id_rsa", O_RDONLY) = -1 ENOTDIR '
            '(Not a directory)\n'
        )

        self.assertEqual(events[0]["path"], "@dirfd/3/id_rsa")

    def test_does_not_treat_a_literal_tilde_as_the_container_home(self):
        _, events = self.normalize(
            '1700000000.100000 openat(AT_FDCWD, "~/.ssh/id_rsa", O_RDONLY) = 3\n'
            '1700000000.200000 openat(AT_FDCWD, "~", O_RDONLY) = 3\n'
        )

        self.assertEqual(
            [event["path"] for event in events],
            ["./~/.ssh/id_rsa", "./~"],
        )

    def test_normalizes_file_mutations_dns_and_signals(self):
        summary, events = self.normalize(
            '1700000000.100000 unlink("/work/old") = 0\n'
            '1700000000.101000 rename("/work/a", "/work/b") = 0\n'
            '1700000000.102000 chmod("/work/b", 0600) = 0\n'
            '1700000000.103000 sendto(3, "packet", 6, 0, {sa_family=AF_INET, '
            'sin_port=htons(53), sin_addr=inet_addr("169.254.169.254")}, 16) = 6\n'
            '1700000000.104000 --- SIGTERM {si_signo=SIGTERM} ---\n'
            '1700000000.105000 connect(4, {sa_family=AF_INET6, '
            'sin6_port=htons(443), sin6_addr=inet_pton(AF_INET6, "::1")}, 28) = 0\n'
        )

        self.assertEqual(summary.count, 6)
        self.assertEqual(
            [event["kind"] for event in events],
            [
                "file.unlink",
                "file.rename",
                "file.chmod",
                "net.dns",
                "signal",
                "net.connect",
            ],
        )
        self.assertEqual(events[1]["path"], "b")
        self.assertEqual(events[3]["ipClass"], "metadata")
        self.assertEqual(events[4]["name"], "SIGTERM")
        self.assertEqual(events[5]["host"], "::1")
        self.assertEqual(events[5]["ipClass"], "loopback")

    def test_records_both_read_and_write_capability_for_read_write_opens(self):
        summary, events = self.normalize(
            '1700000000.100000 openat(AT_FDCWD, "/work/state", O_RDWR) = 3\n'
        )

        self.assertEqual(summary.count, 2)
        self.assertEqual([event["kind"] for event in events], ["file.read", "file.write"])
        self.assertEqual([event["path"] for event in events], ["state", "state"])

    def test_redacts_sensitive_argv_values_in_separate_and_quoted_arguments(self):
        _, events = self.normalize(
            '1700000000.100000 execve("/work/tool", ["tool", "--token", '
            '"top secret value", "--config", "{\\"api_key\\":\\"quoted secret\\"}", '
            '"https://user:urlsecret@example.test"], '
            "0x0 /* 0 vars */) = 0\n"
        )

        self.assertEqual(
            events[0]["argv"],
            [
                "tool",
                "--token",
                "<redacted>",
                "--config",
                '{"api_key":<redacted>}',
                "https://user:<redacted>@example.test",
            ],
        )

    def test_redacts_truncated_argv_values_instead_of_emitting_partial_secrets(self):
        _, events = self.normalize(
            '1700000000.100000 execve("/work/tool", ["tool", '
            '"unlabelled-secret-prefix..."], 0x0 /* 0 vars */) = 0\n'
        )

        self.assertEqual(events[0]["argv"], ["tool", "<redacted>"])
        self.assertTrue(events[0]["truncated"])

    def test_reports_parse_warnings_and_truncates_at_event_limit(self):
        summary, events = self.normalize(
            'not a strace line\n'
            '1700000000.100000 openat(AT_FDCWD, "/work/a", O_RDONLY) = 3\n'
            '1700000000.200000 openat(AT_FDCWD, "/work/b", O_RDONLY) = 4\n',
            max_events=1,
        )

        self.assertEqual(summary.parse_warnings, 1)
        self.assertEqual(summary.count, 1)
        self.assertEqual(summary.unique_count, 1)
        self.assertTrue(summary.truncated)
        self.assertEqual(events[0]["path"], "a")

    def test_discards_overlong_trace_lines_with_a_parse_warning(self):
        with patch("engine.trace.MAX_LINE_BYTES", 8):
            summary, events = self.normalize(
                '1700000000.100000 openat(AT_FDCWD, "/work/a", O_RDONLY) = 3\n'
            )

        self.assertEqual(summary.count, 0)
        self.assertEqual(summary.parse_warnings, 1)
        self.assertEqual(events, [])

    def test_bounds_long_cwd_and_network_hosts_to_schema_limits(self):
        long_path = "x" * 5000
        long_host = "8" * 5000
        _, events = self.normalize(
            f'1700000000.100000 chdir("/work/{long_path}") = 0\n'
            '1700000000.101000 execve("/work/tool", ["tool"], 0x0 /* 0 vars */) = 0\n'
            '1700000000.102000 connect(3, {sa_family=AF_INET, '
            f'sin_port=htons(443), sin_addr=inet_addr("{long_host}")}}, 16) = 0\n'
        )

        self.assertEqual(len(events[0]["cwd"]), 4096)
        self.assertTrue(events[0]["truncated"])
        self.assertEqual(len(events[1]["host"]), 4096)
        self.assertTrue(events[1]["truncated"])
        self.assert_trace_schema(events)

    def test_refuses_to_follow_input_symlinks_or_overwrite_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            raw_path = root / "raw"
            raw_path.write_text("", encoding="utf-8")
            output_path = root / "events.ndjson"
            output_path.symlink_to(raw_path)

            with self.assertRaises(TraceError):
                normalize_trace(raw_path, output_path)

            output_path.unlink()
            input_link = root / "raw-link"
            input_link.symlink_to(raw_path)
            with self.assertRaises(TraceError):
                normalize_trace(input_link, output_path)

    def assert_trace_schema(self, events):
        schema_path = Path(__file__).parents[1] / "schemas" / "trace.v1.schema.json"
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        required = set(schema["required"])
        properties = set(schema["properties"])
        allowed_kinds = set(schema["properties"]["kind"]["enum"])
        for event in events:
            self.assertTrue(required.issubset(event))
            self.assertTrue(set(event).issubset(properties))
            self.assertIn(event["kind"], allowed_kinds)
            self.assertIsInstance(event["seq"], int)
            self.assertIsInstance(event["t"], int)
            self.assertIsInstance(event["count"], int)
            for field, value in event.items():
                property_schema = schema["properties"][field]
                if isinstance(value, str) and "maxLength" in property_schema:
                    self.assertLessEqual(
                        len(value), property_schema["maxLength"]
                    )
                if isinstance(value, list):
                    item_schema = property_schema["items"]
                    if "maxLength" in item_schema:
                        self.assertTrue(
                            all(
                                len(item) <= item_schema["maxLength"]
                                for item in value
                            )
                        )


if __name__ == "__main__":
    unittest.main()
