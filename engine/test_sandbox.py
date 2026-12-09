import signal
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, call, patch

from sandbox import (
    SandboxEnvironmentError,
    SandboxExecutionError,
    SandboxExecutionResult,
    assert_sandbox_container,
    build_strace_command,
    main,
    run_traced_command,
)


class FakeProcess:
    def __init__(self, wait_results, pid=4321):
        self.wait_results = list(wait_results)
        self.pid = pid

    def wait(self, timeout=None):
        result = self.wait_results.pop(0)
        if isinstance(result, BaseException):
            raise result
        return result


class SandboxRunnerTests(unittest.TestCase):
    def setUp(self):
        self.output_directory = tempfile.TemporaryDirectory()
        patcher = patch("sandbox.OUTPUT_DIRECTORY", self.output_directory.name, create=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.output_directory.cleanup)

    def test_builds_strace_argv_without_shell_interpretation(self):
        argv = build_strace_command(["/work/my hook.sh", ";", "echo unsafe"])

        self.assertEqual(
            argv,
            [
                "/usr/bin/strace",
                "-f",
                "-ttt",
                "-e",
                "trace=%file,%net,%process,%signal",
                "-qq",
                "-o",
                "/out/raw",
                "--",
                "/work/my hook.sh",
                ";",
                "echo unsafe",
            ],
        )

    def test_rejects_empty_or_nul_containing_commands(self):
        with self.assertRaises(SandboxExecutionError):
            build_strace_command([])
        with self.assertRaises(SandboxExecutionError):
            build_strace_command(["hook\x00.sh"])

    def test_rejects_timeouts_above_the_hard_limit(self):
        with self.assertRaises(SandboxExecutionError):
            run_traced_command(["/work/hook.sh"], timeout_seconds=30.1)

    def test_refuses_to_spawn_anything_outside_the_sandbox_image(self):
        with patch("sandbox.subprocess.Popen") as popen:
            with self.assertRaises(SandboxEnvironmentError):
                run_traced_command(["/work/hook.sh"])

        popen.assert_not_called()

    def test_rejects_a_writable_sandbox_image_marker(self):
        marker = MagicMock()
        marker.__enter__.return_value = marker
        marker.fileno.return_value = 10
        metadata = SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_uid=0)
        with (
            patch("sandbox.os.open", return_value=10),
            patch("sandbox.os.fdopen", return_value=marker),
            patch("sandbox.os.fstat", return_value=metadata),
        ):
            with self.assertRaises(SandboxEnvironmentError):
                assert_sandbox_container()

    def test_starts_only_strace_with_empty_environment_and_container_workdir(self):
        process = FakeProcess([7])

        def start_process(_command, **kwargs):
            kwargs["stdout"].write(b"workload stdout")
            kwargs["stderr"].write(b"workload stderr")
            return process

        with (
            patch("sandbox.assert_sandbox_container"),
            patch("sandbox.subprocess.Popen", side_effect=start_process) as popen,
        ):
            result = run_traced_command(["/work/hook.sh"])

        self.assertEqual(result.exit_code, 7)
        self.assertFalse(result.timed_out)
        args, kwargs = popen.call_args
        self.assertEqual(args[0][0], "/usr/bin/strace")
        self.assertEqual(args[0][-2:], ["--", "/work/hook.sh"])
        self.assertEqual(kwargs["cwd"], "/work")
        self.assertEqual(kwargs["env"], {})
        self.assertIs(kwargs["stdin"], subprocess.DEVNULL)
        self.assertIsNot(kwargs["stdout"], kwargs["stderr"])
        self.assertTrue(kwargs["stdout"].closed)
        self.assertTrue(kwargs["stderr"].closed)
        self.assertEqual(
            Path(self.output_directory.name, "stdout.log").read_bytes(), b"workload stdout"
        )
        self.assertEqual(
            Path(self.output_directory.name, "stderr.log").read_bytes(), b"workload stderr"
        )
        self.assertEqual(
            Path(self.output_directory.name, "stdout.log").stat().st_mode & 0o777,
            0o600,
        )
        self.assertTrue(kwargs["start_new_session"])
        self.assertFalse(kwargs["shell"])

    def test_uses_only_the_local_proxy_environment_when_egress_socket_is_mounted(self):
        process = FakeProcess([0])
        bridge = SimpleNamespace(port=43210, close=MagicMock())
        with (
            patch("sandbox.assert_sandbox_container"),
            patch("sandbox.start_local_proxy_bridge_if_available", return_value=bridge),
            patch("sandbox.subprocess.Popen", return_value=process) as popen,
        ):
            result = run_traced_command(
                ["/work/hook.sh"],
                egress_socket_path="/run/agentseal-egress.sock",
            )

        self.assertEqual(result.exit_code, 0)
        self.assertEqual(
            popen.call_args.kwargs["env"],
            {
                "HTTP_PROXY": "http://127.0.0.1:43210",
                "HTTPS_PROXY": "http://127.0.0.1:43210",
                "ALL_PROXY": "http://127.0.0.1:43210",
                "http_proxy": "http://127.0.0.1:43210",
                "https_proxy": "http://127.0.0.1:43210",
                "all_proxy": "http://127.0.0.1:43210",
                "NO_PROXY": "",
                "no_proxy": "",
            },
        )
        bridge.close.assert_called_once()

    def test_refuses_to_overwrite_existing_workload_output(self):
        stdout_path = Path(self.output_directory.name, "stdout.log")
        stdout_path.write_text("preserve", encoding="utf-8")
        with (
            patch("sandbox.assert_sandbox_container"),
            patch("sandbox.subprocess.Popen") as popen,
        ):
            with self.assertRaises(SandboxExecutionError):
                run_traced_command(["/work/hook.sh"])

        self.assertEqual(stdout_path.read_text(encoding="utf-8"), "preserve")
        popen.assert_not_called()

    def test_timeout_terminates_then_kills_the_traced_process_group(self):
        process = FakeProcess(
            [
                subprocess.TimeoutExpired("/usr/bin/strace", 30),
                subprocess.TimeoutExpired("/usr/bin/strace", 1),
                -signal.SIGKILL,
            ]
        )
        with (
            patch("sandbox.assert_sandbox_container"),
            patch("sandbox.subprocess.Popen", return_value=process),
            patch("sandbox.os.killpg") as killpg,
        ):
            result = run_traced_command(["/work/sleeper.sh"])

        self.assertTrue(result.timed_out)
        self.assertEqual(result.exit_code, 124)
        self.assertEqual(
            killpg.call_args_list,
            [
                call(4321, signal.SIGTERM),
                call(4321, signal.SIGKILL),
            ],
        )

    def test_surfaces_missing_strace_without_falling_back_to_host_execution(self):
        with (
            patch("sandbox.assert_sandbox_container"),
            patch("sandbox.subprocess.Popen", side_effect=FileNotFoundError("strace")),
        ):
            with self.assertRaises(SandboxExecutionError):
                run_traced_command(["/work/hook.sh"])

    def test_entrypoint_strips_separator_and_returns_workload_exit_code(self):
        result = SandboxExecutionResult(exit_code=9, timed_out=False)
        with patch("sandbox.run_traced_command", return_value=result) as run:
            self.assertEqual(main(["--", "/work/hook.sh", "arg"]), 9)

        run.assert_called_once_with(["/work/hook.sh", "arg"])


if __name__ == "__main__":
    unittest.main()
