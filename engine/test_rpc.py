import hashlib
import json
import shutil
import sys
import tarfile
import tempfile
import unittest
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from engine.rpc import serve
from engine.sandbox import SandboxExecutionError


class EngineRpcTests(unittest.TestCase):
    def test_engine_info_handshake_reports_protocol_and_runtime_limits(self):
        requests = b"\n" + b"".join(
            _request(request_id, method)
            for request_id, method in (
                ("r-0", "engine.info"),
                ("r-1", "engine.shutdown"),
            )
        )
        output = BytesIO()

        serve(BytesIO(requests), output)

        info, shutdown = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual(info["id"], "r-0")
        self.assertTrue(info["ok"])
        self.assertEqual(info["result"]["protocolVersion"], 1)
        self.assertEqual(
            set(info["result"]["limits"]),
            {
                "maxLineBytes",
                "maxSessionBytes",
                "maxConcurrency",
                "maxQueue",
                "maxDeadlineMs",
            },
        )
        self.assertEqual(shutdown["id"], "r-1")
        self.assertTrue(shutdown["ok"])

    def test_requires_engine_info_before_other_methods(self):
        output = BytesIO()

        serve(BytesIO(_request("r-0", "trace.normalize")), output)

        [response] = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertFalse(response["ok"])
        self.assertEqual(response["error"]["code"], "HANDSHAKE_REQUIRED")

    def test_reports_known_but_unavailable_methods_as_missing_capabilities(self):
        requests = _request("r-0", "engine.info") + _request("r-1", "trace.normalize")
        output = BytesIO()

        serve(BytesIO(requests), output)

        responses = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertTrue(responses[0]["ok"])
        self.assertFalse(responses[1]["ok"])
        self.assertEqual(responses[1]["error"]["code"], "CAPABILITY_MISSING")

    def test_rejects_protocol_version_mismatch(self):
        output = BytesIO()

        serve(BytesIO(_request("r-0", "engine.info", version=2)), output)

        [response] = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertFalse(response["ok"])
        self.assertEqual(response["id"], "r-0")
        self.assertEqual(response["error"]["code"], "VERSION_MISMATCH")

    def test_rejects_duplicate_json_envelope_fields(self):
        output = BytesIO()

        serve(
            BytesIO(
                b'{"v":1,"id":"r-0","id":"r-1","method":"engine.info","params":{}}\n'
            ),
            output,
        )

        [response] = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertFalse(response["ok"])
        self.assertEqual(response["error"]["code"], "PROTOCOL_ERROR")

    def test_reports_session_limit_instead_of_silently_stopping(self):
        requests = (
            _request("r-0", "engine.info")
            + _request("r-1", "trace.normalize")
            + _request("r-2", "engine.shutdown")
        )
        output = BytesIO()
        with patch("engine.rpc.MAX_SESSION_BYTES", 1):
            serve(BytesIO(requests), output)

        responses = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual(len(responses), 2)
        self.assertEqual(responses[0]["error"]["code"], "SESSION_LIMIT_EXCEEDED")
        self.assertTrue(responses[1]["ok"])
        self.assertEqual(responses[1]["result"]["shutdown"], True)

    def test_drain_accepts_shutdown_even_if_limit_was_hit_before_handshake(self):
        requests = _request("r-0", "trace.normalize") + _request("r-1", "engine.shutdown")
        output = BytesIO()
        with patch("engine.rpc.MAX_SESSION_BYTES", 1):
            serve(BytesIO(requests), output)

        responses = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual(responses[0]["error"]["code"], "SESSION_LIMIT_EXCEEDED")
        self.assertTrue(responses[1]["ok"])
        self.assertEqual(responses[1]["result"]["shutdown"], True)

    def test_sandbox_run_executes_only_when_container_capability_is_available(self):
        requests = _request("r-0", "engine.info") + _request(
            "r-1",
            "sandbox.run",
            params={"command": ["/work/hook.sh", "arg"], "timeoutMs": 1500},
        )
        output = BytesIO()
        execution = SimpleNamespace(exit_code=7, timed_out=True)
        with (
            patch("engine.rpc._sandbox_available", return_value=True),
            patch("engine.rpc.run_traced_command", return_value=execution) as run,
        ):
            serve(BytesIO(requests), output)

        info, response = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertTrue(info["result"]["capabilities"]["sandbox"]["available"])
        self.assertTrue(response["ok"])
        self.assertEqual(response["result"], {"exitCode": 7, "timedOut": True})
        run.assert_called_once_with(["/work/hook.sh", "arg"], timeout_seconds=1.5)

    def test_sandbox_run_rejects_timeout_above_runner_limit(self):
        requests = _request("r-0", "engine.info") + _request(
            "r-1",
            "sandbox.run",
            params={"command": ["/work/hook.sh"], "timeoutMs": 30_001},
        )
        output = BytesIO()
        with (
            patch("engine.rpc._sandbox_available", return_value=True),
            patch("engine.rpc.run_traced_command") as run,
        ):
            serve(BytesIO(requests), output)

        _, response = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertFalse(response["ok"])
        self.assertEqual(response["error"]["code"], "INVALID_PARAMS")
        run.assert_not_called()

    def test_sandbox_run_rejects_invalid_command_before_checking_capability(self):
        requests = _request("r-0", "engine.info") + _request(
            "r-1", "sandbox.run", params={"command": ["/work/hook\x00.sh"]}
        )
        output = BytesIO()
        with (
            patch("engine.rpc._sandbox_available", return_value=False),
            patch("engine.rpc.run_traced_command") as run,
        ):
            serve(BytesIO(requests), output)

        _, response = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual(response["error"]["code"], "INVALID_PARAMS")
        run.assert_not_called()

    def test_sandbox_run_reports_runner_failures_explicitly(self):
        requests = _request("r-0", "engine.info") + _request(
            "r-1", "sandbox.run", params={"command": ["/work/hook.sh"]}
        )
        output = BytesIO()
        with (
            patch("engine.rpc._sandbox_available", return_value=True),
            patch(
                "engine.rpc.run_traced_command",
                side_effect=SandboxExecutionError("fixture failure"),
            ),
        ):
            serve(BytesIO(requests), output)

        _, response = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertFalse(response["ok"])
        self.assertEqual(response["error"]["code"], "SANDBOX_UNAVAILABLE")
        self.assertEqual(response["error"]["message"], "sandbox workload could not be started")

    def test_sandbox_run_is_not_available_outside_the_sandbox_container(self):
        requests = _request("r-0", "engine.info") + _request(
            "r-1", "sandbox.run", params={"command": ["/work/hook.sh"]}
        )
        output = BytesIO()
        with (
            patch("engine.rpc._sandbox_available", return_value=False),
            patch("engine.rpc.run_traced_command") as run,
        ):
            serve(BytesIO(requests), output)

        _, response = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertFalse(response["ok"])
        self.assertEqual(response["error"]["code"], "CAPABILITY_MISSING")
        run.assert_not_called()

    def test_snapshot_create_returns_digest_and_shutdown_can_keep_artifacts(self):
        with tempfile.TemporaryDirectory() as source_directory:
            source = Path(source_directory)
            (source / "AGENTS.md").write_text("sandbox input", encoding="utf-8")
            requests = (
                _request("r-0", "engine.info")
                + _request("r-1", "snapshot.create", params={"root": str(source)})
                + _request("r-2", "engine.shutdown", params={"keepArtifacts": True})
            )
            output = BytesIO()

            serve(BytesIO(requests), output)

            info, response, _ = [
                json.loads(line) for line in output.getvalue().splitlines()
            ]
            self.assertTrue(info["result"]["capabilities"]["snapshot"])
            self.assertTrue(response["ok"])
            result = response["result"]
            archive = Path(result["tarPath"])
            try:
                self.assertEqual(set(result), {"tarPath", "sha256", "fileCount", "bytes"})
                self.assertEqual(result["sha256"], hashlib.sha256(archive.read_bytes()).hexdigest())
                self.assertEqual(result["fileCount"], 1)
                self.assertGreater(result["bytes"], 0)
                with tarfile.open(archive, "r") as snapshot:
                    self.assertEqual(snapshot.getnames(), ["AGENTS.md"])
            finally:
                shutil.rmtree(archive.parent)

    def test_snapshot_create_rejects_unknown_fields_and_oversized_limits(self):
        requests = _request("r-0", "engine.info") + _request(
            "r-1",
            "snapshot.create",
            params={"root": "/tmp", "maxFiles": 5001, "unknown": True},
        )
        output = BytesIO()

        serve(BytesIO(requests), output)

        _, response = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertFalse(response["ok"])
        self.assertEqual(response["error"]["code"], "INVALID_PARAMS")

    def test_snapshot_create_rejects_limits_above_engine_defaults(self):
        requests = _request("r-0", "engine.info") + _request(
            "r-1",
            "snapshot.create",
            params={"root": "/tmp", "maxFiles": 5001},
        )
        output = BytesIO()

        serve(BytesIO(requests), output)

        _, response = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertFalse(response["ok"])
        self.assertEqual(response["error"]["code"], "INVALID_PARAMS")

    def test_snapshot_create_artifacts_are_removed_without_keep_artifacts(self):
        with tempfile.TemporaryDirectory() as source_directory:
            source = Path(source_directory)
            (source / "AGENTS.md").write_text("sandbox input", encoding="utf-8")
            requests = _request("r-0", "engine.info") + _request(
                "r-1", "snapshot.create", params={"root": str(source)}
            )
            output = BytesIO()

            serve(BytesIO(requests), output)

            _, response = [json.loads(line) for line in output.getvalue().splitlines()]
            self.assertTrue(response["ok"])
            self.assertFalse(Path(response["result"]["tarPath"]).exists())

    def test_snapshot_create_reports_escaping_symlinks_without_exposing_paths(self):
        with tempfile.TemporaryDirectory() as source_directory:
            source = Path(source_directory)
            outside = source.parent / f"{source.name}-outside"
            outside.write_text("outside", encoding="utf-8")
            (source / "escape").symlink_to(outside)
            requests = _request("r-0", "engine.info") + _request(
                "r-1", "snapshot.create", params={"root": str(source)}
            )
            output = BytesIO()

            try:
                serve(BytesIO(requests), output)
            finally:
                outside.unlink()

            _, response = [json.loads(line) for line in output.getvalue().splitlines()]
            self.assertFalse(response["ok"])
            self.assertEqual(response["error"]["code"], "SYMLINK_REJECTED")
            self.assertNotIn(str(source), response["error"]["message"])


def _request(
    request_id: str,
    method: str,
    *,
    version: int = 1,
    params: dict[str, object] | None = None,
) -> bytes:
    if params is None:
        params = {"keepArtifacts": False} if method == "engine.shutdown" else {}
    return (
        json.dumps(
            {
                "v": version,
                "id": request_id,
                "method": method,
                "params": params,
            },
            separators=(",", ":"),
        ).encode("utf-8")
        + b"\n"
    )


if __name__ == "__main__":
    unittest.main()
