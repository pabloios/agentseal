import json
import sys
import unittest
from io import BytesIO
from unittest.mock import patch

from engine.rpc import serve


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


def _request(request_id: str, method: str, *, version: int = 1) -> bytes:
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
