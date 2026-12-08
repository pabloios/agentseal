import json
import platform
import sys
from time import monotonic
from typing import BinaryIO


PROTOCOL_VERSION = 1
ENGINE_VERSION = "0.1.0-alpha.0"
MAX_LINE_BYTES = 8 * 1024 * 1024
MAX_SESSION_BYTES = 64 * 1024 * 1024
MAX_CONCURRENCY = 1
MAX_QUEUE = 0
MAX_DEADLINE_MS = 300_000
_REQUEST_FIELDS = {"v", "id", "method", "params", "deadlineMs"}
_ID_PATTERN = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")
_KNOWN_METHODS = {
    "engine.cancel",
    "unicode.decode",
    "ast.summarize",
    "snapshot.create",
    "sandbox.run",
    "trace.normalize",
    "mcp.probe",
    "payload.redact",
}


def serve(input_stream: BinaryIO, output_stream: BinaryIO) -> None:
    handshaken = False
    draining = False
    request_ids: set[str] = set()
    session_bytes = 0

    while True:
        line = input_stream.readline(MAX_LINE_BYTES + 1)
        if not line:
            return
        if line in {b"\n", b"\r\n"}:
            continue
        if len(line) > MAX_LINE_BYTES or not line.endswith(b"\n"):
            if not line.endswith(b"\n"):
                _discard_frame(input_stream)
            if draining:
                continue
            if len(line) > MAX_LINE_BYTES:
                response = _failure(
                    None, "FRAME_TOO_LARGE", "request frame exceeds size limit", monotonic()
                )
            else:
                response = _failure(
                    None, "PROTOCOL_ERROR", "request frame must end with LF", monotonic()
                )
            session_bytes, can_continue = _write_session_response(
                output_stream, response, session_bytes
            )
            if not can_continue:
                return
            continue

        started = monotonic()
        request_id: str | None = None
        shutdown = False
        try:
            request = _parse_request(line[:-1].removesuffix(b"\r"))
            request_id = request["id"]
            if request_id in request_ids:
                raise RpcRequestError("PROTOCOL_ERROR", "request id has already been used")
            request_ids.add(request_id)
            if type(request.get("v")) is not int or request["v"] != PROTOCOL_VERSION:
                raise RpcRequestError("VERSION_MISMATCH", "unsupported protocol version")
            if (
                not handshaken
                and request["method"] != "engine.info"
                and not (draining and request["method"] == "engine.shutdown")
            ):
                raise RpcRequestError("HANDSHAKE_REQUIRED", "engine.info must be called first")
            if draining and request["method"] != "engine.shutdown":
                continue

            if request["method"] == "engine.info":
                _require_empty_params(request["params"])
                response = _success(request_id, _engine_info(), started)
                handshaken = True
            elif request["method"] == "engine.shutdown":
                _require_shutdown_params(request["params"])
                response = _success(request_id, {"shutdown": True}, started)
                shutdown = True
            elif request["method"] in _KNOWN_METHODS:
                raise RpcRequestError("CAPABILITY_MISSING", "method capability is unavailable")
            else:
                raise RpcRequestError("UNKNOWN_METHOD", "method is not implemented")
        except RpcRequestError as error:
            if draining:
                continue
            response = _failure(request_id, error.code, error.message, started)
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError):
            if draining:
                continue
            response = _failure(
                None, "PROTOCOL_ERROR", "request frame is not valid JSON", started
            )

        if draining:
            output_stream.write(_encode_response(response))
            output_stream.flush()
            if shutdown:
                return
            continue

        session_bytes, can_continue = _write_session_response(
            output_stream, response, session_bytes
        )
        if shutdown:
            return
        if not can_continue:
            draining = True


class RpcRequestError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _parse_request(line: bytes) -> dict[str, object]:
    request = json.loads(
        line,
        object_pairs_hook=_unique_object,
        parse_constant=_reject_constant,
    )
    if not isinstance(request, dict) or set(request) - _REQUEST_FIELDS:
        raise RpcRequestError("PROTOCOL_ERROR", "request envelope is invalid")
    if not isinstance(request.get("id"), str) or not _valid_id(request["id"]):
        raise RpcRequestError("PROTOCOL_ERROR", "request id is invalid")
    if not isinstance(request.get("method"), str) or not request["method"]:
        raise RpcRequestError("PROTOCOL_ERROR", "request method is invalid")
    if not isinstance(request.get("params"), dict):
        raise RpcRequestError("PROTOCOL_ERROR", "request params must be an object")
    if "deadlineMs" in request:
        deadline = request["deadlineMs"]
        if (
            isinstance(deadline, bool)
            or not isinstance(deadline, int)
            or not 100 <= deadline <= MAX_DEADLINE_MS
        ):
            raise RpcRequestError("INVALID_PARAMS", "deadlineMs is outside the allowed range")
    return request


def _valid_id(value: str) -> bool:
    return 1 <= len(value) <= 64 and all(character in _ID_PATTERN for character in value)


def _require_empty_params(params: dict[str, object]) -> None:
    if params:
        raise RpcRequestError("INVALID_PARAMS", "engine.info does not accept parameters")


def _require_shutdown_params(params: dict[str, object]) -> None:
    if set(params) != {"keepArtifacts"} or not isinstance(params["keepArtifacts"], bool):
        raise RpcRequestError("INVALID_PARAMS", "engine.shutdown requires keepArtifacts")


def _engine_info() -> dict[str, object]:
    system = platform.system().lower()
    machine = platform.machine().lower()
    if machine == "aarch64":
        machine = "arm64"
    return {
        "protocolVersion": PROTOCOL_VERSION,
        "engineVersion": ENGINE_VERSION,
        "pythonVersion": platform.python_version(),
        "platform": f"{system}-{machine}",
        "limits": {
            "maxLineBytes": MAX_LINE_BYTES,
            "maxSessionBytes": MAX_SESSION_BYTES,
            "maxConcurrency": MAX_CONCURRENCY,
            "maxQueue": MAX_QUEUE,
            "maxDeadlineMs": MAX_DEADLINE_MS,
        },
        "capabilities": {
            "unicode": False,
            "ast": [],
            "snapshot": False,
            "sandbox": {
                "available": False,
                "runtime": None,
                "runtimeVersion": None,
                "imageDigest": None,
            },
            "trace": False,
            "mcpProbe": False,
            "redact": False,
        },
    }


def _success(request_id: str, result: dict[str, object], started: float) -> dict[str, object]:
    return {
        "v": PROTOCOL_VERSION,
        "id": request_id,
        "ok": True,
        "result": result,
        "elapsedMs": max(0, round((monotonic() - started) * 1000)),
    }


def _failure(
    request_id: str | None, code: str, message: str, started: float
) -> dict[str, object]:
    return {
        "v": PROTOCOL_VERSION,
        "id": request_id,
        "ok": False,
        "error": {"code": code, "message": message, "retryable": False},
        "elapsedMs": max(0, round((monotonic() - started) * 1000)),
    }


def _write_session_response(
    output_stream: BinaryIO, response: dict[str, object], session_bytes: int
) -> tuple[int, bool]:
    frame = _encode_response(response)
    limit_exceeded = session_bytes + len(frame) > MAX_SESSION_BYTES
    if limit_exceeded:
        request_id = response.get("id")
        frame = _encode_response(
            _failure(
                request_id if isinstance(request_id, str) else None,
                "SESSION_LIMIT_EXCEEDED",
                "session output limit exceeded",
                monotonic(),
            )
        )
    output_stream.write(frame)
    output_stream.flush()
    return session_bytes + len(frame), not limit_exceeded


def _encode_response(response: dict[str, object]) -> bytes:
    encoded = json.dumps(response, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return encoded + b"\n"


def _discard_frame(input_stream: BinaryIO) -> None:
    while True:
        chunk = input_stream.readline(MAX_LINE_BYTES + 1)
        if not chunk or chunk.endswith(b"\n"):
            return


def _reject_constant(_value: str) -> None:
    raise ValueError("non-finite JSON numbers are not supported")


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def main() -> int:
    serve(sys.stdin.buffer, sys.stdout.buffer)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
