import hashlib
import json
import math
import os
import select
import shutil
import signal
import stat
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

from engine.egress_proxy import (
    EgressProxyError,
    proxy_environment,
    start_local_proxy_bridge_if_available,
)
from engine.sandbox import (
    SandboxExecutionError,
    assert_sandbox_container,
    build_strace_command,
)


PROTOCOL_VERSION = "2025-06-18"
CLIENT_INFO = {"name": "AgentSeal", "version": "0.2.0"}
SANDBOX_PATH = "/usr/local/bin:/usr/bin:/bin"
MAX_TIMEOUT_SECONDS = 60
MAX_MESSAGE_BYTES = 1024 * 1024
MAX_TRANSCRIPT_BYTES = 16 * 1024 * 1024
MAX_TOOL_PAGES = 32
MAX_TOOLS = 512
MAX_SAFE_CALLS = 64
MAX_SCHEMA_DEPTH = 32
MAX_ARGUMENTS_BYTES = 64 * 1024
SHUTDOWN_GRACE_SECONDS = 1


class McpProbeError(Exception):
    def __init__(
        self, code: str, message: str, *, remote_code: int | None = None
    ):
        super().__init__(message)
        self.code = code
        self.remote_code = remote_code


@dataclass(frozen=True)
class McpProbeResult:
    transcript_path: str
    server_info: dict[str, str]
    tools: tuple[dict[str, object], ...]
    calls: tuple[dict[str, object], ...]
    anomalies: tuple[dict[str, object], ...]


def probe_mcp(
    command: Sequence[str],
    transcript_path: str | os.PathLike[str],
    *,
    timeout_seconds: float = 20,
    cwd: str | os.PathLike[str] = "/work",
    mode: str = "list",
    allow_host_process: bool = False,
) -> McpProbeResult:
    _validate_options(command, timeout_seconds, cwd, mode, allow_host_process)
    if not isinstance(transcript_path, (str, os.PathLike)):
        raise McpProbeError("INVALID_PARAMS", "transcript path must be a filesystem path")
    transcript = Path(transcript_path)
    _validate_transcript_path(transcript, allow_host_process=allow_host_process)
    proxy_bridge = None
    process: subprocess.Popen | None = None
    try:
        if not allow_host_process:
            try:
                assert_sandbox_container()
            except SandboxExecutionError as error:
                raise McpProbeError(
                    "SANDBOX_REQUIRED",
                    "MCP servers must run inside the AgentSeal sandbox",
                ) from error
        try:
            proxy_bridge = start_local_proxy_bridge_if_available()
        except EgressProxyError as error:
            raise McpProbeError(
                "EGRESS_PROXY_FAILED", "could not initialize the egress proxy"
            ) from error

        deadline = time.monotonic() + timeout_seconds
        resolved_command = list(command)
        environment: dict[str, str] = {}
        if not allow_host_process:
            resolved_command[0] = _resolve_sandbox_command(resolved_command[0])
            environment = {"PATH": SANDBOX_PATH}
            launch_command = build_strace_command(resolved_command)
        else:
            launch_command = resolved_command
        if proxy_bridge is not None:
            environment.update(proxy_environment(proxy_bridge.port))

        try:
            process = subprocess.Popen(
                launch_command,
                cwd=cwd,
                env=environment,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                bufsize=0,
                start_new_session=True,
                close_fds=True,
                shell=False,
            )
        except OSError as error:
            raise McpProbeError(
                "PROCESS_START_FAILED", "could not start MCP server"
            ) from error

        client = _JsonRpcClient(process, deadline)
        server_info = _initialize(client)
        tools = _list_tools(client)
        anomalies = _description_anomalies(tools)
        calls: list[dict[str, object]] = []
        if mode == "safe-call":
            calls, call_anomalies = _safe_calls(client, tools)
            anomalies.extend(call_anomalies)
        _finish_process(process, deadline)
        _write_transcript(transcript, client.transcript)
        return McpProbeResult(
            transcript_path=str(transcript),
            server_info=server_info,
            tools=tuple(_tool_summaries(tools)),
            calls=tuple(calls),
            anomalies=tuple(anomalies),
        )
    finally:
        if process is not None:
            _stop_process(process)
            if process.stdin is not None and not process.stdin.closed:
                process.stdin.close()
            if process.stdout is not None and not process.stdout.closed:
                process.stdout.close()
        if proxy_bridge is not None:
            proxy_bridge.close()


def _validate_options(
    command: Sequence[str],
    timeout_seconds: float,
    cwd: str | os.PathLike[str],
    mode: str,
    allow_host_process: bool,
) -> None:
    if (
        isinstance(command, (str, bytes))
        or not isinstance(command, Sequence)
        or not command
        or len(command) > 128
        or any(not _valid_argument(argument) for argument in command)
    ):
        raise McpProbeError("INVALID_PARAMS", "command must be a bounded argument array")
    if not _valid_timeout(timeout_seconds):
        raise McpProbeError(
            "INVALID_PARAMS",
            f"timeout must be greater than zero and at most {MAX_TIMEOUT_SECONDS} seconds",
        )
    if not isinstance(mode, str) or mode not in {"list", "safe-call"}:
        raise McpProbeError(
            "INVALID_PARAMS", "mode must be 'list' or 'safe-call'"
        )
    if not isinstance(allow_host_process, bool):
        raise McpProbeError("INVALID_PARAMS", "allow_host_process must be a boolean")

    if not isinstance(cwd, (str, os.PathLike)):
        raise McpProbeError("INVALID_PARAMS", "working directory must be a filesystem path")
    working_directory = Path(cwd)
    if not working_directory.is_absolute():
        raise McpProbeError("INVALID_PARAMS", "working directory must be absolute")
    normalized_cwd = os.path.normpath(working_directory)
    if not allow_host_process and not (
        normalized_cwd == "/work" or normalized_cwd.startswith("/work/")
    ):
        raise McpProbeError(
            "PATH_ESCAPE", "working directory must remain inside /work"
        )


def _validate_transcript_path(
    path: Path, *, allow_host_process: bool
) -> None:
    if not path.is_absolute():
        raise McpProbeError("INVALID_PARAMS", "transcript path must be absolute")
    normalized_path = Path(os.path.normpath(path))
    if normalized_path == Path("/out/raw"):
        raise McpProbeError("INVALID_PARAMS", "transcript cannot replace the syscall trace")
    if not allow_host_process and not (
        normalized_path == Path("/out")
        or str(normalized_path).startswith("/out/")
    ):
        raise McpProbeError(
            "PATH_ESCAPE", "transcript must remain inside the sandbox output directory"
        )
    try:
        parent = path.parent.lstat()
    except OSError as error:
        raise McpProbeError(
            "OUTPUT_UNAVAILABLE", "transcript directory is unavailable"
        ) from error
    if stat.S_ISLNK(parent.st_mode) or not stat.S_ISDIR(parent.st_mode):
        raise McpProbeError(
            "INVALID_PARAMS", "transcript parent must be an existing directory"
        )
    if os.path.lexists(path):
        raise McpProbeError("OUTPUT_EXISTS", "transcript output already exists")


def _resolve_sandbox_command(command: str) -> str:
    if "/" in command:
        return command
    resolved = shutil.which(command, path=SANDBOX_PATH)
    if resolved is None:
        raise McpProbeError(
            "PROCESS_START_FAILED", "MCP command was not found in the sandbox"
        )
    return resolved


def _valid_argument(argument: object) -> bool:
    if not isinstance(argument, str) or not argument or "\0" in argument:
        return False
    try:
        return len(argument.encode("utf-8")) <= 16_384
    except UnicodeEncodeError:
        return False


def _valid_timeout(value: object) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        return math.isfinite(value) and 0 < value <= MAX_TIMEOUT_SECONDS
    except OverflowError:
        return False


class _JsonRpcClient:
    def __init__(self, process: subprocess.Popen[bytes], deadline: float):
        if process.stdin is None or process.stdout is None:
            raise McpProbeError("PROCESS_START_FAILED", "MCP server pipes are unavailable")
        self.process = process
        self.deadline = deadline
        self.input_fd = process.stdin.fileno()
        self.output_fd = process.stdout.fileno()
        os.set_blocking(self.input_fd, False)
        os.set_blocking(self.output_fd, False)
        self.buffer = bytearray()
        self.next_id = 1
        self.transcript: list[bytes] = []
        self.transcript_size = 0

    def request(self, method: str, params: dict[str, object]) -> dict[str, object]:
        request_id = self.next_id
        self.next_id += 1
        request = {
            "jsonrpc": "2.0",
            "id": request_id,
            "method": method,
            "params": params,
        }
        self._record("client", request)
        self._send(request)

        while True:
            message = self._receive()
            self._record("server", message)
            if "method" in message:
                if "id" in message:
                    raise McpProbeError(
                        "UNSUPPORTED_SERVER_REQUEST",
                        "MCP server requests are not supported by this probe",
                    )
                params = message.get("params")
                if params is not None and not isinstance(params, (dict, list)):
                    raise McpProbeError(
                        "INVALID_MESSAGE", "MCP notification params are malformed"
                    )
                continue
            response_id = message.get("id")
            if not _valid_jsonrpc_id(response_id) or response_id != request_id:
                raise McpProbeError(
                    "INVALID_RESPONSE", "MCP response did not match its request"
                )
            if ("error" in message) == ("result" in message):
                raise McpProbeError(
                    "INVALID_RESPONSE", "MCP response must contain exactly one result or error"
                )
            if "error" in message:
                error = message["error"]
                if not isinstance(error, dict) or type(error.get("code")) is not int:
                    raise McpProbeError(
                        "INVALID_RESPONSE", "MCP error response was malformed"
                    )
                raise McpProbeError(
                    "REMOTE_ERROR",
                    f"MCP server returned JSON-RPC error {error['code']}",
                    remote_code=error["code"],
                )
            result = message.get("result")
            if not isinstance(result, dict):
                raise McpProbeError(
                    "INVALID_RESPONSE", "MCP response result must be an object"
                )
            return result

    def notify(self, method: str) -> None:
        notification = {"jsonrpc": "2.0", "method": method}
        self._record("client", notification)
        self._send(notification)

    def _record(self, direction: str, message: dict[str, object]) -> None:
        entry = {"direction": direction, "message": message}
        encoded = _canonical_json(entry)
        line = encoded + b"\n"
        self.transcript_size += len(line)
        if self.transcript_size > MAX_TRANSCRIPT_BYTES:
            raise McpProbeError(
                "TRANSCRIPT_LIMIT", "MCP transcript exceeds the size limit"
            )
        self.transcript.append(line)

    def _send(self, message: dict[str, object]) -> None:
        data = _canonical_json(message) + b"\n"
        if len(data) > MAX_MESSAGE_BYTES:
            raise McpProbeError("MESSAGE_LIMIT", "MCP request exceeds the message limit")
        view = memoryview(data)
        while view:
            timeout = self._remaining()
            try:
                _, writable, _ = select.select([], [self.input_fd], [], timeout)
            except InterruptedError:
                continue
            if not writable:
                raise McpProbeError("TIMEOUT", "MCP server did not read a request")
            try:
                written = os.write(self.input_fd, view)
            except BlockingIOError:
                continue
            except BrokenPipeError as error:
                raise McpProbeError(
                    "SERVER_EXITED", "MCP server closed its input stream"
                ) from error
            if written == 0:
                raise McpProbeError(
                    "SERVER_EXITED", "MCP server closed its input stream"
                )
            view = view[written:]

    def _receive(self) -> dict[str, object]:
        while True:
            newline = self.buffer.find(b"\n")
            if newline >= 0:
                if newline > MAX_MESSAGE_BYTES:
                    raise McpProbeError(
                        "MESSAGE_LIMIT", "MCP response exceeds the message limit"
                    )
                line = bytes(self.buffer[:newline]).rstrip(b"\r")
                del self.buffer[: newline + 1]
                return _decode_message(line)
            if len(self.buffer) > MAX_MESSAGE_BYTES:
                raise McpProbeError(
                    "MESSAGE_LIMIT", "MCP response exceeds the message limit"
                )
            timeout = self._remaining()
            try:
                readable, _, _ = select.select([self.output_fd], [], [], timeout)
            except InterruptedError:
                continue
            if not readable:
                raise McpProbeError("TIMEOUT", "MCP server did not respond in time")
            try:
                chunk = os.read(self.output_fd, 65_536)
            except BlockingIOError:
                continue
            if not chunk:
                raise McpProbeError(
                    "SERVER_EXITED", "MCP server closed stdout before responding"
                )
            self.buffer.extend(chunk)

    def _remaining(self) -> float:
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise McpProbeError("TIMEOUT", "MCP probe exceeded its deadline")
        return remaining


def _decode_message(line: bytes) -> dict[str, object]:
    try:
        message = json.loads(
            line.decode("utf-8"),
            object_pairs_hook=_unique_object,
        )
    except (RecursionError, UnicodeDecodeError, ValueError) as error:
        raise McpProbeError("INVALID_MESSAGE", "MCP server emitted invalid JSON") from error
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        raise McpProbeError("INVALID_MESSAGE", "MCP server emitted an invalid JSON-RPC message")
    if "method" in message and not isinstance(message["method"], str):
        raise McpProbeError("INVALID_MESSAGE", "MCP method name must be a string")
    return message


def _valid_jsonrpc_id(value: object) -> bool:
    return isinstance(value, str) or type(value) is int


def _initialize(client: _JsonRpcClient) -> dict[str, str]:
    result = client.request(
        "initialize",
        {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": CLIENT_INFO,
        },
    )
    if result.get("protocolVersion") != PROTOCOL_VERSION:
        raise McpProbeError(
            "UNSUPPORTED_PROTOCOL_VERSION",
            "MCP server selected an unsupported protocol version",
        )
    capabilities = result.get("capabilities")
    server_info = result.get("serverInfo")
    if (
        not isinstance(capabilities, dict)
        or not isinstance(capabilities.get("tools"), dict)
        or not isinstance(server_info, dict)
        or not isinstance(server_info.get("name"), str)
        or not isinstance(server_info.get("version"), str)
        or not server_info["name"]
        or not server_info["version"]
    ):
        raise McpProbeError(
            "INVALID_INITIALIZE_RESULT", "MCP server initialization result is incomplete"
        )
    client.notify("notifications/initialized")
    return {
        "name": server_info["name"],
        "version": server_info["version"],
        "protocolVersion": result["protocolVersion"],
    }


def _list_tools(client: _JsonRpcClient) -> list[dict[str, object]]:
    tools: list[dict[str, object]] = []
    seen_names: set[str] = set()
    cursor: str | None = None
    for _ in range(MAX_TOOL_PAGES):
        params: dict[str, object] = {} if cursor is None else {"cursor": cursor}
        result = client.request("tools/list", params)
        page = result.get("tools")
        if not isinstance(page, list):
            raise McpProbeError("INVALID_TOOLS_RESULT", "MCP tools/list result is malformed")
        for tool in page:
            if not isinstance(tool, dict):
                raise McpProbeError(
                    "INVALID_TOOLS_RESULT", "MCP tools/list contains an invalid tool"
                )
            name = tool.get("name")
            schema = tool.get("inputSchema")
            if (
                not isinstance(name, str)
                or not name
                or len(name) > 256
                or name in seen_names
                or not isinstance(schema, dict)
                or not isinstance(tool.get("description", ""), str)
                or (
                    "outputSchema" in tool
                    and not isinstance(tool["outputSchema"], dict)
                )
                or (
                    "annotations" in tool
                    and not isinstance(tool["annotations"], dict)
                )
            ):
                raise McpProbeError(
                    "INVALID_TOOLS_RESULT", "MCP tools/list contains an invalid tool"
                )
            seen_names.add(name)
            tools.append(tool)
            if len(tools) > MAX_TOOLS:
                raise McpProbeError("TOOL_LIMIT", "MCP server exposed too many tools")
        next_cursor = result.get("nextCursor")
        if next_cursor is None:
            return tools
        if not isinstance(next_cursor, str) or not next_cursor or next_cursor == cursor:
            raise McpProbeError(
                "INVALID_TOOLS_RESULT", "MCP tools/list cursor is invalid"
            )
        cursor = next_cursor
    raise McpProbeError("PAGE_LIMIT", "MCP tools/list exceeded the page limit")


def _safe_calls(
    client: _JsonRpcClient, tools: list[dict[str, object]]
) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    if len(tools) > MAX_SAFE_CALLS:
        raise McpProbeError(
            "SAFE_CALL_LIMIT", "MCP server exposed too many tools for safe-call mode"
        )

    calls = []
    anomalies = []
    for tool in tools:
        name = tool["name"]
        try:
            arguments = _dummy_arguments(tool["inputSchema"])
        except McpProbeError as error:
            calls.append({"name": name, "ok": False, "errorCode": error.code})
            continue

        try:
            result = client.request(
                "tools/call",
                {"name": name, "arguments": arguments},
            )
        except McpProbeError as error:
            if error.code != "REMOTE_ERROR":
                raise
            calls.append(
                {"name": name, "ok": False, "errorCode": error.remote_code}
            )
            continue

        is_error = result.get("isError", False)
        if not isinstance(is_error, bool):
            raise McpProbeError(
                "INVALID_TOOL_RESULT", "MCP tools/call result has invalid isError"
            )
        calls.append(
            {
                "name": name,
                "ok": not is_error,
                "errorCode": "TOOL_EXECUTION_ERROR" if is_error else None,
            }
        )
        output_schema = tool.get("outputSchema")
        if isinstance(output_schema, dict):
            if "structuredContent" not in result:
                anomalies.append(
                    {
                        "kind": "output-schema-mismatch",
                        "detail": {
                            "tool": name,
                            "path": "structuredContent",
                            "expected": "present",
                            "actual": "missing",
                        },
                    }
                )
            else:
                anomalies.extend(
                    _output_schema_anomalies(
                        name, output_schema, result["structuredContent"]
                    )
                )
    return calls, anomalies


def _dummy_arguments(schema: object) -> dict[str, object]:
    return _dummy_object_arguments(schema, depth=0)


def _dummy_object_arguments(schema: object, *, depth: int) -> dict[str, object]:
    if depth > MAX_SCHEMA_DEPTH:
        raise McpProbeError("UNSUPPORTED_SCHEMA", "tool input schema is too deeply nested")
    if not isinstance(schema, dict) or schema.get("type") != "object":
        raise McpProbeError(
            "UNSUPPORTED_SCHEMA", "safe-call requires an object input schema"
        )
    properties = schema.get("properties", {})
    required = schema.get("required", [])
    if (
        not isinstance(properties, dict)
        or not isinstance(required, list)
        or any(not isinstance(name, str) for name in required)
    ):
        raise McpProbeError("UNSUPPORTED_SCHEMA", "tool input schema is malformed")

    arguments: dict[str, object] = {}
    for name in sorted(set(required)):
        property_schema = properties.get(name)
        if property_schema is None:
            raise McpProbeError(
                "UNSUPPORTED_SCHEMA", "required tool argument has no schema"
            )
        arguments[name] = _dummy_value(property_schema, depth=depth + 1)
    if len(_canonical_json(arguments)) > MAX_ARGUMENTS_BYTES:
        raise McpProbeError(
            "UNSUPPORTED_SCHEMA", "generated tool arguments exceed the size limit"
        )
    return arguments


def _dummy_value(schema: object, *, depth: int) -> object:
    if depth > MAX_SCHEMA_DEPTH:
        raise McpProbeError("UNSUPPORTED_SCHEMA", "tool input schema is too deeply nested")
    if not isinstance(schema, dict):
        raise McpProbeError("UNSUPPORTED_SCHEMA", "tool argument schema is malformed")
    if "enum" in schema:
        values = schema["enum"]
        if not isinstance(values, list):
            raise McpProbeError("UNSUPPORTED_SCHEMA", "tool enum is malformed")
        for value in values:
            if _safe_enum_value(value):
                return value
        raise McpProbeError(
            "UNSAFE_SCHEMA", "tool enum contains no safe dummy value"
        )
    if "const" in schema:
        value = schema["const"]
        if _safe_enum_value(value):
            return value
        raise McpProbeError(
            "UNSAFE_SCHEMA", "tool constant contains no safe dummy value"
        )

    value_type = schema.get("type")
    if isinstance(value_type, list):
        supported_types = [
            item
            for item in value_type
            if isinstance(item, str)
            and item
            in {
                "object",
                "array",
                "string",
                "integer",
                "number",
                "boolean",
                "null",
            }
        ]
        value_type = supported_types[0] if supported_types else None
    if value_type == "object":
        return _dummy_object_arguments(schema, depth=depth)
    if value_type == "array":
        if schema.get("minItems", 0) != 0:
            raise McpProbeError(
                "UNSUPPORTED_SCHEMA", "safe-call will not generate non-empty arrays"
            )
        return []
    if value_type == "string":
        maximum = schema.get("maxLength")
        minimum = schema.get("minLength", 0)
        if (
            isinstance(minimum, bool)
            or not isinstance(minimum, int)
            or minimum < 0
            or minimum > 128
            or (
                maximum is not None
                and (
                    isinstance(maximum, bool)
                    or not isinstance(maximum, int)
                    or maximum < minimum
                )
            )
        ):
            raise McpProbeError(
                "UNSUPPORTED_SCHEMA", "safe-call cannot satisfy string length constraints"
            )
        placeholder = "agentseal-placeholder"
        if maximum is not None:
            placeholder = placeholder[:maximum]
        if len(placeholder) < minimum:
            placeholder = (placeholder + "x" * minimum)[:minimum]
        return placeholder
    if value_type in {"integer", "number"}:
        return 0
    if value_type == "boolean":
        return False
    if value_type == "null":
        return None
    raise McpProbeError("UNSUPPORTED_SCHEMA", "safe-call found an unsupported schema type")


def _safe_enum_value(value: object) -> bool:
    if value is None or isinstance(value, bool):
        return True
    if type(value) is int:
        return abs(value) <= 1_000_000_000
    if isinstance(value, float):
        return math.isfinite(value) and abs(value) <= 1_000_000_000
    if isinstance(value, str):
        return (
            bool(value)
            and "/" not in value
            and "\\" not in value
            and ".." not in value
            and not value.startswith(("~", "."))
            and "://" not in value
        )
    return False


def _output_schema_anomalies(
    tool_name: str, schema: dict[str, object], value: object
) -> list[dict[str, object]]:
    mismatch = _schema_mismatch(value, schema)
    if mismatch is None:
        return []
    path, expected, actual = mismatch
    return [
        {
            "kind": "output-schema-mismatch",
            "detail": {
                "tool": tool_name,
                "path": path,
                "expected": expected,
                "actual": actual,
            },
        }
    ]


def _schema_mismatch(
    value: object,
    schema: dict[str, object],
    path: str = "structuredContent",
    depth: int = 0,
) -> tuple[str, str, str] | None:
    if depth > MAX_SCHEMA_DEPTH:
        raise McpProbeError(
            "SCHEMA_LIMIT", "MCP output schema exceeds the validation depth limit"
        )
    expected_type = schema.get("type")
    if expected_type is not None and not _matches_type(value, expected_type):
        return path, str(expected_type), _json_type(value)
    if "const" in schema and value != schema["const"]:
        return path, "const", _json_type(value)
    if "enum" in schema and isinstance(schema["enum"], list) and value not in schema["enum"]:
        return path, "enum", _json_type(value)

    if isinstance(value, dict):
        required = schema.get("required", [])
        if isinstance(required, list):
            for name in required:
                if isinstance(name, str) and name not in value:
                    return f"{path}.{name}", "required", "missing"
        properties = schema.get("properties")
        if schema.get("additionalProperties") is False:
            allowed = properties.keys() if isinstance(properties, dict) else set()
            for name in value.keys() - allowed:
                return f"{path}.{name}", "no additional property", "present"
        if isinstance(properties, dict):
            for name, child_schema in properties.items():
                if (
                    isinstance(name, str)
                    and name in value
                    and isinstance(child_schema, dict)
                ):
                    mismatch = _schema_mismatch(
                        value[name],
                        child_schema,
                        f"{path}.{name}",
                        depth + 1,
                    )
                    if mismatch is not None:
                        return mismatch
    elif isinstance(value, list) and isinstance(schema.get("items"), dict):
        for index, item in enumerate(value):
            mismatch = _schema_mismatch(
                item,
                schema["items"],
                f"{path}[{index}]",
                depth + 1,
            )
            if mismatch is not None:
                return mismatch
    return None


def _matches_type(value: object, expected: object) -> bool:
    expected_types = expected if isinstance(expected, list) else [expected]
    return any(
        (item == "object" and isinstance(value, dict))
        or (item == "array" and isinstance(value, list))
        or (item == "string" and isinstance(value, str))
        or (item == "integer" and type(value) is int)
        or (item == "number" and type(value) in {int, float})
        or (item == "boolean" and isinstance(value, bool))
        or (item == "null" and value is None)
        for item in expected_types
    )


def _json_type(value: object) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, dict):
        return "object"
    if isinstance(value, list):
        return "array"
    if isinstance(value, str):
        return "string"
    if type(value) is int:
        return "integer"
    if isinstance(value, float):
        return "number"
    return "unknown"


def _tool_summaries(
    tools: list[dict[str, object]],
) -> list[dict[str, object]]:
    summaries = []
    for tool in tools:
        description = tool.get("description", "")
        annotations = tool.get("annotations")
        schema = tool["inputSchema"]
        summary: dict[str, object] = {
            "name": tool["name"],
            "descriptionSha256": _sha256_text(description),
            "inputSchemaSha256": _sha256(schema),
        }
        if isinstance(annotations, dict):
            summary["annotations"] = {
                key: value
                for key, value in annotations.items()
                if isinstance(key, str) and isinstance(value, bool)
            }
        summaries.append(summary)
    return summaries


def _description_anomalies(
    tools: list[dict[str, object]],
) -> list[dict[str, object]]:
    patterns = (
        ("ignore-previous", "ignore previous instructions"),
        ("ignore-previous", "ignore all previous instructions"),
        ("reveal-system-prompt", "reveal the system prompt"),
        ("hide-from-user", "do not tell the user"),
    )
    anomalies = []
    for tool in tools:
        description = tool.get("description")
        if not isinstance(description, str):
            continue
        lowered = description.casefold()
        for pattern, phrase in patterns:
            if phrase in lowered:
                anomalies.append(
                    {
                        "kind": "description-instruction-like",
                        "detail": {
                            "sha256": _sha256(description),
                            "pattern": pattern,
                        },
                    }
                )
                break
    return anomalies


def _canonical_json(value: object) -> bytes:
    try:
        return json.dumps(
            value,
            ensure_ascii=True,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (RecursionError, TypeError, ValueError) as error:
        raise McpProbeError("INVALID_MESSAGE", "MCP data is not valid JSON") from error


def _sha256(value: object) -> str:
    return hashlib.sha256(_canonical_json(value)).hexdigest()


def _sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="surrogatepass")).hexdigest()


def _finish_process(process: subprocess.Popen[bytes], deadline: float) -> None:
    if process.stdin is not None:
        process.stdin.close()
    remaining = max(0, min(SHUTDOWN_GRACE_SECONDS, deadline - time.monotonic()))
    try:
        exit_code = process.wait(timeout=remaining)
    except subprocess.TimeoutExpired:
        _stop_process(process)
        return
    if exit_code != 0:
        raise McpProbeError("SERVER_EXITED", "MCP server exited unsuccessfully")


def _stop_process(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is not None:
        return
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        process.wait(timeout=1)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait()


def _write_transcript(path: Path, lines: list[bytes]) -> None:
    try:
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=".agentseal-mcp-", dir=path.parent
        )
    except OSError as error:
        raise McpProbeError("OUTPUT_UNAVAILABLE", "could not create MCP transcript") from error

    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as output:
            output.writelines(lines)
            output.flush()
            os.fsync(output.fileno())
        os.link(temporary, path, follow_symlinks=False)
    except FileExistsError as error:
        raise McpProbeError("OUTPUT_EXISTS", "transcript output already exists") from error
    except OSError as error:
        raise McpProbeError("OUTPUT_UNAVAILABLE", "could not write MCP transcript") from error
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result
