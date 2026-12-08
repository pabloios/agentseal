import ast
import ipaddress
import json
import math
import os
import posixpath
import re
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Iterable


MAX_EVENTS = 200_000
MAX_RAW_BYTES = 64 * 1024 * 1024
MAX_LINE_BYTES = 64 * 1024
MAX_FIELD_LENGTH = 4096
TRACE_KINDS = {
    "file.read",
    "file.write",
    "file.unlink",
    "file.rename",
    "file.chmod",
    "exec",
    "net.connect",
    "net.dns",
    "env.read",
    "signal",
    "mcp.request",
    "mcp.response",
    "mcp.anomaly",
}

_TIMESTAMP_RE = re.compile(r"^(?P<timestamp>\d+\.\d+)\s+(?P<body>.*)$")
_PID_RE = re.compile(r"^\[pid\s+(?P<pid>\d+)\]\s+(?P<body>.*)$")
_PLAIN_PID_RE = re.compile(r"^(?P<pid>\d+)\s+(?P<body>.*)$")
_CALL_RE = re.compile(
    r"^(?P<name>[A-Za-z_][A-Za-z_0-9]*)\((?P<args>.*)\)\s+=\s+(?P<result>.*)$"
)
_SIGNAL_RE = re.compile(r"^---\s+(?P<name>SIG[A-Z0-9]+)\b")
_SECRET_ASSIGNMENT_RE = re.compile(
    r"(?i)([\"']?(?:[A-Z0-9_.-]*(?:API[_-]?KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL|AUTH)"
    r"[A-Z0-9_.-]*|authorization)[\"']?\s*[=:]\s*)"
    r'("(?:\\.|[^"])*"|\'(?:\\.|[^\'])*\'|[^\s,;&]+)'
)
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]+=*")
_JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"
)
_URL_AUTH_RE = re.compile(r"(?i)(https?://[^/\s:@]+:)[^@\s/]+@")
_SENSITIVE_OPTION_RE = re.compile(
    r"(?i)^--?(?:password|passwd|secret|token|api[-_]?key|credential|authorization)$"
)
_DOTENV_RE = re.compile(r"(^|/)\.env[^/]*$", re.IGNORECASE)


class TraceError(Exception):
    pass


@dataclass(frozen=True)
class TraceSummary:
    count: int
    unique_count: int
    truncated: bool
    parse_warnings: int


def normalize_trace(
    raw_path: str | os.PathLike[str],
    output_path: str | os.PathLike[str],
    *,
    max_events: int = MAX_EVENTS,
    dedupe: bool = True,
) -> TraceSummary:
    _validate_options(max_events, dedupe)
    raw = Path(raw_path)
    output = Path(output_path)
    if not raw.is_absolute() or not output.is_absolute():
        raise TraceError("trace input and output paths must be absolute")
    if raw == output:
        raise TraceError("trace input and output paths must differ")

    descriptor = _open_raw_trace(raw)
    try:
        with os.fdopen(descriptor, "rb") as source:
            summary, events = _normalize_lines(
                _bounded_lines(source), max_events, dedupe
            )
    except OSError as error:
        raise TraceError(f"could not read raw trace: {error}") from error

    _write_events(output, events)
    return summary


def _validate_options(max_events: int, dedupe: bool) -> None:
    if (
        isinstance(max_events, bool)
        or not isinstance(max_events, int)
        or max_events < 1
        or max_events > MAX_EVENTS
    ):
        raise TraceError(f"max_events must be between 1 and {MAX_EVENTS}")
    if not isinstance(dedupe, bool):
        raise TraceError("dedupe must be a boolean")


def _open_raw_trace(path: Path) -> int:
    try:
        before = path.lstat()
    except OSError as error:
        raise TraceError(f"raw trace is unavailable: {error}") from error
    if not stat.S_ISREG(before.st_mode):
        raise TraceError("raw trace must be a regular file, not a symlink")
    if before.st_size > MAX_RAW_BYTES:
        raise TraceError(f"raw trace exceeds {MAX_RAW_BYTES} bytes")

    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError as error:
        raise TraceError(f"could not open raw trace: {error}") from error
    after = os.fstat(descriptor)
    if (
        not stat.S_ISREG(after.st_mode)
        or before.st_dev != after.st_dev
        or before.st_ino != after.st_ino
        or after.st_size > MAX_RAW_BYTES
    ):
        os.close(descriptor)
        raise TraceError("raw trace changed while it was being opened")
    return descriptor


def _normalize_lines(
    lines: Iterable[str | None], max_events: int, dedupe: bool
) -> tuple[TraceSummary, list[dict[str, object]]]:
    events: list[dict[str, object]] = []
    event_indexes: dict[tuple[object, ...], int] = {}
    parent_by_pid: dict[int, int] = {}
    cwd_by_pid: dict[int, str] = {}
    fd_paths_by_pid: dict[int, dict[int, str]] = {}
    start_time: float | None = None
    previous_t = 0
    event_count = 0
    parse_warnings = 0
    truncated = False

    for line in lines:
        if line is None:
            parse_warnings += 1
            continue
        parsed, timestamp, pid, syscall, arguments, result = _parse_line(line)
        if not parsed:
            if line.strip():
                parse_warnings += 1
            continue
        if syscall is None:
            continue

        if timestamp is not None:
            if start_time is None:
                start_time = timestamp
            elapsed = max(0, round((timestamp - start_time) * 1000))
            current_t = max(previous_t, elapsed)
        else:
            current_t = previous_t
        previous_t = current_t

        cwd = cwd_by_pid.setdefault(pid, "/work")
        fd_paths = fd_paths_by_pid.setdefault(pid, {})
        event_or_events = _event_from_syscall(
            syscall,
            arguments,
            result or "",
            pid,
            parent_by_pid.get(pid, 0),
            cwd,
            current_t,
            fd_paths,
        )
        _update_process_state(
            syscall,
            arguments,
            result or "",
            pid,
            parent_by_pid,
            cwd_by_pid,
            fd_paths_by_pid,
            cwd,
        )
        if event_or_events is None:
            continue
        syscall_events = (
            event_or_events
            if isinstance(event_or_events, list)
            else [event_or_events]
        )
        for event in syscall_events:
            if event_count >= max_events:
                truncated = True
                break
            event_count += 1

            key = _event_key(event)
            if dedupe and key in event_indexes:
                existing = events[event_indexes[key]]
                existing["count"] = int(existing["count"]) + 1
            else:
                event["seq"] = len(events) + 1
                event["count"] = 1
                event_indexes[key] = len(events)
                events.append(event)
        if truncated:
            break

    return (
        TraceSummary(
            count=event_count,
            unique_count=len(events),
            truncated=truncated,
            parse_warnings=parse_warnings,
        ),
        events,
    )


def _bounded_lines(source: BinaryIO) -> Iterable[str | None]:
    total_bytes = 0
    while True:
        parts: list[bytes] = []
        line_length = 0
        too_long = False
        while True:
            part = source.readline(MAX_LINE_BYTES + 1)
            if not part:
                if not parts and line_length == 0:
                    return
                break
            total_bytes += len(part)
            if total_bytes > MAX_RAW_BYTES:
                raise TraceError(f"raw trace exceeds {MAX_RAW_BYTES} bytes")
            line_length += len(part)
            if line_length > MAX_LINE_BYTES:
                too_long = True
                parts.clear()
            elif not too_long:
                parts.append(part)
            if part.endswith(b"\n"):
                break
        if too_long:
            yield None
        else:
            yield b"".join(parts).decode("utf-8", errors="replace")


def _parse_line(
    line: str,
) -> tuple[bool, float | None, int, str | None, list[str], str | None]:
    text = line.rstrip("\r\n")
    timestamp: float | None = None
    timestamp_match = _TIMESTAMP_RE.match(text)
    if timestamp_match:
        timestamp = float(timestamp_match.group("timestamp"))
        if not math.isfinite(timestamp):
            return False, None, 1, None, [], None
        text = timestamp_match.group("body")

    pid = 1
    pid_match = _PID_RE.match(text) or _PLAIN_PID_RE.match(text)
    if pid_match:
        pid = int(pid_match.group("pid"))
        text = pid_match.group("body")
        if timestamp is None:
            timestamp_match = _TIMESTAMP_RE.match(text)
            if timestamp_match:
                timestamp = float(timestamp_match.group("timestamp"))
                if not math.isfinite(timestamp):
                    return False, None, 1, None, [], None
                text = timestamp_match.group("body")

    if _SIGNAL_RE.match(text):
        signal_match = _SIGNAL_RE.match(text)
        return True, timestamp, pid, "signal:" + signal_match.group("name"), [], ""
    if text.startswith(("+++", "strace:")):
        return True, timestamp, pid, None, [], None

    call_match = _CALL_RE.match(text)
    if not call_match:
        return False, timestamp, pid, None, [], None
    return (
        True,
        timestamp,
        pid,
        call_match.group("name"),
        _split_arguments(call_match.group("args")),
        call_match.group("result"),
    )


def _split_arguments(value: str) -> list[str]:
    if not value:
        return []
    result: list[str] = []
    start = 0
    stack: list[str] = []
    quote: str | None = None
    escaped = False
    pairs = {")": "(", "]": "[", "}": "{"}

    for index, character in enumerate(value):
        if quote is not None:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == quote:
                quote = None
            continue
        if character in ('"', "'"):
            quote = character
        elif character in "([{":
            stack.append(character)
        elif character in ")]}" and stack and stack[-1] == pairs[character]:
            stack.pop()
        elif character == "," and not stack:
            result.append(value[start:index].strip())
            start = index + 1
    result.append(value[start:].strip())
    return result


def _event_from_syscall(
    syscall: str,
    arguments: list[str],
    result: str,
    pid: int,
    ppid: int,
    cwd: str,
    timestamp: int,
    fd_paths: dict[int, str],
) -> dict[str, object] | list[dict[str, object]] | None:
    if syscall.startswith("signal:"):
        return _event("signal", pid, ppid, timestamp, name=syscall[7:])

    if syscall in {"execve", "execveat"}:
        path_index = 0 if syscall == "execve" else 1
        path = _string_argument(arguments, path_index)
        argv, argv_truncated = _string_array_argument(arguments, path_index + 1)
        event = _event("exec", pid, ppid, timestamp, cwd=cwd)
        if path is not None:
            _set_path(event, path, cwd)
        if argv is not None:
            bounded_argv: list[str] = []
            truncated = argv_truncated
            redact_next = False
            for value in argv:
                if redact_next:
                    bounded_argv.append("<redacted>")
                    redact_next = False
                    truncated = truncated or value.endswith("...")
                    continue
                if value.endswith("..."):
                    bounded_argv.append("<redacted>")
                    truncated = True
                    continue
                redacted = _redact(value)
                bounded, was_truncated = _bounded(redacted)
                bounded_argv.append(bounded)
                truncated = truncated or was_truncated
                redact_next = _SENSITIVE_OPTION_RE.fullmatch(value) is not None
            event["argv"] = bounded_argv
            if truncated:
                event["truncated"] = True
        return event

    open_details = _open_details(syscall, arguments)
    if open_details is not None:
        path, flags, dirfd = open_details
        if path is None:
            return None
        if syscall == "creat":
            kinds = ["file.write"]
        elif "O_RDWR" in flags:
            kinds = ["file.read", "file.write"]
        elif "O_WRONLY" in flags or re.search(
            r"\bO_(?:TRUNC|APPEND|TMPFILE)\b", flags
        ):
            kinds = ["file.write"]
        elif "O_CREAT" in flags:
            kinds = ["file.read", "file.write"]
        else:
            kinds = ["file.read"]
        resolved = _resolve_at_path(path, cwd, dirfd, fd_paths)
        events = []
        for kind in kinds:
            if kind == "file.read" and _is_environment_path(resolved):
                event = _event(
                    "env.read",
                    pid,
                    ppid,
                    timestamp,
                    name=_environment_name(resolved),
                )
            else:
                event = _event(kind, pid, ppid, timestamp)
            _set_path(event, resolved, cwd, already_resolved=True)
            event["cwd"] = _display_path(cwd, relative_to_work=False)
            events.append(event)
        return events if len(events) > 1 else events[0]

    file_path = _file_operation_path(syscall, arguments)
    if file_path is not None:
        kind, path, dirfd = file_path
        event = _event(kind, pid, ppid, timestamp, cwd=cwd)
        resolved = _resolve_at_path(path, cwd, dirfd, fd_paths)
        _set_path(event, resolved, cwd, already_resolved=True)
        return event

    network = _network_event(syscall, arguments, pid, ppid, timestamp)
    return network


def _event(
    kind: str, pid: int, ppid: int, timestamp: int, **fields: object
) -> dict[str, object]:
    if kind not in TRACE_KINDS:
        raise TraceError(f"unsupported trace event kind: {kind}")
    truncated = False
    for field, value in fields.items():
        if isinstance(value, str):
            limit = 256 if field in {"name", "method", "tool"} else MAX_FIELD_LENGTH
            bounded, was_truncated = _bounded(value, limit)
            fields[field] = bounded
            truncated = truncated or was_truncated
    event: dict[str, object] = {
        "seq": 0,
        "t": timestamp,
        "pid": pid,
        "ppid": ppid,
        "kind": kind,
    }
    event.update(fields)
    if truncated:
        event["truncated"] = True
    return event


def _string_argument(arguments: list[str], index: int) -> str | None:
    if index >= len(arguments):
        return None
    try:
        value = ast.literal_eval(arguments[index])
    except (RecursionError, SyntaxError, ValueError):
        return None
    return value if isinstance(value, str) else None


def _string_array_argument(
    arguments: list[str], index: int
) -> tuple[list[str] | None, bool]:
    if index >= len(arguments) or not arguments[index].startswith("["):
        return None, False
    value = arguments[index].strip()
    if not value.endswith("]"):
        return None, True
    items = _split_arguments(value[1:-1])
    result: list[str] = []
    truncated = False
    for item in items:
        if item == "...":
            truncated = True
            continue
        try:
            argument = ast.literal_eval(item)
        except (RecursionError, SyntaxError, ValueError):
            truncated = True
            continue
        if isinstance(argument, str):
            result.append(argument)
    return result, truncated


def _open_details(
    syscall: str, arguments: list[str]
) -> tuple[str | None, str, str] | None:
    if syscall not in {"open", "openat", "openat2", "creat"}:
        return None
    path_index = 0 if syscall in {"open", "creat"} else 1
    path = _string_argument(arguments, path_index)
    flags = arguments[path_index + 1] if len(arguments) > path_index + 1 else ""
    if syscall == "openat2" and len(arguments) > path_index + 1:
        how_flags = re.search(r"\bflags=([^,}]+)", arguments[path_index + 1])
        flags = how_flags.group(1) if how_flags else ""
    dirfd = (
        arguments[0]
        if syscall in {"openat", "openat2"} and arguments
        else "AT_FDCWD"
    )
    return path, flags, dirfd


def _file_operation_path(
    syscall: str, arguments: list[str]
) -> tuple[str, str, str] | None:
    read_paths = {
        "access": (0, None),
        "faccessat": (1, 0),
        "faccessat2": (1, 0),
        "stat": (0, None),
        "lstat": (0, None),
        "newfstatat": (1, 0),
        "statx": (1, 0),
        "readlink": (0, None),
        "readlinkat": (1, 0),
    }
    if syscall in read_paths:
        path_index, dirfd_index = read_paths[syscall]
        path = _string_argument(arguments, path_index)
        dirfd = (
            arguments[dirfd_index]
            if dirfd_index is not None and len(arguments) > dirfd_index
            else "AT_FDCWD"
        )
        return ("file.read", path, dirfd) if path is not None else None

    if syscall in {"unlink", "rmdir"}:
        path = _string_argument(arguments, 0)
        return ("file.unlink", path, "AT_FDCWD") if path is not None else None
    if syscall == "unlinkat":
        path = _string_argument(arguments, 1)
        dirfd = arguments[0] if arguments else "AT_FDCWD"
        return ("file.unlink", path, dirfd) if path is not None else None

    if syscall == "rename":
        source = _string_argument(arguments, 0)
        destination = _string_argument(arguments, 1)
        destination_dirfd = "AT_FDCWD"
    elif syscall in {"renameat", "renameat2"}:
        source = _string_argument(arguments, 1)
        destination = _string_argument(arguments, 3)
        destination_dirfd = arguments[2] if len(arguments) > 2 else "AT_FDCWD"
    else:
        source = None
        destination = None
        destination_dirfd = "AT_FDCWD"
    if source is not None and destination is not None:
        return "file.rename", destination, destination_dirfd

    if syscall == "chmod":
        path = _string_argument(arguments, 0)
        dirfd = "AT_FDCWD"
    elif syscall in {"fchmodat", "fchmodat2"}:
        path = _string_argument(arguments, 1)
        dirfd = arguments[0] if arguments else "AT_FDCWD"
    else:
        path = None
        dirfd = "AT_FDCWD"
    if path is not None:
        return "file.chmod", path, dirfd
    return None


def _network_event(
    syscall: str, arguments: list[str], pid: int, ppid: int, timestamp: int
) -> dict[str, object] | None:
    if syscall == "connect":
        address_index = 1
    elif syscall == "sendto":
        address_index = 4
    else:
        return None
    if address_index >= len(arguments):
        return None
    sockaddr = arguments[address_index]
    port_match = re.search(r"(?:sin6?_port|sin_port)=htons\((\d+)\)", sockaddr)
    port = int(port_match.group(1)) if port_match else None
    host_match = re.search(
        r'(?:inet_addr\("|inet_pton\(AF_INET6?,\s*")([^"]+)"', sockaddr
    )
    if host_match:
        host = host_match.group(1)
        ip_class = _classify_ip(host)
    else:
        unix_match = re.search(r'sun_path="([^"]+)"', sockaddr)
        if unix_match:
            host = "unix:" + _display_path(
                _resolve_path(unix_match.group(1), "/work"),
                relative_to_work=False,
            )
        else:
            host = "unresolved"
        ip_class = "unresolved"

    kind = "net.dns" if port == 53 else "net.connect"
    event = _event(
        kind,
        pid,
        ppid,
        timestamp,
        host=host,
        ipClass=ip_class,
    )
    if port is not None:
        event["port"] = port
    return event


def _classify_ip(value: str) -> str:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return "unresolved"
    if address == ipaddress.ip_address("169.254.169.254"):
        return "metadata"
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    if address.is_loopback:
        return "loopback"
    if address.is_private or address.is_link_local:
        return "private"
    if address.is_global:
        return "public"
    return "unresolved"


def _update_process_state(
    syscall: str,
    arguments: list[str],
    result: str,
    pid: int,
    parents: dict[int, int],
    directories: dict[int, str],
    fd_paths_by_pid: dict[int, dict[int, str]],
    cwd: str,
) -> None:
    fd_paths = fd_paths_by_pid.setdefault(pid, {})
    if syscall in {"clone", "clone3", "fork", "vfork"}:
        child_match = re.match(r"\s*(\d+)\b", result)
        if child_match:
            child = int(child_match.group(1))
            parents[child] = pid
            directories[child] = cwd
            fd_paths_by_pid[child] = fd_paths.copy()
    elif syscall in {"execve", "execveat"} and re.match(r"\s*0(?:\s|$)", result):
        fd_paths.clear()
    elif syscall in {"open", "openat", "openat2", "creat"}:
        details = _open_details(syscall, arguments)
        descriptor = _result_number(result)
        if details is not None and descriptor is not None:
            path, flags, dirfd = details
            if path is not None and "O_DIRECTORY" in flags:
                fd_paths[descriptor] = _resolve_at_path(path, cwd, dirfd, fd_paths)
            else:
                fd_paths.pop(descriptor, None)
    elif syscall == "close" and arguments:
        descriptor = _integer_argument(arguments[0])
        if descriptor is not None:
            fd_paths.pop(descriptor, None)
    elif syscall == "dup" and arguments:
        source = _integer_argument(arguments[0])
        target = _result_number(result)
        if target is not None:
            if source in fd_paths:
                fd_paths[target] = fd_paths[source]
            else:
                fd_paths.pop(target, None)
    elif syscall in {"dup2", "dup3"} and len(arguments) > 1:
        source = _integer_argument(arguments[0])
        target = _integer_argument(arguments[1])
        if target is not None and _result_number(result) is not None:
            if source in fd_paths:
                fd_paths[target] = fd_paths[source]
            else:
                fd_paths.pop(target, None)
    elif syscall == "fcntl" and len(arguments) > 1 and "F_DUPFD" in arguments[1]:
        source = _integer_argument(arguments[0])
        target = _result_number(result)
        if target is not None:
            if source in fd_paths:
                fd_paths[target] = fd_paths[source]
            else:
                fd_paths.pop(target, None)
    elif syscall == "close_range" and len(arguments) > 1:
        first = _integer_argument(arguments[0])
        last = _integer_argument(arguments[1])
        if first is not None and last is not None:
            for descriptor in tuple(fd_paths):
                if first <= descriptor <= last:
                    fd_paths.pop(descriptor, None)
    elif syscall == "chdir" and re.match(r"\s*0(?:\s|$)", result):
        path = _string_argument(arguments, 0)
        if path is not None:
            directories[pid] = _resolve_path(path, cwd)
    elif syscall == "fchdir" and arguments and re.match(r"\s*0(?:\s|$)", result):
        descriptor = _integer_argument(arguments[0])
        if descriptor in fd_paths and not fd_paths[descriptor].startswith("@dirfd/"):
            directories[pid] = fd_paths[descriptor]


def _result_number(result: str) -> int | None:
    match = re.match(r"\s*(\d+)\b", result)
    return int(match.group(1)) if match else None


def _integer_argument(argument: str) -> int | None:
    match = re.match(r"\s*(\d+)\b", argument)
    return int(match.group(1)) if match else None


def _resolve_path(path: str, cwd: str) -> str:
    if not path.startswith("/"):
        path = posixpath.join(cwd, path)
    return posixpath.normpath(path)


def _resolve_at_path(
    path: str, cwd: str, dirfd: str, fd_paths: dict[int, str]
) -> str:
    if path.startswith("/") or dirfd == "AT_FDCWD":
        return _resolve_path(path, cwd)

    descriptor = _integer_argument(dirfd)
    base = fd_paths.get(descriptor) if descriptor is not None else None
    if base is not None and not base.startswith("@dirfd/"):
        return _resolve_path(path, base)
    if base is not None:
        return f"{base.rstrip('/')}/{path}"
    label = str(descriptor) if descriptor is not None else "unknown"
    return f"@dirfd/{label}/{path}"


def _display_path(path: str, *, relative_to_work: bool = True) -> str:
    normalized = posixpath.normpath(path)
    if normalized == "/work":
        return "." if relative_to_work else normalized
    if normalized == "/work/~":
        return "./~"
    if normalized.startswith("/work/~/"):
        return "./" + normalized[len("/work/") :]
    if normalized.startswith("/work/"):
        return normalized[len("/work/") :] if relative_to_work else normalized
    if normalized.startswith("/home/"):
        _, _, remainder = normalized[len("/home/") :].partition("/")
        if remainder:
            return "~/" + remainder
        return "~"
    return normalized


def _set_path(
    event: dict[str, object],
    path: str,
    cwd: str,
    *,
    already_resolved: bool = False,
) -> None:
    resolved = path if already_resolved else _resolve_path(path, cwd)
    display = (
        resolved
        if already_resolved and resolved.startswith("@dirfd/")
        else _display_path(resolved)
    )
    bounded, truncated = _bounded(display)
    event["path"] = bounded
    if truncated or display.endswith("..."):
        event["truncated"] = True


def _is_environment_path(path: str) -> bool:
    return (
        path == "/etc/environment"
        or bool(re.fullmatch(r"/proc/(?:self|thread-self|\d+)/environ", path))
        or bool(_DOTENV_RE.search(path))
    )


def _environment_name(path: str) -> str:
    if path.endswith("/environ"):
        return "environ"
    if path == "/etc/environment":
        return "environment"
    return "dotenv"


def _redact(value: str) -> str:
    value = _URL_AUTH_RE.sub(r"\1<redacted>@", value)
    value = _BEARER_RE.sub("Bearer <redacted>", value)
    value = _JWT_RE.sub("<redacted>", value)
    return _SECRET_ASSIGNMENT_RE.sub(r"\1<redacted>", value)


def _bounded(
    value: str, max_length: int = MAX_FIELD_LENGTH
) -> tuple[str, bool]:
    if len(value) <= max_length:
        return value, False
    return value[:max_length], True


def _event_key(event: dict[str, object]) -> tuple[object, ...]:
    fields = ("pid", "kind", "path", "argv", "host", "port", "ipClass", "name")
    return tuple(
        (field, json.dumps(event[field], sort_keys=True) if field in event else None)
        for field in fields
    )


def _write_events(path: Path, events: list[dict[str, object]]) -> None:
    try:
        parent_metadata = path.parent.lstat()
    except OSError as error:
        raise TraceError(
            f"normalized trace directory is unavailable: {error}"
        ) from error
    if stat.S_ISLNK(parent_metadata.st_mode) or not stat.S_ISDIR(parent_metadata.st_mode):
        raise TraceError("normalized trace parent must be an existing directory")
    try:
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=".agentseal-trace-", dir=path.parent
        )
    except OSError as error:
        raise TraceError(f"could not create normalized trace: {error}") from error

    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as output:
            for event in events:
                output.write(
                    json.dumps(event, ensure_ascii=True, separators=(",", ":"))
                )
                output.write("\n")
            output.flush()
            os.fsync(output.fileno())
        os.link(temporary, path, follow_symlinks=False)
    except FileExistsError as error:
        raise TraceError("normalized trace output already exists") from error
    except OSError as error:
        raise TraceError(f"could not write normalized trace: {error}") from error
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
