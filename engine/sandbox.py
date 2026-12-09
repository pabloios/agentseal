import math
import os
import signal
import stat
import subprocess
import sys
from contextlib import ExitStack
from dataclasses import dataclass
from typing import BinaryIO, Sequence

from engine.egress_proxy import (
    EgressProxyError,
    SANDBOX_EGRESS_SOCKET,
    proxy_environment,
    start_local_proxy_bridge_if_available,
)


STRACE_EXECUTABLE = "/usr/bin/strace"
SANDBOX_MARKER = "/etc/agentseal-sandbox"
SANDBOX_MARKER_CONTENT = b"agentseal-sandbox-v1\n"
SANDBOX_WORKING_DIRECTORY = "/work"
OUTPUT_DIRECTORY = "/out"
TRACE_OUTPUT = "/out/raw"
WORKLOAD_STDOUT = "stdout.log"
WORKLOAD_STDERR = "stderr.log"
MAX_TIMEOUT_SECONDS = 30


class SandboxExecutionError(Exception):
    pass


class SandboxEnvironmentError(SandboxExecutionError):
    pass


@dataclass(frozen=True)
class SandboxExecutionResult:
    exit_code: int
    timed_out: bool


def build_strace_command(command: Sequence[str]) -> list[str]:
    if not command or any(
        not isinstance(argument, str) or not argument or "\0" in argument
        for argument in command
    ):
        raise SandboxExecutionError(
            "sandbox command must contain non-empty arguments without NUL bytes"
        )

    return [
        STRACE_EXECUTABLE,
        "-f",
        "-ttt",
        "-e",
        "trace=%file,%net,%process,%signal",
        "-qq",
        "-o",
        TRACE_OUTPUT,
        "--",
        *command,
    ]


def assert_sandbox_container() -> None:
    try:
        descriptor = os.open(
            SANDBOX_MARKER,
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0),
        )
    except OSError as error:
        raise SandboxEnvironmentError(
            "refusing to execute workload outside the AgentSeal sandbox image"
        ) from error

    with os.fdopen(descriptor, "rb") as marker:
        metadata = os.fstat(marker.fileno())
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != 0
            or metadata.st_mode & 0o222
            or marker.read(len(SANDBOX_MARKER_CONTENT) + 1)
            != SANDBOX_MARKER_CONTENT
        ):
            raise SandboxEnvironmentError(
                "AgentSeal sandbox image marker is invalid"
            )


def run_traced_command(
    command: Sequence[str],
    timeout_seconds: float = MAX_TIMEOUT_SECONDS,
    *,
    egress_socket_path: str = SANDBOX_EGRESS_SOCKET,
) -> SandboxExecutionResult:
    strace_command = build_strace_command(command)
    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, (int, float))
        or not math.isfinite(timeout_seconds)
        or timeout_seconds <= 0
        or timeout_seconds > MAX_TIMEOUT_SECONDS
    ):
        raise SandboxExecutionError(
            f"timeout must be greater than zero and at most {MAX_TIMEOUT_SECONDS} seconds"
        )

    assert_sandbox_container()
    try:
        proxy_bridge = start_local_proxy_bridge_if_available(egress_socket_path)
    except EgressProxyError as error:
        raise SandboxExecutionError("could not initialize the egress proxy") from error
    environment = (
        {}
        if proxy_bridge is None
        else proxy_environment(proxy_bridge.port)
    )
    try:
        with ExitStack() as output_files:
            try:
                stdout = output_files.enter_context(
                    _open_output_file(os.path.join(OUTPUT_DIRECTORY, WORKLOAD_STDOUT))
                )
                stderr = output_files.enter_context(
                    _open_output_file(os.path.join(OUTPUT_DIRECTORY, WORKLOAD_STDERR))
                )
            except OSError as error:
                raise SandboxExecutionError(
                    "could not create workload output files"
                ) from error
            try:
                process = subprocess.Popen(
                    strace_command,
                    cwd=SANDBOX_WORKING_DIRECTORY,
                    env=environment,
                    stdin=subprocess.DEVNULL,
                    stdout=stdout,
                    stderr=stderr,
                    start_new_session=True,
                    close_fds=True,
                    shell=False,
                )
            except OSError as error:
                raise SandboxExecutionError(
                    f"could not start strace: {error}"
                ) from error
            try:
                return SandboxExecutionResult(
                    exit_code=process.wait(timeout=timeout_seconds),
                    timed_out=False,
                )
            except subprocess.TimeoutExpired:
                _signal_process_group(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    _signal_process_group(process.pid, signal.SIGKILL)
                    process.wait()
                return SandboxExecutionResult(exit_code=124, timed_out=True)
    finally:
        if proxy_bridge is not None:
            proxy_bridge.close()


def _open_output_file(path: str) -> BinaryIO:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags, 0o600)
    return os.fdopen(descriptor, "wb")


def main(argv: Sequence[str] | None = None) -> int:
    command = list(sys.argv[1:] if argv is None else argv)
    if command[:1] == ["--"]:
        command = command[1:]
    try:
        return run_traced_command(command).exit_code
    except SandboxExecutionError as error:
        print(f"agentseal sandbox: {error}", file=sys.stderr)
        return 125


def _signal_process_group(process_id: int, signal_number: int) -> None:
    try:
        os.killpg(process_id, signal_number)
    except ProcessLookupError:
        pass


if __name__ == "__main__":
    raise SystemExit(main())
