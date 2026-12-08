import json
import logging
import os
import select
import stat
from collections.abc import Sequence
from socket import AF_INET, AF_UNIX, SOCK_STREAM, SHUT_RDWR, SHUT_WR, create_connection, socket
from socket import timeout as SocketTimeout
from pathlib import Path
from threading import BoundedSemaphore, Event, Lock, Thread, current_thread
from time import monotonic, time
from typing import Callable

from engine.egress_policy import (
    EgressProxyError,
    MAX_CONNECT_HEADER_BYTES,
    parse_connect_request,
    resolve_target_addresses,
    validate_allow_domains,
)
from engine.egress_tls import (
    MAX_TLS_HELLO_BYTES,
    MAX_TLS_RECORD_BYTES,
    extract_tls_sni,
)


CONNECT_TIMEOUT_SECONDS = 10
TUNNEL_IDLE_TIMEOUT_SECONDS = 30
MAX_TUNNEL_BYTES = 64 * 1024 * 1024
MAX_PROXY_CONNECTIONS = 32
MAX_PROXY_LOG_BYTES = 10 * 1024 * 1024
MAX_PROXY_LOG_EVENTS = 10_000
SANDBOX_EGRESS_SOCKET = "/run/agentseal-egress.sock"
_LOGGER = logging.getLogger(__name__)


class EgressProxyLogError(Exception):
    pass


class LoopbackProxyBridge:
    def __init__(self, socket_path: str | os.PathLike[str]) -> None:
        self.socket_path = Path(socket_path)
        self._stop = Event()
        self._lock = Lock()
        self._slots = BoundedSemaphore(MAX_PROXY_CONNECTIONS)
        self._clients: set[socket] = set()
        self._workers: set[Thread] = set()
        self._listener: socket | None = None
        self._accept_thread: Thread | None = None
        self._port: int | None = None
        self._accept_failure: OSError | None = None

    @property
    def port(self) -> int:
        if self._port is None:
            raise EgressProxyError("local proxy bridge has not started")
        return self._port

    def start(self) -> "LoopbackProxyBridge":
        _validate_unix_socket_path(self.socket_path)
        listener = socket(AF_INET, SOCK_STREAM)
        try:
            listener.bind(("127.0.0.1", 0))
            listener.listen(MAX_PROXY_CONNECTIONS)
            listener.settimeout(0.2)
        except BaseException:
            listener.close()
            raise
        self._port = listener.getsockname()[1]
        self._listener = listener
        self._accept_thread = Thread(target=self._accept_loop, daemon=True)
        self._accept_thread.start()
        return self

    def close(self) -> None:
        self._stop.set()
        if self._listener is not None:
            self._listener.close()
        if self._accept_thread is not None:
            self._accept_thread.join(timeout=2)
        with self._lock:
            clients = tuple(self._clients)
            workers = tuple(self._workers)
        for client in clients:
            try:
                client.shutdown(SHUT_RDWR)
            except OSError:
                pass
            client.close()
        for worker in workers:
            worker.join(timeout=2)
        self._port = None
        if self._accept_failure is not None:
            raise EgressProxyError("local proxy bridge failed") from self._accept_failure

    def __enter__(self) -> "LoopbackProxyBridge":
        return self.start()

    def __exit__(self, _exc_type, _exc_value, _traceback) -> None:
        self.close()

    def _accept_loop(self) -> None:
        listener = self._listener
        if listener is None:
            return
        while not self._stop.is_set():
            try:
                client, _ = listener.accept()
            except SocketTimeout:
                continue
            except OSError as error:
                if self._stop.is_set():
                    return
                self._accept_failure = error
                self._stop.set()
                return
            if not self._slots.acquire(blocking=False):
                _LOGGER.warning("local egress proxy connection limit reached")
                client.close()
                continue
            with self._lock:
                self._clients.add(client)
            worker = Thread(target=self._serve_client, args=(client,), daemon=True)
            with self._lock:
                self._workers.add(worker)
            worker.start()

    def _serve_client(self, client: socket) -> None:
        worker = current_thread()
        upstream: socket | None = None
        try:
            upstream = socket(AF_UNIX, SOCK_STREAM)
            upstream.settimeout(CONNECT_TIMEOUT_SECONDS)
            upstream.connect(str(self.socket_path))
            _relay_tunnel(client, upstream)
        except (EgressProxyError, OSError, SocketTimeout) as error:
            _LOGGER.warning(
                "local egress proxy bridge failed (%s)", type(error).__name__
            )
        finally:
            if upstream is not None:
                upstream.close()
            client.close()
            with self._lock:
                self._clients.discard(client)
                self._workers.discard(worker)
            self._slots.release()


class EgressProxyServer:
    def __init__(
        self,
        socket_path: str | os.PathLike[str],
        log_path: str | os.PathLike[str],
        allow_domains: Sequence[str],
        *,
        resolver: Callable[[str], Sequence[str]] | None = None,
        connector: Callable[[str, int], socket] | None = None,
    ) -> None:
        self.socket_path = Path(socket_path)
        self.log_path = Path(log_path)
        self.allow_domains = validate_allow_domains(allow_domains)
        self.resolver = resolver
        self.connector = connector
        self._stop = Event()
        self._lock = Lock()
        self._slots = BoundedSemaphore(MAX_PROXY_CONNECTIONS)
        self._clients: set[socket] = set()
        self._workers: set[Thread] = set()
        self._listener: socket | None = None
        self._log = None
        self._accept_thread: Thread | None = None
        self._socket_identity: tuple[int, int] | None = None
        self._log_identity: tuple[int, int] | None = None
        self._accept_failure: OSError | None = None
        self._log_bytes = 0
        self._log_events = 0

    def start(self) -> "EgressProxyServer":
        _validate_private_run_directory(self.socket_path, self.log_path)
        if os.path.lexists(self.socket_path) or os.path.lexists(self.log_path):
            raise EgressProxyError("proxy socket and log paths must not already exist")

        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        log_descriptor = os.open(self.log_path, flags, 0o600)
        try:
            log_stat = os.fstat(log_descriptor)
            if not stat.S_ISREG(log_stat.st_mode) or log_stat.st_uid != os.geteuid():
                raise EgressProxyError("proxy log must be a regular file owned by the current user")
            self._log_identity = (log_stat.st_dev, log_stat.st_ino)
            self._log = os.fdopen(log_descriptor, "w", encoding="utf-8", buffering=1)
            listener = socket(AF_UNIX, SOCK_STREAM)
            try:
                listener.bind(str(self.socket_path))
                metadata = os.lstat(self.socket_path)
                self._socket_identity = (metadata.st_dev, metadata.st_ino)
                os.chmod(self.socket_path, 0o666)
                listener.listen(MAX_PROXY_CONNECTIONS)
                listener.settimeout(0.2)
            except BaseException:
                listener.close()
                raise
            metadata = os.lstat(self.socket_path)
            if not stat.S_ISSOCK(metadata.st_mode) or metadata.st_uid != os.geteuid():
                listener.close()
                raise EgressProxyError("proxy socket was replaced during setup")
            self._listener = listener
            self._accept_thread = Thread(target=self._accept_loop, daemon=True)
            self._accept_thread.start()
            return self
        except BaseException:
            if self._log is not None:
                self._log.close()
                self._log = None
            else:
                os.close(log_descriptor)
            self._remove_owned_socket()
            self._remove_owned_log()
            raise

    def close(self) -> None:
        self._stop.set()
        listener = self._listener
        if listener is not None:
            listener.close()
        if self._accept_thread is not None:
            self._accept_thread.join(timeout=2)

        with self._lock:
            clients = tuple(self._clients)
            workers = tuple(self._workers)
        for client in clients:
            try:
                client.shutdown(SHUT_RDWR)
            except OSError:
                pass
            client.close()
        for worker in workers:
            worker.join(timeout=2)

        if self._log is not None:
            self._log.close()
            self._log = None
        self._remove_owned_socket()
        if self._accept_failure is not None:
            raise EgressProxyError("proxy accept loop failed") from self._accept_failure

    def __enter__(self) -> "EgressProxyServer":
        return self.start()

    def __exit__(self, _exc_type, _exc_value, _traceback) -> None:
        self.close()

    def _accept_loop(self) -> None:
        listener = self._listener
        if listener is None:
            return
        while not self._stop.is_set():
            try:
                client, _ = listener.accept()
            except SocketTimeout:
                continue
            except OSError as error:
                if self._stop.is_set():
                    return
                self._accept_failure = error
                self._stop.set()
                return
            if not self._slots.acquire(blocking=False):
                client.close()
                try:
                    self._write_event(
                        {
                            "timestamp": time(),
                            "event": "egress.denied",
                            "reason": "connection_limit",
                        }
                    )
                except EgressProxyLogError:
                    self._stop.set()
                continue
            with self._lock:
                self._clients.add(client)
            worker = Thread(target=self._serve_client, args=(client,), daemon=True)
            with self._lock:
                self._workers.add(worker)
            worker.start()

    def _serve_client(self, client: socket) -> None:
        worker = current_thread()
        try:
            handle_proxy_client(
                client,
                self.allow_domains,
                resolver=self.resolver,
                connector=self.connector,
                log_event=self._write_event,
            )
        finally:
            with self._lock:
                self._clients.discard(client)
                self._workers.discard(worker)
            self._slots.release()

    def _write_event(self, event: dict[str, object]) -> None:
        with self._lock:
            if (
                self._log is None
                or self._log_events >= MAX_PROXY_LOG_EVENTS
                or self._log_bytes >= MAX_PROXY_LOG_BYTES
            ):
                raise EgressProxyLogError("proxy log limit reached")
            encoded = json.dumps(event, sort_keys=True, separators=(",", ":")) + "\n"
            size = len(encoded.encode("utf-8"))
            if self._log_bytes + size > MAX_PROXY_LOG_BYTES:
                raise EgressProxyLogError("proxy log limit reached")
            try:
                self._log.write(encoded)
                self._log.flush()
            except OSError as error:
                raise EgressProxyLogError("could not write proxy log") from error
            self._log_bytes += size
            self._log_events += 1

    def _remove_owned_socket(self) -> None:
        if self._socket_identity is None:
            return
        try:
            metadata = os.lstat(self.socket_path)
        except FileNotFoundError:
            self._socket_identity = None
            return
        if (
            stat.S_ISSOCK(metadata.st_mode)
            and (metadata.st_dev, metadata.st_ino) == self._socket_identity
        ):
            os.unlink(self.socket_path)
        else:
            self._socket_identity = None
            raise EgressProxyError(
                "proxy socket path changed; refusing to remove an unowned path"
            )
        self._socket_identity = None

    def _remove_owned_log(self) -> None:
        if self._log_identity is None:
            return
        try:
            metadata = os.lstat(self.log_path)
        except FileNotFoundError:
            self._log_identity = None
            return
        if (
            stat.S_ISREG(metadata.st_mode)
            and (metadata.st_dev, metadata.st_ino) == self._log_identity
        ):
            os.unlink(self.log_path)
        else:
            self._log_identity = None
            raise EgressProxyError(
                "proxy log path changed; refusing to remove an unowned path"
            )
        self._log_identity = None


def proxy_environment(port: int) -> dict[str, str]:
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise EgressProxyError("loopback proxy port is invalid")
    endpoint = f"http://127.0.0.1:{port}"
    return {
        "HTTP_PROXY": endpoint,
        "HTTPS_PROXY": endpoint,
        "ALL_PROXY": endpoint,
        "http_proxy": endpoint,
        "https_proxy": endpoint,
        "all_proxy": endpoint,
        "NO_PROXY": "",
        "no_proxy": "",
    }


def start_local_proxy_bridge_if_available(
    socket_path: str | os.PathLike[str] = SANDBOX_EGRESS_SOCKET,
) -> LoopbackProxyBridge | None:
    try:
        os.lstat(socket_path)
    except FileNotFoundError:
        return None
    bridge = LoopbackProxyBridge(socket_path)
    return bridge.start()


def handle_proxy_client(
    client: socket,
    allow_domains: Sequence[str],
    *,
    resolver: Callable[[str], Sequence[str]] | None = None,
    connector: Callable[[str, int], socket] | None = None,
    log_event: Callable[[dict[str, object]], None],
) -> None:
    upstream: socket | None = None
    response_sent = False
    target: str | None = None
    client.settimeout(CONNECT_TIMEOUT_SECONDS)
    try:
        request = _read_connect_headers(client)
        target = parse_connect_request(request, allow_domains)
        addresses = resolve_target_addresses(target, allow_domains, resolver=resolver)
        log_event(
            {
                "timestamp": time(),
                "event": "dns.resolve",
                "host": target,
                "addresses": list(addresses),
            }
        )
        upstream = _connect_validated_address(addresses, connector)
        client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        response_sent = True
        initial_tls = _read_tls_client_hello(client)
        sni = extract_tls_sni(initial_tls)
        if sni is not None and sni != target:
            raise EgressProxyError("TLS SNI does not match CONNECT target")
        log_event(
            {
                "timestamp": time(),
                "event": "tls.client_hello",
                "host": target,
                "sni": sni,
            }
        )
        upstream.sendall(initial_tls)
        _relay_tunnel(client, upstream)
    except EgressProxyError as error:
        try:
            log_event(
                {
                    "timestamp": time(),
                    "event": "egress.denied",
                    "host": target,
                    "reason": str(error),
                }
            )
        except EgressProxyLogError:
            if not response_sent:
                _send_proxy_response(client, b"503 Service Unavailable")
            return
        if not response_sent:
            _send_proxy_response(client, b"403 Forbidden")
    except EgressProxyLogError:
        if not response_sent:
            _send_proxy_response(client, b"503 Service Unavailable")
    except (OSError, SocketTimeout):
        log_event(
            {
                "timestamp": time(),
                "event": "egress.failed",
                "host": target,
            }
        )
        if not response_sent:
            _send_proxy_response(client, b"502 Bad Gateway")
    finally:
        if upstream is not None:
            upstream.close()
        client.close()


def _read_connect_headers(client: socket) -> bytes:
    data = bytearray()
    while len(data) <= MAX_CONNECT_HEADER_BYTES:
        chunk = client.recv(min(4096, MAX_CONNECT_HEADER_BYTES + 1 - len(data)))
        if not chunk:
            raise EgressProxyError("incomplete CONNECT request headers")
        data.extend(chunk)
        end = data.find(b"\r\n\r\n")
        if end >= 0:
            if end + 4 != len(data):
                raise EgressProxyError("pipelined CONNECT data is not accepted")
            return bytes(data)
    raise EgressProxyError("CONNECT request headers exceed size limit")


def _connect_validated_address(
    addresses: Sequence[str],
    connector: Callable[[str, int], socket] | None,
) -> socket:
    connect = connector or (
        lambda address, port: create_connection(
            (address, port), timeout=CONNECT_TIMEOUT_SECONDS
        )
    )
    last_error: OSError | None = None
    for address in addresses:
        try:
            upstream = connect(address, 443)
            upstream.settimeout(CONNECT_TIMEOUT_SECONDS)
            return upstream
        except OSError as error:
            last_error = error
    raise OSError("could not connect to any validated address") from last_error


def _read_tls_client_hello(client: socket) -> bytes:
    records = bytearray()
    handshake = bytearray()
    hello_length: int | None = None
    while hello_length is None or len(handshake) < hello_length + 4:
        header = _recv_exact(client, 5)
        length = int.from_bytes(header[3:5], "big")
        if (
            header[0] != 22
            or header[1] != 3
            or length == 0
            or length > MAX_TLS_RECORD_BYTES
        ):
            raise EgressProxyError("expected a bounded TLS ClientHello")
        payload = _recv_exact(client, length)
        records.extend(header)
        records.extend(payload)
        handshake.extend(payload)
        if len(handshake) > MAX_TLS_HELLO_BYTES:
            raise EgressProxyError("TLS ClientHello exceeds size limit")
        if hello_length is None and len(handshake) >= 4:
            if handshake[0] != 1:
                raise EgressProxyError("TLS stream does not start with ClientHello")
            hello_length = int.from_bytes(handshake[1:4], "big")
            if hello_length > MAX_TLS_HELLO_BYTES - 4:
                raise EgressProxyError("TLS ClientHello exceeds size limit")
    return bytes(records)


def _recv_exact(client: socket, length: int) -> bytes:
    data = bytearray()
    while len(data) < length:
        chunk = client.recv(length - len(data))
        if not chunk:
            raise EgressProxyError("truncated TLS ClientHello")
        data.extend(chunk)
    return bytes(data)


def _relay_tunnel(client: socket, upstream: socket) -> None:
    peers = {client: upstream, upstream: client}
    readers = [client, upstream]
    deadline = monotonic() + TUNNEL_IDLE_TIMEOUT_SECONDS
    transferred = 0
    while readers:
        remaining = deadline - monotonic()
        if remaining <= 0:
            raise SocketTimeout("egress tunnel idle timeout")
        ready, _, _ = select.select(readers, [], [], remaining)
        if not ready:
            raise SocketTimeout("egress tunnel idle timeout")
        for source in ready:
            data = source.recv(64 * 1024)
            if not data:
                readers.remove(source)
                try:
                    peers[source].shutdown(SHUT_WR)
                except OSError:
                    pass
                continue
            transferred += len(data)
            if transferred > MAX_TUNNEL_BYTES:
                raise EgressProxyError("egress tunnel exceeds transfer limit")
            peers[source].sendall(data)
            deadline = monotonic() + TUNNEL_IDLE_TIMEOUT_SECONDS


def _send_proxy_response(client: socket, status: bytes) -> None:
    try:
        client.sendall(
            b"HTTP/1.1 "
            + status
            + b"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
        )
    except OSError:
        pass


def _validate_private_run_directory(
    socket_path: Path, log_path: Path
) -> None:
    if (
        not socket_path.is_absolute()
        or not log_path.is_absolute()
        or socket_path == log_path
        or socket_path.parent != log_path.parent
        or "," in str(socket_path)
        or "\0" in str(socket_path)
        or "\0" in str(log_path)
    ):
        raise EgressProxyError(
            "proxy socket and log must be distinct absolute paths in one directory"
        )
    try:
        metadata = os.lstat(socket_path.parent)
    except OSError as error:
        raise EgressProxyError("proxy run directory is unavailable") from error
    if (
        stat.S_ISLNK(metadata.st_mode)
        or not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != os.geteuid()
        or metadata.st_mode & 0o077
    ):
        raise EgressProxyError(
            "proxy run directory must be private and owned by the current user"
        )


def _validate_unix_socket_path(path: Path) -> None:
    if not path.is_absolute() or "\0" in str(path):
        raise EgressProxyError("proxy socket path must be absolute")
    try:
        metadata = os.lstat(path)
    except OSError as error:
        raise EgressProxyError("proxy socket is unavailable") from error
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISSOCK(metadata.st_mode):
        raise EgressProxyError("egress proxy path must be a Unix socket")
