import json
import os
import socket
import struct
import tempfile
import threading
import unittest

from engine.egress_proxy import (
    EgressProxyServer,
    LoopbackProxyBridge,
    proxy_environment,
    handle_proxy_client,
)
from engine.egress_policy import (
    EgressProxyError,
    is_allowed_domain,
    parse_connect_request,
    resolve_target_addresses,
    validate_allow_domains,
    validate_public_addresses,
)
from engine.egress_tls import extract_tls_sni


class EgressPolicyTests(unittest.TestCase):
    def test_normalizes_and_validates_exact_allowlist_domains(self):
        self.assertEqual(
            validate_allow_domains(["Example.COM", "api.example.org"]),
            ("example.com", "api.example.org"),
        )

    def test_rejects_empty_or_wildcard_allowlist_entries(self):
        with self.assertRaises(EgressProxyError):
            validate_allow_domains([])
        for domain in ("*.example.com", "127.0.0.1", "0x7f.1", "example.123"):
            with self.subTest(domain=domain):
                with self.assertRaises(EgressProxyError):
                    validate_allow_domains([domain])

    def test_matches_only_exact_allowlisted_domains(self):
        allowed = validate_allow_domains(["example.com"])

        self.assertTrue(is_allowed_domain("EXAMPLE.COM", allowed))
        self.assertFalse(is_allowed_domain("api.example.com", allowed))
        self.assertFalse(is_allowed_domain("example.com.attacker.test", allowed))

    def test_rejects_any_non_public_dns_answer(self):
        with self.assertRaises(EgressProxyError):
            validate_public_addresses(["93.184.216.34", "127.0.0.1"])
        with self.assertRaises(EgressProxyError):
            validate_public_addresses(["169.254.169.254"])
        with self.assertRaises(EgressProxyError):
            validate_public_addresses(["::1"])
        with self.assertRaises(EgressProxyError):
            validate_public_addresses(["224.0.0.1"])
        with self.assertRaises(EgressProxyError):
            validate_public_addresses(["ff02::1"])
        with self.assertRaises(EgressProxyError):
            validate_public_addresses(["93.184.216.34"] * 65)

    def test_returns_canonical_public_addresses(self):
        self.assertEqual(
            validate_public_addresses(["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"]),
            ("93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"),
        )

    def test_resolves_all_records_using_the_canonical_allowlisted_domain(self):
        observed_hosts = []

        addresses = resolve_target_addresses(
            "EXAMPLE.COM",
            validate_allow_domains(["example.com"]),
            resolver=lambda host: observed_hosts.append(host) or ["93.184.216.34"],
        )

        self.assertEqual(observed_hosts, ["example.com"])
        self.assertEqual(addresses, ("93.184.216.34",))

    def test_rejects_mixed_public_and_private_dns_answers(self):
        with self.assertRaises(EgressProxyError):
            resolve_target_addresses(
                "example.com",
                validate_allow_domains(["example.com"]),
                resolver=lambda _host: ["93.184.216.34", "10.0.0.2"],
            )

    def test_does_not_resolve_a_domain_outside_the_allowlist(self):
        resolved = False

        def resolver(_host):
            nonlocal resolved
            resolved = True
            return ["93.184.216.34"]

        with self.assertRaises(EgressProxyError):
            resolve_target_addresses(
                "attacker.test",
                validate_allow_domains(["example.com"]),
                resolver=resolver,
            )
        self.assertFalse(resolved)

    def test_extracts_sni_from_a_tls_client_hello(self):
        self.assertEqual(extract_tls_sni(_tls_client_hello("example.com")), "example.com")

    def test_extracts_client_hello_fragmented_across_tls_records(self):
        hello = _tls_client_hello("example.com")
        record_payload = hello[5:]
        split = len(record_payload) // 2
        fragmented = _tls_record(record_payload[:split]) + _tls_record(record_payload[split:])

        self.assertEqual(extract_tls_sni(fragmented), "example.com")

    def test_rejects_malformed_tls_client_hello(self):
        with self.assertRaises(EgressProxyError):
            extract_tls_sni(b"not TLS")

    def test_rejects_encrypted_client_hello(self):
        with self.assertRaisesRegex(EgressProxyError, "Encrypted ClientHello"):
            extract_tls_sni(_tls_client_hello("example.com", ech=True))

    def test_builds_proxy_environment_without_host_credentials_or_bypass_rules(self):
        self.assertEqual(
            proxy_environment(43210),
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
        with self.assertRaises(EgressProxyError):
            proxy_environment(0)

    def test_tunnels_only_to_the_resolved_ip_and_records_sni(self):
        client, proxy_client = socket.socketpair()
        upstream, upstream_peer = socket.socketpair()
        client.settimeout(2)
        upstream_peer.settimeout(2)
        events = []
        connected_to = []
        worker = threading.Thread(
            target=handle_proxy_client,
            args=(proxy_client, validate_allow_domains(["example.com"])),
            kwargs={
                "resolver": lambda _host: ["93.184.216.34"],
                "connector": lambda address, _port: connected_to.append(address) or upstream,
                "log_event": events.append,
            },
        )
        worker.start()
        try:
            client.sendall(
                b"CONNECT example.com:443 HTTP/1.1\r\n"
                b"Host: example.com:443\r\n\r\n"
            )
            response = client.recv(4096)
            self.assertIn(b"200 Connection Established", response)

            hello = _tls_client_hello("example.com")
            client.sendall(hello)
            self.assertEqual(upstream_peer.recv(len(hello)), hello)
            upstream_peer.sendall(b"encrypted response")
            self.assertEqual(client.recv(64), b"encrypted response")
        finally:
            client.close()
            upstream_peer.close()
            worker.join(timeout=2)

        self.assertFalse(worker.is_alive())
        self.assertEqual(connected_to, ["93.184.216.34"])
        self.assertTrue(any(event.get("sni") == "example.com" for event in events))

    def test_blocks_a_visible_sni_that_does_not_match_the_connect_domain(self):
        client, proxy_client = socket.socketpair()
        upstream, upstream_peer = socket.socketpair()
        client.settimeout(2)
        upstream_peer.settimeout(2)
        events = []
        worker = threading.Thread(
            target=handle_proxy_client,
            args=(proxy_client, validate_allow_domains(["example.com"])),
            kwargs={
                "resolver": lambda _host: ["93.184.216.34"],
                "connector": lambda _address, _port: upstream,
                "log_event": events.append,
            },
        )
        worker.start()
        try:
            client.sendall(
                b"CONNECT example.com:443 HTTP/1.1\r\n"
                b"Host: example.com:443\r\n\r\n"
            )
            self.assertIn(b"200 Connection Established", client.recv(4096))
            client.sendall(_tls_client_hello("other.example"))
            self.assertEqual(upstream_peer.recv(1), b"")
        finally:
            client.close()
            upstream_peer.close()
            worker.join(timeout=2)

        self.assertFalse(worker.is_alive())
        self.assertTrue(any(event["event"] == "egress.denied" for event in events))

    def test_unix_socket_server_records_bounded_metadata_and_removes_its_socket(self):
        with tempfile.TemporaryDirectory() as directory:
            os.chmod(directory, 0o700)
            socket_path = os.path.join(directory, "egress.sock")
            log_path = os.path.join(directory, "proxy.jsonl")
            upstream_peers = []

            def connector(_address, _port):
                proxy_upstream, peer = socket.socketpair()
                peer.settimeout(2)
                upstream_peers.append(peer)
                return proxy_upstream

            server = EgressProxyServer(
                socket_path,
                log_path,
                ["example.com"],
                resolver=lambda _host: ["93.184.216.34"],
                connector=connector,
            ).start()
            bridge = LoopbackProxyBridge(socket_path).start()
            self.assertIsNotNone(bridge.port)
            client = socket.create_connection(("127.0.0.1", bridge.port), timeout=2)
            client.settimeout(2)
            try:
                client.sendall(
                    b"CONNECT example.com:443 HTTP/1.1\r\n"
                    b"Host: example.com:443\r\n\r\n"
                )
                self.assertIn(b"200 Connection Established", client.recv(4096))
                hello = _tls_client_hello("example.com")
                client.sendall(hello)
                self.assertEqual(upstream_peers[0].recv(len(hello)), hello)
                upstream_peers[0].sendall(b"encrypted response")
                self.assertEqual(client.recv(64), b"encrypted response")
            finally:
                client.close()
                bridge.close()
                for peer in upstream_peers:
                    peer.close()
                server.close()

            self.assertFalse(os.path.exists(socket_path))
            with open(log_path, encoding="utf-8") as log_file:
                events = [json.loads(line) for line in log_file]
            self.assertEqual([event["event"] for event in events], [
                "dns.resolve",
                "tls.client_hello",
            ])
            self.assertEqual(events[0]["addresses"], ["93.184.216.34"])
            self.assertEqual(events[1]["sni"], "example.com")

    def test_loopback_bridge_relays_to_only_the_configured_unix_socket(self):
        with tempfile.TemporaryDirectory() as directory:
            socket_path = os.path.join(directory, "fixture.sock")
            server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            server.bind(socket_path)
            server.listen(1)

            def echo_once():
                connection, _ = server.accept()
                with connection:
                    payload = connection.recv(4096)
                    connection.sendall(payload)

            echo = threading.Thread(target=echo_once)
            echo.start()
            bridge = LoopbackProxyBridge(socket_path).start()
            client = socket.create_connection(("127.0.0.1", bridge.port), timeout=2)
            try:
                client.sendall(b"CONNECT example.com:443 HTTP/1.1\r\n")
                self.assertEqual(
                    client.recv(4096),
                    b"CONNECT example.com:443 HTTP/1.1\r\n",
                )
            finally:
                client.close()
                bridge.close()
                server.close()
                echo.join(timeout=2)
            self.assertFalse(echo.is_alive())

    def test_accepts_only_authorized_https_connect_requests(self):
        allowed = validate_allow_domains(["example.com"])
        request = (
            b"CONNECT EXAMPLE.COM:443 HTTP/1.1\r\n"
            b"Host: example.com:443\r\n"
            b"Proxy-Connection: keep-alive\r\n\r\n"
        )

        self.assertEqual(parse_connect_request(request, allowed), "example.com")

    def test_rejects_private_targets_unsupported_ports_and_credentials(self):
        allowed = validate_allow_domains(["example.com"])
        requests = (
            b"CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n",
            b"CONNECT example.com:22 HTTP/1.1\r\nHost: example.com:22\r\n\r\n",
            b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n"
            b"Proxy-Authorization: Basic c2VjcmV0\r\n\r\n",
            b"CONNECT sub.example.com:443 HTTP/1.1\r\n"
            b"Host: sub.example.com:443\r\n\r\n",
        )

        for request in requests:
            with self.subTest(request=request):
                with self.assertRaises(EgressProxyError):
                    parse_connect_request(request, allowed)


def _tls_client_hello(host: str | None, *, ech: bool = False) -> bytes:
    extensions = b""
    if host is not None:
        encoded_host = host.encode("ascii")
        server_name = b"\x00" + struct.pack("!H", len(encoded_host)) + encoded_host
        server_name_list = struct.pack("!H", len(server_name)) + server_name
        extensions = struct.pack("!HH", 0, len(server_name_list)) + server_name_list
    if ech:
        extensions += struct.pack("!HH", 0xFE0D, 1) + b"\x00"
    body = (
        b"\x03\x03"
        + b"\x00" * 32
        + b"\x00"
        + b"\x00\x02\x13\x01"
        + b"\x01\x00"
        + struct.pack("!H", len(extensions))
        + extensions
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return _tls_record(handshake)


def _tls_record(payload: bytes) -> bytes:
    return b"\x16\x03\x01" + struct.pack("!H", len(payload)) + payload


if __name__ == "__main__":
    unittest.main()
