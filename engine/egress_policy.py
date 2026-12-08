import ipaddress
import re
from collections.abc import Sequence
from socket import AF_INET, AF_INET6, SOCK_STREAM, getaddrinfo
from typing import Callable


MAX_ALLOW_DOMAINS = 256
MAX_DNS_ADDRESSES = 64
MAX_CONNECT_HEADER_BYTES = 16 * 1024
_DOMAIN_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_NUMERIC_ADDRESS = re.compile(
    r"(?:[0-9]+|0x[0-9a-f]+)(?:\.(?:[0-9]+|0x[0-9a-f]+)){0,3}\Z",
    re.IGNORECASE,
)
_HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+\Z")


class EgressProxyError(Exception):
    pass


def validate_allow_domains(domains: Sequence[str]) -> tuple[str, ...]:
    if (
        isinstance(domains, (str, bytes))
        or not isinstance(domains, Sequence)
        or not domains
        or len(domains) > MAX_ALLOW_DOMAINS
    ):
        raise EgressProxyError("allowDomains must be a non-empty bounded domain array")

    canonical: list[str] = []
    seen: set[str] = set()
    for domain in domains:
        normalized = canonical_domain(domain)
        if normalized in seen:
            raise EgressProxyError("allowDomains must not contain duplicate domains")
        seen.add(normalized)
        canonical.append(normalized)
    return tuple(canonical)


def is_allowed_domain(host: str, allow_domains: Sequence[str]) -> bool:
    try:
        normalized = canonical_domain(host)
    except EgressProxyError:
        return False
    return normalized in allow_domains


def validate_public_addresses(addresses: Sequence[str]) -> tuple[str, ...]:
    if (
        isinstance(addresses, (str, bytes))
        or not isinstance(addresses, Sequence)
        or not addresses
        or len(addresses) > MAX_DNS_ADDRESSES
    ):
        raise EgressProxyError("DNS resolution returned an empty or oversized address list")

    canonical: list[str] = []
    seen: set[str] = set()
    for value in addresses:
        if not isinstance(value, str):
            raise EgressProxyError("DNS resolution returned an invalid address")
        try:
            address = ipaddress.ip_address(value)
        except ValueError as error:
            raise EgressProxyError("DNS resolution returned an invalid address") from error
        if address.version == 6 and address.ipv4_mapped is not None:
            raise EgressProxyError("DNS resolution returned a non-public address")
        if not address.is_global or address.is_multicast:
            raise EgressProxyError("DNS resolution returned a non-public address")
        normalized = str(address)
        if normalized not in seen:
            seen.add(normalized)
            canonical.append(normalized)
    return tuple(canonical)


def resolve_target_addresses(
    host: str,
    allow_domains: Sequence[str],
    *,
    resolver: Callable[[str], Sequence[str]] | None = None,
) -> tuple[str, ...]:
    normalized_host = canonical_domain(host)
    if normalized_host not in allow_domains:
        raise EgressProxyError("CONNECT target is not allowlisted")

    try:
        addresses = (
            resolver(normalized_host)
            if resolver is not None
            else _system_resolver(normalized_host)
        )
    except OSError as error:
        raise EgressProxyError("DNS resolution failed") from error
    return validate_public_addresses(addresses)


def parse_connect_request(data: bytes, allow_domains: Sequence[str]) -> str:
    if (
        not isinstance(data, bytes)
        or len(data) > MAX_CONNECT_HEADER_BYTES
        or not data.endswith(b"\r\n\r\n")
    ):
        raise EgressProxyError("invalid or oversized CONNECT request headers")
    try:
        lines = data[:-4].decode("ascii").split("\r\n")
    except UnicodeDecodeError as error:
        raise EgressProxyError("CONNECT request headers must be ASCII") from error
    if not lines or len(lines) > 65:
        raise EgressProxyError("invalid CONNECT request headers")

    request_line = lines[0].split(" ")
    if (
        len(request_line) != 3
        or request_line[0] != "CONNECT"
        or request_line[2] not in {"HTTP/1.0", "HTTP/1.1"}
    ):
        raise EgressProxyError("only HTTP CONNECT requests are supported")

    host, port = _parse_connect_authority(request_line[1])
    if port != 443 or not is_allowed_domain(host, allow_domains):
        raise EgressProxyError("CONNECT target is not allowlisted HTTPS")

    host_headers: list[str] = []
    for line in lines[1:]:
        if ":" not in line:
            raise EgressProxyError("invalid CONNECT request header")
        name, value = line.split(":", 1)
        if not _HEADER_NAME.fullmatch(name):
            raise EgressProxyError("invalid CONNECT request header")
        normalized_name = name.lower()
        if any(
            (ord(character) < 0x20 and character != "\t") or ord(character) == 0x7F
            for character in value
        ):
            raise EgressProxyError("invalid CONNECT request header value")
        normalized_value = value.strip(" \t")
        if normalized_name in {
            "authorization",
            "cookie",
            "proxy-authorization",
            "content-length",
            "transfer-encoding",
        }:
            raise EgressProxyError("credentials and request bodies are not accepted")
        if normalized_name == "host":
            host_headers.append(normalized_value)

    if len(host_headers) != 1 or host_headers[0].lower() != f"{host}:443":
        raise EgressProxyError("CONNECT Host header must match its target")
    return host


def canonical_domain(domain: str) -> str:
    if (
        not isinstance(domain, str)
        or not domain
        or len(domain) > 253
        or not domain.isascii()
        or domain != domain.strip()
    ):
        raise EgressProxyError("domain must be a valid ASCII DNS name")

    normalized = domain.lower()
    try:
        ipaddress.ip_address(normalized)
    except ValueError:
        pass
    else:
        raise EgressProxyError("IP literals are not accepted as allowlisted domains")

    labels = normalized.split(".")
    if (
        len(labels) < 2
        or any(not _DOMAIN_LABEL.fullmatch(label) for label in labels)
        or not re.search(r"[a-z]", labels[-1])
        or _NUMERIC_ADDRESS.fullmatch(normalized)
    ):
        raise EgressProxyError("domain must be a valid ASCII DNS name")
    return normalized


def _parse_connect_authority(authority: str) -> tuple[str, int]:
    if authority.count(":") != 1:
        raise EgressProxyError("CONNECT target must be a DNS name and port")
    host, raw_port = authority.rsplit(":", 1)
    if not raw_port.isascii() or not raw_port.isdigit():
        raise EgressProxyError("CONNECT target port is invalid")
    return canonical_domain(host), int(raw_port)


def _system_resolver(host: str) -> tuple[str, ...]:
    results = getaddrinfo(host, 443, type=SOCK_STREAM)
    return tuple(
        result[4][0]
        for result in results
        if result[0] in {AF_INET, AF_INET6}
    )
