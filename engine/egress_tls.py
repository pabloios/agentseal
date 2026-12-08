from engine.egress_policy import EgressProxyError, canonical_domain


MAX_TLS_HELLO_BYTES = 64 * 1024
MAX_TLS_RECORD_BYTES = 18_432


def extract_tls_sni(records: bytes) -> str | None:
    if not isinstance(records, bytes) or not records or len(records) > MAX_TLS_HELLO_BYTES:
        raise EgressProxyError("invalid or oversized TLS ClientHello")

    handshake = bytearray()
    offset = 0
    while offset < len(records) and len(handshake) < 4:
        offset = _append_tls_record(records, offset, handshake)
    if len(handshake) < 4 or handshake[0] != 1:
        raise EgressProxyError("TLS stream does not start with ClientHello")

    hello_length = int.from_bytes(handshake[1:4], "big")
    if hello_length > MAX_TLS_HELLO_BYTES - 4:
        raise EgressProxyError("TLS ClientHello exceeds size limit")
    while offset < len(records) and len(handshake) < hello_length + 4:
        offset = _append_tls_record(records, offset, handshake)
    if len(handshake) < hello_length + 4:
        raise EgressProxyError("truncated TLS ClientHello")
    return _parse_client_hello(bytes(handshake[4 : hello_length + 4]))


def _append_tls_record(records: bytes, offset: int, handshake: bytearray) -> int:
    if len(records) - offset < 5:
        raise EgressProxyError("truncated TLS record header")
    content_type = records[offset]
    version_major = records[offset + 1]
    record_length = int.from_bytes(records[offset + 3 : offset + 5], "big")
    end = offset + 5 + record_length
    if (
        content_type != 22
        or version_major != 3
        or record_length == 0
        or record_length > MAX_TLS_RECORD_BYTES
        or end > len(records)
    ):
        raise EgressProxyError("invalid TLS handshake record")
    handshake.extend(records[offset + 5 : end])
    if len(handshake) > MAX_TLS_HELLO_BYTES:
        raise EgressProxyError("TLS ClientHello exceeds size limit")
    return end


def _parse_client_hello(body: bytes) -> str | None:
    offset = 0
    if len(body) < 35:
        raise EgressProxyError("truncated TLS ClientHello")
    offset += 2 + 32

    session_length = body[offset]
    offset += 1
    offset = _require_bytes(body, offset, session_length)
    if len(body) - offset < 2:
        raise EgressProxyError("truncated TLS cipher suites")
    cipher_length = int.from_bytes(body[offset : offset + 2], "big")
    if cipher_length < 2 or cipher_length % 2:
        raise EgressProxyError("invalid TLS cipher suites")
    offset = _require_bytes(body, offset + 2, cipher_length)
    if offset >= len(body):
        raise EgressProxyError("truncated TLS compression methods")
    compression_length = body[offset]
    if compression_length == 0:
        raise EgressProxyError("invalid TLS compression methods")
    offset = _require_bytes(body, offset + 1, compression_length)

    if offset == len(body):
        return None
    if len(body) - offset < 2:
        raise EgressProxyError("truncated TLS extensions")
    extensions_length = int.from_bytes(body[offset : offset + 2], "big")
    offset += 2
    extensions_end = _require_bytes(body, offset, extensions_length)
    if extensions_end != len(body):
        raise EgressProxyError("invalid TLS extension length")

    sni: str | None = None
    sni_seen = False
    while offset < extensions_end:
        if extensions_end - offset < 4:
            raise EgressProxyError("truncated TLS extension header")
        extension_type = int.from_bytes(body[offset : offset + 2], "big")
        extension_length = int.from_bytes(body[offset + 2 : offset + 4], "big")
        offset += 4
        extension_end = _require_bytes(body, offset, extension_length)
        if extension_type == 0xFE0D:
            raise EgressProxyError("Encrypted ClientHello is not supported by egress policy")
        if extension_type == 0:
            if sni_seen:
                raise EgressProxyError("duplicate TLS server_name extension")
            sni_seen = True
            sni = _parse_server_name_extension(body[offset:extension_end])
        offset = extension_end
    return sni


def _parse_server_name_extension(extension: bytes) -> str | None:
    if len(extension) < 2:
        raise EgressProxyError("truncated TLS server_name extension")
    names_length = int.from_bytes(extension[:2], "big")
    if names_length != len(extension) - 2 or names_length == 0:
        raise EgressProxyError("invalid TLS server_name list length")
    offset = 2
    sni: str | None = None
    while offset < len(extension):
        if len(extension) - offset < 3:
            raise EgressProxyError("truncated TLS server name")
        name_type = extension[offset]
        name_length = int.from_bytes(extension[offset + 1 : offset + 3], "big")
        offset += 3
        end = _require_bytes(extension, offset, name_length)
        if name_type == 0:
            if sni is not None:
                raise EgressProxyError("duplicate TLS host_name")
            try:
                sni = canonical_domain(extension[offset:end].decode("ascii"))
            except UnicodeDecodeError as error:
                raise EgressProxyError("TLS SNI must be an ASCII DNS name") from error
        offset = end
    return sni


def _require_bytes(data: bytes, offset: int, length: int) -> int:
    end = offset + length
    if length < 0 or end > len(data):
        raise EgressProxyError("truncated TLS ClientHello")
    return end
