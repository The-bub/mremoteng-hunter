"""Round-trip and parsing tests for the mRemoteNG decryption core."""

import pytest

from mremoteng_hunter.decrypt import (
    DEFAULT_PASSWORD,
    DecryptionError,
    decrypt_field,
    decrypt_gcm,
    encrypt_gcm,
)
from mremoteng_hunter.parser import parse_bytes


def test_roundtrip_default_password():
    blob = encrypt_gcm("S3cr3t!", password=DEFAULT_PASSWORD)
    assert decrypt_gcm(blob, password=DEFAULT_PASSWORD) == "S3cr3t!"


def test_roundtrip_custom_password_and_iterations():
    blob = encrypt_gcm("hunter2", password="corp-master", iterations=5000)
    assert decrypt_gcm(blob, password="corp-master", iterations=5000) == "hunter2"


def test_wrong_password_fails_auth():
    blob = encrypt_gcm("secret", password="right")
    with pytest.raises(DecryptionError):
        decrypt_gcm(blob, password="wrong")


def test_empty_field_returns_empty():
    assert decrypt_gcm("") == ""


def test_invalid_base64_raises():
    with pytest.raises(DecryptionError):
        decrypt_gcm("not valid base64 !!!")


def test_unsupported_mode_raises():
    blob = encrypt_gcm("x")
    with pytest.raises(DecryptionError):
        decrypt_field(blob, mode="CBC")


def _build_confcons(nodes_xml: str, iterations: int = 1000) -> bytes:
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<mrng:Connections xmlns:mrng="http://mremoteng.org" Name="Connections" '
        'EncryptionEngine="AES" BlockCipherMode="GCM" '
        f'KdfIterations="{iterations}" FullFileEncryption="false" ConfVersion="2.6">'
        f"{nodes_xml}"
        "</mrng:Connections>"
    ).encode()


def test_parse_per_node_with_nested_container():
    pw_root = encrypt_gcm("root-pass")
    pw_child = encrypt_gcm("child-pass")
    nodes = (
        f'<Node Name="edge" Type="Connection" Hostname="10.0.0.1" Protocol="RDP" '
        f'Port="3389" Domain="CORP" Username="admin" Password="{pw_root}" />'
        '<Node Name="Prod" Type="Container">'
        f'<Node Name="db" Type="Connection" Hostname="10.0.0.9" Protocol="SSH" '
        f'Port="22" Domain="" Username="root" Password="{pw_child}" />'
        "</Node>"
    )
    parsed = parse_bytes(_build_confcons(nodes))
    assert parsed.block_cipher_mode == "GCM"
    assert parsed.kdf_iterations == 1000
    assert len(parsed.connections) == 2

    by_name = {c.name: c for c in parsed.connections}
    assert by_name["edge"].password == "root-pass"
    assert by_name["edge"].path == ""
    assert by_name["db"].password == "child-pass"
    assert by_name["db"].path == "Prod"
    assert by_name["db"].username == "root"


def test_parse_reads_iterations_from_file():
    pw = encrypt_gcm("iter-pass", iterations=7777)
    nodes = (
        f'<Node Name="x" Type="Connection" Hostname="h" Protocol="RDP" '
        f'Port="3389" Domain="" Username="u" Password="{pw}" />'
    )
    parsed = parse_bytes(_build_confcons(nodes, iterations=7777))
    assert parsed.kdf_iterations == 7777
    assert parsed.connections[0].password == "iter-pass"


def test_wrong_master_password_records_error_not_crash():
    pw = encrypt_gcm("secret", password="real-master")
    nodes = (
        f'<Node Name="x" Type="Connection" Hostname="h" Protocol="RDP" '
        f'Port="3389" Domain="" Username="u" Password="{pw}" />'
    )
    parsed = parse_bytes(_build_confcons(nodes), password="wrong")
    conn = parsed.connections[0]
    assert conn.password == ""
    assert "authentication failed" in conn.error
