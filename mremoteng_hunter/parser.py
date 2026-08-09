"""Parse mRemoteNG confCons.xml into connection records and decrypt passwords.

Handles both storage layouts:
  * per-node encryption  (default) — each Node has an encrypted Password attr
  * full-file encryption           — the whole node tree is one encrypted blob
    stored as the root element text (FullFileEncryption="true").
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

from lxml import etree

from .decrypt import (
    DEFAULT_KDF_ITERATIONS,
    DEFAULT_PASSWORD,
    DecryptionError,
    decrypt_field,
)


@dataclass
class Connection:
    name: str
    hostname: str
    protocol: str
    port: str
    domain: str
    username: str
    password: str
    path: str  # container path, e.g. "Servers/Prod"
    error: str = ""

    def as_dict(self) -> dict:
        return asdict(self)


@dataclass
class ParsedFile:
    source: str
    full_file_encryption: bool
    block_cipher_mode: str
    kdf_iterations: int
    connections: list[Connection] = field(default_factory=list)


def _localname(elem) -> str:
    return etree.QName(elem).localname


def _to_bool(value: str | None) -> bool:
    return (value or "").strip().lower() == "true"


def _node_to_connection(node, path: str, password: str, iterations: int, mode: str) -> Connection:
    name = node.get("Name", "")
    enc_pw = node.get("Password", "")
    err = ""
    plain_pw = ""
    try:
        plain_pw = decrypt_field(enc_pw, password=password, iterations=iterations, mode=mode)
    except DecryptionError as exc:
        err = str(exc)
    return Connection(
        name=name,
        hostname=node.get("Hostname", ""),
        protocol=node.get("Protocol", ""),
        port=node.get("Port", ""),
        domain=node.get("Domain", ""),
        username=node.get("Username", ""),
        password=plain_pw,
        path=path,
        error=err,
    )


def _walk(container, path: str, password: str, iterations: int, mode: str,
          out: list[Connection]) -> None:
    for node in container:
        if _localname(node) != "Node":
            continue
        name = node.get("Name", "")
        if node.get("Type", "") == "Container":
            child_path = f"{path}/{name}" if path else name
            _walk(node, child_path, password, iterations, mode, out)
        else:  # Connection
            out.append(_node_to_connection(node, path, password, iterations, mode))


def parse_file(
    path: str,
    password: str = DEFAULT_PASSWORD,
    iterations: int | None = None,
) -> ParsedFile:
    """Parse and decrypt a confCons.xml file on disk."""
    with open(path, "rb") as fh:
        data = fh.read()
    return parse_bytes(data, source=path, password=password, iterations=iterations)


def parse_bytes(
    data: bytes,
    source: str = "<bytes>",
    password: str = DEFAULT_PASSWORD,
    iterations: int | None = None,
) -> ParsedFile:
    """Parse and decrypt confCons.xml content."""
    parser = etree.XMLParser(resolve_entities=False, no_network=True, huge_tree=False)
    root = etree.fromstring(data, parser=parser)

    mode = (root.get("BlockCipherMode") or "GCM").upper()
    file_iters = iterations if iterations is not None else int(
        root.get("KdfIterations") or DEFAULT_KDF_ITERATIONS
    )
    full_file = _to_bool(root.get("FullFileEncryption"))

    connections: list[Connection] = []

    if full_file:
        blob = (root.text or "").strip()
        try:
            inner_xml = decrypt_field(blob, password=password, iterations=file_iters, mode=mode)
        except DecryptionError as exc:
            raise DecryptionError(
                f"full-file decryption failed for {source}: {exc}"
            ) from exc
        # Decrypted content is the serialized <Node> subtree; wrap and parse.
        wrapper = f'<Connections xmlns:mrng="http://mremoteng.org">{inner_xml}</Connections>'
        inner_root = etree.fromstring(wrapper.encode("utf-8"), parser=parser)
        _walk(inner_root, "", password, file_iters, mode, connections)
    else:
        _walk(root, "", password, file_iters, mode, connections)

    return ParsedFile(
        source=source,
        full_file_encryption=full_file,
        block_cipher_mode=mode,
        kdf_iterations=file_iters,
        connections=connections,
    )
