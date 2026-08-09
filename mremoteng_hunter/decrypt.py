"""Native mRemoteNG credential decryption.

Reimplements the mRemoteNG confCons.xml password scheme with no dependency on
external decrypt tools. Verified against mRemoteNG source and the reference
scripts haseebT/mRemoteNG-Decrypt and gquere/mRemoteNG_password_decrypt.

Default scheme (mRemoteNG >= 1.75, BlockCipherMode="GCM"):

    blob   = base64decode(field)
    salt   = blob[0:16]          # also used as GCM associated data
    nonce  = blob[16:32]
    tag    = blob[-16:]
    ct     = blob[32:-16]
    key    = PBKDF2-HMAC-SHA1(password, salt, iterations, dklen=32)
    plain  = AES-GCM.decrypt_and_verify(ct, tag), aad = salt

`iterations` defaults to 1000 but is read from the file's KdfIterations
attribute when present.
"""

from __future__ import annotations

import base64
import binascii
import hashlib

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

DEFAULT_PASSWORD = "mR3m"
DEFAULT_KDF_ITERATIONS = 1000
DEFAULT_BLOCK_CIPHER_MODE = "GCM"

SALT_LEN = 16
NONCE_LEN = 16
TAG_LEN = 16
KEY_LEN = 32

SUPPORTED_MODES = {"GCM"}


class DecryptionError(Exception):
    """Raised when a field cannot be decrypted or authenticated."""


def _derive_key(password: str, salt: bytes, iterations: int) -> bytes:
    return hashlib.pbkdf2_hmac(
        "sha1", password.encode("utf-8"), salt, iterations, dklen=KEY_LEN
    )


def decrypt_gcm(
    blob_b64: str,
    password: str = DEFAULT_PASSWORD,
    iterations: int = DEFAULT_KDF_ITERATIONS,
) -> str:
    """Decrypt a single AES-GCM protected mRemoteNG field.

    Empty input returns "" (mRemoteNG stores empty passwords as empty strings).
    Raises DecryptionError on bad base64, short input, or auth failure.
    """
    if not blob_b64:
        return ""
    try:
        blob = base64.b64decode(blob_b64, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise DecryptionError(f"invalid base64: {exc}") from exc

    if len(blob) < SALT_LEN + NONCE_LEN + TAG_LEN:
        raise DecryptionError("ciphertext too short to contain salt+nonce+tag")

    salt = blob[:SALT_LEN]
    nonce = blob[SALT_LEN : SALT_LEN + NONCE_LEN]
    tag = blob[-TAG_LEN:]
    ciphertext = blob[SALT_LEN + NONCE_LEN : -TAG_LEN]

    key = _derive_key(password, salt, iterations)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(salt)
    try:
        plain = cipher.decrypt_and_verify(ciphertext, tag)
    except ValueError as exc:
        raise DecryptionError("authentication failed (wrong password?)") from exc
    return plain.decode("utf-8", errors="replace")


def decrypt_field(
    blob_b64: str,
    password: str = DEFAULT_PASSWORD,
    iterations: int = DEFAULT_KDF_ITERATIONS,
    mode: str = DEFAULT_BLOCK_CIPHER_MODE,
) -> str:
    """Dispatch on block cipher mode. Only GCM (the mRemoteNG default) is
    supported; CBC/CFB are rare in real files."""
    mode = (mode or DEFAULT_BLOCK_CIPHER_MODE).upper()
    if mode == "GCM":
        return decrypt_gcm(blob_b64, password=password, iterations=iterations)
    raise DecryptionError(
        f"block cipher mode {mode!r} not supported (only GCM). "
        "CBC/CFB are uncommon; open an issue with a sample file."
    )


def encrypt_gcm(
    plaintext: str,
    password: str = DEFAULT_PASSWORD,
    iterations: int = DEFAULT_KDF_ITERATIONS,
    salt: bytes | None = None,
    nonce: bytes | None = None,
) -> str:
    """Produce a mRemoteNG-compatible GCM blob.

    Used to build test vectors and lab fixtures. salt/nonce are randomized
    unless supplied (supply them only for deterministic tests).
    """
    salt = salt if salt is not None else get_random_bytes(SALT_LEN)
    nonce = nonce if nonce is not None else get_random_bytes(NONCE_LEN)
    key = _derive_key(password, salt, iterations)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(salt)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext.encode("utf-8"))
    return base64.b64encode(salt + nonce + ciphertext + tag).decode("ascii")
