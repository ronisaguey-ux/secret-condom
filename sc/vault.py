"""The vault: one encrypted file, AES-256-GCM, key from Argon2id.

Design rules that are load-bearing:

* **Nothing leaves this file in plaintext.** The master key exists only inside the
  process that unlocked it. No command prints a real key.
* **The file is atomic and 0600.** A half-written vault is a vault you have lost, so
  writes go to a temp file in the same directory, fsync, then rename.
* **Wrong passphrase is indistinguishable from a corrupt vault** from the outside, so
  the error message never says which key was wrong in a way that leaks anything — it
  says the vault could not be opened.
* **The format is versioned.** The header is magic + version + salt + nonce, so a
  future KDF change can migrate instead of breaking every vault in existence.
"""

from __future__ import annotations

import base64
import json
import os
import tempfile
from pathlib import Path
from typing import Dict, Optional

MAGIC = b"SCOV"
VERSION = 1
SALT_BYTES = 16
NONCE_BYTES = 12
ARGON2_TIME = 3
ARGON2_MEMORY = 64 * 1024  # KiB
ARGON2_PARALLELISM = 2


class VaultError(RuntimeError):
    """The vault could not be opened or written. The message is deliberately vague."""


def default_home() -> Path:
    return Path(os.environ.get("SC_HOME") or (Path.home() / ".secret-condom"))


def vault_path(home: Optional[Path] = None) -> Path:
    return (home or default_home()) / "vault.enc"


def _derive(passphrase: str, salt: bytes) -> bytes:
    from argon2.low_level import Type, hash_secret_raw

    return hash_secret_raw(
        secret=passphrase.encode("utf-8"),
        salt=salt,
        time_cost=ARGON2_TIME,
        memory_cost=ARGON2_MEMORY,
        parallelism=ARGON2_PARALLELISM,
        hash_len=32,
        type=Type.ID,
    )


def _aead(key: bytes):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    return AESGCM(key)


def passphrase_file(home: Optional[Path] = None) -> Path:
    return (home or default_home()) / "passphrase"


def store_passphrase(text: str, home: Optional[Path] = None) -> Path:
    """Write the passphrase to a 0600 file beside the vault.

    This is the convenience mode and it is exactly as strong as a key file: anyone
    who can read it can open the vault. It exists because this machine has no
    libsecret CLI and an unattended agent cannot answer a prompt. The README says so
    next to the passphrase, rather than describing it as a keyring.
    """
    path = passphrase_file(home)
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    descriptor = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as writer:
        writer.write(text)
    return path


def passphrase(interactive: bool = True, home: Optional[Path] = None) -> str:
    """Where the passphrase comes from: env, then the 0600 file, then a prompt."""
    from_env = os.environ.get("SC_PASSPHRASE")
    if from_env:
        return from_env
    try:
        stored = passphrase_file(home).read_text(encoding="utf-8").strip()
    except OSError:
        stored = ""
    if stored:
        return stored
    if not interactive:
        raise VaultError("no passphrase: set SC_PASSPHRASE for non-interactive use")
    import getpass

    return getpass.getpass("secret-condom passphrase: ")


def seal(secrets: Dict[str, str], passphrase_text: str, home: Optional[Path] = None) -> Path:
    """Encrypt and write the vault, atomically."""
    path = vault_path(home)
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass

    salt = os.urandom(SALT_BYTES)
    nonce = os.urandom(NONCE_BYTES)
    key = _derive(passphrase_text, salt)
    plaintext = json.dumps(secrets, sort_keys=True).encode("utf-8")
    ciphertext = _aead(key).encrypt(nonce, plaintext, MAGIC + bytes([VERSION]))

    blob = MAGIC + bytes([VERSION]) + salt + nonce + ciphertext
    handle, temp = tempfile.mkstemp(dir=str(path.parent), prefix=".vault-")
    try:
        with os.fdopen(handle, "wb") as writer:
            writer.write(blob)
            writer.flush()
            os.fsync(writer.fileno())
        os.chmod(temp, 0o600)
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)
    return path


def open_vault(passphrase_text: str, home: Optional[Path] = None) -> Dict[str, str]:
    """Decrypt the vault. Raises VaultError on a wrong passphrase or a bad file."""
    path = vault_path(home)
    try:
        blob = path.read_bytes()
    except OSError as exc:
        raise VaultError("no vault at %s; run `sc init`" % path) from exc

    if len(blob) < len(MAGIC) + 1 + SALT_BYTES + NONCE_BYTES or not blob.startswith(MAGIC):
        raise VaultError("this file is not a secret-condom vault")
    version = blob[len(MAGIC)]
    if version != VERSION:
        raise VaultError("vault version %d is not supported by this build" % version)

    start = len(MAGIC) + 1
    salt = blob[start:start + SALT_BYTES]
    nonce = blob[start + SALT_BYTES:start + SALT_BYTES + NONCE_BYTES]
    ciphertext = blob[start + SALT_BYTES + NONCE_BYTES:]

    key = _derive(passphrase_text, salt)
    try:
        plaintext = _aead(key).decrypt(nonce, ciphertext, MAGIC + bytes([VERSION]))
    except Exception as exc:  # InvalidTag, and anything else the AEAD raises
        raise VaultError("the vault could not be opened (wrong passphrase or corrupt file)") from exc
    try:
        secrets = json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VaultError("the vault decrypted to something that is not a secret map") from exc
    if not isinstance(secrets, dict):
        raise VaultError("the vault decrypted to something that is not a secret map")
    return {str(k): str(v) for k, v in secrets.items()}


def unlock(interactive: bool = True, home: Optional[Path] = None) -> Dict[str, str]:
    """Open the vault using the configured passphrase source."""
    return open_vault(passphrase(interactive=interactive), home=home)


__all__ = [
    "MAGIC", "VERSION", "VaultError", "default_home", "open_vault", "passphrase",
    "passphrase_file", "seal", "store_passphrase", "unlock", "vault_path",
]
