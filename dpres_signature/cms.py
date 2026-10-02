"""Write and verify cms signatures."""
from __future__ import annotations

import os
import subprocess
import tempfile
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from dpres_signature.manifest import Manifest

SIGNATURE_FILENAME = "signature.sig"


def cms_sign(base_path: str, cert_path: str, key_path: str,
             manifest: bytes | Manifest, algorithm: str) -> None:
    """Sign manifest with given certificate and signing key.
    :param base_path: Base path
    :param cert_path: Path to the certificate file
    :param key_path: Path to the key file
    :param manifest: Manifest to sign
    :param algorithm: The used algorithm (e.g. 'sha256')
    """
    signature_path = os.path.join(base_path, SIGNATURE_FILENAME)
    key_path = str(key_path)
    cert_path = str(cert_path)

    manifest = bytes(manifest)

    # Create temporary file for manifest, since the openssl command
    # cannot read it from memory
    tmp_manifest = tempfile.NamedTemporaryFile(delete=False)
    tmp_manifest_path = tmp_manifest.name

    command_success = False
    try:
        tmp_manifest.write(manifest)
        tmp_manifest.flush()
        command = ["openssl", "cms", "-sign",
                   "-in", f"{tmp_manifest_path}",
                   "-signer", f"{cert_path}",
                   "-inkey", f"{key_path}",
                   "-out", f"{signature_path}",
                   "-md", f"{algorithm}"]
        process = subprocess.run(command, check=True)
        if process.returncode == 0:
            command_success = True
    finally:
        tmp_manifest.close()
        os.remove(tmp_manifest_path)
        # Openssl command creates empty signature.sig files even if the command
        # fails, remove the signature.sig file in this case:
        if not command_success and os.path.isfile(signature_path):
            os.remove(signature_path)


def cms_verify(signature_path: str, ca_path: str) -> bytes:
    """Verify manifest.
    :param signature_path: Path to the signature file
    :param ca_filepath: Path to the CA directory
    :returns: Message data
   """
    command = ["openssl", "cms", "-verify", "-in",
               f"{signature_path}", "-CApath",
               f"{ca_path}"]

    process = subprocess.run(command, check=True, capture_output=True)

    return process.stdout
