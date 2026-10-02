"""Write and verify SMIME signatures."""
from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from M2Crypto import BIO, SMIME, SSL, X509

from dpres_signature.util import enable_insecure_sha1_crypto

if TYPE_CHECKING:
    from dpres_signature.manifest import Manifest

LOGGER = logging.getLogger('dpres_signature.smime')


def smime_sign(key_path: str, cert_path: str | None, message: bytes | Manifest,
               algorithm: str = 'sha1') -> bytes:
    """
    Sign message with given certificate and signing key.
    This method is deprecated and no longer used. However,
    we are still supporting the validation on these signatures,
    so this method of creating them is kept for testing purposes.

    :param key_path: Path to the key file
    :param cert_path: Optional path to the certificate file
    :param message: Message to sign
    :param algorithm: The used algorithm (e.g. 'sha256')

    :returns: Signature
    """
    # Instantiate an SMIME object; set it up; sign the buffer.
    key_path = str(key_path)

    if cert_path:
        cert_path = str(cert_path)

    # 'message' can be a byte string or a Manifest instance
    message = bytes(message)

    smime = SMIME.SMIME()
    smime.load_key(
        keyfile=key_path,
        certfile=cert_path)

    message_buf = BIO.MemoryBuffer()
    message_buf.write(message)

    with enable_insecure_sha1_crypto():
        pkcs7 = smime.sign(message_buf, SMIME.PKCS7_DETACHED, algo=algorithm)

    # Must recreate message buffer, it was consumed by smime.sign()
    message_buf = BIO.MemoryBuffer()
    message_buf.write(message)

    # Destination buffer for combined message
    out = BIO.MemoryBuffer()

    with enable_insecure_sha1_crypto():
        # write message & signature to output buffer
        smime.write(out, pkcs7, message_buf)
    return out.read()


def smime_verify(ca_path: str, message: bytes) -> bytes:
    """Verify S/MIME pkcs7 signed message.

    You may debug certificate errors with command::

        openssl smime -verify -in
            .tmp/test_verify_signature_file0/signed/signature.sig -CApath
            .tmp/test_verify_signature_file0/certs

    :param ca_path: Path to CA certificate store
    :param message: Message to verify

    :returns: Message data on succesful verification
    """

    # SSLContext expects Unicode on Python 3
    ca_path = str(ca_path)

    buf = BIO.MemoryBuffer(message)
    pkcs7, data = SMIME.smime_load_pkcs7_bio(buf)

    certificate_x509 = pkcs7.get0_signers(X509.X509_Stack())

    context = SSL.Context()
    context.load_verify_locations(capath=ca_path)
    ca_store = context.get_cert_store()

    smime = SMIME.SMIME()

    smime.set_x509_store(ca_store)
    smime.set_x509_stack(certificate_x509)

    with enable_insecure_sha1_crypto():
        return smime.verify(pkcs7, data)
