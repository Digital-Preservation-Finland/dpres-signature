"""conftest.py"""

import logging
import os
import subprocess

import pytest

from dpres_signature.manifest import Manifest
from dpres_signature.signature import create_signature
from dpres_signature.smime import smime_sign
from dpres_signature.x509 import write_new_x509_certificate

logging.basicConfig(level=logging.DEBUG)


@pytest.fixture(scope="function")
def write_cms_signature(tmpdir):
    """Write fresh keypair, certificates and signatures for each test."""
    def _write_cms_signature(expiry_days=0, algorithm='sha256'):
        subject = ("/C=FI/ST=Uusimaa/L=Espoo/O=ACME org/OU=ACME unit"
                   "/CN=localhosts.local")

        issuer_hash = '68b140ba.0'

        key_path = str(tmpdir.mkdir('keys').join('mldsa_key.key'))
        cert_path = str(tmpdir.mkdir('certs').join(issuer_hash))

        tmpdir.mkdir('data')
        signature_path = str(tmpdir.join('data/signature.sig'))
        signed_file_path = str(tmpdir.join('data/dir/test.txt'))
        signed_file_dir = str(tmpdir.join('data/dir'))

        write_new_key(key_path)
        write_new_certificate(key_path, cert_path, subject)

        if not os.path.exists(signed_file_dir):
            os.mkdir(signed_file_dir)
        with open(signed_file_path, 'wb') as outfile:
            outfile.write(b'Sign me!')

        create_signature(
            base_path=os.path.dirname(signature_path),
            key_path=key_path,
            include_patterns=['dir/test.txt'],
            cert_path=cert_path,
            algorithm=algorithm
        )

        return tmpdir
    return _write_cms_signature


@pytest.fixture(scope="function")
def write_smime_signature(tmpdir):
    """Write fresh keypair, certificates and signatures for some of the
       tests using deprecated smime signatures. We will need to be able
       to verify these signatures still.
       """
    def _write_smime_signature(expiry_days=0, algorithm='sha1'):
        subject = {
            'C': 'FI', 'ST': 'Uusimaa', 'L': 'Espoo', 'O': 'ACME org',
            'OU': 'ACME unit', 'CN': 'localhots.local'
        }

        issuer_hash = '68b140ba.0'

        key_path = str(tmpdir.mkdir('keys').join('rsa_keypair.key'))
        cert_path = str(tmpdir.mkdir('certs').join(issuer_hash))

        tmpdir.mkdir('data')
        signature_path = str(tmpdir.join('data/signature.sig'))
        signed_file_path = str(tmpdir.join('data/dir/test.txt'))
        signed_file_dir = str(tmpdir.join('data/dir'))

        write_new_x509_certificate(
            public_key_path=key_path,
            cert_path=cert_path,
            subject=subject,
            expiry_days=expiry_days,
            algorithm=algorithm
        )

        if not os.path.exists(signed_file_dir):
            os.mkdir(signed_file_dir)
        with open(signed_file_path, 'wb') as outfile:
            outfile.write(b'Sign me!')

        manifest = Manifest(os.path.dirname(signature_path))
        manifest.add_file('dir/test.txt', algorithm)

        signature = smime_sign(
            key_path, cert_path, manifest, algorithm)

        with open(signature_path, 'wb') as outfile:
            outfile.write(signature)

        return tmpdir
    return _write_smime_signature


def write_new_key(key_path):
    """Write new private key for tests."""
    command = ["openssl", "genpkey", "-algorithm",
               "MLDSA44", "-out", f"{key_path}"]
    subprocess.run(command)


def write_new_certificate(key_path, cert_path, subject):
    """Write new certificate for tests."""
    command = ["openssl", "req", "-new",
               "-key", f"{key_path}",
               "-subj", f"{subject}",
               "-x509", "-out", f"{cert_path}"]

    subprocess.run(command)
