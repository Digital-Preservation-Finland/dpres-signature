"""This is a test module for signature files verification."""

import os

import pytest
from subprocess import CalledProcessError

from dpres_signature.manifest import ManifestError
from dpres_signature.signature import signature_verify
from dpres_signature.smime import smime_sign

TEST_FILE_SHA1_DIGEST = "70abb39c88f7c99c353ee79000cb4e1301e4206f"
TEST_FILE_SHA256_DIGEST = (
    "49a04e0cdd64a58037b21065690a4bff9aec031afc72230b4f7b25080b45fa69"
)


def run_verify(signature_fx):
    """Run the verify command"""

    signature_path = str(signature_fx.join('data/signature.sig'))
    ca_path = str(signature_fx.join('certs'))

    return signature_verify(
        signature_path=signature_path,
        ca_path=ca_path)


@pytest.mark.parametrize("algorithm", ("sha1", "sha256"))
def test_signature(write_signature, algorithm):
    """Test signature contents."""
    signature = write_signature(sig_method="cms", expiry_days=10,
                                algorithm=algorithm)
    signature = signature.join("data/signature.sig").read_text("utf-8")

    assert 'MIME-Version: 1.0' in signature
    assert 'Content-Type: multipart/signed; protocol="application' in signature
    assert 'This is an S/MIME signed message' in signature
    assert 'Content-Type: application/pkcs7-signature; name="sm' in signature
    assert 'Content-Transfer-Encoding: base64' in signature
    assert 'Content-Disposition: attachment; filename="smime.p7s"' in signature

    if algorithm == "sha1":
        assert f"dir/test.txt:sha1:{TEST_FILE_SHA1_DIGEST}" in signature
    if algorithm == "sha256":
        assert f"dir/test.txt:sha256:{TEST_FILE_SHA256_DIGEST}" in signature


@pytest.mark.parametrize("sig_method", ("smime", "cms"))
def test_keypair(write_signature, sig_method):
    """Test new key pair creation."""

    signature = write_signature(sig_method=sig_method, expiry_days=10,
                                algorithm="sha256")
    if sig_method == "smime":
        key_path = signature.join('keys/rsa_keypair.key')
    elif sig_method == "cms":
        key_path = signature.join('keys/mldsa_key.key')
    key_data = key_path.read_text("utf-8")

    assert '-----BEGIN PRIVATE KEY-----' in key_data
    assert '-----END PRIVATE KEY-----' in key_data


@pytest.mark.parametrize("sig_method", ("smime", "cms"))
def test_certificate(write_signature, sig_method):
    """Test new key pair creation."""

    signature = write_signature(sig_method=sig_method,
                                expiry_days=10, algorithm="sha256")
    if sig_method == "smime":
        certificate_path = signature.join('certs/68b140ba.0')
    elif sig_method == "cms":
        certificate_path = signature.join('certs/b2663ebb.0')
    certificate = certificate_path.read_text("utf-8")

    assert '-----BEGIN CERTIFICATE-----' in certificate
    assert '-----END CERTIFICATE-----' in certificate


@pytest.mark.parametrize("sig_method", ("smime", "cms"))
def test_verify_signature_file(write_signature, sig_method):
    """Test good signature file"""

    signature = write_signature(sig_method=sig_method,
                                expiry_days=10, algorithm="sha256")
    run_verify(signature)


@pytest.mark.parametrize("sig_method", ("smime", "cms"))
def test_missing_ca(write_signature, sig_method):
    """Test missing CA certificate / unknown self-signed certificate on
    signature"""

    signature = write_signature(sig_method=sig_method, expiry_days=10,
                                algorithm="sha256")
    if sig_method == "smime":
        os.unlink(str(signature.join('certs/68b140ba.0')))
    elif sig_method == "cms":
        os.unlink(str(signature.join('certs/b2663ebb.0')))
    with pytest.raises(CalledProcessError):
        run_verify(signature)


@pytest.mark.parametrize("sig_method", ("smime", "cms"))
def test_corrupted_signature(write_signature, sig_method):
    """Test corrupted certificate file"""

    signature_dir = write_signature(sig_method=sig_method, expiry_days=10,
                                    algorithm="sha256")
    signature = signature_dir.join('data/signature.sig')
    with signature.open('r+b') as outfile:
        outfile.seek(600, 0)
        outfile.write(b'foo')

    with pytest.raises(CalledProcessError):
        run_verify(signature_dir)


@pytest.mark.parametrize("sig_method", ("smime", "cms"))
def test_corrupted_file(write_signature, sig_method):
    """ Test invalid certificate """

    signature = write_signature(sig_method=sig_method, expiry_days=10,
                                algorithm="sha256")
    signed_file = signature.join('data/dir/test.txt')

    with signed_file.open('r+b') as outfile:
        outfile.seek(600, 0)
        outfile.write(b'foo')

    with pytest.raises(ManifestError):
        run_verify(signature)


@pytest.mark.parametrize("sig_method", ("smime", "cms"))
def test_expired_certificate(write_signature, tmpdir, sig_method):
    """Test expired certificate"""
    write_signature(sig_method=sig_method, expiry_days=-1)
    with pytest.raises(CalledProcessError):
        run_verify(tmpdir)


@pytest.mark.parametrize("sig_method", ("smime", "cms"))
def test_missing_signature(write_signature, sig_method):
    """Test for missing signature."""
    signature_dir = write_signature(sig_method=sig_method, expiry_days=10,
                                    algorithm="sha256")
    signature = str(signature_dir.join('data/signature.sig'))
    os.remove(signature)
    with pytest.raises(CalledProcessError):
        run_verify(signature_dir)


@pytest.mark.parametrize("algorithm", ("sha1", "sha256"))
def test_header_in_manifest(write_signature, algorithm):
    """Test header in manifest."""
    sig_tmplate = write_signature(sig_method="smime", expiry_days=10,
                                  algorithm=algorithm)
    signature = sig_tmplate.join("data/signature.sig").read_text("utf-8")
    path = str(sig_tmplate)
    signature = sig_tmplate.join('data/signature.sig')
    issuer_hash = '68b140ba.0'
    key_path = os.path.join(path, 'keys', 'rsa_keypair.key')
    cert_path = os.path.join(path, 'certs', issuer_hash)
    manifest = (
        b'Content-Type: text/plain; charset=us-ascii\n'
        b'Content-Transfer-Encoding: 7bit\n\n'
    )
    if algorithm == "sha1":
        manifest += bytes(
            f"dir/test.txt:sha1:{TEST_FILE_SHA1_DIGEST}", encoding="utf-8"
        )
    if algorithm == "sha256":
        manifest += bytes(
            f"dir/test.txt:sha256:{TEST_FILE_SHA256_DIGEST}", encoding="utf-8"
        )
    sig = smime_sign(key_path, cert_path, manifest, algorithm=algorithm)
    with signature.open('wb') as outfile:
        outfile.write(sig)
    assert run_verify(sig_tmplate) == 0


@pytest.mark.parametrize("algorithm", ("sha1", "sha256"))
def test_corrupted_manifest(write_signature, algorithm):
    """Test corrupted manifest."""
    sig_tmplate = write_signature(sig_method="smime", expiry_days=10,
                                  algorithm=algorithm)
    path = str(sig_tmplate)
    signature = sig_tmplate.join('data/signature.sig')
    issuer_hash = '68b140ba.0'
    key_path = os.path.join(path, 'keys', 'rsa_keypair.key')
    cert_path = os.path.join(path, 'certs', issuer_hash)
    manifest = b'dir/test.txt'
    if algorithm == "sha1":
        manifest += bytes(TEST_FILE_SHA1_DIGEST, encoding="utf-8")
    if algorithm == "sha256":
        manifest += bytes(TEST_FILE_SHA256_DIGEST, encoding="utf-8")

    sig = smime_sign(key_path, cert_path, manifest, 'sha256')
    with signature.open('wb') as outfile:
        outfile.write(sig)
    with pytest.raises(ManifestError):
        run_verify(sig_tmplate)


@pytest.mark.parametrize("sig_method", ("smime", "cms"))
def test_missing_file_manifest(write_signature, sig_method):
    """Test when manifest file is missing."""
    signature = write_signature(sig_method=sig_method, expiry_days=10,
                                algorithm="sha256")
    signature_path = str(signature.join('data/signature.sig'))
    ca_path = os.path.join(str(signature), 'certs')
    with pytest.raises(ManifestError):
        signature_verify(
            signature_path=signature_path,
            ca_path=ca_path, filelist=['mets.xml'])
