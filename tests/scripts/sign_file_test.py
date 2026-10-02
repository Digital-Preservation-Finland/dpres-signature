"""Test for command line interface of signature module."""
import os

import pytest
from pytest import raises

from dpres_signature.manifest import ManifestError
from dpres_signature.scripts.sign_file import main, parse_arguments


def test_parse_arguments():
    """test for argument parser."""
    args = parse_arguments(
        ['foo.py', 'dir/file1', 'dir/dir2/file2', '-c=/etc/foo',
         '-s=/tmp/foo/signature.sig', '-k=/etc/bar'])
    assert args.targets == ['dir/file1', 'dir/dir2/file2']
    assert args.ca_path == "/etc/foo"
    assert args.signature_path == "/tmp/foo/signature.sig"

    with raises(SystemExit):
        args = parse_arguments(['foo.py', '-c=/etc/foo'])


@pytest.mark.parametrize("algorithm", ("sha1", "sha256"))
def test_main_write(write_signature, algorithm):
    """Test for commandline script main."""
    signature = write_signature(sig_method="cms", expiry_days=10,
                                algorithm=algorithm)
    signature_path = os.path.join(
        str(signature), 'data/signature.sig')
    key_path = os.path.join(
        str(signature), 'keys/mldsa_key.key')
    cert_path = os.path.join(
        str(signature), 'certs/b2663ebb.0')
    main(['foo.py', 'dir/test.txt', f'-c={cert_path}', f'-k={key_path}',
          f'-s={signature_path}'])


def test_illegal_path(write_signature):
    """Test illegal paths, prevent script escaping from signature directory."""
    signature_dir = write_signature(sig_method="cms", expiry_days=10,
                                    algorithm="sha256")
    signature_path = os.path.join(
        str(signature_dir), 'data/signature.sig')
    key_path = os.path.join(
        str(signature_dir), 'keys/mldsa_key.key')
    cert_path = os.path.join(
        str(signature_dir), 'certs/68b140ba.0')
    with raises(ManifestError):
        main(
            ['foo.py', '../test.txt', f'-c={cert_path}', f'-k={key_path}',
             f'-s={signature_path}'])
    with raises(ManifestError):
        main(
            ['foo.py', cert_path, f'-c={cert_path}', f'-k={key_path}',
             f'-s={signature_path}'])
