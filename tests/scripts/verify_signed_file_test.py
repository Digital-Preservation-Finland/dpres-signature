"""Test for command line interface of signature module."""

import os

import pytest
from pytest import raises

from dpres_signature.scripts.verify_signed_file import main, parse_arguments


def test_parse_arguments():
    """test for argument parser."""
    args = parse_arguments(
        ['foo.py', '-s=/tmp/foo/signature.sig', '-c=/etc/foo'])
    assert args.cert_path == "/etc/foo"
    assert args.signature_path == "/tmp/foo/signature.sig"

    args = parse_arguments(
        ['foo.py', '-s=/tmp/foo/signature.sig', '-c=/etc/foo', 'mets.xml'])
    assert args.files == ['mets.xml']

    with raises(SystemExit):
        args = parse_arguments(
            ['foo.py', '-c=/etc/foo', '-k=/etc/foo2', '-s=foo'])

    with raises(SystemExit):
        args = parse_arguments(['foo.py', '-c=/etc/foo'])


@pytest.mark.parametrize(["sig_method", "algorithm"],
                         [("smime", "sha1"),
                          ("smime", "sha256"),
                          ("cms", "sha1"),
                          ("cms", "sha256")])
def test_main_verify(write_signature, sig_method, algorithm):
    """Test for commandline script main."""
    signature = write_signature(sig_method=sig_method, expiry_days=10,
                                algorithm=algorithm)
    signature_path = os.path.join(
        str(signature), 'data/signature.sig')
    cert_path = os.path.join(str(signature), 'certs')
    main(['foo.py', f'-c={cert_path}', f'-s={signature_path}'])


def test_none_argument():
    """Test when no arguments are given."""
    with raises(SystemExit):
        main(arguments=None)


def test_no_signature():
    """Test when non-existing signature file given."""
    main(['foo.py', '-s=does/not/exists'])
