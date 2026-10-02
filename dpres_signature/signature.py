"""Create and verify SMIME/X509 signed manifest files."""

import os
import subprocess

from dpres_signature.manifest import Manifest, ManifestError
from dpres_signature.smime import smime_verify
from dpres_signature.cms import cms_sign, cms_verify


def check_filelist(manifest, files):
    """
    Verify that manifest includes given files

    :param list manifest: List of files read from the manifest
    :param list files: List of files provided separately from the manifest

    :raises ManifestError: If a required file is missing
    """
    if not files:
        return
    manifest_files = []
    for line in manifest:
        manifest_files.append(line.split(':')[0])
    for ind, name in enumerate(manifest_files):
        manifest_files[ind] = os.path.normpath(name)
    for name in files:
        if name not in manifest_files:
            raise ManifestError(
                f'Required file {name} missing from manifest')


def signature_verify(signature_path: str, ca_path: str = '/etc/ssl/certs',
                     filelist: list = None) -> int:
    """
    Verify SMIME/X509 signed manifest

    :param signature_path: Path to the signature file
    :param ca_path: Path to the CA directory
    :param filelist: List of file paths associated with the manifest

    :raises ManifestError: If the manifest is invalid
    :raises subprocess.CalledProcessError: If verification fails
    """
    # Try first validating newer cms signatures,
    # if it fails try with the older style smime signature:
    smime = False
    try:
        manifest_data = cms_verify(signature_path, ca_path)
    except subprocess.CalledProcessError as err:
        if (
            b'CMS Verification failure' in err.stderr
            and b'invalid digest' in err.stderr
           ):
            smime = True
        else:
            raise err
    if smime:
        with open(signature_path, 'rb') as infile:
            manifest_data = smime_verify(ca_path, infile.read())

    # For signature verification, the manifest_data is handled as string.
    manifest_data = manifest_data.decode("utf-8")
    manifest_data = manifest_data.strip().splitlines()
    if '' in manifest_data:
        manifest_data = manifest_data[(manifest_data.index('') + 1):]
    if not manifest_data:
        raise ManifestError('Empty manifest data')

    check_filelist(manifest_data, filelist)

    base_path = os.path.dirname(signature_path)
    for line in manifest_data:
        manifest = Manifest.from_string(line, base_path)
        manifest.verify()
    return 0


def create_signature(base_path: str, cert_path: str, include_patterns: list,
                     key_path: str = None, algorithm: str = 'sha256') -> None:
    """Create SMIME/X509 signed manifest

    :param base_path: Base path of files
    :param cert_path: Path to the certificate file
    :param include_patterns: List of files to sign
    :param key_path: Path to the key file,
        if separate from the certificate file
    :param algorithm: The used algorithm (e.g. 'sha256')
    """

    manifest = Manifest(base_path)

    for pattern in include_patterns:
        if pattern[0] == '/' or pattern.find("..") != -1:
            raise ManifestError(f"Path {pattern} is illegal")
        manifest.add_file(pattern, algorithm)

    if not key_path:
        key_path = cert_path
    cms_sign(base_path, cert_path, key_path, manifest, algorithm)
