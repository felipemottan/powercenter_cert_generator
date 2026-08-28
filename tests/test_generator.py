from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from infa_cert_manager.generator import CertificateGenerator
from infa_cert_manager.models import GenerationRequest


class RecordingRunner:
    def __init__(self) -> None:
        self.calls: list[tuple[str, list[object], dict[str, str]]] = []

    def run(
        self,
        label: str,
        command: list[object],
        *,
        secret_environment: dict[str, str] | None = None,
    ) -> SimpleNamespace:
        self.calls.append((label, command, secret_environment or {}))
        return SimpleNamespace(output="ok")


class PemCleaningTests(unittest.TestCase):
    def test_removes_bag_attributes_and_preserves_pem_blocks(self) -> None:
        source = b"""Bag Attributes
    friendlyName: server
Key Attributes: <No Attributes>
-----BEGIN ENCRYPTED PRIVATE KEY-----
PRIVATEKEYDATA
-----END ENCRYPTED PRIVATE KEY-----
Bag Attributes
    subject=CN=server
    issuer=CN=test-ca
-----BEGIN CERTIFICATE-----
SERVERCERTIFICATE
-----END CERTIFICATE-----
Bag Attributes
    friendlyName: test-ca
-----BEGIN CERTIFICATE-----
CACERTIFICATE
-----END CERTIFICATE-----
"""
        expected = b"""-----BEGIN ENCRYPTED PRIVATE KEY-----
PRIVATEKEYDATA
-----END ENCRYPTED PRIVATE KEY-----

-----BEGIN CERTIFICATE-----
SERVERCERTIFICATE
-----END CERTIFICATE-----

-----BEGIN CERTIFICATE-----
CACERTIFICATE
-----END CERTIFICATE-----
"""
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "infa_keystore.pem"
            path.write_bytes(source)
            CertificateGenerator()._clean_keystore_pem(path)
            self.assertEqual(expected, path.read_bytes())

    def test_rejects_pem_without_private_key(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "infa_keystore.pem"
            path.write_bytes(b"-----BEGIN CERTIFICATE-----\nDATA\n-----END CERTIFICATE-----\n")
            with self.assertRaisesRegex(RuntimeError, "chave privada"):
                CertificateGenerator()._clean_keystore_pem(path)


class KeystoreImportTests(unittest.TestCase):
    def test_does_not_apply_key_password_to_trusted_certificate_entries(self) -> None:
        request = GenerationRequest(
            openssl_exe=Path("openssl.exe"),
            keytool_exe=Path("keytool.exe"),
            pfx_file=Path("keystore.pfx"),
            ca_directory=Path("CA_Trusted"),
            cacerts_file=Path("cacerts"),
            output_directory=Path("Output"),
            pfx_password="pfx-secret",
            keystore_password="key-secret",
            truststore_password="trust-secret",
        )
        runner = RecordingRunner()
        generator = CertificateGenerator()
        generator._runner = runner

        generator._create_keystore_jks(request, Path("staging"))

        self.assertEqual(1, len(runner.calls))
        _label, command, environment = runner.calls[0]
        self.assertNotIn("-destkeypass:env", command)
        self.assertIn("-deststorepass:env", command)
        self.assertEqual("key-secret", environment["INFA_KEYSTORE_PASSWORD"])

    def test_skip_keystore_validates_only_trust_stores(self) -> None:
        request = GenerationRequest(
            openssl_exe=Path("."),
            keytool_exe=Path("keytool.exe"),
            pfx_file=Path("."),
            ca_directory=Path("CA_Trusted"),
            cacerts_file=Path("cacerts"),
            output_directory=Path("Output"),
            pfx_password="",
            keystore_password="",
            truststore_password="trust-secret",
            skip_keystore=True,
        )
        runner = RecordingRunner()
        generator = CertificateGenerator()
        generator._runner = runner

        generator._validate_outputs(request, Path("staging"))

        labels = [label for label, _command, _environment in runner.calls]
        self.assertEqual(["Validando infa_truststore.jks", "Validando cacerts"], labels)


if __name__ == "__main__":
    unittest.main()
