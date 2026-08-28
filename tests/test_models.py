from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from infa_cert_manager.models import GenerationRequest, RequestValidationError


class GenerationRequestTests(unittest.TestCase):
    def test_passwords_are_not_in_repr(self) -> None:
        request = GenerationRequest(
            openssl_exe=Path("openssl.exe"),
            keytool_exe=Path("keytool.exe"),
            pfx_file=Path("server.pfx"),
            ca_directory=Path("ca"),
            cacerts_file=Path("cacerts"),
            output_directory=Path("output"),
            pfx_password="pfx-secret",
            keystore_password="key-secret",
            truststore_password="trust-secret",
            cacerts_password="cacerts-secret",
        )
        representation = repr(request)
        for secret in ("pfx-secret", "key-secret", "trust-secret", "cacerts-secret"):
            self.assertNotIn(secret, representation)

    def test_validates_pem_certificates_and_paths(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            openssl = self._touch(root / "openssl.exe")
            keytool = self._touch(root / "keytool.exe")
            pfx = self._touch(root / "server.pfx")
            cacerts = self._touch(root / "cacerts")
            ca_dir = root / "ca"
            ca_dir.mkdir()
            (ca_dir / "root.cer").write_text(
                "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n",
                encoding="ascii",
            )
            request = GenerationRequest(
                openssl_exe=openssl,
                keytool_exe=keytool,
                pfx_file=pfx,
                ca_directory=ca_dir,
                cacerts_file=cacerts,
                output_directory=root / "output",
                pfx_password="pfx-pass",
                keystore_password="key-pass",
                truststore_password="trust-pass",
                cacerts_password="changeit",
            )
            request.validate()

    def test_rejects_existing_output(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output = root / "output"
            output.mkdir()
            self._touch(output / "cacerts")
            request = GenerationRequest(
                openssl_exe=self._touch(root / "openssl.exe"),
                keytool_exe=self._touch(root / "keytool.exe"),
                pfx_file=self._touch(root / "server.pfx"),
                ca_directory=root,
                cacerts_file=self._touch(root / "source-cacerts"),
                output_directory=output,
                pfx_password="pfx-pass",
                keystore_password="key-pass",
                truststore_password="trust-pass",
            )
            with self.assertRaises(RequestValidationError) as context:
                request.validate()
            self.assertIn("cacerts", str(context.exception))

    def test_skip_keystore_does_not_require_pfx_openssl_or_keystore_password(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            ca_dir = root / "ca"
            ca_dir.mkdir()
            (ca_dir / "root.cer").write_text(
                "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n",
                encoding="ascii",
            )
            request = GenerationRequest(
                openssl_exe=root / "openssl-not-installed.exe",
                keytool_exe=self._touch(root / "keytool.exe"),
                pfx_file=root / "server-not-provided.pfx",
                ca_directory=ca_dir,
                cacerts_file=self._touch(root / "cacerts"),
                output_directory=root / "output",
                pfx_password="",
                keystore_password="",
                truststore_password="trust-pass",
                skip_keystore=True,
            )

            request.validate()

            self.assertEqual(
                ("infa_truststore.pem", "infa_truststore.jks", "cacerts"),
                request.output_names,
            )

    @staticmethod
    def _touch(path: Path) -> Path:
        path.write_bytes(b"test")
        return path


if __name__ == "__main__":
    unittest.main()
