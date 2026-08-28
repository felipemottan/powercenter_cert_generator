from __future__ import annotations

import os
import re
import shutil
import tempfile
from collections.abc import Callable
from pathlib import Path

from .models import GenerationRequest
from .process_runner import CommandFailure, ProcessRunner


LogCallback = Callable[[str], None]

PEM_BEGIN = re.compile(br"^-----BEGIN ([A-Z0-9][A-Z0-9 ]*)-----$")
PRIVATE_KEY_LABELS = {
    b"PRIVATE KEY",
    b"ENCRYPTED PRIVATE KEY",
    b"RSA PRIVATE KEY",
    b"EC PRIVATE KEY",
}
ALLOWED_PEM_LABELS = {b"CERTIFICATE", *PRIVATE_KEY_LABELS}


class CertificateGenerator:
    def __init__(self, log: LogCallback | None = None) -> None:
        self._log = log or (lambda _message: None)
        self._runner = ProcessRunner(self._log)

    def check_tools(self, request: GenerationRequest) -> tuple[str, str]:
        openssl = ""
        if not request.skip_keystore:
            openssl = self._runner.run(
                "Verificando OpenSSL",
                [request.openssl_exe, "version"],
            ).output.strip()
        keytool = self._runner.run(
            "Verificando keytool/Java",
            [request.keytool_exe, "-J-version"],
        ).output.strip()
        return openssl, keytool

    def validate_configuration(self, request: GenerationRequest) -> tuple[str, str]:
        request.validate()
        versions = self.check_tools(request)
        if not request.skip_keystore:
            self._validate_pfx(request)
        self._runner.run(
            "Validando a senha e o formato do cacerts original",
            [
                request.keytool_exe,
                "-list",
                "-keystore",
                request.cacerts_file,
                "-storepass:env",
                "INFA_CACERTS_PASSWORD",
            ],
            secret_environment={"INFA_CACERTS_PASSWORD": request.cacerts_password},
        )
        return versions

    def generate(self, request: GenerationRequest) -> tuple[Path, ...]:
        self.validate_configuration(request)
        request.output_directory.mkdir(parents=False, exist_ok=True)

        with tempfile.TemporaryDirectory(
            prefix=".infa-cert-work-",
            dir=request.output_directory.parent,
        ) as temporary_name:
            staging = Path(temporary_name)
            self._log("Iniciando geração em área temporária protegida contra resultados parciais.")
            if request.skip_keystore:
                self._log("• Geração do infa_keystore desativada; criando somente truststores e cacerts")
            else:
                self._create_keystore_pem(request, staging)
                self._create_keystore_jks(request, staging)
            self._create_truststore_pem(request, staging)
            self._create_truststore_and_cacerts(request, staging)
            self._validate_outputs(request, staging)
            self._publish(request, staging)

        self._log("Todos os arquivos foram gerados e publicados com sucesso.")
        return request.output_files

    def _create_keystore_pem(self, request: GenerationRequest, staging: Path) -> None:
        destination = staging / "infa_keystore.pem"
        environment = {
            "INFA_PFX_PASSWORD": request.pfx_password,
            "INFA_KEYSTORE_PASSWORD": request.keystore_password,
        }
        base_arguments = [
            request.openssl_exe,
            "pkcs12",
            "-in",
            request.pfx_file,
            "-out",
            destination,
            "-passin",
            "env:INFA_PFX_PASSWORD",
            "-passout",
            "env:INFA_KEYSTORE_PASSWORD",
        ]
        try:
            self._runner.run(
                "Convertendo o PFX em infa_keystore.pem",
                base_arguments,
                secret_environment=environment,
            )
        except CommandFailure as exc:
            if not self._looks_like_legacy_pfx(exc.output):
                raise
            destination.unlink(missing_ok=True)
            self._log("O PFX parece usar algoritmos antigos; tentando o provedor legacy do OpenSSL.")
            provider_path = request.openssl_exe.parent
            legacy_arguments = [*base_arguments, "-legacy", "-provider-path", provider_path]
            self._runner.run(
                "Convertendo o PFX em modo de compatibilidade legacy",
                legacy_arguments,
                secret_environment=environment,
            )
        if request.clean_keystore_pem:
            self._clean_keystore_pem(destination)

    def _clean_keystore_pem(self, path: Path) -> None:
        original = path.read_bytes()
        blocks: list[bytes] = []
        current: list[bytes] | None = None
        current_label: bytes | None = None
        labels: list[bytes] = []

        for line in original.splitlines():
            if current is None:
                match = PEM_BEGIN.fullmatch(line.strip())
                if match and match.group(1) in ALLOWED_PEM_LABELS:
                    current_label = match.group(1)
                    current = [line.strip()]
                continue

            current.append(line.strip())
            if line.strip() == b"-----END " + current_label + b"-----":
                blocks.append(b"\n".join(current))
                labels.append(current_label)
                current = None
                current_label = None

        if current is not None:
            raise RuntimeError("O arquivo PEM contém um bloco incompleto.")
        if b"CERTIFICATE" not in labels:
            raise RuntimeError("Nenhum certificado foi encontrado no infa_keystore.pem.")
        if not any(label in PRIVATE_KEY_LABELS for label in labels):
            raise RuntimeError("Nenhuma chave privada foi encontrada no infa_keystore.pem.")

        cleaned = b"\n\n".join(blocks) + b"\n"
        path.write_bytes(cleaned)
        removed = len(original) - len(cleaned)
        self._log(
            f"• Removendo atributos auxiliares do infa_keystore.pem "
            f"({len(blocks)} bloco(s) PEM preservado(s), {removed} byte(s) removido(s))"
        )

    def _create_keystore_jks(self, request: GenerationRequest, staging: Path) -> None:
        self._runner.run(
            "Importando o PFX em infa_keystore.jks",
            [
                request.keytool_exe,
                "-importkeystore",
                "-srckeystore",
                request.pfx_file,
                "-srcstoretype",
                "PKCS12",
                "-srcstorepass:env",
                "INFA_PFX_PASSWORD",
                "-destkeystore",
                staging / "infa_keystore.jks",
                "-deststoretype",
                "JKS",
                "-deststorepass:env",
                "INFA_KEYSTORE_PASSWORD",
                "-noprompt",
            ],
            secret_environment={
                "INFA_PFX_PASSWORD": request.pfx_password,
                "INFA_KEYSTORE_PASSWORD": request.keystore_password,
            },
        )

    def _create_truststore_pem(self, request: GenerationRequest, staging: Path) -> None:
        destination = staging / "infa_truststore.pem"
        with destination.open("wb") as bundle:
            for certificate in request.ca_certificates:
                content = certificate.read_bytes().strip()
                bundle.write(content)
                bundle.write(b"\n")
        self._log(f"• Reunindo {len(request.ca_certificates)} certificado(s) em infa_truststore.pem")

    def _create_truststore_and_cacerts(self, request: GenerationRequest, staging: Path) -> None:
        truststore = staging / "infa_truststore.jks"
        cacerts = staging / "cacerts"
        shutil.copy2(request.cacerts_file, cacerts)

        for certificate in request.ca_certificates:
            alias = certificate.stem
            self._runner.run(
                f"Adicionando {certificate.name} ao truststore",
                [
                    request.keytool_exe,
                    "-importcert",
                    "-file",
                    certificate,
                    "-keystore",
                    truststore,
                    "-alias",
                    alias,
                    "-storetype",
                    "JKS",
                    "-storepass:env",
                    "INFA_TRUSTSTORE_PASSWORD",
                    "-trustcacerts",
                    "-noprompt",
                ],
                secret_environment={"INFA_TRUSTSTORE_PASSWORD": request.truststore_password},
            )
            if self._cacerts_alias_exists(request, cacerts, alias):
                self._log(f"O alias {alias} já existe na cópia do cacerts e será atualizado.")
                self._runner.run(
                    f"Removendo o alias anterior {alias} da cópia do cacerts",
                    [
                        request.keytool_exe,
                        "-delete",
                        "-alias",
                        alias,
                        "-keystore",
                        cacerts,
                        "-storepass:env",
                        "INFA_CACERTS_PASSWORD",
                    ],
                    secret_environment={"INFA_CACERTS_PASSWORD": request.cacerts_password},
                )
            self._runner.run(
                f"Adicionando {certificate.name} à cópia do cacerts",
                [
                    request.keytool_exe,
                    "-importcert",
                    "-file",
                    certificate,
                    "-keystore",
                    cacerts,
                    "-alias",
                    alias,
                    "-storepass:env",
                    "INFA_CACERTS_PASSWORD",
                    "-trustcacerts",
                    "-noprompt",
                ],
                secret_environment={"INFA_CACERTS_PASSWORD": request.cacerts_password},
            )

    def _cacerts_alias_exists(self, request: GenerationRequest, cacerts: Path, alias: str) -> bool:
        try:
            self._runner.run(
                f"Verificando o alias {alias} na cópia do cacerts",
                [
                    request.keytool_exe,
                    "-list",
                    "-alias",
                    alias,
                    "-keystore",
                    cacerts,
                    "-storepass:env",
                    "INFA_CACERTS_PASSWORD",
                ],
                secret_environment={"INFA_CACERTS_PASSWORD": request.cacerts_password},
            )
            return True
        except CommandFailure:
            # A senha e o formato do cacerts já foram validados antes da cópia;
            # neste ponto, código diferente de zero significa alias ausente.
            return False

    def _validate_pfx(self, request: GenerationRequest) -> None:
        environment = {"INFA_PFX_PASSWORD": request.pfx_password}
        arguments = [
            request.openssl_exe,
            "pkcs12",
            "-in",
            request.pfx_file,
            "-info",
            "-noout",
            "-passin",
            "env:INFA_PFX_PASSWORD",
        ]
        try:
            self._runner.run(
                "Validando a senha e a estrutura do PFX",
                arguments,
                secret_environment=environment,
            )
        except CommandFailure as exc:
            if not self._looks_like_legacy_pfx(exc.output):
                raise
            self._runner.run(
                "Validando o PFX em modo de compatibilidade legacy",
                [*arguments, "-legacy", "-provider-path", request.openssl_exe.parent],
                secret_environment=environment,
            )

    def _validate_outputs(self, request: GenerationRequest, staging: Path) -> None:
        stores = [
            ("infa_truststore.jks", "INFA_TRUSTSTORE_PASSWORD", request.truststore_password),
            ("cacerts", "INFA_CACERTS_PASSWORD", request.cacerts_password),
        ]
        if not request.skip_keystore:
            self._runner.run(
                "Validando a chave privada no PEM",
                [
                    request.openssl_exe,
                    "pkey",
                    "-in",
                    staging / "infa_keystore.pem",
                    "-passin",
                    "env:INFA_KEYSTORE_PASSWORD",
                    "-check",
                    "-noout",
                ],
                secret_environment={"INFA_KEYSTORE_PASSWORD": request.keystore_password},
            )
            stores.insert(0, ("infa_keystore.jks", "INFA_KEYSTORE_PASSWORD", request.keystore_password))
        for filename, password_name, password in stores:
            self._runner.run(
                f"Validando {filename}",
                [
                    request.keytool_exe,
                    "-list",
                    "-keystore",
                    staging / filename,
                    "-storepass:env",
                    password_name,
                ],
                secret_environment={password_name: password},
            )

    def _publish(self, request: GenerationRequest, staging: Path) -> None:
        missing = [name for name in request.output_names if not (staging / name).is_file()]
        if missing:
            raise RuntimeError("Resultados ausentes antes da publicação: " + ", ".join(missing))
        published: list[Path] = []
        try:
            for name in request.output_names:
                destination = request.output_directory / name
                os.replace(staging / name, destination)
                published.append(destination)
        except OSError:
            # Os destinos foram verificados como inexistentes; portanto somente
            # arquivos recém-publicados por esta execução podem ser removidos.
            for destination in published:
                destination.unlink(missing_ok=True)
            raise

    @staticmethod
    def _looks_like_legacy_pfx(output: str) -> bool:
        lowered = output.casefold()
        return any(marker in lowered for marker in ("unsupported", "rc2", "legacy", "inner_evp_generic_fetch"))
