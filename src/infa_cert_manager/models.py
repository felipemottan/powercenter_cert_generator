from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path


OUTPUT_NAMES = (
    "infa_keystore.pem",
    "infa_keystore.jks",
    "infa_truststore.pem",
    "infa_truststore.jks",
    "cacerts",
)
TRUSTSTORE_OUTPUT_NAMES = (
    "infa_truststore.pem",
    "infa_truststore.jks",
    "cacerts",
)


class RequestValidationError(ValueError):
    def __init__(self, errors: list[str]) -> None:
        self.errors = tuple(errors)
        super().__init__("\n".join(errors))


@dataclass(frozen=True, slots=True)
class GenerationRequest:
    openssl_exe: Path
    keytool_exe: Path
    pfx_file: Path
    ca_directory: Path
    cacerts_file: Path
    output_directory: Path
    pfx_password: str = field(repr=False)
    keystore_password: str = field(repr=False)
    truststore_password: str = field(repr=False)
    cacerts_password: str = field(default="changeit", repr=False)
    clean_keystore_pem: bool = True
    skip_keystore: bool = False

    @property
    def ca_certificates(self) -> tuple[Path, ...]:
        if not self.ca_directory.is_dir():
            return ()
        return tuple(
            sorted(
                (path for path in self.ca_directory.iterdir() if path.is_file() and path.suffix.lower() == ".cer"),
                key=lambda path: path.name.casefold(),
            )
        )

    @property
    def output_files(self) -> tuple[Path, ...]:
        return tuple(self.output_directory / name for name in self.output_names)

    @property
    def output_names(self) -> tuple[str, ...]:
        return TRUSTSTORE_OUTPUT_NAMES if self.skip_keystore else OUTPUT_NAMES

    def validate(self) -> None:
        errors: list[str] = []
        self._require_file(self.keytool_exe, "Executável do keytool", errors)
        self._require_file(self.cacerts_file, "Arquivo cacerts", errors)

        if not self.skip_keystore:
            self._require_file(self.openssl_exe, "Executável do OpenSSL", errors)
            self._require_file(self.pfx_file, "Arquivo PFX", errors)

        if not self.ca_directory.is_dir():
            errors.append(f"Pasta de CAs não encontrada: {self.ca_directory}")
        elif not self.ca_certificates:
            errors.append("A pasta de CAs não contém arquivos .cer.")

        output_parent = self.output_directory.parent
        if not output_parent.is_dir():
            errors.append(f"A pasta pai da saída não existe: {output_parent}")

        existing_outputs = [path.name for path in self.output_files if path.exists()]
        if existing_outputs:
            errors.append("A saída já contém arquivos que seriam substituídos: " + ", ".join(existing_outputs))

        if not self.skip_keystore:
            if not self.pfx_password:
                errors.append("Informe a senha do arquivo PFX.")
            self._require_jks_password(self.keystore_password, "keystore", errors)
        self._require_jks_password(self.truststore_password, "truststore", errors)
        if not self.cacerts_password:
            errors.append("Informe a senha do cacerts.")

        aliases = [path.stem.casefold() for path in self.ca_certificates]
        if len(aliases) != len(set(aliases)):
            errors.append("Há certificados cujos nomes produzem aliases duplicados.")

        for certificate in self.ca_certificates:
            try:
                first_line = certificate.read_bytes().splitlines()[0].strip()
            except (OSError, IndexError):
                errors.append(f"Não foi possível ler o certificado: {certificate.name}")
                continue
            if first_line != b"-----BEGIN CERTIFICATE-----":
                errors.append(f"O certificado deve estar em PEM/Base64: {certificate.name}")

        if errors:
            raise RequestValidationError(errors)

    @staticmethod
    def _require_file(path: Path, label: str, errors: list[str]) -> None:
        if not path.is_file():
            errors.append(f"{label} não encontrado: {path}")

    @staticmethod
    def _require_jks_password(password: str, label: str, errors: list[str]) -> None:
        if len(password) < 6:
            errors.append(f"A senha do {label} precisa ter pelo menos 6 caracteres.")
