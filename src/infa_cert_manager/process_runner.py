from __future__ import annotations

import locale
import os
import subprocess
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path


LogCallback = Callable[[str], None]


@dataclass(frozen=True, slots=True)
class CommandResult:
    returncode: int
    output: str


class CommandFailure(RuntimeError):
    def __init__(self, label: str, returncode: int, output: str) -> None:
        self.label = label
        self.returncode = returncode
        self.output = output
        message = f"{label} falhou (código {returncode})."
        if output.strip():
            message += f"\n{output.strip()}"
        super().__init__(message)


class ProcessRunner:
    def __init__(self, log: LogCallback | None = None, timeout_seconds: int = 180) -> None:
        self._log = log or (lambda _message: None)
        self._timeout_seconds = timeout_seconds

    def run(
        self,
        label: str,
        arguments: Sequence[str | Path],
        *,
        secret_environment: Mapping[str, str] | None = None,
        cwd: Path | None = None,
    ) -> CommandResult:
        command = [str(argument) for argument in arguments]
        secrets = tuple(value for value in (secret_environment or {}).values() if value)
        if any(secret in argument for secret in secrets for argument in command):
            raise ValueError("Uma senha não pode ser incluída nos argumentos do processo.")

        environment = os.environ.copy()
        environment.update(secret_environment or {})
        creation_flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
        self._log(f"• {label}")

        try:
            completed = subprocess.run(
                command,
                cwd=cwd,
                env=environment,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                # O keytool do Java 8 para Windows escreve usando a página ANSI,
                # mesmo quando o Python 3.14 opera em modo UTF-8.
                encoding="mbcs" if os.name == "nt" else locale.getencoding(),
                errors="replace",
                shell=False,
                check=False,
                timeout=self._timeout_seconds,
                creationflags=creation_flags,
            )
        except OSError as exc:
            raise CommandFailure(label, -1, str(exc)) from exc
        except subprocess.TimeoutExpired as exc:
            raise CommandFailure(label, -1, f"Tempo limite de {self._timeout_seconds}s excedido.") from exc

        output = self._redact(completed.stdout or "", secrets)
        if completed.returncode:
            raise CommandFailure(label, completed.returncode, output)
        if output.strip():
            self._log(self._compact(output))
        return CommandResult(completed.returncode, output)

    @staticmethod
    def _redact(text: str, secrets: Sequence[str]) -> str:
        for secret in secrets:
            text = text.replace(secret, "<senha omitida>")
        return text

    @staticmethod
    def _compact(text: str, maximum_lines: int = 8) -> str:
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        if len(lines) > maximum_lines:
            lines = [*lines[:maximum_lines], f"… ({len(lines) - maximum_lines} linha(s) omitida(s))"]
        return "\n".join(f"  {line}" for line in lines)
