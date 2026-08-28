from __future__ import annotations

import sys
import unittest

from infa_cert_manager.process_runner import ProcessRunner


class ProcessRunnerTests(unittest.TestCase):
    def test_redacts_secret_from_child_output(self) -> None:
        secret = "not-for-the-log"
        result = ProcessRunner().run(
            "Teste",
            [sys.executable, "-c", "import os; print(os.environ['TEST_SECRET'])"],
            secret_environment={"TEST_SECRET": secret},
        )
        self.assertNotIn(secret, result.output)
        self.assertIn("<senha omitida>", result.output)

    def test_rejects_secret_in_command_arguments(self) -> None:
        secret = "argument-secret"
        with self.assertRaises(ValueError):
            ProcessRunner().run(
                "Teste",
                [sys.executable, "-c", "print('ok')", secret],
                secret_environment={"TEST_SECRET": secret},
            )


if __name__ == "__main__":
    unittest.main()
