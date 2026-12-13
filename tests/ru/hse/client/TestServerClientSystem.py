import os
import time
import pytest
from subprocess import PIPE, STDOUT, Popen, TimeoutExpired
from pathlib import Path
from random import randint

from ru.hse.client.Client import Client


def _wait_server(process: Popen, log_path: Path, timeout_s: float = 12.0) -> None:
    deadline = time.monotonic() + timeout_s
    while process.poll() is None and time.monotonic() < deadline:
        if "Server is running on " in log_path.read_text(
            encoding="utf-8", errors="replace"
        ):
            return
        time.sleep(0.1)
    log = log_path.read_text(encoding="utf-8", errors="replace")
    raise RuntimeError(f"Java server did not start within {timeout_s}s\n{log}")


class TestServerClientSystem:
    @pytest.fixture(scope="module", autouse=True)
    def server_for_tests(self, tmp_path_factory):
        server_url = os.getenv("SERVER_URL")
        if server_url:
            yield "external-server"
            return

        project_root = Path(__file__).resolve().parents[4]
        jar_path = project_root / "server" / "HomeTask04Java.jar"
        server_dir = tmp_path_factory.mktemp("java-server")
        log_path = server_dir / "server.log"

        with log_path.open("w", encoding="utf-8") as log:
            process = Popen(
                ["java", "-jar", str(jar_path)],
                cwd=server_dir,
                stdin=PIPE,
                stdout=log,
                stderr=STDOUT,
                text=True,
            )

        try:
            _wait_server(process, log_path)
            yield "local-server"
        finally:
            try:
                process.communicate("stop\n", timeout=5)
            except TimeoutExpired:
                process.kill()
                process.communicate()

    def setup_method(self):
        self.client = Client(os.getenv("SERVER_URL", "http://127.0.0.1:7000"), None)

    def test_client_register_success(self):
        # arrange
        rand_value = randint(0, 2000)
        login = f"loginRegisterCorrect_{rand_value}"

        # act
        account = self.client.register(login, "somePassword")

        # assert
        assert account is not None
        assert account.active_session is not None

        self.client.logout(account)

    def test_client_login_success(self):
        # arrange
        rand_value = randint(0, 2000)
        login = f"loginCorrectForRelogin_{rand_value}"
        account = self.client.register(login, "somePassword")
        self.client.logout(account)

        # act
        account = self.client.login(login, "somePassword")

        # assert
        assert account is not None
        assert account.active_session is not None

        self.client.logout(account)
