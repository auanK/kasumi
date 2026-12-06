"""Exercise the real executable, including the operating system argument boundary."""

import argparse
import ctypes
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import tomllib
import unittest
from urllib.request import Request, urlopen


parser = argparse.ArgumentParser()
parser.add_argument("--binary", type=Path, required=True)
binary = parser.parse_args().binary.resolve()


class CliProcessTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="cli-process-", dir=binary.parent)
        self.root = Path(self.directory.name).resolve()
        self.assertEqual(self.root.parent, binary.parent)
        self.addCleanup(self.directory.cleanup)
        self.addCleanup(self._cleanup_os_vault)
        self.environment = {
            name: value for name, value in os.environ.items()
            if name == "KASUMI_LINUX_VAULT_BACKEND"
            or not name.upper().startswith(("KASUMI_", "RCLONE_"))
        }
        self.environment.update(
            APPDATA=str(self.root), XDG_CONFIG_HOME=str(self.root), KASUMI_LANG="en",
            KASUMI_PASSWORD="process-test-password", KASUMI_PASSWORD2="process-test-salt",
            KASUMI_DISABLE_TRAY="1",
        )

    def _cleanup_os_vault(self):
        profiles_dir = self.root / "kasumi" / "profiles"
        if not profiles_dir.is_dir():
            return
        if sys.platform == "win32":
            cred_delete = ctypes.windll.advapi32.CredDeleteW
            cred_delete.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32]
            cred_delete.restype = ctypes.c_int
            for entry in profiles_dir.iterdir():
                if entry.is_dir():
                    target = "kasumi:" + (entry / "key.bin").resolve().as_posix().lower()
                    cred_delete(target, 1, 0)
        elif (
            os.environ.get("DBUS_SESSION_BUS_ADDRESS")
            and os.environ.get("KASUMI_LINUX_VAULT_BACKEND") != "kwallet"
            and shutil.which("secret-tool")
        ):
            for entry in profiles_dir.iterdir():
                if entry.is_dir():
                    target = "kasumi:" + (entry / "key.bin").resolve().as_posix()
                    subprocess.run(
                        ["secret-tool", "clear", "target", target],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        check=False,
                    )

    def invoke(self, *arguments, input=None, expected=0, environment=None):
        result = self.invoke_raw(
            *arguments, input=input, environment=environment,
        )
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        self.assertEqual(result.stderr, b"")
        command = (
            arguments[2]
            if len(arguments) >= 3 and arguments[0] == "--lang"
            else arguments[0]
        )
        if command not in ("config", "list", "show", "key"):
            self.assertRegex(
                result.stdout,
                rb"(?:Duration|Dura\xc3\xa7\xc3\xa3o): [0-9]+\.[0-9]{3} s\r?\n",
            )
            self.assertEqual(
                result.stdout.count(b"Duration:") +
                result.stdout.count("Duração:".encode()), 1,
            )
        return result.stdout

    def invoke_raw(self, *arguments, input=None, environment=None):
        result = subprocess.run(
            [str(binary), *arguments], input=input, capture_output=True,
            cwd=self.root,
            env=self.environment if environment is None else environment,
            timeout=60,
        )
        return result

    def test_help_version_and_invalid_grammar_have_no_side_effects(self):
        help_cases = (
            (("--help",), b"Usage: kasumi"),
            (("--version",), b"kasumi version"),
            (("sync", "--help"), b"Usage: kasumi sync"),
            (("repack", "--help"), b"Usage: kasumi repack"),
            (("remote", "contents", "--help"), b"Usage: kasumi remote contents"),
            (("config", "--help"), b"Usage: kasumi config"),
            (("--lang", "pt-BR", "repack", "--help"), b"Uso: kasumi repack"),
            (("--lang", "pt-BR", "remote", "contents", "--help"), b"Uso:"),
        )
        for arguments, marker in help_cases:
            with self.subTest(arguments=arguments):
                result = self.invoke_raw(*arguments)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stderr, b"")
                self.assertIn(marker, result.stdout)
                self.assertNotIn(b"Duration:", result.stdout)
                self.assertNotIn("Duração:".encode(), result.stdout)

        invalid_cases = (
            ("unknown-command",),
            ("remote", "contents"),
            ("remote", "get", "demo", "source"),
            ("list", "demo"),
            ("git", "sync", "demo"),
            ("show",),
            ("show", "demo", "extra"),
            ("sync", "demo", "--unknown"),
            ("sync", "demo", "--full", "--full"),
            ("sync", "demo", "--dry-run", "--initial"),
            ("repack", "demo", "--unknown"),
            ("repack", "demo", "--full", "--full"),
        )
        for arguments in invalid_cases:
            with self.subTest(arguments=arguments):
                result = self.invoke_raw(*arguments)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertEqual(result.stdout, b"")
                self.assertIn(b"[ERROR]", result.stderr)
                self.assertNotIn(b"Duration:", result.stdout + result.stderr)
                self.assertNotIn("Duração:".encode(), result.stdout + result.stderr)
        self.assertFalse((self.root / "kasumi").exists())

    def test_eof_cancels_config_without_creating_persistent_data(self):
        without_credentials = self.environment.copy()
        without_credentials.pop("KASUMI_PASSWORD")
        without_credentials.pop("KASUMI_PASSWORD2")
        local = str(self.root / "local")
        remote = str(self.root / "remote")
        inputs = (
            (b"", self.environment),
            (b"n\n", self.environment),
            (f"n\nnew\n{local}\n".encode(), self.environment),
            (f"n\nnew\n{local}\n{remote}\n".encode(), without_credentials),
            (f"n\nnew\n{local}\n{remote}\n\n".encode(), without_credentials),
            (b"c\n", self.environment),
        )
        for input_bytes, environment in inputs:
            with self.subTest(input=input_bytes):
                output = self.invoke(
                    "config", input=input_bytes, expected=130,
                    environment=environment,
                )
                self.assertIn(b"Operation cancelled by user.", output)
                self.assertFalse((self.root / "kasumi").exists())

    def test_interrupting_wizard_process_returns_130(self):
        if os.name == "nt":
            import ctypes
            import msvcrt
            import signal
            import time

            process = subprocess.Popen(
                [str(binary), "config"], stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                cwd=self.root, env=self.environment,
                creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,
            )
            output = bytearray()
            try:
                handle = ctypes.c_void_p(
                    msvcrt.get_osfhandle(process.stdout.fileno()),
                )
                available = ctypes.c_ulong()
                kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
                peek = kernel32.PeekNamedPipe
                peek.argtypes = [
                    ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulong,
                    ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong),
                    ctypes.c_void_p,
                ]
                peek.restype = ctypes.c_int
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    if not peek(
                        handle, None, 0, None, ctypes.byref(available), None,
                    ):
                        raise ctypes.WinError(ctypes.get_last_error())
                    if available.value:
                        output += os.read(
                            process.stdout.fileno(), available.value,
                        )
                        if b"Quit" in output:
                            break
                    if process.poll() is not None:
                        self.fail("wizard exited before its menu appeared")
                    time.sleep(0.01)
                else:
                    self.fail("wizard menu was not observable")
                # CTRL_BREAK_EVENT targets the child process group on Windows.
                process.send_signal(signal.CTRL_BREAK_EVENT)
                process.wait(timeout=5)
                remaining, error = process.communicate(timeout=5)
                output += remaining
            finally:
                if process.poll() is None:
                    process.kill()
                process.communicate(timeout=5)
        else:
            import pty
            import select
            import signal
            import time

            master, slave = pty.openpty()
            process = subprocess.Popen(
                [str(binary), "config"], stdin=slave, stdout=slave,
                stderr=subprocess.PIPE, cwd=self.root, env=self.environment,
                start_new_session=True, close_fds=True,
            )
            os.close(slave)
            output = bytearray()
            try:
                deadline = time.monotonic() + 5
                prompt = b"Quit\n\n> "

                def prompt_ready():
                    return prompt in output.replace(b"\r\n", b"\n")

                while not prompt_ready() and time.monotonic() < deadline:
                    ready, _, _ = select.select(
                        [master], [], [],
                        max(0.0, deadline - time.monotonic()),
                    )
                    if not ready:
                        break
                    try:
                        chunk = os.read(master, 4096)
                    except InterruptedError:
                        continue
                    except OSError:
                        break
                    if not chunk:
                        break
                    output += chunk
                    if process.poll() is not None and not prompt_ready():
                        self.fail(
                            "wizard exited before its prompt appeared: "
                            f"{bytes(output)!r}"
                        )
                self.assertIn(
                    prompt,
                    output.replace(b"\r\n", b"\n"),
                    f"wizard prompt was not observable: {bytes(output)!r}",
                )
                os.kill(process.pid, signal.SIGINT)
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.fail(
                        "wizard did not exit after SIGINT; "
                        f"captured PTY output: {bytes(output)!r}"
                    )
                while True:
                    ready, _, _ = select.select([master], [], [], 0.2)
                    if not ready:
                        break
                    try:
                        chunk = os.read(master, 4096)
                    except OSError:
                        break
                    if not chunk:
                        break
                    output += chunk
                _, error = process.communicate(timeout=5)
            finally:
                if process.poll() is None:
                    process.kill()
                process.communicate(timeout=5)
                os.close(master)

        self.assertEqual(process.returncode, 130, bytes(output) + error)
        self.assertEqual(error, b"")
        self.assertIn(b"Operation cancelled by user.", output)
        self.assertFalse((self.root / "kasumi").exists())

    def test_unicode_profile_reaches_the_cli_unchanged(self):
        profile = "Programação-日本-😀"
        output = self.invoke("sync", profile, expected=1)
        # Profile validity remains the domain's responsibility; its spelling must survive argv.
        self.assertIn(f'Synchronizing "{profile}"'.encode(), output)

    def test_empty_wizard_quits_without_creating_profile_data(self):
        output = self.invoke("config", input=b"e\nc\nk\ns\nd\nr\nq\n")
        self.assertIn(b"No profiles registered.", output)
        self.assertIn(b"[n] New  [q] Quit", output)
        self.assertFalse((self.root / "kasumi").exists())

    def test_wizard_invalid_option_does_not_reprint_menu(self):
        local = self.root / "local"
        local.mkdir()
        remote = self.root / "remote"
        self.invoke("config", input=f"n\ndemo\n{local}\n{remote}\nfile\nq\n".encode())
        output = self.invoke("config", input=b"das\nfoo\nq\n")
        self.assertEqual(output.count(b"=== Kasumi Profiles ==="), 1)
        self.assertEqual(output.count(b"[e] Edit"), 1)
        self.assertEqual(output.count(b"[ERROR] Invalid option."), 2)

    def test_wizard_can_return_to_menu_without_changing_profiles(self):
        local = self.root / "local"
        local.mkdir()
        remote = self.root / "remote"
        self.invoke("config", input=f"n\ndemo\n{local}\n{remote}\nfile\nq\n".encode())
        config = self.root / "kasumi" / "config.toml"
        original = config.read_bytes()

        output = self.invoke(
            "config",
            input=(b"e\nmissing\n:back\nc\n:back\nk\n:back\ns\n:back\n"
                   b"d\n:back\nr\n:back\nn\n:back\n"
                   b"c\ndemo\n:back\ne\ndemo\n:back\ns\ndemo\n:back\nq\n"),
        )
        self.assertIn(b"Profile not found.", output)
        self.assertIn(b"Type :back to return to the menu.", output)
        self.assertEqual(config.read_bytes(), original)

    def test_profile_lifecycle_persists_across_processes(self):
        local = self.root / "local"
        remote = self.root / "remote"
        local.mkdir()
        sentinel = local / "keep.txt"
        sentinel.write_text("outside profile state", encoding="utf-8")
        local_snapshot = sentinel.read_bytes()
        create = f"n\ndemo\n{local}\n{remote}\n\nq\n".encode()
        created = self.invoke("config", input=create)

        data = self.root / "kasumi"
        config = data / "config.toml"
        source_dir = data / "profiles" / "demo"
        source_key = source_dir / "key.bin"
        source_db = source_dir / "db.sqlite"
        self.assertIn(b"Profile created.", created)
        self.assertFalse(remote.exists())
        self.assertFalse(source_key.exists())
        self.assertTrue(source_db.is_file())
        profiles = tomllib.loads(config.read_text(encoding="utf-8"))["profiles"]
        self.assertEqual(Path(profiles["demo"]["local_dir"]), local)
        self.assertEqual(profiles["demo"]["remote_dir"], str(remote))
        self.assertEqual(profiles["demo"]["key_storage"], "vault")
        before = self._tree_snapshot(data)
        names = self.invoke_raw("list")
        self.assertEqual(names.returncode, 0, names.stderr)
        self.assertEqual(names.stdout.splitlines(), [b"demo"])
        details = self.invoke_raw("show", "demo", "--full")
        self.assertEqual(details.returncode, 0, details.stderr)
        self.assertIn(str(local).encode(), details.stdout)
        self.assertIn(str(remote).encode(), details.stdout)
        self.assertIn(b"Key storage: vault", details.stdout)
        missing = self.invoke_raw("show", "absent")
        self.assertEqual(missing.returncode, 1)
        self.assertEqual(missing.stdout, b"")
        self.assertIn(b"[ERROR]", missing.stderr)
        self.assertEqual(self._tree_snapshot(data), before)
        self.assertFalse(remote.exists())
        listed = self.invoke("config", input=b"q\n")
        self.assertRegex(listed, rb"\bdemo\s+Initialized\b")
        self.invoke("status", "demo", "--full")

        self.invoke("sync", "demo")
        self.invoke("remote", "contents", "demo", "--audit")
        listed = self.invoke("config", input=b"q\n")
        self.assertRegex(listed, rb"\bdemo\s+Ready\b")
        remote_snapshot = self._tree_snapshot(remote)
        source_db_bytes = source_db.read_bytes()

        without_passwords = self.environment.copy()
        without_passwords.pop("KASUMI_PASSWORD")
        without_passwords.pop("KASUMI_PASSWORD2")
        cloned = self.invoke(
            "config", input=b"c\nabsent\ndemo\ncopy\nq\n",
            environment=without_passwords,
        )
        clone_dir = data / "profiles" / "copy"
        clone_key = clone_dir / "key.bin"
        clone_db = clone_dir / "db.sqlite"
        self.assertIn(b'created from "demo"', cloned)
        self.assertNotIn(b"Password:", cloned)
        self.assertFalse(clone_key.exists())
        self.assertTrue(clone_db.is_file())
        self.assertFalse(source_db.samefile(clone_db))
        self.assertRegex(cloned, rb"\bcopy\s+Initialized\b")
        profiles = tomllib.loads(config.read_text(encoding="utf-8"))["profiles"]
        self.assertEqual(profiles["copy"]["local_dir"], str(local))
        self.assertEqual(profiles["copy"]["remote_dir"], str(remote))
        self.assertEqual(profiles["copy"]["key_storage"], "vault")
        for journal in (
            "transaction.bin.enc", "transaction.log.enc", "confirmed.enc",
            "retired.enc", ".transactions",
        ):
            self.assertFalse((clone_dir / journal).exists())
        self.assertEqual(source_db.read_bytes(), source_db_bytes)
        self.assertEqual(self._tree_snapshot(remote), remote_snapshot)
        self.invoke("status", "copy", environment=without_passwords)

        new_local = self.root / "edited-local"
        new_remote = self.root / "edited-remote"
        before_edit = self._tree_snapshot(data)
        # Unchanged input, rejected changes, and EOF must preserve profile data.
        self.invoke("config", input=b"e\ndemo\n\n\n\n\nq\n")
        self.assertEqual(self._tree_snapshot(data), before_edit)
        for confirmation in ("", "n"):
            self.invoke("config", input=f"e\ndemo\n{new_local}\n{new_remote}\n\n\n{confirmation}\nq\n".encode())
            self.assertEqual(self._tree_snapshot(data), before_edit)
        self.invoke("config", input=f"e\ndemo\n{new_local}\n{new_remote}\n\n\n".encode(), expected=130)
        self.assertEqual(self._tree_snapshot(data), before_edit)
        edited = self.invoke(
            "config", input=f"e\ndemo\n{new_local}\n{new_remote}\n\n\ny\nq\n".encode(),
        )
        self.assertIn(b"Profile 'demo' edited successfully.", edited)
        profiles = tomllib.loads(config.read_text(encoding="utf-8"))["profiles"]
        self.assertEqual(Path(profiles["demo"]["local_dir"]), new_local)
        self.assertEqual(profiles["demo"]["remote_dir"], str(new_remote))
        self.assertFalse(new_local.exists())
        self.assertFalse(new_remote.exists())

        source_identity = source_db.stat()
        renamed = self.invoke("config", input=b"r\nabsent\ndemo\nrenamed\nq\n")
        renamed_dir = data / "profiles" / "renamed"
        renamed_db = renamed_dir / "db.sqlite"
        self.assertIn(b"Profile renamed", renamed)
        self.assertFalse(source_dir.exists())
        self.assertEqual(renamed_db.stat().st_ino, source_identity.st_ino)
        self.assertEqual(renamed_db.read_bytes(), source_db_bytes)
        self.assertFalse((renamed_dir / "key.bin").exists())

        before_delete = self._tree_snapshot(data)
        for confirmation in (b"", b"n"):
            self.invoke("config", input=b"d\ncopy\n" + confirmation + b"\nq\n")
            self.assertEqual(self._tree_snapshot(data), before_delete)
        deleted = self.invoke("config", input=b"d\ncopy\ny\nq\n")
        self.assertIn(b"'copy' removed", deleted)
        self.assertFalse(clone_dir.exists())
        deleted = self.invoke("config", input=b"d\nrenamed\ny\nq\n")
        self.assertIn(b"'renamed' removed", deleted)
        self.assertFalse(renamed_dir.exists())
        self.assertEqual(sentinel.read_bytes(), local_snapshot)
        self.assertEqual(self._tree_snapshot(remote), remote_snapshot)

        config.write_text("[invalid", encoding="utf-8")
        broken = self._tree_snapshot(data)
        for arguments in (("list",), ("show", "renamed")):
            result = self.invoke_raw(*arguments)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, b"")
            self.assertIn(b"[ERROR]", result.stderr)
        self.assertEqual(self._tree_snapshot(data), broken)

    def test_wizard_presents_all_local_states_without_mutating_storage(self):
        data = self.root / "kasumi"
        root = data / "profiles"
        profiles = ("initialized", "ready", "pending", "problem")
        inputs = []
        for name in profiles:
            local = self.root / f"local-{name}"
            local.mkdir()
            if name in ("ready", "pending"):
                (local / f"{name}.txt").write_text(name, encoding="utf-8")
            remote = self.root / f"remote-{name}"
            if name == "initialized":
                inputs.extend(("n", name, str(local), str(remote), ""))
            else:
                inputs.extend(
                    ("c", "initialized", name, "e", name, str(local), str(remote), "", "", "y")
                )
        self.invoke("config", input=("\n".join((*inputs, "q", ""))).encode())

        self.invoke("sync", "ready")
        self.invoke("sync", "pending")
        pending_db = root / "pending" / "db.sqlite"
        database = sqlite3.connect(pending_db)
        try:
            row = database.execute(
                "SELECT path, hash, size, mtime FROM nodes "
                "WHERE is_dir = 0 ORDER BY path LIMIT 1"
            ).fetchone()
            self.assertIsNotNone(row)
            database.execute(
                "INSERT INTO pending_materializations (path, hash, size, mtime) "
                "VALUES (?, ?, ?, ?)", row,
            )
            database.commit()
        finally:
            database.close()
        (self.root / "local-pending" / "pending.txt").unlink()
        (root / "problem" / "db.sqlite").write_bytes(b"not a SQLite database")

        persistent_before = self._tree_snapshot(data)
        remote_before = {
            name: self._tree_snapshot(self.root / f"remote-{name}")
            for name in profiles
        }
        output = self.invoke("--lang", "pt-BR", "config", input=b"q\n")
        self.assertIn("Perfis Kasumi".encode(), output)
        self.assertRegex(output, rb"\binitialized\s+Initialized\b")
        self.assertRegex(output, rb"\bready\s+Ready\b")
        self.assertRegex(output, rb"\bpending\s+Pending\b")
        self.assertRegex(output, rb"\bproblem\s+Problem\b")
        for language, label, database_word in (
            ("en", b"Reason:", b"database"),
            ("pt-BR", b"Motivo:", b"banco"),
        ):
            shown = self.invoke_raw("--lang", language, "show", "problem")
            self.assertEqual(shown.returncode, 0, shown.stderr)
            self.assertIn(label, shown.stdout)
            self.assertIn(database_word, shown.stdout)
        self.assertEqual(self._tree_snapshot(data), persistent_before)
        self.assertEqual(
            {name: self._tree_snapshot(self.root / f"remote-{name}") for name in profiles},
            remote_before,
        )

    def _tree_snapshot(self, directory):
        return {
            entry.relative_to(directory).as_posix(): (
                entry.is_dir(), entry.stat().st_size, entry.stat().st_mtime_ns,
                entry.read_bytes() if entry.is_file() else None,
            )
            for entry in sorted(directory.rglob("*"))
        } if directory.exists() else None

    def test_unicode_remote_operands_round_trip_in_real_processes(self):
        local, remote = self.root / "local", self.root / "remote"
        local.mkdir()
        filename = "--álbum-日本-😀.txt"
        contents = "Unicode payload\n".encode()
        (local / filename).write_bytes(contents)
        self.invoke("config", input=f"n\ndemo\n{local}\n{remote}\n\nq\n".encode())
        self.invoke("sync", "demo")
        output = self.invoke("remote", "stat", "demo", "--", filename)
        self.assertIn(filename.encode(), output)
        destination = self.root / "destino-日本-😀.txt"
        self.invoke("remote", "get", "demo", "--", filename, str(destination))
        self.assertEqual(destination.read_bytes(), contents)

    def test_new_profile_selects_key_storage_before_password(self):
        environment = self.environment.copy()
        password = environment.pop("KASUMI_PASSWORD")
        salt = environment.pop("KASUMI_PASSWORD2")
        data = self.root / "kasumi"

        for mode in ("file", "memory"):
            with self.subTest(mode=mode):
                local = self.root / f"{mode}-local"
                remote = self.root / f"{mode}-remote"
                local.mkdir()
                output = self.invoke(
                    "config", environment=environment,
                    input=(f"n\n{mode}\n{local}\n{remote}\ninvalid\n{mode}\n"
                           f"{password}\n{password}\n{salt}\n{salt}\nq\n").encode(),
                )
                self.assertLess(output.index(b"Key storage mode"), output.index(b"Password:"))
                self.assertIn(b"Invalid key storage mode", output)
                self.assertIn(b"Profile created.", output)
                config = tomllib.loads((data / "config.toml").read_text(encoding="utf-8"))
                self.assertEqual(config["profiles"][mode]["key_storage"], mode)
                self.assertEqual((data / "profiles" / mode / "key.bin").is_file(), mode == "file")

    def test_key_storage_modes_and_manual_key_command(self):
        local, remote = self.root / "local", self.root / "remote"
        local.mkdir()
        (local / "item.txt").write_text("payload", encoding="utf-8")
        self.invoke("config", input=f"n\ndemo\n{local}\n{remote}\n\nq\n".encode())
        self.invoke("sync", "demo")

        config = self.root / "kasumi" / "config.toml"
        key_file = self.root / "kasumi" / "profiles" / "demo" / "key.bin"

        switched_file = self.invoke("config", input=b"s\ndemo\nfile\nq\n")
        self.assertIn(b"kasumi key demo", switched_file)
        self.assertEqual(
            tomllib.loads(config.read_text(encoding="utf-8"))["profiles"]["demo"]["key_storage"],
            "file",
        )

        missing = self.invoke("status", "demo", expected=1)
        self.assertIn(b"kasumi key", missing)

        rekey = self.invoke("key", "demo")
        self.assertIn(b"Key saved for profile 'demo'", rekey)
        self.assertTrue(key_file.is_file())
        self.invoke("status", "demo")

        switched_memory = self.invoke("config", input=b"s\ndemo\nmemory\nq\n")
        self.assertIn(b"set to 'memory'", switched_memory)
        self.assertEqual(
            tomllib.loads(config.read_text(encoding="utf-8"))["profiles"]["demo"]["key_storage"],
            "memory",
        )
        self.assertFalse(key_file.exists())

        (local / "item2.txt").write_text("payload-2", encoding="utf-8")
        self.invoke("sync", "demo")
        self.assertFalse(key_file.exists())

        without_passwords = self.environment.copy()
        without_passwords.pop("KASUMI_PASSWORD")
        without_passwords.pop("KASUMI_PASSWORD2")
        eof_sync = self.invoke_raw("sync", "demo", input=b"", environment=without_passwords)
        self.assertEqual(eof_sync.returncode, 130)

    def test_manual_key_command_and_wizard_guard_against_overwrite(self):
        local, remote = self.root / "local", self.root / "remote"
        local.mkdir()
        (local / "item.txt").write_text("payload", encoding="utf-8")
        self.invoke("config", input=f"n\ndemo\n{local}\n{remote}\nfile\nq\n".encode())
        self.invoke("sync", "demo")

        # Same key is idempotent and needs no confirmation.
        same = self.invoke("key", "demo", input=b"")
        self.assertIn(b"Key saved for profile 'demo'", same)

        other_env = self.environment.copy()
        other_env.update(
            KASUMI_PASSWORD="other-password-999",
            KASUMI_PASSWORD2="other-salt-value-999",
        )

        # Different key declined via prompt keeps the stored key intact.
        declined = self.invoke("key", "demo", input=b"n\n", expected=1, environment=other_env)
        self.assertIn(b"Replace stored key", declined)
        self.assertIn(b"Key replacement cancelled", declined)
        self.invoke("status", "demo")

        # EOF on confirmation prompt exits 130 and keeps the stored key intact.
        eof = self.invoke_raw("key", "demo", input=b"", environment=other_env)
        self.assertEqual(eof.returncode, 130)
        self.invoke("status", "demo")

        # Wizard [k] Key also guards against silent overwrite.
        wizard_declined = self.invoke("config", input=b"k\ndemo\nn\nq\n", environment=other_env)
        self.assertIn(b"Replace stored key", wizard_declined)
        self.assertNotIn(b"Key saved for profile 'demo'", wizard_declined)
        self.invoke("status", "demo")

        # Confirmation cannot override authentication for a populated vault.
        confirmed = self.invoke("key", "demo", input=b"y\n", expected=1, environment=other_env)
        self.assertIn(b"cannot save profile key", confirmed)
        self.assertIn(b"Key saved for profile 'demo'", self.invoke("key", "demo", input=b""))

        # An unused destination can still accept a confirmed replacement.
        self.invoke("profile", "create", "unused", "--local", str(self.root / "unused"),
                    "--remote", str(self.root / "unused-remote"), "--key-storage", "file")
        confirmed = self.invoke("key", "unused", input=b"y\n", environment=other_env)
        self.assertIn(b"Key saved for profile 'unused'", confirmed)
        idempotent_new = self.invoke("key", "unused", input=b"", environment=other_env)
        self.assertIn(b"Key saved for profile 'unused'", idempotent_new)

    def test_repack_dry_run_and_execute_in_real_processes(self):
        import time

        local, remote = self.root / "local", self.root / "remote"
        local.mkdir()
        self.invoke("config", input=f"n\ndemo\n{local}\n{remote}\n\nq\n".encode())

        def write_settled(path: Path, payload: bytes):
            path.write_bytes(payload)
            settled = time.time() - 5.0
            os.utime(path, (settled, settled))

        write_settled(local / "one.txt", b"small file one payload")
        self.invoke("sync", "demo")
        write_settled(local / "two.txt", b"small file two payload")
        self.invoke("sync", "demo")

        dry = self.invoke("repack", "demo", "--dry-run", "--full")
        self.assertIn(b"Repack plan:", dry)
        self.assertIn(b"Repack dry-run completed", dry)
        self.assertIn(b"Inventory:", dry)

        repacked = self.invoke("repack", "demo", "--full")
        self.assertIn(b"[OK] Repack completed.", repacked)
        self.assertIn(b"Wire upload", repacked)
        self.assertIn(b"Published commit:", repacked)
        contents = self.invoke("remote", "contents", "demo")
        self.assertIn(b"Micro-Pack ID:", contents)
        self.assertIn(b"Micro-Pack hash:", contents)
        for entry in re.split(rb"\r?\n\[[0-9]+\]\r?\n", contents):
            if b"Micro-Pack ID:" in entry:
                self.assertNotIn(b"Logical size:", entry)

        noop = self.invoke("repack", "demo")
        self.assertIn(b"Nothing to repack", noop)

        self.invoke("fsck", "demo")

    def test_repack_reclaim_dirty_in_real_processes(self):
        import time

        local, remote = self.root / "local", self.root / "remote"
        local.mkdir()
        self.invoke("config", input=f"n\ndemo\n{local}\n{remote}\n\nq\n".encode())

        def write_settled(path: Path, payload: bytes):
            path.write_bytes(payload)
            settled = time.time() - 5.0
            os.utime(path, (settled, settled))

        for index in range(16):
            write_settled(local / f"f{index:02d}.bin", bytes([index + 1]) * 184320)
        self.invoke("sync", "demo")

        (local / "f00.bin").unlink()
        self.invoke("sync", "demo")

        default_repack = self.invoke("repack", "demo", "--full")
        self.assertIn(b"Nothing to repack", default_repack)
        self.assertIn(b"1 dirty pack(s) detected; use --reclaim-dirty", default_repack)
        self.assertIn(b"Inventory: 1 existing pack(s)", default_repack)
        self.assertIn(b"1 dirty detected", default_repack)

        dry = self.invoke("repack", "demo", "--reclaim-dirty", "--dry-run")
        self.assertIn(b"Repack plan: 15 blob(s)", dry)
        self.assertIn(b"-> 1 new Micro-Pack(s).", dry)
        self.assertIn(b"Sources: 0 loose blob(s), 0 underfilled pack(s), 1 dirty pack(s).", dry)
        self.assertIn(b"Repack dry-run completed", dry)

        reclaimed = self.invoke("repack", "demo", "--reclaim-dirty", "--full")
        self.assertIn(b"[OK] Repack completed.", reclaimed)
        self.assertIn(b"Repacked 15 blob(s)", reclaimed)
        self.assertIn(b"into 1 new Micro-Pack(s).", reclaimed)
        self.assertIn(b"Sources: 0 loose blob(s), 0 underfilled pack(s), 1 dirty pack(s).", reclaimed)
        self.assertIn(b"Wire upload", reclaimed)
        self.assertIn(b"Published commit:", reclaimed)
        self.assertIn(b"kasumi gc", reclaimed)

        noop = self.invoke("repack", "demo", "--reclaim-dirty")
        self.assertIn(b"Nothing to repack", noop)
        self.assertNotIn(b"--reclaim-dirty", noop)

        self.invoke("fsck", "demo")

    def test_traceability_show_remote_summary_and_config_in_real_processes(self):
        local, remote = self.root / "local", self.root / "remote"
        local.mkdir()
        self.invoke("config", input=f"n\ndemo\n{local}\n{remote}\n\nq\n".encode())
        (local / "note.txt").write_text("traceability", encoding="utf-8")

        sync_out = self.invoke("sync", "demo")
        self.assertIn(b"[OK] Synchronization completed.", sync_out)

        self.invoke("fsck", "demo")

        # Verify offline show works when remote is unreachable.
        parked = self.root / "remote-parked"
        remote.rename(parked)
        try:
            shown = self.invoke("show", "demo")
            shown_full = self.invoke("show", "demo", "--full")
        finally:
            parked.rename(remote)

        self.assertIn(b"Last complete sync:", shown)
        self.assertIn(b"--full", shown)
        self.assertNotIn(b"Recent local executions (2):", shown)
        self.assertIn(b"Accepted state:", shown_full)
        self.assertIn(b"Commit origin: sync", shown_full)
        self.assertIn(b"Last complete sync:", shown_full)
        self.assertIn(b"Last local attempt:", shown_full)
        self.assertIn(b"fsck", shown_full)
        self.assertIn(b"Recent local executions (2):", shown_full)

        summary = self.invoke("remote", "summary", "demo")
        summary_full = self.invoke("remote", "summary", "demo", "--full")
        self.assertIn(b"Recent operational activity (1):", summary)
        self.assertIn(b"fsck", summary_full)

        listed = self.invoke("config", input=b"q\n")
        self.assertIn(b"Last sync", listed)
        self.assertRegex(listed, rb"\bdemo\s+Ready\s+.*\(ok\)")

    def test_gc_dry_run_analyzes_without_mutating_or_publishing_activity(self):
        local, remote = self.root / "local", self.root / "remote"
        local.mkdir()
        self.invoke("config", input=f"n\ndemo\n{local}\n{remote}\n\nq\n".encode())
        (local / "item.txt").write_text("gc-dry-run-process", encoding="utf-8")
        self.invoke("sync", "demo")

        dry = self.invoke("gc", "demo", "--dry-run")
        self.assertIn(b"Simulating garbage collection", dry)
        self.assertIn(b"No garbage collection candidates found", dry)
        self.assertIn(b"Garbage collection dry-run completed: no objects removed.", dry)

        summary = self.invoke("remote", "summary", "demo")
        self.assertIn(b"Recent operational activity: none", summary)

    def test_quiet_suppresses_operational_stdout_while_keeping_errors(self):
        local, remote = self.root / "local", self.root / "remote"
        local.mkdir()
        self.invoke("config", input=f"n\ndemo\n{local}\n{remote}\n\nq\n".encode())
        (local / "item.txt").write_text("quiet-process", encoding="utf-8")

        quiet_sync = self.invoke_raw("sync", "demo", "--quiet")
        self.assertEqual(quiet_sync.returncode, 0, quiet_sync.stdout + quiet_sync.stderr)
        self.assertEqual(quiet_sync.stdout, b"")
        self.assertEqual(quiet_sync.stderr, b"")

        quiet_status = self.invoke_raw("status", "demo", "--quiet")
        self.assertEqual(quiet_status.returncode, 0)
        self.assertEqual(quiet_status.stdout, b"")
        self.assertEqual(quiet_status.stderr, b"")

        quiet_summary = self.invoke_raw("remote", "summary", "demo", "--quiet")
        self.assertEqual(quiet_summary.returncode, 0)
        self.assertEqual(quiet_summary.stderr, b"")
        self.assertIn(b"Remote summary", quiet_summary.stdout)
        self.assertNotIn(b"Duration:", quiet_summary.stdout)

        quiet_fail = self.invoke_raw("sync", "missing", "--quiet")
        self.assertEqual(quiet_fail.returncode, 1)
        self.assertIn(b"[ERROR]", quiet_fail.stdout)
        self.assertNotIn(b"Duration:", quiet_fail.stdout)

    def test_json_output_and_error_codes_in_real_processes(self):
        local, remote = self.root / "local", self.root / "remote"
        local.mkdir()
        self.invoke("config", input=f"n\ndemo\n{local}\n{remote}\n\nq\n".encode())
        (local / "keep.txt").write_text("json-keep", encoding="utf-8")

        def run_json(*args, expected=0):
            res = self.invoke_raw(*args)
            self.assertEqual(res.returncode, expected, res.stdout + res.stderr)
            self.assertEqual(res.stderr, b"")
            return json.loads(res.stdout.decode("utf-8"))

        listed = run_json("list", "--json")
        self.assertEqual(listed["schema_version"], 1)
        self.assertEqual(listed["command"], "list")
        self.assertTrue(listed["ok"])
        self.assertEqual(listed["data"]["profiles"], ["demo"])

        status_doc = run_json("status", "demo", "--json", "--quiet")
        self.assertEqual(status_doc["command"], "status")
        self.assertEqual(status_doc["data"]["action_counts"]["upload"], 1)

        sync_dry = run_json("sync", "demo", "--dry-run", "--json")
        self.assertEqual(sync_dry["command"], "sync")
        self.assertTrue(sync_dry["data"]["dry_run"])

        sync_doc = run_json("--lang", "pt-BR", "sync", "demo", "--json")
        self.assertEqual(sync_doc["command"], "sync")
        self.assertEqual(sync_doc["data"]["uploaded"], 1)
        self.assertTrue(sync_doc["data"]["published"])
        self.assertIn("duration_ms", sync_doc)

        fsck_doc = run_json("fsck", "demo", "--json")
        self.assertEqual(fsck_doc["command"], "fsck")
        self.assertGreaterEqual(fsck_doc["data"]["checked_objects"], 1)

        gc_dry = run_json("gc", "demo", "--dry-run", "--json")
        self.assertEqual(gc_dry["command"], "gc")
        self.assertTrue(gc_dry["data"]["dry_run"])
        self.assertEqual(gc_dry["data"]["removed_objects"], 0)

        repack_dry = run_json("repack", "demo", "--dry-run", "--json")
        self.assertEqual(repack_dry["command"], "repack")

        show_doc = run_json("show", "demo", "--full", "--json")
        self.assertEqual(show_doc["command"], "show")
        self.assertEqual(show_doc["data"]["state"], "ready")
        self.assertEqual(len(show_doc["data"]["accepted_commit"]["commit_id"]), 64)

        summary_doc = run_json("remote", "summary", "demo", "--full", "--json")
        self.assertEqual(summary_doc["command"], "remote summary")
        self.assertTrue(summary_doc["data"]["history_present"])

        missing_doc = run_json("--lang", "pt-BR", "show", "missing", "--json", expected=1)
        self.assertFalse(missing_doc["ok"])
        self.assertEqual(missing_doc["error"]["code"], "profile_not_found")

        bad_doc = run_json("remote", "heads", "demo", "--json", expected=1)
        self.assertEqual(bad_doc["error"]["code"], "invalid_arguments")

        # Exercise partial sync (exit 2) + resolve-missing JSON guard via a second client.
        local2 = self.root / "local2"
        local2.mkdir()
        (local / "lost.txt").write_text("json-lost-payload", encoding="utf-8")
        self.invoke("sync", "demo")

        contents_out = self.invoke("remote", "contents", "demo").decode("utf-8")
        lost_cid = None
        for block in contents_out.split("Content ID:")[1:]:
            if "lost.txt" in block:
                lost_cid = block.strip().splitlines()[0].strip()
                break
        self.assertIsNotNone(lost_cid, contents_out)
        (remote / lost_cid).unlink()

        self.invoke("config", input=f"n\nclient2\n{local2}\n{remote}\n\nq\n".encode())
        partial_doc = run_json("sync", "client2", "--json", expected=2)
        self.assertFalse(partial_doc["ok"])
        self.assertEqual(partial_doc["exit_code"], 2)
        self.assertEqual(partial_doc["error"]["code"], "partial_pending")
        self.assertTrue(partial_doc["data"]["partial"])
        self.assertEqual(partial_doc["data"]["pending_paths"], ["lost.txt"])

        rm_dry = run_json("resolve-missing", "client2", "--dry-run", "--json")
        self.assertTrue(rm_dry["data"]["dry_run"])
        self.assertEqual(rm_dry["data"]["resolved_paths"], ["lost.txt"])

        rm_guard = run_json("resolve-missing", "client2", "--json", expected=1)
        self.assertEqual(rm_guard["error"]["code"], "confirmation_required")
        self.assertEqual(rm_guard["data"]["resolved_paths"], ["lost.txt"])

        rm_confirm = run_json("resolve-missing", "client2", "--confirm", "--json")
        self.assertTrue(rm_confirm["ok"])
        self.assertEqual(rm_confirm["data"]["resolved_count"], 1)
        self.assertTrue(rm_confirm["data"]["published"])

        # Exercise sync --repair on a missing remote object still present locally.
        (local / "repair_me.bin").write_bytes(b"R" * (300 * 1024))
        self.invoke("sync", "demo")
        contents_after = self.invoke("remote", "contents", "demo").decode("utf-8")
        repair_cid = None
        for block in contents_after.split("Content ID:")[1:]:
            if "repair_me.bin" in block:
                repair_cid = block.strip().splitlines()[0].strip()
                break
        self.assertIsNotNone(repair_cid, contents_after)
        self.assertTrue((remote / repair_cid).exists())
        (remote / repair_cid).unlink()

        repair_doc = run_json("sync", "demo", "--repair", "--json")
        self.assertTrue(repair_doc["ok"])
        self.assertTrue(repair_doc["timestamp"].endswith("Z"))
        self.assertEqual(repair_doc["data"]["repaired"], 1)
        self.assertIn("1 repaired", repair_doc["data"]["summary"])
        self.assertFalse(repair_doc["data"]["published"])
        self.assertTrue((remote / repair_cid).exists())
        self.invoke("fsck", "demo")

        diag_doc = run_json("diagnostics", "--json")
        self.assertTrue(diag_doc["ok"])
        self.assertEqual(diag_doc["command"], "diagnostics")
        self.assertTrue(diag_doc["timestamp"].endswith("Z"))
        self.assertIn("overall=ok", diag_doc["data"]["summary"])
        self.assertTrue(diag_doc["data"]["config_exists"])
        self.assertTrue(diag_doc["data"]["overall_ok"])
        self.assertGreaterEqual(len(diag_doc["data"]["profiles"]), 1)
        self.assertIn("rclone", diag_doc["data"])

        diag_single = run_json("diagnostics", "demo", "--json")
        self.assertEqual(diag_single["profile"], "demo")
        self.assertEqual(len(diag_single["data"]["profiles"]), 1)
        self.assertEqual(diag_single["data"]["profiles"][0]["name"], "demo")
        self.assertTrue(diag_single["data"]["profiles"][0]["healthy"])

        diag_missing = run_json("diagnostics", "absent", "--json", expected=1)
        self.assertEqual(diag_missing["error"]["code"], "profile_not_found")

        # Verify --log-file in both NDJSON (--json) and clean UTF-8 text modes.
        ndjson_log = self.root / "logs" / "process.ndjson"
        run_json("diagnostics", "--json", "--log-file", str(ndjson_log))
        run_json("list", "--json", "--log-file", str(ndjson_log))
        ndjson_lines = [
            json.loads(line)
            for line in ndjson_log.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertEqual(len(ndjson_lines), 2)
        self.assertEqual(ndjson_lines[0]["command"], "diagnostics")
        self.assertTrue(ndjson_lines[0]["timestamp"].endswith("Z"))
        self.assertIn("overall=ok", ndjson_lines[0]["data"]["summary"])
        self.assertEqual(ndjson_lines[1]["command"], "list")
        self.assertTrue(ndjson_lines[1]["timestamp"].endswith("Z"))

        text_log = self.root / "logs" / "process.log"
        self.invoke("diagnostics", "demo", "--log-file", str(text_log))
        self.invoke("sync", "demo", "--log-file", str(text_log))
        self.invoke("list", "--log-file", str(text_log))
        text_contents = text_log.read_text(encoding="utf-8")
        self.assertNotIn("\x1b", text_contents)
        self.assertIn("] [OK] diagnostics demo | ", text_contents)
        self.assertIn("] [OK] sync demo | Everything in sync (", text_contents)
        self.assertIn("] [OK] list | completed", text_contents)

    def test_gc_safe_automation_min_age_and_busy_log(self):
        local, remote = self.root / "local", self.root / "remote"
        local.mkdir()
        self.invoke("config", input=f"n\ndemo\n{local}\n{remote}\n\nq\n".encode())
        (local / "live.txt").write_text("live-gc-safe", encoding="utf-8")
        self.invoke("sync", "demo")

        # Capture <history>/<gc>/<v1>/<writers> right after sync, before gc
        # creates the sibling <probes> directory (also 4 path segments deep).
        writer_dirs = [
            Path(root_dir)
            for root_dir, _dirs, _files in os.walk(remote)
            if len(Path(root_dir).relative_to(remote).parts) == 4
        ]
        self.assertEqual(len(writer_dirs), 1)
        writer_dir = writer_dirs[0]

        orphan_id = "a" * 64
        orphan_payload = b"orphan-grace-payload-bytes"
        (remote / orphan_id).write_bytes(orphan_payload)

        # Default 6h grace period defers freshly created orphan object.
        dry_proc = self.invoke_raw("gc", "demo", "--dry-run", "--json")
        self.assertEqual(dry_proc.returncode, 0, dry_proc.stdout + dry_proc.stderr)
        dry_doc = json.loads(dry_proc.stdout.decode("utf-8"))
        self.assertTrue(dry_doc["ok"])
        self.assertEqual(dry_doc["data"]["candidate_objects"], 0)
        self.assertEqual(dry_doc["data"]["deferred_recent_objects"], 1)
        self.assertEqual(dry_doc["data"]["min_age_hours"], 6)
        self.assertTrue((remote / orphan_id).exists())

        # Explicit --min-age 0 reclaims it cleanly and fsck stays green.
        gc_proc = self.invoke_raw("gc", "demo", "--min-age", "0", "--json")
        self.assertEqual(gc_proc.returncode, 0, gc_proc.stdout + gc_proc.stderr)
        gc_doc = json.loads(gc_proc.stdout.decode("utf-8"))
        self.assertTrue(gc_doc["ok"])
        self.assertEqual(gc_doc["data"]["candidate_objects"], 1)
        self.assertEqual(gc_doc["data"]["removed_objects"], 1)
        self.assertEqual(gc_doc["data"]["candidate_bytes"], len(orphan_payload))
        self.assertEqual(gc_doc["data"]["removed_bytes"], len(orphan_payload))
        self.assertEqual(gc_doc["data"]["min_age_hours"], 0)
        self.assertFalse((remote / orphan_id).exists())
        self.invoke("fsck", "demo")

        # Simulate active writer marker under <history>/<gc>/<v1>/<writers>/<token>
        # and verify [BUSY] text log + remote_busy code without mutating barrier.
        marker = writer_dir / ("0" * 32)
        marker.write_bytes(b"kasumi-gc-v1:writer:" + b"0" * 32)
        try:
            busy_log = self.root / "logs" / "busy.log"
            busy_res = self.invoke_raw(
                "gc", "demo", "--log-file", str(busy_log)
            )
            self.assertEqual(busy_res.returncode, 1)
            log_text = busy_log.read_text(encoding="utf-8")
            self.assertIn("] [BUSY] gc demo | [remote_busy]", log_text)
        finally:
            marker.unlink()

    def test_multi_barrier_diagnostics_and_targeted_removal_cli(self):
        local, remote = self.root / "local", self.root / "remote"
        local.mkdir()
        self.invoke("config", input=f"n\ndemo\n{local}\n{remote}\n\nq\n".encode())
        (local / "live.txt").write_text("multi-barrier-cli", encoding="utf-8")
        self.invoke("sync", "demo")

        writer_dirs = [
            Path(root_dir)
            for root_dir, _dirs, _files in os.walk(remote)
            if len(Path(root_dir).relative_to(remote).parts) == 4
        ]
        self.assertEqual(len(writer_dirs), 1)
        writer_dir = writer_dirs[0]
        # Run an empty live gc so the barriers directory is created under <gc>/<v1>
        self.invoke("gc", "demo")
        four_part_dirs = [
            Path(root_dir)
            for root_dir, _dirs, _files in os.walk(remote)
            if len(Path(root_dir).relative_to(remote).parts) == 4
        ]
        barrier_dirs = [d for d in four_part_dirs if d != writer_dir]
        self.assertEqual(len(barrier_dirs), 1)
        barriers_dir = barrier_dirs[0]
        t1 = "1" * 32
        t2 = "2" * 32
        (barriers_dir / t1).write_bytes(
            f"kasumi-gc-v1:barrier:{t1}\nstarted_at=1700000100\npid=1111\nmachine=node-one".encode(
                "utf-8"
            )
        )
        (barriers_dir / t2).write_bytes(
            f"kasumi-gc-v1:barrier:{t2}\nstarted_at=1700000200\npid=2222\nmachine=node-two".encode(
                "utf-8"
            )
        )

        writers_proc = self.invoke_raw("remote", "writers", "demo", "--json")
        self.assertEqual(
            writers_proc.returncode, 0, writers_proc.stdout + writers_proc.stderr
        )
        writers_json = json.loads(writers_proc.stdout.decode("utf-8"))
        self.assertTrue(writers_json["ok"])
        self.assertTrue(writers_json["data"]["barrier_present"])
        self.assertEqual(len(writers_json["data"]["barriers"]), 2)
        self.assertEqual(
            {b["machine_name"] for b in writers_json["data"]["barriers"]},
            {"node-one", "node-two"},
        )

        # Ambiguous remove-barrier rejects without deleting either barrier.
        ambig = self.invoke_raw(
            "gc", "remove-barrier", "demo", "--confirm-abandoned", "--json"
        )
        self.assertNotEqual(ambig.returncode, 0)
        self.assertTrue((barriers_dir / t1).exists())
        self.assertTrue((barriers_dir / t2).exists())

        # Targeted remove-barrier by token removes only t1.
        rm1_proc = self.invoke_raw(
            "gc", "remove-barrier", "demo", t1, "--confirm-abandoned", "--json"
        )
        self.assertEqual(
            rm1_proc.returncode, 0, rm1_proc.stdout + rm1_proc.stderr
        )
        rm1 = json.loads(rm1_proc.stdout.decode("utf-8"))
        self.assertTrue(rm1["ok"])
        self.assertEqual(rm1["data"]["outcome"], "removed")
        self.assertEqual(rm1["data"]["remaining_barriers_count"], 1)
        self.assertFalse((barriers_dir / t1).exists())
        self.assertTrue((barriers_dir / t2).exists())

        # Single remaining barrier is auto-removed without specifying its ID.
        rm2_proc = self.invoke_raw(
            "gc", "remove-barrier", "demo", "--confirm-abandoned", "--json"
        )
        self.assertEqual(
            rm2_proc.returncode, 0, rm2_proc.stdout + rm2_proc.stderr
        )
        rm2 = json.loads(rm2_proc.stdout.decode("utf-8"))
        self.assertTrue(rm2["ok"])
        self.assertEqual(rm2["data"]["outcome"], "removed")
        self.assertEqual(rm2["data"]["remaining_barriers_count"], 0)
        self.assertFalse((barriers_dir / t2).exists())

    def test_profile_cli_conflicts_completions_and_historical_restore(self):
        local, remote = self.root / "local", self.root / "remote"
        local.mkdir()
        remote.mkdir()

        # profile create in --json without env credentials fails cleanly with credentials_required.
        no_cred_env = dict(self.environment)
        no_cred_env.pop("KASUMI_PASSWORD", None)
        no_cred_env.pop("KASUMI_PASSWORD2", None)
        no_cred_env.pop("KASUMI_MASTER_KEY", None)
        no_cred = self.invoke_raw(
            "profile",
            "create",
            "work",
            "--local",
            str(local),
            "--remote",
            str(remote),
            "--key-storage",
            "file",
            "--json",
            environment=no_cred_env,
        )
        self.assertEqual(no_cred.returncode, 1)
        no_cred_json = json.loads(no_cred.stdout.decode("utf-8"))
        self.assertEqual(no_cred_json["error"]["code"], "credentials_required")

        create_proc = self.invoke_raw(
            "profile",
            "create",
            "work",
            "--local",
            str(local),
            "--remote",
            str(remote),
            "--key-storage",
            "file",
            "--min-depth",
            "7",
            "--min-age",
            "12",
            "--json",
        )
        self.assertEqual(
            create_proc.returncode, 0, create_proc.stdout + create_proc.stderr
        )
        created = json.loads(create_proc.stdout.decode("utf-8"))
        self.assertTrue(created["ok"])
        self.assertEqual(created["command"], "profile create")
        self.assertEqual(created["data"]["profile"]["min_history_depth"], 7)

        (local / "note.txt").write_text("version-one", encoding="utf-8")
        self.invoke("sync", "work")
        heads_v1 = self.invoke("remote", "heads", "work").decode("utf-8")
        commit_v1 = next(
            line.split()[-1].strip()
            for line in heads_v1.splitlines()
            if "Commit:" in line
        )
        self.assertEqual(len(commit_v1), 64)

        (local / "note.txt").write_text("version-two", encoding="utf-8")
        self.invoke("sync", "work")

        restored = self.root / "restored-note.txt"
        stat_v1 = self.invoke(
            "remote", "stat", "work", "note.txt", "--commit", commit_v1
        ).decode("utf-8")
        self.assertIn(commit_v1, stat_v1)
        log_v1 = json.loads(
            self.invoke_raw("remote", "log", "work", "note.txt", "--json").stdout.decode("utf-8")
        )
        self.assertTrue(log_v1["ok"])
        self.assertEqual(log_v1["data"]["entry_count"], 2)
        self.invoke(
            "remote",
            "get",
            "work",
            "note.txt",
            str(restored),
            "--commit",
            commit_v1,
        )
        self.assertEqual(restored.read_text(encoding="utf-8"), "version-one")

        restore_dir = self.root / "restore-v1-tree"
        restore_dry = json.loads(
            self.invoke_raw(
                "remote",
                "restore",
                "work",
                str(restore_dir),
                "--commit",
                commit_v1,
                "--dry-run",
                "--json",
            ).stdout.decode("utf-8")
        )
        self.assertTrue(restore_dry["data"]["dry_run"])
        self.assertFalse(restore_dir.exists())
        restore_real = json.loads(
            self.invoke_raw(
                "remote",
                "restore",
                "work",
                str(restore_dir),
                "--commit",
                commit_v1,
                "--json",
            ).stdout.decode("utf-8")
        )
        self.assertEqual(restore_real["data"]["file_count"], 1)
        self.assertEqual(
            (restore_dir / "note.txt").read_text(encoding="utf-8"), "version-one"
        )

        # Conflicts detection and resolution via CLI --json
        clean_conflicts = json.loads(
            self.invoke_raw("conflicts", "work", "--json").stdout.decode("utf-8")
        )
        self.assertEqual(clean_conflicts["data"]["total_artifacts"], 0)
        (local / "note.txt.kasumiconflict_local").write_text(
            "resolved-from-local-conflict", encoding="utf-8"
        )
        found_conflicts = json.loads(
            self.invoke_raw("conflicts", "work", "--json").stdout.decode("utf-8")
        )
        self.assertEqual(found_conflicts["data"]["total_artifacts"], 1)
        self.assertEqual(
            found_conflicts["data"]["groups"][0]["canonical_path"], "note.txt"
        )
        status = self.invoke("status", "work")
        self.assertIn(b"kasumi conflicts <profile>", status)
        published_sync = self.invoke_raw("sync", "work", "--json")
        self.assertEqual(published_sync.returncode, 0, published_sync.stdout + published_sync.stderr)
        self.assertTrue(json.loads(published_sync.stdout)["data"]["published"])
        tree = self.invoke_raw("remote", "tree", "work")
        self.assertEqual(tree.returncode, 0, tree.stdout + tree.stderr)
        self.assertIn(b"note.txt.kasumiconflict_local", tree.stdout)
        resolved_json = json.loads(
            self.invoke_raw(
                "conflicts", "resolve", "work", "note.txt", "--keep", "local", "--json"
            ).stdout.decode("utf-8")
        )
        self.assertTrue(resolved_json["ok"])
        self.assertEqual(resolved_json["data"]["removed_count"], 1)
        self.assertEqual(
            (local / "note.txt").read_text(encoding="utf-8"),
            "resolved-from-local-conflict",
        )
        self.assertFalse((local / "note.txt.kasumiconflict_local").exists())
        self.invoke("sync", "work")

        # Edit, clone, storage, rename, and delete non-interactively
        self.assertEqual(
            self.invoke_raw(
                "profile", "edit", "work", "--min-age", "24", "--json"
            ).returncode,
            0,
        )
        self.assertEqual(
            self.invoke_raw("profile", "clone", "work", "work2", "--json").returncode,
            0,
        )
        storage_res = json.loads(
            self.invoke_raw(
                "profile", "storage", "work2", "memory", "--json"
            ).stdout.decode("utf-8")
        )
        self.assertEqual(storage_res["data"]["profile"]["key_storage"], "memory")
        self.assertEqual(
            self.invoke_raw(
                "profile", "rename", "work2", "work3", "--json"
            ).returncode,
            0,
        )
        self.assertEqual(
            self.invoke_raw(
                "profile", "delete", "work3", "--confirm", "--json"
            ).returncode,
            0,
        )

        # Shell completions emit scripts directly without Duration lines
        for shell in ("bash", "zsh", "fish", "powershell"):
            comp = self.invoke_raw("completion", shell)
            self.assertEqual(comp.returncode, 0, comp.stderr)
            text = comp.stdout.decode("utf-8")
            self.assertIn("kasumi", text)
            self.assertIn("ignore", text)
            self.assertNotIn("Duration:", text)

    def test_verify_test_key_ignore_and_empty_local_guard(self):
        local = self.root / "verify-local"
        remote = self.root / "verify-remote"
        local.mkdir()

        # profile create --verify verifies the candidate before creating any profile state
        blocked_remote = self.root / "not-a-directory"
        blocked_remote.write_text("file", encoding="utf-8")
        verify_fail = self.invoke_raw(
            "profile", "create", "bad",
            "--local", str(local),
            "--remote", str(blocked_remote),
            "--key-storage", "file",
            "--verify", "--json",
        )
        self.assertEqual(verify_fail.returncode, 1)
        self.assertFalse((self.root / "kasumi" / "config.toml").exists())
        self.assertFalse((self.root / "kasumi" / "profiles" / "bad").exists())
        self.assertEqual(self.invoke_raw("list").stdout.decode("utf-8").strip(), "")

        # profile create --verify with --bwlimit / --concurrency succeeds
        verify_ok = self.invoke_raw(
            "profile", "create", "v26",
            "--local", str(local),
            "--remote", str(remote),
            "--key-storage", "file",
            "--bwlimit", "10M:5M",
            "--concurrency", "4",
            "--verify", "--json",
        )
        self.assertEqual(verify_ok.returncode, 0, verify_ok.stdout + verify_ok.stderr)
        created_doc = json.loads(verify_ok.stdout.decode("utf-8"))
        self.assertEqual(created_doc["data"]["profile"]["bandwidth_limit"], "10M:5M")
        self.assertEqual(created_doc["data"]["profile"]["transfer_concurrency"], 4)

        # profile test reports empty_ready_for_init before sync
        tested_empty = json.loads(
            self.invoke_raw("profile", "test", "v26", "--json").stdout.decode("utf-8")
        )
        self.assertTrue(tested_empty["ok"])
        self.assertEqual(tested_empty["data"]["vault_state"], "empty_ready_for_init")

        # key without --replace rejects different key in --json mode, succeeds with --replace
        alt_env = self.environment.copy()
        alt_env["KASUMI_MASTER_KEY"] = "b" * 64
        key_blocked = self.invoke_raw("key", "v26", "--json", environment=alt_env)
        self.assertEqual(key_blocked.returncode, 1)
        self.assertEqual(
            json.loads(key_blocked.stdout.decode("utf-8"))["error"]["code"],
            "already_exists",
        )
        key_ok = self.invoke_raw("key", "v26", "--replace", "--json", environment=alt_env)
        self.assertEqual(key_ok.returncode, 0, key_ok.stdout + key_ok.stderr)
        self.assertTrue(json.loads(key_ok.stdout.decode("utf-8"))["data"]["replaced"])
        # Restore original key before sync
        self.assertEqual(
            self.invoke_raw("key", "v26", "--replace", "--json").returncode, 0
        )

        # ignore init & ignore check
        init_res = json.loads(
            self.invoke_raw("ignore", "init", "v26", "--preset", "dev", "--json").stdout.decode("utf-8")
        )
        self.assertTrue(init_res["data"]["created"])
        chk_res = json.loads(
            self.invoke_raw(
                "ignore", "check", "v26", "build/app.exe", "docs/readme.txt", "--json"
            ).stdout.decode("utf-8")
        )
        self.assertEqual(chk_res["data"]["items"][0]["disposition"], "ignored_protected")
        self.assertEqual(chk_res["data"]["items"][1]["disposition"], "managed")

        # Seed 6 files and sync, then remove local_dir -> blocked with empty_local_blocked
        for i in range(6):
            (local / f"file{i}.txt").write_text(f"data-{i}", encoding="utf-8")
        self.invoke("sync", "v26")
        tested_auth = json.loads(
            self.invoke_raw("profile", "test", "v26", "--json").stdout.decode("utf-8")
        )
        self.assertEqual(tested_auth["data"]["vault_state"], "authenticated_vault")
        self.assertGreaterEqual(tested_auth["data"]["head_count"], 1)

        self.invoke("profile", "clone", "v26", "key-clone")
        for name in ("v26", "key-clone"):
            key_path = self.root / "kasumi" / "profiles" / name / "key.bin"
            saved_key = key_path.read_bytes()
            refused = self.invoke_raw("key", name, "--replace", "--json", environment=alt_env)
            self.assertEqual(refused.returncode, 1, refused.stdout + refused.stderr)
            self.assertIn("cannot save profile key", json.loads(refused.stdout)["error"]["message"])
            self.assertEqual(key_path.read_bytes(), saved_key)
            # Re-entering the right key repairs a missing local key on the
            # same vault. An incorrect candidate may not recreate it.
            key_path.unlink()
            refused = self.invoke_raw("key", name, "--json", environment=alt_env)
            self.assertEqual(refused.returncode, 1, refused.stdout + refused.stderr)
            self.assertFalse(key_path.exists())
            self.assertEqual(self.invoke_raw("key", name, "--json").returncode, 0)
            self.assertEqual(key_path.read_bytes(), saved_key)

        shutil.rmtree(local)
        sync_blocked = self.invoke_raw("sync", "v26", "--json")
        self.assertEqual(sync_blocked.returncode, 1)
        self.assertEqual(
            json.loads(sync_blocked.stdout.decode("utf-8"))["error"]["code"],
            "empty_local_blocked",
        )
        self.assertFalse(local.exists())

        # --allow-empty-local allows intentional empty sync
        sync_override = self.invoke_raw("sync", "v26", "--allow-empty-local", "--json")
        self.assertEqual(sync_override.returncode, 0, sync_override.stdout + sync_override.stderr)
        self.assertTrue(local.exists())

    @unittest.skipUnless(shutil.which("rclone"), "rclone is required")
    def test_sync_daemon_uses_the_same_relative_rclone_destination(self):
        base = self.root / "rclone-base"
        other = self.root / "other-working-directory"
        local = self.root / "sync-vault"
        base.mkdir()
        other.mkdir()
        local.mkdir(parents=True)
        rclone_config = self.root / "rclone.conf"
        rclone_config.write_text("[fixture]\ntype = local\n", encoding="utf-8")
        remote_root = f"{self.root.name}-relative-destination"
        env = {**self.environment, "KASUMI_MASTER_KEY": "7" * 64}

        def cli(cwd, *args):
            result = subprocess.run([str(binary), *args, "--json"], cwd=cwd,
                                    env=env, capture_output=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            return json.loads(result.stdout)["data"]

        def write_note(name, content):
            (local / name).write_text(content, encoding="utf-8")

        write_note("note-1.txt", "initial vault file")
        cli(base, "profile", "create", "work", "--local", str(local),
            "--remote", "fixture:" + remote_root, "--rclone-config", str(rclone_config),
            "--key-storage", "file", "--paused", "on", "--watch", "off",
            "--sync-interval", "0")
        self.assertTrue(cli(other, "sync", "work")["published"])
        self.assertTrue((base / remote_root).is_dir())
        self.assertFalse((other / remote_root).exists())

        app = self.root / "kasumi"
        (app / "web.json").write_text('{"port":0}', encoding="utf-8")

        def sync_via_api(launch_directory):
            cli(launch_directory, "daemon", "run", "--background")
            try:
                daemon = cli(launch_directory, "daemon", "status")
                control = json.loads((app / "daemon.control.json").read_text(encoding="utf-8"))
                url = f"http://127.0.0.1:{daemon['ipc_port']}"
                headers = {"X-Kasumi-Daemon-Token": control["auth_token"],
                           "Content-Type": "application/json"}

                def request(path, data=None):
                    with urlopen(Request(url + path, data=data, headers=headers), timeout=15) as response:
                        return json.load(response)

                job = request("/v1/maintenance/work/sync", b"{}")
                deadline = time.monotonic() + 45
                while time.monotonic() < deadline:
                    state = request(f"/v1/jobs/{job['id']}")
                    if state["state"] != "running":
                        self.assertEqual(state["state"], "completed", state["result"])
                        self.assertTrue(state["result"]["published"], state["result"])
                        return
                    time.sleep(0.1)
                self.fail("daemon sync did not finish")
            finally:
                cli(launch_directory, "daemon", "stop")

        write_note("note-2.txt", "publish through the daemon from another directory")
        sync_via_api(other)
        self.assertFalse(cli(other, "sync", "work")["published"])

        config_path = app / "config.toml"
        config = config_path.read_text(encoding="utf-8")
        self.assertIn("rclone_working_dir", config)
        minimal = [line for line in config.splitlines()
                   if not line.strip().startswith("rclone_working_dir")]
        config_path.write_text("\n".join(minimal) + "\n", encoding="utf-8")
        write_note("note-3.txt", "publish through a daemon without rclone_working_dir")
        sync_via_api(base)
        self.assertFalse(cli(base, "sync", "work")["published"])

    def test_daemon_lifecycle_and_profile_automation_workflow(self):
        env = self.environment.copy()
        autostart_dir = self.root / "autostart-entries"
        env["KASUMI_AUTOSTART_DIR"] = str(autostart_dir)
        env["KASUMI_MASTER_KEY"] = "c" * 64

        local_a = self.root / "daemon_local_a"
        local_b = self.root / "daemon_local_b"
        remote_shared = self.root / "daemon_remote_shared"
        local_mem = self.root / "daemon_local_mem"
        remote_mem = self.root / "daemon_remote_mem"
        for d in (local_a, local_b, remote_shared, local_mem, remote_mem):
            d.mkdir(parents=True, exist_ok=True)

        # Profile automation flags + show --json + clear flags
        create_a = self.invoke_raw(
            "profile", "create", "auto_a",
            "--local", str(local_a),
            "--remote", str(remote_shared),
            "--key-storage", "file",
            "--watch", "on",
            "--sync-interval", "120",
            "--paused", "on",
            "--json",
            environment=env,
        )
        self.assertEqual(create_a.returncode, 0, create_a.stdout + create_a.stderr)

        show_a = json.loads(
            self.invoke_raw("show", "auto_a", "--json", environment=env).stdout.decode("utf-8")
        )
        self.assertTrue(show_a["data"]["watch_enabled"])
        self.assertEqual(show_a["data"]["sync_interval_seconds"], 120)
        self.assertTrue(show_a["data"]["paused"])

        edit_a = self.invoke_raw(
            "profile", "edit", "auto_a",
            "--paused", "off",
            "--clear-sync-interval",
            "--json",
            environment=env,
        )
        self.assertEqual(edit_a.returncode, 0, edit_a.stdout + edit_a.stderr)
        show_a_after = json.loads(
            self.invoke_raw("show", "auto_a", "--json", environment=env).stdout.decode("utf-8")
        )
        self.assertFalse(show_a_after["data"]["paused"])
        self.assertIsNone(show_a_after["data"]["sync_interval_seconds"])

        # Seed local_a & run initial sync before starting daemon
        (local_a / "seed.txt").write_text("seed-v1", encoding="utf-8")
        self.invoke("sync", "auto_a", environment=env)

        # Memory-mode profile for unlock/lock IPC test
        self.assertEqual(
            self.invoke_raw(
                "profile", "create", "mem_prof",
                "--local", str(local_mem),
                "--remote", str(remote_mem),
                "--key-storage", "memory",
                "--sync-interval", "0",
                "--json",
                environment=env,
            ).returncode,
            0,
        )
        self.invoke("sync", "mem_prof", environment=env)

        # Test autostart install / status / uninstall under KASUMI_AUTOSTART_DIR
        as_install = json.loads(
            self.invoke_raw("daemon", "autostart", "install", "--json", environment=env).stdout.decode("utf-8")
        )
        self.assertTrue(as_install["data"]["installed"])
        as_status = json.loads(
            self.invoke_raw("daemon", "autostart", "status", "--json", environment=env).stdout.decode("utf-8")
        )
        self.assertTrue(as_status["data"]["installed"])
        as_uninstall = json.loads(
            self.invoke_raw("daemon", "autostart", "uninstall", "--json", environment=env).stdout.decode("utf-8")
        )
        self.assertFalse(as_uninstall["data"]["installed"])

        app_dir = self.root / "kasumi"
        (app_dir / "web.json").write_text('{"port":0}', encoding="utf-8")

        # Launch background daemon and verify stop in finally
        bg_started = self.invoke_raw("daemon", "run", "--background", "--json", environment=env)
        self.assertEqual(bg_started.returncode, 0, bg_started.stdout + bg_started.stderr)
        try:
            bg_doc = json.loads(bg_started.stdout.decode("utf-8"))
            self.assertTrue(bg_doc["data"]["running"])
            self.assertGreater(bg_doc["data"]["ipc_port"], 0)

            # Wait for auto_a watcher active and mem_prof locked
            deadline = time.monotonic() + 15.0
            ready = False
            while time.monotonic() < deadline:
                st = json.loads(
                    self.invoke_raw("daemon", "status", "--json", environment=env).stdout.decode("utf-8")
                )
                by_name = {p["name"]: p for p in st["data"]["profiles"]}
                if (
                    "auto_a" in by_name
                    and by_name["auto_a"]["watcher_active"]
                    and "mem_prof" in by_name
                    and by_name["mem_prof"]["state"] == "locked"
                ):
                    ready = True
                    break
                time.sleep(0.25)
            self.assertTrue(ready)

            # Write a new file and wait for watcher debounce to auto-sync it
            before_runs = json.loads(
                self.invoke_raw("daemon", "status", "auto_a", "--json", environment=env).stdout.decode("utf-8")
            )["data"]["profiles"][0]["sync_runs"]
            (local_a / "watched_note.txt").write_text("from-daemon-watcher", encoding="utf-8")
            synced = False
            deadline = time.monotonic() + 20.0
            while time.monotonic() < deadline:
                st_a = json.loads(
                    self.invoke_raw("daemon", "status", "auto_a", "--json", environment=env).stdout.decode("utf-8")
                )
                if st_a["data"]["profiles"][0]["sync_runs"] > before_runs:
                    synced = True
                    break
                time.sleep(0.3)
            self.assertTrue(synced)

            # Verify remote received watched_note.txt by syncing peer auto_b
            self.assertEqual(
                self.invoke_raw(
                    "profile", "create", "auto_b",
                    "--local", str(local_b),
                    "--remote", str(remote_shared),
                    "--key-storage", "file",
                    "--json",
                    environment=env,
                ).returncode,
                0,
            )
            self.invoke("sync", "auto_b", environment=env)
            self.assertEqual(
                (local_b / "watched_note.txt").read_text(encoding="utf-8"),
                "from-daemon-watcher",
            )

            # Pause / resume auto_a
            self.assertEqual(
                self.invoke_raw("daemon", "pause", "auto_a", "--json", environment=env).returncode,
                0,
            )
            paused_doc = json.loads(
                self.invoke_raw("daemon", "status", "auto_a", "--json", environment=env).stdout.decode("utf-8")
            )
            self.assertEqual(paused_doc["data"]["profiles"][0]["state"], "paused")

            # An inspection can omit activity while the SQLite snapshot is
            # changing. Verify the persisted result before resuming the worker.
            deadline = time.monotonic() + 10
            while True:
                show_auto = json.loads(
                    self.invoke("show", "auto_a", "--json", environment=env)
                )["data"]
                last_sync = show_auto.get("last_complete_sync")
                if last_sync or time.monotonic() >= deadline:
                    break
                time.sleep(0.1)
            self.assertIsNotNone(show_auto["daemon"])
            self.assertIsNotNone(last_sync, show_auto)
            self.assertEqual(last_sync["origin"], "daemon")

            self.assertEqual(
                self.invoke_raw("daemon", "resume", "auto_a", "--json", environment=env).returncode,
                0,
            )

            # Unlock & lock memory-mode profile
            self.assertEqual(
                self.invoke_raw("daemon", "unlock", "mem_prof", "--json", environment=env).returncode,
                0,
            )
            unlocked_doc = json.loads(
                self.invoke_raw("daemon", "status", "mem_prof", "--json", environment=env).stdout.decode("utf-8")
            )
            self.assertFalse(unlocked_doc["data"]["profiles"][0]["locked"])
            self.assertEqual(
                self.invoke_raw("daemon", "lock", "mem_prof", "--json", environment=env).returncode,
                0,
            )
            locked_doc = json.loads(
                self.invoke_raw("daemon", "status", "mem_prof", "--json", environment=env).stdout.decode("utf-8")
            )
            self.assertEqual(locked_doc["data"]["profiles"][0]["state"], "locked")

            # Verify diagnostics --json, show --json, daemon status --full --json, and daemon logs --json
            full_st = json.loads(
                self.invoke_raw("daemon", "status", "--full", "--json", environment=env).stdout.decode("utf-8")
            )
            self.assertGreaterEqual(full_st["data"]["api_version"], 1)
            self.assertTrue(full_st["data"]["kasumi_version"])

            diag_doc = json.loads(
                self.invoke_raw("diagnostics", "--json", environment=env).stdout.decode("utf-8")
            )
            self.assertTrue(diag_doc["data"]["daemon"]["running"])

            logs_doc = json.loads(
                self.invoke_raw("daemon", "logs", "--lines", "50", "--json", environment=env).stdout.decode("utf-8")
            )
            self.assertGreater(len(logs_doc["data"]["events"]), 0)
            self.assertTrue(logs_doc["data"]["log_path"].endswith("daemon.log"))

            # Unified commands: bare overview, help/version words, bare status rejected,
            # logs --json, pause/resume --all, and unified stop
            bare_overview = self.invoke_raw(environment=env)
            self.assertEqual(bare_overview.returncode, 0, bare_overview.stdout + bare_overview.stderr)
            self.assertIn(b"Daemon: running", bare_overview.stdout)

            ver_flag = self.invoke_raw("--version", environment=env)
            ver_word = self.invoke_raw("version", environment=env)
            self.assertEqual(ver_word.returncode, 0)
            self.assertEqual(ver_word.stdout, ver_flag.stdout)

            help_all = self.invoke_raw("help", "--all", environment=env)
            self.assertEqual(help_all.returncode, 0)
            self.assertIn(b"kasumi repack", help_all.stdout)

            bare_status = self.invoke_raw("status", environment=env)
            self.assertEqual(bare_status.returncode, 1)

            overview_json = json.loads(
                self.invoke_raw("--json", environment=env).stdout.decode("utf-8")
            )
            self.assertEqual(overview_json["command"], "overview")
            self.assertTrue(overview_json["data"]["daemon"]["running"])

            unified_logs = json.loads(
                self.invoke_raw("logs", "--json", environment=env).stdout.decode("utf-8")
            )
            self.assertEqual(unified_logs["command"], "logs")
            self.assertNotIn("fast_noop", json.dumps(unified_logs["data"]["events"]))

            self.assertEqual(
                self.invoke_raw("pause", "--all", "--json", environment=env).returncode,
                0,
            )
            self.assertEqual(
                self.invoke_raw("resume", "--all", "--json", environment=env).returncode,
                0,
            )
        finally:
            stop_res = self.invoke_raw("stop", "--json", environment=env)
            self.assertEqual(stop_res.returncode, 0, stop_res.stdout + stop_res.stderr)

    def test_ignore_init_without_force_is_atomic_across_concurrent_processes(self) -> None:
        import threading

        local_dir = self.root / "ignore_race_local"
        remote_dir = self.root / "ignore_race_remote"
        local_dir.mkdir(parents=True, exist_ok=True)
        remote_dir.mkdir(parents=True, exist_ok=True)

        created = self.invoke_raw(
            "profile",
            "create",
            "race",
            "--local",
            str(local_dir),
            "--remote",
            str(remote_dir),
            "--key-storage",
            "file",
            "--json",
        )
        self.assertEqual(created.returncode, 0, created.stdout + created.stderr)

        ignore_file = local_dir / ".kasumiignore"
        for _ in range(5):
            if ignore_file.exists():
                ignore_file.unlink()
            barrier = threading.Barrier(2)
            results: list[subprocess.CompletedProcess[bytes] | None] = [None, None]
            presets = ["dev", "office"]

            def run_init(index: int) -> None:
                barrier.wait(timeout=10)
                results[index] = self.invoke_raw(
                    "ignore",
                    "init",
                    "race",
                    "--preset",
                    presets[index],
                    "--json",
                )

            threads = [
                threading.Thread(target=run_init, args=(0,)),
                threading.Thread(target=run_init, args=(1,)),
            ]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=30)

            assert results[0] is not None and results[1] is not None
            exit_codes = [results[0].returncode, results[1].returncode]
            self.assertEqual(sorted(exit_codes), [0, 1], f"results={results}")
            winner_idx = 0 if results[0].returncode == 0 else 1
            loser_idx = 1 - winner_idx

            winner_payload = json.loads(results[winner_idx].stdout.decode("utf-8"))
            self.assertTrue(winner_payload["data"]["created"])
            self.assertFalse(winner_payload["data"]["overwritten"])
            loser_payload = json.loads(results[loser_idx].stdout.decode("utf-8"))
            self.assertEqual(loser_payload["error"]["code"], "already_exists")
            self.assertEqual(
                ignore_file.read_text(encoding="utf-8"),
                winner_payload["data"]["content"],
            )

        preserved = ignore_file.read_text(encoding="utf-8")
        dry_res = self.invoke_raw(
            "ignore",
            "init",
            "race",
            "--preset",
            "minimal",
            "--dry-run",
            "--json",
        )
        self.assertEqual(dry_res.returncode, 0, dry_res.stdout + dry_res.stderr)
        dry_payload = json.loads(dry_res.stdout.decode("utf-8"))
        self.assertFalse(dry_payload["data"]["created"])
        self.assertFalse(dry_payload["data"]["overwritten"])
        self.assertTrue(dry_payload["data"]["dry_run"])
        self.assertEqual(ignore_file.read_text(encoding="utf-8"), preserved)

        forced_res = self.invoke_raw(
            "ignore",
            "init",
            "race",
            "--preset",
            "minimal",
            "--force",
            "--json",
        )
        self.assertEqual(forced_res.returncode, 0, forced_res.stdout + forced_res.stderr)
        forced_payload = json.loads(forced_res.stdout.decode("utf-8"))
        self.assertFalse(forced_payload["data"]["created"])
        self.assertTrue(forced_payload["data"]["overwritten"])
        self.assertEqual(
            ignore_file.read_text(encoding="utf-8"),
            forced_payload["data"]["content"],
        )


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0]], verbosity=2)
