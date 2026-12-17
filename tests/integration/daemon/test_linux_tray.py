"""Exercise the Linux tray against an isolated session bus and a watcher."""

from contextlib import ExitStack
import ctypes
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

try:
    import dbus
    import dbus.service
    from dbus.mainloop.glib import DBusGMainLoop
except ImportError:
    sys.exit(77)


WATCHER = "org.kde.StatusNotifierWatcher"


def run_watcher(mode, attempts):
    class Watcher(dbus.service.Object):
        @dbus.service.method(WATCHER, in_signature="s", out_signature="")
        def RegisterStatusNotifierItem(self, item):
            # Real watchers can read the item before replying to registration.
            props = bus.get_object(item, "/StatusNotifierItem", introspect=False)
            assert props.Get(
                "org.kde.StatusNotifierItem", "Id",
                dbus_interface="org.freedesktop.DBus.Properties", timeout=3,
            ) == "kasumi"
            with attempts.open("a", encoding="utf-8") as log:
                print(item, file=log)
            if mode == "reject":
                raise dbus.DBusException("Test watcher rejected registration")

    DBusGMainLoop(set_as_default=True)
    bus = dbus.SessionBus()
    name = dbus.service.BusName(WATCHER, bus=bus, do_not_queue=True)
    watcher = Watcher(name, "/StatusNotifierWatcher")
    glib = ctypes.CDLL("libglib-2.0.so.0")
    glib.g_main_loop_new.argtypes = [ctypes.c_void_p, ctypes.c_int]
    glib.g_main_loop_new.restype = ctypes.c_void_p
    glib.g_main_loop_run.argtypes = [ctypes.c_void_p]
    glib.g_main_loop_run(glib.g_main_loop_new(None, 0))
    watcher.remove_from_connection()


def wait_for(description, predicate):
    end = time.monotonic() + 15
    while time.monotonic() < end:
        value = predicate()
        if value:
            return value
        time.sleep(0.1)
    raise AssertionError(f"Timed out waiting for {description}")


def stop(process):
    if process.poll() is None:
        process.terminate()
        process.wait(timeout=10)


def exercise(binary):
    if shutil.which("dbus-daemon") is None:
        sys.exit(77)

    with tempfile.TemporaryDirectory(prefix="kasumi-tray-") as tmp, ExitStack() as cleanup:
        root = Path(tmp)
        settings = root / "config" / "kasumi" / "web"
        settings.mkdir(parents=True)
        (settings / "web.json").write_text('{"port":0}', encoding="utf-8")
        env = {
            key: value for key, value in os.environ.items()
            if key not in ("DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR")
            and not key.startswith("KASUMI_")
        }
        address = f"unix:path={root / 'bus'}"
        env.update(DBUS_SESSION_BUS_ADDRESS=address, XDG_CONFIG_HOME=str(root / "config"),
                   KASUMI_AUTOSTART_DIR=str(root / "autostart"), KASUMI_LANG="en")

        def spawn(*args):
            process = subprocess.Popen(args, env=env, stdout=subprocess.DEVNULL)
            cleanup.callback(stop, process)
            return process

        def kasumi(*args):
            return subprocess.run(
                [binary, *args], env=env, capture_output=True, text=True, timeout=10,
            )

        def status(*, ready=False):
            result = kasumi("daemon", "tray", "status", "--json")
            if ready:
                result.check_returncode()
            return json.loads(result.stdout).get("data", {}) if result.returncode == 0 else {}

        def item_names():
            return [name for name in bus.list_names()
                    if name.startswith("org.kde.StatusNotifierItem-")]

        def start_watcher(mode, expected_attempts=1):
            attempts = root / "registration"
            attempts.unlink(missing_ok=True)
            process = spawn(sys.executable, __file__, "watcher", mode, str(attempts))

            def registered_items():
                if not attempts.exists():
                    return None
                registrations = attempts.read_text(encoding="utf-8").splitlines()
                return registrations if len(registrations) >= expected_attempts else None

            registrations = wait_for(f"the {mode} watcher to receive registration",
                                     registered_items)
            return process, registrations[-1]

        def daemon_waiting_for_bus():
            result = kasumi("daemon", "status", "--json")
            if result.returncode != 0:
                return False
            data = json.loads(result.stdout)["data"]
            tray = data["tray"]
            # The CLI can also report status when the daemon is offline.
            return (data["running"] and not tray["active"]
                    and str(root / "bus") in tray["detail"])

        daemon = spawn(binary, "daemon", "run", "--foreground")
        wait_for("the running daemon to report the missing bus", daemon_waiting_for_bus)
        spawn("dbus-daemon", "--session", "--nofork", f"--address={address}")
        wait_for("the session bus socket", (root / "bus").exists)
        bus = dbus.bus.BusConnection(address)
        (item,) = wait_for("the tray to publish its D-Bus name", item_names)
        assert not status(ready=True)["active"]

        watcher, rejected_item = start_watcher("reject", expected_attempts=2)
        assert rejected_item == item
        assert not status(ready=True)["active"]
        stop(watcher)

        watcher, registered_item = start_watcher("accept")
        assert registered_item == item
        wait_for("active tray status", lambda: status(ready=True)["active"])
        stop(watcher)
        wait_for("inactive tray status", lambda: not status(ready=True)["active"])

        _, registered_item = start_watcher("accept")
        assert registered_item == item
        wait_for("active tray status after watcher restart", lambda: status(ready=True)["active"])
        assert daemon.poll() is None
        kasumi("daemon", "tray", "disable").check_returncode()
        assert not item_names()
        # The stop command waits for the PID to disappear, so reap our child
        # while the stop command is still running.
        stop_request = spawn(binary, "stop")
        assert daemon.wait(timeout=10) == 0
        assert stop_request.wait(timeout=10) == 0


if sys.argv[1] == "watcher":
    run_watcher(sys.argv[2], Path(sys.argv[3]))
else:
    exercise(sys.argv[1])
