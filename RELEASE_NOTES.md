# Kasumi v0.2.0

System tray release for Kasumi — adding native Windows and Linux background tray integration with persistent CLI and Web UI toggles (enabled by default).

## Highlights

- **Cross-platform system tray**: Windows notification area (`Shell_NotifyIconW`) with native Light/Dark system theme menus, plus Linux `StatusNotifierItem` / `com.canonical.dbusmenu` (`libdbus-1.so.3`) using the default executable icon.
- **Quick actions & shortcuts**: Double-click the tray icon to open the Web UI (`http://127.0.0.1:3137/` or active port); right-click for `Autostart`, `Start Kasumi`, `Stop Kasumi`, `Open Kasumi`, `Open Config Folder`, `Show Logs`, and `Exit`.
- **CLI & Web UI controls**: Enabled by default (`daemon.json`), with persistent enable/disable controls in the Web UI System Console (`POST /v1/tray`) and CLI (`kasumi daemon tray enable|disable|status`, plus `--no-tray` on `kasumi start` and `kasumi daemon run`).

**Full Changelog:** https://github.com/auanK/kasumi/compare/v0.1.0...v0.2.0
