# Build and Test

*Back to [Documentation Index](README.md) · Pre-built binaries: [Getting Started](getting-started.md#1-obtain-kasumi)*

## Prerequisites

Building Kasumi requires CMake 3.28+, Git, and a C++23 compiler:
* **C++23 Compiler**: A compiler supporting the C++23 features used by the codebase.
* **CMake**: Version 3.28 or later.
* **Git**: Used for dependency retrieval during the build.
* **Ninja**: The provided CMake presets use Ninja.
* **Python 3**: Required to generate the embedded locale and Web UI asset headers and run repository scripts.
* **Node.js 22+ & npm**: Optional; required to test and bundle the Vue 3 Web UI in `web/` for embedding into the binary (`-DKASUMI_ENABLE_WEBUI=ON`).
* **rclone**: Required for rclone-backed remote operation and for system tests that exercise the rclone transport. Not required for building or running local transport tests.

Repository CI exercises:
* Visual Studio 2022 / MSVC on Windows (Debug and Release);
* GCC from the Windows MSYS2 UCRT64 environment (Debug and Release; tools verified under `/ucrt64/bin`);
* Clang from the Windows MSYS2 CLANG64 environment (Debug and Release; tools verified under `/clang64/bin`);
* GCC 14 on Ubuntu (Debug and Release);
* Clang on Ubuntu (Debug and Release).

This lists workflow coverage, not the result for an arbitrary commit. Consult
the Actions runs for the exact revision.

### Windows Long Paths

CMake embeds `src/platform/windows/long_path_aware.manifest` into the CLI and
Windows test executables. Its `longPathAware` declaration opts the process in;
the host must also permit long Win32 paths through `LongPathsEnabled`. A source
path can fit while an internal staging path exceeds the host limit. Short build,
workspace, and profile roots remain useful when that policy is disabled; changing
the Registry is not required for short-path operation. See
[Windows path diagnostics](troubleshooting.md#windows-path-exceeds-the-supported-limit).

## C++ Formatting

Use the `clang-format` version recorded in `.clang-format-version` and the rules in `.clang-format`. The project targets C++23; clang-format 22.1.8 has no `c++23` value for `Standard`, so the config keeps `Latest` with the tool version pinned. To verify all tracked C++ files in PowerShell:

```powershell
$expected = (Get-Content .clang-format-version -Raw).Trim()
if ((clang-format --version) -notmatch [regex]::Escape($expected)) { throw "Expected clang-format $expected" }
$files = @(git ls-files -- '*.cpp' '*.hpp')
clang-format --dry-run --Werror @files
```

## Embedded Locale & Web UI Generation

The build generates `generated/cli/i18n_embedded.hpp` from `locales/en.json`, `locales/pt-BR.json`, and `src/cli/i18n.hpp` using `scripts/generate_i18n_embedded.py`, and generates `generated/application/webui_embedded.hpp` from `web/dist/` using `scripts/generate_webui_embedded.py` (when `-DKASUMI_ENABLE_WEBUI=ON`, default `ON`). The generated headers are build artifacts, not checked-in source files; keep them under the build tree and do not hand-edit them.

To test and bundle the Web UI before configuring CMake:

```bash
cd web
npm ci
npm test
npm run build
cd ..
```

The embedded Web UI (`web/src/`) uses a token-based design system (`web/src/app/styles/tokens.css`, supporting dark and light themes) with reusable UI primitives, Lucide UI icons (`lucide-vue-next`), and a curated `Papirus-Dark` SVG subset for folder/file browsing and vault icons ([icons.manifest.json](../web/src/shared/assets/papirus/icons.manifest.json); see [Third-Party Notices](../THIRD_PARTY_NOTICES.md)). Verify that the checked-in SVG subset matches the manifest with:

```bash
python3 scripts/sync_papirus_icons.py --verify
```

When `-DKASUMI_ENABLE_WEBUI=OFF` or `web/dist/index.html` is absent, CMake generates an empty Web UI header (`kAvailable = false`) and `GET /` serves HTTP 503 with build instructions while `/v1/*` API endpoints continue operating normally.

## CMake Presets

`CMakePresets.json` defines presets using the Ninja generator:

On Windows, run preset commands from a Visual Studio 2022 developer shell for
MSVC, or an MSYS2 UCRT64 shell with its GCC, CMake, and Ninja on `PATH`. Keep one
compiler per build directory; choose a separate directory for another toolchain.

### Debug (with tests enabled)

```powershell
cmake --preset debug
cmake --build --preset debug
ctest --preset debug
```

The `debug` preset configures a `Debug` build in `build-debug/` with `BUILD_TESTING=ON`.

### Release

```powershell
cmake --preset default
cmake --build --preset default
```

The `default` preset configures a `Release` build in `build/`. The resulting binary is located at `build/kasumi.exe` on Windows or `build/kasumi` on Linux.

---

## Direct Builds (Without Presets)

### GCC (Windows and Linux)

```powershell
cmake -S . -B build-gcc -G Ninja -DCMAKE_C_COMPILER=gcc -DCMAKE_CXX_COMPILER=g++ -DCMAKE_BUILD_TYPE=Debug -DBUILD_TESTING=ON
cmake --build build-gcc --parallel
ctest --test-dir build-gcc --output-on-failure
```

When using GCC on Windows with MinGW/MSYS2, CMake links `stdc++exp` and applies static linking flags (`-static`) in Release configurations. On Linux, standard GCC builds link the toolchain runtime libraries without `stdc++exp` or `-static`.

### MSVC / Visual Studio 2022 (Windows)

```powershell
cmake -S . -B build-msvc -G "Visual Studio 17 2022" -A x64 -DBUILD_TESTING=ON
cmake --build build-msvc --config Debug --parallel
ctest --test-dir build-msvc -C Debug --output-on-failure
```

This configuration exercises the MSVC toolchain with multi-config build support. MSVC builds use the static C/C++ runtime (/MT in Release, /MTd in Debug).

### Clang (Windows — MSYS2 CLANG64)

From an MSYS2 CLANG64 shell with `mingw-w64-clang-x86_64-clang`, `mingw-w64-clang-x86_64-ninja`, `mingw-w64-clang-x86_64-cmake`, and `mingw-w64-clang-x86_64-python` installed:

```bash
# Debug build and test
cmake -S . -B build-clang64-debug -G Ninja -DCMAKE_BUILD_TYPE=Debug -DBUILD_TESTING=ON
cmake --build build-clang64-debug
ctest --test-dir build-clang64-debug --output-on-failure --parallel 2

# Release build and test
cmake -S . -B build-clang64-release -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON
cmake --build build-clang64-release
ctest --test-dir build-clang64-release --output-on-failure --parallel 2
```

### Clang (Ubuntu / Linux)

On Ubuntu with `clang`, `lld`, `cmake`, and `ninja-build` installed (pass `-DCMAKE_EXE_LINKER_FLAGS="-fuse-ld=lld"` so Clang LTO links cleanly in Release):

```bash
# Debug build and test
cmake -S . -B build-clang-debug -G Ninja -DCMAKE_BUILD_TYPE=Debug \
  -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ \
  -DCMAKE_EXE_LINKER_FLAGS="-fuse-ld=lld" -DBUILD_TESTING=ON
cmake --build build-clang-debug -j$(nproc)
ctest --test-dir build-clang-debug --output-on-failure

# Release build and test
cmake -S . -B build-clang-release -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ \
  -DCMAKE_EXE_LINKER_FLAGS="-fuse-ld=lld" -DBUILD_TESTING=ON
cmake --build build-clang-release -j$(nproc)
ctest --test-dir build-clang-release --output-on-failure
```

In headless Linux, WSL, or CI environments without an unlocked desktop keyring session, wrap `ctest` with `scripts/run_with_linux_vault.py` so OS vault tests execute against an isolated D-Bus keyring:

```bash
python3 scripts/run_with_linux_vault.py --backend gnome -- \
  ctest --test-dir build-clang-release --output-on-failure --parallel $(nproc)
```

---

## Test Execution and Filters

To run test suites with `ctest`:

```powershell
# Run all tests in the debug build directory
ctest --test-dir build-debug --output-on-failure

# Filter tests by label category
ctest --test-dir build-debug -L unit --output-on-failure
ctest --test-dir build-debug -L integration --output-on-failure
ctest --test-dir build-debug -L e2e.local_sync --output-on-failure

# Filter tests by name pattern
ctest --test-dir build-debug -R ^kasumi_architecture_dag$ --output-on-failure
```

On a version tag, both release builds wait for the latest Ubuntu and Windows CI
runs on the tag's exact commit. Each workflow and every job in it must finish
successfully, including Web UI and sanitizers. The same rule applies to the
Ubuntu CI image workflow when it ran on that commit. Packaging reuses those
results and runs smoke tests against the release binaries and packages.

Push the release commit to a branch so both CI workflows run. If only the tag
was pushed, dispatch the missing CI workflows on that tag. The release waits
up to three hours for results. After a failure or timeout, rerun CI as needed
and retry the release workflow on the same revision.

Specific test labels include:
* `unit.platform`
* `unit.crypto`
* `unit.history_storage`
* `unit.application`
* `integration.sync`
* `integration.runtime_application`
* `integration.contracts`

The `kasumi_architecture_dag` test validates internal architectural dependency rules enforced by the dependency DAG checker script.

## Sanitizers

Ubuntu CI also runs the existing suite in Debug with Clang, AddressSanitizer
(ASan), and UndefinedBehaviorSanitizer (UBSan). This checks memory errors,
leaks, and undefined behavior independently of the normal compiler matrix.
To run the same checks locally with a compatible Clang toolchain and its
sanitizer runtimes installed:

```sh
CC=clang CXX=clang++ cmake -S . -B build-sanitizers -G Ninja \
  -DCMAKE_BUILD_TYPE=Debug -DBUILD_TESTING=ON \
  -DCMAKE_C_FLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer" \
  -DCMAKE_CXX_FLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer"
cmake --build build-sanitizers --parallel 2
ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 \
UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 \
  ctest --test-dir build-sanitizers --output-on-failure --no-tests=error
```

## Rclone System Tests

System tests exercise an installed rclone binary. The physical-hash tests inspect its advertised RC commands. They check the SHA-256 result when `operations/hashsumfile` or `operations/check` is present and the `Unsupported` result when the corresponding command is absent. These tests establish capability handling for that installation. Cross-device visibility on the deployment provider is a separate requirement. [Transport contract](architecture/transport.md)

```powershell
cmake -S . -B build-system -G Ninja -DCMAKE_BUILD_TYPE=Debug -DBUILD_TESTING=ON -DKASUMI_BUILD_SYSTEM_TESTS=ON
cmake --build build-system --parallel
ctest --test-dir build-system -L system.rclone --output-on-failure
```

Place `rclone` on `PATH` or specify the executable path explicitly using `-DKASUMI_RCLONE_EXECUTABLE=<path-to-rclone>`.
