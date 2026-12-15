#!/usr/bin/env bash
# Run the plugin with its dedicated Linux/WSL dependencies.
# All tool paths can be overridden via environment variables before invocation.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd -- "$SCRIPT_DIR/.." && pwd)"
TOOLS_DIR="${TOOLS_DIR:-$(cd -- "$REPO_DIR/.." && pwd)/ghidra_tools}"

# Keep relative overrides valid after switching to the repository root.
for name in TOOLS_DIR GHIDRA_INSTALL_DIR JAVA_HOME VIRTUAL_ENV XDG_CONFIG_HOME XDG_CACHE_HOME QT_LIBS_DIR; do
    if [[ -n "${!name:-}" && "${!name}" != /* ]]; then
        printf -v "$name" '%s/%s' "$PWD" "${!name}"
    fi
done

default_ghidra="$TOOLS_DIR/ghidra_12.2_PUBLIC"
export GHIDRA_INSTALL_DIR="${GHIDRA_INSTALL_DIR:-$default_ghidra}"
if [[ ! -d "$GHIDRA_INSTALL_DIR" && -x "$default_ghidra/support/analyzeHeadless" ]]; then
    printf 'GHIDRA_INSTALL_DIR not found: %s. Using %s instead.\n' "$GHIDRA_INSTALL_DIR" "$default_ghidra" >&2
    GHIDRA_INSTALL_DIR="$default_ghidra"
fi
export JAVA_HOME="${JAVA_HOME:-$TOOLS_DIR/jdk-25}"
export VIRTUAL_ENV="${VIRTUAL_ENV:-$TOOLS_DIR/python_env}"
# Prefer the system GCC over an unrelated Conda compiler.
export PATH="$VIRTUAL_ENV/bin:$JAVA_HOME/bin:/usr/bin:/bin:$PATH"
export PYTHONDONTWRITEBYTECODE="${PYTHONDONTWRITEBYTECODE:-1}"
export XDG_CONFIG_HOME="${XDG_CONFIG_HOME:-$TOOLS_DIR/runtime/config}"
export XDG_CACHE_HOME="${XDG_CACHE_HOME:-$TOOLS_DIR/runtime/cache}"
mkdir -p -- "$XDG_CONFIG_HOME" "$XDG_CACHE_HOME"

QT_LIBS_DIR="${QT_LIBS_DIR:-$TOOLS_DIR/qt_libs/usr/lib/x86_64-linux-gnu}"
if [[ -d "$QT_LIBS_DIR" ]]; then
    export LD_LIBRARY_PATH="$QT_LIBS_DIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi

for tool in "$VIRTUAL_ENV/bin/python" "$JAVA_HOME/bin/java" "$GHIDRA_INSTALL_DIR/support/analyzeHeadless"; do
    if [[ ! -x "$tool" ]]; then
        printf 'Missing runtime component: %s\n' "$tool" >&2
        exit 1
    fi
done

cd -- "$REPO_DIR"
if [[ $# -eq 0 ]]; then
    exec "$VIRTUAL_ENV/bin/python" plugins/decompile_gui.py
fi
exec "$@"
