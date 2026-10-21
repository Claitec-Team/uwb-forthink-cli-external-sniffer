#!/usr/bin/env bash
# Activate the project virtual environment. Source it, do not execute it:
#   source snifferVenv.sh
# Creates .venv and installs requirements.txt first if .venv does not exist.

if [ -n "$BASH_VERSION" ]; then
    _src="${BASH_SOURCE[0]}"
    (return 0 2>/dev/null) || { echo "Source this script: source $_src" >&2; exit 1; }
elif [ -n "$ZSH_VERSION" ]; then
    _src="${(%):-%x}"
    case "$ZSH_EVAL_CONTEXT" in *:file*) ;; *) echo "Source this script: source $_src" >&2; exit 1;; esac
else
    _src="$0"
fi
_root="$(cd "$(dirname "$_src")" && pwd)"

if [ ! -f "$_root/.venv/bin/activate" ]; then
    echo "No .venv found, creating it..."
    python3 -m venv "$_root/.venv" || return 1
    # requirements.txt is UTF-16 encoded, which pip cannot read directly
    iconv -f UTF-16 -t UTF-8 "$_root/requirements.txt" > "$_root/.venv/requirements.utf8.txt" &&
        "$_root/.venv/bin/pip" install -r "$_root/.venv/requirements.utf8.txt" || return 1
fi

source "$_root/.venv/bin/activate"
unset _src _root
