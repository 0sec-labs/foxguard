#!/usr/bin/env bash
# Each value is rejected unless it passes a fail-closed check, so no bash/taint-* rule
# may report the file (issue: a prefix or allowlist check before rm, cp or curl).

remove_scratch() {
  [[ -n "$1" && "$1" == /tmp/scratch/* && "$1" != *..* ]] || return 1
  rm -rf -- "$1"
}

remove_known() {
  case "$1" in
    /tmp/scratch/a|/tmp/scratch/b) ;;
    *) return 1 ;;
  esac
  rm -rf -- "$1"
}

copy_under_cache() {
  if [[ "$1" != "/var/cache/app/"* || "$1" == *..* ]]; then
    exit 1
  fi
  cp -- "$1" /tmp/out
}

fetch_from_api() {
  case "$1" in
    https://api.example.com/*) ;;
    *) exit 1 ;;
  esac
  curl --fail "$1"
}

run_action() {
  case "$1" in
    start|stop|status) ;;
    *) exit 1 ;;
  esac
  eval "systemctl $1 app"
}

remove_resolved_under_scratch() {
  local p
  p=$(realpath -- "$1")
  [[ "$p" == /tmp/scratch/* ]] || return 1
  rm -rf -- "$p"
}

read_resolved_under_data() {
  local p
  p="$(readlink -f -- "$1")"
  case "$p" in
    /srv/data/*) ;;
    *) exit 1 ;;
  esac
  cat -- "$p"
}

remove_resolved_stderr_discarded() {
  local p
  p=$(realpath -- "$1" 2>/dev/null) || return 1
  [[ "$p" == /tmp/scratch/* ]] || return 1
  rm -rf -- "$p"
}
