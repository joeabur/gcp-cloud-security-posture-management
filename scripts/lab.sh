#!/usr/bin/env bash
set -euo pipefail

usage() {
  echo "Usage: scripts/lab.sh {init|plan|apply|destroy} [--apply] [terraform args...]" >&2
  exit 2
}

[[ $# -ge 1 ]] || usage
action="$1"
shift

case "$action" in
  init)
    ;;
  plan)
    ;;
  apply|destroy)
    [[ "${1:-}" == "--apply" ]] || {
      echo "Refusing to change cloud resources without the explicit --apply flag." >&2
      exit 2
    }
    shift
    ;;
  *)
    usage
    ;;
esac

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
lab_dir="${script_dir}/../terraform/lab"
exec terraform "-chdir=${lab_dir}" "$action" "$@"
