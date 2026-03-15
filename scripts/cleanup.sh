#!/usr/bin/env bash

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

clean_build=false
clean_results=false
clean_docker=false

usage() {
  cat <<'EOF'
Usage: scripts/cleanup.sh [options]

Options:
  --build     Remove Rust build cache such as target/
  --results   Remove generated test result bundles under results/
  --docker    Remove project Docker leftovers (containers/networks/images/volumes)
  --all       Remove build cache, results, and project Docker leftovers
  -h, --help  Show this help

Default behavior only removes lightweight local junk such as:
  - .DS_Store
  - __pycache__, .pytest_cache, .cache, tmp, .tmp
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --build)
      clean_build=true
      ;;
    --results)
      clean_results=true
      ;;
    --docker)
      clean_docker=true
      ;;
    --all)
      clean_build=true
      clean_results=true
      clean_docker=true
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
  shift
done

remove_paths() {
  local label="$1"
  local paths_text="$2"
  if [[ -z "$paths_text" ]]; then
    echo "$label: nothing to remove"
    return
  fi

  echo "$label:"
  while IFS= read -r path; do
    [[ -z "$path" ]] && continue
    printf '  %s\n' "$path"
    rm -rf "$path"
  done <<EOF
$paths_text
EOF
}

junk_files="$(
  find "$ROOT_DIR" \
    \( -name '.DS_Store' \) \
    -type f \
    -print 2>/dev/null
)"

junk_dirs="$(
  find "$ROOT_DIR" \
    \( -name '__pycache__' -o -name '.pytest_cache' -o -name '.cache' -o -name 'tmp' -o -name '.tmp' \) \
    -type d \
    -print 2>/dev/null
)"

remove_paths "Removing junk files" "$junk_files"
remove_paths "Removing junk directories" "$junk_dirs"

if [[ "$clean_build" == true ]]; then
  remove_paths "Removing build cache" "$ROOT_DIR/target"
fi

if [[ "$clean_results" == true ]]; then
  results_dir="$ROOT_DIR/results"
  if [[ -d "$results_dir" ]]; then
    result_entries="$(
      find "$results_dir" -mindepth 1 -maxdepth 1 ! -name '.gitkeep' -print 2>/dev/null
    )"
    remove_paths "Removing generated result bundles" "$result_entries"
  else
    echo "Removing generated result bundles: nothing to remove"
  fi
fi

if [[ "$clean_docker" == true ]]; then
  echo "Removing project Docker leftovers"

  containers="$(docker ps -a --format '{{.Names}}' | rg '^(nextcore|singbox-debug)' || true)"
  if [[ -n "$containers" ]]; then
    echo "$containers" | xargs docker rm -f
  else
    echo "  containers: nothing to remove"
  fi

  networks="$(docker network ls --format '{{.Name}}' | rg '^(nextcore|singbox-debug)' || true)"
  if [[ -n "$networks" ]]; then
    echo "$networks" | xargs docker network rm
  else
    echo "  networks: nothing to remove"
  fi

  images="$(docker images --format '{{.Repository}}:{{.Tag}}' | rg '^nextcore' || true)"
  if [[ -n "$images" ]]; then
    echo "$images" | xargs docker rmi -f
  else
    echo "  images: nothing to remove"
  fi

  dangling_ids="$(docker images -f dangling=true -q | sort -u)"
  if [[ -n "$dangling_ids" ]]; then
    echo "$dangling_ids" | xargs docker rmi -f
  else
    echo "  dangling images: nothing to remove"
  fi

  volumes="$(docker volume ls --format '{{.Name}}' | rg '^(nextcore|singbox-debug)' || true)"
  if [[ -n "$volumes" ]]; then
    echo "$volumes" | xargs docker volume rm -f
  else
    echo "  volumes: nothing to remove"
  fi
fi

echo "Cleanup finished."
