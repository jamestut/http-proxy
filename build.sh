#!/bin/zsh
set -eu

cd "$(dirname "$0")"

export GOTOOLCHAIN=go1.26.11

archive=0
case "$#" in
  0) ;;
  1)
    if [ "$1" = "--archive" ]; then
      archive=1
    else
      printf 'usage: %s [--archive]\n' "$0" >&2
      exit 2
    fi
    ;;
  *)
    printf 'usage: %s [--archive]\n' "$0" >&2
    exit 2
    ;;
esac

version=unknown
build_date=$(date -u +%Y-%m-%dT%H:%M:%SZ)
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  if [ -n "$(git status --porcelain)" ]; then
    version=$(git rev-parse --short HEAD)-dev
  else
    version=$(git describe --tags --exact-match HEAD 2>/dev/null || git rev-parse --short HEAD)
  fi
fi

ldflags="-s -w -X http-proxy/internal/cli.version=${version} -X http-proxy/internal/cli.buildDate=${build_date}"
mkdir -p dist

cpus=$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || printf 1)

pids=()

archive_target() {
  local name="$1"
  local output="dist/$name"
  COPYFILE_DISABLE=1 tar -C dist -cf "$output.tar" "$name"
  rm -f "$output"
  xz -8 -T1 "$output.tar"
  printf 'built %s.tar.xz\n' "$output"
}

build() {
  local name="$1-$3-$5"
  local output="dist/$name"
  CGO_ENABLED=0 GOOS="$3" GOARCH="$4" go build -ldflags "$ldflags" -o "$output" "$2"
  if (( archive )); then
    if (( ${#pids} >= cpus )); then
      wait "${pids[1]}"
      pids=("${pids[@]:1}")
    fi
    archive_target "$name" &
    pids+=("$!")
  else
    printf 'built %s\n' "$output"
  fi
}

for program in http-proxy reverse-proxy agent; do
  case "$program" in
    http-proxy) source=./src ;;
    reverse-proxy) source=./cmd/reverse-proxy ;;
    agent) source=./cmd/agent ;;
  esac
  build "$program" "$source" darwin arm64 arm64
  build "$program" "$source" linux arm64 arm64
  build "$program" "$source" linux amd64 x64
done

for pid in "${pids[@]}"; do
  wait "$pid"
done
