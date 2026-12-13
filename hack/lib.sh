# Shared helpers for hack/*.sh (POSIX sh; runs on busybox, GitHub runners and the verify container).

fetch() { # url dest
  if command -v curl >/dev/null 2>&1; then curl -fsSL --retry 3 -o "$2" "$1"; else wget -q -O "$2" "$1"; fi
}

check_sha256() { # sum file
  echo "$1  $2" | sha256sum -c - >/dev/null || { echo "sha256 mismatch: $2" >&2; exit 1; }
}

host_arch() {
  case "$(uname -m)" in
    x86_64|amd64) echo amd64 ;;
    aarch64|arm64) echo arm64 ;;
    *) echo "unsupported host arch $(uname -m)" >&2; exit 1 ;;
  esac
}

pick() { # prefix arch -> value of <prefix>_SHA256_<ARCH>
  case "$2" in
    amd64) eval "echo \${$1_SHA256_AMD64}" ;;
    arm64) eval "echo \${$1_SHA256_ARM64}" ;;
    *) echo "unsupported arch $2" >&2; exit 1 ;;
  esac
}
