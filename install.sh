#!/usr/bin/env bash
# Installs or updates DoubleTake Cast (doubletake included) on Arch-based systems.
# Works from a copy of this repository, or on its own:
#   bash <(curl -fsSL https://raw.githubusercontent.com/void4121/DoubleTake-Cast/main/install.sh)
# Uninstall with: doubletake-cast uninstall
set -euo pipefail
repo="https://github.com/void4121/DoubleTake-Cast"
: "${HOME:?HOME is not set}"

main() {
  if [[ $EUID -eq 0 ]]; then echo "Run this as your normal user, without sudo." >&2; exit 1; fi
  if ! command -v pacman >/dev/null; then echo "This installer is for Arch-based systems such as CachyOS." >&2; exit 1; fi

  local need=(base-devel git) here
  if [[ "${XDG_CURRENT_DESKTOP:-}" == *KDE* ]]; then need+=(krfb); fi
  if ! pacman -T "${need[@]}" >/dev/null; then sudo pacman -S --needed --noconfirm "${need[@]}"; fi

  work="$(mktemp -d)"
  trap 'rm -rf "${work:?}"' EXIT
  here="$(dirname "$(readlink -f "$0")")"
  if [[ ! -f "$here/cast/PKGBUILD" ]]; then
    echo "Downloading DoubleTake Cast..."
    git clone --quiet "$repo" "$work/source"
    here="$work/source"
    if [[ ! -f "$here/cast/PKGBUILD" ]]; then echo "$repo doesn't contain the app yet." >&2; exit 1; fi
  fi

  echo "Building. This takes a minute or two the first time..."
  (cd "$here/cast" && BUILDDIR="$work/build" PKGDEST="$work" makepkg --syncdeps --install --force --noconfirm)

  # A running copy would keep using the old version until it is reopened.
  if pkill -u "$EUID" -f 'python3 .*/doubletake_cast\.py'; then echo "Closed the running copy so the new one can start."; fi

  # Version 1 lived in the home folder and would hide this one in the menu.
  local data="${XDG_DATA_HOME:-$HOME/.local/share}"
  rm -f "${HOME:?}/.local/bin/doubletake-cast"
  rm -f "${data:?}/applications/doubletake-cast.desktop"
  if command -v kbuildsycoca6 >/dev/null; then kbuildsycoca6 >/dev/null 2>&1 || true; fi

  echo
  echo "Installed. Open 'DoubleTake Cast' from your start menu."
  echo "To remove it later, run: doubletake-cast uninstall"
}
main "$@"
