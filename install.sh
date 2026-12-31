#!/usr/bin/env bash
# Builds and installs DoubleTake Cast (doubletake included) on Arch-based systems.
# Remove it later with: sudo pacman -R doubletake-cast
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
: "${HOME:?HOME is not set}"

if [[ $EUID -eq 0 ]]; then echo "Run this as your normal user, without sudo." >&2; exit 1; fi
if ! command -v pacman >/dev/null; then echo "This installer is for Arch-based systems such as CachyOS." >&2; exit 1; fi
if pgrep -u "$EUID" -f 'python3 .*/doubletake_cast\.py' >/dev/null; then
  echo "DoubleTake Cast is running. Right-click its tray icon, choose Quit, then run this again." >&2; exit 1
fi

extra=(base-devel)
if [[ "${XDG_CURRENT_DESKTOP:-}" == *KDE* ]]; then extra+=(krfb); fi
if ! pacman -T "${extra[@]}" >/dev/null; then sudo pacman -S --needed "${extra[@]}"; fi

work="$(mktemp -d)"
(cd cast && BUILDDIR="$work" PKGDEST="$work" makepkg --syncdeps --install --force)
echo "Build files are in $work and are cleared at the next reboot."

# The first version lived in the home folder and would hide this one in the menu.
data="${XDG_DATA_HOME:-$HOME/.local/share}"
rm -f "${HOME:?}/.local/bin/doubletake-cast"
rm -f "${data:?}/applications/doubletake-cast.desktop"
rm -f "${data:?}/icons/hicolor/scalable/apps/doubletake-cast.svg"
rm -f "${data:?}/doubletake-cast/doubletake_cast.py"
if command -v kbuildsycoca6 >/dev/null; then kbuildsycoca6 --noincremental >/dev/null 2>&1 || true; fi

echo "Installed. Open 'DoubleTake Cast' from your start menu."
