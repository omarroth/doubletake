#!/bin/sh
# Starts DoubleTake Cast, or removes it with: doubletake-cast uninstall
app=/usr/lib/doubletake-cast/doubletake_cast.py

uninstall() {
  if [ "$1" = "--gui" ]; then
    # From the start menu: the system password window is the confirmation.
    pkexec pacman -R --noconfirm doubletake-cast || exit 1
  else
    sudo pacman -R doubletake-cast || exit 1
  fi
  pkill -u "$(id -u)" -f "python3 $app"
  : "${HOME:?HOME is not set}"
  config="${XDG_CONFIG_HOME:-$HOME/.config}"
  rm -f "${config:?}/autostart/doubletake-cast.desktop"
  if [ "$1" != "--gui" ]; then
    printf 'Also forget your settings and TV pairing? [y/N] '
    read -r answer
    case "$answer" in
      [Yy]*) rm -rf "${config:?}/doubletake-cast"; echo "Settings removed." ;;
      *) echo "Settings kept in $config/doubletake-cast" ;;
    esac
  fi
  echo "DoubleTake Cast is uninstalled."
  exit 0
}

case "$1" in
  uninstall) uninstall "$2" ;;
  *) exec python3 "$app" "$@" ;;
esac
