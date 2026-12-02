#!/bin/sh
# Scryvane installer (POSIX sh twin of install.fish — same behaviour).
#
#   sh install.sh                 # install for this user (~/.local)
#   sh install.sh --no-autostart  # skip "start with my session"
#   sh install.sh --prefix DIR    # install under DIR instead of ~/.local
set -eu

REPO="https://github.com/jackbashroot-boop/Scryvane.git"
APP="Scryvane"
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PREFIX="$HOME/.local"
AUTOSTART=1

say()  { printf '\033[36m▸ %s\033[0m\n' "$1"; }
warn() { printf '\033[33m! %s\033[0m\n' "$1"; }

while [ $# -gt 0 ]; do
    case "$1" in
        --no-autostart) AUTOSTART=0 ;;
        --prefix) shift; PREFIX="${1:?--prefix needs a directory}" ;;
        -h|--help) sed -n '2,6p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "unknown option: $1 (try --help)" >&2; exit 2 ;;
    esac
    shift
done

DEST="$PREFIX/share/scryvane"
BINDIR="$PREFIX/bin"
APPDIR="$PREFIX/share/applications"
ICONDIR="$PREFIX/share/icons/hicolor/scalable/apps"
STATEDIR="$HOME/.local/state/scryvane"

echo
echo "  $APP installer"
echo "  ───────────────"
echo "  from : $HERE"
echo "  into : $DEST"
echo

if [ ! -d "$HERE/scryvane/core" ] && [ -d "$HERE/../scryvane/core" ]; then
    HERE=$(CDPATH= cd -- "$HERE/.." && pwd)
fi
[ -d "$HERE/scryvane/core" ] || {
    echo "error: run this from the extracted Scryvane folder (no scryvane/core here)" >&2
    exit 1
}
PY=$(command -v python3 || true)
[ -n "$PY" ] || { echo "error: python3 is required" >&2; exit 1; }
"$PY" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)' || {
    echo "error: Python 3.10+ is required (found $("$PY" -V))" >&2
    exit 1
}

# ── copy / refresh the program tree ────────────────────────────────────────
if [ -d "$DEST/scryvane/core" ]; then
    say "program already installed at $DEST — refreshing it"
else
    mkdir -p "$DEST"
    say "copying the program → $DEST"
fi
for item in scryvane docs scripts packaging README.md .gitignore; do
    [ -e "$HERE/$item" ] && cp -a "$HERE/$item" "$DEST/"
done

mkdir -p "$BINDIR" "$APPDIR" "$ICONDIR" "$STATEDIR"

# ── make it a git checkout of the upstream repo ────────────────────────────
if command -v git >/dev/null 2>&1; then
    if [ -d "$DEST/.git" ]; then
        say "already a git checkout — fetching the latest"
        git -C "$DEST" remote set-url origin "$REPO" >/dev/null 2>&1 || true
    else
        say "wiring the checkout to $REPO"
        git -C "$DEST" init --quiet --initial-branch=main
        git -C "$DEST" remote add origin "$REPO"
    fi
    if git -C "$DEST" fetch --quiet origin main; then
        if git -C "$DEST" reset --hard --quiet origin/main; then
            say "synced to upstream $(git -C "$DEST" rev-parse --short HEAD)"
        fi
    else
        warn "could not reach GitHub — the program still runs, but"
        warn "auto-update stays idle until a fetch succeeds"
    fi
else
    warn "git not installed — Scryvane runs, but cannot auto-update"
fi

# ── launcher, icon, menu entry ─────────────────────────────────────────────
say "installing the launcher → $BINDIR/scryvane"
cp -f "$DEST/packaging/scryvane" "$BINDIR/scryvane"
chmod 755 "$BINDIR/scryvane"

say "installing the icon → $ICONDIR/scryvane.svg"
cp -f "$DEST/packaging/scryvane.svg" "$ICONDIR/scryvane.svg"

say "installing the menu entry → $APPDIR/scryvane.desktop"
sed -e "s|^Exec=scryvane\$|Exec=$BINDIR/scryvane|" \
    -e "s|^Exec=scryvane --stop\$|Exec=$BINDIR/scryvane --stop|" \
    "$DEST/packaging/scryvane.desktop" > "$APPDIR/scryvane.desktop"
chmod 644 "$APPDIR/scryvane.desktop"

command -v update-desktop-database >/dev/null 2>&1 && \
    update-desktop-database "$APPDIR" 2>/dev/null || true
command -v gtk-update-icon-cache >/dev/null 2>&1 && \
    gtk-update-icon-cache -f -t "$PREFIX/share/icons/hicolor" 2>/dev/null || true

# ── autostart (optional) ───────────────────────────────────────────────────
if [ "$AUTOSTART" -eq 1 ]; then
    AUTODIR="$HOME/.config/autostart"
    mkdir -p "$AUTODIR"
    sed -e "s|^Exec=scryvane\$|Exec=$BINDIR/scryvane|" \
        -e "s|^\[Desktop Entry\]\$|[Desktop Entry]\\nX-GNOME-Autostart-enabled=true|" \
        "$DEST/packaging/scryvane.desktop" > "$AUTODIR/scryvane.desktop"
    say "session autostart installed (skip with --no-autostart)"
fi

case ":${PATH}:" in
    *":$BINDIR:"*) ;;
    *) warn "$BINDIR is not on your PATH — add it with:"
       echo "        fish_add_path $BINDIR      (fish)"
       echo "        export PATH=\"$BINDIR:\$PATH\"   (bash)" ;;
esac

printf '\n\033[32m  ✓ %s installed\033[0m\n\n' "$APP"
echo "  start it:     scryvane            (or click the Scryvane icon)"
echo "  foreground:   scryvane --foreground"
echo "  status/stop:  scryvane --status · scryvane --stop"
echo "  logs:         tail -f $STATEDIR/server-8787.log"
echo
echo "  Scryvane pulls itself + its modules from GitHub on start and every 6 h,"
echo "  reloads itself when its own code changes, and reconnects modules in"
echo "  place when they change. For a private module (Traceglass) give git a"
echo "  token once:   fish $DEST/scripts/setup-autopush.fish"
echo
