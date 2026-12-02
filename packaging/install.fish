#!/usr/bin/env fish
# Scryvane installer — start-menu entry, launcher on PATH, and a git checkout
# wired to the upstream repo so the auto-updater can pull.
#
#   fish install.fish                 # install for this user (~/.local)
#   fish install.fish --no-autostart  # skip "start with my session"
#   fish install.fish --prefix DIR    # install under DIR instead of ~/.local
#
# What it does:
#   1. copies the program to <prefix>/share/scryvane
#   2. makes that copy a git checkout of the upstream repo (so updates are real)
#   3. installs the launcher   <prefix>/bin/scryvane
#   4. installs the icon       <prefix>/share/icons/hicolor/scalable/apps/
#   5. installs the menu entry <prefix>/share/applications/scryvane.desktop
#   6. optionally a session autostart entry
#
# Nothing is written outside $HOME (or --prefix); no sudo is needed.

set -l REPO https://github.com/jackbashroot-boop/Scryvane.git
set -l APP Scryvane
set -l HERE (dirname (status filename))
set -l PREFIX "$HOME/.local"
set -l AUTOSTART 1

set -l i 1
while test $i -le (count $argv)
    switch $argv[$i]
        case --no-autostart
            set AUTOSTART 0
        case --prefix
            set i (math $i + 1)
            set PREFIX $argv[$i]
        case -h --help
            sed -n '2,20p' (status filename) | sed 's/^# \{0,1\}//'
            exit 0
        case '*'
            echo "unknown option: $argv[$i] (try --help)" >&2
            exit 2
    end
    set i (math $i + 1)
end

set -l DEST "$PREFIX/share/scryvane"
set -l BINDIR "$PREFIX/bin"
set -l APPDIR "$PREFIX/share/applications"
set -l ICONDIR "$PREFIX/share/icons/hicolor/scalable/apps"
set -l STATEDIR "$HOME/.local/state/scryvane"

function __say -a text
    set_color cyan; echo "▸ $text"; set_color normal
end

function __warn -a text
    set_color yellow; echo "! $text"; set_color normal
end

echo
echo "  $APP installer"
echo "  ───────────────"
echo "  from : $HERE"
echo "  into : $DEST"
echo

# ── sanity ──────────────────────────────────────────────────────────────────
if not test -d "$HERE/scryvane/core"; and test -d "$HERE/../scryvane/core"
    set HERE (cd "$HERE/.."; and pwd)
end
if not test -d "$HERE/scryvane/core"
    echo "error: run this from the extracted Scryvane folder (no scryvane/core here)" >&2
    exit 1
end
set -l PY (command -s python3)
if test -z "$PY"
    echo "error: python3 is required" >&2
    exit 1
end
if not $PY -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)'
    echo "error: Python 3.10+ is required (found $($PY -V))" >&2
    exit 1
end

# ── copy / update the program tree ──────────────────────────────────────────
if test -d "$DEST/scryvane/core"
    __say "program already installed at $DEST — refreshing it"
else
    mkdir -p "$DEST"
    __say "copying the program → $DEST"
end
for item in scryvane docs scripts packaging README.md .gitignore
    if test -e "$HERE/$item"
        cp -a "$HERE/$item" "$DEST/"
    end
end

mkdir -p "$BINDIR" "$APPDIR" "$ICONDIR" "$STATEDIR"

# ── make it a git checkout of the upstream repo ─────────────────────────────
# This is what makes "every update comes straight from GitHub" true, and it
# keeps the installed tree byte-identical to upstream.
if command -q git
    if test -d "$DEST/.git"
        __say "already a git checkout — fetching the latest"
        git -C "$DEST" remote set-url origin $REPO
    else
        __say "wiring the checkout to $REPO"
        git -C "$DEST" init --quiet --initial-branch=main
        git -C "$DEST" remote add origin $REPO
    end
    if git -C "$DEST" fetch --quiet origin main
        if git -C "$DEST" reset --hard --quiet origin/main
            __say "synced to upstream "(git -C "$DEST" rev-parse --short HEAD)
        end
    else
        __warn "could not reach GitHub — the program still runs, but"
        __warn "auto-update stays idle until a fetch succeeds"
    end
else
    __warn "git not installed — Scryvane runs, but cannot auto-update"
end

# ── launcher, icon, menu entry ──────────────────────────────────────────────
__say "installing the launcher → $BINDIR/scryvane"
cp -f "$DEST/packaging/scryvane" "$BINDIR/scryvane"
chmod 755 "$BINDIR/scryvane"

__say "installing the icon → $ICONDIR/scryvane.svg"
cp -f "$DEST/packaging/scryvane.svg" "$ICONDIR/scryvane.svg"

__say "installing the menu entry → $APPDIR/scryvane.desktop"
sed -e "s|^Exec=scryvane\$|Exec=$BINDIR/scryvane|" \
    -e "s|^Exec=scryvane --stop\$|Exec=$BINDIR/scryvane --stop|" \
    -e "s|server-8787.log|server-\$SCRYVANE_PORT.log|" \
    "$DEST/packaging/scryvane.desktop" > "$APPDIR/scryvane.desktop"
chmod 644 "$APPDIR/scryvane.desktop"

if command -q update-desktop-database
    update-desktop-database "$APPDIR" 2>/dev/null
end
if command -q gtk-update-icon-cache
    gtk-update-icon-cache -f -t "$PREFIX/share/icons/hicolor" 2>/dev/null
end

# ── autostart (optional) ────────────────────────────────────────────────────
if test $AUTOSTART -eq 1
    set -l AUTODIR "$HOME/.config/autostart"
    mkdir -p $AUTODIR
    sed -e "s|^Exec=scryvane\$|Exec=$BINDIR/scryvane|" \
        "$DEST/packaging/scryvane.desktop" | \
        sed -e "s|^\[Desktop Entry\]\$|[Desktop Entry]\nX-GNOME-Autostart-enabled=true|" \
        > "$AUTODIR/scryvane.desktop"
    __say "session autostart installed (skip with --no-autostart)"
end

# ── PATH check ──────────────────────────────────────────────────────────────
if not contains $BINDIR $PATH
    __warn "$BINDIR is not on your PATH — add it with:"
    echo "        fish_add_path $BINDIR"
end

echo
set_color green; echo "  ✓ $APP installed"; set_color normal
echo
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
