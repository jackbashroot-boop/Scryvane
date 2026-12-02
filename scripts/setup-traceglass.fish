#!/usr/bin/env fish
# Give a TraceGlass checkout its own Python environment, so Scryvane can run
# its real CLI verbs instead of reporting "missing Python dependencies".
#
#   fish scripts/setup-traceglass.fish [path-to-checkout]
#
# Without an argument this looks at $SCRYVANE_TRACEGLASS_DIR, then
# ~/Traceglass, then ../Traceglass beside the Scryvane checkout.
#
# Nothing here is privileged: it creates one virtualenv inside the checkout and
# installs that checkout's own declared dependencies into it. It does not touch
# TraceGlass's vault, its approval tokens, or any setting of yours.

set -l here (status dirname)
set -l root (realpath $here/..)

function __say -a msg
    set_color -o cyan
    echo -n "traceglass » "
    set_color normal
    echo $msg
end

set -l checkout ""
if set -q argv[1]
    set checkout $argv[1]
else if set -q SCRYVANE_TRACEGLASS_DIR
    set checkout $SCRYVANE_TRACEGLASS_DIR
else if test -d ~/Traceglass
    set checkout ~/Traceglass
else if test -d $root/../Traceglass
    set checkout $root/../Traceglass
end

if test -z "$checkout"
    __say "no TraceGlass checkout found."
    __say "pass one: fish scripts/setup-traceglass.fish ~/path/to/Traceglass"
    exit 1
end

set checkout (realpath $checkout)
if not test -f $checkout/pyproject.toml
    __say "$checkout does not look like a TraceGlass checkout (no pyproject.toml)."
    exit 1
end

__say "checkout: $checkout"

set -l python (command -v python3)
if test -z "$python"
    __say "python3 is not on PATH. Install Python 3.10+ and try again."
    exit 1
end
__say "interpreter: $python ("(python3 -V 2>&1)")"

if not test -x $checkout/.venv/bin/python
    __say "creating $checkout/.venv ..."
    $python -m venv $checkout/.venv
    or begin
        __say "could not create the virtualenv (needs the venv module)."
        exit 1
    end
else
    __say ".venv already exists — reusing it."
end

__say "installing TraceGlass and its dependencies (this pulls a few wheels) ..."
$checkout/.venv/bin/python -m pip install --quiet --upgrade pip
$checkout/.venv/bin/python -m pip install --quiet -e $checkout
or begin
    __say "dependency install failed — see the output above."
    exit 1
end

# NB: `version` is a read-only fish special variable — do not reuse that name.
set -l tg_version ($checkout/.venv/bin/python -m traceglass version 2>&1)
set -l tg_status $status
if test $tg_status -ne 0
    __say "the CLI still will not start:"
    echo $tg_version | tail -5
    exit 1
end

__say "ok — $tg_version"
__say ""
__say "Next: in Scryvane press Reconnect (or run: curl -s -X POST"
__say "  -H \"X-Scryvane-Token: <token>\" -d '{}' http://127.0.0.1:8787/api/reconnect)"
__say "Its version and scan tiles appear; scans and the web UI stay gated by"
__say "TraceGlass's master password and five-minute approval token — that is"
__say "by design, and Scryvane does not bypass it."
