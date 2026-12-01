#!/usr/bin/env fish
# Scryvane — one-time setup so `git push` (and, if you want, every commit)
# reaches github.com/jackbashroot-boop/Scryvane without asking for a password.
#
#   fish scripts/setup-autopush.fish              # credentials only
#   fish scripts/setup-autopush.fish --hook       # + auto-push on every commit
#   fish scripts/setup-autopush.fish --ssh        # use an SSH key instead of a PAT
#
# The token is stored OUTSIDE any repository, in ~/.config/scryvane/github-token
# (mode 600), and is never written into .git/config or a remote URL — so it
# cannot be committed, screenshotted from `git remote -v`, or leak in a clone.

set -l token_file ~/.config/scryvane/github-token

function __need --argument-names cmd
    if not command -q $cmd
        echo "error: '$cmd' not found in PATH" >&2
        exit 1
    end
end

__need git

# ---------------------------------------------------------------- SSH mode ---
if contains -- --ssh $argv
    if not test -f ~/.ssh/id_ed25519
        ssh-keygen -t ed25519 -C "scryvane@(hostname)" -f ~/.ssh/id_ed25519 -N ""
    end
    git remote set-url origin git@github.com:jackbashroot-boop/Scryvane.git
    echo "SSH key ready. Add this public key to GitHub → Settings → SSH keys:"
    echo
    cat ~/.ssh/id_ed25519.pub
    echo
    echo "Then: git push -u origin main"
    exit 0
end

# ------------------------------------------------------------- PAT mode -----
if not test -f $token_file
    mkdir -p (dirname $token_file)
    echo "Paste the fine-grained PAT (Contents: read+write; add Workflows:"
    echo "read+write if you want the CI file pushed too), then press Enter:"
    read -s -l tok   # -s: no echo, so the token stays off the screen
    if test -z "$tok"
        echo "error: empty token" >&2
        exit 1
    end
    printf '%s' $tok > $token_file
    chmod 600 $token_file
    set -e tok
    echo "stored → $token_file (mode 600)"
else
    echo "using existing token file: $token_file"
end

# The helper body is POSIX sh (git runs it with /bin/sh), not fish — fish only
# has to hand the string over unchanged, hence the single quotes.
git config --global credential.helper '!f() { test "$1" = get || exit 0; echo username=x-access-token; echo "password=$(cat ~/.config/scryvane/github-token)"; }; f'

# Keep HTTPS pushes non-interactive and log-friendly.
git config --global credential.useHttpPath true
git config --global push.default simple

# --------------------------------------------------------- optional hook ----
if contains -- --hook $argv
    set -l hooks ~/.config/git/hooks
    mkdir -p $hooks
    printf '%s\n' \
        '#!/bin/sh' \
        '# Auto-push (installed by Scryvane scripts/setup-autopush.fish).' \
        '# Push failures never block a commit: you keep the work, git tells you.' \
        'branch=$(git symbolic-ref --short HEAD 2>/dev/null) || exit 0' \
        'case "$branch" in main|master) ;; *) exit 0 ;; esac' \
        'git rev-parse --abbrev-ref --symbolic-full-name @{u} >/dev/null 2>&1 || exit 0' \
        'git push --quiet || echo "warn: auto-push failed (commit kept locally)" >&2' \
        > $hooks/post-commit
    chmod +x $hooks/post-commit
    git config --global core.hooksPath $hooks
    echo "auto-push hook installed → $hooks/post-commit (main/master only)"
end

# --------------------------------------------------------- convenience ------
if not test -f ~/.config/fish/functions/gp.fish
    mkdir -p ~/.config/fish/functions
    printf '%s\n' \
        'function gp --description "git add -A, commit with a message, push"' \
        '    if test (count $argv) -eq 0' \
        '        echo "usage: gp \"commit message\"" >&2' \
        '        return 1' \
        '    end' \
        '    git add -A; and git commit -m "$argv[1]"; and git push' \
        'end' \
        > ~/.config/fish/functions/gp.fish
    echo "added fish function: gp \"message\"  → add, commit, push"
end

echo
echo "Done. Verify with:  git -C (pwd) push --dry-run"
