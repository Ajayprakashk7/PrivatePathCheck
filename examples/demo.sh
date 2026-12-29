#!/bin/sh
# A disposable fixture only; never touch real credentials.
set -eu
cd "$(dirname "$0")/.."
umask 077
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT HUP INT TERM
root=$(cd "$tmp" && pwd -P)
: > "$root/fixture"
chmod 600 "$root/fixture"
python3 -B privatepathcheck.py --root "$root" --file fixture
/bin/chmod +a 'everyone allow read' "$root/fixture"
/bin/chmod 600 "$root/fixture"
rc=0
python3 -B privatepathcheck.py --root "$root" --file fixture || rc=$?
test "$rc" -eq 1
echo 'Demo PASS: clean fixture=0; ACL metadata with mode 0600=1.'
