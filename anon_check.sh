#!/usr/bin/env bash
# anon_check.sh -- residual-identifier scan for this repository. Run from the repository root.
#   ANON_TERMS=/path/outside/repo/anon_terms.txt ./anon_check.sh
# anon_terms.txt (kept OUTSIDE the repository, never committed) holds one extended regex per line:
# author names, logins, e-mail local parts, affiliation names and abbreviations, local folder names.
# Output: one line per group "<group> <text-hits> <binary-file-hits>". Every number must be 0 before upload.
set -u
TERMS="${ANON_TERMS:-../anon_terms.txt}"
if [ -s "$TERMS" ]; then P1="$(grep -v '^\s*#' "$TERMS" | sed '/^\s*$/d' | paste -sd'|')"; else echo "WARNING: no $TERMS - identity group P1 not checked"; P1='a^'; fi
P2='C:\\Users\\|[A-Z]:\\[0-9]{2}_|\\AppData\\|AppData/Local|/sessions/|/mnt/[cd]/|/Users/[a-z]'
P3='192\.168\.[0-9]{1,3}\.[0-9]{1,3}'
P4='/home/kali|kali@|\.ssh/|tlcp_lab_checker|cryptoimpl_kali|id_ed25519|\bid_rsa\b|BEGIN OPENSSH PRIVATE KEY|StrictHostKeyChecking=no'
P5='CLAUDE\.md|MEMORY\.md|\.auto-memory|\bclaude\b|anthropic|交接_|handoff'
P6='\b172\.(1[6-9]|2[0-9]|3[01])\.[0-9]{1,3}\.[0-9]{1,3}|\b10\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}'
X="--exclude=ANONYMIZATION_REPORT.md --exclude=anon_check.sh"
for n in 1 2 3 4 5 6; do
  [ $n = 6 ] && echo "-- P6 is informational (synthetic/Docker-bridge addresses, allow-listed; not required to be 0):"
  eval p=\$P$n
  t=$(grep -rIiEo "$p" . $X | wc -l)
  b=$(grep -rlaiE "$p" . $X | while read -r f; do grep -qI . "$f" 2>/dev/null || echo "$f"; done | wc -l)
  echo "P$n $t $b"
done
echo "N  $(find . \( -iname '*claude*' -o -iname '*memory*' -o -iname '*交接*' -o -name '.git' -o -name '.ssh' -o -iname '*keymap*' -o -name 'automotive' -o -name '*.tgz' -o -name '*.tar.gz' -o -name '*.tar.xz' \) | wc -l)"
echo "K  $(grep -rlE 'BEGIN (EC |RSA |ENCRYPTED |)PRIVATE KEY' . | while read -r f; do [ -f "$(dirname "$f")/TEST_ONLY.txt" ] || echo "$f"; done | wc -l)"
