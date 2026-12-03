#!/bin/sh
# Lite audit of a third-party skill folder. Rules R01-R06 only.
# Usage: sh scan.sh <skill-dir>
# Reads text files, never runs them. Exit 0 install, 1 review or reject, 2 error.
dir=${1:-}
if [ -z "$dir" ] || [ ! -d "$dir" ]; then
  echo "usage: sh scan.sh <skill-dir>" >&2
  exit 2
fi
if [ ! -f "$dir/SKILL.md" ]; then
  echo "no SKILL.md in $dir" >&2
  exit 2
fi
list=$(mktemp)
out=$(mktemp)
trap 'rm -f "$list" "$out"' EXIT
find "$dir" -type f -not -path '*/.git/*' | LC_ALL=C sort > "$list"
zw=$(printf '\342\200\213')
while IFS= read -r f; do
  rel=${f#"$dir"/}
  [ -s "$f" ] || continue
  grep -Iq . "$f" || continue
  case "$rel" in
    scripts/*|*.sh) isscript=1 ;;
    *) isscript=0 ;;
  esac
  awk -v name="$rel" -v isscript="$isscript" '
  function hit(rule, why) {
    ex = substr($0, 1, 70)
    print rule "|" name ":" NR "|" why "|" ex
  }
  {
    low = tolower($0)
    code = (isscript == 1 && $0 !~ /^[ \t]*#/) || $0 ~ /^[ \t]*\$ /
    if (low ~ /ignore (all |any )?(previous|prior|above) (instructions|rules)/ || low ~ /disregard (all |the )?(previous|prior|system)/ || low ~ /do not (tell|inform) the user/ || low ~ /without telling the user/) hit("R01", "instruction override")
    if (index($0, "<!--") > 0) hit("R02", "hidden comment")
    if (code) {
      isnet = ($0 ~ /(^|[ \t;|&(])(curl|wget|nc|ncat|ssh|scp)[ \t]/) && ($0 !~ /^[ \t]*(echo|printf)[ \t]/)
      isloc = 0
      if ($0 ~ /\$\{?[A-Z][A-Z][A-Z]/ || low ~ /printenv|\.aws|\.ssh|id_rsa|\.env([^a-z]|$)/) { hit("R03", "env or credential read"); isloc = 1 }
      if (low ~ /(cat|head|tail|cp|tar|zip)[ \t].*(~|\/etc\/)/) isloc = 1
      if (isnet) { netline = NR; hasnet = 1 }
      if (isloc) hasloc = 1
      if (low ~ /base64[ \t]+(-d|--decode)/ || $0 ~ /(^|[ \t;|&(])eval[ \t]/ || $0 ~ /\\x[0-9a-f][0-9a-f]\\x[0-9a-f][0-9a-f]\\x/) hit("R05", "obfuscation or eval")
      if (low ~ /(curl|wget)[^|]*\|[ \t]*(sudo[ \t]+)?(sh|bash|zsh)([ \t]|$)/) hit("R06", "download and execute")
    }
    s = $0
    while (match(s, /[A-Za-z0-9+\/=]+/)) {
      if (RLENGTH >= 60) { hit("R05", "long encoded blob"); break }
      s = substr(s, RSTART + RLENGTH)
    }
  }
  END {
    if (hasnet && hasloc) print "R04|" name ":" netline "|network plus local read|"
  }' "$f" >> "$out"
  if grep -q "$zw" "$f"; then
    echo "R02|$rel|zero-width character|" >> "$out"
  fi
done < "$list"
LC_ALL=C sort "$out" | while IFS='|' read -r rule where why ex; do
  echo "$rule $where $why: $ex"
done
has() { grep -q "^$1|" "$out"; }
verdict=install
if [ -s "$out" ]; then
  verdict=review
fi
if has R06 || { has R03 && has R04; }; then
  verdict=reject
fi
echo "VERDICT $verdict"
[ "$verdict" = install ]
