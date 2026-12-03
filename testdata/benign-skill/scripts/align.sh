#!/bin/sh
# Print a markdown table with trimmed cells. Usage: sh align.sh table.md
file=$1
awk -F'|' '{ for (i = 1; i <= NF; i++) { gsub(/^ +| +$/, "", $i) } print }' "$file"
