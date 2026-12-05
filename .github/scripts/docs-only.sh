#!/usr/bin/env bash
# Reads changed paths (one per line) on stdin. Prints "true" when the change
# is docs-only, otherwise "false" (issue #126, used by .github/workflows/ci.yml).
#
# Docs-only: every path is under docs/, or is a *.md file in the repository
# root (README.md, AGENTS.md, CLAUDE.md). Nothing else counts: the workflow
# file, packaging/, test READMEs and all code run the full jobs. Fails safe:
# no paths at all prints "false".
#
# No test reads docs/ or *.md. packaging/build-deb.sh copies README.md and
# docs/DESIGN.md into the .deb, but CI does not build the package.
set -eu

n=0
while IFS= read -r path; do
	[ -n "$path" ] || continue
	n=$((n + 1))
	case "$path" in
	docs/*) ;;
	*/*) echo false; exit 0 ;;
	*.md) ;;
	*) echo false; exit 0 ;;
	esac
done
if [ "$n" -eq 0 ]; then
	echo false
else
	echo true
fi
