#!/usr/bin/env bash
# Reads changed paths (one per line) on stdin, relative to the repository
# root, which must be the current directory. Prints "true" when the change
# is docs-only, otherwise "false" (issue #126, used by .github/workflows/ci.yml).
#
# Docs-only: every path is a *.md file under docs/ or in the repository root
# (README.md, AGENTS.md, CLAUDE.md), and still exists. Nothing else counts:
# other files under docs/, the workflow file, packaging/, test READMEs and
# all code run the full jobs. Fails safe: no paths at all prints "false".
#
# No test reads these files. packaging/build-deb.sh, which the `deb` job
# runs, copies README.md and docs/DESIGN.md into the .deb: their text cannot
# break the build, but a missing file does, so a deleted (or renamed) file
# runs everything.
set -eu

n=0
while IFS= read -r path || [ -n "$path" ]; do
	[ -n "$path" ] || continue
	n=$((n + 1))
	case "$path" in
	docs/*.md) ;;
	*/*) echo false; exit 0 ;;
	*.md) ;;
	*) echo false; exit 0 ;;
	esac
	[ -f "$path" ] || { echo false; exit 0; }
done
if [ "$n" -eq 0 ]; then
	echo false
else
	echo true
fi
