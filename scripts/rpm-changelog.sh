#!/usr/bin/env bash
# Prints the RPM %changelog entries for VERSION from the git tags reachable from HEAD,
# newest first: one entry per release tag, listing its commit summaries without merges.
# Usage: scripts/rpm-changelog.sh VERSION [LIMIT]
#   VERSION  version being built, for example 0.1.0; untagged versions list commits since the last tag
#   LIMIT    most entries to print (default 20)
set -euo pipefail
export LC_ALL=C

version=${1:?usage: rpm-changelog.sh VERSION [LIMIT]}
limit=${2:-20}
if [[ ! $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
	echo "version must look like 1.2.3, got $version" >&2
	exit 2
fi

mapfile -t tags < <(git tag --merged HEAD --list 'v*' --sort=-v:refname | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' || true)

# refs holds each entry's end point, newest first; HEAD stands in for an untagged version.
refs=()
[[ " ${tags[*]} " == *" v$version "* ]] || refs=(HEAD)
refs+=("${tags[@]}")

entry() {
	local ref=$1 prev=$2 label day subjects
	if [[ $ref == HEAD ]]; then
		day=$(git log -1 --format=%cd --date=format:'%a %b %d %Y' HEAD)
	else
		day=$(git for-each-ref --format='%(creatordate:format:%a %b %d %Y)' "refs/tags/$ref")
	fi
	label=${ref#v}-1
	[[ $ref == HEAD || $ref == "v$version" ]] && label='%{version}-%{release}'
	echo "* $day Paddock maintainers - $label"
	if [[ -z $prev ]]; then
		echo "- First release."
		return
	fi
	# rpm expands % in the changelog as a macro.
	subjects=$(git log --no-merges --format='- %s' "$prev..$ref" | sed 's/%/%%/g')
	echo "${subjects:-- No code changes.}"
}

for ((i = 0; i < ${#refs[@]} && i < limit; i++)); do
	((i > 0)) && echo
	entry "${refs[i]}" "${refs[i + 1]:-}"
done
