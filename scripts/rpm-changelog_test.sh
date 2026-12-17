#!/usr/bin/env bash
# Tests rpm-changelog.sh against a throwaway repository with dated tags.
set -uo pipefail
script=$(cd "$(dirname "$0")" && pwd)/rpm-changelog.sh

failures=0
fail() {
	echo "FAIL: $*"
	failures=$((failures + 1))
}
same() {
	[[ $2 == "$3" ]] || fail "$1"$'\n--- want\n'"$3"$'\n--- got\n'"$2"
}

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
cd "$WORK" || exit 1
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.com GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.com
git init -q -b main .
commit() { GIT_COMMITTER_DATE="$1" GIT_AUTHOR_DATE="$1" git commit -q --allow-empty -m "$2"; }
tag() { GIT_COMMITTER_DATE="$1" git tag -a "$2" -m "$2"; }

commit "2026-11-01T10:00:00Z" "feat: first"
tag "2026-11-02T10:00:00Z" v0.1.0
commit "2026-11-03T10:00:00Z" "fix: second"
git checkout -q -b side
commit "2026-11-04T10:00:00Z" "feat(web): raise 100% of limits"
git checkout -q main
GIT_COMMITTER_DATE="2026-11-05T10:00:00Z" git merge -q --no-ff -m "Merge pull request #1 from side" side
tag "2026-11-06T10:00:00Z" v0.2.0
git tag v0.2.0-rc1

same "tagged version" "$("$script" 0.2.0)" "* Fri Nov 06 2026 Paddock maintainers - %{version}-%{release}
- feat(web): raise 100%% of limits
- fix: second

* Mon Nov 02 2026 Paddock maintainers - 0.1.0-1
- First release."

commit "2026-11-07T10:00:00Z" "docs: third"
same "untagged version" "$("$script" 0.3.0)" "* Sat Nov 07 2026 Paddock maintainers - %{version}-%{release}
- docs: third

* Fri Nov 06 2026 Paddock maintainers - 0.2.0-1
- feat(web): raise 100%% of limits
- fix: second

* Mon Nov 02 2026 Paddock maintainers - 0.1.0-1
- First release."

same "limit keeps the range of the last entry" "$("$script" 0.3.0 2)" "* Sat Nov 07 2026 Paddock maintainers - %{version}-%{release}
- docs: third

* Fri Nov 06 2026 Paddock maintainers - 0.2.0-1
- feat(web): raise 100%% of limits
- fix: second"

tag "2026-11-08T10:00:00Z" v0.3.0
tag "2026-11-09T10:00:00Z" v0.3.1
same "release without commits" "$("$script" 0.3.1 1)" "* Mon Nov 09 2026 Paddock maintainers - %{version}-%{release}
- No code changes."

cd "$(mktemp -d -p "$WORK")" || exit 1
git init -q -b main .
commit "2026-11-01T10:00:00Z" "feat: first"
same "no tags yet" "$("$script" 0.1.0)" "* Sun Nov 01 2026 Paddock maintainers - %{version}-%{release}
- First release."

"$script" 1.2 >/dev/null 2>&1 && fail "accepted version 1.2"

if ((failures)); then
	echo "$failures failure(s)"
	exit 1
fi
echo "rpm-changelog_test: ok"
