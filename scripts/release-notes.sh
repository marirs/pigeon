#!/usr/bin/env bash
#
# Print the text of a GitHub release: the version's section of CHANGELOG.md, and
# how to check the files.
#
# usage: release-notes.sh <version>

set -euo pipefail

version="${1:?usage: release-notes.sh <version>}"
root="$(cd "$(dirname "$0")/.." && pwd)"

section="$(awk -v heading="## $version" '
    index($0, heading) == 1 { found = 1; next }
    found && /^## /         { exit }
    found                   { print }
' "$root/CHANGELOG.md")"

if [ -z "$section" ]; then
    echo "CHANGELOG.md has no section for $version" >&2
    exit 1
fi

# A link in the changelog is relative to the repository, and a release page is not
# in it.
printf '%s\n' "$section" \
    | sed "s#](docs/#](https://github.com/marirs/pigeon/blob/v$version/docs/#g"

cat <<'NOTES'

## Checking the files

```sh
minisign -Vm SHA256SUMS -p minisign.pub
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify pigeon-*.tar.gz --repo marirs/pigeon
```

The first shows that the checksums are the ones the maintainer's key signed.
Compare `minisign.pub` with `packaging/minisign.pub` in the repository. The second
shows that a file arrived whole, and the third that this repository's release
workflow built it.
NOTES
