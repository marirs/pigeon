# Making a release

For the maintainer. Pushing a version tag builds the files, signs their checksums and leaves a draft on GitHub. Nobody sees it until you publish it.

## The signing key, once

The key signs `SHA256SUMS` in every release, and a tag without it stops in the first job. Run these from the top folder of the repository:

```bash
mkdir -p -m 700 ~/.minisign
minisign -G -E -W -p packaging/minisign.pub -s ~/.minisign/pigeon.key
gh secret set MINISIGN_KEY --repo marirs/pigeon < ~/.minisign/pigeon.key
```

`-E` makes an Ed25519 key, which every version of minisign reads. Without it, minisign 2 makes a kind that 0.12 and older cannot use, and those are what Ubuntu ships. Older versions have no `-E` and make Ed25519 keys anyway.

`-W` makes a key without a password, because the workflow has nobody to type one. Anyone who can read the file can sign as Pigeon: keep a copy somewhere safe and offline, and never commit it. Commit the public half, `packaging/minisign.pub`.

## Each release

1. Set `version` in `Cargo.toml` and give `CHANGELOG.md` a section with the same number. The workflow refuses a tag that differs from either.
2. Merge that to `master` with CI passing.
3. Tag it and push the tag:

   ```bash
   git tag -a v0.1.0 -m "Pigeon 0.1.0"
   git push origin v0.1.0
   ```

4. Read the draft on GitHub, check a file with the commands at the end of its text, and publish it.
