# PrivatePathCheck

**Check more than chmod 0600 without opening a credential file.**

On macOS, owner-only Unix mode bits do not rule out an inherited extended ACL.
PrivatePathCheck applies a deliberately strict, read-only private-file policy to
explicitly named files under an existing private directory. It reads metadata
only and **never opens or reads the files being checked**. It reports by index,
not by path, and never modifies permissions or credentials.

[Why this is needed and related tools](docs/RESEARCH.md) describes documented
application security problems, existing alternatives and the narrow gap this
tool fills. It is not an effective-access evaluator or a general security scanner.

## Requirements and installation

Apple silicon macOS (arm64), Python 3.10+, an unprivileged local user, and a
local APFS volume that supports extended ACLs and honors ownership. Other
platforms and unsupported volumes fail closed. Only macOS 27.3.1 arm64 has
been locally verified initially; standard macOS CI is prepared, not yet run.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
privatepathcheck --help
privatepathcheck --version
```

Source install may obtain setuptools (build-time only); the package has
no runtime dependencies. A trusted built wheel can be installed offline
using `python -m pip install --no-index --no-deps /path/to/privatepathcheck-0.1.0-py3-none-any.whl`.
From the source directory, `python3 -B privatepathcheck.py --help` is also supported.

## Try it with synthetic data

```sh
sh examples/demo.sh
```

The demo creates a disposable private directory and empty synthetic file,
checks it, then attaches an ACL to that fixture and verifies that the
checker fails despite its owner-only mode. It does not use your credentials.

## Inspect explicitly selected files

Choose an existing trusted private directory that contains the files.
Supply an exact absolute root without symlink components, and each relative
file path below it. Names in the command line can be sensitive; never pass
credential values as names or arguments.

```sh
privatepathcheck --root /absolute/private-directory \
  --file credential-a.json --file nested/credential-b --json
```

The directory and file names above are placeholders. No defaults, home-directory
scanning, recursion, credential discovery, or content reads are performed.
A report refers to `ordinal: 1` and `ordinal: 2` in the supplied order.

### Policy

- Root and descendant directories: current-user ownership, mode 0700 or 0500,
  no extended ACL metadata.
- File: current-user ownership, singly linked regular file, mode 0600 or 0400,
  no extended ACL metadata. Other modes, symlinks, special files and hard
  links are rejected.
- Ancestors above the explicit private root: directory-only, no symlinks,
  ownership by root or the current user, no group/other write bits. Their
  ACLs are **outside the contract**; choose the private root only within
  a trusted surrounding namespace. Ordinary home parent permissions are
  not treated as the private-directory policy.
- No volume crossings below the root. Unknown volume/ACL metadata, malformed
  native results and detected path changes produce an incomplete result.
- Path traversal uses directory descriptors, no-follow metadata queries,
  native device/inode binding and repeated observed metadata checks. For a
  batch, a final metadata-only walk compares accepted private-path snapshots
  after all explicit inputs have been checked. Volume policy is checked at
  both ends of each path walk. It is not atomic, doesn't prevent later changes and cannot detect all races.
- Any reported extended ACL metadata, including an apparently harmless deny
  entry, fails this strict policy. It does not establish who has access.
  Do not remove an ACL automatically based on this report.

### Exit codes

| Code | Meaning |
|---:|---|
| 0 | Every explicit path met the strict observed metadata policy. |
| 1 | At least one policy violation was found. |
| 2 | Some evidence was incomplete, unavailable, changed, unsupported or invalid. Never interpret as a pass. |

JSON schema version 1 exposes status, attempted path count and findings with
static codes, ordinal, component and depth (where applicable). Depth is relative
to the named boundary for root/directory/file findings; ancestor depth counts
absolute path components. A path is not traversed deeper after a blocking
component. Code 2 takes precedence if any path is incomplete. The
report omits actual filenames, UIDs, device/inode IDs, ACL principals and bytes.

Use the ordinal to identify the affected path locally. Review its ownership,
mode, extended ACL and ancestor configuration with an authorized administrator.
Do not blindly remove intentional ACLs or treat a successful report as a
guarantee of confidentiality. Rotate credentials if credible evidence of
past exposure exists, independently of this checker.

## Important limits

A pass is not proof of absence of exposure: effective ACE evaluation, ACLs
above the designated root, root/admin access, same-user processes, previously
opened descriptors, copies, backups, synchronized or cloud-held content,
history, cryptographic strength and remote mounts are not covered.
Do not use on untrusted or actively changing directories or run with sudo.
The tool makes no network requests; do not supply a network-mounted path.

See [security](SECURITY.md), [contribution guidance](CONTRIBUTING.md) and
[research](docs/RESEARCH.md). The project makes no claims of popularity,
guaranteed security or universal uniqueness.
