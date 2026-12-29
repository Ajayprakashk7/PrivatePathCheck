# Security boundaries

PrivatePathCheck is an explicit-path local metadata diagnostic, not an
enforcement mechanism, vulnerability scanner, secret finder or effective
access decision engine. It does not execute external commands, read files
being checked, enumerate private roots, collect tokens, or modify anything.
The demonstration and test suite alone create and modify synthetic fixtures.

The native request includes the variable extended-security attribute and
uses a bounded fixed-header buffer associated with the observed device/inode.
Only the attribute reference (returned bits, offset and required length) is
copied into this buffer, not ACL entries or file bytes. On supported APFS,
a zero-length absent extended-security reference is accepted as observed
absence; the interface does not independently encode every per-object
unsupported-versus-absent condition. Native failures and other malformed or
unavailable metadata are incomplete.
Directory descriptors are opened only for traversal and metadata access.
A supported local APFS root with the advertised extended ACL capability
is required; ignored ownership, unknown metadata or volume crossings fail
closed. Absence of ACL metadata returned by this supported interface is
accepted only within this policy; it is not a cross-platform effective-access
test. Present metadata fails conservatively without interpreting allow/deny,
inheritance flags, principal identity or group membership.

Absolute root and relative file paths must be supplied independently and
must be trusted. The outer directory chain is checked for observed directory
ownership, non-writeability by group/others and symlinks, but **outer ACLs
are not evaluated**. The selected root is a trust boundary, not a sandbox.
The checker does not validate actual content, network/backup copies, other
processes, admin/root access or future state. Repeated descriptor metadata observations, per-walk volume rechecks and a
final batch recheck detect many inconsistencies, not every race. A path can
still change after its own final observation. This is not an
atomic audit, and filesystem calls can block; only provide trusted local
paths. Supply no real secret values in command line arguments.

JSON and human reports contain static codes and ordinals, not the input paths
or ACL principals. Error arguments and OS exception details are suppressed.
Shell history, command execution logs and process argument listings may
still expose input filenames; choose an appropriate private environment.
Never share real credentials, original file paths, ACL entries or screenshots
when reporting bugs. Use synthetic fixtures.

Report security issues privately through the repository's private reporting
feature if enabled. Otherwise ask for a private contact method, without
public exploit details, actual credentials or other private information.
