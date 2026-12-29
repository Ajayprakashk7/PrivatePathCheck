# Real-world problem and scope

The source application Alcove documents that a macOS file can inherit an
extended ACL even after owner-only chmod, and therefore clears unexpected ACLs
before writing its credentials. See [Alcove security design](https://github.com/georgetown-mdi/alcove/blob/main/docs/SECURITY_DESIGN.md)
and [credential storage specification](https://alcoveproject.org/docs/spec/CREDENTIAL_STORAGE).
This is a documented application-security concern, not a claim that current
Alcove versions are vulnerable.

Apple's [shell-script security guidance](https://developer.apple.com/library/archive/documentation/OpenSource/Conceptual/ShellScripting/ShellScriptSecurity/ShellScriptSecurity.html)
describes ACL evaluation in addition to POSIX permission bits. The Apple-distributed
[OpenSSH authfile implementation](https://github.com/apple-oss-distributions/OpenSSH/blob/main/openssh/authfile.c)
illustrates a private-key permission check based on owner UID and mode bits.
That specific check is not a general ACL privacy audit. No OpenSSH security
vulnerability or exploitable exposure is asserted here.

## Related tools

- [dev-cli SSH key doctor](https://github.com/daviddwlee84/dev-cli/blob/main/docs/guides/ssh-hosts.md)
  provides sophisticated metadata diagnostics, including path and permission checks,
  specifically for SSH configuration and keys; it can also perform reviewed
  repairs. Use that if SSH lifecycle management is your primary need.
- [looptender doctor](https://github.com/looptender/looptender/blob/main/docs/diagnostics.md)
  checks ACL metadata in its own runtime files and explicitly distinguishes
  metadata presence from effective access.
- [acltool](https://github.com/ptrrkssn/acltool) and
  [acl-tools-osx](https://github.com/morgant/acl-tools-osx) are general ACL
  inspection/manipulation utilities. Native macOS ACL tools also already exist.
- [hkdfguard-native-mac](https://github.com/runsecure/hkdfguard-native-mac)
  provides strict permission checks as part of its own cryptographic operations.

PrivatePathCheck's narrow contribution is a standalone, read-only contract for
explicit user-supplied **arbitrary** private files below an independently
chosen private root, combining ownership, mode, link, ACL metadata and
path-chain consistency checks with privacy-safe ordinal reports and no
credential-content access. It need not be used for SSH or any particular
application. Its deliberately conservative ACL-presence rule is not an
effective-permission engine, nor a replacement for the alternatives.
This comparison is not exhaustive and does not claim unique invention.

## Implementation references

- [Apple XNU getattrlist manual](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/getattrlist.2)
  documents descriptor-relative metadata lookups, returned attribute flags,
  variable-length references and capability queries.
- [Darwin sys/attr.h](https://github.com/apple/darwin-xnu/blob/main/bsd/sys/attr.h)
  defines attributes and response layouts. The SDK installed on the
  development Mac was checked against the constants.
- [Apple secure file operations](https://developer.apple.com/library/archive/documentation/Security/Conceptual/SecureCodingGuide/Articles/RaceConditions.html)
  explains pathname race risks and descriptor-based operations.

The implementation uses a bounded Darwin attribute header requesting only
device, file ID, returned attributes and extended-security reference metadata.
The extended-security request is variable-length, but the supplied buffer
ends before its variable data; it does not receive or print ACL principal
entries. The [XNU packer](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/vfs/vfs_attrlist.c)
explains the zero-length packed reference behavior when ACL data is absent
or unsupported. This is why the tool also requires supported local APFS
with advertised extended-security capability and explicitly bounds the
meaning of a pass to the observed metadata interface. Source comparisons are
for research; the implementation is original.
