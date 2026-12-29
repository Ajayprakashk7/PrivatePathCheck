# Changelog

## 0.1.0

- Explicit-path strict private-file metadata policy for Apple silicon macOS.
- Bounded native extended-security reference and device/file-ID inspection;
  local APFS ACL-capability and ownership checks.
- Descriptor-relative directory traversal, no leaf open or content access,
  strict ownership/mode/link checks and observed path revalidation.
- Redacted JSON and human reports, independent synthetic fixtures,
  installable CLI and prepared macOS regression CI.

- Recheck successful private path metadata snapshots across batches and revalidate volume policy at the end of each walk.
- Document bounded variable-attribute reference semantics and additional native ACL denial/alias and batch-race regressions.
