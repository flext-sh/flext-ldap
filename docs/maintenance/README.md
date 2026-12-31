# Documentation Maintenance

<!-- TOC START -->

- [Owned surfaces](#owned-surfaces)
- [Rules](#rules)
- [See also](#see-also)

<!-- TOC END -->

Documentation maintenance of this repository is owned by the flext-infra docs
engine and the canonical Make verbs, not by in-repository maintenance scripts.

## Owned surfaces

- `make check` validates the documentation as part of the repository gate.
- `flext-infra docs audit` reports broken links, forbidden terms and invalid
  Python fences.
- `flext-infra docs fix` publishes the owner's repairs (table of contents,
  Markdown fences).
- `flext-infra docs validate` checks the documentation structure.
- `flext-infra docs build` builds the MkDocs site.

## Rules

- Every Markdown code block follows the same FLEXT rules as the source it
  documents: canonical imports through the package `__init__` exports, current
  public API, no test doubles.
- Data samples (LDIF, ACL dialect strings, shell output) use a non-Python fence
  language so they are never validated as Python.
- Generated pages are never edited by hand; change their owner and regenerate.

## See also

- [FLEXT development guide](../guides/development.md)
- [FLEXT troubleshooting](../troubleshooting.md)
