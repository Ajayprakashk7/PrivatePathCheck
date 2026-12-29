# Contributing

Run only the included synthetic fixtures as an ordinary user on Apple
silicon macOS. No actual credential file, secret store, home-directory
inventory or production data should be used in tests.

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
sh examples/demo.sh
```

Preserve descriptor-relative no-follow metadata checks, static redacted
diagnostics, zero runtime dependencies, and no opening or reading of
checked regular files. Do not turn checks into automatic chmod/ACL edits
or effective ACL-evaluation guesses. Add synthetic regression tests for
reported bugs. Test unsupported API behavior explicitly.

Build locally using a trusted packaging environment:

```sh
python -m pip install build
python -m build
```

For an offline build, preinstall a compatible trusted setuptools (77+)
and build frontend, then run `python -m build --no-isolation`. Keep build
artifacts untracked; do not upload without authorization. Review metadata
and license files. Only claim platforms actually tested.
