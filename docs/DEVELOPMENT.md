# Development

## Everyday commands (from the repository root)

```powershell
.\.venv\Scripts\python.exe -m pytest              # all tests (GUI tests run headless)
.\.venv\Scripts\python.exe -m ruff check .        # lint
.\.venv\Scripts\python.exe -m ruff format .       # format
.\.venv\Scripts\python.exe -m netforensics        # run the app
```

Linux: replace `.\.venv\Scripts\python.exe` with `.venv/bin/python`.

## Using a throwaway data directory

```powershell
$env:NETFORENSICS_DATA_DIR = "D:\NetForensicsData-dev"
.\.venv\Scripts\python.exe -m netforensics
```

## Demo capture

`scripts/make_demo.py OUTPUT.pcap` writes the capture used in the
[user guide](USER_GUIDE.md). It builds frames with `tests/capture_factory.py`;
`tests/test_demo.py` checks that it still raises the findings the guide names.

## Conventions

- Code, identifiers, comments, docs and commit messages in English.
- Typed Python, dataclasses for value objects, no global mutable state.
- No Qt imports outside `desktop/` and `app/`.
- Every schema change is a new numbered migration; never edit an applied one.
- Every detection rule needs positive and negative tests.
- Never commit real captures, databases, logs or secrets (see `.gitignore`).
  Test captures must be synthetic and generated for the test.

## Commits

Small commits with prefixes: `feat:`, `fix:`, `refactor:`, `test:`, `docs:`,
`security:`, `build:`. Nothing is pushed to GitHub without the owner's approval.
