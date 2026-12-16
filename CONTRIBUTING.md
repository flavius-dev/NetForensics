# Contributing

Thank you for your interest in NetForensics.

1. Read [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).
2. Open an issue describing the change before large pull requests.
3. Keep changes small and focused; include tests (`pytest`) and pass `ruff check`.
4. Never include real network captures or personal data. Use synthetic fixtures only.
5. Do not describe a feature as implemented unless it is implemented and tested.
6. Detection rules must document their logic, thresholds, limitations and
   false-positive scenarios, and ship with positive and negative tests.

By contributing you agree that your contributions are licensed under the
Apache License 2.0.
