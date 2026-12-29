# Contributing

This repository is evidence-first: a finding is only part of the project once
it is reproducible from a fresh clone.

## Ground rules

1. **Evidence over prose.** Cite an address, byte range, hash, or command.
2. **Label inferences.** If something comes from a log string or a pattern
   rather than bytes/IDA, say so.
3. **No untested flashing instructions.** Do not add flashing, unbricking or
   hardware procedures unless they were actually executed and documented.
4. **Do not hand-edit inputs or generated artifacts** under `firmware/` and
   `verification/`. Regenerate the index with `make index` and the evidence
   files with `make check-all` instead.
5. **No secrets** (keys, tokens, pairing data, personal device dumps).

## Setup and checks

Needs Python 3.10+, `make`, and a C11 compiler. Optional: `ffmpeg` for WAV
prompts, `cryptography` for the Elevoc AES-CTR model.

```sh
make test             # C host tests + Python unittest suite + tool self-tests
make verify-fidelity # provenance tag + original-byte hash gate
make check            # test + verify-fidelity
make check-all       # check + end-to-end OTA selftest + crypto scan
make index            # rebuild function_index.json + ledger.json
```

All checks must pass. `make check-all` regenerates
`verification/evidence/*.json`; commit those files if their contents changed.

## Adding a C reconstruction

1. Add the function under `src/` with a provenance tag naming the original
   address and decompiler symbol:

   ```c
   /* @provenance RVA 0x2C0101B0 sub_2C0101B0 */
   ```

2. Keep MMIO addresses and RAM state slots as named constants in
   `include/nb/lowlevel.h`, and preserve the original register-access and
   critical-section sequences.
3. Add a host test in `tests/test_lowlevel.c`.
4. Run `make check`; `tools/verify_fidelity.py` rejects duplicate tags, unknown
   addresses, wrong symbol names, or byte-hash mismatches.

## Adding a Python tool or test

- Tools live in `tools/` and must work both as `python3 tools/<tool>.py` and as
  `python3 -m tools.<tool>`.
- Resolve repository paths through `tools/nb_common.py`; never hardcode
  machine-specific paths.
- Prefer the standard library; add optional dependencies to `pyproject.toml`.
- Add tests to `tests/test_tools.py` (plain `unittest`).

## Documentation and third-party code

- Research reports live in `docs/`; superseded reports go to `docs/history/`
  with a banner. Keep numbers consistent between `README.md` and the reports.
- Use repository-relative paths in commands.
- `third_party/besota/` is an unmodified GPL-3.0 snapshot of
  `nnonickreal/besota`; do not modify it in mixed commits.
