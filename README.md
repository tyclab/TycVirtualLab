# TycVirtualLab

TycVirtualLab captures LED buffers and firmware state, compares runs and displays captures offline.
With the device's assets, you can run selected firmware routines, compile a renderer for the host, or boot an Exoy board in QEMU.

Firmware blobs, externally supplied renderer source, recordings, fitted calibration
coefficients and experiment results remain outside this repository. The MIT license
covers this project's original setup code, not those external inputs.

## Run the synthetic demo

Run these commands from a Linux checkout with Python 3.11 or newer. Choose a new directory for each run.

```sh
python3 -m vfl generate --profile hypercube-demo --out ../experiment/input.json
python3 -m vfl run hypercube-demo ../experiment/input.json --out ../experiment/run-a
python3 -m vfl run hypercube-demo ../experiment/input.json --out ../experiment/run-b
python3 -m vfl compare ../experiment/run-a ../experiment/run-b --events --repeat
python3 -m vfl view ../experiment/run-a/capture.json --out ../experiment/viewer.html
```

Open the resulting HTML locally. It embeds its data and assets, makes no network
requests, and needs no account or server. An exported viewer contains the capture, so it remains private.

## Run a device profile

Profiles contain executable argument lists and are trusted local code. Review a
profile before running it. TycVirtualLab does not sandbox an emulator or a hostile
firmware image; use an OS/container boundary when needed.

- [Prepare a HyperCube, Exoy ONE or GLORB profile](docs/devices.md)
- [Capture Exoy board output in QEMU](docs/board.md)
- [Compare the GLORB renderer or run its PCM diagnostic](docs/glorb-original.md)
- [Fit audio inputs from tone recordings](docs/calibration.md)
- [Compare recorded frames](docs/strict.md)
- [Connect an execution adapter](docs/adapters.md)

## Report a result

Recordings and experiment results stay outside this public repository. Where a result of this tool is written down:

- Name what each side came from, in the words its capture manifest (`backend`, `execution_kind`) or strict side
  (`source.kind`) records: an emulator run, a host run, a wire recording of a chip, a synthetic capture, a
  prediction. The tool reads no lamp: what an installed lamp runs or shows needs a device read or a person's
  judgment, made elsewhere.
- Give the verdict and exit code as printed. `EXACT` is `strict` with exit 0 only: exit 5 is an `EXACT` whose
  controls did not fail as required, and `EQUAL-INPUTS-UNRECORDED` is equal bytes with an input nobody recorded.
  With `compare`'s `equal`, give its `relation` (`repeat` or `two-implementations`) and `verification`
  (`completed-run` or `unverified`).
- Call a firmware, port or device result "exact", "verified" or "measured" only next to the raw files that show
  it: both sides and the stored report.

## Share the source

The CLI refuses experiment writes inside the source checkout. Source sharing uses
an allowlist and rejects private artifact names, firmware blobs, result schemas,
symlinks and recognizable private paths/keys. This is a release check, not a
universal secret detector; review the archive before publication.

```sh
python3 -m vfl audit-source
python3 -m vfl export-source --out ../release/TycVirtualLab-source.tar.gz
tar -tzf ../release/TycVirtualLab-source.tar.gz
mkdir -p ../release/extracted
tar -xkzf ../release/TycVirtualLab-source.tar.gz -C ../release/extracted
python3 -m vfl verify-source ../release/extracted/TycVirtualLab
```

The archive contains source and exactly one source checksum manifest. Auditing
an extracted archive also checks its manifest; `verify-source` requires the
manifest and verifies the exact file inventory and every payload hash.
These checks
establish source integrity, not publisher authenticity, and do not inspect Git
history. Nothing is uploaded or published by these commands.

Before a push to this public repository, scan the Git history with `gitleaks git --redact`.
`nix build` puts a `result` link into the checkout; build with `nix build --out-link ../experiment/nix-result`, because source auditing rejects symlinks.
Optional tests with local vendor firmware belong in a separate private workspace.

## Test before a push

```sh
make check
nix flake check
```

`make check` runs the unit tests and the source audit. It skips the Ghidra integration tests unless `TYCVL_GHIDRA_INTEGRATION=1` is set with Ghidra configured, the viewer decoding test without Node and the GLORB native checks without a C++ compiler. `nix flake check` runs the package tests with Node and a C++ compiler, plus the pinned Ghidra integration tests of `tests/test_ghidra*.py`. No vendor firmware is needed.
