# Connect an execution adapter

An adapter reads a request and writes a capture. Use the [request and response examples](contract.json) and the [synthetic external adapter](../vfl/demo_adapter.py) when building a profile.

Profile and asset keys are closed sets: use their `metadata` objects for private
annotations, and `backend.options` for adapter-specific configuration.
Keep effect selection, palette, brightness, speed and other experiment settings in `profile.settings`; `backend` options are not part of `experiment_sha256`, so two implementations can be compared under the same settings. An adapter must reject unsupported settings or controls rather than silently ignore them.
Environment additions are local
configuration and remain private. List ROM, relevant initialization files and executable helpers as assets when
they affect reproducibility, not just the main application image.

`geometry.mask` is display only: it does not prove that the backend discarded writes or returned black on reads. If an effect reads previous pixels, implement the hole semantics in the adapter.

```sh
python3 -m vfl validate ../experiment/profile.json
python3 -m vfl doctor ../experiment/profile.json
python3 -m vfl run ../experiment/profile.json ../experiment/input.json --out ../experiment/run
python3 -m vfl verify-run ../experiment/run
```

Copy `request_id` and the three `identities` fields (`input_sha256`, `profile_sha256`, `experiment_sha256`) into the returned capture's `manifest` **from this request**. The runner rejects missing or conflicting values.
This freshness handshake is not a security boundary against a malicious adapter.

Each external request carries a fresh nonce and input/configuration hashes. The
adapter must echo them, preventing a stale capture from silently becoming a fresh
result. Declared assets are hashed before and after execution. A failed run keeps
its diagnostic files and failed status, but does not produce a final accepted
capture.

A partial run must fail. Abort on unsupported instructions, missing assets, exhausted strict input traces,
unexpected peripheral calls, malformed output, or inability to honor the declared
clock policy. Preserve raw diagnostics privately.

Commands run without a
shell, with a bounded timeout, process-group cleanup, log limits, optional shared
resource locks, and an optional HOLD file. HOLD is checked before execution and
while waiting for a lock; it is not a live cancellation switch.

TERM and HUP trigger process-group cleanup, and child processes inherit the
resource lock. The external runner API must be called from the main Python
thread so it can install temporary signal handlers. SIGKILL cannot trigger
cleanup; a surviving backend retains its inherited lock until it exits.
Descendants that start their own sessions escape process-group cleanup. Use an
external supervisor or cgroup when forced termination must stop every process.

## Ghidra

Keep images, ROMs, private state and results outside the source checkout.
Reusable device address metadata and setup recipes are bundled; vendor
instruction bytes and palettes are not.
Use the pinned Ghidra shell for profiles that run original instructions.

```sh
nix develop .#emulation
python3 -m vfl doctor ../experiment/profile.json
```

A profile for the Ghidra backend sets `backend.kind` to `external`, `backend.execution_kind` to
`original-firmware` and `backend.command` to `["tycvl-ghidra", "{request}", "{capture}"]` (installed package;
`["python3", "-m", "vfl.ghidra", "{request}", "{capture}"]` when the package is importable from the run
directory). Its configuration goes under `backend.options.ghidra`: `launcher_role`, `launcher_environment`,
`hold_files`, the inner `timeout_s` and `state_encoding` below are keys of that object, which `vfl/ghidra.py`
validates.

Declare the ELF in `profile.firmware` with `role: "program"`, `format: "elf"`,
its local path, and preferably a pinned `sha256`.
Use the runner's `resource_lock`/`hold_file` for coordination. An optional
`launcher_role` names a declared executable asset prepended to the Ghidra command;
`launcher_environment` supplies its string environment variables. This can reuse
a host's existing CPU/memory/concurrency limiter. `hold_files` must be a list of
absolute paths and adds private adapter-specific checks before launching. The backend does not invent a host's
resource policy. Account for any queue wait in the timeout.
An explicit inner timeout must
remain shorter than the outer timeout. Large snapshots still consume memory
and disk even with hashed normalized state.

With hashed state, the
  original bytes remain in the private protocol output.
All generated images and captures are temporary/private artifacts.

## Compare results

By default, `compare` requires completed run evidence and verifies the capture
hash recorded by the runner. Either a run directory or its `capture.json` may be
supplied. `verify-run` performs that integrity check separately. Standalone
captures and raw imports require `compare --unverified`; that result is labeled
unverified and cannot establish that a run completed successfully.

`compare` reports a `verdict`: `equal` (exit 0), `different` (exit 1, with `first_difference`) or `inconclusive`
(exit 3, with `inconclusive_reasons`); a comparison it refuses (incomparable identity, missing run evidence) exits 2.
`equal` is given only when the comparison carries information: at least one frame has light in it, the two captures
come from two implementations (backend, tool version, tool source or runtime assets differ), no side logged reads of
an input (`adc`, `clock`, `rng`) that the other, able to log them, never read, and no side requested sound without
an observed read. Otherwise the verdict is `inconclusive` with its reasons (`no-frames`, `all-black`,
`same-capture`, `same-implementation`, `input-use-adc`, `input-use-clock`, `input-use-rng`,
`sound-requested-no-read`). Two runs of one implementation are a repeatability check and must be declared with
`--repeat`; `equal` then says only that the implementation repeats itself. An `equal` or `inconclusive` report
carries the counts it rests on (`information`: frames, frames with light, distinct frames, reads per side); a
`different` report stops at the first difference and carries none.

Preserve explicit capability boundaries when adding
a device; a runnable demonstration is not evidence of original firmware support.
Substituted RNG/time sources and omitted hardware
must be listed in a capture's limitations. A backend without real read logging
must report that capability as false.
Do not synthesize a read log from input values and claim
the firmware consumed those values.

Private setting mappings and
any acknowledged assumptions still require independent review.
Use the same trace and semantic profile settings for original and recovered code.
Neither should obtain expected outputs or evolved internal state from the other.
Shared initialization and peripheral assumptions still need independent checks.

For private capture inspection, export an offline viewer with `python3 -m vfl view ../experiment/run/capture.json --out ../experiment/view.html`.
The file
is read locally in the browser; there are no uploads, CDN assets or network
requests. Exported HTML includes the capture's full manifest, frame state and
events, so keep it with the private run results.
