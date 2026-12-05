# Compare a capture with a wire recording

Compare an emulator's wire-order output with a recording that starts before the device reset.

- Every importer needs `--origin-evidence`; no importer supplies a default text for it.

Set `BUS` to the captured bus to compare and `LEDS` to the number of LEDs on the wire. Set `ORIGIN` to their common starting event and supply the evidence for that event separately for each side.

```sh
python3 -m vfl verify-run ../experiment/run
python3 -m vfl strict-import capture ../experiment/run/capture.json --label emulator \
  --side-kind emulator --bus "$BUS" --order GRB --origin "$ORIGIN" \
  --origin-evidence "$EMULATOR_ORIGIN_EVIDENCE" --out ../experiment/emulator.json
python3 -m vfl strict-import tap-stream ../experiment/wire.raw --label chip \
  --leds "$LEDS" --order GRB --origin "$ORIGIN" \
  --origin-evidence "$WIRE_ORIGIN_EVIDENCE" --out ../experiment/chip.json
python3 -m vfl strict ../experiment/emulator.json ../experiment/chip.json \
  --pairing frame --diffs ../experiment/differences.tsv --out ../experiment/comparison.json
```

Matching bytes yield `EXACT` (exit 0) only when every input of every compared frame is recorded on both sides and equal, or shown unread. With an input that neither side records and no side shows unread they yield `EQUAL-INPUTS-UNRECORDED` (exit 7), unless an earlier verdict of the order applies. A wire recording imported without `--telemetry` records no input, and a board capture imports with no renderer clock (its display times stay `display_us`), so a comparison of the two reaches `EXACT` only when a side shows every input unread; otherwise equal bytes end at `EQUAL-INPUTS-UNRECORDED` or at an earlier verdict of the order. Read `unrecorded_inputs` and `equal_frames_inputs_unrecorded` with the byte verdict; `python3 -m vfl strict --help` lists every verdict and exit code. Results are `vfl.strict-comparison.v2`; a stored `v1` result predates EQUAL-INPUTS-UNRECORDED, and its EXACT says only that the compared bytes were equal. To test sensitivity, pass `--controls --rerender` with a separate run imported as a wrong-input control. Control checks read declarations: a relabel retaining its capture digest fails, but an edited copy with changed declared digests and run identity can pass.

- **Pairing by recorded keys only.** `--pairing time` pairs frames whose recorded `millis` and `now` are both
  equal; both sides must carry the renderer's own clock (`time.source` injected or telemetry). `--pairing frame`
  pairs equal frame counters from one named origin; every origin carries `frame_counter.evidence`. The module has
  no offset, shift, search or fit. A frame without a partner is unpaired; a frame without a key (for example a
  telemetry frame whose clock moved during the render) is unkeyed. Both are counted, never dropped silently.
- **A pairing that is not valid gives INCOMPLETE.** No exact renderer clock for time pairing, no common origin, a
  frame counter not proven complete, or a boot-frame claim the side does not show: the verdict is
  INCOMPLETE whatever the bytes say. Differences are still listed for information.
- **Inputs before bytes.** Per-frame inputs (`millis`, `now`, `rng`, `audio`) are compared first; unequal inputs
  give INPUT-MISMATCH. Under time pairing the frame counter is an input too when both sides count from one origin
  and both counters are proven: equal clock values at different call numbers are different inputs. An input
  recorded on one side only is accepted only if a side shows the code's reads of that kind (`reads`) and every side
  that shows them shows none in that frame. A read that neither side records blocks EXACT. An input that neither
  side records and no side shows unread is unknown: equal bytes are then not EXACT (EQUAL-INPUTS-UNRECORDED where
  no earlier verdict applies), and differing bytes cannot be called DIFFERENT (see the verdicts). The result lists
  inputs recorded by neither side in `unrecorded_inputs` and counts the equal frames concerned in
  `equal_frames_inputs_unrecorded`.
  `strict-import capture` records `millis` and `now` for every capture except a board capture and a GLORB host
  capture without `renderer_clock`, and the `reads` it writes cover rng and audio, not the clock. Such a capture
  against a wire recording imported without `--telemetry`, as in the example above, therefore ends at INCOMPLETE
  (exit 2) whatever the bytes: the clock is recorded on one side only. `tap-stream --telemetry` records the
  device's own per-frame `millis()` and `strip.now` on the wire side; time pairing needs them.
- **Relabelled sides are controls only.** A side whose keys come from another trace (`keys_from`) or whose frames
  are relabelled by a frame offset (`frame_offset`) must declare `source.wrong_input`; the comparator refuses such a
  side as a comparison side and uses it only with `--rerender`.
- **Windows are rules.** `--window FIRST LAST` needs `--window-reason`: the rule and its evidence (for example a
  boot transition from the configured transition time and the measured frame period). Every frame the window
  excludes that both sides hold is listed with its number of differing bytes.
- **Verdicts**, in this order:
  - invalid pairing → INCOMPLETE (2);
  - INPUT-MISMATCH (3);
  - DIFFERENT (1: a frame differs whose every input is recorded on both sides and equal, or shown unread with zero
    reads);
  - DIFFERENT-INPUTS-UNRECORDED (6: bytes differ, no differing frame has every input known, and at least one
    differing frame has an input that neither side records and no side shows unread, while none of its inputs is
    recorded on one side only without being shown unread, or read and recorded by neither; those frames are listed
    in `differing_frames_inputs_unrecorded`; for example two chip recordings, which record no clock);
  - INCOMPLETE (2: differences only in frames with an input recorded on one side only or read and recorded by
    neither, listed in `differing_frames_inputs_unknown`; unpaired or unkeyed frames, inputs not shown unread, reads
    nobody recorded, rows the telemetry join dropped (`source.telemetry.rows_without_record`));
  - UNINFORMATIVE (4: fewer than two distinct lit frames per side);
  - EQUAL-INPUTS-UNRECORDED (7: every compared byte is equal, but some compared frame has an input that neither
    side records and no side shows unread, counted in `equal_frames_inputs_unrecorded`; for example two chip
    recordings);
  - EXACT (0: every compared byte is equal and every input of every compared frame is recorded on both sides and
    equal, or shown unread).

  With `--controls`, EXACT exits 5 unless the planted fault and at least one wrong-input control fail as required:
  an EXACT that exits 5 was not shown to react to a changed byte and a wrong input. Without `--controls`, EXACT
  exits 0 and no control was run. Controls change no other verdict's exit code: they do not make an unrecorded
  input known, so EQUAL-INPUTS-UNRECORDED exits 7 with or without them.
