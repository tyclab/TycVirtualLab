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
- **Inputs before bytes.** Per-frame inputs (`millis`, `now`, `rng`, `audio`) are compared first; unequal inputs
  give INPUT-MISMATCH.
- **Relabelled sides are controls only.** A side whose keys come from another trace (`keys_from`) or whose frames
  are relabelled by a frame offset (`frame_offset`) must declare `source.wrong_input`; the comparator refuses such a
  side as a comparison side and uses it only with `--rerender`.
- **Windows are rules.** `--window FIRST LAST` needs `--window-reason`: the rule and its evidence (for example a
  boot transition from the configured transition time and the measured frame period). Every frame the window
  excludes that both sides hold is listed with its number of differing bytes.

  With `--controls`, EXACT exits 5 unless the planted fault and at least one wrong-input control fail as required.
  Without `--controls`, EXACT exits 0. Controls change no other verdict's exit code: they do not make an
  unrecorded input known, so EQUAL-INPUTS-UNRECORDED exits 7 with or without them.
