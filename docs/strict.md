# Strict comparison

`tycvl strict` compares output bytes from two `vfl.strict-frames.v1` sides paired by recorded keys.
Either side can be an oracle running original code, a port host build, a chip recording, an emulator run or a prediction.

## Rules

- **Pairing by recorded keys only.** `--pairing time` pairs frames whose recorded `millis` and `now` are both
  equal; both sides must carry the renderer's own clock (`time.source` injected or telemetry). `--pairing frame`
  pairs equal frame counters from one named origin; every origin carries `frame_counter.evidence`. The module has
  no offset, shift, search or fit. A frame without a partner is unpaired; a frame without a key (for example a
  telemetry frame whose clock moved during the render) is unkeyed. Both are counted, never dropped silently.
- **A pairing that is not valid gives INCOMPLETE.** No exact renderer clock for time pairing, no common origin, a
  frame counter not proven complete, or a boot-frame claim the side does not show (below): the verdict is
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
- **Relabelled sides are controls only.** A side whose keys come from another trace (`keys_from`) or whose frames
  are relabelled by a frame offset (`frame_offset`) must declare `source.wrong_input`; the comparator refuses such a
  side as a comparison side and uses it only with `--rerender`.
- **Windows are rules.** `--window FIRST LAST` needs `--window-reason`: the rule and its evidence (for example a
  boot transition from the configured transition time and the measured frame period). Every frame the window
  excludes that both sides hold is listed with its number of differing bytes.
- **Byte differences.** `--diffs FILE` writes every differing byte in the compared pairs to TSV with frame, LED,
  channel and both values. `--out` includes the first 200 differences in JSON.
- **Verdicts.** Order: invalid pairing → INCOMPLETE (2); INPUT-MISMATCH (3); DIFFERENT (1: a frame differs whose
  every input is recorded on both sides and equal, or shown unread with zero reads); DIFFERENT-INPUTS-UNRECORDED
  (6: bytes differ, no differing frame has every input known, and at least one differing frame has an input that
  neither side records and no side shows unread, while none of its inputs is recorded on one side only without
  being shown unread, or read and recorded by neither; those frames are listed in
  `differing_frames_inputs_unrecorded`; for example two chip recordings, which record no clock);
  INCOMPLETE (2: differences only in frames with an input recorded on one side only or read and recorded by
  neither, listed in `differing_frames_inputs_unknown`; unpaired or unkeyed frames, inputs not shown unread, reads
  nobody recorded, rows the telemetry join dropped (`source.telemetry.rows_without_record`)); UNINFORMATIVE (4:
  fewer than two distinct lit frames per side); EQUAL-INPUTS-UNRECORDED (7: every compared byte is equal, but
  some compared frame has an input that neither side records and no side shows unread, counted in
  `equal_frames_inputs_unrecorded`; for example two chip recordings); EXACT (0: every compared byte is equal and
  every input of every compared frame is recorded on both sides and equal, or shown unread). Results are
  `vfl.strict-comparison.v2`; a stored `v1` result predates EQUAL-INPUTS-UNRECORDED, and its EXACT says only that
  the compared bytes were equal.
- **Controls.** `--controls` runs:
  - a planted fault: one bit flipped in a byte that is equal on both sides in a paired frame; it must add exactly
    one difference, at that place;
  - wrong-input controls from `--rerender SIDE`: the same renderer run with a declared wrong input
    (`source.wrong_input`: clock, rng, audio or history), labelled with the keys it should have had
    (`strict-import capture --wrong-input ... --keys-from-trace`, `--frame-offset`). A control is refused (counts
    for nothing) unless it shows it is a separate render by the same renderer and output path: `backend`,
    `execution_kind`, `profile_sha256`, `bus` and `transforms` equal to the replaced side's; `input_sha256` and
    `capture_sha256` recorded on both and different, and a different `request_id` when the replaced side records one. These checks read declarations: a relabel retaining its capture digest fails, but an edited copy with changed declared digests and run identity can pass. The declared kind must match what the sides
    show changed: a frame offset only for a wrong history; a rendered clock (`rendered_ms`, `rendered_now`) other than the replaced
    side's, in any compared frame, only for a wrong clock (so a history render drawn at a neighbour's time, a
    relabel in effect, is refused); a wrong rng or audio only when that input is recorded on both sides. Only frames
    that carry the declared change count: for a wrong clock, frames rendered with another clock; for rng or audio,
    frames whose value differs; for a wrong history, every frame with a clock on the replaced side. A re-render
    that also changes an undeclared input is refused. A control fails as required only when, on the counted frames,
    the declared input's mismatches or the differing bytes grow. `independent_of` lists the input kind when
    a valid re-render reports zero changed output frames among those counted.

  With `--controls`, EXACT exits 5 unless the planted fault and at least one wrong-input control fail as required.
  Without `--controls`, EXACT exits 0. Controls change no other verdict's exit code: they do not make an
  unrecorded input known, so EQUAL-INPUTS-UNRECORDED exits 7 with or without them.

## Importers

`tycvl strict-import`:

- Every importer needs `--origin-evidence`; no importer supplies a default text for it.
- `capture`: a completed `vfl.capture.v1`. Scheduled harness times supply `millis`/`now`; GLORB host captures use their recorded renderer clocks and cannot claim exact time without them; board display times remain `display_us` with their clock source retained and no exact renderer clock; each clocked row also keeps `rendered_ms` and `rendered_now`, and the side records `keys_from`, `frame_offset`, `profile_sha256`,
  `input_sha256`, `capture_sha256` and `request_id`. `--keys-from-trace` and `--frame-offset` are refused without
  `--wrong-input`. RNG and ADC read logs become `reads`; clock reads are not claimed (the millis() hook does not
  see loads of `strip.now`). `--trace` adds the supplied values as `audio` and is refused
  unless the trace is the capture's input (`manifest.input_sha256` is the trace's digest; for a capture of the
  board backend it is the identity the board request derives from that trace). `--order` and `--stage wled014:BRI`
  (NeoPixelBusLg `(v·(bri+1))>>8`) or `--stage wled16:BRI` (WLED 16.0.1 `color_fade` video mode,
  `colors.cpp:73-100`) are named transforms recorded in the side; they are models, not executed code.
- `tap-stream`: a tap v3 live recording (WSF2 frames, FCHK CRC-32, MSQ1 CRC-16) that starts before the device
  reset. Wire frames are numbered on the recorder's frame-start detector, so a frame whose bytes were lost keeps
  its number. Each row keeps its `wire_frame` and precise `start_us`. The counter is complete only when every check
  in `source.completeness_checks` holds: origin quiet, start 0 has bytes, constant `fchk_n - wire_frame`, wire frame
  0 is the recorder's first count, no FCHK gap, rejected frame, MSQ1 CRC failure, start without bytes or frame
  without a start. Time is the recorder's clock and is never a key. `--quiet-before-ms` (at least 500, the floor
  below) is recorded in the side as `source.quiet_before_ms`.
- `--first-effect-frame N` (tap-stream) names the wire frame that carries the origin, for firmware that shows boot
  frames first. The recording must show the claim: wire frames 0..N-1 verified and black, then at least
  `--boot-gap-ms` before frame N; otherwise the import is refused. `--boot-gap-ms` and `--quiet-before-ms` may not
  be set under 500 ms: the bench recordings show frame periods of 22-24 ms, stalls of up to 72 ms (port), 373 ms
  (Exoy) and 828 ms (factory GLORB, after wire frame 49), and boot gaps of 975 and 985 ms (port). Because a stall
  can be longer than the floor, a gap alone never proves a boot; the black frames from wire frame 0 do. The
  comparator checks the claim again from the side itself (`source.boot_frames`, the black rows, the numbering and
  the rows' start times) and treats a counter whose claim it cannot see as invalid. For WLED 16.0.1 the value 1 was
  first located on 2026-11-30 by a diagnostic shift search, then confirmed in the source (`wled.cpp:613`) and in the
  recording; the tool now checks the recording itself.
- `tap-stream --telemetry UART_LOG`: the same recording joined with the device's `LFT1` frame records (below);
  the side then carries the device's own `millis`/`strip.now` and can pair by time.
- `s3tap-blob`: an S3 tap PSRAM capture, numbered on its per-channel frame counter from the reset: the start of
  the capture after quiet (`--quiet-before-ms`, recorded), with the first counter equal to the header's `wsf<N>` plus one and no DMA buffer lost in that time, or, with
  `--after-gap-ms` (at least 500), a reset inside the capture at the first longer interval with no buffer lost in
  it and consecutive frame counters across it. A gap alone is no proof of a reset (the Exoy chip stalls 373 ms, the factory GLORB 828 ms), so that path
  also needs the boot frames shown, as for a tap-stream: `--first-effect-frame N` frames after the gap verified and
  black, then at least `--boot-gap-ms` before frame N. Rows keep `wire_frame`, and the comparator checks the claim
  again. The Exoy v2.1 boot 2 capture cannot be imported this way: its reset gap is 325.9 ms and the frames after
  it are the boot animation, not black.
- `run-whole`: Exoy `run_whole.py` wire records, numbered by transmission; `--leds` is required.

## Port telemetry (`LFT1`)

Port images built with `-D LAMP_FRAME_TELEMETRY` write one CRC-16 framed record per `show()` to their UART:
show and render counters, `millis()` at the start and end of the render, `strip.now`, the bus start time, the
loop task's `hw_random` draws and AudioReactive's `volumeSmth`/`volumeRaw`/GEQ. HyperCube and Exoy usermods add
engine records (kind 2: engine `frame_ms`, MSGEQ7 bands, generator state, frame CRC; kind 3: step time, mic
peak, `esp_random` draws). `vfl/telemetry.py` holds the layout; malformed records are counted, not raised. The
join pairs record `show_index` k with the row whose `wire_frame` is k and refuses the mapping when the device's
show intervals and the recorder's frame-start intervals (`start_us`) disagree by more than 300 µs, or when any joined row participates in no checked interval. The 300 µs is not measured: it assumes the device-to-wire latency (bus start after
`show_us`) varies less than that; it has not been measured on an image that writes `LFT1` records. Each joined side
records the tolerance. Rows without a record are dropped and counted, and a nonzero count blocks EXACT. A frame
whose `millis()` moved during the render gets no `millis` key. Records are dropped, never queued, when the device's
UART buffer is full; the next record counts the drops.

## Limits

An unmodified factory image's wire recording has only recorder time and can pair by frame counter.
It records no input, so a comparison with it reaches EXACT only when the other side shows every input unread;
otherwise equal bytes end at EQUAL-INPUTS-UNRECORDED or at an earlier verdict of the order.
A clock recorded only by the oracle leaves input coverage incomplete unless the read logs show zero clock reads
in those frames. Time pairing needs the device's per-frame `millis()` and `strip.now`, for example from port telemetry.
