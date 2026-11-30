# Strict comparison

`tycvl strict` compares two `vfl.strict-frames.v1` sides: an oracle (the original code run in Ghidra or QEMU),
a port host build, a chip recording or an emulator run. It answers one question: given the same recorded
inputs, are the output bytes identical?

## Rules

- **Pairing by recorded keys only.** `--pairing time` pairs frames whose recorded `millis` and `now` are both
  equal; both sides must carry the renderer's own clock (`time.source` injected or telemetry). `--pairing frame`
  pairs equal frame counters from one named origin; every origin carries `frame_counter.evidence`. The module has
  no offset, shift, search or fit. A frame without a partner is unpaired; a frame without a key (for example a
  telemetry frame whose clock moved during the render) is unkeyed. Both are counted, never dropped silently.
- **A pairing that is not valid gives INCOMPLETE.** No exact renderer clock for time pairing, no common origin, or
  a frame counter not proven complete: the verdict is INCOMPLETE whatever the bytes say. Differences are still
  listed for information.
- **Inputs before bytes.** Per-frame inputs (`millis`, `now`, `rng`, `audio`) are compared first; unequal inputs
  give INPUT-MISMATCH. An input recorded on one side only is accepted only if a side shows the code's reads of
  that kind (`reads`) and every side that shows them shows none in that frame. A read that neither side records
  blocks EXACT. Inputs neither side records are printed with every result.
- **Windows are rules.** `--window FIRST LAST` needs `--window-reason`: the rule and its evidence (for example a
  boot transition from the configured transition time and the measured frame period). Every frame the window
  excludes that both sides hold is listed with its number of differing bytes.
- **Exact bytes.** Every differing byte is listed with frame, LED, channel and both values (`--diffs FILE` writes
  the full list as TSV).
- **Verdicts.** Order: invalid pairing → INCOMPLETE (2); INPUT-MISMATCH (3); DIFFERENT (1); INCOMPLETE (2:
  unpaired or unkeyed frames, inputs not shown unread, reads nobody recorded); UNINFORMATIVE (4: fewer than two
  distinct lit frames per side); EXACT (0).
- **Controls.** `--controls` runs:
  - a planted fault: one bit flipped in a byte that is equal on both sides in a paired frame; it must add exactly
    one difference, at that place;
  - wrong-input controls from `--rerender SIDE`: the same renderer (same backend) run with a declared wrong input
    (`source.wrong_input`: clock, rng, audio or history), labelled with the keys it should have had
    (`strict-import capture --keys-from-trace`, `--frame-offset`). A control fails as required only when compared
    output changes; unpaired frames do not count. A re-render that changes nothing is reported as independence
    from that input.

  An EXACT whose planted fault and at least one wrong-input control did not both fail as required exits 5; any
  other verdict keeps its own exit code.

## Importers

`tycvl strict-import`:

- `capture`: a completed `vfl.capture.v1`. The harness wrote each frame's time, so `millis`/`now` are injected
  inputs. RNG and ADC read logs become `reads`; clock reads are not claimed (the millis() hook does not see loads
  of `strip.now`). `--trace` adds the supplied values as `audio`. `--order` and `--stage wled014:BRI`
  (NeoPixelBusLg `(v·(bri+1))>>8`) or `--stage wled16:BRI` (WLED 16.0.1 `color_fade` video mode,
  `colors.cpp:73-100`) are named transforms recorded in the side; they are models, not executed code.
- `tap-stream`: a tap v3 live recording (WSF2 frames, FCHK CRC-32, MSQ1 CRC-16) that starts before the device
  reset. Wire frames are numbered on the recorder's frame-start detector, so a frame whose bytes were lost keeps
  its number. Each row keeps its `wire_frame` and precise `start_us`. The counter is complete only when every check
  in `source.completeness_checks` holds: origin quiet, start 0 has bytes, constant `fchk_n - wire_frame`, wire frame
  0 is the recorder's first count, no FCHK gap, rejected frame, MSQ1 CRC failure, start without bytes or frame
  without a start. Time is the recorder's clock and is never a key.
- `--first-effect-frame N` (tap-stream) names the wire frame that carries the origin, for firmware that shows boot
  frames first. It needs `--origin-evidence`, and the recording must show the claim: wire frames 0..N-1 verified
  and black, then at least `--boot-gap-ms` before frame N; otherwise the import is refused. For WLED 16.0.1 the
  value 1 was first located on 2026-11-30 by a diagnostic shift search, then confirmed in the source
  (`wled.cpp:613`) and in the recording; the tool now checks the recording itself.
- `tap-stream --telemetry UART_LOG`: the same recording joined with the device's `LFT1` frame records (below);
  the side then carries the device's own `millis`/`strip.now` and can pair by time.
- `s3tap-blob`: an S3 tap PSRAM capture, numbered on its per-channel frame counter. The origin is the first frame
  after quiet capture with no DMA buffer lost in that time, or, with `--after-gap-ms` and evidence, the first frame
  after a reset inside the capture with no buffer lost in that gap.
- `run-whole`: Exoy `run_whole.py` wire records, numbered by transmission; `--leds` is required.

## Port telemetry (`LFT1`)

Port images built with `-D LAMP_FRAME_TELEMETRY` write one CRC-16 framed record per `show()` to their UART:
show and render counters, `millis()` at the start and end of the render, `strip.now`, the bus start time, the
loop task's `hw_random` draws and AudioReactive's `volumeSmth`/`volumeRaw`/GEQ. HyperCube and Exoy usermods add
engine records (kind 2: engine `frame_ms`, MSGEQ7 bands, generator state, frame CRC; kind 3: step time, mic
peak, `esp_random` draws). `vfl/telemetry.py` holds the layout; malformed records are counted, not raised. The
join pairs record `show_index` k with the row whose `wire_frame` is k and refuses the mapping when the device's
show intervals and the recorder's frame-start intervals (`start_us`) disagree, or when no interval can be checked.
Rows without a record are dropped and counted. A frame whose `millis()` moved during the render gets no `millis`
key. Records are dropped, never queued, when the device's UART buffer is full; the next record counts the drops.

## What it replaces

Earlier tools aligned recordings by a fitted offset (cosine similarity over a time shift, a best constant frame
offset, a per-frame clock search on the cube) or by index from an arbitrary window start, and most stopped at
the first difference. Those results are fitted. A strict result needs a recorded key and names its origin.

## Limits

A chip running an unmodified factory image records no clock of its own. Its frames pair only by frame counter,
and the renderer's clock stays an input recorded on the oracle side only: such results are INCOMPLETE however
many frames are equal. A wrong-clock re-render that changes no compared frame is evidence that the output does
not depend on the clock in that window; it does not turn the verdict into EXACT. Pairing by time needs the
device's own per-frame `millis()` and `strip.now`, for example from port telemetry.
