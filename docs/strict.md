# Strict comparison

`tycvl strict` compares two `vfl.strict-frames.v1` sides: an oracle (the original code run in Ghidra or QEMU),
a port host build, a chip recording or an emulator run. It answers one question: given the same recorded
inputs, are the output bytes identical?

## Rules

- **Pairing by recorded keys only.** `--pairing time` pairs frames whose recorded `millis`/`now` are equal; both
  sides must carry the renderer's own clock (`time.source` injected or telemetry). `--pairing frame` pairs equal
  frame counters from one named origin (`frame_counter.origin`, with its evidence). The module has no offset,
  shift, search or fit. A frame without a partner is unpaired and reported.
- **Inputs before bytes.** Per-frame inputs (`millis`, `now`, `rng`, `audio`) are compared first. Unequal inputs
  give `INPUT-MISMATCH`, whatever the bytes. An input recorded on one side only is accepted only when a side
  shows that the code read none of that kind in that frame (`reads`); otherwise the result is `INCOMPLETE`.
- **Exact bytes.** Every differing byte is listed with frame, LED, channel and both values (`--diffs FILE`
  writes the full list as TSV).
- **Verdicts.** `EXACT` (0), `DIFFERENT` (1), `INCOMPLETE` (2: unpaired frames, unproven counter, missing
  clock), `INPUT-MISMATCH` (3), `UNINFORMATIVE` (4: fewer than two distinct lit frames per side).
- **Controls.** `--controls` reruns the comparison with one bit flipped in one frame (planted fault) and with
  the right side's input changed (an input both sides record, else the pairing key moved by one: one frame of
  history or one millisecond). Both must make the result worse than the baseline; otherwise the exit is 5 and
  the comparison is not evidence.

## Importers

`tycvl strict-import`:

- `capture`: a completed `vfl.capture.v1`. The harness wrote each frame's time, so `millis`/`now` are injected
  and exact. Read logs become `reads`; `--trace` adds the supplied values as `audio`. `--order` and
  `--stage wled014:BRI` (NeoPixelBusLg `(v·(bri+1))>>8`) or `--stage wled16:BRI` (WLED 16.0.1 `color_fade`
  video mode, `colors.cpp:73-100`) are named transforms recorded in the side; they are models, not executed code.
- `tap-stream`: a tap v3 live recording (WSF2 frames, FCHK CRC-32, MSQ1 CRC-16) that starts before the device
  reset. Frames are numbered on the recorder's frame-start detector from the first frame after the reset, so a
  frame whose bytes were lost keeps its number. The counter is complete only when every verified frame pairs
  with a start. Time is the recorder's clock and is never a key.
- `tap-stream --telemetry UART_LOG`: the same recording joined with the device's `LFT1` frame records (below);
  the side then carries the device's own `millis`/`strip.now` and can pair by time.
- `s3tap-blob`: an S3 tap PSRAM capture, numbered on its per-channel frame counter from the first frame after the
  reset (proven by quiet capture before it, or `--after-gap-ms` for a reset inside the capture).
- `run-whole`: Exoy `run_whole.py` wire records, numbered by transmission.

## Port telemetry (`LFT1`)

Port images built with `-D LAMP_FRAME_TELEMETRY` write one CRC-16 framed record per `show()` to their UART:
show and render counters, `millis()` at the start and end of the render, `strip.now`, the bus start time, the
loop task's `hw_random` draws and AudioReactive's `volumeSmth`/`volumeRaw`/GEQ. HyperCube and Exoy usermods add
engine records (kind 2: engine `frame_ms`, MSGEQ7 bands, generator state, frame CRC; kind 3: step time, mic
peak, `esp_random` draws). `vfl/telemetry.py` holds the layout. The join pairs record `show_index` k with wire
frame k after the reset and refuses the mapping when the device's show intervals and the recorder's frame-start
intervals disagree. A frame whose `millis()` moved during the render gets no `millis` key, so it cannot pair by
time. Records are dropped, never queued, when the UART buffer is full; the next record counts the drops.

## What it replaces

Earlier tools aligned recordings by a fitted offset (cosine similarity over a time shift, a best constant frame
offset, a per-frame clock search on the cube) or by index from an arbitrary window start, and most stopped at
the first difference. Those results are fitted. A strict result needs a recorded key and names its origin.

## Limits

A chip running an unmodified factory image records no clock of its own. Its frames can be paired only by frame
counter, which is valid for effects whose output depends on the call count alone (checked by the result: any
time dependence shows up as differences). Pairing by time needs the device's own per-frame `millis()` and
`strip.now`, for example from port telemetry.
