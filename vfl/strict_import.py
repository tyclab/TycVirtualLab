"""Convert existing recordings and captures into ``vfl.strict-frames.v1`` sides for :mod:`vfl.strict`.

Every converter records what it knows and nothing it does not: a recorder clock is never presented as the
renderer's clock, and a frame counter is marked complete only when the recording proves no frame is missing.
Output-stage and colour-order transforms are explicit, named, and listed in ``source.transforms``.
"""

from __future__ import annotations

import json
import struct
import zlib
from pathlib import Path

from .model import LabError, digest, integer, load_json, mapping, require, validate_capture
from .strict import MIN_GAP_MS, SCHEMA, validate

# Tap v3 recorder (tap-fw/README.md, pdm-tap src/main.cpp) and WS2812 timing
TAP_DMA_BUFFER_US = 4000      # one I2S DMA buffer of the 8 MHz sampler; a WSF2 time is the end of such a buffer
WS2812_LED_US = 30            # 24 bits x 1.25 us: one LED's share of a frame on the wire
START_MATCH_SLACK_US = 600    # frame-start ISR latency plus the trailing 50 us low, on top of transmission + buffer
START_EARLY_US = 200          # a buffer may end up to this much before the nominal transmission end (sampler phase)
QUIET_BEFORE_MS = MIN_GAP_MS  # default and floor (strict.MIN_GAP_MS): recording time without frames before the origin
BOOT_GAP_MS = MIN_GAP_MS      # default and floor: a claimed boot frame must be followed by at least this much silence


def _evidence(text, what):
    """Origin evidence is free text written by whoever imports; no importer supplies a default for it."""
    require(isinstance(text, str) and bool(text.strip()),
            f"{what} needs origin evidence (--origin-evidence): why the frame counter's origin holds")
    return text.strip()


def _floor(value, name):
    require(isinstance(value, (int, float)) and value >= MIN_GAP_MS,
            f"{name} {value} ms is under the {MIN_GAP_MS} ms floor: frame periods are 22-24 ms and stalls reach "
            f"72-828 ms in the bench recordings, so a shorter silence proves no reset")
    return float(value)


def reorder(data, src, dst):
    if src == dst:
        return bytes(data)
    pick = [src.index(c) for c in dst]
    out = bytearray(len(data))
    for i in range(0, len(data), 3):
        px = data[i:i + 3]
        out[i:i + 3] = bytes(px[k] for k in pick)
    return bytes(out)


def outstage(data, spec):
    """Named, source-derived output stages. ``wled014:BRI``: NeoPixelBusLg dimming (v*(bri+1))>>8 per channel
    (WLED 0.14.4 bus_wrapper.h). ``wled16:BRI``: WLED 16 color_fade(c, bri, video=true) per LED (colors.cpp).
    Neither applies a current limiter."""
    name, _, value = spec.partition(":")
    bri = int(value)
    require(0 <= bri <= 255, "output-stage brightness must be 0..255")
    if name == "wled014":
        return bytes((v * (bri + 1)) >> 8 for v in data)
    if name == "wled16":
        out = bytearray(len(data))
        for i in range(0, len(data), 3):
            out[i:i + 3] = _fade_video(data[i:i + 3], bri)
        return bytes(out)
    raise LabError(f"unknown output stage {name}")


def _fade_video(px, amount):
    """WLED 16.0.1 colors.cpp:73-100 color_fade(c, amount, video=true) for one RGB triple, white channel 0:
    per channel (c*amount + 0x7F) >> 8, then bit 0 ORed in for every channel above (max(r,g,b) >> 2) + 1."""
    if amount == 0 or not any(px):
        return b"\0\0\0"
    if amount == 255:
        return bytes(px)
    maxc = (max(px) >> 2) + 1
    return bytes(((c * amount + 0x7F) >> 8) | (1 if c > maxc else 0) for c in px)


def from_capture(capture, *, bus, kind, label, order=None, stage=None, trace=None, origin="harness-start",
                 origin_evidence=None, keys_from_trace=None, frame_offset=0, wrong_input=None):
    """A completed TycVirtualLab ``vfl.capture.v1`` (original code in Ghidra/QEMU, or a host build).

    Scheduled harness time supplies millis/now unless a host records its separate renderer clocks; older GLORB
    captures without those clocks and board captures with only derived display time cannot claim exact time.
    RNG and ADC read logs become ``reads``; clock reads are not claimed, because
    the millis() hook does not see the effect's loads of strip.now. Supplied trace values become ``audio``; the trace
    must be the capture's own input (``manifest.input_sha256`` is the trace's digest; for a capture of the board
    backend it is the identity the board request derives from that trace), otherwise the import is refused: values
    of another trace are not what this run was given.

    Each clocked row keeps ``rendered_ms`` and ``rendered_now``, the clocks supplied to the renderer. The side records ``keys_from`` and
    ``frame_offset``, the capture's digest and its run id, so a re-render control can be told from a relabel.

    A re-rendered wrong-input side: ``wrong_input`` = {"input", "change", "replaces"} names what was changed;
    ``keys_from_trace`` takes millis/now from the correct trace instead of the capture, and ``frame_offset`` labels
    harness frame i as i - offset (a wrong history of ``offset`` extra calls), so each frame pairs with the frame it
    should have been. Both label frames with keys they were not rendered with, so both are refused without
    ``wrong_input``, and the comparator uses such a side only as a control.
    """
    validate_capture(capture)
    origin_evidence = _evidence(origin_evidence, "a capture import")
    m = capture["manifest"]
    exact_clock = m["backend"] != "glorb-host-v1" or all("renderer_clock" in f for f in capture["frames"])
    if m["backend"] == "qemu-esp32-board":
        exact_clock = False
    spec = next((b for b in capture["buses"] if b["id"] == bus), None)
    require(spec is not None, f"capture has no bus {bus}")
    require(type(frame_offset) is int and frame_offset >= 0, "frame_offset must be >= 0")
    require(wrong_input is not None or (keys_from_trace is None and frame_offset == 0),
            "keys from another trace (--keys-from-trace) and a frame offset (--frame-offset) label frames with keys "
            "they were not rendered with: only a re-rendered wrong-input control (--wrong-input) may use them")
    src_order = spec["order"]
    dst = order or src_order
    logs = {k: m["capabilities"][k + "_log"] for k in ("clock", "rng", "adc")}
    reads = {}
    for e in capture.get("events", []):
        if e["kind"] in ("clock", "rng", "adc") and e.get("phase", "frame") == "frame":
            per = reads.setdefault(e["frame"], {})
            per[e["kind"]] = per.get(e["kind"], []) + [e["value"]]
    if trace is not None:
        require(len(trace["frames"]) == len(capture["frames"]), "trace and capture frame counts differ")
        if m["backend"] == "qemu-esp32-board":  # the board producer binds packets and provenance, not the digest
            from .board import input_identity, trace_input
            identity = input_identity(*trace_input(trace))
        else:
            identity = digest(trace)
        require(m.get("input_sha256") == identity,
                "the supplied trace is not the capture's input (manifest.input_sha256 differs from the identity "
                "this capture's producer derives from the trace, or the capture records none): its values cannot "
                "be recorded as the audio this run was given")
    if keys_from_trace is not None:
        require(len(keys_from_trace["frames"]) >= len(capture["frames"]) - frame_offset,
                "the key trace is shorter than the capture")
    key_clocks, timebase = [], 0
    if keys_from_trace is not None and exact_clock:
        for f in keys_from_trace["frames"]:
            millis = f["time_us"] // 1000
            now = millis
            if m["backend"] == "glorb-host-v1":
                millis &= 0xffffffff
                control = f.get("controls", {})
                if "effect_time_ms" in control:
                    timebase = integer(control["effect_time_ms"], "effect_time_ms", 0, 2**31 - 1) - millis
                now = (millis + timebase) & 0xffffffff
            key_clocks.append(dict(millis=millis, now=now))
    frames = []
    for f in capture["frames"]:
        index = f["index"]
        if index < frame_offset:
            continue
        data = bytes.fromhex(f["buses"][bus])
        require(len(data) == 3 * spec["pixels"], "bus length is not RGB")
        data = reorder(data, src_order, dst)
        if stage:
            data = outstage(data, stage)
        label_index = index - frame_offset
        row = dict(frame=label_index, rgb=data.hex())
        if not exact_clock:
            row["display_us"] = f["time_us"]
        if exact_clock:
            clock = mapping(f.get("renderer_clock", dict(millis=f["time_us"] // 1000, now=f["time_us"] // 1000)),
                            "renderer_clock")
            for name in ("millis", "now"):
                integer(clock.get(name), "renderer_clock." + name, 0,
                        0xffffffff if m["backend"] == "glorb-host-v1" else 2**64 - 1)
            row.update(key_clocks[label_index] if key_clocks else {name: clock[name] for name in ("millis", "now")})
            row.update(rendered_ms=clock["millis"], rendered_now=clock["now"])
        r = reads.get(index, {})
        row_reads = {name: len(r.get(log, [])) for name, log in (("rng", "rng"), ("audio", "adc")) if logs[log]}
        if row_reads:
            row["reads"] = row_reads
        if logs["clock"]:
            row["millis_calls"] = len(r.get("clock", []))
        if logs["rng"]:
            row["rng"] = r.get("rng", [])
        if trace is not None:
            row["audio"] = list(trace["frames"][index]["values"])
        frames.append(row)
    inputs = (["millis", "now"] if exact_clock else []) + (["rng"] if logs["rng"] else []) + (["audio"] if trace is not None else [])
    transforms = []
    if dst != src_order:
        transforms.append(f"order {src_order}->{dst}")
    if stage:
        transforms.append(f"output stage {stage} (model, not part of the executed code)")
    keys_from = "capture" if keys_from_trace is None else f"trace sha256:{digest(keys_from_trace)}"
    source = dict(kind=kind, label=label, execution_kind=m["execution_kind"], backend=m["backend"],
                  profile_sha256=m.get("profile_sha256"), input_sha256=m.get("input_sha256"),
                  capture_sha256=digest(capture), request_id=m.get("request_id"),
                  bus=bus, transforms=transforms, keys_from=keys_from, frame_offset=frame_offset,
                  limitations=m.get("limitations", [])[:8])
    if "clock" in m:
        source["clock"] = m["clock"]
    if wrong_input is not None:
        source["wrong_input"] = dict(wrong_input, frame_offset=frame_offset,
                                     keys="correct trace" if keys_from_trace is not None else "capture")
    doc = dict(schema=SCHEMA, leds=spec["pixels"], order=dst, inputs=inputs, source=source,
               time=dict(source="injected" if exact_clock else "none", exact=exact_clock,
                         units="renderer millis/now in ms" if exact_clock else "renderer clocks not recorded"),
               frame_counter=dict(origin=origin, complete=True,
                                  note="frame index = renderer call number from the harness start" +
                                       (f"; here frame = renderer call number - {frame_offset} (relabelled for a "
                                        f"wrong-history control)" if frame_offset else ""),
                                  evidence=origin_evidence),
               frames=frames)
    return validate(doc)


# ---------------------------------------------------------------- tap v3 stream (classic or S3 recorder)

def _crc16(data):
    c = 0xFFFF
    for byte in data:
        c ^= byte << 8
        for _ in range(8):
            c = ((c << 1) ^ 0x1021) & 0xFFFF if c & 0x8000 else (c << 1) & 0xFFFF
    return c


def parse_tap_stream(buf):
    """WSF2 frames and CRC-16-checked MSQ1 FCHK/SYNC/FRAMES packets of a tap v3 live stream."""
    frames, fchk, sync, starts, bad = [], [], [], [], 0
    i, n = 0, len(buf)
    while i < n - 12:
        tag = buf[i:i + 4]
        if tag == b"WSF2":
            ch, _, ln, t = struct.unpack_from("<BBHI", buf, i + 4)
            if ln <= 4096 and i + 12 + ln <= n:
                frames.append(dict(ch=ch, len=ln, t_us=t, off=i + 12))
                i += 12 + ln
                continue
        elif tag == b"MSQ1":
            typ, _, ln = struct.unpack_from("<BBH", buf, i + 4)
            if i + 10 + ln <= n:
                if _crc16(buf[i + 4:i + 8 + ln]) != struct.unpack_from("<H", buf, i + 8 + ln)[0]:
                    bad += 1
                    i += 1
                    continue
                p = buf[i + 8:i + 8 + ln]
                if typ == 5 and ln == 16:
                    ch, _, flen, t, cnt, crc = struct.unpack("<BBHIII", p)
                    fchk.append(dict(ch=ch, len=flen, t_us=t, n=cnt, crc=crc))
                elif typ == 2 and ln == 20:
                    ch, kind, gaps, wsf, ev, nbuf = struct.unpack("<BBHIQI", p)
                    sync.append(dict(ch=ch, kind=kind, gaps=gaps, wsf_t_us=wsf, ev_us=ev, buffers=nbuf))
                elif typ == 1 and ln >= 6:
                    base_us, frac, cnt = struct.unpack_from("<IBB", p)
                    for k in range(cnt):
                        w, = struct.unpack_from("<I", p, 6 + 4 * k)
                        starts.append(dict(ev_ns=base_us * 1000 + frac * 1000 // 256 + (w & 0x3FFFFFFF) * 1000 // 16,
                                           ch=w >> 31))
                i += 10 + ln
                continue
        i += 1
    return frames, fchk, sync, starts, bad


def from_tap_stream(buf, *, leds, label, order="GRB", channel=0, quiet_before_ms=QUIET_BEFORE_MS, image_sha256=None,
                    settings=None, led_us=WS2812_LED_US, origin="first frame on the wire after the device reset",
                    origin_evidence=None, first_effect_frame=0, boot_gap_ms=BOOT_GAP_MS):
    """A live tap recording that starts before the device's reset.

    Wire frames are numbered on the recorder's frame-start detector (an edge detector independent of byte decoding):
    wire frame 0 is the first start, which must follow ``quiet_before_ms`` of recording without any frame. A frame
    whose bytes were lost keeps its number and has no row. Frames after the last flushed start batch continue on
    their FCHK numbers. Each row keeps ``wire_frame`` and the precise ``start_us`` of its start (recorder event
    clock); the pairing key ``frame`` is ``wire_frame - first_effect_frame``.

    ``first_effect_frame`` N > 0 claims that wire frames 0..N-1 are boot frames before the origin. The recording
    must show it: those frames verified and black, then at least ``boot_gap_ms`` (never under MIN_GAP_MS) before
    wire frame N. Otherwise the import is refused. ``origin_evidence`` is always required; ``quiet_before_ms`` (never
    under MIN_GAP_MS) is recorded in the side.

    The counter is ``complete`` only when every number is proven right and every frame accounted for: the origin
    quiet holds, start 0 carries verified bytes, fchk_n - wire_frame is the same for every row, the first row holds
    the recorder's first FCHK number, and there is no FCHK gap, rejected frame, MSQ1 CRC failure, start without
    verified bytes, or verified frame without a start (a tail gap is one of these). Time is the recorder's clock,
    never a pairing key.
    """
    import bisect
    origin_evidence = _evidence(origin_evidence, "a tap-stream import")
    quiet_before_ms = _floor(quiet_before_ms, "the quiet before the origin (--quiet-before-ms)")
    boot_gap_ms = _floor(boot_gap_ms, "the boot gap (--boot-gap-ms)")
    frames, fchk, sync, starts, bad = parse_tap_stream(buf)
    index = {(f["ch"], f["t_us"], f["len"]): f for f in fchk if f["ch"] == channel}
    good, rejected = [], 0
    for f in frames:
        if f["ch"] != channel:
            continue
        k = index.get((f["ch"], f["t_us"], f["len"]))
        payload = bytes(buf[f["off"]:f["off"] + f["len"]])
        if f["len"] == 3 * leds and k and k["crc"] == zlib.crc32(payload):
            good.append(dict(f, n=k["n"], data=payload))
        else:
            rejected += 1
    require(good, "no verified frames")
    numbers = sorted(k["n"] for k in index.values())
    fchk_gaps = numbers[-1] - numbers[0] + 1 - len(set(numbers))
    pts = sorted({(s["wsf_t_us"], s["ev_us"]) for s in sync if s["ch"] == channel})
    require(len(pts) >= 2, "too few SYNC records to place frames on the event clock")

    def ev_of(t):
        lo = max((p for p in pts if p[0] <= t), default=pts[0])
        return lo[1] + (t - lo[0])
    st = sorted(s["ev_ns"] / 1000 for s in starts if s["ch"] == channel)
    require(st, "no frame-start records")
    tx_us = leds * led_us
    lag_lo, lag_hi = tx_us - START_EARLY_US, tx_us + TAP_DMA_BUFFER_US + START_MATCH_SLACK_US
    numbered, unmatched, tail, used = [], 0, [], set()
    for g in good:
        e = ev_of(g["t_us"])
        j = bisect.bisect_right(st, e) - 1
        if e > st[-1] + lag_hi:
            tail.append(g)
        elif j >= 0 and lag_lo <= e - st[j] <= lag_hi and j not in used:
            used.add(j)
            numbered.append((j, g, st[j]))
        else:
            unmatched += 1
    tail_gaps = 0
    if tail:
        require(numbered, "no verified frame pairs with a frame start")
        j_last, g_last, _ = numbered[-1]
        tail_gaps = tail[-1]["n"] - g_last["n"] - len(tail)
        for g in tail:
            numbered.append((j_last + g["n"] - g_last["n"], g, None))
    starts_without_bytes = sum(1 for j in range(len(st)) if j not in used)
    rec_start = min(p[1] for p in pts)
    quiet_ms = (st[0] - rec_start) / 1000
    origin_ok = quiet_ms >= quiet_before_ms
    by_wire = {j: g for j, g, _ in numbered}
    offsets = {g["n"] - j for j, g, _ in numbered}
    checks = dict(origin_quiet=origin_ok, start0_has_bytes=0 in by_wire, fchk_offset_constant=len(offsets) == 1,
                  # The recorder counts decoded frames from 1 and DMA buffers from 1 after its own boot (it boots when
                  # the recording opens its port): wire frame 0 must be count 1 in a recording whose first SYNC is
                  # buffer 1, or frames before it may have been decoded and lost (a deleted head).
                  origin_is_first_count=0 in by_wire and by_wire[0]["n"] == 1 == numbers[0]
                  and min(s["buffers"] for s in sync if s["ch"] == channel) == 1,
                  no_fchk_gap=fchk_gaps == 0, no_rejected_frame=rejected == 0, no_msq1_crc_failure=bad == 0,
                  no_start_without_bytes=starts_without_bytes == 0, no_frame_without_start=unmatched == 0)
    # A tail gap (tail_fchk_gaps) is always an FCHK gap or a rejected frame as well, so it needs no own check.
    require(type(first_effect_frame) is int and first_effect_frame >= 0, "first_effect_frame must be >= 0")
    boot = None
    if first_effect_frame:
        n = first_effect_frame
        black = [j for j in range(n) if j in by_wire and not any(by_wire[j]["data"])]
        require(len(black) == n, f"wire frames 0..{n - 1} are not all verified and black: the boot frames are not shown")
        require(len(st) > n, "no wire frame after the claimed boot frames")
        gap_ms = (st[n] - st[n - 1]) / 1000
        require(gap_ms >= boot_gap_ms,
                f"wire frame {n} follows the last boot frame after {gap_ms:.1f} ms, under the {boot_gap_ms} ms boot gap")
        boot = dict(frames=n, black=True, gap_ms=round(gap_ms, 3), boot_gap_ms=boot_gap_ms)
    complete = all(checks.values())
    intervals = [(b - a) / 1000 for a, b in zip(st, st[1:])]
    med = sorted(intervals)[len(intervals) // 2] if intervals else 0
    long_intervals = [[i, round(v, 3)] for i, v in enumerate(intervals) if med and v > 1.5 * med]
    rows = []
    for j, g, t in numbered:
        row = dict(frame=j - first_effect_frame, wire_frame=j, rgb=g["data"].hex(), fchk_n=g["n"],
                   recorder_us=int(ev_of(g["t_us"])))
        if t is not None:
            row["start_us"] = round(t, 3)
        rows.append(row)
    doc = dict(schema=SCHEMA, leds=leds, order=order, inputs=[],
               source=dict(kind="chip", label=label, image_sha256=image_sha256, settings=settings or {},
                           transforms=[], recorder="tap v3 stream, WSF2 + FCHK CRC-32 + MSQ1 CRC-16",
                           verified_frames=len(good), rejected_frames=rejected, fchk_number_gaps=fchk_gaps,
                           msq1_crc_failures=bad, frame_starts=len(st),
                           starts_without_verified_frame=starts_without_bytes,
                           verified_frames_without_start=unmatched, tail_frames_after_last_start_batch=len(tail),
                           tail_fchk_gaps=tail_gaps, quiet_before_first_frame_ms=round(quiet_ms, 3),
                           quiet_before_ms=quiet_before_ms,
                           first_effect_frame=first_effect_frame, boot_frames=boot, completeness_checks=checks,
                           median_period_ms=med, long_intervals=long_intervals[:20]),
               time=dict(source="recorder", exact=False, units="recorder event clock; not the renderer's millis()"),
               frame_counter=dict(origin=origin, complete=complete, evidence=origin_evidence,
                                  note="numbered on recorder frame starts (tail: FCHK numbers); complete = every "
                                       "check in source.completeness_checks holds"),
               frames=rows)
    return validate(doc)


# ---------------------------------------------------------------- S3 tap capture blob (PSRAM capture)

def parse_s3tap_blob(blob):
    """Records of an S3 tap capture blob: 40-byte header u8 kind, u8 ch, u16 len, u32 n, u64 a, u64 b, u32 c, u32 d,
    u32 e, u32 f, then the payload padded to 4 bytes. kind 0 HDR, 1 FRAME (n per-channel counter, a sample index of
    the first high sample at 8 MHz, c CRC-32 of the payload), 2 SYNC (c lost buffers so far), 5 END."""
    recs, i = [], 0
    while i + 40 <= len(blob):
        kind, ch, ln, n, a, b, c, d, e, f = struct.unpack_from("<BBHIQQIIII", blob, i)
        recs.append(dict(kind=kind, ch=ch, n=n, a=a, b=b, c=c, d=d, e=e, f=f, pl=bytes(blob[i + 40:i + 40 + ln])))
        i += 40 + ((ln + 3) & ~3)
    require(i == len(blob), "capture blob does not end on a record boundary")
    return recs


def _hdr_value(rec, key):
    for part in rec["pl"].decode(errors="replace").split():
        k, _, v = part.partition("=")
        if k == key:
            return int(v)
    return None


S3TAP_SAMPLES_PER_US = 8         # the S3 tap samples the LED line at 8 MHz
S3TAP_BUFFER_SAMPLES = 32000     # one 4 ms DMA buffer; a SYNC record follows each buffer


def from_s3tap_blob(blob, *, leds, label, order="GRB", channel=0, quiet_before_ms=QUIET_BEFORE_MS, after_gap_ms=None,
                    image_sha256=None, settings=None, origin="first frame on the wire after the device reset",
                    origin_evidence=None, first_effect_frame=0, boot_gap_ms=BOOT_GAP_MS):
    """An S3 tap PSRAM capture, numbered on the capture's per-channel frame counter from the origin.

    The reset is the start of the capture, proven by ``quiet_before_ms`` of capture before the first frame with no
    DMA buffer lost in that quiet time and the first frame matching the header's WSF counter plus one; or, with ``after_gap_ms``, a reset inside the capture at the first longer
    interval, with no buffer lost inside it. A gap alone never proves a reset inside a capture (stalls of up to
    828 ms were recorded), so that path also needs the boot frames shown, as a tap-stream boot claim does:
    ``first_effect_frame`` N >= 1 frames after the reset verified and black, then at least ``boot_gap_ms`` before
    frame N. Rows keep ``wire_frame`` (frames since the reset); the key ``frame`` is ``wire_frame - N``. Both gaps
    and ``quiet_before_ms`` are never under MIN_GAP_MS. The counter is complete when the origin is proven, the
    counter is contiguous, no frame was rejected, and no buffer was lost in the span. ``origin_evidence`` is always
    required."""
    origin_evidence = _evidence(origin_evidence, "an S3 tap import")
    quiet_before_ms = _floor(quiet_before_ms, "the quiet before the origin (--quiet-before-ms)")
    boot_gap_ms = _floor(boot_gap_ms, "the boot gap (--boot-gap-ms)")
    require(type(first_effect_frame) is int and first_effect_frame >= 0, "first_effect_frame must be >= 0")
    recs = parse_s3tap_blob(blob)
    frames = [r for r in recs if r["kind"] == 1 and r["ch"] == channel]
    syncs = sorted((r for r in recs if r["kind"] == 2 and r["ch"] == channel), key=lambda r: r["a"])
    hdr = next((r for r in recs if r["kind"] == 0), None)
    require(frames and syncs and hdr, "capture lacks frames, SYNC records or its header")
    good = [r for r in frames if len(r["pl"]) == 3 * leds and zlib.crc32(r["pl"]) == r["c"]]
    times = [r["a"] / S3TAP_SAMPLES_PER_US for r in frames]
    intervals = [(b - a) / 1000 for a, b in zip(times, times[1:])]

    def lost_between(a0, a1, initial=None):
        before = [r["c"] for r in syncs if r["a"] <= a0] if initial is None else [initial]
        after = [r for r in syncs if a1 <= r["a"] <= a1 + S3TAP_BUFFER_SAMPLES]
        if not before or not after:
            return None
        values = [before[-1]] + [r["c"] for r in syncs if a0 <= r["a"] <= after[0]["a"]]
        return max(values) - min(values)

    if after_gap_ms is None:
        start_samples = _hdr_value(hdr, f"tot{channel}")
        start_lost = _hdr_value(hdr, f"gaps{channel}")
        start_count = _hdr_value(hdr, f"wsf{channel}")
        n0 = start_count + 1 if start_count is not None else frames[0]["n"]
        require(start_samples is not None and start_lost is not None,
                "capture header lacks the sample count or the lost-buffer count at its start")
        quiet_ms = (frames[0]["a"] - start_samples) / (S3TAP_SAMPLES_PER_US * 1000)
        quiet_lost = lost_between(start_samples, frames[0]["a"], initial=start_lost)
        origin_ok = quiet_ms >= quiet_before_ms and quiet_lost == 0 and start_count is not None and frames[0]["n"] == n0
        first = 0
        rule = (f"first frame, after {quiet_ms:.1f} ms of capture without frames; buffers lost in that time: {quiet_lost}; "
                f"header WSF count: {start_count}; first recorded counter: {frames[0]['n']}")
    else:
        after_gap_ms = _floor(after_gap_ms, "the reset gap (--after-gap-ms)")
        require(first_effect_frame >= 1,
                "a gap alone does not prove a reset inside the capture (stalls of up to 828 ms were recorded): show "
                "the black boot frames after it with --first-effect-frame N and the silence after them (--boot-gap-ms)")
        gap = next((i for i, v in enumerate(intervals) if v > after_gap_ms), None)
        require(gap is not None, f"no interval above {after_gap_ms} ms in the capture")
        gap_lost = lost_between(frames[gap]["a"], frames[gap + 1]["a"])
        origin_ok = gap_lost == 0 and frames[gap + 1]["n"] == frames[gap]["n"] + 1
        first = gap + 1
        n0 = frames[first]["n"]
        rule = (f"first frame after the first interval above {after_gap_ms} ms ({intervals[gap]:.1f} ms after frame "
                f"{gap}); buffers lost inside that interval: {gap_lost}")
    n, boot = first_effect_frame, None
    if n:
        verified = {id(r) for r in good}
        shown = frames[first:first + n]
        require(len(shown) == n and all(id(r) in verified and not any(r["pl"]) for r in shown),
                f"frames {first}..{first + n - 1} after the reset are not all verified and black: the boot frames are "
                f"not shown")
        require(len(frames) > first + n, "no frame after the claimed boot frames")
        boot_gap = intervals[first + n - 1]
        require(boot_gap >= boot_gap_ms, f"frame {first + n} follows the last boot frame after {boot_gap:.1f} ms, "
                                         f"under the {boot_gap_ms} ms boot gap")
        boot = dict(frames=n, black=True, gap_ms=round(boot_gap, 3), boot_gap_ms=boot_gap_ms)
    span = frames[first:]
    contiguous = all(b["n"] == a["n"] + 1 for a, b in zip(span, span[1:]))
    rejected = sum(1 for r in span if r not in good)
    # FRAME.b is the final bit's first high sample; cover that bit too, at 8 MHz / 800 kbit/s.
    buffers_lost = (lost_between(span[0]["a"], span[-1]["b"] + 10)
                    if all(r["b"] >= r["a"] for r in span) else None)
    complete = bool(origin_ok and contiguous and rejected == 0 and buffers_lost == 0)
    rows = [dict(frame=r["n"] - n0 - n, wire_frame=r["n"] - n0, rgb=r["pl"].hex(),
                 recorder_us=int(r["a"] / S3TAP_SAMPLES_PER_US)) for r in good if r["n"] >= n0]
    med = sorted(intervals[first:])[len(intervals[first:]) // 2] if intervals[first:] else 0
    doc = dict(schema=SCHEMA, leds=leds, order=order, inputs=[],
               source=dict(kind="chip", label=label, image_sha256=image_sha256, settings=settings or {}, transforms=[],
                           recorder="S3 tap PSRAM capture, per-frame CRC-32, SYNC lost-buffer counter",
                           frames=len(frames), rejected_frames_in_span=rejected, frames_before_origin=first,
                           counter_contiguous=contiguous, buffers_lost_in_span=buffers_lost, origin_proven=origin_ok,
                           origin_rule=rule, quiet_before_ms=quiet_before_ms, first_effect_frame=n,
                           boot_frames=boot, median_period_ms=med,
                           long_intervals=[[i, round(v, 3)] for i, v in enumerate(intervals) if med and v > 1.5 * med][:20]),
               time=dict(source="recorder", exact=False, units="recorder sample clock; not the renderer's clock"),
               frame_counter=dict(origin=origin, complete=complete, evidence=origin_evidence,
                                  note="capture frame counter from the origin; complete = origin proven, counter "
                                       "contiguous, no rejected frame, SYNC coverage proves no buffer lost in the span"),
               frames=rows)
    return validate(doc)


# ---------------------------------------------------------------- Exoy run_whole (QEMU) wire records

def from_run_whole(run, *, channel, label, leds, origin="first transmission of the emulator run",
                   origin_evidence=None):
    """``run_whole.py`` output: wire-frames.jsonl + wire-ch<N>.bin, decoded wire bytes in GRB order.

    The emulator's guest clock is not recorded per renderer call here, so time is ``none``; the counter is the
    transmission number from the first transmission of the run. ``origin_evidence`` is required."""
    origin_evidence = _evidence(origin_evidence, "a run-whole import")
    run = Path(run)
    records = [json.loads(x) for x in (run / "wire-frames.jsonl").read_text().splitlines() if x.strip()]
    data = (run / f"wire-ch{channel}.bin").read_bytes()
    rows, missing, k, covered = [], 0, 0, 0
    for r in records:
        if r.get("ch") != channel:
            continue
        if "offset" in r:
            offset, size = r["offset"], r.get("bytes")
            require(type(offset) is int and type(size) is int and size >= 0
                    and offset == covered and offset + size <= len(data),
                    "wire binary coverage has a gap, overlap or out-of-range record")
            covered += size
        if "offset" in r and r.get("bytes") == 3 * leds:
            rows.append(dict(frame=k, rgb=data[r["offset"]:r["offset"] + r["bytes"]].hex(), guest_ns=r.get("start_ns")))
        else:
            missing += 1
        k += 1
    require(covered == len(data), "wire binary coverage leaves bytes without a metadata record")
    doc = dict(schema=SCHEMA, leds=leds, order="GRB", inputs=[],
               source=dict(kind="emulator", label=label, transforms=[], undecoded=missing),
               time=dict(source="none", exact=False, units="guest time not recorded as renderer input"),
               frame_counter=dict(origin=origin, complete=missing == 0, evidence=origin_evidence,
                                  note="transmission number on this channel"),
               frames=rows)
    return validate(doc)


def load_side(path):
    return validate(load_json(path))
