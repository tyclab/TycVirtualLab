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

from .model import LabError, load_json, require, validate_capture
from .strict import SCHEMA, validate

ORDER_INDEX = {"R": 0, "G": 1, "B": 2}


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
                 origin_evidence=None):
    """A completed TycVirtualLab ``vfl.capture.v1`` (original code in Ghidra/QEMU, or a host build).

    The harness supplied each frame's time, so millis/now are exact and injected (``time_us // 1000``, the value
    the profile's scheduler boundary writes). Read logs become ``reads``; supplied trace values become ``audio``.
    """
    validate_capture(capture)
    m = capture["manifest"]
    spec = next((b for b in capture["buses"] if b["id"] == bus), None)
    require(spec is not None, f"capture has no bus {bus}")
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
    frames = []
    for f in capture["frames"]:
        data = bytes.fromhex(f["buses"][bus])
        require(len(data) == 3 * spec["pixels"], "bus length is not RGB")
        data = reorder(data, src_order, dst)
        if stage:
            data = outstage(data, stage)
        t = f["time_us"]
        row = dict(frame=f["index"], millis=t // 1000, now=t // 1000, rgb=data.hex())
        r = reads.get(f["index"], {})
        row["reads"] = {name: len(r.get(log, [])) for name, log in (("clock", "clock"), ("rng", "rng"), ("audio", "adc"))
                        if logs[log]}
        if logs["rng"]:
            row["rng"] = r.get("rng", [])
        if trace is not None:
            row["audio"] = list(trace["frames"][f["index"]]["values"])
        frames.append(row)
    inputs = (["rng"] if logs["rng"] else []) + (["audio"] if trace is not None else [])
    transforms = []
    if dst != src_order:
        transforms.append(f"order {src_order}->{dst}")
    if stage:
        transforms.append(f"output stage {stage} (model, not part of the executed code)")
    doc = dict(schema=SCHEMA, leds=spec["pixels"], order=dst, inputs=inputs,
               source=dict(kind=kind, label=label, execution_kind=m["execution_kind"], backend=m["backend"],
                           input_sha256=m.get("input_sha256"), bus=bus, transforms=transforms,
                           limitations=m.get("limitations", [])[:8]),
               time=dict(source="injected", exact=True, units="ms = time_us // 1000 written by the scheduler boundary"),
               frame_counter=dict(origin=origin, complete=True,
                                  note="frame index = renderer call number from the harness start",
                                  evidence=origin_evidence or "the harness renders frame index i as renderer call i"),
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


def from_tap_stream(buf, *, leds, label, order="GRB", channel=0, quiet_before_ms=500.0, image_sha256=None,
                    settings=None, frame_us=30, origin="first frame on the wire after the device reset",
                    origin_evidence=None, first_effect_frame=0):
    """A live tap recording that starts before the device's reset.

    Frame counter: 0 is the first frame on the wire after the reset, which must follow at least
    ``quiet_before_ms`` of recording without any frame. Frames are numbered on the recorder's frame-start detector
    (an edge detector independent of byte decoding), so a frame whose bytes were lost keeps its number and so do
    all later frames; that frame simply has no row. Frames after the last flushed start batch continue on their
    FCHK sequence numbers. The counter is ``complete`` (every number right) only when the origin is proven, every
    verified frame pairs with one start, and the tail's FCHK numbers are contiguous. Rows exist only for frames whose bytes
    passed their FCHK CRC-32; the others appear as missing numbers. Long intervals (boot stalls) are reported, not
    used. Time is the recorder's clock, kept as ``recorder_us`` for reference and never used as a pairing key.
    """
    import bisect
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
    tx_us = leds * frame_us  # one frame on the wire: leds x 24 bits x 1.25 us
    lag_lo, lag_hi = tx_us - 200, tx_us + 4000 + 600  # the WSF2 time is the end of the 4 ms DMA buffer
    numbered, unmatched, tail = [], 0, []
    used = set()
    for g in good:
        e = ev_of(g["t_us"])
        j = bisect.bisect_right(st, e) - 1
        if e > st[-1] + lag_hi:
            tail.append(g)
        elif j >= 0 and lag_lo <= e - st[j] <= lag_hi and j not in used:
            used.add(j)
            numbered.append((j, g))
        else:
            unmatched += 1
    if tail:
        require(numbered, "no verified frame pairs with a frame start")
        j_last, g_last = numbered[-1]
        tail_gaps = tail[-1]["n"] - g_last["n"] - len(tail)
        for g in tail:
            numbered.append((j_last + g["n"] - g_last["n"], g))
    else:
        tail_gaps = 0
    starts_without_bytes = sum(1 for j in range(len(st)) if j not in used)
    rec_start = min(p[1] for p in pts)
    quiet_ms = (st[0] - rec_start) / 1000
    origin_ok = quiet_ms >= quiet_before_ms
    # A lost FRAMES batch would leave verified frames without a start (unmatched > 0); with none, a packet that
    # failed its CRC did not remove a counted start. Those failures are reported, not hidden.
    complete = bool(origin_ok and unmatched == 0 and tail_gaps == 0)
    intervals = [(b - a) / 1000 for a, b in zip(st, st[1:])]
    med = sorted(intervals)[len(intervals) // 2] if intervals else 0
    long_intervals = [[i, round(v, 3)] for i, v in enumerate(intervals) if med and v > 1.5 * med]
    # first_effect_frame: the wire frame that carries the origin (e.g. 1 when the firmware shows one boot frame before
    # its first effect call); it must be named with its evidence and is kept in the side, never searched for.
    require(type(first_effect_frame) is int and first_effect_frame >= 0, "first_effect_frame must be >= 0")
    rows = [dict(frame=j - first_effect_frame, rgb=g["data"].hex(), recorder_us=int(ev_of(g["t_us"])), fchk_n=g["n"])
            for j, g in numbered]
    doc = dict(schema=SCHEMA, leds=leds, order=order, inputs=[],
               source=dict(kind="chip", label=label, image_sha256=image_sha256, settings=settings or {},
                           transforms=[], recorder="tap v3 stream, WSF2 + FCHK CRC-32 + MSQ1 CRC-16",
                           verified_frames=len(good), rejected_frames=rejected, fchk_number_gaps=fchk_gaps,
                           msq1_crc_failures=bad, frame_starts=len(st),
                           starts_without_verified_frame=starts_without_bytes,
                           verified_frames_without_start=unmatched, tail_frames_after_last_start_batch=len(tail),
                           tail_fchk_gaps=tail_gaps, quiet_before_first_frame_ms=round(quiet_ms, 3),
                           first_effect_frame=first_effect_frame,
                           median_period_ms=med, long_intervals=long_intervals[:20]),
               time=dict(source="recorder", exact=False, units="recorder event clock; not the renderer's millis()"),
               frame_counter=dict(origin=origin, complete=complete, evidence=origin_evidence,
                                  note="numbered on recorder frame starts (tail: FCHK numbers); complete = origin proven "
                                       "by quiet, every verified frame paired with one start, contiguous tail numbers"),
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


def from_s3tap_blob(blob, *, leds, label, order="GRB", channel=0, quiet_before_ms=500.0, after_gap_ms=None,
                    image_sha256=None, settings=None, origin="first frame on the wire after the device reset",
                    origin_evidence=None):
    """An S3 tap PSRAM capture. Frames are numbered on the capture's per-channel frame counter from the origin:
    the first frame, proven by ``quiet_before_ms`` of capture before it, or with ``after_gap_ms`` the first frame
    after the first longer interval (a reset observed inside the capture). The counter is complete when no buffer
    was lost inside the numbered span and the frame counter is contiguous there."""
    recs = parse_s3tap_blob(blob)
    frames = [r for r in recs if r["kind"] == 1 and r["ch"] == channel]
    syncs = [r for r in recs if r["kind"] == 2 and r["ch"] == channel]
    hdr = next((r for r in recs if r["kind"] == 0), None)
    require(frames and syncs and hdr, "capture lacks frames, SYNC records or its header")
    good = [r for r in frames if len(r["pl"]) == 3 * leds and zlib.crc32(r["pl"]) == r["c"]]
    rejected = len(frames) - len(good)
    times = [r["a"] / 8.0 for r in frames]  # sample index at 8 MHz -> microseconds
    intervals = [(b - a) / 1000 for a, b in zip(times, times[1:])]
    if after_gap_ms is None:
        start_samples = _hdr_value(hdr, f"tot{channel}")
        require(start_samples is not None, "capture header lacks the sample count at its start")
        quiet_ms = (frames[0]["a"] - start_samples) / 8000.0
        origin_ok = quiet_ms >= quiet_before_ms
        first = 0
        rule = f"first frame, after {quiet_ms:.1f} ms of capture without frames"
    else:
        gap = next((i for i, v in enumerate(intervals) if v > after_gap_ms), None)
        require(gap is not None, f"no interval above {after_gap_ms} ms in the capture")
        first, origin_ok = gap + 1, True
        rule = f"first frame after the first interval above {after_gap_ms} ms ({intervals[gap]:.1f} ms after frame {gap})"
    n0 = frames[first]["n"]
    span = [r for r in frames[first:]]
    contiguous = all(b["n"] == a["n"] + 1 for a, b in zip(span, span[1:]))
    lo, hi = span[0]["a"], span[-1]["a"]
    lost = [r["c"] for r in syncs if lo <= r["a"] <= hi + 32000]
    buffers_lost = (max(lost) - min(lost)) if lost else None
    complete = bool(origin_ok and contiguous and buffers_lost == 0)
    rows = [dict(frame=r["n"] - n0, rgb=r["pl"].hex(), recorder_us=int(r["a"] / 8)) for r in good if r["n"] >= n0]
    med = sorted(intervals[first:])[len(intervals[first:]) // 2] if intervals[first:] else 0
    doc = dict(schema=SCHEMA, leds=leds, order=order, inputs=[],
               source=dict(kind="chip", label=label, image_sha256=image_sha256, settings=settings or {}, transforms=[],
                           recorder="S3 tap PSRAM capture, per-frame CRC-32, SYNC lost-buffer counter",
                           frames=len(frames), rejected_frames=rejected, frames_before_origin=first,
                           counter_contiguous=contiguous, buffers_lost_in_span=buffers_lost, origin_rule=rule,
                           median_period_ms=med,
                           long_intervals=[[i, round(v, 3)] for i, v in enumerate(intervals) if med and v > 1.5 * med][:20]),
               time=dict(source="recorder", exact=False, units="recorder sample clock; not the renderer's clock"),
               frame_counter=dict(origin=origin, complete=complete, evidence=origin_evidence,
                                  note="capture frame counter from the origin; complete = origin proven, counter "
                                       "contiguous, no buffer lost in the span"),
               frames=rows)
    return validate(doc)


# ---------------------------------------------------------------- Exoy run_whole (QEMU) wire records

def from_run_whole(run, *, channel, label, leds=480, origin="first-transmission"):
    """``run_whole.py`` output: wire-frames.jsonl + wire-ch<N>.bin, decoded wire bytes in GRB order.

    The emulator's guest clock is not recorded per renderer call here, so time is ``none``; the counter is the
    transmission number from the first transmission of the run (boot)."""
    run = Path(run)
    records = [json.loads(x) for x in (run / "wire-frames.jsonl").read_text().splitlines() if x.strip()]
    data = (run / f"wire-ch{channel}.bin").read_bytes()
    rows, missing = [], 0
    k = 0
    for r in records:
        if r.get("ch") != channel:
            continue
        if "offset" in r and r.get("bytes") == 3 * leds:
            rows.append(dict(frame=k, rgb=data[r["offset"]:r["offset"] + r["bytes"]].hex(), guest_ns=r.get("start_ns")))
        else:
            missing += 1
        k += 1
    doc = dict(schema=SCHEMA, leds=leds, order="GRB", inputs=[],
               source=dict(kind="emulator", label=label, transforms=[], undecoded=missing),
               time=dict(source="none", exact=False, units="guest time not recorded as renderer input"),
               frame_counter=dict(origin=origin, complete=missing == 0, note="transmission number on this channel"),
               frames=rows)
    return validate(doc)


def load_side(path):
    return validate(load_json(path))
