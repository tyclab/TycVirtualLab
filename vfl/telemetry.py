"""Per-frame telemetry of port images (``LFT1`` records) and its join with a chip wire recording.

Firmware built with ``-D LAMP_FRAME_TELEMETRY`` writes one framed record per ``WS2812FX::show()`` to its UART:

    "LFT1" u8 version=1 u8 kind u16 len payload[len] u16 crc   (CRC-16/CCITT-FALSE over version..payload)

kind 1, WLED frame (little endian):
    u32 show_index     show() calls since boot, 0-based: the wire frame number from the reset
    u32 service_index  effect renders since boot (service() frames)
    u32 now_up         millis() at the start of service()
    u32 strip_now      strip.now handed to the effects (now_up + timebase)
    u32 millis_end     millis() after the effects ran; differs from now_up when a mid-render millis() read
                       could have returned either value
    u32 show_us        esp_timer_get_time() (low 32 bits) just before the bus transmission
    u8  origin         1 service() frame, 2 any other show() (boot fill, off refresh, realtime)
    u8  bri            strip brightness of this show
    u8  rng_count      hw_random draws of the loop task since the previous record (saturates at 255)
    u8  rng_logged     values that follow (at most 8; fewer than rng_count means the list is truncated)
    u32 rng[rng_logged]
    u8  audio          1 if AudioReactive data follows
    [f32 volume_smth, i16 volume_raw, u8 geq[16]]
    u16 dropped        records dropped since the previous one (UART buffer full; never blocks the loop)

kind 2, HyperCube engine frame: u32 service_index, u32 frame_ms (the engine's millis), u8 vendor_rendered,
u8 bands_present, u16 bands[7] (MSGEQ7 values handed to the engine), u32 hwrng_before, u32 hwrng_after (the
engine's xorshift state around the render), u32 vendor_frame_crc, u8 frame_dim.
kind 3, Exoy lamp step: u32 service_index, u8 lamp, u32 step_ms, u8 ok, u16 mic_peak, u8 music, u8 rng_count,
u8 rng_logged, u32 rng[rng_logged] (esp_random draws of the step), u32 skipped (engine frames skipped). The join pairs record ``show_index`` k with wire frame k after the reset and refuses the
pairing unless the device's own show intervals agree with the recorder's frame-start intervals.
"""

from __future__ import annotations

import struct

from .model import LabError, number, require
from .strict import validate
from .strict_import import _crc16

MAGIC = b"LFT1"
# Join tolerance, NOT MEASURED: the device's show time (esp_timer, just before the bus starts) and the recorder's
# frame-start edge differ by the device-to-wire latency (bus start after show_us), whose frame-to-frame variation has
# not been measured on any device that writes LFT1 records. 300 us is an assumption: above the recorder's own
# start-to-start jitter seen on the bench recordings without telemetry (well under 100 us) and far below one frame
# (16-26 ms). Every joined side records the value; measure the latency before relying on a join at this tolerance.
JOIN_TOLERANCE_US = 300
JOIN_TOLERANCE_NOTE = ("assumed, not measured: device-to-wire latency variation (show_us to the recorder's frame "
                       "start) on a telemetry image")


def parse(buf):
    """All valid records, in order, plus the count of framed records that failed their CRC or whose payload does not
    match its kind's layout (counted, never raised)."""
    out, bad, i, n = [], 0, 0, len(buf)
    while True:
        i = buf.find(MAGIC, i)
        if i < 0 or i + 8 > n:
            break
        version, kind, length = struct.unpack_from("<BBH", buf, i + 4)
        end = i + 8 + length
        if version != 1 or end + 2 > n:
            i += 1
            continue
        if _crc16(buf[i + 4:end]) != struct.unpack_from("<H", buf, end)[0]:
            bad += 1
            i += 1
            continue
        payload = bytes(buf[i + 8:end])
        try:
            out.append(dict(kind=kind, offset=i, **(_decode(kind, payload))))
        except (struct.error, LabError):
            bad += 1
        i = end + 2
    return out, bad


def _decode(kind, p):
    if kind == 2:  # HyperCube engine frame (tycHyperWled hypercube_fx.cpp under LAMP_FRAME_TELEMETRY)
        require(len(p) == 37, "kind 2 record has the wrong length")
        service_index, frame_ms, rendered, have_bands = struct.unpack_from("<IIBB", p, 0)
        bands = list(struct.unpack_from("<7H", p, 10))
        rng_before, rng_after, crc, dim = struct.unpack_from("<IIIB", p, 24)
        return dict(service_index=service_index, frame_ms=frame_ms, vendor_rendered=bool(rendered),
                    bands=bands if have_bands else None, hwrng_before=rng_before, hwrng_after=rng_after,
                    vendor_frame_crc=crc, frame_dim=dim)
    if kind == 3:  # Exoy lamp step (tycExoyWled exoy_fx.cpp under LAMP_FRAME_TELEMETRY)
        service_index, lamp, step_ms, ok, peak, music, rng_count, rng_logged = struct.unpack_from("<IBIBHBBB", p, 0)
        rng = list(struct.unpack_from(f"<{rng_logged}I", p, 15))
        skipped, = struct.unpack_from("<I", p, 15 + 4 * rng_logged)
        require(len(p) == 19 + 4 * rng_logged, "kind 3 record has the wrong length")
        return dict(service_index=service_index, lamp=lamp, step_ms=step_ms, ok=bool(ok), mic_peak=peak,
                    music=bool(music), rng_count=rng_count, rng=rng, skipped=skipped)
    if kind != 1:
        return dict(payload=p.hex())
    require(len(p) >= 31, "kind 1 record is shorter than its fixed fields")
    show_index, service_index, now_up, strip_now, millis_end, show_us, origin, bri, rng_count, rng_logged = \
        struct.unpack_from("<IIIIIIBBBB", p, 0)
    at = 28
    rng = list(struct.unpack_from(f"<{rng_logged}I", p, at)) if rng_logged else []
    at += 4 * rng_logged
    audio_present = p[at]
    at += 1
    audio = None
    if audio_present:
        smth, raw = struct.unpack_from("<fh", p, at)
        geq = list(p[at + 6:at + 22])
        audio = dict(volume_smth=smth, volume_raw=raw, geq=geq)
        at += 22
    dropped, = struct.unpack_from("<H", p, at)
    require(at + 2 == len(p), "telemetry record length disagrees with its fields")
    return dict(show_index=show_index, service_index=service_index, now_up=now_up, strip_now=strip_now,
                millis_end=millis_end, show_us=show_us, origin=origin, bri=bri, rng_count=rng_count,
                rng=rng, audio=audio, dropped=dropped)


def frame(kind, payload):
    body = struct.pack("<BBH", 1, kind, len(payload)) + payload
    return MAGIC + body + struct.pack("<H", _crc16(body))


def encode(record):
    """The firmware's kind 1 record layout, for tests and fixtures."""
    rng = record.get("rng", [])
    p = struct.pack("<IIIIIIBBBB", record["show_index"], record["service_index"], record["now_up"],
                    record["strip_now"], record["millis_end"], record["show_us"], record.get("origin", 1),
                    record.get("bri", 255), record.get("rng_count", len(rng)), len(rng))
    p += struct.pack(f"<{len(rng)}I", *rng)
    audio = record.get("audio")
    if audio:
        p += b"\x01" + struct.pack("<fh", audio["volume_smth"], audio["volume_raw"]) + bytes(audio["geq"])
    else:
        p += b"\x00"
    p += struct.pack("<H", record.get("dropped", 0))
    body = struct.pack("<BBH", 1, 1, len(p)) + p
    return MAGIC + body + struct.pack("<H", _crc16(body))


def join(chip_side, records, *, tolerance_us=JOIN_TOLERANCE_US):
    """Attach telemetry to a tap-stream side.

    A row takes the record whose ``show_index`` equals its ``wire_frame`` (the wire number from the reset, also when
    the side's ``frame`` key starts later). The join is accepted only if, for every pair of consecutive wire frames,
    the device's show interval (show_us) and the recorder's frame-start interval (start_us) agree within
    ``tolerance_us`` (recorded in the side; the default is not measured, see JOIN_TOLERANCE_US): a check of the
    one-to-one mapping, with nothing chosen to make it agree. The check detects a
    shifted mapping only where intervals vary (a boot stall, a slow frame). A row without a record is dropped and
    counted. A frame whose millis() moved during the render keeps ``now`` but gets no ``millis``: it cannot pair by
    time and the comparator counts it as unkeyed.
    """
    require(number(tolerance_us, "telemetry tolerance_us") >= 0, "telemetry tolerance_us must be nonnegative")
    validate(chip_side)
    require(chip_side["frame_counter"].get("complete"), "the chip side's frame counter is not proven complete")
    k1 = [r for r in records if r["kind"] == 1]
    require(k1, "no WLED frame records")
    by_show = {}
    for r in k1:
        require(r["show_index"] not in by_show, f"show_index {r['show_index']} repeats")
        by_show[r["show_index"]] = r
    frames, ambiguous, without_record, checked, prev, bad_intervals = [], 0, 0, 0, None, []
    supported = set()
    for f in chip_side["frames"]:
        wire = f.get("wire_frame", f["frame"])
        r = by_show.get(wire)
        if r is None:
            without_record += 1
            continue
        row = dict(f, now=r["strip_now"], reads={"rng": r["rng_count"]})
        if r["millis_end"] == r["now_up"]:
            row["millis"] = r["now_up"]
        else:
            ambiguous += 1
        if len(r["rng"]) == r["rng_count"]:
            row["rng"] = r["rng"]
        if r["audio"]:
            row["audio"] = [r["audio"]["volume_smth"], r["audio"]["volume_raw"]] + r["audio"]["geq"]
        if prev is not None and wire == prev[0] + 1 and "start_us" in f and "start_us" in prev[1]:
            device = (r["show_us"] - prev[2]["show_us"]) & 0xFFFFFFFF
            recorder = f["start_us"] - prev[1]["start_us"]
            checked += 1
            supported.update((prev[0], wire))
            if abs(device - recorder) > tolerance_us:
                bad_intervals.append([wire, device, round(recorder, 3)])
        prev = (wire, f, r)
        frames.append(row)
    if bad_intervals:
        raise LabError(f"telemetry and recording disagree on {len(bad_intervals)} frame intervals, first "
                       f"{bad_intervals[0]}: the show index is not the wire frame number")
    require(frames, "no row has a telemetry record")
    require(checked > 0, "no frame interval could be checked (rows lack start_us): the mapping is not verified")
    unsupported = [f.get("wire_frame", f["frame"]) for f in frames if f.get("wire_frame", f["frame"]) not in supported]
    require(not unsupported, f"{len(unsupported)} row(s) lack checked timing evidence: {unsupported[:20]}")
    inputs = (["now"] + [name for name in ("millis", "rng", "audio") if all(name in row for row in frames)])
    for row in frames:
        for name in ("rng", "audio"):
            if name in row and name not in inputs:
                del row[name]
    doc = dict(chip_side, frames=frames, inputs=inputs,
               time=dict(source="telemetry", exact=True,
                         units="device millis()/strip.now from LFT1 records joined by show index = wire frame"),
               source=dict(chip_side["source"], telemetry=dict(records=len(k1), joined=len(frames),
                                                                rows_without_record=without_record,
                                                                intervals_checked=checked,
                                                                tolerance_us=tolerance_us,
                                                                tolerance=JOIN_TOLERANCE_NOTE
                                                                if tolerance_us == JOIN_TOLERANCE_US else "supplied",
                                                                ambiguous_millis_frames=ambiguous,
                                                                dropped_by_device=sum(r["dropped"] for r in k1))))
    return validate(doc)
