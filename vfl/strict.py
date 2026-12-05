"""Compare output bytes for frames paired by recorded keys and report input coverage and mismatches.

A side is a ``vfl.strict-frames.v1`` document: per frame its pairing key (``frame``: counter from a declared
origin, and/or ``millis``/``now``: the clock values the renderer used), any recorded ``rng`` draws and ``audio``
values, observed input reads (``reads``), and the output bytes (``rgb``).

Frames are paired only by equal recorded keys. This module has no offset, shift, search or fit: a frame whose key
one side lacks is unpaired or unkeyed, and the report counts it. A window is an explicit rule with a stated reason;
every frame it excludes that both sides hold is listed with its difference count.

Verdict order: a pairing that is not valid (no exact renderer clock for time pairing; no common origin with
evidence, a counter not proven complete, or a boot-frame claim the side does not show, for frame pairing) gives
INCOMPLETE whatever the bytes say. Then INPUT-MISMATCH (bytes from different inputs say nothing about the
implementation), DIFFERENT (a frame differs whose every input is recorded on both sides and equal, or shown unread),
DIFFERENT-INPUTS-UNRECORDED (bytes differ, no differing frame has every input known, and in at least one differing
frame some input is recorded by neither side and not shown unread while none is recorded on one side only without
being shown unread, or read and recorded by neither), INCOMPLETE (differences only in frames with an input recorded
on one side only and not shown unread, or read and
recorded by neither, frames not compared, inputs not observed, rows the telemetry join dropped), UNINFORMATIVE,
EQUAL-INPUTS-UNRECORDED (every compared byte is equal, but in some frame an input is recorded by neither side and
not shown unread: equal bytes do not show equal inputs), EXACT (every compared byte is equal and every input of
every compared frame is recorded on both sides and equal, or shown unread).
Exit codes: EXACT 0, DIFFERENT 1, INCOMPLETE 2, INPUT-MISMATCH 3, UNINFORMATIVE 4, DIFFERENT-INPUTS-UNRECORDED 6,
EQUAL-INPUTS-UNRECORDED 7. With controls enabled, EXACT exits 5 unless the planted fault and at least one
wrong-input control fail as required; controls change no other verdict's exit code.

Results are ``vfl.strict-comparison.v2``. A stored ``v1`` result was made before EQUAL-INPUTS-UNRECORDED existed:
its EXACT says only that the compared bytes were equal, and its ``unrecorded_inputs`` names what nobody recorded.
"""

from __future__ import annotations

import copy
import hashlib
import json
from collections import Counter

from .model import LabError, choice, integer, mapping, require

SCHEMA = "vfl.strict-frames.v1"
RESULT_SCHEMA = "vfl.strict-comparison.v2"
CONTROLS_SCHEMA = "vfl.strict-controls.v2"
VERDICT_EXIT = {"EXACT": 0, "DIFFERENT": 1, "INCOMPLETE": 2, "INPUT-MISMATCH": 3, "UNINFORMATIVE": 4,
                "DIFFERENT-INPUTS-UNRECORDED": 6, "EQUAL-INPUTS-UNRECORDED": 7}
CONTROLS_NOT_FAILED_EXIT = 5
TIME_SOURCES = {"injected", "telemetry", "recorder", "none"}
KINDS = {"oracle", "port-host", "chip", "emulator", "prediction"}
INPUTS = ("millis", "now", "rng", "audio")
READ_KIND = {"millis": "clock", "now": "clock", "rng": "rng", "audio": "audio"}
WRONG_INPUTS = {"clock", "rng", "audio", "history"}
# The per-frame fields a declared wrong input may change in a re-render control; any other input must stay equal.
WRONG_INPUT_FIELDS = {"clock": ("millis", "now"), "rng": ("rng",), "audio": ("audio",), "history": ("frame",)}
SAME_RENDERER = ("backend", "execution_kind", "profile_sha256", "bus", "transforms")
SEPARATE_RENDER = ("input_sha256", "capture_sha256")
ORDERS = {"RGB", "GRB", "BGR", "RBG", "GBR", "BRG"}
# The shortest silence that may stand for a reset: the quiet before a recording's origin and the gap after claimed
# boot frames. The bench recordings show frame periods of 22-24 ms, stalls of up to 72 ms (port, 2 recordings),
# 373 ms (Exoy chip) and 828 ms (factory GLORB, after wire frame 49 in all 4 Running recordings), and boot gaps of
# 975 and 985 ms (port, WLED 16.0.1) after the black boot frame. 500 ms is 20 frame periods and half the boot gap
# those recordings show. A gap alone never proves a boot (the factory stall is longer): boot frames must also be black from wire frame 0.
MIN_GAP_MS = 500.0


def _hex(value, name):
    require(isinstance(value, str) and len(value) % 2 == 0, f"{name} must be hex bytes")
    try:
        return bytes.fromhex(value)
    except ValueError as exc:
        raise LabError(f"{name} must be hex bytes") from exc


def _text(value):
    return isinstance(value, str) and bool(value.strip())


def validate(doc):
    """Check one side and return it. Frame counters must strictly increase in file order; an origin needs evidence."""
    mapping(doc, "strict frames")
    require(doc.get("schema") == SCHEMA, f"schema must be {SCHEMA}")
    source = mapping(doc.get("source"), "source")
    choice(source.get("kind"), KINDS, f"source.kind must be one of {sorted(KINDS)}")
    require(_text(source.get("label")), "source.label required")
    if "wrong_input" in source:
        w = mapping(source["wrong_input"], "source.wrong_input")
        choice(w.get("input"), WRONG_INPUTS, f"source.wrong_input.input must be one of {sorted(WRONG_INPUTS)}")
        require(_text(w.get("change")), "source.wrong_input.change must describe the wrong input")
        choice(w.get("replaces"), {"left", "right"}, "source.wrong_input.replaces must be left or right")
    integer(source.get("frame_offset", 0), "source.frame_offset", 0)
    require(not (source.get("frame_offset", 0) or source.get("keys_from", "capture") != "capture")
            or "wrong_input" in source,
            "a side relabelled by keys from another trace or by a frame offset must declare source.wrong_input: only "
            "a re-render control may carry keys it was not rendered with")
    leds = integer(doc.get("leds"), "leds", 1, 65536)
    choice(doc.get("order"), ORDERS, "order must name a colour order")
    time = mapping(doc.get("time"), "time")
    choice(time.get("source"), TIME_SOURCES, f"time.source must be one of {sorted(TIME_SOURCES)}")
    require(type(time.get("exact")) is bool, "time.exact must be a boolean")
    require(not time["exact"] or time["source"] in ("injected", "telemetry"),
            "only injected or telemetry time can be exact; a recorder clock is not the renderer's clock")
    frames_meta = mapping(doc.get("frame_counter", {"origin": None}), "frame_counter")
    if frames_meta.get("origin") is not None:
        require(_text(frames_meta["origin"]), "frame_counter.origin must be text")
        require(type(frames_meta.get("complete")) is bool, "frame_counter.complete must be a boolean")
        require(_text(frames_meta.get("evidence")), "frame_counter.evidence must say why the origin holds")
    declared = doc.get("inputs", [])
    require(isinstance(declared, list) and all(x in INPUTS for x in declared) and len(set(declared)) == len(declared),
            f"inputs must list distinct names from {INPUTS}")
    frames = doc.get("frames")
    require(isinstance(frames, list) and frames, "frames must be a nonempty list")
    previous = None
    for i, f in enumerate(frames):
        mapping(f, f"frame {i}")
        rgb = _hex(f.get("rgb"), f"frame {i} rgb")
        require(len(rgb) == 3 * leds, f"frame {i} rgb must hold {leds} LEDs")
        if "frame" in f:
            integer(f["frame"], f"frame {i} counter", -(2**31), 2**63 - 1)
            require(previous is None or f["frame"] > previous, "frame counters must strictly increase")
            previous = f["frame"]
        for key in ("millis", "now", "rendered_ms", "rendered_now"):
            if key in f:
                integer(f[key], f"frame {i} {key}", 0, 2**64 - 1)
        for key in ("rng", "audio"):
            if key in f:
                require(isinstance(f[key], list) and all(type(v) in (int, float) for v in f[key]),
                        f"frame {i} {key} must be a list of numbers")
        for key in declared:
            require(key in f, f"frame {i} lacks declared input {key}")
        if "reads" in f:
            reads = mapping(f["reads"], f"frame {i} reads")
            for kind, n in reads.items():
                choice(kind, {"clock", "rng", "audio"}, f"frame {i} reads kind")
                integer(n, f"frame {i} reads.{kind}", 0)
    return doc


def window_rule(window):
    """A window is ``{"first": int, "last": int, "reason": text}``: inclusive, on the frame counter (frame pairing)
    or on millis (time pairing). A window without a reason is refused."""
    if window is None:
        return None
    mapping(window, "window")
    first = integer(window.get("first"), "window.first", -(2**31), 2**63 - 1)
    last = integer(window.get("last"), "window.last", -(2**31), 2**63 - 1)
    require(first <= last, "window.first must not exceed window.last")
    require(_text(window.get("reason")), "a window needs a stated reason (the rule and its evidence)")
    return dict(first=first, last=last, reason=window["reason"].strip())


def _key(frame, pairing):
    if pairing == "frame":
        return frame.get("frame")
    if "millis" in frame and "now" in frame:
        return (frame["millis"], frame["now"])
    return None


def _position(frame, pairing):
    """Where a frame lies for the window: its counter, or its millis (else now) under time pairing."""
    if pairing == "frame":
        return frame.get("frame")
    return frame.get("millis", frame.get("now"))


def _label(frame, key):
    return frame.get("frame", list(key) if isinstance(key, tuple) else key)


def _byte_diffs(x, y, order, label):
    return [dict(frame=label, led=j // 3, channel=order[j % 3], left=p, right=q)
            for j, (p, q) in enumerate(zip(x, y)) if p != q]


def _boot_problems(doc, side):
    """A side whose counter starts after ``source.first_effect_frame`` N boot frames must show the claim: a boot
    record of N black frames followed by a gap of at least MIN_GAP_MS, rows for wire frames 0..N-1 that are black,
    every row numbered wire_frame - N, and (where the rows carry start times) the gap itself. Rows that carry
    ``wire_frame`` must be numbered wire_frame - N whatever N is, also N = 0."""
    n = doc["source"].get("first_effect_frame") or 0
    rows = {f["wire_frame"]: f for f in doc["frames"] if "wire_frame" in f}
    if not n:
        if any(f["frame"] != f["wire_frame"] for f in rows.values()):
            return [f"{side} rows are not numbered wire_frame - 0, the 0 boot frame(s) its source records"]
        return []
    why = []
    boot = doc["source"].get("boot_frames")
    if not isinstance(boot, dict) or boot.get("frames") != n or boot.get("black") is not True:
        why.append(f"source.boot_frames does not record {n} black boot frame(s)")
    else:
        gap, floor = boot.get("gap_ms"), boot.get("boot_gap_ms")
        if not all(isinstance(v, (int, float)) and v >= MIN_GAP_MS for v in (gap, floor)) or gap < floor:
            why.append(f"source.boot_frames gap {gap!r} ms / required {floor!r} ms is under the {MIN_GAP_MS} ms floor "
                       f"or under its own requirement")
    if any(j not in rows or any(bytes.fromhex(rows[j]["rgb"])) for j in range(n)):
        why.append(f"wire frames 0..{n - 1} are not all present and black")
    if not rows or any(f["frame"] != f["wire_frame"] - n for f in rows.values()):
        why.append(f"rows are not numbered wire_frame - {n}")
    if n - 1 in rows and n in rows and "start_us" in rows[n - 1] and "start_us" in rows[n]:
        gap = (rows[n]["start_us"] - rows[n - 1]["start_us"]) / 1000
        if gap < MIN_GAP_MS:
            why.append(f"the rows' start times put wire frame {n} {gap:.1f} ms after the last boot frame")
    return [f"{side} claims {n} boot frame(s) before its origin but " + "; ".join(why)] if why else []


def _counter_problems(doc, side):
    """Why a side's frame counter cannot pair (no origin, not proven complete, boot claim not shown)."""
    fc = doc.get("frame_counter", {})
    if fc.get("origin") is None:
        return [f"{side} declares no frame-counter origin"]
    problems = []
    if not fc.get("complete"):
        problems.append(f"{side} frame counter is not proven complete (frames may be missing or misnumbered)")
    return problems + _boot_problems(doc, side)


def _common_origin(left, right):
    origins = [doc.get("frame_counter", {}).get("origin") for doc in (left, right)]
    return origins if origins[0] is None or origins[1] is None or origins[0] != origins[1] else None


def _pairing_problems(left, right, pairing):
    problems = []
    if pairing == "time":
        for side, doc in (("left", left), ("right", right)):
            if not doc["time"]["exact"]:
                problems.append(f"{side} has no exact renderer time ({doc['time']['source']}): time pairing impossible")
    else:
        mismatch = _common_origin(left, right)
        if mismatch:
            problems.append(f"frame counters have no common declared origin: {mismatch[0]!r} vs {mismatch[1]!r}")
        for side, doc in (("left", left), ("right", right)):
            if doc.get("frame_counter", {}).get("origin") is not None:
                problems += _counter_problems(doc, side)
    return problems


def _tables(doc, side, pairing, rule):
    inside, outside, unkeyed = {}, {}, []
    for f in doc["frames"]:
        k = _key(f, pairing)
        pos = _position(f, pairing)
        if rule is not None and pos is not None and not rule["first"] <= pos <= rule["last"]:
            if k is not None:
                require(k not in outside, f"{side} repeats pairing key {k}")
                outside[k] = f
            continue
        if k is None:
            unkeyed.append(f.get("frame", pos))  # no pairing key: counted, never silently dropped
            continue
        require(k not in inside, f"{side} repeats pairing key {k}")
        inside[k] = f
    return inside, outside, unkeyed


def compare(left, right, *, pairing="time", window=None, max_listed=None):
    """Compare two validated sides. See the module text for the rules and the verdict order. A re-rendered
    wrong-input side (``source.wrong_input``) is refused: its keys may be labels it was not rendered with, so it is
    used only by the controls."""
    require(side_digest(left) != side_digest(right), "the same side was supplied twice (identical digests)")
    for side, doc in (("left", left), ("right", right)):
        require(not (isinstance(doc, dict) and isinstance(doc.get("source"), dict) and "wrong_input" in doc["source"]),
                f"{side} is a re-rendered wrong-input side (source.wrong_input): its keys may be labels it was not "
                f"rendered with; use it only as a control (--rerender)")
    return _compare(left, right, pairing=pairing, window=window, max_listed=max_listed)


def _compare(left, right, *, pairing="time", window=None, max_listed=None):
    validate(left)
    validate(right)
    choice(pairing, {"time", "frame"}, "pairing must be time or frame")
    require(left["leds"] == right["leds"], "the sides hold different LED counts")
    require(left["order"] == right["order"], "the sides use different colour orders; convert one side explicitly")
    rule = window_rule(window)
    order = left["order"]
    structural = _pairing_problems(left, right, pairing)
    li, lo, lu = _tables(left, "left", pairing, rule)
    ri, ro, ru = _tables(right, "right", pairing, rule)
    coverage = []
    for side, unk in (("left", lu), ("right", ru)):
        if unk:
            coverage.append(f"{side} has {len(unk)} frame(s) without a pairing key inside the window "
                            f"(e.g. an ambiguous clock): {unk[:10]}")
    paired = sorted(set(li) & set(ri))
    unpaired = {"left": len(set(li) - set(ri)), "right": len(set(ri) - set(li))}
    if unpaired["left"] or unpaired["right"]:
        coverage.append(f"unpaired frames inside the window: left {unpaired['left']}, right {unpaired['right']}")
    if not paired:
        coverage.append("no frame pairs")
    for side, doc in (("left", left), ("right", right)):
        tel = doc["source"].get("telemetry")
        missing = tel.get("rows_without_record", 0) if isinstance(tel, dict) else 0
        if missing:
            coverage.append(f"{side} has {missing} recorded frame(s) without a telemetry record (dropped by the join)")

    # Under time pairing the frame counters are an input when both count from one origin and both are proven: equal
    # clock values at different call numbers are different inputs.
    frame_input = (pairing == "time" and _common_origin(left, right) is None
                   and not _counter_problems(left, "left") and not _counter_problems(right, "right"))
    declared = {"left": set(left.get("inputs", [])), "right": set(right.get("inputs", []))}
    input_mismatches, unobserved, unrecorded_reads, diffs, per_frame = [], {}, {}, [], []
    equal_unrecorded, equal_unrecorded_names = 0, set()  # equal frames with an input nobody recorded or showed unread
    lit = {"left": set(), "right": set()}
    for k in paired:
        a, b = li[k], ri[k]
        label = _label(a, k)
        unknown = []  # inputs recorded on one side only (not shown unread), or read and recorded by neither
        unrecorded = []  # inputs recorded by neither side and not shown unread
        for name in INPUTS:
            if name in ("millis", "now") and pairing == "time":
                continue  # part of the key: equal by construction
            ina, inb = name in declared["left"], name in declared["right"]
            kind = READ_KIND[name]
            known = [f["reads"][kind] for f in (a, b) if kind in f.get("reads", {})]
            if ina and inb:
                if a[name] != b[name]:
                    input_mismatches.append(dict(frame=label, input=name, left=a[name], right=b[name]))
            elif ina or inb:
                # Recorded on one side only: acceptable only if a side shows the reads and every side that shows
                # them shows none in this frame.
                if not (known and all(n == 0 for n in known)):
                    unobserved[name] = unobserved.get(name, 0) + 1
                    unknown.append(name)
            elif any(n > 0 for n in known):
                unrecorded_reads[name] = unrecorded_reads.get(name, 0) + 1
                unknown.append(name)
            elif not known:
                unrecorded.append(name)
        if frame_input:
            if "frame" in a and "frame" in b:
                if a["frame"] != b["frame"]:
                    input_mismatches.append(dict(frame=label, input="frame", left=a["frame"], right=b["frame"]))
            else:
                unobserved["frame"] = unobserved.get("frame", 0) + 1
                unknown.append("frame")
        x, y = bytes.fromhex(a["rgb"]), bytes.fromhex(b["rgb"])
        if any(x):
            lit["left"].add(x)
        if any(y):
            lit["right"].add(y)
        frame_diffs = _byte_diffs(x, y, order, label)
        if frame_diffs:
            diffs.extend(frame_diffs)
            per_frame.append(dict(frame=label, bytes=len(frame_diffs), leds=len({d["led"] for d in frame_diffs}),
                                  inputs_unknown=unknown, inputs_unrecorded=unrecorded))
        elif unrecorded:
            equal_unrecorded += 1
            equal_unrecorded_names.update(unrecorded)
    for name, n in sorted(unobserved.items()):
        coverage.append(f"input {name} recorded on one side only and not shown unread in {n} frame(s)")
    for name, n in sorted(unrecorded_reads.items()):
        coverage.append(f"input {name} read by the code in {n} frame(s) but recorded by neither side")
    unknown_diff = [p["frame"] for p in per_frame if p["inputs_unknown"]]
    if unknown_diff:
        coverage.append(f"{len(unknown_diff)} differing frame(s) whose inputs are not known equal (recorded on one "
                        f"side only, or read and recorded by neither): {_some(unknown_diff)}")
    # A frame with an input known on one side only is counted above; the rest may still lack an input entirely.
    unrecorded_diff = [p["frame"] for p in per_frame if p["inputs_unrecorded"] and not p["inputs_unknown"]]
    clean_diff = [p for p in per_frame if not p["inputs_unknown"] and not p["inputs_unrecorded"]]
    if unrecorded_diff:
        names = sorted({n for p in per_frame for n in p["inputs_unrecorded"]}, key=INPUTS.index)
        coverage.append(f"{len(unrecorded_diff)} differing frame(s) whose inputs {', '.join(names)} are recorded by "
                        f"neither side and not shown unread: {_some(unrecorded_diff)}")
    informative = len(lit["left"]) >= 2 and len(lit["right"]) >= 2

    excluded = []
    for k in sorted(set(lo) & set(ro)):
        a, b = lo[k], ro[k]
        n = len(_byte_diffs(bytes.fromhex(a["rgb"]), bytes.fromhex(b["rgb"]), order, None))
        excluded.append(dict(frame=_label(a, k), differing_bytes=n))
    excluded_one_side = {"left": len(set(lo) - set(ro)), "right": len(set(ro) - set(lo))}

    if structural:
        verdict = "INCOMPLETE"
    elif input_mismatches:
        verdict = "INPUT-MISMATCH"
    elif clean_diff:  # a frame differs whose every input is recorded and equal, or shown unread
        verdict = "DIFFERENT"
    elif unrecorded_diff:  # bytes differ, but some input of every such frame is recorded by nobody
        verdict = "DIFFERENT-INPUTS-UNRECORDED"
    elif coverage:  # includes differences only in frames with an input known on one side only
        verdict = "INCOMPLETE"
    elif not informative:
        verdict = "UNINFORMATIVE"
    elif equal_unrecorded:  # every byte equal, but some input of such a frame is recorded by nobody
        verdict = "EQUAL-INPUTS-UNRECORDED"
    else:  # every byte equal, every input of every compared frame recorded and equal or shown unread
        verdict = "EXACT"
    listed = diffs if max_listed is None else diffs[:max_listed]
    return dict(
        schema=RESULT_SCHEMA, verdict=verdict, exit=VERDICT_EXIT[verdict], pairing=pairing,
        window=rule,
        left=dict(source=left["source"], time=left["time"], frame_counter=left.get("frame_counter"),
                  sha256=side_digest(left)),
        right=dict(source=right["source"], time=right["time"], frame_counter=right.get("frame_counter"),
                   sha256=side_digest(right)),
        pairs=len(paired), unpaired=unpaired, unkeyed={"left": len(lu), "right": len(ru)},
        pairing_problems=structural, incomplete_reasons=structural + coverage,
        unrecorded_inputs=[name for name in INPUTS if name not in declared["left"] and name not in declared["right"]
                           and not (pairing == "time" and name in ("millis", "now"))],
        input_mismatches=input_mismatches, frame_counter_compared=frame_input,
        differing_frames=len(per_frame), differing_bytes=len(diffs), equal_frames=len(paired) - len(per_frame),
        differing_frames_inputs_unknown=unknown_diff, differing_frames_inputs_unrecorded=unrecorded_diff,
        equal_frames_inputs_unrecorded=dict(frames=equal_unrecorded,
                                            inputs=sorted(equal_unrecorded_names, key=INPUTS.index)),
        excluded_by_window=excluded, excluded_by_window_one_side=excluded_one_side,
        excluded_differing_frames=sum(1 for e in excluded if e["differing_bytes"]),
        distinct_lit_frames={"left": len(lit["left"]), "right": len(lit["right"])}, informative=informative,
        per_frame=per_frame, differences=listed, differences_listed=len(listed),
        rule="Frames pair by equal recorded keys. differing_bytes counts every byte difference in the compared pairs. "
             "differences_listed counts those included. EXACT needs every input of every compared frame recorded on "
             "both sides and equal, or shown unread. EQUAL-INPUTS-UNRECORDED: every compared byte is equal, no "
             "earlier verdict of the order applies, and some compared frame has an input recorded by neither side "
             "and not shown unread.")


def _some(labels, n=20):
    return f"{labels[:n]}" + (f" and {len(labels) - n} more" if len(labels) > n else "")


def side_digest(doc):
    return hashlib.sha256(json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


# ---------------------------------------------------------------- controls

def planted_fault(left, right, pairing, window=None):
    """A copy of ``right`` with bit 0 flipped in one byte that is equal on both sides in a paired frame (searching
    from the middle pair outwards), so the expected result is exactly one more difference at a known place.
    Returns (None, None) when no paired frame has an equal byte."""
    rule = window_rule(window)
    li, _, _ = _tables(left, "left", pairing, rule)
    ri, _, _ = _tables(right, "right", pairing, rule)
    keys = sorted(set(li) & set(ri))
    if not keys:
        return None, None
    mid = len(keys) // 2
    for k in keys[mid:] + keys[:mid]:
        x, y = bytes.fromhex(li[k]["rgb"]), bytes.fromhex(ri[k]["rgb"])
        j = next((i for i, (p, q) in enumerate(zip(x, y)) if p == q), None)
        if j is None:
            continue
        doc = copy.deepcopy(right)
        frame = next(f for f in doc["frames"] if _key(f, pairing) == k)
        data = bytearray(y)
        data[j] ^= 1
        frame["rgb"] = data.hex()
        doc["source"] = dict(doc["source"], label=doc["source"]["label"] + " + planted fault")
        return doc, dict(frame=_label(frame, k), led=j // 3, channel=doc["order"][j % 3])
    return None, None


def planted_ok(base, planted, where):
    """The planted fault failed as required: exactly one more differing byte than the baseline, at that place."""
    if planted is None or where is None:
        return False
    hit = any(d["frame"] == where["frame"] and d["led"] == where["led"] and d["channel"] == where["channel"]
              for d in planted["differences"])
    return hit and planted["verdict"] != "EXACT" and planted["differing_bytes"] == base["differing_bytes"] + 1


def _clock(frame):
    return frame.get("millis"), frame.get("now")


def _rendered_clock(frame):
    """The clocks supplied to the renderer, falling back to the recorded keys."""
    if "rendered_ms" in frame:
        return frame["rendered_ms"], frame.get("rendered_now", frame["rendered_ms"])
    return _clock(frame)


def _rerender_problems(original, wrong):
    """Why ``wrong`` is not shown to be a separate render, by the renderer and output path of the side it replaces,
    on another input, according to the side's declarations."""
    o, s = original["source"], wrong["source"]
    if s.get("wrong_input") is None:
        return ["it declares no source.wrong_input"]
    problems = [f"source.{f} {s.get(f)!r} is not recorded or differs from the replaced side's {o.get(f)!r}: not the "
                f"same renderer and output path" for f in SAME_RENDERER if o.get(f) is None or o.get(f) != s.get(f)]
    for f in SEPARATE_RENDER:
        if o.get(f) is None or s.get(f) is None or o.get(f) == s.get(f):
            problems.append(f"source.{f} is not recorded on both sides or is equal ({s.get(f)!r}): no evidence of a "
                            f"separate render on another input")
    if o.get("request_id") is not None and (not s.get("request_id") or o["request_id"] == s["request_id"]):
        problems.append("source.request_id is missing or is the replaced side's: no separate run recorded")
    return problems


def rerender_control(left, right, wrong, *, pairing, window=None):
    """Compare with one side replaced by the same renderer run on a declared wrong input (``source.wrong_input``).

    The control counts only when it is verified (see ``_rerender_problems``) and its declared kind matches what the
    sides show changed: a frame offset only for a wrong history; a rendered clock other than the replaced side's only
    for a wrong clock (so a history render whose frames were drawn at a neighbour's time, a relabel in effect, is
    refused); a wrong rng or audio only when that input is recorded on both sides. It counts only frames that carry
    the declared change: for a wrong clock, frames rendered with another clock; for rng or audio, frames whose value
    differs; for a history, every frame with a clock on the replaced side. A change of an undeclared input refuses
    the control. It fails as required when, on the counted frames, the declared input's mismatches or the differing
    bytes grow; ``dependence_changed_frames`` counts the counted frames whose bytes changed against the replaced
    side."""
    validate(wrong)
    w = wrong["source"].get("wrong_input")
    original = left if w is not None and w["replaces"] == "left" else right
    problems = _rerender_problems(original, wrong)
    rule = window_rule(window)
    oi, _, _ = _tables(original, "original", pairing, rule)
    wi, _, _ = _tables(wrong, "wrong", pairing, rule)
    common = set(oi) & set(wi)
    kind = w["input"] if w is not None else None
    if w is not None:
        offset = wrong["source"].get("frame_offset", 0) or w.get("frame_offset", 0)
        if offset and kind != "history":
            problems.append(f"frame offset {offset}: only a wrong history relabels frames, not a wrong {kind}")
        moved = sum(1 for k in common if _rendered_clock(wi[k]) != _clock(oi[k]))
        if moved and kind != "clock":
            problems.append(f"{moved} compared frame(s) were rendered with a clock other than the replaced side's: "
                            f"only a wrong clock may change it, not a wrong {kind}")
        if kind in ("rng", "audio") and not (kind in wrong.get("inputs", []) and kind in original.get("inputs", [])):
            problems.append(f"input {kind} is not recorded on both sides: a wrong {kind} is not shown")
    if kind == "clock":
        counted = {k for k in common if _rendered_clock(wi[k]) != _clock(oi[k])}
        rule_text = "frames rendered with a clock other than the replaced side's"
    elif kind == "history":
        counted = {k for k in common if None not in _clock(oi[k])}
        rule_text = "frames with a clock on the replaced side, all rendered at that clock"
    elif kind in ("rng", "audio"):
        counted = {k for k in common if kind in wi[k] and kind in oi[k] and wi[k][kind] != oi[k][kind]}
        rule_text = f"frames whose {kind} differs from the replaced side's"
    else:
        counted = set(common)
        rule_text = "every compared frame"
    if w is not None and not counted:
        problems.append(f"no compared frame qualifies (counted: {rule_text})")
    report = dict(wrong_input=w, compared_frames=len(common), counted_frames=len(counted), counted=rule_text,
                  dependence_changed_frames=sum(1 for k in counted if oi[k]["rgb"] != wi[k]["rgb"]), result=None)
    worse = False
    if not problems:
        def only(doc):
            return dict(doc, frames=[f for f in doc["frames"] if _key(f, pairing) in counted])
        if w["replaces"] == "right":
            base = _compare(left, only(right), pairing=pairing, window=window)
            other = _compare(left, only(wrong), pairing=pairing, window=window)
        else:
            base = _compare(only(left), right, pairing=pairing, window=window)
            other = _compare(only(wrong), right, pairing=pairing, window=window)
        fields = WRONG_INPUT_FIELDS[kind]
        cb = Counter(m["input"] for m in base["input_mismatches"])
        co = Counter(m["input"] for m in other["input_mismatches"])
        undeclared = sorted(n for n in co if n not in fields and co[n] > cb[n])
        if undeclared:
            problems.append(f"the re-render also changed undeclared input(s) {undeclared}: not a control of one input")
        report["result"] = _summary(other)
        worse = other["verdict"] != "EXACT" and (sum(co[n] for n in fields) > sum(cb[n] for n in fields)
                                                 or other["differing_bytes"] > base["differing_bytes"])
    report.update(valid=not problems, problems=problems, failed_as_required=not problems and worse)
    return report


def controls(left, right, *, pairing="time", window=None, rerenders=()):
    """Run the planted fault and any supplied wrong-input re-renders against the baseline."""
    base = compare(left, right, pairing=pairing, window=window)
    faulty, where = planted_fault(left, right, pairing, window)
    planted = compare(left, faulty, pairing=pairing, window=window) if faulty is not None else None
    p_ok = planted_ok(base, planted, where)
    wrong = [rerender_control(left, right, w, pairing=pairing, window=window) for w in rerenders]
    w_ok = any(r["failed_as_required"] for r in wrong)
    if planted is not None:
        planted["differences"] = [d for d in planted["differences"] if d["frame"] == where["frame"]][:5]
    return dict(schema=CONTROLS_SCHEMA, baseline=_summary(base),
                planted_fault=dict(where=where, result=_summary(planted) if planted else None,
                                   failed_as_required=p_ok,
                                   status="run" if planted is not None else "not applicable: no equal byte in a pair"),
                wrong_input=dict(status="run" if wrong else "not run: no re-rendered side supplied", runs=wrong,
                                 failed_as_required=w_ok),
                independent_of=[r["wrong_input"]["input"] for r in wrong
                                if r["valid"] and r["dependence_changed_frames"] == 0],
                ok=bool(p_ok and w_ok))


def exit_code(result, controls_report=None):
    """Return the verdict's exit code, or 5 for EXACT with a supplied control report whose ``ok`` is false. Controls
    never turn another verdict into exit 0: they do not make an unrecorded input known."""
    if controls_report is not None and result["verdict"] == "EXACT" and not controls_report["ok"]:
        return CONTROLS_NOT_FAILED_EXIT
    return result["exit"]


def _summary(result):
    keep = ("verdict", "pairs", "unpaired", "equal_frames", "differing_frames", "differing_bytes",
            "input_mismatches", "incomplete_reasons", "distinct_lit_frames")
    out = {k: result[k] for k in keep}
    out["input_mismatches"] = out["input_mismatches"][:5]
    out["first_differences"] = result["differences"][:5]
    return out


def lines(result, limit=40):
    """Human-readable lines: verdict, counts, window and exclusions, reasons, unrecorded inputs, differences."""
    out = [f"verdict {result['verdict']}  pairs {result['pairs']}  equal frames {result['equal_frames']}  "
           f"differing frames {result['differing_frames']}  differing bytes {result['differing_bytes']}  "
           f"unpaired L/R {result['unpaired']['left']}/{result['unpaired']['right']}  "
           f"unkeyed L/R {result['unkeyed']['left']}/{result['unkeyed']['right']}  pairing {result['pairing']}"]
    if result["window"]:
        w, ex = result["window"], result["excluded_by_window"]
        out.append(f"window {w['first']}..{w['last']} because: {w['reason']}")
        out.append(f"excluded by the window: {len(ex)} frame(s) on both sides, {result['excluded_differing_frames']} "
                   f"of them differ; one side only L/R {result['excluded_by_window_one_side']['left']}/"
                   f"{result['excluded_by_window_one_side']['right']}")
        out += [f"excluded frame {e['frame']}: {e['differing_bytes']} differing bytes" for e in ex[:limit]
                if e["differing_bytes"]]
    out += [f"incomplete: {r}" for r in result["incomplete_reasons"]]
    if result["unrecorded_inputs"]:
        out.append("inputs recorded by neither side: " + ", ".join(result["unrecorded_inputs"]))
    eq = result["equal_frames_inputs_unrecorded"]
    if eq["frames"]:
        out.append(f"{eq['frames']} equal frame(s) whose inputs {', '.join(eq['inputs'])} are recorded by neither side "
                   f"and not shown unread: their equal bytes do not show equal inputs")
    out += [f"input mismatch: frame {m['frame']} {m['input']} left {m['left']} right {m['right']}"
            for m in result["input_mismatches"][:limit]]
    shown = result["differences"][:limit]
    for d in shown:
        out.append(f"diff frame {d['frame']} led {d['led']} {d['channel']} left {d['left']} right {d['right']}")
    if result["differing_bytes"] > len(shown):
        out.append(f"... {result['differing_bytes'] - len(shown)} more differing bytes")
    return out
