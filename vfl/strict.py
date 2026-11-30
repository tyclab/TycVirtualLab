"""Strict frame comparison: same recorded inputs, recorded pairing keys, exact bytes, every difference listed.

A side is a ``vfl.strict-frames.v1`` document: per frame its pairing key (``frame``: counter from a declared
origin, and/or ``millis``/``now``: the clock values the renderer used), the inputs it consumed (``rng`` draws,
``audio`` values), the code's observed input reads where known (``reads``), and the output bytes (``rgb``).

Frames are paired only by equal recorded keys. This module has no offset, shift, search or fit: a frame whose key
one side lacks is unpaired or unkeyed, and the report counts it. A window is an explicit rule with a stated reason;
every frame it excludes that both sides hold is listed with its difference count.

Verdict order: a pairing that is not valid (no exact renderer clock for time pairing; no common origin with
evidence, or a counter not proven complete, for frame pairing) gives INCOMPLETE whatever the bytes say. Then
INPUT-MISMATCH (bytes from different inputs say nothing about the implementation), DIFFERENT, INCOMPLETE (frames not
compared, inputs not observed, inputs read that nobody recorded), UNINFORMATIVE, EXACT.
Exit codes: EXACT 0, DIFFERENT 1, INCOMPLETE 2, INPUT-MISMATCH 3, UNINFORMATIVE 4; 5 = EXACT whose controls did not
fail as required (an EXACT without working controls is not evidence).
"""

from __future__ import annotations

import copy
import hashlib
import json

from .model import LabError, choice, integer, mapping, require

SCHEMA = "vfl.strict-frames.v1"
VERDICT_EXIT = {"EXACT": 0, "DIFFERENT": 1, "INCOMPLETE": 2, "INPUT-MISMATCH": 3, "UNINFORMATIVE": 4}
CONTROLS_NOT_FAILED_EXIT = 5
TIME_SOURCES = {"injected", "telemetry", "recorder", "none"}
KINDS = {"oracle", "port-host", "chip", "emulator", "prediction"}
INPUTS = ("millis", "now", "rng", "audio")
READ_KIND = {"millis": "clock", "now": "clock", "rng": "rng", "audio": "audio"}
WRONG_INPUTS = {"clock", "rng", "audio", "history"}
ORDERS = {"RGB", "GRB", "BGR", "RBG", "GBR", "BRG"}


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
        for key in ("millis", "now"):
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


def _pairing_problems(left, right, pairing):
    problems = []
    if pairing == "time":
        for side, doc in (("left", left), ("right", right)):
            if not doc["time"]["exact"]:
                problems.append(f"{side} has no exact renderer time ({doc['time']['source']}): time pairing impossible")
    else:
        origins = [doc.get("frame_counter", {}).get("origin") for doc in (left, right)]
        if origins[0] is None or origins[1] is None or origins[0] != origins[1]:
            problems.append(f"frame counters have no common declared origin: {origins[0]!r} vs {origins[1]!r}")
        for side, doc in (("left", left), ("right", right)):
            fc = doc.get("frame_counter", {})
            if fc.get("origin") is not None and not fc.get("complete"):
                problems.append(f"{side} frame counter is not proven complete (frames may be missing or misnumbered)")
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
    """Compare two validated sides. See the module text for the rules and the verdict order."""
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

    declared = {"left": set(left.get("inputs", [])), "right": set(right.get("inputs", []))}
    input_mismatches, unobserved, unrecorded_reads, diffs, per_frame = [], {}, {}, [], []
    lit = {"left": set(), "right": set()}
    for k in paired:
        a, b = li[k], ri[k]
        label = _label(a, k)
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
            elif any(n > 0 for n in known):
                unrecorded_reads[name] = unrecorded_reads.get(name, 0) + 1
        x, y = bytes.fromhex(a["rgb"]), bytes.fromhex(b["rgb"])
        if any(x):
            lit["left"].add(x)
        if any(y):
            lit["right"].add(y)
        frame_diffs = _byte_diffs(x, y, order, label)
        if frame_diffs:
            diffs.extend(frame_diffs)
            per_frame.append(dict(frame=label, bytes=len(frame_diffs), leds=len({d["led"] for d in frame_diffs})))
    for name, n in sorted(unobserved.items()):
        coverage.append(f"input {name} recorded on one side only and not shown unread in {n} frame(s)")
    for name, n in sorted(unrecorded_reads.items()):
        coverage.append(f"input {name} read by the code in {n} frame(s) but recorded by neither side")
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
    elif diffs:
        verdict = "DIFFERENT"
    elif coverage:
        verdict = "INCOMPLETE"
    elif not informative:
        verdict = "UNINFORMATIVE"
    else:
        verdict = "EXACT"
    listed = diffs if max_listed is None else diffs[:max_listed]
    return dict(
        schema="vfl.strict-comparison.v1", verdict=verdict, exit=VERDICT_EXIT[verdict], pairing=pairing,
        window=rule,
        left=dict(source=left["source"], time=left["time"], frame_counter=left.get("frame_counter"),
                  sha256=side_digest(left)),
        right=dict(source=right["source"], time=right["time"], frame_counter=right.get("frame_counter"),
                   sha256=side_digest(right)),
        pairs=len(paired), unpaired=unpaired, unkeyed={"left": len(lu), "right": len(ru)},
        pairing_problems=structural, incomplete_reasons=structural + coverage,
        unrecorded_inputs=[name for name in INPUTS if name not in declared["left"] and name not in declared["right"]
                           and not (pairing == "time" and name in ("millis", "now"))],
        input_mismatches=input_mismatches,
        differing_frames=len(per_frame), differing_bytes=len(diffs), equal_frames=len(paired) - len(per_frame),
        excluded_by_window=excluded, excluded_by_window_one_side=excluded_one_side,
        excluded_differing_frames=sum(1 for e in excluded if e["differing_bytes"]),
        distinct_lit_frames={"left": len(lit["left"]), "right": len(lit["right"])}, informative=informative,
        per_frame=per_frame, differences=listed, differences_listed=len(listed),
        rule="pairs by equal recorded keys only; no offset, shift or fit; every differing byte is listed")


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


def _worse_on_pairs(base, other):
    """``other`` shows more input mismatches or more differing bytes among paired frames than the baseline.
    Unpaired or excluded frames do not count: a control must change compared output, not coverage."""
    return other["verdict"] != "EXACT" and (len(other["input_mismatches"]) > len(base["input_mismatches"])
                                            or other["differing_bytes"] > base["differing_bytes"])


def rerender_control(left, right, wrong, *, pairing, window=None):
    """Compare with one side replaced by the same renderer run on a declared wrong input (``source.wrong_input``).
    The control fails as required when compared output changes; ``dependence`` counts the paired frames whose bytes
    the wrong input changed against that side's own correct run."""
    validate(wrong)
    w = wrong["source"].get("wrong_input")
    require(w is not None, "a re-rendered side must declare source.wrong_input")
    original = right if w["replaces"] == "right" else left
    require(wrong["source"].get("backend") == original["source"].get("backend"),
            "the re-rendered side must come from the same renderer as the side it replaces")
    base = compare(left, right, pairing=pairing, window=window)
    other = compare(left, wrong, pairing=pairing, window=window) if w["replaces"] == "right" else \
        compare(wrong, right, pairing=pairing, window=window)
    rule = window_rule(window)
    oi, _, _ = _tables(original, "original", pairing, rule)
    wi, _, _ = _tables(wrong, "wrong", pairing, rule)
    changed = sum(1 for k in set(oi) & set(wi) if oi[k]["rgb"] != wi[k]["rgb"])
    return dict(wrong_input=w, result=_summary(other), dependence_changed_frames=changed,
                compared_frames=len(set(oi) & set(wi)), failed_as_required=_worse_on_pairs(base, other))


def controls(left, right, *, pairing="time", window=None, rerenders=()):
    """Baseline, the planted fault and the re-rendered wrong-input controls. ``ok`` needs the planted fault to fail
    as required and at least one re-rendered wrong input to change compared output."""
    base = compare(left, right, pairing=pairing, window=window)
    faulty, where = planted_fault(left, right, pairing, window)
    planted = compare(left, faulty, pairing=pairing, window=window) if faulty is not None else None
    p_ok = planted_ok(base, planted, where)
    wrong = [rerender_control(left, right, w, pairing=pairing, window=window) for w in rerenders]
    w_ok = any(r["failed_as_required"] for r in wrong)
    if planted is not None:
        planted["differences"] = [d for d in planted["differences"] if d["frame"] == where["frame"]][:5]
    return dict(schema="vfl.strict-controls.v1", baseline=_summary(base),
                planted_fault=dict(where=where, result=_summary(planted) if planted else None,
                                   failed_as_required=p_ok,
                                   status="run" if planted is not None else "not applicable: no equal byte in a pair"),
                wrong_input=dict(status="run" if wrong else "not run: no re-rendered side supplied", runs=wrong,
                                 failed_as_required=w_ok),
                independent_of=[r["wrong_input"]["input"] for r in wrong if r["dependence_changed_frames"] == 0],
                ok=bool(p_ok and w_ok))


def exit_code(result, controls_report=None):
    """The verdict's exit code; an EXACT whose controls did not both fail as required exits 5."""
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
    out += [f"input mismatch: frame {m['frame']} {m['input']} left {m['left']} right {m['right']}"
            for m in result["input_mismatches"][:limit]]
    for d in result["differences"][:limit]:
        out.append(f"diff frame {d['frame']} led {d['led']} {d['channel']} left {d['left']} right {d['right']}")
    if result["differing_bytes"] > limit:
        out.append(f"... {result['differing_bytes'] - limit} more differing bytes in the full listing")
    return out
