"""Strict frame comparison: same recorded inputs, recorded pairing keys, exact bytes, every difference listed.

A side is a ``vfl.strict-frames.v1`` document: per frame its pairing key (``frame``: counter from a declared
origin, and/or ``millis``/``now``: the clock values the renderer used), the inputs it consumed (``rng`` draws,
``audio`` values), the code's observed input reads where known (``reads``), and the output bytes (``rgb``).

Frames are paired only by equal recorded keys. There is no offset, shift, search or fit anywhere in this module:
a key that one side lacks or does not record exactly leaves the frame unpaired, and the verdict says why.
Inputs are compared before bytes. Bytes produced from different inputs say nothing about the implementation,
so an input difference yields INPUT-MISMATCH even when bytes happen to agree.

Verdicts and exit codes: EXACT 0, DIFFERENT 1, INCOMPLETE 2, INPUT-MISMATCH 3, UNINFORMATIVE 4.
"""

from __future__ import annotations

import copy
import hashlib
import json

from .model import LabError, choice, integer, mapping, require

SCHEMA = "vfl.strict-frames.v1"
VERDICT_EXIT = {"EXACT": 0, "DIFFERENT": 1, "INCOMPLETE": 2, "INPUT-MISMATCH": 3, "UNINFORMATIVE": 4}
TIME_SOURCES = {"injected", "telemetry", "recorder", "none"}
KINDS = {"oracle", "port-host", "chip", "emulator", "prediction"}
INPUTS = ("millis", "now", "rng", "audio")
READ_KIND = {"millis": "clock", "now": "clock", "rng": "rng", "audio": "audio"}
ORDERS = {"RGB", "GRB", "BGR", "RBG", "GBR", "BRG"}


def _hex(value, name):
    require(isinstance(value, str) and len(value) % 2 == 0, f"{name} must be hex bytes")
    try:
        return bytes.fromhex(value)
    except ValueError as exc:
        raise LabError(f"{name} must be hex bytes") from exc


def validate(doc):
    """Check one side and return it. Keys must be unique and strictly increasing in file order."""
    mapping(doc, "strict frames")
    require(doc.get("schema") == SCHEMA, f"schema must be {SCHEMA}")
    source = mapping(doc.get("source"), "source")
    choice(source.get("kind"), KINDS, f"source.kind must be one of {sorted(KINDS)}")
    require(isinstance(source.get("label"), str) and source["label"], "source.label required")
    leds = integer(doc.get("leds"), "leds", 1, 65536)
    choice(doc.get("order"), ORDERS, "order must name a colour order")
    time = mapping(doc.get("time"), "time")
    choice(time.get("source"), TIME_SOURCES, f"time.source must be one of {sorted(TIME_SOURCES)}")
    require(type(time.get("exact")) is bool, "time.exact must be a boolean")
    require(not time["exact"] or time["source"] in ("injected", "telemetry"),
            "only injected or telemetry time can be exact; a recorder clock is not the renderer's clock")
    frames_meta = mapping(doc.get("frame_counter", {"origin": None}), "frame_counter")
    if frames_meta.get("origin") is not None:
        require(isinstance(frames_meta["origin"], str) and frames_meta["origin"], "frame_counter.origin must be text")
        require(type(frames_meta.get("complete")) is bool, "frame_counter.complete must be a boolean")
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
        key = (f.get("frame"), f.get("millis"), f.get("now"))
        if previous is not None and f.get("frame") is not None and previous[0] is not None:
            require(f["frame"] > previous[0], "frame counters must strictly increase")
        previous = key
    return doc


def _key(frame, pairing):
    if pairing == "frame":
        return frame.get("frame")
    if "millis" not in frame and "now" not in frame:
        return None
    return (frame.get("millis"), frame.get("now"))


def _lit(rgb):
    return any(rgb)


def compare(left, right, *, pairing="time", window=None, max_listed=None):
    """Compare two validated sides. ``window`` = (first, last) inclusive on the pairing key's frame counter
    (frame pairing) or on ``millis`` (time pairing); frames outside it are ignored on both sides."""
    validate(left)
    validate(right)
    choice(pairing, {"time", "frame"}, "pairing must be time or frame")
    require(left["leds"] == right["leds"], "the sides hold different LED counts")
    require(left["order"] == right["order"], "the sides use different colour orders; convert one side explicitly")
    reasons = []
    if pairing == "time":
        for side, doc in (("left", left), ("right", right)):
            if not doc["time"]["exact"]:
                reasons.append(f"{side} has no exact renderer time ({doc['time']['source']}): time pairing impossible")
    else:
        origins = [doc.get("frame_counter", {}).get("origin") for doc in (left, right)]
        if origins[0] is None or origins[1] is None or origins[0] != origins[1]:
            reasons.append(f"frame counters have no common declared origin: {origins[0]!r} vs {origins[1]!r}")
        for side, doc in (("left", left), ("right", right)):
            fc = doc.get("frame_counter", {})
            if fc.get("origin") is not None and not fc.get("complete"):
                reasons.append(f"{side} frame counter is not proven complete (frames may be missing)")

    def inside(frame):
        if window is None:
            return True
        value = frame.get("frame") if pairing == "frame" else frame.get("millis")
        return value is not None and window[0] <= value <= window[1]

    sides = {}
    for side, doc in (("left", left), ("right", right)):
        table = {}
        for f in doc["frames"]:
            if not inside(f):
                continue
            k = _key(f, pairing)
            if k is None:
                continue
            require(k not in table, f"{side} repeats pairing key {k}")
            table[k] = f
        sides[side] = table
    lkeys, rkeys = set(sides["left"]), set(sides["right"])
    paired = sorted(lkeys & rkeys, key=lambda k: (k is None, k))
    unpaired = {"left": len(lkeys - rkeys), "right": len(rkeys - lkeys)}
    if unpaired["left"] or unpaired["right"]:
        reasons.append(f"unpaired frames inside the window: left {unpaired['left']}, right {unpaired['right']}")
    if not paired:
        reasons.append("no frame pairs")

    order = left["order"]
    declared = {side: set(doc.get("inputs", [])) for side, doc in (("left", left), ("right", right))}
    input_mismatches, unobserved, diffs = [], {}, []
    per_frame = []
    lit_left, lit_right = set(), set()
    for k in paired:
        a, b = sides["left"][k], sides["right"][k]
        label = a.get("frame", k)
        for name in INPUTS:
            if name in ("millis", "now") and pairing == "time":
                continue  # part of the key: equal by construction
            ina, inb = name in declared["left"], name in declared["right"]
            if ina and inb:
                if a[name] != b[name]:
                    input_mismatches.append(dict(frame=label, input=name, left=a[name], right=b[name]))
            elif ina or inb:
                # One side does not record this input. Acceptable only when the side that observes the code's reads
                # shows that this frame's code read none of that kind.
                kind = READ_KIND[name]
                zero = any(doc_frame.get("reads", {}).get(kind) == 0 for doc_frame in (a, b) if "reads" in doc_frame)
                if not zero:
                    unobserved[name] = unobserved.get(name, 0) + 1
        x, y = bytes.fromhex(a["rgb"]), bytes.fromhex(b["rgb"])
        if _lit(x):
            lit_left.add(x)
        if _lit(y):
            lit_right.add(y)
        n = 0
        for j, (p, q) in enumerate(zip(x, y)):
            if p != q:
                n += 1
                diffs.append(dict(frame=label, led=j // 3, channel=order[j % 3], left=p, right=q))
        if n:
            per_frame.append(dict(frame=label, bytes=n, leds=len({d["led"] for d in diffs[-n:]})))
    for name, n in sorted(unobserved.items()):
        reasons.append(f"input {name} recorded on one side only and not shown unread in {n} frame(s)")
    informative = len(lit_left) >= 2 and len(lit_right) >= 2

    if input_mismatches:
        verdict = "INPUT-MISMATCH"
    elif diffs:
        verdict = "DIFFERENT"
    elif reasons:
        verdict = "INCOMPLETE"
    elif not informative:
        verdict = "UNINFORMATIVE"
    else:
        verdict = "EXACT"
    listed = diffs if max_listed is None else diffs[:max_listed]
    return dict(
        schema="vfl.strict-comparison.v1", verdict=verdict, exit=VERDICT_EXIT[verdict], pairing=pairing,
        window=list(window) if window else None,
        left=dict(source=left["source"], time=left["time"], frame_counter=left.get("frame_counter"),
                  sha256=side_digest(left)),
        right=dict(source=right["source"], time=right["time"], frame_counter=right.get("frame_counter"),
                   sha256=side_digest(right)),
        pairs=len(paired), unpaired=unpaired, incomplete_reasons=reasons,
        unrecorded_inputs=[name for name in INPUTS if name not in declared["left"] and name not in declared["right"]
                           and not (pairing == "time" and name in ("millis", "now"))],
        input_mismatches=input_mismatches,
        differing_frames=len(per_frame), differing_bytes=len(diffs),
        equal_frames=len(paired) - len(per_frame),
        distinct_lit_frames={"left": len(lit_left), "right": len(lit_right)}, informative=informative,
        per_frame=per_frame, differences=listed, differences_listed=len(listed),
        rule="pairs by equal recorded keys only; no offset, shift or fit; every differing byte is listed")


def side_digest(doc):
    return hashlib.sha256(json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _middle_pair(left, right, pairing):
    lk = {_key(f, pairing) for f in left["frames"]}
    keys = [_key(f, pairing) for f in right["frames"] if _key(f, pairing) in lk and _key(f, pairing) is not None]
    require(keys, "controls need at least one frame pair")
    return keys[len(keys) // 2]


def planted_fault(right, key, pairing):
    """A copy of ``right`` with bit 0 of one byte flipped: the first nonzero byte of the keyed frame, else byte 0."""
    doc = copy.deepcopy(right)
    frame = next(f for f in doc["frames"] if _key(f, pairing) == key)
    data = bytearray.fromhex(frame["rgb"])
    j = next((i for i, v in enumerate(data) if v), 0)
    data[j] ^= 1
    frame["rgb"] = data.hex()
    doc["source"] = dict(doc["source"], label=doc["source"]["label"] + " + planted fault")
    return doc, dict(frame=frame.get("frame", key), led=j // 3, channel=doc["order"][j % 3])


def wrong_input(right, key, pairing):
    """A copy of ``right`` whose recorded input differs at one frame.

    Preference: an input both sides could compare (rng, audio, or millis/now under frame pairing); otherwise the
    pairing key itself moves by one (time +1 ms, or the next frame counter), which is the wrong time/history input.
    """
    doc = copy.deepcopy(right)
    frame = next(f for f in doc["frames"] if _key(f, pairing) == key)
    for name in ("audio", "rng") + (("millis", "now") if pairing == "frame" else ()):
        if name in doc.get("inputs", []):
            if name in ("millis", "now"):
                frame[name] += 1
            elif frame[name]:
                frame[name] = [frame[name][0] + 1] + frame[name][1:]
            else:
                frame[name] = [1]
            doc["source"] = dict(doc["source"], label=doc["source"]["label"] + f" + wrong {name}")
            return doc, dict(frame=frame.get("frame", key), input=name, kind="input")
    if pairing == "frame":
        for f in doc["frames"]:
            f["frame"] += 1
        doc["source"] = dict(doc["source"], label=doc["source"]["label"] + " + history one frame later")
        return doc, dict(kind="key", change="every frame counter +1")
    for f in doc["frames"]:
        for name in ("millis", "now"):
            if name in f:
                f[name] += 1
    doc["source"] = dict(doc["source"], label=doc["source"]["label"] + " + clock one ms later")
    return doc, dict(kind="key", change="every millis/now +1")


def _worse(base, other):
    """True when ``other`` fails and shows more than ``base`` did: the control changed the outcome."""
    if other["verdict"] == "EXACT":
        return False
    if base["verdict"] == "EXACT":
        return True
    return (len(other["input_mismatches"]) > len(base["input_mismatches"])
            or other["differing_bytes"] > base["differing_bytes"]
            or sum(other["unpaired"].values()) > sum(base["unpaired"].values()))


def controls(left, right, *, pairing="time", window=None):
    """Baseline plus the two controls that must fail. Returns the report; ``ok`` is false when a control passes."""
    base = compare(left, right, pairing=pairing, window=window)
    key = _middle_pair(left, right, pairing)
    faulty, where = planted_fault(right, key, pairing)
    planted = compare(left, faulty, pairing=pairing, window=window)
    hit = any(d["frame"] == where["frame"] and d["led"] == where["led"] and d["channel"] == where["channel"]
              for d in planted["differences"])
    planted_ok = hit and _worse(base, planted) and planted["differing_bytes"] == base["differing_bytes"] + (
        0 if any(d["frame"] == where["frame"] and d["led"] == where["led"] and d["channel"] == where["channel"]
                 for d in base["differences"]) else 1)
    wrong, change = wrong_input(right, key, pairing)
    wrong_result = compare(left, wrong, pairing=pairing, window=window)
    wrong_ok = _worse(base, wrong_result)
    planted["differences"] = [d for d in planted["differences"] if d["frame"] == where["frame"]][:5]
    return dict(schema="vfl.strict-controls.v1", baseline=_summary(base),
                planted_fault=dict(where=where, result=_summary(planted), failed_as_required=planted_ok),
                wrong_input=dict(change=change, result=_summary(wrong_result), failed_as_required=wrong_ok),
                ok=bool(planted_ok and wrong_ok))


def _summary(result):
    keep = ("verdict", "pairs", "unpaired", "equal_frames", "differing_frames", "differing_bytes",
            "input_mismatches", "incomplete_reasons", "distinct_lit_frames")
    out = {k: result[k] for k in keep}
    out["input_mismatches"] = out["input_mismatches"][:5]
    out["first_differences"] = result["differences"][:5]
    return out


def lines(result, limit=40):
    """Human-readable lines: verdict, counts, reasons, then differences (frame, LED, channel, left, right)."""
    out = [f"verdict {result['verdict']}  pairs {result['pairs']}  equal frames {result['equal_frames']}  "
           f"differing frames {result['differing_frames']}  differing bytes {result['differing_bytes']}  "
           f"unpaired L/R {result['unpaired']['left']}/{result['unpaired']['right']}  pairing {result['pairing']}"]
    out += [f"incomplete: {r}" for r in result["incomplete_reasons"]]
    out += [f"input mismatch: frame {m['frame']} {m['input']} left {m['left']} right {m['right']}"
            for m in result["input_mismatches"][:limit]]
    for d in result["differences"][:limit]:
        out.append(f"diff frame {d['frame']} led {d['led']} {d['channel']} left {d['left']} right {d['right']}")
    if result["differing_bytes"] > limit:
        out.append(f"... {result['differing_bytes'] - limit} more differing bytes in the full listing")
    return out
