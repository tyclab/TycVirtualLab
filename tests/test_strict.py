import copy
import struct
import unittest
import zlib

from vfl import telemetry
from vfl.model import LabError
from vfl.strict import compare, controls, exit_code, lines, planted_ok, validate
from vfl.strict_import import (_crc16, _fade_video, from_capture, from_s3tap_blob, from_tap_stream, outstage)

EVIDENCE = "test fixture: frame i is renderer call i"


def side(kind="oracle", frames=None, *, time_source="injected", exact=True, origin="effect call 0", inputs=(),
         order="GRB", leds=2, complete=True):
    if frames is None:
        frames = [dict(frame=i, millis=24 * i, now=24 * i, rgb=bytes([i % 7 + 1, 0, 3, 0, i % 5, 1]).hex())
                  for i in range(8)]
    return dict(schema="vfl.strict-frames.v1", leds=leds, order=order, inputs=list(inputs),
                source=dict(kind=kind, label=kind, backend=kind), time=dict(source=time_source, exact=exact),
                frame_counter=dict(origin=origin, complete=complete, evidence=EVIDENCE), frames=frames)


def chip(frames=None, **kw):
    doc = side("chip", frames, time_source="recorder", exact=False, **kw)
    for f in doc["frames"]:
        f.pop("millis", None)
        f.pop("now", None)
    return doc


def with_audio(doc, value=0):
    doc = copy.deepcopy(doc)
    doc["inputs"] = doc["inputs"] + ["audio"]
    for f in doc["frames"]:
        f["audio"] = [value]
    return doc


def flip(doc, frame, byte, mask=1):
    f = next(x for x in doc["frames"] if x["frame"] == frame)
    data = bytearray.fromhex(f["rgb"])
    data[byte] ^= mask
    f["rgb"] = data.hex()
    return doc


class ValidateTests(unittest.TestCase):
    def test_rejects_recorder_time_claimed_exact(self):
        with self.assertRaisesRegex(LabError, "recorder clock"):
            validate(side(time_source="recorder", exact=True))

    def test_rejects_wrong_length_and_disorder(self):
        doc = side()
        doc["frames"][1]["rgb"] = "00"
        with self.assertRaisesRegex(LabError, "LEDs"):
            validate(doc)
        doc = side()
        doc["frames"][2]["frame"] = 1
        with self.assertRaisesRegex(LabError, "strictly increase"):
            validate(doc)

    def test_declared_input_must_be_present(self):
        with self.assertRaisesRegex(LabError, "declared input audio"):
            validate(side(inputs=["audio"]))

    def test_origin_needs_evidence(self):
        doc = side()
        doc["frame_counter"].pop("evidence")
        with self.assertRaisesRegex(LabError, "evidence"):
            validate(doc)


class CompareTests(unittest.TestCase):
    def test_exact(self):
        r = compare(side(), side("port-host"))
        self.assertEqual((r["verdict"], r["pairs"], r["differing_bytes"]), ("EXACT", 8, 0))

    def test_every_difference_in_every_frame_is_listed(self):
        right = side("port-host")
        flip(right, 3, 1, 4)
        flip(right, 3, 5, 1)
        flip(right, 6, 3, 9)
        flip(right, 7, 0, 2)
        r = compare(side(), right)
        self.assertEqual(r["verdict"], "DIFFERENT")
        self.assertEqual([(d["frame"], d["led"], d["channel"]) for d in r["differences"]],
                         [(3, 0, "R"), (3, 1, "B"), (6, 1, "G"), (7, 0, "G")])
        self.assertEqual([p["frame"] for p in r["per_frame"]], [3, 6, 7])
        self.assertEqual(r["differing_frames"], 3)
        self.assertTrue(any("diff frame 7 led 0 G" in x for x in lines(r)))

    def test_input_mismatch_outranks_bytes(self):
        left = with_audio(side())
        right = with_audio(side("port-host"))
        right["frames"][4]["audio"] = [7]
        flip(right, 5, 0)
        r = compare(left, right)
        self.assertEqual(r["verdict"], "INPUT-MISMATCH")
        self.assertEqual(r["input_mismatches"][0]["frame"], 4)

    def test_inputs_are_compared_under_frame_pairing(self):
        left = with_audio(side())
        right = with_audio(chip())
        right["frames"][2]["audio"] = [3]
        self.assertEqual(compare(left, right, pairing="frame")["verdict"], "INPUT-MISMATCH")

    def test_time_pairing_refuses_recorder_clock_whatever_the_bytes(self):
        right = flip(chip(), 3, 0)
        r = compare(side(), right)
        self.assertEqual(r["verdict"], "INCOMPLETE")
        self.assertTrue(any("no exact renderer time" in x for x in r["pairing_problems"]))

    def test_invalid_frame_pairing_is_incomplete_even_when_bytes_differ(self):
        right = flip(chip(origin="first wire frame"), 3, 0)
        r = compare(side(), right, pairing="frame")
        self.assertEqual((r["verdict"], r["exit"]), ("INCOMPLETE", 2))
        self.assertTrue(any("no common declared origin" in x for x in r["pairing_problems"]))
        self.assertEqual(r["differing_bytes"], 1)  # still listed for information

    def test_incomplete_counter_invalidates_the_pairing(self):
        r = compare(side(), chip(complete=False), pairing="frame")
        self.assertEqual(r["verdict"], "INCOMPLETE")
        self.assertTrue(any("not proven complete" in x for x in r["pairing_problems"]))
        r = compare(side(), flip(chip(complete=False), 2, 0), pairing="frame")
        self.assertEqual(r["verdict"], "INCOMPLETE")

    def test_time_key_needs_millis_and_now(self):
        right = side("port-host")
        right["frames"][3]["now"] += 1
        r = compare(side(), right)
        self.assertEqual((r["verdict"], r["unpaired"]), ("INCOMPLETE", {"left": 1, "right": 1}))

    def test_repeated_time_key_is_refused(self):
        right = side("port-host")
        right["frames"][3]["millis"], right["frames"][3]["now"] = 48, 48
        with self.assertRaisesRegex(LabError, "repeats pairing key"):
            compare(side(), right)

    def test_frames_without_millis_are_counted_not_dropped(self):
        left, right = side(time_source="telemetry"), side("port-host", time_source="telemetry")
        for d in (left, right):
            d["frames"][4].pop("millis")
        flip(right, 4, 0)
        for window in (None, dict(first=0, last=10_000, reason="covers every frame")):
            r = compare(left, right, window=window)
            self.assertEqual((r["verdict"], r["unkeyed"]), ("INCOMPLETE", {"left": 1, "right": 1}))

    def test_no_offset_search(self):
        right = chip()
        for f in right["frames"]:
            f["frame"] += 1
        r = compare(side(), right, pairing="frame")
        self.assertEqual((r["verdict"], r["unpaired"]), ("DIFFERENT", {"left": 1, "right": 1}))

    def test_static_content_is_uninformative(self):
        frames = [dict(frame=i, millis=i, now=i, rgb="010000010000") for i in range(5)]
        self.assertEqual(compare(side(frames=frames), side("port-host", copy.deepcopy(frames)))["verdict"],
                         "UNINFORMATIVE")

    def test_one_sided_input_needs_every_shown_read_to_be_zero(self):
        left = with_audio(side(), 1)
        right = chip()
        self.assertEqual(compare(left, right, pairing="frame")["verdict"], "INCOMPLETE")
        for f in left["frames"]:
            f["reads"] = {"audio": 0}
        self.assertEqual(compare(left, right, pairing="frame")["verdict"], "EXACT")
        for f in right["frames"]:
            f["reads"] = {"audio": 5}  # the side that did not record it did read it
        r = compare(left, right, pairing="frame")
        self.assertEqual(r["verdict"], "INCOMPLETE")
        self.assertTrue(any("not shown unread" in x for x in r["incomplete_reasons"]))

    def test_reads_nobody_recorded_block_exact(self):
        left = side()
        for f in left["frames"]:
            f["reads"] = {"rng": 3}
        r = compare(left, side("port-host"), pairing="frame")
        self.assertEqual(r["verdict"], "INCOMPLETE")
        self.assertEqual(r["unrecorded_inputs"], ["millis", "now", "rng", "audio"])
        self.assertTrue(any("input rng read by the code in 8 frame(s)" in x for x in r["incomplete_reasons"]))
        self.assertIn("inputs recorded by neither side: millis, now, rng, audio", lines(r))


class WindowTests(unittest.TestCase):
    def test_window_needs_a_reason(self):
        with self.assertRaisesRegex(LabError, "reason"):
            compare(side(), chip(), pairing="frame", window=dict(first=3, last=7))
        with self.assertRaisesRegex(LabError, "reason"):
            compare(side(), chip(), pairing="frame", window=dict(first=3, last=7, reason=" "))

    def test_excluded_frames_are_listed_with_their_differences(self):
        right = chip()
        flip(right, 0, 0)
        flip(right, 1, 0)
        flip(right, 1, 2)
        r = compare(side(), right, pairing="frame", window=dict(first=2, last=7, reason="boot transition, 2 frames"))
        self.assertEqual(r["verdict"], "EXACT")
        self.assertEqual(r["excluded_by_window"], [dict(frame=0, differing_bytes=1), dict(frame=1, differing_bytes=2)])
        self.assertEqual(r["excluded_differing_frames"], 2)
        text = lines(r)
        self.assertIn("window 2..7 because: boot transition, 2 frames", text)
        self.assertIn("excluded frame 1: 2 differing bytes", text)

    def test_window_applies_to_both_sides(self):
        right = chip()
        del right["frames"][3]
        self.assertEqual(compare(side(), right, pairing="frame")["unpaired"]["left"], 1)
        r = compare(side(), right, pairing="frame", window=dict(first=4, last=7, reason="after the gap"))
        self.assertEqual(r["verdict"], "EXACT")
        self.assertEqual(r["excluded_by_window_one_side"], {"left": 1, "right": 0})


def rerendered(doc, *, input="clock", change="clock +1 ms", replaces="right", backend=None):
    doc = copy.deepcopy(doc)
    doc["source"] = dict(doc["source"], label=doc["source"]["label"] + " wrong", backend=backend or doc["source"]["backend"],
                         wrong_input=dict(input=input, change=change, replaces=replaces))
    return doc


class ControlTests(unittest.TestCase):
    def test_planted_fault_lands_in_an_equal_byte(self):
        right = side("port-host")
        for k in range(8):
            flip(right, k, 0)  # byte 0 differs in every frame
        c = controls(side(), right, rerenders=[rerendered(flip(side("port-host"), 4, 1))])
        self.assertEqual(c["baseline"]["differing_bytes"], 8)
        self.assertNotEqual(c["planted_fault"]["where"]["channel"], "G")  # not the already differing byte 0
        self.assertTrue(c["planted_fault"]["failed_as_required"])
        self.assertEqual(c["planted_fault"]["result"]["differing_bytes"], 9)

    def test_planted_ok_checks_the_place(self):
        base = dict(differing_bytes=0, verdict="EXACT")
        planted = dict(verdict="DIFFERENT", differing_bytes=1, differences=[dict(frame=4, led=1, channel="R")])
        self.assertTrue(planted_ok(base, planted, dict(frame=4, led=1, channel="R")))
        self.assertFalse(planted_ok(base, planted, dict(frame=4, led=0, channel="G")))
        self.assertFalse(planted_ok(base, dict(planted, differing_bytes=2), dict(frame=4, led=1, channel="R")))

    def test_wrong_input_control_needs_a_rerender(self):
        c = controls(side(), side("port-host"))
        self.assertEqual(c["wrong_input"]["status"], "not run: no re-rendered side supplied")
        self.assertFalse(c["ok"])
        r = compare(side(), side("port-host"))
        self.assertEqual(exit_code(r, c), 5)

    def test_exit_5_never_hides_a_difference(self):
        right = flip(side("port-host"), 2, 0)
        r = compare(side(), right)
        c = controls(side(), right)
        self.assertEqual((r["verdict"], exit_code(r, c)), ("DIFFERENT", 1))

    def test_rerender_that_changes_output_fails_as_required(self):
        wrong = rerendered(flip(side("port-host"), 5, 2, 3))
        c = controls(side(), side("port-host"), rerenders=[wrong])
        self.assertTrue(c["wrong_input"]["failed_as_required"])
        self.assertEqual(c["wrong_input"]["runs"][0]["dependence_changed_frames"], 1)
        self.assertTrue(c["ok"])

    def test_rerender_without_change_shows_independence(self):
        c = controls(side(), side("port-host"), rerenders=[rerendered(side("port-host"))])
        self.assertFalse(c["wrong_input"]["failed_as_required"])
        self.assertEqual(c["independent_of"], ["clock"])
        self.assertFalse(c["ok"])

    def test_wrong_input_control_respects_the_window(self):
        wrong = rerendered(flip(chip(), 0, 0), input="history", change="one extra call")
        window = dict(first=2, last=7, reason="boot transition, 2 frames")
        c = controls(side(), chip(), pairing="frame", window=window, rerenders=[wrong])
        self.assertFalse(c["wrong_input"]["failed_as_required"])
        self.assertEqual(c["wrong_input"]["runs"][0]["dependence_changed_frames"], 0)

    def test_unpaired_frames_alone_do_not_make_a_control_fail(self):
        wrong = rerendered(chip())
        del wrong["frames"][6:]
        c = controls(side(), chip(), pairing="frame", rerenders=[wrong])
        self.assertFalse(c["wrong_input"]["failed_as_required"])

    def test_rerender_must_come_from_the_same_renderer(self):
        with self.assertRaisesRegex(LabError, "same renderer"):
            controls(side(), side("port-host"), rerenders=[rerendered(side("port-host"), backend="other")])


class OutputStageTests(unittest.TestCase):
    def test_wled16_video_fade_matches_hand_computation(self):
        # colors.cpp:73-100: (c*45+127)>>8, bit 0 for channels above (max>>2)+1 = 26
        self.assertEqual(_fade_video(bytes((100, 50, 10)), 45), bytes((19, 9, 2)))
        self.assertEqual(_fade_video(bytes((0, 0, 0)), 45), bytes(3))
        self.assertEqual(_fade_video(bytes((1, 0, 0)), 45), bytes((0, 0, 0)))
        self.assertEqual(_fade_video(bytes((7, 9, 4)), 255), bytes((7, 9, 4)))

    def test_wled014_dimming(self):
        self.assertEqual(outstage(bytes((100, 50, 10, 255, 1, 0)), "wled014:45"), bytes((17, 8, 1, 45, 0, 0)))


def capture(n=4, rng=True):
    frames = [dict(index=i, time_us=23_000 * i + 500, buses={"mapped": bytes([i + 1, 2, 3, 4, 5, i]).hex()},
                   state={"segment": "00"}) for i in range(n)]
    events = [dict(kind="rng", frame=i, phase="frame", value=100 + i) for i in range(n)] if rng else []
    events.append(dict(kind="clock", frame=1, phase="frame", value=23, units="ms"))
    return {"schema": "vfl.capture.v1", "buses": [{"id": "mapped", "pixels": 2, "order": "RGB", "stage": "logical"}],
            "frames": frames, "events": events,
            "manifest": {"profile_id": "test", "execution_kind": "original-firmware", "backend": "ghidra-pcode",
                         "limitations": [], "capabilities": {"adc_log": False, "clock_log": True, "rng_log": rng,
                                                             "state": True}}}


class CaptureImportTests(unittest.TestCase):
    def test_injected_time_rng_and_no_clock_claim(self):
        doc = from_capture(capture(), bus="mapped", kind="oracle", label="o", order="GRB")
        f = doc["frames"][2]
        self.assertEqual((f["millis"], f["now"]), (46, 46))
        self.assertEqual(f["rng"], [102])
        self.assertEqual(f["reads"], {"rng": 1})
        self.assertNotIn("clock", f["reads"])
        self.assertEqual(doc["frames"][1]["millis_calls"], 1)
        self.assertEqual(doc["inputs"], ["millis", "now", "rng"])
        self.assertEqual(f["rgb"], bytes([2, 3, 3, 5, 4, 2]).hex())

    def test_wrong_history_side_keeps_the_correct_keys(self):
        doc = from_capture(capture(), bus="mapped", kind="oracle", label="o", frame_offset=1,
                           wrong_input=dict(input="history", change="one extra call", replaces="left"))
        self.assertEqual([f["frame"] for f in doc["frames"]], [0, 1, 2])
        self.assertEqual(doc["frames"][0]["rgb"], capture()["frames"][1]["buses"]["mapped"])
        self.assertEqual(doc["source"]["wrong_input"]["frame_offset"], 1)


def msq(kind, seq, payload):
    body = bytes([kind, seq]) + struct.pack("<H", len(payload)) + payload
    return b"MSQ1" + body + struct.pack("<H", _crc16(body))


def stream(frames, *, drop_bytes=(), drop_starts=(), extra_starts=(), tail=0, missed=(), corrupt_msq=False,
           first_n=1, period_us=24000, first_us=1_000_000, gaps_after=None, quantize=False):
    """A synthetic tap v3 stream: SYNC maps the sample clock 1:1 onto the event clock + 1000 us.
    drop_bytes: frames whose WSF2/FCHK were lost in transport (counter still advances); missed: frames the decoder
    never saw (no bytes, counter does not advance); tail: last frames whose starts were never flushed."""
    out = bytearray(msq(2, 0, struct.pack("<BBHIQI", 0, 0, 0, 0, 1000, 1)))
    starts, n = [s * 1000 for s in extra_starts], first_n
    for i, data in enumerate(frames):
        start = first_us + i * period_us + (gaps_after[1] if gaps_after and i > gaps_after[0] else 0)
        t = start + 3600
        if quantize:  # the real recorder stamps WSF2 at the end of the 4 ms DMA buffer holding the frame's end
            t = -(-t // 4000) * 4000
        if i < len(frames) - tail and i not in drop_starts:
            starts.append(start * 1000)
        if i in missed:
            continue
        if i not in drop_bytes:
            out += b"WSF2" + struct.pack("<BBHI", 0, 0, len(data), t) + data
            out += msq(5, 1, struct.pack("<BBHIII", 0, 0, len(data), t, n, zlib.crc32(data)))
        n += 1
        out += msq(2, 2, struct.pack("<BBHIQI", 0, 0, 0, t + 400, t + 1400, i + 2))
    starts.sort()
    base = starts[0] // 1000
    words = b"".join(struct.pack("<I", ((s - base * 1000) * 16 // 1000) & 0x3FFFFFFF) for s in starts)
    out += msq(1, 3, struct.pack("<IBB", base, 0, len(starts)) + words)
    if corrupt_msq:
        bad = bytearray(msq(3, 9, b"status"))
        bad[-1] ^= 0xFF
        out += bad
    return bytes(out)


def lamp_frames(n=6):
    return [bytes([i + 1, 2 * i % 256, 3] * 120) for i in range(n)]


class TapStreamTests(unittest.TestCase):
    def test_numbers_from_reset_with_precise_start_times(self):
        doc = from_tap_stream(stream(lamp_frames()), leds=120, label="s")
        self.assertTrue(doc["frame_counter"]["complete"])
        self.assertEqual([f["frame"] for f in doc["frames"]], [0, 1, 2, 3, 4, 5])
        self.assertEqual(doc["frames"][1]["start_us"] - doc["frames"][0]["start_us"], 24000)
        self.assertFalse(doc["time"]["exact"])

    def test_lost_bytes_keep_numbers_but_block_completeness(self):
        doc = from_tap_stream(stream(lamp_frames(), drop_bytes={2}), leds=120, label="s")
        self.assertEqual([f["frame"] for f in doc["frames"]], [0, 1, 3, 4, 5])
        self.assertEqual(doc["frames"][2]["rgb"], lamp_frames()[3].hex())
        self.assertFalse(doc["frame_counter"]["complete"])
        self.assertFalse(doc["source"]["completeness_checks"]["no_start_without_bytes"])

    def test_spurious_start_before_frame_0_is_not_complete(self):
        doc = from_tap_stream(stream(lamp_frames(), extra_starts=[800_000]), leds=120, label="s")
        self.assertFalse(doc["frame_counter"]["complete"])
        self.assertFalse(doc["source"]["completeness_checks"]["start0_has_bytes"])

    def test_deleted_head_is_not_complete(self):
        doc = from_tap_stream(stream(lamp_frames(), first_n=4), leds=120, label="s")
        self.assertFalse(doc["frame_counter"]["complete"])
        self.assertFalse(doc["source"]["completeness_checks"]["origin_is_first_count"])

    def test_frame_the_decoder_never_saw_breaks_the_fchk_offset(self):
        doc = from_tap_stream(stream(lamp_frames(), missed={3}), leds=120, label="s")
        self.assertFalse(doc["source"]["completeness_checks"]["fchk_offset_constant"])
        self.assertFalse(doc["frame_counter"]["complete"])

    def test_msq1_crc_failure_blocks_completeness(self):
        doc = from_tap_stream(stream(lamp_frames(), corrupt_msq=True), leds=120, label="s")
        self.assertEqual(doc["source"]["msq1_crc_failures"], 1)
        self.assertFalse(doc["frame_counter"]["complete"])

    def test_lost_frame_starts_make_the_counter_incomplete(self):
        doc = from_tap_stream(stream(lamp_frames(), drop_starts={3, 4}), leds=120, label="s")
        self.assertFalse(doc["frame_counter"]["complete"])
        self.assertEqual(doc["source"]["verified_frames_without_start"], 2)

    def test_tail_is_numbered_on_fchk_and_gaps_count(self):
        doc = from_tap_stream(stream(lamp_frames(8), tail=3), leds=120, label="s")
        self.assertEqual([f["frame"] for f in doc["frames"]], list(range(8)))
        self.assertTrue(doc["frame_counter"]["complete"])
        doc = from_tap_stream(stream(lamp_frames(8), tail=3, drop_bytes={6}), leds=120, label="s")
        self.assertEqual([f["frame"] for f in doc["frames"]], [0, 1, 2, 3, 4, 5, 7])
        self.assertEqual(doc["source"]["tail_fchk_gaps"], 1)
        self.assertFalse(doc["source"]["completeness_checks"]["no_fchk_gap"])
        self.assertTrue(doc["source"]["completeness_checks"]["no_start_without_bytes"])  # tail frames have no start
        self.assertFalse(doc["frame_counter"]["complete"])

    def test_origin_needs_quiet_before_the_first_frame(self):
        doc = from_tap_stream(stream(lamp_frames(), first_us=2000), leds=120, label="s")
        self.assertFalse(doc["frame_counter"]["complete"])

    def test_first_effect_frame_is_verified_against_the_recording(self):
        frames = [bytes(360)] + lamp_frames(5)
        data = stream(frames, gaps_after=(0, 900_000))
        with self.assertRaisesRegex(LabError, "needs evidence"):
            from_tap_stream(data, leds=120, label="s", first_effect_frame=1)
        doc = from_tap_stream(data, leds=120, label="s", first_effect_frame=1, origin="effect call 0",
                              origin_evidence="one boot frame before the boot preset")
        self.assertEqual([(f["frame"], f["wire_frame"]) for f in doc["frames"]][:2], [(-1, 0), (0, 1)])
        with self.assertRaisesRegex(LabError, "not all verified and black"):
            from_tap_stream(stream(lamp_frames(), gaps_after=(0, 900_000)), leds=120, label="s",
                            first_effect_frame=1, origin_evidence="claimed")
        with self.assertRaisesRegex(LabError, "boot gap"):
            from_tap_stream(stream(frames), leds=120, label="s", first_effect_frame=1, origin_evidence="claimed")


def blob(frames, *, lost_at=None, bad_crc=(), quiet_ms=1000.0, gap_after=None):
    """A synthetic S3 tap capture: HDR (sample count and lost-buffer count at start), FRAME and SYNC records."""
    def rec(kind, ch, payload=b"", n=0, a=0, b=0, c=0):
        head = struct.pack("<BBHIQQIIII", kind, ch, len(payload), n, a, b, c, 0, 0, 0)
        return head + payload + bytes((-len(payload)) % 4)
    start = 10_000_000
    out = bytearray(rec(0, 0, b"fw=4 tot0=%d gaps0=7" % start))
    a = start + int(quiet_ms * 8000)
    lost = 7
    sync_points = list(range(start, a + 24000 * 8 * (len(frames) + 40), 32000))
    frame_points = []
    for i, data in enumerate(frames):
        frame_points.append(a)
        a += 24000 * 8 + (900_000 * 8 if gap_after is not None and i == gap_after else 0)
    events = [("s", p) for p in sync_points] + [("f", p, i) for i, p in enumerate(frame_points)]
    events.sort(key=lambda e: e[1])
    for e in events:
        if e[0] == "s":
            if lost_at is not None and e[1] >= lost_at[0] and e[1] < lost_at[1]:
                lost = 8
            out += rec(2, 0, n=0, a=e[1], b=e[1] // 8, c=lost)
        else:
            i = e[2]
            data = frames[i]
            crc = zlib.crc32(data) ^ (1 if i in bad_crc else 0)
            out += rec(1, 0, data, n=100 + i, a=e[1], c=crc)
    return bytes(out), frame_points


class S3TapTests(unittest.TestCase):
    def frames(self):
        return [bytes([i + 1, 1, 2] * 480) for i in range(6)]

    def test_complete_capture(self):
        data, _ = blob(self.frames())
        doc = from_s3tap_blob(data, leds=480, label="b")
        self.assertTrue(doc["frame_counter"]["complete"])
        self.assertEqual([f["frame"] for f in doc["frames"]], list(range(6)))

    def test_lost_buffer_in_span_and_rejected_frame(self):
        data, points = blob(self.frames())
        data, _ = blob(self.frames(), lost_at=(points[3], points[3] + 1))
        self.assertFalse(from_s3tap_blob(data, leds=480, label="b")["frame_counter"]["complete"])
        data, _ = blob(self.frames(), bad_crc={2})
        doc = from_s3tap_blob(data, leds=480, label="b")
        self.assertEqual([f["frame"] for f in doc["frames"]], [0, 1, 3, 4, 5])
        self.assertFalse(doc["frame_counter"]["complete"])

    def test_lost_buffer_in_the_quiet_time(self):
        data, points = blob(self.frames())
        data, _ = blob(self.frames(), lost_at=(points[0] - 100 * 8000, points[0] - 100 * 8000 + 1))
        doc = from_s3tap_blob(data, leds=480, label="b")
        self.assertFalse(doc["source"]["origin_proven"])
        self.assertFalse(doc["frame_counter"]["complete"])

    def test_reset_inside_the_capture(self):
        data, points = blob(self.frames(), gap_after=1)
        with self.assertRaisesRegex(LabError, "needs evidence"):
            from_s3tap_blob(data, leds=480, label="b", after_gap_ms=300)
        doc = from_s3tap_blob(data, leds=480, label="b", after_gap_ms=300, origin_evidence="reset logged at frame 2")
        self.assertTrue(doc["frame_counter"]["complete"])
        self.assertEqual((doc["frames"][0]["frame"], doc["source"]["frames_before_origin"]), (0, 2))
        data, _ = blob(self.frames(), gap_after=1, lost_at=(points[2] - 400 * 8000, points[2] - 400 * 8000 + 1))
        doc = from_s3tap_blob(data, leds=480, label="b", after_gap_ms=300, origin_evidence="reset logged at frame 2")
        self.assertFalse(doc["source"]["origin_proven"])


class TelemetryTests(unittest.TestCase):
    def recording(self, **kw):
        return from_tap_stream(stream([bytes([i, 1, 2] * 120) for i in range(6)], **kw), leds=120, label="s")

    def records(self, *, stall_at=None, skip=(), rng=None, start=0):
        out, t = bytearray(), 5_000_000
        for k in range(start, start + 6):
            if k not in skip:
                record = dict(show_index=k, service_index=k, now_up=900 + 24 * k, strip_now=900 + 24 * k,
                              millis_end=900 + 24 * k + (1 if k == 4 else 0), show_us=t,
                              rng=rng if rng is not None else [k, 7],
                              audio=dict(volume_smth=1.5, volume_raw=-3, geq=list(range(16))))
                if rng == []:
                    record["rng_count"] = 10  # ten draws, none logged: a truncated list
                out += telemetry.encode(record)
            t += 24_000 + (500_000 if stall_at == k else 0)
        return telemetry.parse(bytes(out) + b"LFT1junk")

    def test_parse_roundtrip_and_join(self):
        records, bad = self.records()
        self.assertEqual((len(records), bad), (6, 0))
        doc = telemetry.join(self.recording(), records)
        self.assertTrue(doc["time"]["exact"])
        self.assertEqual(doc["frames"][3]["millis"], 972)
        self.assertNotIn("millis", doc["frames"][4])
        self.assertEqual(doc["inputs"], ["now", "rng", "audio"])
        self.assertEqual(doc["source"]["telemetry"]["intervals_checked"], 5)

    def test_join_uses_precise_start_times_not_buffer_ends(self):
        frames = [bytes([i, 1, 2] * 120) for i in range(8)]
        side = from_tap_stream(stream(frames, period_us=23000, quantize=True), leds=120, label="s")
        ends = [f["recorder_us"] for f in side["frames"]]
        self.assertNotEqual(len({b - a for a, b in zip(ends, ends[1:])}), 1)  # buffer ends jitter by 4 ms steps
        out, t = bytearray(), 7_000_000
        for k in range(8):
            out += telemetry.encode(dict(show_index=k, service_index=k, now_up=23 * k, strip_now=23 * k,
                                         millis_end=23 * k, show_us=t))
            t += 23000
        doc = telemetry.join(side, telemetry.parse(bytes(out))[0])
        self.assertEqual(doc["source"]["telemetry"]["intervals_checked"], 7)

    def test_join_refuses_disagreeing_intervals(self):
        records, _ = self.records(stall_at=2)
        with self.assertRaisesRegex(LabError, "disagree on 1 frame intervals"):
            telemetry.join(self.recording(), records)

    def test_join_refuses_when_nothing_can_be_checked(self):
        side = self.recording()
        for f in side["frames"]:
            f.pop("start_us")
        with self.assertRaisesRegex(LabError, "no frame interval could be checked"):
            telemetry.join(side, self.records()[0])

    def test_rows_without_a_record_are_dropped_and_counted(self):
        records, _ = self.records(skip={3})
        doc = telemetry.join(self.recording(), records)
        self.assertEqual([f["frame"] for f in doc["frames"]], [0, 1, 2, 4, 5])
        self.assertEqual(doc["source"]["telemetry"]["rows_without_record"], 1)

    def test_truncated_rng_is_not_an_input(self):
        records, _ = self.records(rng=[])
        doc = telemetry.join(self.recording(), records)
        self.assertNotIn("rng", doc["inputs"])
        self.assertNotIn("rng", doc["frames"][0])

    def test_join_follows_the_wire_number(self):
        frames = [bytes(360)] + [bytes([i, 1, 2] * 120) for i in range(1, 6)]
        side = from_tap_stream(stream(frames, gaps_after=(0, 900_000)), leds=120, label="s", first_effect_frame=1,
                               origin="effect call 0", origin_evidence="one boot frame")
        out, t = bytearray(), 5_000_000
        for k in range(6):
            out += telemetry.encode(dict(show_index=k, service_index=k, now_up=k, strip_now=k, millis_end=k,
                                         show_us=t))
            t += 24_000 + (900_000 if k == 0 else 0)
        doc = telemetry.join(side, telemetry.parse(bytes(out))[0])
        self.assertEqual([(f["frame"], f["now"]) for f in doc["frames"]][:3], [(-1, 0), (0, 1), (1, 2)])

    def test_engine_records(self):
        cube = struct.pack("<IIBB7HIIIB", 9, 1234, 1, 1, *range(7), 5, 6, 0xdeadbeef, 255)
        exoy = struct.pack("<IBIBHBBB2II", 9, 1, 1240, 1, 1400, 1, 2, 2, 11, 12, 0)
        records, bad = telemetry.parse(telemetry.frame(2, cube) + telemetry.frame(3, exoy))
        self.assertEqual(bad, 0)
        self.assertEqual((records[0]["frame_ms"], records[0]["bands"][6], records[0]["hwrng_after"]), (1234, 6, 6))
        self.assertEqual((records[1]["lamp"], records[1]["mic_peak"], records[1]["rng"]), (1, 1400, [11, 12]))

    def test_corrupt_and_short_records_are_counted_not_raised(self):
        data = bytearray(telemetry.encode(dict(show_index=0, service_index=0, now_up=1, strip_now=1, millis_end=1,
                                               show_us=1)))
        data[12] ^= 0xFF
        self.assertEqual(telemetry.parse(bytes(data)), ([], 1))
        self.assertEqual(telemetry.parse(telemetry.frame(1, b"\x00" * 10)), ([], 1))


if __name__ == "__main__":
    unittest.main()
