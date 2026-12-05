import contextlib
import copy
import io
import json
import struct
import tempfile
import unittest
import zlib
from pathlib import Path

from vfl import telemetry
from vfl.cli import main
from vfl.model import LabError, digest
from vfl.strict import MIN_GAP_MS, compare, controls, exit_code, lines, planted_ok, validate
from vfl.strict_import import (_crc16, _fade_video, from_capture, from_run_whole, from_s3tap_blob, from_tap_stream,
                               outstage)

EVIDENCE = "test fixture: frame i is renderer call i"


def side(kind="oracle", frames=None, *, time_source="injected", exact=True, origin="effect call 0", inputs=(),
         order="GRB", leds=2, complete=True):
    if frames is None:
        frames = [dict(frame=i, millis=24 * i, now=24 * i, rgb=bytes([i % 7 + 1, 0, 3, 0, i % 5, 1]).hex())
                  for i in range(8)]
    return dict(schema="vfl.strict-frames.v1", leds=leds, order=order, inputs=list(inputs),
                source=dict(kind=kind, label=kind, backend=kind, execution_kind="test", profile_sha256="profile",
                            bus="mapped", transforms=[], input_sha256="input-correct",
                            capture_sha256=f"capture-{kind}"),
                time=dict(source=time_source, exact=exact),
                frame_counter=dict(origin=origin, complete=complete, evidence=EVIDENCE), frames=frames)


def another_run(doc):
    doc = copy.deepcopy(doc)
    doc["source"].update(label=doc["source"]["label"] + " repeat",
                         capture_sha256="capture-repeat", request_id="2" * 32)
    return doc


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


def unread(doc, clock=False):
    """Every frame shows that the code read no rng and no audio: those inputs are then known (zero reads). With
    ``clock`` the clock is shown unread too; frame pairing needs that, because millis/now are then inputs, not keys."""
    for f in doc["frames"]:
        f["reads"] = dict(f.get("reads", {}), rng=0, audio=0, **(dict(clock=0) if clock else {}))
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
    def test_identical_sides_are_refused(self):
        left = unread(side())
        for right in (left, copy.deepcopy(left)):
            with self.assertRaisesRegex(LabError, "same side"):
                compare(left, right)

    def test_exact(self):
        r = compare(unread(side()), unread(side("port-host")))
        self.assertEqual((r["verdict"], r["exit"], r["pairs"], r["differing_bytes"]), ("EXACT", 0, 8, 0))
        self.assertEqual(r["schema"], "vfl.strict-comparison.v2")
        self.assertEqual(r["equal_frames_inputs_unrecorded"], dict(frames=0, inputs=[]))

    def test_all_paired_byte_differences_are_counted_and_the_listing_can_be_limited(self):
        right = unread(side("port-host"))
        flip(right, 3, 1, 4)
        flip(right, 3, 5, 1)
        flip(right, 6, 3, 9)
        flip(right, 7, 0, 2)
        r = compare(unread(side()), right)
        self.assertEqual((r["verdict"], r["exit"]), ("DIFFERENT", 1))
        self.assertEqual([(d["frame"], d["led"], d["channel"]) for d in r["differences"]],
                         [(3, 0, "R"), (3, 1, "B"), (6, 1, "G"), (7, 0, "G")])
        self.assertEqual([p["frame"] for p in r["per_frame"]], [3, 6, 7])
        self.assertEqual(r["differing_frames"], 3)
        self.assertTrue(any("diff frame 7 led 0 G" in x for x in lines(r)))
        limited = compare(unread(side()), right, max_listed=1)
        self.assertEqual((limited["differing_bytes"], limited["differences_listed"]), (4, 1))
        self.assertIn("... 3 more differing bytes", lines(limited))

    def test_input_mismatch_outranks_bytes(self):
        left = unread(with_audio(side()))
        right = unread(with_audio(side("port-host")))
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
        self.assertEqual((r["verdict"], r["unpaired"]), ("DIFFERENT-INPUTS-UNRECORDED", {"left": 1, "right": 1}))

    def test_static_content_is_uninformative(self):
        frames = [dict(frame=i, millis=i, now=i, rgb="010000010000") for i in range(5)]
        self.assertEqual(compare(side(frames=frames), side("port-host", copy.deepcopy(frames)))["verdict"],
                         "UNINFORMATIVE")

    def test_one_sided_input_needs_every_shown_read_to_be_zero(self):
        left = with_audio(side(), 1)
        right = chip()
        self.assertEqual(compare(left, right, pairing="frame")["verdict"], "INCOMPLETE")
        for f in left["frames"]:
            f["reads"] = {"audio": 0, "clock": 0, "rng": 0}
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


class PrecedenceTests(unittest.TestCase):
    def test_difference_with_an_input_recorded_on_one_side_only_is_incomplete(self):
        left = side(inputs=["millis", "now"])
        r = compare(left, flip(chip(), 3, 0), pairing="frame")
        self.assertEqual((r["verdict"], r["exit"]), ("INCOMPLETE", 2))
        self.assertEqual(r["differing_frames_inputs_unknown"], [3])
        self.assertEqual(r["per_frame"], [dict(frame=3, bytes=1, leds=1, inputs_unknown=["millis", "now"],
                                               inputs_unrecorded=["rng", "audio"])])
        self.assertTrue(any("differing frame(s) whose inputs are not known equal" in x and "[3]" in x
                            for x in r["incomplete_reasons"]))

    def test_difference_with_every_input_known_equal_is_different(self):
        left = side(inputs=["millis", "now"])
        left["frames"][5]["reads"] = {"clock": 0, "rng": 0, "audio": 0}  # this frame shows it read none of them
        r = compare(left, flip(flip(chip(), 3, 0), 5, 0), pairing="frame")
        self.assertEqual(r["verdict"], "DIFFERENT")
        self.assertEqual(r["differing_frames_inputs_unknown"], [3])

    def test_unrecorded_read_in_a_differing_frame_is_incomplete(self):
        left = side()
        for f in left["frames"]:
            f["reads"] = {"rng": 3}
        r = compare(left, flip(side("port-host"), 2, 0), pairing="frame")
        self.assertEqual((r["verdict"], r["differing_frames_inputs_unknown"]), ("INCOMPLETE", [2]))


class UnrecordedInputTests(unittest.TestCase):
    def test_difference_with_inputs_nobody_recorded_is_not_different(self):
        # Two chip recordings of one binary: no side records the clock, rng or audio, and none shows them unread.
        r = compare(chip(), flip(chip(), 3, 0), pairing="frame")
        self.assertEqual((r["verdict"], r["exit"]), ("DIFFERENT-INPUTS-UNRECORDED", 6))
        self.assertEqual(r["differing_frames_inputs_unrecorded"], [3])
        self.assertEqual(r["per_frame"][0]["inputs_unrecorded"], ["millis", "now", "rng", "audio"])
        self.assertTrue(any("recorded by neither side and not shown unread" in x and "[3]" in x
                            for x in r["incomplete_reasons"]))

    def test_inputs_shown_unread_count_as_known(self):
        left, right = unread(chip()), flip(unread(chip()), 3, 0)
        for d in (left, right):
            for f in d["frames"]:
                f["reads"]["clock"] = 0
        self.assertEqual(compare(left, right, pairing="frame")["verdict"], "DIFFERENT")
        right["frames"][3]["reads"].pop("clock")  # left still shows the clock unread in frame 3
        self.assertEqual(compare(left, right, pairing="frame")["verdict"], "DIFFERENT")
        left["frames"][3]["reads"].pop("clock")
        self.assertEqual(compare(left, right, pairing="frame")["verdict"], "DIFFERENT-INPUTS-UNRECORDED")

    def test_one_frame_with_every_input_known_makes_it_different(self):
        left, right = chip(), flip(flip(chip(), 3, 0), 5, 0)
        for d in (left, right):
            d["frames"][5]["reads"] = dict(clock=0, rng=0, audio=0)
        r = compare(left, right, pairing="frame")
        self.assertEqual((r["verdict"], r["differing_frames_inputs_unrecorded"]), ("DIFFERENT", [3]))

    def test_one_sided_input_outranks_unrecorded_inputs_in_a_frame(self):
        r = compare(side(inputs=["millis", "now"]), flip(chip(), 3, 0), pairing="frame")
        self.assertEqual((r["verdict"], r["differing_frames_inputs_unknown"]), ("INCOMPLETE", [3]))
        self.assertEqual(r["differing_frames_inputs_unrecorded"], [])

    def test_equal_bytes_with_unrecorded_inputs_are_not_exact(self):
        # Two chip recordings with equal bytes: no side records the clock, rng or audio, and none shows them unread.
        r = compare(chip(), another_run(chip()), pairing="frame")
        self.assertEqual((r["verdict"], r["exit"]), ("EQUAL-INPUTS-UNRECORDED", 7))
        self.assertEqual((r["differing_bytes"], r["equal_frames"], r["incomplete_reasons"]), (0, 8, []))
        self.assertEqual(r["unrecorded_inputs"], ["millis", "now", "rng", "audio"])
        self.assertEqual(r["equal_frames_inputs_unrecorded"], dict(frames=8, inputs=["millis", "now", "rng", "audio"]))
        self.assertIn("8 equal frame(s) whose inputs millis, now, rng, audio are recorded by neither side and not "
                      "shown unread: their equal bytes do not show equal inputs", lines(r))
        # Static content says nothing either way and keeps its own verdict.
        frames = [dict(frame=i, rgb="010000010000") for i in range(5)]
        r = compare(chip(frames), another_run(chip(copy.deepcopy(frames))), pairing="frame")
        self.assertEqual((r["verdict"], r["exit"], r["equal_frames_inputs_unrecorded"]["frames"]),
                         ("UNINFORMATIVE", 4, 5))

    def test_time_pairing_makes_only_the_clock_known(self):
        # Equal millis/now are the key; rng and audio are recorded by neither side and not shown unread.
        r = compare(side(), side("port-host"))
        self.assertEqual((r["verdict"], r["exit"]), ("EQUAL-INPUTS-UNRECORDED", 7))
        self.assertEqual(r["equal_frames_inputs_unrecorded"], dict(frames=8, inputs=["rng", "audio"]))
        # One side showing zero reads of both in every frame makes them known.
        self.assertEqual(compare(unread(side()), side("port-host"))["verdict"], "EXACT")

    def test_one_equal_frame_with_an_unknown_input_blocks_exact(self):
        left, right = unread(side()), unread(side("port-host"))
        for d in (left, right):
            d["frames"][5]["reads"].pop("rng")
        r = compare(left, right)
        self.assertEqual((r["verdict"], r["exit"]), ("EQUAL-INPUTS-UNRECORDED", 7))
        self.assertEqual(r["equal_frames_inputs_unrecorded"], dict(frames=1, inputs=["rng"]))

    def test_inputs_recorded_on_both_sides_and_equal_are_exact(self):
        left, right = with_audio(side(), 3), with_audio(side("port-host"), 3)
        for d in (left, right):
            for f in d["frames"]:
                f["reads"] = {"rng": 0}
        self.assertEqual(compare(left, right)["verdict"], "EXACT")
        for f in right["frames"]:
            f.pop("reads")
        for f in left["frames"]:
            f.pop("reads")
        self.assertEqual(compare(left, right)["equal_frames_inputs_unrecorded"], dict(frames=8, inputs=["rng"]))
        # A declared input is recorded whatever its value: an empty list of draws or values, and the clock value 0
        # of frame 0, are recorded and equal, under both pairings.
        left, right = side(), side("port-host")
        for d in (left, right):
            d["inputs"] = ["millis", "now", "rng", "audio"]
            for f in d["frames"]:
                f["rng"], f["audio"] = [], []
        self.assertEqual((left["frames"][0]["millis"], left["frames"][0]["now"]), (0, 0))
        for pairing in ("time", "frame"):
            r = compare(left, right, pairing=pairing)
            self.assertEqual((r["verdict"], r["exit"], r["equal_frames_inputs_unrecorded"]["frames"]), ("EXACT", 0, 0))



class FrameCounterUnderTimePairingTests(unittest.TestCase):
    def test_counters_of_a_common_complete_origin_are_an_input(self):
        right = side("port-host")
        for f in right["frames"]:
            f["frame"] += 1  # same clock values, other call numbers
        r = compare(side(), right)
        self.assertEqual(r["verdict"], "INPUT-MISMATCH")
        self.assertTrue(r["frame_counter_compared"])
        self.assertEqual(r["input_mismatches"][0], dict(frame=0, input="frame", left=0, right=1))
        self.assertEqual(len(r["input_mismatches"]), 8)

    def test_counters_without_a_common_complete_origin_are_not_compared(self):
        for kw in (dict(origin="another origin"), dict(complete=False)):
            right = side("port-host", **kw)
            for f in right["frames"]:
                f["frame"] += 1
            r = compare(unread(side()), right)
            self.assertFalse(r["frame_counter_compared"])
            self.assertEqual(r["verdict"], "EXACT")


class TelemetryCoverageTests(unittest.TestCase):
    def test_rows_without_a_telemetry_record_block_exact(self):
        left = unread(side())
        left["source"]["telemetry"] = dict(rows_without_record=2)
        r = compare(left, side("port-host"))
        self.assertEqual(r["verdict"], "INCOMPLETE")
        self.assertTrue(any("left has 2 recorded frame(s) without a telemetry record" in x
                            for x in r["incomplete_reasons"]))
        left["source"]["telemetry"]["rows_without_record"] = 0
        self.assertEqual(compare(left, side("port-host"))["verdict"], "EXACT")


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
        r = compare(unread(side(), clock=True), right, pairing="frame",
                    window=dict(first=2, last=7, reason="boot transition, 2 frames"))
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
        r = compare(unread(side(), clock=True), right, pairing="frame",
                    window=dict(first=4, last=7, reason="after the gap"))
        self.assertEqual(r["verdict"], "EXACT")
        self.assertEqual(r["excluded_by_window_one_side"], {"left": 1, "right": 0})


def rerendered(doc, *, input="clock", change="clock +7 ms", replaces="right", backend=None, late_ms=None):
    """A separate render of ``doc``'s renderer on a wrong input: other input and capture digests; a wrong clock is
    rendered ``late_ms`` (default 7) after its key, any other input at its key time."""
    doc = copy.deepcopy(doc)
    doc["source"] = dict(doc["source"], label=doc["source"]["label"] + " wrong", backend=backend or doc["source"]["backend"],
                         input_sha256="input-wrong-" + input, capture_sha256="capture-wrong-" + input,
                         wrong_input=dict(input=input, change=change, replaces=replaces))
    late = (7 if input == "clock" else 0) if late_ms is None else late_ms
    for f in doc["frames"]:
        if "millis" in f:
            f["rendered_ms"] = f["millis"] + late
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
        c = controls(unread(side()), side("port-host"))
        self.assertEqual(c["wrong_input"]["status"], "not run: no re-rendered side supplied")
        self.assertFalse(c["ok"])
        self.assertEqual(c["schema"], "vfl.strict-controls.v2")
        r = compare(unread(side()), side("port-host"))
        self.assertEqual((r["verdict"], exit_code(r, c), exit_code(r)), ("EXACT", 5, 0))

    def test_passed_controls_never_turn_unrecorded_inputs_into_exact(self):
        c = controls(side(), side("port-host"), rerenders=[rerendered(flip(side("port-host"), 5, 2, 3))])
        self.assertTrue(c["ok"])
        self.assertEqual(c["baseline"]["verdict"], "EQUAL-INPUTS-UNRECORDED")
        r = compare(side(), side("port-host"))
        self.assertEqual((r["verdict"], exit_code(r, c), exit_code(r)), ("EQUAL-INPUTS-UNRECORDED", 7, 7))

    def test_exit_5_never_hides_a_difference(self):
        right = flip(unread(side("port-host")), 2, 0)
        r = compare(unread(side()), right)
        c = controls(unread(side()), right)
        self.assertEqual((r["verdict"], exit_code(r, c)), ("DIFFERENT", 1))
        r = compare(side(), flip(side("port-host"), 2, 0))
        self.assertEqual((r["verdict"], exit_code(r, controls(side(), flip(side("port-host"), 2, 0)))),
                         ("DIFFERENT-INPUTS-UNRECORDED", 6))

    def test_rerender_that_changes_output_fails_as_required(self):
        wrong = rerendered(flip(side("port-host"), 5, 2, 3))
        c = controls(side(), side("port-host"), rerenders=[wrong])
        self.assertTrue(c["wrong_input"]["failed_as_required"])
        self.assertEqual(c["wrong_input"]["runs"][0]["dependence_changed_frames"], 1)
        self.assertTrue(c["ok"])

    def test_wrong_clock_rerender_with_unchanged_output_does_not_fail_as_required(self):
        c = controls(side(), side("port-host"), rerenders=[rerendered(side("port-host"))])
        self.assertFalse(c["wrong_input"]["failed_as_required"])
        self.assertEqual(c["independent_of"], ["clock"])
        self.assertFalse(c["ok"])

    def test_wrong_input_control_respects_the_window(self):
        wrong = rerendered(flip(side("port-host"), 0, 0), input="history", change="one extra call")
        window = dict(first=2, last=7, reason="boot transition, 2 frames")
        c = controls(side(), side("port-host"), pairing="frame", window=window, rerenders=[wrong])
        self.assertTrue(c["wrong_input"]["runs"][0]["valid"])
        self.assertFalse(c["wrong_input"]["failed_as_required"])
        self.assertEqual(c["wrong_input"]["runs"][0]["dependence_changed_frames"], 0)

    def test_unpaired_frames_alone_do_not_make_a_control_fail(self):
        wrong = rerendered(side("port-host"))
        del wrong["frames"][6:]
        c = controls(side(), side("port-host"), pairing="frame", rerenders=[wrong])
        self.assertTrue(c["wrong_input"]["runs"][0]["valid"])
        self.assertFalse(c["wrong_input"]["failed_as_required"])

    def test_rerender_must_come_from_the_same_renderer(self):
        c = controls(side(), side("port-host"), rerenders=[rerendered(side("port-host"), backend="other")])
        run = c["wrong_input"]["runs"][0]
        self.assertFalse(run["valid"] or run["failed_as_required"] or c["ok"])
        self.assertTrue(any("source.backend" in x for x in run["problems"]))


def refused(test, c, *needles):
    """The single re-render control was refused, with every needle in its problems, and counts for nothing."""
    run = c["wrong_input"]["runs"][0]
    test.assertFalse(run["valid"])
    test.assertFalse(run["failed_as_required"])
    test.assertFalse(c["ok"])
    test.assertEqual(c["independent_of"], [])
    for needle in needles:
        test.assertTrue(any(needle in x for x in run["problems"]), (needle, run["problems"]))


class RerenderVerificationTests(unittest.TestCase):
    """A re-render control counts only when it is shown to be a separate render of the same renderer and output
    path on the declared wrong input, and nothing else."""

    def test_rerender_without_a_declaration_is_refused(self):
        wrong = rerendered(flip(side("port-host"), 5, 2, 3))
        del wrong["source"]["wrong_input"]
        refused(self, controls(side(), side("port-host"), rerenders=[wrong]), "declares no source.wrong_input")

    def test_relabelled_capture_is_not_a_control(self):
        cap = capture(6)
        left = from_capture(cap, bus="mapped", kind="oracle", label="l", origin_evidence=EVIDENCE)
        right = from_capture(capture(6, request="1" * 32), bus="mapped", kind="oracle", label="r",
                             origin_evidence=EVIDENCE)
        relabel = from_capture(cap, bus="mapped", kind="oracle", label="relabel", origin_evidence=EVIDENCE,
                               frame_offset=1, wrong_input=dict(input="history", change="relabel", replaces="right"))
        for pairing in ("time", "frame"):
            refused(self, controls(left, right, pairing=pairing, rerenders=[relabel]), "source.input_sha256")

    def test_copy_with_one_byte_flipped_is_not_a_control(self):
        copied = flip(copy.deepcopy(side("port-host")), 5, 2, 3)
        copied["source"]["wrong_input"] = dict(input="rng", change="none really", replaces="right")
        refused(self, controls(side(), side("port-host"), rerenders=[copied]), "source.input_sha256",
                "source.capture_sha256")

    def test_same_run_id_is_not_a_separate_render(self):
        wrong = rerendered(flip(side("port-host"), 5, 2, 3))
        right = side("port-host")
        right["source"]["request_id"] = wrong["source"]["request_id"] = "r" * 32
        refused(self, controls(side(), right, rerenders=[wrong]), "request_id")

    def test_missing_control_run_id_is_not_a_separate_render(self):
        right = side("port-host")
        right["source"]["request_id"] = "1" * 32
        wrong = rerendered(flip(side("port-host"), 5, 2, 3))
        refused(self, controls(side(), right, rerenders=[wrong]), "request_id")
        wrong["source"]["request_id"] = "2" * 32
        self.assertTrue(controls(side(), right, rerenders=[wrong])["ok"])

    def test_renderer_and_output_path_must_match(self):
        for field, value in (("execution_kind", "other"), ("profile_sha256", "another preset"), ("bus", "other"),
                             ("transforms", ["order RGB->GRB"])):
            wrong = rerendered(flip(side("port-host"), 5, 2, 3))
            wrong["source"][field] = value
            refused(self, controls(side(), side("port-host"), rerenders=[wrong]), f"source.{field}")

    def test_wrong_clock_must_be_rendered_with_another_clock(self):
        wrong = rerendered(flip(side("port-host"), 5, 2, 3), late_ms=0)
        refused(self, controls(side(), side("port-host"), rerenders=[wrong]), "no compared frame qualifies")

    def test_history_must_be_rendered_at_the_replaced_clock(self):
        late = rerendered(flip(side("port-host"), 5, 2, 3), input="history", late_ms=24)
        refused(self, controls(side(), side("port-host"), rerenders=[late]), "8 compared frame(s) were rendered with "
                "a clock other than the replaced side's")
        partly = rerendered(flip(flip(side("port-host"), 0, 2, 3), 5, 2, 3), input="history")
        partly["frames"][5]["rendered_ms"] += 1  # one frame rendered at another clock: not a history-only change
        refused(self, controls(side(), side("port-host"), rerenders=[partly]), "1 compared frame(s)")
        clockless = rerendered(flip(chip(), 5, 2, 3), input="history")  # no clock shown: no frame proves its time
        refused(self, controls(another_run(chip()), chip(), pairing="frame", rerenders=[clockless]), "no compared frame qualifies")
        good = rerendered(flip(flip(side("port-host"), 0, 2, 3), 5, 2, 3), input="history")
        c = controls(side(), side("port-host"), rerenders=[good])
        run = c["wrong_input"]["runs"][0]
        self.assertTrue(run["valid"] and run["failed_as_required"] and c["ok"])
        self.assertEqual((run["counted_frames"], run["dependence_changed_frames"]), (8, 2))

    def test_control_is_judged_on_counted_frames_only(self):
        # The only change sits in a frame rendered with the correct clock: a wrong clock does not count it.
        wrong = rerendered(flip(side("port-host"), 5, 2, 3))
        wrong["frames"][5]["rendered_ms"] = wrong["frames"][5]["millis"]
        c = controls(side(), side("port-host"), rerenders=[wrong])
        run = c["wrong_input"]["runs"][0]
        self.assertTrue(run["valid"])
        self.assertEqual(run["counted_frames"], 7)
        self.assertFalse(run["failed_as_required"])
        self.assertEqual(c["independent_of"], ["clock"])
        # A baseline difference outside the counted frames does not hide a change inside them.
        right = flip(side("port-host"), 6, 0)
        wrong = rerendered(flip(copy.deepcopy(right), 2, 0))
        wrong["frames"][6]["rendered_ms"] = wrong["frames"][6]["millis"]
        c = controls(side(), right, rerenders=[wrong])
        self.assertTrue(c["wrong_input"]["runs"][0]["failed_as_required"])

    def test_frame_offset_only_for_a_wrong_history(self):
        # A genuine history render (relabelled by one call) declared as a wrong rng: the reviewer's probe.
        wrong = rerendered(flip(side("port-host"), 5, 2, 3), input="rng", change="different RNG seed")
        wrong["source"]["frame_offset"] = 1
        refused(self, controls(side(), side("port-host"), rerenders=[wrong]), "frame offset 1",
                "input rng is not recorded on both sides")
        wrong = rerendered(with_audio(side("port-host"), 9), input="audio")
        wrong["source"]["frame_offset"] = 1
        refused(self, controls(with_audio(side()), with_audio(side("port-host")), rerenders=[wrong]), "frame offset 1")

    def test_clock_change_only_for_a_wrong_clock(self):
        # A +7 ms clock render declared as a wrong audio input: the reviewer's probe.
        wrong = rerendered(with_audio(side("port-host"), 9), input="audio", late_ms=7)
        refused(self, controls(with_audio(side()), with_audio(side("port-host")), rerenders=[wrong]),
                "8 compared frame(s) were rendered with a clock other than the replaced side's")

    def test_wrong_rng_or_audio_must_be_recorded_on_both_sides_and_differ(self):
        for name in ("rng", "audio"):
            wrong = rerendered(flip(side("port-host"), 5, 2, 3), input=name)
            refused(self, controls(side(), side("port-host"), rerenders=[wrong]),
                    f"input {name} is not recorded on both sides")
        same = rerendered(flip(with_audio(side("port-host")), 5, 2, 3), input="audio")
        refused(self, controls(with_audio(side()), with_audio(side("port-host")), rerenders=[same]),
                "no compared frame qualifies")
        partly = rerendered(with_audio(side("port-host")), input="audio")
        partly["frames"][2]["audio"] = [5]
        c = controls(with_audio(side()), with_audio(side("port-host")), rerenders=[partly])
        run = c["wrong_input"]["runs"][0]
        self.assertTrue(run["valid"] and run["failed_as_required"])
        self.assertEqual(run["counted_frames"], 1)

    def test_undeclared_input_change_is_not_a_control(self):
        wrong = rerendered(with_audio(flip(side("port-host"), 5, 2, 3), 9))
        refused(self, controls(with_audio(side()), with_audio(side("port-host")), rerenders=[wrong]),
                "undeclared input")

    def test_declared_input_mismatch_fails_as_required(self):
        wrong = rerendered(with_audio(side("port-host"), 9), input="audio", change="audio 9 instead of 0")
        c = controls(with_audio(side()), with_audio(side("port-host")), rerenders=[wrong])
        self.assertTrue(c["wrong_input"]["runs"][0]["valid"] and c["wrong_input"]["failed_as_required"])


class StrictCliTests(unittest.TestCase):
    def run_strict(self, left, right, *extra):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / "left.json").write_text(json.dumps(left))
            (tmp / "right.json").write_text(json.dumps(right))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = main(["strict", str(tmp / "left.json"), str(tmp / "right.json"), "--out",
                             str(tmp / "report.json"), *extra])
            return code, out.getvalue(), json.loads((tmp / "report.json").read_text())

    def test_equal_bytes_with_unrecorded_inputs_exit_7_and_say_so(self):
        for extra in ((), ("--controls",)):
            code, text, report = self.run_strict(chip(), another_run(chip()), "--pairing", "frame", *extra)
            self.assertEqual(code, 7)
            self.assertTrue(text.startswith("verdict EQUAL-INPUTS-UNRECORDED "), text)
            self.assertIn("8 equal frame(s) whose inputs millis, now, rng, audio are recorded by neither side", text)
            self.assertNotIn("EXACT", text)
            self.assertEqual((report["schema"], report["verdict"], report["exit"]),
                             ("vfl.strict-comparison.v2", "EQUAL-INPUTS-UNRECORDED", 7))
        # The same bytes with every input shown unread: EXACT, exit 0, and 5 under --controls without a re-render.
        code, text, report = self.run_strict(unread(side()), unread(side("port-host")))
        self.assertEqual((code, report["verdict"]), (0, "EXACT"))
        self.assertTrue(text.startswith("verdict EXACT "), text)
        code, text, report = self.run_strict(unread(side()), unread(side("port-host")), "--controls")
        self.assertEqual((code, report["controls"]["schema"]), (5, "vfl.strict-controls.v2"))
        self.assertEqual((report["verdict"], report["exit"]), ("EXACT", 5))
        self.assertIn("this EXACT was not shown to react to a changed byte and a wrong input: exit 5", text)


class OutputStageTests(unittest.TestCase):
    def test_wled16_video_fade_matches_hand_computation(self):
        # colors.cpp:73-100: (c*45+127)>>8, bit 0 for channels above (max>>2)+1 = 26
        self.assertEqual(_fade_video(bytes((100, 50, 10)), 45), bytes((19, 9, 2)))
        self.assertEqual(_fade_video(bytes((0, 0, 0)), 45), bytes(3))
        self.assertEqual(_fade_video(bytes((1, 0, 0)), 45), bytes((0, 0, 0)))
        self.assertEqual(_fade_video(bytes((7, 9, 4)), 255), bytes((7, 9, 4)))

    def test_wled014_dimming(self):
        self.assertEqual(outstage(bytes((100, 50, 10, 255, 1, 0)), "wled014:45"), bytes((17, 8, 1, 45, 0, 0)))


def capture(n=4, rng=True, times=None, input_sha="1" * 64, request="0" * 32):
    times = times if times is not None else [23_000 * i + 500 for i in range(n)]
    frames = [dict(index=i, time_us=t, buses={"mapped": bytes([i + 1, 2, 3, 4, 5, i]).hex()},
                   state={"segment": "00"}) for i, t in enumerate(times)]
    events = [dict(kind="rng", frame=i, phase="frame", value=100 + i) for i in range(len(times))] if rng else []
    events.append(dict(kind="clock", frame=1, phase="frame", value=23, units="ms"))
    return {"schema": "vfl.capture.v1", "buses": [{"id": "mapped", "pixels": 2, "order": "RGB", "stage": "logical"}],
            "frames": frames, "events": events,
            "manifest": {"profile_id": "test", "execution_kind": "original-firmware", "backend": "ghidra-pcode",
                         "input_sha256": input_sha, "request_id": request, "profile_sha256": "4" * 64,
                         "limitations": [], "capabilities": {"adc_log": False, "clock_log": True, "rng_log": rng,
                                                             "state": True}}}


def keys(times):
    return {"frames": [dict(time_us=t) for t in times]}


def audio_trace(values):
    return {"schema": "vfl.trace.v1", "frames": [dict(index=i, time_us=23_000 * i + 500, values=[v])
                                                for i, v in enumerate(values)]}


class CaptureImportTests(unittest.TestCase):
    def test_control_keys_preserve_the_correct_hosts_effect_clock_reset(self):
        trace = audio_trace([1, 2, 3, 4])
        trace['frames'][2]['controls'] = {'effect_time_ms': 0}
        cap = capture(input_sha=digest(trace))
        cap['manifest']['backend'] = 'glorb-host-v1'
        for f, now in zip(cap['frames'], [0, 23, 0, 23]):
            f['renderer_clock'] = dict(millis=f['time_us'] // 1000, now=now)
        original = from_capture(cap, bus='mapped', kind='port-host', label='original',
                                trace=trace, origin_evidence=EVIDENCE)
        wrong_trace = copy.deepcopy(trace)
        wrong_trace['frames'][0]['values'] = [9]
        wrong_trace['frames'][2].pop('controls')
        wrong_cap = capture(input_sha=digest(wrong_trace), request='1' * 32)
        wrong_cap['manifest']['backend'] = 'glorb-host-v1'
        for f in wrong_cap['frames']:
            f['renderer_clock'] = dict(millis=f['time_us'] // 1000, now=f['time_us'] // 1000)
        wrong = from_capture(wrong_cap, bus='mapped', kind='port-host', label='wrong audio and clock',
                             trace=wrong_trace, keys_from_trace=trace, origin_evidence=EVIDENCE,
                             wrong_input=dict(input='audio', change='first value', replaces='right'))
        self.assertEqual([f['now'] for f in wrong['frames']], [0, 23, 0, 23])
        refused(self, controls(another_run(original), original, rerenders=[wrong]), 'rendered with a clock')
        wrong_trace['frames'][2]['controls'] = {'effect_time_ms': 0}
        wrong_cap['manifest']['input_sha256'] = digest(wrong_trace)
        for f, source in zip(wrong_cap['frames'], cap['frames']):
            f['renderer_clock'] = source['renderer_clock']
        wrong = from_capture(wrong_cap, bus='mapped', kind='port-host', label='wrong audio only',
                             trace=wrong_trace, keys_from_trace=trace, origin_evidence=EVIDENCE,
                             wrong_input=dict(input='audio', change='first value', replaces='right'))
        self.assertTrue(controls(another_run(original), original, rerenders=[wrong])['ok'])

    def test_malformed_recorded_host_clocks_are_refused(self):
        for clock in (None, {}, {'millis': 42}, {'millis': 0, 'now': '0'}, {'millis': 0, 'now': 2**32}):
            cap = capture()
            cap['manifest']['backend'] = 'glorb-host-v1'
            for f in cap['frames']:
                f['renderer_clock'] = clock
            with self.subTest(clock=clock), self.assertRaisesRegex(LabError, 'renderer_clock'):
                from_capture(cap, bus='mapped', kind='port-host', label='malformed', origin_evidence=EVIDENCE)

    def test_host_capture_without_recorded_clocks_is_incomplete(self):
        cap = capture()
        cap['manifest']['backend'] = 'glorb-host-v1'
        doc = from_capture(cap, bus='mapped', kind='port-host', label='old host', origin_evidence=EVIDENCE)
        self.assertFalse(doc['time']['exact'])
        self.assertNotIn('now', doc['inputs'])
        self.assertNotIn('millis', doc['frames'][0])
        self.assertEqual(compare(doc, another_run(doc))['verdict'], 'INCOMPLETE')

    def test_injected_time_rng_and_no_clock_claim(self):
        doc = from_capture(capture(), bus="mapped", kind="oracle", label="o", order="GRB",
                           origin_evidence=EVIDENCE)
        f = doc["frames"][2]
        self.assertEqual((f["millis"], f["now"]), (46, 46))
        self.assertEqual(f["rng"], [102])
        self.assertEqual(f["reads"], {"rng": 1})
        self.assertNotIn("clock", f["reads"])
        self.assertEqual(doc["frames"][1]["millis_calls"], 1)
        self.assertEqual(doc["inputs"], ["millis", "now", "rng"])
        self.assertEqual(f["rgb"], bytes([2, 3, 3, 5, 4, 2]).hex())

    def test_wrong_history_side_keeps_the_correct_keys(self):
        doc = from_capture(capture(), bus="mapped", kind="oracle", label="o", frame_offset=1, origin_evidence=EVIDENCE,
                           wrong_input=dict(input="history", change="one extra call", replaces="left"))
        self.assertEqual([f["frame"] for f in doc["frames"]], [0, 1, 2])
        self.assertEqual(doc["frames"][0]["rgb"], capture()["frames"][1]["buses"]["mapped"])
        self.assertEqual(doc["source"]["wrong_input"]["frame_offset"], 1)
        self.assertEqual((doc["source"]["frame_offset"], doc["source"]["keys_from"]), (1, "capture"))
        self.assertIn("call number - 1", doc["frame_counter"]["note"])

    def test_trace_must_be_the_captures_input(self):
        trace = audio_trace([1, 2, 3, 4])
        other = audio_trace([101, 102, 103, 104])  # same length, other values
        run = capture(input_sha=digest(trace))
        doc = from_capture(run, bus="mapped", kind="oracle", label="o", trace=trace, origin_evidence=EVIDENCE)
        self.assertEqual((doc["inputs"], [f["audio"] for f in doc["frames"]]),
                         (["millis", "now", "rng", "audio"], [[1], [2], [3], [4]]))
        with self.assertRaisesRegex(LabError, "not the capture's input"):
            from_capture(run, bus="mapped", kind="oracle", label="o", trace=other, origin_evidence=EVIDENCE)
        # The board identity belongs to board captures: on any other capture it binds nothing.
        from vfl.board import input_identity, trace_input
        forged = capture(input_sha=input_identity(*trace_input(other)))
        with self.assertRaisesRegex(LabError, "not the capture's input"):
            from_capture(forged, bus="mapped", kind="oracle", label="o", trace=other, origin_evidence=EVIDENCE)
        unbound = capture(input_sha=digest(trace))
        del unbound["manifest"]["input_sha256"]  # a capture that does not say what it was given
        with self.assertRaisesRegex(LabError, "not the capture's input"):
            from_capture(unbound, bus="mapped", kind="oracle", label="o", trace=trace, origin_evidence=EVIDENCE)
        # Two runs on different audio, both imported with the first run's trace, would compare as equal audio.
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / "capture.json").write_text(json.dumps(capture(input_sha=digest(other))))
            (tmp / "trace.json").write_text(json.dumps(trace))
            err = io.StringIO()
            with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                code = main(["strict-import", "capture", str(tmp / "capture.json"), "--bus", "mapped", "--side-kind",
                             "port-host", "--label", "h", "--origin-evidence", EVIDENCE, "--trace",
                             str(tmp / "trace.json"), "--out", str(tmp / "side.json")])
            self.assertEqual(code, 2)
            self.assertIn("not the capture's input", err.getvalue())
            self.assertFalse((tmp / "side.json").exists())

    def test_capture_import_needs_origin_evidence(self):
        with self.assertRaisesRegex(LabError, "evidence"):
            from_capture(capture(), bus="mapped", kind="oracle", label="o")
        with self.assertRaisesRegex(LabError, "evidence"):
            from_capture(capture(), bus="mapped", kind="oracle", label="o", origin_evidence=" ")


class InputHidingTests(unittest.TestCase):
    """Keys from another trace and frame offsets label frames with keys they were not rendered with."""

    def test_keys_from_trace_and_frame_offset_need_a_declared_wrong_input(self):
        host = capture(times=[0, 24_000, 48_000, 72_000])
        with self.assertRaisesRegex(LabError, "--wrong-input"):
            from_capture(host, bus="mapped", kind="port-host", label="h", origin_evidence=EVIDENCE,
                         keys_from_trace=keys([0, 23_000, 47_000, 71_000]))
        with self.assertRaisesRegex(LabError, "--wrong-input"):
            from_capture(host, bus="mapped", kind="port-host", label="h", origin_evidence=EVIDENCE, frame_offset=3)
        # Honestly imported, the host run rendered at 0/24/48 ms meets the oracle's 0/23/47 ms as an input mismatch.
        oracle = from_capture(capture(times=[0, 23_000, 47_000, 71_000], input_sha="2" * 64), bus="mapped",
                              kind="oracle", label="o", origin="effect call 0", origin_evidence=EVIDENCE)
        port = from_capture(host, bus="mapped", kind="port-host", label="h", origin="effect call 0",
                            origin_evidence=EVIDENCE)
        r = compare(oracle, port, pairing="frame")
        self.assertEqual(r["verdict"], "INPUT-MISMATCH")
        self.assertEqual(r["input_mismatches"][0], dict(frame=1, input="millis", left=23, right=24))

    def test_keys_and_offset_are_recorded_and_used(self):
        normal = from_capture(capture(), bus="mapped", kind="oracle", label="o", origin_evidence=EVIDENCE)
        self.assertEqual((normal["source"]["keys_from"], normal["source"]["frame_offset"]), ("capture", 0))
        self.assertEqual([f["rendered_ms"] for f in normal["frames"]], [f["millis"] for f in normal["frames"]])
        late = capture(times=[7_000, 30_000, 54_000, 78_000], input_sha="3" * 64)
        wrong = from_capture(late, bus="mapped", kind="oracle", label="w", origin_evidence=EVIDENCE,
                             keys_from_trace=keys([0, 23_000, 47_000, 71_000]),
                             wrong_input=dict(input="clock", change="+7 ms", replaces="left"))
        self.assertTrue(wrong["source"]["keys_from"].startswith("trace sha256:"))
        self.assertEqual([(f["millis"], f["now"], f["rendered_ms"]) for f in wrong["frames"]],
                         [(0, 0, 7), (23, 23, 30), (47, 47, 54), (71, 71, 78)])
        self.assertEqual(wrong["source"]["capture_sha256"] != normal["source"]["capture_sha256"], True)
        self.assertEqual(normal["source"]["request_id"], "0" * 32)

    def test_a_relabelled_side_must_declare_its_wrong_input(self):
        doc = from_capture(capture(), bus="mapped", kind="oracle", label="o", origin_evidence=EVIDENCE)
        for field, value in (("frame_offset", 3), ("keys_from", "trace sha256:00")):
            bad = copy.deepcopy(doc)
            bad["source"][field] = value
            with self.assertRaisesRegex(LabError, "wrong_input"):
                validate(bad)

    def test_a_rerendered_side_is_not_a_comparison_side(self):
        with self.assertRaisesRegex(LabError, "re-rendered"):
            compare(side(), rerendered(side("port-host")))
        with self.assertRaisesRegex(LabError, "re-rendered"):
            compare(rerendered(side(), replaces="left"), side("port-host"))

    def test_cli_refuses_keys_and_offset_without_wrong_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / "capture.json").write_text(json.dumps(capture()))
            (tmp / "keys.json").write_text(json.dumps(keys([0, 23_000, 47_000, 71_000])))
            base = ["strict-import", "capture", str(tmp / "capture.json"), "--bus", "mapped", "--side-kind",
                    "port-host", "--label", "h", "--origin", "effect call 0", "--origin-evidence", EVIDENCE]
            for extra in (["--keys-from-trace", str(tmp / "keys.json")], ["--frame-offset", "3"]):
                err = io.StringIO()
                with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                    code = main(base + extra + ["--out", str(tmp / "side.json")])
                self.assertEqual(code, 2)
                self.assertIn("--wrong-input", err.getvalue())
                self.assertFalse((tmp / "side.json").exists())
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(base + ["--out", str(tmp / "side.json")]), 0)
            self.assertEqual(json.loads((tmp / "side.json").read_text())["source"]["frame_offset"], 0)


def msq(kind, seq, payload):
    body = bytes([kind, seq]) + struct.pack("<H", len(payload)) + payload
    return b"MSQ1" + body + struct.pack("<H", _crc16(body))


def stream(frames, *, drop_bytes=(), drop_starts=(), extra_starts=(), tail=0, missed=(), corrupt_msq=False,
           first_n=1, period_us=24000, first_us=1_000_000, gaps_after=None, quantize=False, bad_crc=()):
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
            crc = zlib.crc32(data) ^ (1 if i in bad_crc else 0)  # bad_crc: bytes that fail their FCHK CRC-32
            out += msq(5, 1, struct.pack("<BBHIII", 0, 0, len(data), t, n, crc))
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


def tap(data, **kw):
    return from_tap_stream(data, leds=120, label="s", **dict(dict(origin_evidence=EVIDENCE), **kw))


def boot_side(**kw):
    """One black boot frame, 900 ms of silence, then five effect frames, imported with first_effect_frame 1."""
    return tap(stream([bytes(360)] + lamp_frames(5), gaps_after=(0, 900_000)), first_effect_frame=1,
               origin="effect call 0", **kw)


class TapStreamTests(unittest.TestCase):
    def test_numbers_from_reset_with_precise_start_times(self):
        doc = tap(stream(lamp_frames()))
        self.assertTrue(doc["frame_counter"]["complete"])
        self.assertEqual([f["frame"] for f in doc["frames"]], [0, 1, 2, 3, 4, 5])
        self.assertEqual(doc["frames"][1]["start_us"] - doc["frames"][0]["start_us"], 24000)
        self.assertFalse(doc["time"]["exact"])

    def test_lost_bytes_keep_numbers_but_block_completeness(self):
        doc = tap(stream(lamp_frames(), drop_bytes={2}))
        self.assertEqual([f["frame"] for f in doc["frames"]], [0, 1, 3, 4, 5])
        self.assertEqual(doc["frames"][2]["rgb"], lamp_frames()[3].hex())
        self.assertFalse(doc["frame_counter"]["complete"])
        self.assertFalse(doc["source"]["completeness_checks"]["no_start_without_bytes"])

    def test_spurious_start_before_frame_0_is_not_complete(self):
        doc = tap(stream(lamp_frames(), extra_starts=[800_000]))
        self.assertFalse(doc["frame_counter"]["complete"])
        self.assertFalse(doc["source"]["completeness_checks"]["start0_has_bytes"])

    def test_deleted_head_is_not_complete(self):
        doc = tap(stream(lamp_frames(), first_n=4))
        self.assertFalse(doc["frame_counter"]["complete"])
        self.assertFalse(doc["source"]["completeness_checks"]["origin_is_first_count"])

    def test_frame_the_decoder_never_saw_breaks_the_fchk_offset(self):
        doc = tap(stream(lamp_frames(), missed={3}))
        self.assertFalse(doc["source"]["completeness_checks"]["fchk_offset_constant"])
        self.assertFalse(doc["frame_counter"]["complete"])

    def test_frame_failing_its_crc_is_rejected_not_kept(self):
        doc = tap(stream(lamp_frames(), bad_crc={2}))
        self.assertEqual([f["frame"] for f in doc["frames"]], [0, 1, 3, 4, 5])
        self.assertNotIn(lamp_frames()[2].hex(), [f["rgb"] for f in doc["frames"]])
        self.assertEqual(doc["source"]["rejected_frames"], 1)
        self.assertFalse(doc["source"]["completeness_checks"]["no_rejected_frame"])
        self.assertFalse(doc["frame_counter"]["complete"])

    def test_tap_import_needs_origin_evidence_and_records_the_quiet(self):
        with self.assertRaisesRegex(LabError, "evidence"):
            from_tap_stream(stream(lamp_frames()), leds=120, label="s")
        self.assertEqual(tap(stream(lamp_frames()))["source"]["quiet_before_ms"], 500.0)
        doc = tap(stream(lamp_frames()), quiet_before_ms=999.0)
        self.assertEqual(doc["source"]["quiet_before_ms"], 999.0)
        self.assertTrue(doc["source"]["completeness_checks"]["origin_quiet"])
        with self.assertRaisesRegex(LabError, "quiet"):
            tap(stream(lamp_frames()), quiet_before_ms=MIN_GAP_MS - 1)

    def test_msq1_crc_failure_blocks_completeness(self):
        doc = tap(stream(lamp_frames(), corrupt_msq=True))
        self.assertEqual(doc["source"]["msq1_crc_failures"], 1)
        self.assertFalse(doc["frame_counter"]["complete"])

    def test_lost_frame_starts_make_the_counter_incomplete(self):
        doc = tap(stream(lamp_frames(), drop_starts={3, 4}))
        self.assertFalse(doc["frame_counter"]["complete"])
        self.assertEqual(doc["source"]["verified_frames_without_start"], 2)

    def test_tail_is_numbered_on_fchk_and_gaps_count(self):
        doc = tap(stream(lamp_frames(8), tail=3))
        self.assertEqual([f["frame"] for f in doc["frames"]], list(range(8)))
        self.assertTrue(doc["frame_counter"]["complete"])
        doc = tap(stream(lamp_frames(8), tail=3, drop_bytes={6}))
        self.assertEqual([f["frame"] for f in doc["frames"]], [0, 1, 2, 3, 4, 5, 7])
        self.assertEqual(doc["source"]["tail_fchk_gaps"], 1)
        self.assertFalse(doc["source"]["completeness_checks"]["no_fchk_gap"])
        self.assertTrue(doc["source"]["completeness_checks"]["no_start_without_bytes"])  # tail frames have no start
        self.assertFalse(doc["frame_counter"]["complete"])

    def test_origin_needs_quiet_before_the_first_frame(self):
        doc = tap(stream(lamp_frames(), first_us=2000))
        self.assertFalse(doc["frame_counter"]["complete"])

    def test_first_effect_frame_is_verified_against_the_recording(self):
        frames = [bytes(360)] + lamp_frames(5)
        data = stream(frames, gaps_after=(0, 900_000))
        with self.assertRaisesRegex(LabError, "evidence"):
            from_tap_stream(data, leds=120, label="s", first_effect_frame=1)
        doc = from_tap_stream(data, leds=120, label="s", first_effect_frame=1, origin="effect call 0",
                              origin_evidence="one boot frame before the boot preset")
        self.assertEqual([(f["frame"], f["wire_frame"]) for f in doc["frames"]][:2], [(-1, 0), (0, 1)])
        with self.assertRaisesRegex(LabError, "not all verified and black"):
            from_tap_stream(stream(lamp_frames(), gaps_after=(0, 900_000)), leds=120, label="s",
                            first_effect_frame=1, origin_evidence="claimed")
        with self.assertRaisesRegex(LabError, "boot gap"):
            from_tap_stream(stream(frames), leds=120, label="s", first_effect_frame=1, origin_evidence="claimed")

    def test_boot_gap_has_a_floor(self):
        data = stream([bytes(360)] * 2 + lamp_frames(4))  # 24 ms between all frames
        for n, gap in ((2, 0), (1, 0), (1, MIN_GAP_MS - 1)):
            with self.assertRaisesRegex(LabError, "boot gap"):
                tap(data, first_effect_frame=n, boot_gap_ms=gap)
        self.assertEqual(boot_side(boot_gap_ms=800.0)["source"]["boot_frames"]["boot_gap_ms"], 800.0)


class BootClaimTests(unittest.TestCase):
    """The comparator checks a side's boot-frame claim itself before it trusts the frame counter."""

    def pair(self, mutate):
        right = boot_side()
        mutate(right)
        return compare(another_run(boot_side()), right, pairing="frame")

    def test_unaltered_claim_pairs(self):
        r = self.pair(lambda d: None)  # two wire recordings: the counters pair, no side records an input
        self.assertEqual((r["verdict"], r["pairing_problems"]), ("EQUAL-INPUTS-UNRECORDED", []))

    def test_altered_claims_invalidate_the_counter(self):
        def gap(d):
            d["source"]["boot_frames"]["gap_ms"] = 21.9

        def floor(d):
            d["source"]["boot_frames"]["boot_gap_ms"] = 0.0

        def missing(d):
            d["source"]["boot_frames"] = None

        def lit(d):
            d["frames"][0]["rgb"] = "01" + d["frames"][0]["rgb"][2:]

        def starts(d):
            d["frames"][1]["start_us"] = d["frames"][0]["start_us"] + 24_000

        def numbering(d):
            for f in d["frames"]:
                f["frame"] = f["wire_frame"]

        def count_dropped(d):  # rows still numbered after one boot frame, the source no longer says so
            d["source"]["first_effect_frame"] = 0

        for mutate in (gap, floor, missing, lit, starts, numbering, count_dropped):
            r = self.pair(mutate)
            self.assertEqual(r["verdict"], "INCOMPLETE", mutate.__name__)
            self.assertTrue(any("boot frame" in x for x in r["pairing_problems"]), (mutate.__name__, r))


def blob(frames, *, lost_at=None, bad_crc=(), quiet_ms=1000.0, gap_after=None, gaps=None, start_count=99):
    """A synthetic S3 tap capture: HDR (sample count and lost-buffer count at start), FRAME and SYNC records."""
    def rec(kind, ch, payload=b"", n=0, a=0, b=0, c=0):
        head = struct.pack("<BBHIQQIIII", kind, ch, len(payload), n, a, b, c, 0, 0, 0)
        return head + payload + bytes((-len(payload)) % 4)
    start = 10_000_000
    # capText records wsfCount at capture start; endFrame pre-increments it for each FRAME.
    header = b"fw=4 tot0=%d gaps0=7" % start
    if start_count is not None:
        header += b" wsf0=%d" % start_count
    out = bytearray(rec(0, 0, header))
    a = start + int(quiet_ms * 8000)
    lost = 7
    frame_points = []
    for i, data in enumerate(frames):
        frame_points.append(a)
        gaps = gaps if gaps is not None else ({gap_after: 900} if gap_after is not None else {})
        a += 24000 * 8 + gaps.get(i, 0) * 8000  # gaps: extra milliseconds after frame i
    sync_points = list(range(start, a + 32000, 32000))
    events = [("s", p) for p in sync_points] + [("f", p, i) for i, p in enumerate(frame_points)]
    events.sort(key=lambda e: e[1])
    for e in events:
        if e[0] == "s":
            if lost_at is not None and e[1] >= lost_at[0] and e[1] < lost_at[1]:
                lost = 8
            out += rec(2, 0, n=(e[1] - start) // 32000 + 1, a=e[1], b=e[1] // 8, c=lost)
        else:
            i = e[2]
            data = frames[i]
            crc = zlib.crc32(data) ^ (1 if i in bad_crc else 0)
            out += rec(1, 0, data, n=100 + i, a=e[1], b=e[1] + (len(data) * 8 - 1) * 10, c=crc)
    return bytes(out), frame_points


def s3(data, **kw):
    return from_s3tap_blob(data, leds=480, label="b", **dict(dict(origin_evidence=EVIDENCE), **kw))


def drop_blob_records(data, drop):
    kept, pos = [], 0
    while pos < len(data):
        kind, ch, length, n = struct.unpack_from("<BBHI", data, pos)
        end = pos + 40 + ((length + 3) & ~3)
        if not drop(kind, n):
            kept.append(data[pos:end])
        pos = end
    return b"".join(kept)


class S3TapTests(unittest.TestCase):
    def test_loss_during_final_frame_is_not_zero(self):
        _, points = blob(self.frames())
        lost = points[-1] + 2 * 32000
        data, _ = blob(self.frames(), lost_at=(lost, lost + 1))
        doc = s3(data)
        self.assertEqual(doc['source']['buffers_lost_in_span'], 1)
        self.assertFalse(doc['frame_counter']['complete'])

    def test_sync_must_cover_final_frame_payload(self):
        data, points = blob(self.frames())
        last_start_sync = (points[-1] - 10_000_000) // 32000 + 1
        data = drop_blob_records(data, lambda kind, n: kind == 2 and n > last_start_sync)
        doc = s3(data)
        self.assertIsNone(doc['source']['buffers_lost_in_span'])
        self.assertFalse(doc['frame_counter']['complete'])

    def test_loss_counts_need_sync_coverage_of_the_span(self):
        data, _ = blob(self.frames())
        # A single SYNC at capture start cannot establish loss over later frames.
        seen = []
        def drop(kind, n):
            if kind != 2:
                return False
            seen.append(n)
            return len(seen) > 1
        doc = s3(drop_blob_records(data, drop))
        self.assertIsNone(doc['source']['buffers_lost_in_span'])
        self.assertFalse(doc['source']['origin_proven'])
        self.assertFalse(doc['frame_counter']['complete'])
        self.assertEqual(compare(doc, another_run(doc), pairing='frame')['verdict'], 'INCOMPLETE')

    def test_deleted_head_or_unrecorded_start_counter_is_incomplete(self):
        data, _ = blob(self.frames())
        deleted = drop_blob_records(data, lambda kind, n: kind == 1 and n == 100)
        missing, _ = blob(self.frames(), start_count=None)
        for data in (deleted, missing):
            doc = s3(data)
            self.assertFalse(doc['source']['origin_proven'])
            self.assertFalse(doc['frame_counter']['complete'])
            self.assertEqual(compare(doc, another_run(doc), pairing='frame')['verdict'], 'INCOMPLETE')
        self.assertEqual(s3(deleted)['frames'][0]['frame'], 1)

    def frames(self):
        return [bytes([i + 1, 1, 2] * 480) for i in range(6)]

    def test_s3tap_import_needs_origin_evidence_and_records_the_quiet(self):
        data, _ = blob(self.frames())
        with self.assertRaisesRegex(LabError, "evidence"):
            from_s3tap_blob(data, leds=480, label="b")
        self.assertEqual(s3(data, quiet_before_ms=800.0)["source"]["quiet_before_ms"], 800.0)
        with self.assertRaisesRegex(LabError, "quiet"):
            s3(data, quiet_before_ms=0.0)


    def test_complete_capture(self):
        data, _ = blob(self.frames())
        doc = s3(data)
        self.assertTrue(doc["frame_counter"]["complete"])
        self.assertEqual([f["frame"] for f in doc["frames"]], list(range(6)))

    def test_lost_buffer_in_span_and_rejected_frame(self):
        data, points = blob(self.frames())
        data, _ = blob(self.frames(), lost_at=(points[3], points[3] + 1))
        self.assertFalse(s3(data)["frame_counter"]["complete"])
        data, _ = blob(self.frames(), bad_crc={2})
        doc = s3(data)
        self.assertEqual([f["frame"] for f in doc["frames"]], [0, 1, 3, 4, 5])
        self.assertFalse(doc["frame_counter"]["complete"])

    def test_lost_buffer_in_the_quiet_time(self):
        data, points = blob(self.frames())
        data, _ = blob(self.frames(), lost_at=(points[0] - 100 * 8000, points[0] - 100 * 8000 + 1))
        doc = s3(data)
        self.assertFalse(doc["source"]["origin_proven"])
        self.assertFalse(doc["frame_counter"]["complete"])

    def reset_frames(self):
        """Two lit frames, a 924 ms reset gap, one black boot frame, a 924 ms boot gap, four effect frames."""
        frames = self.frames()
        return frames[:2] + [bytes(1440)] + frames[2:], {1: 900, 2: 900}

    def test_reset_inside_the_capture_needs_shown_boot_frames(self):
        frames, gaps = self.reset_frames()
        data, points = blob(frames, gaps=gaps)
        with self.assertRaisesRegex(LabError, "evidence"):
            from_s3tap_blob(data, leds=480, label="b", after_gap_ms=500, first_effect_frame=1)
        with self.assertRaisesRegex(LabError, "floor"):
            s3(data, after_gap_ms=300, first_effect_frame=1)
        with self.assertRaisesRegex(LabError, "a gap alone"):
            s3(data, after_gap_ms=500)
        doc = s3(data, after_gap_ms=500, first_effect_frame=1, origin="effect call 0")
        self.assertTrue(doc["frame_counter"]["complete"])
        self.assertEqual([(f["frame"], f["wire_frame"]) for f in doc["frames"]][:3], [(-1, 0), (0, 1), (1, 2)])
        self.assertEqual(doc["source"]["frames_before_origin"], 2)
        self.assertEqual((doc["source"]["first_effect_frame"], doc["source"]["boot_frames"]["frames"]), (1, 1))
        self.assertGreaterEqual(doc["source"]["boot_frames"]["gap_ms"], 900)
        r = compare(doc, another_run(doc), pairing="frame")
        self.assertEqual((r["verdict"], r["pairing_problems"]), ("EQUAL-INPUTS-UNRECORDED", []))
        data, _ = blob(frames, gaps=gaps, lost_at=(points[2] - 400 * 8000, points[2] - 400 * 8000 + 1))
        self.assertFalse(s3(data, after_gap_ms=500, first_effect_frame=1)["source"]["origin_proven"])

    def test_reset_claims_the_recording_does_not_show_are_refused(self):
        lit, _ = blob(self.frames(), gaps={1: 900, 2: 900})  # the frame after the reset gap is lit
        with self.assertRaisesRegex(LabError, "not all verified and black"):
            s3(lit, after_gap_ms=500, first_effect_frame=1)
        frames, _ = self.reset_frames()
        short, _ = blob(frames, gaps={1: 900})  # no silence after the boot frame
        with self.assertRaisesRegex(LabError, "boot gap"):
            s3(short, after_gap_ms=500, first_effect_frame=1)
        stall, _ = blob(frames, gaps={1: 400, 2: 900})  # the first long interval is under the floor
        with self.assertRaisesRegex(LabError, "black"):
            s3(stall, after_gap_ms=500, first_effect_frame=1)
        broken, _ = blob(frames, gaps={1: 900, 2: 900}, bad_crc={2})  # the black boot frame fails its CRC
        with self.assertRaisesRegex(LabError, "not all verified and black"):
            s3(broken, after_gap_ms=500, first_effect_frame=1)
        data, _ = blob(frames, gaps={1: 900, 2: 900})
        with self.assertRaisesRegex(LabError, "boot gap"):
            s3(data, after_gap_ms=500, first_effect_frame=1, boot_gap_ms=0)


class RunWholeTests(unittest.TestCase):
    def test_wire_metadata_must_cover_every_binary_byte_once(self):
        records = [dict(ch=0, offset=3 * i, bytes=3) for i in range(3)]
        variants = [records[:i] + records[i + 1:] for i in range(3)]
        variants += [[records[0], records[0], records[2]],
                     [records[0], dict(ch=0, offset=2, bytes=3), records[2]],
                     [*records, dict(ch=0, offset=9, bytes=3)]]
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / 'wire-ch0.bin').write_bytes(bytes(range(9)))
            for rows in variants:
                (tmp / 'wire-frames.jsonl').write_text('\n'.join(json.dumps(r) for r in rows))
                with self.subTest(rows=rows), self.assertRaisesRegex(LabError, 'binary coverage'):
                    from_run_whole(tmp, channel=0, label='wire', leds=1, origin_evidence=EVIDENCE)

    def test_run_whole_needs_origin_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            data = bytes([1, 2, 3] * 4) + bytes([4, 5, 6] * 4)
            (tmp / "wire-ch0.bin").write_bytes(data)
            (tmp / "wire-frames.jsonl").write_text("\n".join(json.dumps(dict(ch=0, offset=12 * i, bytes=12))
                                                             for i in range(2)))
            with self.assertRaisesRegex(LabError, "evidence"):
                from_run_whole(tmp, channel=0, label="e", leds=4)
            doc = from_run_whole(tmp, channel=0, label="e", leds=4, origin_evidence=EVIDENCE)
            self.assertEqual(doc["frame_counter"]["evidence"], EVIDENCE)


class TelemetryTests(unittest.TestCase):
    def test_tail_and_isolated_rows_need_their_own_timing_evidence(self):
        records, _ = self.records()
        for r in records[2:]:
            r['show_us'] += 1_000_000
        with self.assertRaisesRegex(LabError, 'timing evidence'):
            telemetry.join(self.recording(tail=4), records)
        records, _ = self.records(skip={4})
        records[-1]['show_us'] += 1_000_000
        with self.assertRaisesRegex(LabError, 'timing evidence'):
            telemetry.join(self.recording(), records)

    def test_join_tolerance_must_be_finite_and_nonnegative(self):
        for tolerance in (float('nan'), float('inf'), -1, True):
            with self.subTest(tolerance=tolerance), self.assertRaisesRegex(LabError, 'tolerance'):
                telemetry.join(self.recording(), self.records(stall_at=2)[0], tolerance_us=tolerance)

    def recording(self, **kw):
        return tap(stream([bytes([i, 1, 2] * 120) for i in range(6)], **kw))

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
        side = tap(stream(frames, period_us=23000, quantize=True))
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
        r = compare(doc, another_run(doc), pairing="frame")
        self.assertEqual(r["verdict"], "INCOMPLETE")
        self.assertTrue(any("without a telemetry record" in x for x in r["incomplete_reasons"]))

    def test_join_records_its_unmeasured_tolerance(self):
        doc = telemetry.join(self.recording(), self.records()[0])
        self.assertEqual(doc["source"]["telemetry"]["tolerance_us"], telemetry.JOIN_TOLERANCE_US)
        self.assertIn("not measured", doc["source"]["telemetry"]["tolerance"])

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
