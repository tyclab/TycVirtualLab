import copy
import struct
import unittest
import zlib

from vfl.model import LabError
from vfl.strict import compare, controls, lines, validate
from vfl.strict_import import _crc16, _fade_video, from_tap_stream, outstage
from vfl import telemetry


def side(kind="oracle", frames=None, *, time_source="injected", exact=True, origin="effect call 0", inputs=(),
         order="GRB", leds=2):
    if frames is None:
        frames = [dict(frame=i, millis=24 * i, now=24 * i, rgb=bytes([i % 7, 0, 3, 0, i % 5, 1]).hex())
                  for i in range(8)]
    return dict(schema="vfl.strict-frames.v1", leds=leds, order=order, inputs=list(inputs),
                source=dict(kind=kind, label=kind), time=dict(source=time_source, exact=exact),
                frame_counter=dict(origin=origin, complete=True), frames=frames)


def chip(frames=None):
    doc = side("chip", frames, time_source="recorder", exact=False)
    for f in doc["frames"]:
        f.pop("millis", None)
        f.pop("now", None)
    return doc


class ValidateTests(unittest.TestCase):
    def test_rejects_recorder_time_claimed_exact(self):
        doc = side(time_source="recorder", exact=True)
        with self.assertRaisesRegex(LabError, "recorder clock"):
            validate(doc)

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
        doc = side(inputs=["audio"])
        with self.assertRaisesRegex(LabError, "declared input audio"):
            validate(doc)


class CompareTests(unittest.TestCase):
    def test_exact_needs_two_implementations_worth_of_content(self):
        r = compare(side(), side("port-host"))
        self.assertEqual((r["verdict"], r["pairs"], r["differing_bytes"]), ("EXACT", 8, 0))

    def test_every_difference_is_listed(self):
        right = side("port-host")
        data = bytearray.fromhex(right["frames"][3]["rgb"])
        data[1] ^= 4
        data[5] ^= 1
        right["frames"][3]["rgb"] = data.hex()
        data = bytearray.fromhex(right["frames"][6]["rgb"])
        data[3] ^= 9
        right["frames"][6]["rgb"] = data.hex()
        r = compare(side(), right)
        self.assertEqual(r["verdict"], "DIFFERENT")
        self.assertEqual([(d["frame"], d["led"], d["channel"]) for d in r["differences"]],
                         [(3, 0, "R"), (3, 1, "B"), (6, 1, "G")])
        self.assertTrue(any("diff frame 6 led 1 G" in x for x in lines(r)))

    def test_inputs_before_bytes(self):
        left = side(inputs=["audio"], frames=[dict(f, audio=[0]) for f in side()["frames"]])
        right = copy.deepcopy(left)
        right["source"]["kind"] = "port-host"
        right["frames"][4]["audio"] = [7]
        r = compare(left, right)
        self.assertEqual(r["verdict"], "INPUT-MISMATCH")
        self.assertEqual(r["input_mismatches"][0]["frame"], 4)

    def test_time_pairing_refuses_recorder_clock(self):
        r = compare(side(), chip())
        self.assertEqual(r["verdict"], "INCOMPLETE")
        self.assertTrue(any("no exact renderer time" in x for x in r["incomplete_reasons"]))

    def test_frame_pairing_needs_one_origin(self):
        right = chip()
        right["frame_counter"]["origin"] = "harness-start"
        r = compare(side(), right, pairing="frame")
        self.assertEqual(r["verdict"], "INCOMPLETE")
        self.assertTrue(any("no common declared origin" in x for x in r["incomplete_reasons"]))
        self.assertEqual(compare(side(), chip(), pairing="frame")["verdict"], "EXACT")

    def test_no_offset_search(self):
        left = side()
        right = chip()
        for f in right["frames"]:
            f["frame"] += 1  # the same images one frame later: no shift may rescue this
        r = compare(left, right, pairing="frame")
        self.assertEqual(r["verdict"], "DIFFERENT")
        self.assertEqual(r["unpaired"], {"left": 1, "right": 1})

    def test_missing_frame_inside_window_is_incomplete(self):
        right = chip()
        del right["frames"][3]
        r = compare(side(), right, pairing="frame")
        self.assertEqual((r["verdict"], r["unpaired"]["left"]), ("INCOMPLETE", 1))
        self.assertEqual(compare(side(), right, pairing="frame", window=(4, 7))["verdict"], "EXACT")

    def test_static_content_is_uninformative(self):
        frames = [dict(frame=i, millis=i, now=i, rgb="010000010000") for i in range(5)]
        self.assertEqual(compare(side(frames=frames), side("port-host", copy.deepcopy(frames)))["verdict"],
                         "UNINFORMATIVE")

    def test_one_sided_input_needs_proof_of_no_read(self):
        left = side(inputs=["audio"], frames=[dict(f, audio=[1]) for f in side()["frames"]])
        right = chip()
        r = compare(left, right, pairing="frame")
        self.assertEqual(r["verdict"], "INCOMPLETE")
        for f in left["frames"]:
            f["reads"] = {"audio": 0}
        self.assertEqual(compare(left, right, pairing="frame")["verdict"], "EXACT")


class ControlTests(unittest.TestCase):
    def test_both_controls_fail_on_an_exact_pair(self):
        c = controls(side(), chip(), pairing="frame")
        self.assertEqual(c["baseline"]["verdict"], "EXACT")
        self.assertTrue(c["planted_fault"]["failed_as_required"])
        self.assertEqual(c["planted_fault"]["result"]["differing_bytes"], 1)
        self.assertTrue(c["wrong_input"]["failed_as_required"])
        self.assertTrue(c["ok"])

    def test_wrong_input_control_catches_input_blind_content(self):
        frames = [dict(frame=i, millis=i, now=i, rgb="030000010000") for i in range(6)]
        frames[0]["rgb"] = "050000010000"  # outside the window: the content inside cannot see a one-frame shift
        right = chip(copy.deepcopy(frames))
        c = controls(side(frames=frames), right, pairing="frame", window=(2, 5))
        self.assertFalse(c["wrong_input"]["failed_as_required"])
        self.assertFalse(c["ok"])

    def test_wrong_audio_is_an_input_mismatch(self):
        left = side(inputs=["audio"], frames=[dict(f, audio=[2]) for f in side()["frames"]])
        right = copy.deepcopy(left)
        right["source"]["kind"] = "port-host"
        c = controls(left, right)
        self.assertEqual(c["wrong_input"]["result"]["verdict"], "INPUT-MISMATCH")
        self.assertTrue(c["ok"])


class OutputStageTests(unittest.TestCase):
    def test_wled16_video_fade_matches_hand_computation(self):
        # colors.cpp:73-100: (c*45+127)>>8, bit 0 for channels above (max>>2)+1 = 26
        self.assertEqual(_fade_video(bytes((100, 50, 10)), 45), bytes((19, 9, 2)))
        self.assertEqual(_fade_video(bytes((0, 0, 0)), 45), bytes(3))
        self.assertEqual(_fade_video(bytes((1, 0, 0)), 45), bytes((0, 0, 0)))
        self.assertEqual(_fade_video(bytes((7, 9, 4)), 255), bytes((7, 9, 4)))

    def test_wled014_dimming(self):
        self.assertEqual(outstage(bytes((100, 50, 10, 255, 1, 0)), "wled014:45"), bytes((17, 8, 1, 45, 0, 0)))


def msq(kind, seq, payload):
    body = bytes([kind, seq]) + struct.pack("<H", len(payload)) + payload
    return b"MSQ1" + body + struct.pack("<H", _crc16(body))


def stream(frames, *, drop_bytes=(), drop_starts=(), period_us=24000, first_us=1_000_000):
    """A synthetic tap v3 stream: SYNC maps the sample clock 1:1 onto the event clock + 1000 us."""
    out = bytearray(msq(2, 0, struct.pack("<BBHIQI", 0, 0, 0, 0, 1000, 1)))
    starts = []
    for i, data in enumerate(frames):
        start = first_us + i * period_us
        end = start + 3600 + 1000  # buffer end after the 3.6 ms transmission
        t = end - 1000
        starts.append(start * 1000)
        if i not in drop_bytes:
            out += b"WSF2" + struct.pack("<BBHI", 0, 0, len(data), t) + data
            out += msq(5, 1, struct.pack("<BBHIII", 0, 0, len(data), t, i + 1, zlib.crc32(data)))
        out += msq(2, 2, struct.pack("<BBHIQI", 0, 0, 0, t + 400, t + 1400, i + 2))
    kept = [s for i, s in enumerate(starts) if i not in drop_starts]
    base = kept[0] // 1000
    words = b"".join(struct.pack("<I", ((s - base * 1000) * 16 // 1000) & 0x3FFFFFFF) for s in kept)
    out += msq(1, 3, struct.pack("<IBB", base, 0, len(kept)) + words)
    return bytes(out)


class TapStreamTests(unittest.TestCase):
    def frames(self, n=6):
        return [bytes([i, 2 * i % 256, 3] * 120) for i in range(n)]

    def test_numbers_frames_from_reset_and_keeps_numbers_after_lost_bytes(self):
        doc = from_tap_stream(stream(self.frames(), drop_bytes={2}), leds=120, label="synthetic")
        self.assertTrue(doc["frame_counter"]["complete"])
        self.assertEqual([f["frame"] for f in doc["frames"]], [0, 1, 3, 4, 5])
        self.assertEqual(doc["frames"][2]["rgb"], self.frames()[3].hex())
        self.assertEqual(doc["source"]["starts_without_verified_frame"], 1)
        self.assertFalse(doc["time"]["exact"])

    def test_origin_needs_quiet_before_the_first_frame(self):
        doc = from_tap_stream(stream(self.frames(), first_us=2000), leds=120, label="synthetic")
        self.assertFalse(doc["frame_counter"]["complete"])

    def test_lost_frame_starts_make_the_counter_incomplete(self):
        doc = from_tap_stream(stream(self.frames(), drop_starts={3, 4}), leds=120, label="synthetic")
        self.assertFalse(doc["frame_counter"]["complete"])
        self.assertEqual(doc["source"]["verified_frames_without_start"], 2)


class TelemetryTests(unittest.TestCase):
    def recording(self):
        frames = [bytes([i, 1, 2] * 120) for i in range(6)]
        return from_tap_stream(stream(frames), leds=120, label="synthetic")

    def records(self, shift=0, stall_at=None):
        out = bytearray()
        t = 5_000_000
        for k in range(6):
            out += telemetry.encode(dict(show_index=k + shift, service_index=k, now_up=900 + 24 * k,
                                         strip_now=900 + 24 * k, millis_end=900 + 24 * k + (1 if k == 4 else 0),
                                         show_us=t, rng=[k, 7], audio=dict(volume_smth=1.5, volume_raw=-3,
                                                                           geq=list(range(16)))))
            t += 24_000 + (500_000 if stall_at == k else 0)
        return telemetry.parse(bytes(out) + b"LFT1junk")

    def test_parse_roundtrip_and_join(self):
        records, bad = self.records()
        self.assertEqual((len(records), bad), (6, 0))
        self.assertEqual(records[2]["rng"], [2, 7])
        side = telemetry.join(self.recording(), records)
        self.assertTrue(side["time"]["exact"])
        self.assertEqual(side["frames"][3]["millis"], 972)
        self.assertNotIn("millis", side["frames"][4])  # the clock moved during that render
        self.assertEqual(side["inputs"], ["rng", "audio"])

    def test_join_refuses_disagreeing_intervals(self):
        records, _ = self.records(stall_at=2)
        with self.assertRaisesRegex(LabError, "disagree on 1 frame intervals"):
            telemetry.join(self.recording(), records)

    def test_engine_records(self):
        cube = struct.pack("<IIBB7HIIIB", 9, 1234, 1, 1, *range(7), 5, 6, 0xdeadbeef, 255)
        exoy = struct.pack("<IBIBHBBB2II", 9, 1, 1240, 1, 1400, 1, 2, 2, 11, 12, 0)
        records, bad = telemetry.parse(telemetry.frame(2, cube) + telemetry.frame(3, exoy))
        self.assertEqual(bad, 0)
        self.assertEqual((records[0]["frame_ms"], records[0]["bands"][6], records[0]["hwrng_after"]), (1234, 6, 6))
        self.assertEqual((records[1]["lamp"], records[1]["mic_peak"], records[1]["rng"]), (1, 1400, [11, 12]))

    def test_corrupt_record_is_counted_not_used(self):
        data = bytearray(telemetry.encode(dict(show_index=0, service_index=0, now_up=1, strip_now=1, millis_end=1,
                                               show_us=1)))
        data[12] ^= 0xFF
        self.assertEqual(telemetry.parse(bytes(data)), ([], 1))


if __name__ == "__main__":
    unittest.main()
