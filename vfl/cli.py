"""TycVirtualLab command-line interface. Experiment writes require explicit paths."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .model import (LabError, execution_scope, load_json, number, private_path, validate_capture,
                    validate_profile, validate_trace, write_json)


def parser():
    p = argparse.ArgumentParser(prog="tycvl", description="TycVirtualLab — virtual firmware capture, comparison and offline visualization")
    p.add_argument("--version", action="version", version=f"TycVirtualLab {__version__}")
    sub = p.add_subparsers(dest="command", required=True)
    from .device_cli import add_parser
    add_parser(sub)
    from .board import add_parser as add_board_parser
    add_board_parser(sub)
    sub.add_parser("profiles", help="list bundled synthetic device demonstrations")
    calibration = sub.add_parser("calibration", help="fit and validate a measured tone-response model")
    cal = calibration.add_subparsers(dest="calibration_action", required=True)
    fit = cal.add_parser("fit", help="fit JSON containing observations, baseline and input_peak")
    fit.add_argument("observations")
    fit.add_argument("--out", required=True)
    evaluate = cal.add_parser("evaluate", help="evaluate against independent tone observations")
    evaluate.add_argument("profile")
    evaluate.add_argument("observations", help="JSON array of held-out observations")
    evaluate.add_argument("--out")
    d = sub.add_parser("doctor", help="check a local profile and its declared assets")
    d.add_argument("profile")
    g = sub.add_parser("generate", help="generate a deterministic seven-band input trace")
    g.add_argument("--kind", choices=["silence", "steps", "ramp", "impulses", "music-noise"], default="music-noise")
    g.add_argument("--frames", type=int, default=300)
    g.add_argument("--frame-us", type=int, default=16000)
    g.add_argument("--channels", type=int)
    g.add_argument("--maximum", type=int)
    g.add_argument("--profile", help="derive scalar/band channel count, range and units from a device profile")
    g.add_argument("--seed", type=int, default=1)
    g.add_argument("--out", required=True)
    for name in ("wav", "tone"):
        a = sub.add_parser(name, help="convert PCM to input blocks or approximate MSGEQ7 bands")
        if name == "wav":
            a.add_argument("input")
            a.add_argument("--channel", default="mean", help="mean or zero-based channel number")
        else:
            a.add_argument("--frequency", type=float, action="append", default=None)
            a.add_argument("--seconds", type=float, default=1.0)
            a.add_argument("--sample-rate", type=int, default=48000)
            a.add_argument("--amplitude", type=float, default=0.5)
        a.add_argument("--mode", choices=["bands", "pcm", "exoy-adc"], default="bands")
        a.add_argument("--frame-us", type=int, default=16000)
        a.add_argument("--block-samples", type=int, default=480)
        a.add_argument("--seed", type=int, default=1)
        a.add_argument("--calibration", help="measured tone-response profile for band conversion")
        a.add_argument("--adc-full-scale-mv", type=float, help="explicit firmware ADC full-scale voltage")
        a.add_argument("--adc-maximum", type=int, help="calibrated ADC maximum count (default 1023)")
        a.add_argument("--window-size", type=int, help="calibrated Hann window samples (default 8192)")
        a.add_argument("--decay-per-read", type=float, help="explicit calibrated hold decay (default 0.10, unmeasured)")
        a.add_argument("--energy-tolerance", type=float, help="calibrated spectral guard threshold (default 0.01)")
        a.add_argument("--calibration-provenance", choices=["digest", "embedded"], help="digest by default; embedded includes private fitted coefficients")
        a.add_argument("--allow-censored", action="store_true")
        a.add_argument("--allow-out-of-range", action="store_true")
        a.add_argument("--adc-gain", type=float, help="ADC counts per normalized PCM sample")
        a.add_argument("--adc-offset", type=float, help="ADC count at zero PCM input")
        a.add_argument("--adc-tail", choices=["reject", "pad-silence"], default="reject")
        a.add_argument("--out", required=True)
    v = sub.add_parser("validate", help="validate a profile, trace or capture")
    v.add_argument("path")
    r = sub.add_parser("run", help="run a complete scenario into a fresh private directory")
    r.add_argument("profile")
    r.add_argument("input")
    r.add_argument("--out", required=True)
    c = sub.add_parser("compare", help="compare experiment identity, RGB, state and optional read logs")
    c.add_argument("left")
    c.add_argument("right")
    c.add_argument("--rgb-only", action="store_true")
    c.add_argument("--events", action="store_true")
    c.add_argument("--repeat", action="store_true",
                   help="both captures come from one implementation: a repeatability check, not a comparison of two")
    c.add_argument("--unverified", action="store_true", help="explicitly compare standalone imports without completed-run verification")
    c.add_argument("--out")
    s = sub.add_parser("strict", help="compare frame bytes by recorded keys and report input coverage and mismatches",
                       epilog="exit codes: 0 EXACT (every compared byte equal and every input of every compared "
                              "frame recorded on both sides and equal, or shown unread), "
                              "1 DIFFERENT (a frame differs whose every input is recorded and "
                              "equal or shown unread), 2 INCOMPLETE, 3 INPUT-MISMATCH, 4 UNINFORMATIVE, "
                              "5 EXACT with --controls unless the planted fault and a wrong-input control fail as required, "
                              "6 DIFFERENT-INPUTS-UNRECORDED (bytes differ while "
                              "some input of every differing frame is recorded by neither side), "
                              "7 EQUAL-INPUTS-UNRECORDED (every compared byte equal while some input of a compared "
                              "frame is recorded by neither side and not shown unread; --controls does not change it)")
    s.add_argument("left", help="vfl.strict-frames.v1 file")
    s.add_argument("right", help="vfl.strict-frames.v1 file")
    s.add_argument("--pairing", choices=["time", "frame"], default="time",
                   help="time: equal recorded millis/now (both sides must carry the renderer's exact clock); "
                        "frame: equal frame counters from one declared origin")
    s.add_argument("--window", type=int, nargs=2, metavar=("FIRST", "LAST"),
                   help="inclusive window on the frame counter (frame pairing) or millis (time pairing); needs "
                        "--window-reason; every frame it excludes that both sides hold is listed")
    s.add_argument("--window-reason", help="the rule behind the window and its evidence (required with --window)")
    s.add_argument("--controls", action="store_true",
                   help="also run the planted-fault control and the wrong-input controls of --rerender")
    s.add_argument("--rerender", action="append", default=[],
                   help="a side re-rendered by the same renderer with a declared wrong input (repeatable)")
    s.add_argument("--diffs", help="write every differing byte as TSV: frame, led, channel, left, right")
    s.add_argument("--out", help="write the JSON report with up to 200 listed byte differences")
    si = sub.add_parser("strict-import", help="convert a capture or recording into a vfl.strict-frames.v1 side")
    si.add_argument("kind", choices=["capture", "tap-stream", "s3tap-blob", "run-whole"])
    si.add_argument("path", help="capture.json, tap .raw recording, S3 tap capture blob, or run_whole folder")
    si.add_argument("--telemetry", help="tap-stream: the device UART log with LFT1 frame records to join by show index")
    si.add_argument("--label", required=True)
    si.add_argument("--side-kind", choices=["oracle", "port-host", "chip", "emulator", "prediction"])
    si.add_argument("--bus", help="capture bus id")
    si.add_argument("--order", help="convert colour order, e.g. GRB")
    si.add_argument("--stage", help="named output-stage model, e.g. wled014:45 or wled16:45")
    si.add_argument("--trace", help="input trace whose per-frame values become the audio input")
    si.add_argument("--keys-from-trace", help="capture: take millis/now keys from this (correct) trace; only for a "
                                              "re-rendered wrong-input side (needs --wrong-input)")
    si.add_argument("--frame-offset", type=int, default=0,
                    help="capture: label harness frame i as i - N (a wrong history of N extra calls; needs "
                         "--wrong-input)")
    si.add_argument("--wrong-input", choices=["clock", "rng", "audio", "history"],
                    help="capture: this side was re-rendered with a wrong input of this kind")
    si.add_argument("--wrong-change", help="capture: what was changed (required with --wrong-input)")
    si.add_argument("--replaces", choices=["left", "right"], help="capture: the comparison side it re-renders")
    si.add_argument("--leds", type=int, help="LED count (tap-stream, s3tap-blob, run-whole; required there)")
    si.add_argument("--channel", type=int, default=0)
    si.add_argument("--quiet-before-ms", type=float, default=500.0,
                    help="recording time without frames required before the first frame (origin proof; at least "
                         "500, recorded in the side)")
    si.add_argument("--after-gap-ms", type=float,
                    help="s3tap-blob: the reset is the first interval longer than this (at least 500) inside the "
                         "capture; a gap alone is no proof, so it needs --first-effect-frame (black boot frames "
                         "after it) and --boot-gap-ms")
    si.add_argument("--image-sha256")
    si.add_argument("--settings", help="JSON object describing the device settings of the recording")
    si.add_argument("--origin", help="name the frame-counter origin (both sides must name the same origin to pair); "
                                     "needs --origin-evidence")
    si.add_argument("--first-effect-frame", type=int, default=0,
                    help="tap-stream, s3tap-blob: frame number of the origin counted from the reset (e.g. 1 after "
                         "one boot frame); the recording must show black boot frames followed by --boot-gap-ms")
    si.add_argument("--boot-gap-ms", type=float, default=500.0,
                    help="silence required after the claimed boot frames (at least 500)")
    si.add_argument("--origin-evidence", required=True,
                    help="why the frame counter's origin holds (source lines, measurement); kept in the side")
    si.add_argument("--out", required=True)
    vr = sub.add_parser("verify-run", help="verify a completed run and its capture hash")
    vr.add_argument("path")
    v = sub.add_parser("view", help="export a private, standalone offline HTML viewer")
    v.add_argument("capture", nargs="?", help="omit to create an empty local-file viewer")
    v.add_argument("--out", required=True)
    a = sub.add_parser("audit-source", help="check the source-only sharing boundary")
    a.add_argument("root", nargs="?", default=str(Path(__file__).resolve().parent.parent))
    vs = sub.add_parser("verify-source", help="verify an exported source manifest and all source hashes")
    vs.add_argument("root", nargs="?", default=str(Path(__file__).resolve().parent.parent))
    e = sub.add_parser("export-source", help="make a deterministic source-only archive")
    e.add_argument("--root", default=str(Path(__file__).resolve().parent.parent))
    e.add_argument("--out", required=True)
    i = sub.add_parser("inspect-image", help="inspect an image without executing or flashing it")
    i.add_argument("path")
    i.add_argument("--format", choices=["auto", "esp32", "esp8266", "elf"], default="auto")
    i.add_argument("--out")
    return p


def _emit(value, output=None):
    if output:
        write_json(private_path(output), value)
    print(json.dumps(value, indent=2, allow_nan=False))


def _trace_output(trace, path):
    validate_trace(trace)
    target = private_path(path)
    if target.exists():
        raise LabError("input output already exists; choose a fresh path")
    write_json(target, trace)
    _emit({"trace": str(target), "frames": len(trace["frames"]), "input": trace["input"], "provenance": trace["provenance"]})


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if args.command == "device":
            from .device_cli import execute
            result = execute(args)
            _emit(result)
            if args.device_action == "coverage" and result.get("failed", 0):
                return 1
        elif args.command == "board":
            from .board import run_board
            path = run_board(args)
            _emit({"capture": str(path), "execution_kind": "original-firmware", "execution_scope": "board-diagnostic", "boot": "qemu-esp32"})
        elif args.command == "calibration":
            from .calibration import evaluate_tones, fit_tone_profile
            observations = load_json(args.observations)
            if args.calibration_action == "fit":
                if (not isinstance(observations, dict) or observations.get("schema") != "vfl.tone-observations.v1"
                        or not {"observations", "baseline", "input_peak"} <= set(observations)):
                    raise LabError("fit input requires schema vfl.tone-observations.v1, observations, baseline and input_peak")
                target = private_path(args.out)
                if target.exists():
                    raise LabError("calibration output already exists")
                result = fit_tone_profile(observations["observations"], baseline=observations["baseline"],
                            input_peak=observations["input_peak"], units=observations.get("units", "millivolts"),
                            provenance=observations.get("provenance"))
                write_json(target, result)
                _emit({"profile": str(target), "channels": result["channels"], "units": result["units"]})
            else:
                _emit(evaluate_tones(load_json(args.profile), observations), args.out)
        elif args.command == "profiles":
            rows = []
            for path in sorted(Path(__file__).with_name("profiles").glob("*.json")):
                profile = validate_profile(load_json(path))
                rows.append({"id": profile["id"], "description": profile.get("description", ""),
                             "execution_kind": profile["backend"].get("execution_kind", "synthetic")})
            _emit(rows)
        elif args.command == "doctor":
            from .runner import doctor
            result = doctor(args.profile)
            _emit(result)
            return 0 if result["ready"] else 2
        elif args.command == "generate":
            from .stimuli import generate_trace
            contract = None
            if args.profile:
                from .runner import resolve_profile
                contract = resolve_profile(args.profile)[1]["input"]
                if contract["kind"] not in {"bands", "scalar"} or contract["minimum"] != 0 or type(contract["maximum"]) is not int:
                    raise LabError("generated device input requires scalar/bands with an integer range starting at zero")
                if (args.channels is not None and args.channels != contract["channels"]) or (args.maximum is not None and args.maximum != contract["maximum"]):
                    raise LabError("channel/range override differs from profile")
            trace = generate_trace(args.frames, args.frame_us,
                    channels=contract["channels"] if contract else (args.channels if args.channels is not None else 7),
                    maximum=contract["maximum"] if contract else (args.maximum if args.maximum is not None else 1023),
                    kind=args.kind, seed=args.seed)
            if contract:
                trace["input"] = contract
                trace["provenance"]["contract_source"] = "supplied-device-profile"
            _trace_output(trace, args.out)
        elif args.command in {"wav", "tone"}:
            from .audio import MAX_PCM_SAMPLES, read_wav_stream, synthesize, pcm_to_trace, to_bands_trace
            if args.calibration:
                if args.mode != "bands" or args.adc_full_scale_mv is None:
                    raise LabError("--calibration requires --mode bands and explicit --adc-full-scale-mv")
            elif (any(value is not None for value in (args.adc_full_scale_mv, args.adc_maximum,
                  args.window_size, args.decay_per_read, args.energy_tolerance, args.calibration_provenance))
                  or args.allow_censored or args.allow_out_of_range):
                raise LabError("calibration options require --calibration")
            if args.command == "wav":
                channel = args.channel if args.channel == "mean" else int(args.channel)
                pcm = read_wav_stream(args.input, channel=channel)
            else:
                frequencies = args.frequency or [1000]
                number(args.seconds, "seconds")
                if not 0 < args.seconds <= MAX_PCM_SAMPLES / max(1, args.sample_rate):
                    raise LabError("seconds must be positive and within the PCM sample limit")
                pcm = synthesize("mix" if len(frequencies) > 1 else "sine", duration_us=int(args.seconds*1_000_000),
                                 sample_rate_hz=args.sample_rate, frequencies_hz=frequencies,
                                 amplitude=args.amplitude, seed=args.seed)
            if args.mode == "exoy-adc":
                if args.adc_gain is None or args.adc_offset is None:
                    raise LabError("exoy-adc requires explicit --adc-gain and --adc-offset")
                from .audio import pcm_to_adc_trace
                from .devices.exoy import ADC_INPUT
                trace = pcm_to_adc_trace(pcm, gain=args.adc_gain, offset=args.adc_offset,
                        samples_per_frame=ADC_INPUT["channels"], maximum=ADC_INPUT["maximum"],
                        units=ADC_INPUT["units"], frame_us=args.frame_us, seed=args.seed, tail=args.adc_tail)
            elif args.adc_gain is not None or args.adc_offset is not None or args.adc_tail != "reject":
                raise LabError("ADC window options require --mode exoy-adc")
            elif args.mode == "pcm":
                trace = pcm_to_trace(pcm, args.block_samples, seed=args.seed)
            else:
                if args.frame_us <= 0:
                    raise LabError("frame-us must be positive")
                duration = len(pcm.samples) * 1_000_000 // pcm.sample_rate_hz
                times = range(0, duration + 1, args.frame_us)
                if args.calibration:
                    from .calibration import to_calibrated_trace
                    trace = to_calibrated_trace(pcm, times, load_json(args.calibration), seed=args.seed,
                            adc_full_scale_mv=args.adc_full_scale_mv, allow_censored=args.allow_censored,
                            allow_out_of_range=args.allow_out_of_range,
                            adc_maximum=args.adc_maximum if args.adc_maximum is not None else 1023,
                            window_size=args.window_size if args.window_size is not None else 8192,
                            decay_per_read=args.decay_per_read if args.decay_per_read is not None else .10,
                            energy_tolerance=args.energy_tolerance if args.energy_tolerance is not None else .01,
                            provenance_mode=args.calibration_provenance or "digest")
                else:
                    trace = to_bands_trace(pcm, times, seed=args.seed)
            _trace_output(trace, args.out)
        elif args.command == "validate":
            data = load_json(args.path)
            schema = data.get("schema") if isinstance(data, dict) else None
            validate = {"vfl.trace.v1": validate_trace, "vfl.profile.v1": validate_profile,
                        "vfl.capture.v1": validate_capture}.get(schema) if isinstance(schema, str) else None
            if not validate:
                raise LabError("unsupported schema")
            validate(data)
            _emit({"valid": True, "schema": data["schema"]})
        elif args.command == "run":
            from .runner import run_capture
            output = run_capture(args.profile, args.input, args.out)
            result = load_json(output)
            _emit({"capture": str(output), "frames": len(result["frames"]),
                   "execution_kind": result["manifest"]["execution_kind"],
                   "execution_scope": execution_scope(result["manifest"]),
                   "limitations": result["manifest"]["limitations"]})
        elif args.command == "compare":
            from .compare import compare
            from .runner import load_completed_capture
            loader = load_json if args.unverified else load_completed_capture
            if args.repeat:
                if Path(args.left).resolve() == Path(args.right).resolve():
                    raise LabError("repeat comparison needs two capture files, not one file twice")
            result = compare(loader(args.left), loader(args.right),
                             include_state=not args.rgb_only, include_events=args.events, repeat=args.repeat)
            result["verification"] = "unverified" if args.unverified else "completed-run"
            _emit(result, args.out)
            return {"equal": 0, "different": 1}.get(result["verdict"], 3)
        elif args.command == "strict":
            from .strict import compare as strict_compare, controls as strict_controls, exit_code, lines
            from .strict_import import load_side
            left, right = load_side(args.left), load_side(args.right)
            if args.window and not args.window_reason:
                raise LabError("--window needs --window-reason: the rule behind it and its evidence")
            if args.window_reason and not args.window:
                raise LabError("--window-reason without --window")
            window = dict(first=args.window[0], last=args.window[1], reason=args.window_reason) if args.window else None
            if args.rerender and not args.controls:
                raise LabError("--rerender sides are used by --controls")
            result = strict_compare(left, right, pairing=args.pairing, window=window)
            if args.diffs:
                target = private_path(args.diffs)
                if target.exists():
                    raise LabError("difference listing already exists; choose a fresh path")
                with open(target, "w", encoding="utf-8") as handle:
                    handle.write("frame\tled\tchannel\tleft\tright\n")
                    for d in result["differences"]:
                        handle.write(f"{d['frame']}\t{d['led']}\t{d['channel']}\t{d['left']}\t{d['right']}\n")
            report = dict(result, differences=result["differences"][:200],
                          differences_listed=min(200, len(result["differences"])), differences_file=args.diffs)
            controls_report = None
            if args.controls:
                controls_report = strict_controls(left, right, pairing=args.pairing, window=window,
                                                  rerenders=[load_side(p) for p in args.rerender])
                report["controls"] = controls_report
            report["exit"] = exit_code(result, controls_report)
            if args.out:
                write_json(private_path(args.out), report)
            for line in lines(result):
                print(line)
            if controls_report is not None:
                p = controls_report["planted_fault"]
                if p["result"] is None:
                    print(f"control planted-fault: {p['status']} -> DID NOT FAIL")
                else:
                    print(f"control planted-fault at frame {p['where']['frame']} led {p['where']['led']} "
                          f"{p['where']['channel']}: {p['result']['verdict']}, differing bytes "
                          f"{p['result']['differing_bytes']} -> "
                          f"{'FAILED as required' if p['failed_as_required'] else 'DID NOT FAIL'}")
                w = controls_report["wrong_input"]
                if not w["runs"]:
                    print(f"control wrong-input: {w['status']} -> DID NOT FAIL")
                for run in w["runs"]:
                    declared = run["wrong_input"] or {}
                    head = f"control wrong-input {declared.get('input', '?')} ({declared.get('change', 'undeclared')})"
                    if not run["valid"]:
                        print(f"{head}: REFUSED, " + "; ".join(run["problems"]) + " -> DID NOT FAIL")
                        continue
                    print(f"{head}: {run['result']['verdict']}, differing bytes {run['result']['differing_bytes']}, "
                          f"input mismatches {len(run['result']['input_mismatches'])}, frames changed by the wrong "
                          f"input {run['dependence_changed_frames']} of {run['counted_frames']} counted "
                          f"({run['counted']}; {run['compared_frames']} compared) -> "
                          f"{'FAILED as required' if run['failed_as_required'] else 'DID NOT FAIL'}")
                if controls_report["independent_of"]:
                    print("output bytes unchanged on the frames counted for these re-renders ("
                          + ", ".join(controls_report["independent_of"]) + ")")
                print("controls " + ("ok" if controls_report["ok"] else "NOT ok"))
                if result["verdict"] == "EXACT" and not controls_report["ok"]:
                    print("this EXACT was not shown to react to a changed byte and a wrong input: exit 5")
            return exit_code(result, controls_report)
        elif args.command == "strict-import":
            from . import strict_import as si
            settings = json.loads(args.settings) if args.settings else None
            if args.origin and not args.origin_evidence:
                raise LabError("--origin needs --origin-evidence: why this origin holds")
            if args.kind != "capture" and not args.leds:
                raise LabError(f"{args.kind} import needs --leds")
            if args.kind == "capture":
                if not (args.bus and args.side_kind):
                    raise LabError("capture import needs --bus and --side-kind")
                wrong = None
                if args.wrong_input:
                    if not (args.wrong_change and args.replaces):
                        raise LabError("--wrong-input needs --wrong-change and --replaces")
                    wrong = dict(input=args.wrong_input, change=args.wrong_change, replaces=args.replaces)
                trace = load_json(args.trace) if args.trace else None
                keys = load_json(args.keys_from_trace) if args.keys_from_trace else None
                options = dict(origin=args.origin) if args.origin else {}
                doc = si.from_capture(load_json(args.path), bus=args.bus, kind=args.side_kind, label=args.label,
                                      order=args.order, stage=args.stage, trace=trace, keys_from_trace=keys,
                                      frame_offset=args.frame_offset, wrong_input=wrong,
                                      origin_evidence=args.origin_evidence, **options)
            elif args.kind == "tap-stream":
                options = dict(origin=args.origin) if args.origin else {}
                doc = si.from_tap_stream(Path(args.path).read_bytes(), leds=args.leds, label=args.label,
                                         order=args.order or "GRB", channel=args.channel,
                                         quiet_before_ms=args.quiet_before_ms, image_sha256=args.image_sha256,
                                         settings=settings, origin_evidence=args.origin_evidence,
                                         first_effect_frame=args.first_effect_frame, boot_gap_ms=args.boot_gap_ms,
                                         **options)
                if args.telemetry:
                    from .telemetry import join, parse
                    records, bad = parse(Path(args.telemetry).read_bytes())
                    doc = join(doc, records)
                    doc["source"]["telemetry"]["invalid_records"] = bad
            elif args.kind == "s3tap-blob":
                options = dict(origin=args.origin) if args.origin else {}
                doc = si.from_s3tap_blob(Path(args.path).read_bytes(), leds=args.leds, label=args.label,
                                         order=args.order or "GRB", channel=args.channel,
                                         quiet_before_ms=args.quiet_before_ms, after_gap_ms=args.after_gap_ms,
                                         image_sha256=args.image_sha256, settings=settings,
                                         origin_evidence=args.origin_evidence,
                                         first_effect_frame=args.first_effect_frame, boot_gap_ms=args.boot_gap_ms,
                                         **options)
            else:
                options = dict(origin=args.origin) if args.origin else {}
                doc = si.from_run_whole(args.path, channel=args.channel, label=args.label, leds=args.leds,
                                        origin_evidence=args.origin_evidence, **options)
            target = private_path(args.out)
            if target.exists():
                raise LabError("output already exists; choose a fresh path")
            write_json(target, doc)
            _emit({"side": str(target), "frames": len(doc["frames"]), "time": doc["time"],
                   "frame_counter": doc.get("frame_counter"), "source": {k: v for k, v in doc["source"].items()
                                                                       if k != "limitations"}})
        elif args.command == "verify-run":
            from .runner import load_completed_capture
            from .model import digest
            capture = load_completed_capture(args.path)
            _emit({"schema": "vfl.run-verification.v1", "verified": True,
                   "capture_sha256": digest(capture), "frames": len(capture["frames"]),
                   "execution_scope": execution_scope(capture["manifest"]),
                   "scope": "Local completed-run status, hash and request consistency; not signed attestation"})
        elif args.command == "view":
            from .viewer import export_html
            data = validate_capture(load_json(args.capture)) if args.capture else None
            target = private_path(args.out)
            if target.exists():
                raise LabError("viewer output already exists")
            target.parent.mkdir(parents=True, exist_ok=True)
            export_html(data, target)
            _emit({"viewer": str(target), "network": "disabled", "contains_private_capture": bool(data)})
        elif args.command == "audit-source":
            from .release import audit
            result = audit(args.root)
            _emit(result)
            return 0 if result["clean"] else 2
        elif args.command == "verify-source":
            from .release import verify_source
            result = verify_source(args.root)
            _emit(result)
            return 0 if result["clean"] else 2
        elif args.command == "export-source":
            from .release import export_source
            result = export_source(args.root, args.out)
            _emit({"archive": str(Path(args.out).resolve()), "source_files": len(result["files"])})
        elif args.command == "inspect-image":
            from .firmware import inspect_image
            _emit(inspect_image(args.path, format=args.format), args.out)
        return 0
    except (LabError, ValueError, OSError) as exc:
        print(f"tycvl: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
