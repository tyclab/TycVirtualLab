# Fit an audio front end

Fit the playback-to-ADC response from a quiet baseline and tones at a known PCM peak. Its scope belongs in the profile's provenance:
different playback settings or microphone positions require separate profiles.
Use medians from trustworthy steady windows, retaining the original sample
counts, alignment uncertainty, and recording hashes in your private audit.

Save observations as JSON. For the example below the baseline and channel readings are in millivolts. The held-out file contains an array of independent frequency and channel readings.

```json
{"schema": "vfl.tone-observations.v1", "baseline": [100], "input_peak": 0.25,
 "observations": [{"frequency_hz": 100, "values": [110]},
                  {"frequency_hz": 1000, "values": [600]}]}
```

```sh
# Synthetic example only; real observations and fitted profiles stay private.
python3 -m vfl calibration fit ../experiment/observations.json --out ../experiment/fit.json
python3 -m vfl calibration evaluate ../experiment/fit.json ../experiment/held-out.json
```

To turn a WAV into a band trace, set `ADC_FULL_SCALE_MV` to the firmware ADC full-scale voltage in millivolts.

```sh
python3 -m vfl wav ../experiment/input.wav --mode bands --calibration ../experiment/fit.json \
  --adc-full-scale-mv "$ADC_FULL_SCALE_MV" --out ../experiment/bands.json
```

Below-baseline responses are clamped to zero gain. This can bias noisy weak
responses upward; retain signed differences and baseline uncertainty in the
private measurement audit. The current boolean censor flag does not encode
which clipping endpoint supplied the bound. Keep that direction in the original
observations rather than treating a censored prediction as an estimate. When converting endpoint readings with `vfl.calibration.piecewise_convert`, preserve the corresponding censor flags.

Physical calibration data belongs in a private model configuration and provenance.
Profile provenance and coefficients remain in the
separate private profile by default. `provenance_mode="embedded"` or CLI
`--calibration-provenance embedded` includes them explicitly. Public source and tests contain only
synthetic fixtures. Store physical captures, observations, fitted coefficients,
and validation results outside the source checkout.
Existing captures can inform a private calibration configuration;
they are never bundled into the source distribution.
