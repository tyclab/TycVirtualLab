# GLORB renderer and audio comparisons

Compare the compiled renderer with the original effect instructions on one input trace. Both receive processed volume and produce logical and mapped RGB. Supply the
firmware yourself; the source package contains neither that image nor effect
bodies, palettes or captured results.

## Run the renderer pair

Supply the renderer repository, Xtensa compiler, Ghidra headless launcher and the [supported ESP32-S3 debug application](../vfl/devices/glorb_original.py). The compiler's matching `objcopy` and `nm` must be beside it.
Use a fresh private destination. Profiles pin local asset paths and are intended
for that machine. Build and execution reports remain private.

```sh
python3 -m vfl device prepare glorb --source-root /path/to/renderer-repository \
  --original-image /path/to/debug-application.bin --original-compiler /path/to/xtensa-esp32s3-elf-gcc \
  --headless /path/to/analyzeHeadless --build-dir ../experiment/glorb --out ../experiment/original.json
python3 -m vfl generate --profile ../experiment/original.json --out ../experiment/input.json
python3 -m vfl run ../experiment/original.json ../experiment/input.json --out ../experiment/original-run
python3 -m vfl run ../experiment/glorb/original/source.profile.json ../experiment/input.json --out ../experiment/host-run
python3 -m vfl compare ../experiment/original-run ../experiment/host-run
```

## Measure the receiver and FFT routines

```sh
python3 -m vfl device glorb-audio --firmware /path/to/factory-application.bin /path/to/port-application.bin \
  --bootloader /path/to/bootloader.bin --qemu /path/to/qemu-system-xtensa \
  --gdb /path/to/xtensa-esp32s3-elf-gdb --rom-dir /path/to/share/qemu \
  --out ../experiment/pcm-spectrum.json
```

A local QEMU with networking disabled boots an ephemeral single-partition flash.
The `routine-diagnostic` report records filtered PCM and spectra for built-in signed 16-bit tones at 22,050 Hz (86.13 Hz and 689.06 Hz, each with the filter on and bypassed, plus a short and a failed read) supplied at the driver boundary; the command takes no PCM input. Electrical microphone input, application scheduling and LED output are outside this run. [Supported application images](../vfl/devices/glorb_audio.py).

With the GLORB.1.3 factory image and at least one other supported image in the same run, `comparison_to_factory` counts per case the blocks with the same filtered buffer and the same spectrum. The factory and WLED ports use different FFT window functions, so equal filtered samples can still give different spectra: read `same_filtered_buffer` and `same_spectrum` separately.
