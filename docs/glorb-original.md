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

## Feed PCM into the receiver and FFT routines

```sh
python3 -m vfl device glorb-audio --firmware /path/to/application.bin \
  --bootloader /path/to/bootloader.bin --qemu /path/to/qemu-system-xtensa \
  --gdb /path/to/xtensa-esp32s3-elf-gdb --rom-dir /path/to/share/qemu \
  --out ../experiment/pcm-spectrum.json
```

A local QEMU with networking disabled boots an ephemeral single-partition flash.
The `routine-diagnostic` report records filtered PCM and spectra from the supplied driver samples. Electrical microphone input, application scheduling and LED output are outside this run. [Supported application images](../vfl/devices/glorb_audio.py).
