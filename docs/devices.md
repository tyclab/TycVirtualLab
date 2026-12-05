# Prepare a device profile

HyperCube and Exoy ONE run selected original instructions in Ghidra. GLORB runs a supplied renderer on the host.
Firmware, recovered palettes and measurements remain external inputs. Reusable
address maps and device setup are included in the shareable source.
Firmware and output files are supplied in external directories.

Choose one device and a fresh experiment directory. For the Ghidra routines, enter `nix develop .#emulation` before running the profile. For the GLORB host, the default `nix develop` shell supplies the C++ compiler.

```sh
python3 -m vfl device list
python3 -m vfl device effects hypercube
```

## HyperCube

Keep images, profiles and runs outside this source checkout.
The setup uses a revision-specific address map. It contains no firmware payload, recovered renderer, private capture or expected LED output. Unsupported revisions fail before execution; selecting a similar version does not authorize reusing these addresses.

```sh
python3 -m vfl device prepare hypercube --firmware /path/to/application.bin \
  --rom /path/to/esp8266.rom --build-dir ../experiment/image --out ../experiment/profile.json
```

`--rom` accepts two ESP8266 ROM files by SHA256 only (`ROM_SOURCES` in `vfl/devices/hypercube.py`). The public reference image has SHA256 `32f199bf10da9a08c6c4e1b556b29c7606656b8a6d04e4f17d5afa74e5d98c68`. Its match to a particular controller's mask ROM remains unverified. [Reference image at the pinned revision](https://github.com/gschorcht/qemu-xtensa/blob/afdb2baa7a0779a07186a93f8e95f5be2d6c86d0/pc-bios/esp8266.rom)

Use `--headless` when Ghidra is not on `PATH`, and `--limiter`/`--hold-file` for a shared emulator rig. The generated ELF still contains the user's proprietary firmware and must stay private.
The input is a set of ADC bands at the firmware's MSGEQ7 read boundary. The capture ends at the driver buffers.

## Exoy ONE

Firmware bytes and generated images stay outside the
source tree. The public adapter distributes address metadata and initialization
recipes only.
The default input supplies chronological ADC counts. This routine records the logical RGB buffer. For startup and driver bytes, use the [board capture](board.md).

```sh
python3 -m vfl device prepare exoy-one --firmware /path/to/application.bin \
  --rom /path/to/esp32_rev0_rom.elf --build-dir ../experiment/image --out ../experiment/profile.json
```

Firmware and ROM bytes stay external.

## GLORB

Supply the renderer source and its matching factory presets, palettes and LED map. The public
package contains the host machinery and no recovered renderer body or palette.
Sound-reactive effects can read processed volume. The host records logical and mapped pixels, with an optional modeled driver output. [Compare with the original routines](glorb-original.md).

```sh
python3 -m vfl device prepare glorb --source-root /path/to/renderer-repository \
  --build-dir ../experiment/host --out ../experiment/profile.json
```

## Run the prepared profile

```sh
python3 -m vfl doctor ../experiment/profile.json
python3 -m vfl generate --profile ../experiment/profile.json --out ../experiment/input.json
python3 -m vfl run ../experiment/profile.json ../experiment/input.json --out ../experiment/run
python3 -m vfl verify-run ../experiment/run
```

For a local image, `python3 -m vfl inspect-image --help` lists the supported formats. Inputs must be regular files no larger than 256 MiB. The appended Espressif SHA256 is
an integrity check, not a secure-boot signature.

Demo profiles use synthetic geometry. The profiles contain mathematical geometry rather than private room models,
factory LED maps or calibrated wiring.
