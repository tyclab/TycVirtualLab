# Capture Exoy board output in QEMU

The board backend boots a private 8 MiB flash copy in Espressif QEMU and records the Exoy scene state, logical RGB and driver GRB buffers. Wire timing and microphone response require physical recordings.

Supply the supported Exoy v2.1 application, a raw flash image containing that
application at offset `0x10000`, an Espressif QEMU build with the ESP32 machine
and its two ROM files, and Xtensa GDB with Python support. No firmware is bundled
or downloaded by this command. The source flash stays unchanged.

```sh
nix develop .#board
python3 -m vfl board exoy-one --qemu /path/to/qemu/bin/qemu-system-xtensa \
  --gdb /path/to/xtensa-esp32-elf-gdb --flash /path/to/flash.bin \
  --firmware /path/to/application.bin --library-path "$LD_LIBRARY_PATH" --out ../experiment/board-a
python3 -m vfl verify-run ../experiment/board-a
```

`--mic` (default 1850) supplies the startup ADC reads and, without `--input`, every scene sample. These are raw ADC counts, not loudness: the image's initialized DSP baseline is 1400 counts, so an offset of 2048 can produce a nonzero level even for zero PCM.

Repeat the same
request into a fresh directory and use `python3 -m vfl compare` to check bytes, state and
timing. For the second run, change the output directory to `../experiment/board-b`.

```sh
python3 -m vfl compare ../experiment/board-a ../experiment/board-b --repeat
```

Timestamps come from QEMU's CPU cycle counter. Runs longer than one counter wrap between consecutive outputs cannot resolve the
number of wraps; keep captures dense and inspect observed timing.
The timer-group
watchdogs are switched off in QEMU (`timer.esp32.timg` `wdt_disable`), so a stall
that would reset a lamp does not reset the run; every capture says so in its
limitations.

`--limiter` and repeated `--hold-file` coordinate use with other emulators and
physical captures. The limiter is invoked with one CPU and one emulator slot.

The debugger uses a private Unix socket; QEMU networking is disabled. Runtime
assets are hashed before and after execution. Timeouts clean up QEMU and the
debugger; each worker output file has an 8 MiB operating-system size limit.
Core dumps are disabled.

An external limiter should export inherited lock descriptors through
`TYCVL_RESOURCE_LOCK_FDS` (comma-separated integers) to keep them held by nested
processes. A limiter that only keeps its lock in the supervisor needs a cgroup
or equivalent whole-job supervisor for abrupt SIGKILL cleanup. Normal TERM/HUP
and timeout cleanup are handled by the runner.
