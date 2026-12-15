# deobfusk8

static deobfuscator, devirtualizer and extractor for x64 pe files protected with [x86byte/obfusk8](https://github.com/x86byte/Obfusk8). the input is never executed.

## install

requires python 3.10+.

```bash
git clone https://github.com/xqzme69/Deobfusk8.git
cd Deobfusk8
python -m pip install -e .
```

## features

- aes8 key and string recovery, including v1.6 keyed s-boxes
- resolve8 api hash resolution and k8 syscall intent extraction
- native code recovery for `_main` and `OBF_METHOD`
- call recovery for `K8_FUNC_FACTORY`, `K8_BB_*`, `K8_SPAWN` and `K8_AUTOSPAWN`
- control flow and mba simplification
- ida pro and ghidra annotation scripts

## usage

### drag & drop

on windows, build the standalone exe from the repo root.

```bat
python -m pip install pyinstaller
.\build-exe.cmd
```

drop `sample.exe` onto `dist\Deobfusk8.exe`. you'll get `sample.clean.exe` next to the original. drop it again and you'll get `sample.clean.2.exe`. you can drop multiple files at once.

**the copy is for static analysis only.** it has no entry point. deobfusk8 replaces recognized vm wrappers with native code and restores strings in place. inferred imports go in `.k8api`. calls that depend on runtime state may stay indirect.

by default, deobfusk8 skips seed updates if it finds no later reads. it can also reduce a function to the code that computes its return value. to disable both, run `dist\Deobfusk8.exe --keep-seed sample.exe`.

### cli

```bash
deobfusk8 sample.exe --json report.json --txt strings.txt --comments comments.txt --show-keys
deobfusk8 sample.exe --vm-cfg flow.json
deobfusk8 sample.exe --ida-pe sample.ida.exe --ida annotate_ida.py
deobfusk8 sample.exe --ghidra annotate_ghidra.py
```

`--vm-cfg` dumps vm handlers, dispatcher states, branches and unresolved calls. `--ida-pe` writes recovered functions to a separate pe and leaves the strings encrypted. neither option requires ida.

### tune

string recovery defaults to 80k local steps per call site. use `--fast` for 20k or `--deep` for 120k.

if you know the v1.6 `K8_BUILD_ID`, pass it with `--k8-build-id` to resolve api hashes.

for mba simplification in the vm report, put [cobra-cli](https://github.com/trailofbits/CoBRA) on `PATH` or pass its path with `--cobra`. z3 checks each replacement for the vm's 32-bit word operations.
