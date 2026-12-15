import os
import sys
import tempfile
from pathlib import Path

from deobfusk8.vm.ida_pe import write_ida_pe


def clean(source, *, keep_seed=False):
    source = Path(source).absolute()
    if not source.is_file():
        raise ValueError("expected a PE file")
    with tempfile.TemporaryDirectory(dir=source.parent, prefix=".deobfusk8-") as folder:
        temp = Path(folder) / "image"
        literals = []
        addresses, skipped = write_ida_pe(
            source, temp, literal_sites=literals, omit_prefix=not keep_seed
        )
        index = 1
        while True:
            tag = ".clean" if index == 1 else f".clean.{index}"
            dest = source.with_name(source.stem + tag + source.suffix)
            try:
                # Two drops can pick the same name. Let the filesystem break the tie.
                if os.name == "nt":
                    temp.rename(dest)
                else:
                    os.link(temp, dest)
                return dest, addresses, literals, skipped
            except FileExistsError:
                index += 1


def main(paths=None):
    paths = sys.argv[1:] if paths is None else paths
    keep_seed = bool(paths and paths[0] == "--keep-seed")
    if keep_seed:
        paths = paths[1:]
    if not paths:
        print("Drop one or more x64 PE files onto Deobfusk8.exe.")
        return 1
    status = 0
    for path in paths:
        print(f"Analyzing {path}", flush=True)
        try:
            dest, addresses, literals, skipped = clean(path, keep_seed=keep_seed)
        except Exception as exc:
            print(f"Failed: {exc}", file=sys.stderr, flush=True)
            status = 1
            continue
        print(
            f"Analysis only: {dest} ({len(addresses)} functions, {len(literals)} strings)",
            flush=True,
        )
        for address, reason in skipped:
            print(f"Skipped {address:#x}: {reason}")
        if skipped and not status:
            status = 2
    return status


if __name__ == "__main__":
    status = main()
    if status and sys.stdin.isatty() and sys.stdout.isatty():
        try:
            input("Press Enter to close.")
        except EOFError:
            pass
    raise SystemExit(status)
