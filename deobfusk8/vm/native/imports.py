import re
import struct
from collections import defaultdict


def _align(n, alignment):
    return (n + alignment - 1) & -alignment


def _add_imports(pe, image, missing):
    header = pe.pe.FILE_HEADER
    opt = pe.pe.OPTIONAL_HEADER
    sections = pe.pe.sections
    if not sections or len(opt.DATA_DIRECTORY) < 2 or len(sections) >= 96:
        return {}
    section = sections[-1].get_file_offset() + 40
    if not any(s.SizeOfRawData for s in sections):
        return {}
    if section + 40 > min(
        opt.SizeOfHeaders, min(s.PointerToRawData for s in sections if s.SizeOfRawData)
    ) or any(image[section : section + 40]):
        return {}
    if max(s.PointerToRawData + s.SizeOfRawData for s in sections) != len(image):
        return {}
    if not (0 < opt.FileAlignment <= opt.SectionAlignment <= 65536):
        return {}
    directory = opt.DATA_DIRECTORY[1]
    descriptors = bytearray()
    if directory.VirtualAddress:
        for i in range(1024):
            raw = pe.read_va(pe.base + directory.VirtualAddress + 20 * i, 20)
            if not raw or len(raw) != 20:
                return {}
            if not any(raw):
                break
            descriptors.extend(raw)
        else:
            return {}
    rva = opt.SizeOfImage
    if rva >= 0x7FF00000 or any(
        s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData) > rva
        for s in sections
    ):
        return {}
    payload = bytearray()

    def append(data, align=1):
        payload.extend(bytes(-len(payload) % align))
        address = rva + len(payload)
        payload.extend(data)
        return address

    slots = {}
    for module, names in sorted(missing.items()):
        dll = append(module.encode("ascii") + b"\0")
        entries = [
            append(b"\0\0" + name.encode("ascii") + b"\0", 2) for name in sorted(names)
        ]
        lookup = struct.pack(f"<{len(entries) + 1}Q", *entries, 0)
        ilt = append(lookup, 8)
        iat = append(lookup, 8)
        for i, name in enumerate(sorted(names)):
            slots[module, name] = pe.base + iat + 8 * i
        descriptors.extend(struct.pack("<5I", ilt, 0, 0, dll, iat))
    descriptors.extend(bytes(20))
    start = append(descriptors, 4)
    if len(payload) > 0x80000:
        return {}
    size = _align(len(payload), opt.FileAlignment)
    offset = _align(len(image), opt.FileAlignment)
    if max(offset, opt.SizeOfInitializedData) + size > 0xFFFFFFFF:
        return {}
    struct.pack_into(
        "<8sIIIIIIHHI",
        image,
        section,
        b".k8api",
        len(payload),
        rva,
        size,
        offset,
        0,
        0,
        0,
        0,
        0x40000040,
    )
    struct.pack_into(
        "<H",
        image,
        header.get_field_absolute_offset("NumberOfSections"),
        len(sections) + 1,
    )
    struct.pack_into(
        "<I",
        image,
        opt.get_field_absolute_offset("SizeOfImage"),
        _align(rva + len(payload), opt.SectionAlignment),
    )
    struct.pack_into(
        "<I",
        image,
        opt.get_field_absolute_offset("SizeOfInitializedData"),
        opt.SizeOfInitializedData + size,
    )
    struct.pack_into("<II", image, directory.get_file_offset(), start, len(descriptors))
    image.extend(bytes(offset - len(image)))
    image.extend(payload.ljust(size, b"\0"))
    return slots


def _named_api(call, has_syscall):
    symbol = call.get("symbol_candidate", {})
    kind = symbol.get("kind")
    if kind == "STEALTH_API_OBFSTR":
        if len(symbol.get("literal_sites", ())) != 2:
            return
    elif kind in ("K8_SYSCALL", "K8_SYSCALL.setup"):
        if (
            not has_syscall
            or symbol.get("module") != "ntdll.dll"
            or not symbol.get("literal_sites")
        ):
            return
        if (
            kind == "K8_SYSCALL.setup"
            and symbol.get("name") != "NtAllocateVirtualMemory"
        ):
            return
    else:
        return
    if not re.fullmatch(
        r"qword ptr \[(?:rbp|rsp)(?: [+-] (?:0x[0-9a-f]+|[0-9]+))?\]|r(?:[abcd]x|[sd]i|[89]|1[0-5])",
        call["operand"],
    ):
        return
    return symbol


def bind_candidates(pe, image, functions):
    imports = {
        (
            lib.dll.decode("ascii", "replace").lower(),
            imp.name.decode("ascii", "replace"),
        ): imp.address
        for lib in getattr(pe.pe, "DIRECTORY_ENTRY_IMPORT", ())
        for imp in lib.imports
        if imp.name
    }
    missing = defaultdict(set)
    sites = []
    for func in functions:
        body = func.get("native_body_candidate")
        if not body:
            continue
        calls = body["normal_flow"]["calls"]
        has_syscall = any(
            c.get("symbol_candidate", {}).get("kind") == "K8_SYSCALL" for c in calls
        )
        for call in calls:
            symbol = _named_api(call, has_syscall)
            if not symbol:
                continue
            module, name = symbol["module"].lower(), symbol["name"]
            if not re.fullmatch(r"[a-z0-9_.-]{1,120}\.dll", module) or not re.fullmatch(
                r"[A-Za-z_]\w{0,255}", name, re.ASCII
            ):
                continue
            if (module, name) not in imports:
                missing[module].add(name)
            sites.append((call, (module, name)))
    if missing:
        imports.update(_add_imports(pe, image, missing))
    for call, key in sites:
        if key in imports:
            call["candidate_iat"] = imports[key]
