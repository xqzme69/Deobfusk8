from __future__ import annotations


def u32(x: int) -> int:
    return x & 4294967295


def fnv1a_32(*items: bytes) -> int:
    h = 2166136261
    for item in items:
        for b in item:
            h ^= b
            h = h * 16777619 & 4294967295
    return h


def mix32(x: int) -> int:
    x = u32(x)
    x = u32((x ^ (x >> 16)) * 0x7FEB352D)
    x = u32((x ^ (x >> 15)) * 0x846CA68B)
    return x ^ (x >> 16)


def keyed_api_hash(name: str, hash_iv: int) -> int:
    h = hash_iv
    for ch in name:
        c = ord(ch)
        if 97 <= c <= 122:
            c -= 32
        sub = (mix32(((h ^ c) & 255) ^ hash_iv ^ 0x3C6EF35F) >> 19) & 255
        h = u32((h >> 8) | (h << 24)) ^ sub
    return h
