#!/usr/bin/env python3
"""Check that an ARM handset APK retains core speech libraries and 16K ELF alignment."""
import struct
import sys
import zipfile


def load_alignments(data):
    assert data[:4] == b"\x7fELF" and data[4] == 2, "Expected a 64-bit ELF library"
    endian = "<" if data[5] == 1 else ">"
    phoff = struct.unpack_from(endian + "Q", data, 32)[0]
    entsize, count = struct.unpack_from(endian + "HH", data, 54)
    for i in range(count):
        offset = phoff + i * entsize
        if struct.unpack_from(endian + "I", data, offset)[0] == 1:
            yield struct.unpack_from(endian + "Q", data, offset + 48)[0]


with zipfile.ZipFile(sys.argv[1]) as apk:
    libs = {n for n in apk.namelist() if n.startswith("lib/") and n.endswith(".so")}
    abis = {n.split("/")[1] for n in libs}
    assert abis == {"arm64-v8a", "armeabi-v7a"}, f"Unexpected ABIs: {abis}"
    for abi in abis:
        for name in ("libfreefall_audio.so", "libsherpa-onnx-jni.so", "libvosk.so"):
            assert f"lib/{abi}/{name}" in libs, f"Missing {abi}/{name}"
    for name in sorted(libs):
        if name.startswith("lib/arm64-v8a/"):
            alignments = list(load_alignments(apk.read(name)))
            assert alignments and all(a >= 16384 for a in alignments), (
                f"{name}: PT_LOAD alignment {alignments}"
            )
            print(f"{name}: 16 KB aligned")
print("ARM compatibility checks passed")
