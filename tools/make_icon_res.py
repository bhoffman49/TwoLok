"""Build a Windows .res file containing an application icon.

Why this exists: the Borland resource compiler (brcc32 5.40) that ships with
RAD Studio fails with "Allocate failed" on *every* ICON statement in this
build environment, including RAD Studio's own .ico files.  Everything else
(RCDATA, VERSIONINFO, MANIFEST) compiles fine, so only the icon is generated
here, directly in the binary .res format.

Output layout, matching what `MAINICON ICON "app.ico"` would have produced:
  RT_ICON (3), ordinal 1..N        one per image in the .ico
  RT_GROUP_ICON (14), name MAINICON the directory Windows and the VCL look for

Usage: make_icon_res.py <input.ico> <output.res>
"""
import struct
import sys

RT_ICON = 3
RT_GROUP_ICON = 14
LANG_NEUTRAL = 0
MEMORY_FLAGS = 0x1030  # MOVEABLE | PURE | DISCARDABLE


def align4(n):
    return (n + 3) & ~3


def res_entry(res_type, res_name, data):
    """One .res resource entry.  Type/name are an int ordinal or a str name."""
    def encode(value):
        if isinstance(value, int):
            return struct.pack("<HH", 0xFFFF, value)
        return value.encode("utf-16-le") + b"\0\0"

    type_bytes = encode(res_type)
    name_bytes = encode(res_name)
    fields = type_bytes + name_bytes + struct.pack(
        "<IHHII", 0, MEMORY_FLAGS, LANG_NEUTRAL, 0, 0)
    # HeaderSize counts the whole entry header, the two DWORDs included.
    header_size = 8 + len(fields)
    body = data + b"\0" * (align4(len(data)) - len(data))
    return struct.pack("<II", len(data), header_size) + fields + body


def null_entry():
    """The 32-byte dummy entry every 32-bit .res file starts with.

    RLINK32 uses it to tell the 32-bit format from the old 16-bit one; without
    it the linker reports 'Unsupported 16bit resource'.
    """
    fields = struct.pack("<HH", 0xFFFF, 0) * 2 + b"\0" * 16
    return struct.pack("<II", 0, 8 + len(fields)) + fields


def parse_ico(path):
    raw = open(path, "rb").read()
    reserved, ico_type, count = struct.unpack_from("<HHH", raw, 0)
    if reserved != 0 or ico_type != 1:
        raise SystemExit("not an ICO file: %s" % path)
    images = []
    for i in range(count):
        (width, height, colors, _, planes, bitcount,
         size, offset) = struct.unpack_from("<BBBBHHII", raw, 6 + i * 16)
        images.append({
            "width": width or 256,
            "height": height or 256,
            "colors": colors,
            "planes": planes or 1,
            "bitcount": bitcount,
            "data": raw[offset:offset + size],
        })
    return images


def main():
    src, dst = sys.argv[1], sys.argv[2]
    images = parse_ico(src)

    out = bytearray()
    out += null_entry()
    for index, img in enumerate(images, start=1):
        out += res_entry(RT_ICON, index, img["data"])

    # GRPICONDIR + one GRPICONDIRENTRY per image, 14 bytes each
    group = struct.pack("<HHH", 0, 1, len(images))
    for index, img in enumerate(images, start=1):
        group += struct.pack(
            "<BBBBHHIH",
            0 if img["width"] == 256 else img["width"],
            0 if img["height"] == 256 else img["height"],
            img["colors"], 0, img["planes"], img["bitcount"],
            len(img["data"]), index)
    out += res_entry(RT_GROUP_ICON, "MAINICON", group)
    out += struct.pack("<I", 0)  # end of resource table

    with open(dst, "wb") as f:
        f.write(out)
    print("wrote %s: %d icon images, group + %d entries, %d bytes"
          % (dst, len(images), len(images), len(out)))


if __name__ == "__main__":
    main()
