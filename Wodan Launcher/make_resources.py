"""Build rsrc_windows_amd64.syso: the Wodan icon, a Windows manifest and the
version details shown under Properties > Details. Go's linker picks the .syso
up automatically when building for windows/amd64.

    python make_resources.py 3.0.0.dev1

Written out by hand (a COFF object holding one .rsrc section) so the build
needs no external tools."""

from __future__ import annotations

import io
import re
import struct
import sys
from pathlib import Path

from functools import lru_cache

from PIL import Image, ImageDraw

HERE = Path(__file__).resolve().parent
RT_ICON, RT_GROUP_ICON, RT_VERSION, RT_MANIFEST = 3, 14, 16, 24
LANG = 0x0409  # en-US
SIZES = [16, 20, 24, 32, 40, 48, 64, 128, 256]


# ---- icon -------------------------------------------------------------------

@lru_cache(maxsize=None)
def render(size: int = 1024) -> Image.Image:
    """The Wodan mark: violet rounded square, white 'W' stroke (matches the UI)."""
    s = size / 64
    grad = Image.new("RGBA", (size, size))
    top, bottom = (0x8A, 0x6B, 0xFF), (0x5A, 0x32, 0xF0)
    px = grad.load()
    for y in range(size):
        for x in range(size):
            t = (x + y) / (2 * (size - 1))
            px[x, y] = tuple(round(top[i] + (bottom[i] - top[i]) * t) for i in range(3)) + (255,)
    mask = Image.new("L", (size, size), 0)
    ImageDraw.Draw(mask).rounded_rectangle([0, 0, size - 1, size - 1], radius=round(14 * s), fill=255)
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    img.paste(grad, (0, 0), mask)
    d = ImageDraw.Draw(img)
    pts = [(14, 19), (23, 45), (32, 26), (41, 45), (50, 19)]
    pts = [(x * s, y * s) for x, y in pts]
    w = round(6 * s)
    d.line(pts, fill="white", width=w, joint="curve")
    r = w / 2
    for x, y in (pts[0], pts[-1]):
        d.ellipse([x - r, y - r, x + r, y + r], fill="white")
    return img


def icon_images() -> list[tuple[int, bytes]]:
    """(size, image data) per size: PNG for 256, 32-bit DIB for the rest
    (the most compatible combination across Windows versions)."""
    big = render()
    out = []
    for sz in SIZES:
        im = big.resize((sz, sz), Image.LANCZOS)
        if sz >= 256:
            buf = io.BytesIO()
            im.save(buf, "PNG")
            out.append((sz, buf.getvalue()))
        else:
            out.append((sz, dib(im)))
    return out


def dib(im: Image.Image) -> bytes:
    """32-bit BGRA DIB with an AND mask, as stored inside .ico resources."""
    w, h = im.size
    header = struct.pack("<IiiHHIIiiII", 40, w, h * 2, 1, 32, 0, 0, 0, 0, 0, 0)
    rows = []
    for y in range(h - 1, -1, -1):  # bottom-up
        row = bytearray()
        for x in range(w):
            r, g, b, a = im.getpixel((x, y))
            row += bytes((b, g, r, a))
        rows.append(bytes(row))
    stride = ((w + 31) // 32) * 4
    mask = b"\x00" * stride * h  # alpha channel is authoritative
    return header + b"".join(rows) + mask


def group_icon(images: list[tuple[int, bytes]]) -> bytes:
    out = struct.pack("<HHH", 0, 1, len(images))
    for i, (sz, data) in enumerate(images, start=1):
        dim = 0 if sz >= 256 else sz
        out += struct.pack("<BBBBHHIH", dim, dim, 0, 0, 1, 32, len(data), i)
    return out


# ---- manifest -------------------------------------------------------------

MANIFEST = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity type="win32" name="{ident}" version="{v4}" processorArchitecture="amd64"/>
  <description>{product}</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security><requestedPrivileges><requestedExecutionLevel level="{level}" uiAccess="false"/></requestedPrivileges></security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application><supportedOS Id="{{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}}"/></application>
  </compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
    </windowsSettings>
  </application>
  <dependency><dependentAssembly>
    <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
  </dependentAssembly></dependency>
</assembly>
"""


# ---- version info -------------------------------------------------------------

def _pad4(b: bytes) -> bytes:
    return b + b"\x00" * (-len(b) % 4)


def _block(key: str, value: bytes = b"", children: list[bytes] = (), vtype: int = 1, vlen: int | None = None) -> bytes:
    """One VS_VERSIONINFO-style node: wLength, wValueLength, wType, szKey, padding, value, padding, children."""
    head_key = key.encode("utf-16-le") + b"\x00\x00"
    body = _pad4(struct.pack("<HHH", 0, 0, vtype) + head_key)
    body += _pad4(value) if value else b""
    for c in children:
        body += _pad4(c)
    if vlen is None:
        vlen = len(value) // 2 if vtype == 1 else len(value)
    return struct.pack("<HHH", len(body), vlen, vtype) + body[6:]


def _string(key: str, val: str) -> bytes:
    v = val.encode("utf-16-le") + b"\x00\x00"
    return _block(key, v, vtype=1, vlen=len(v) // 2)


def version_info(version: str, product: str = "Wodan", filename: str = "Wodan.exe", description: str = "Wodan") -> bytes:
    nums = [int(n) for n in re.findall(r"\d+", version)[:4]] + [0, 0, 0, 0]
    a, b, c, d = nums[:4]
    ms, ls = (a << 16) | b, (c << 16) | d
    fixed = struct.pack("<13I", 0xFEEF04BD, 0x00010000, ms, ls, ms, ls, 0x3F, 0, 0x40004, 0x1, 0, 0, 0)
    strings = [_string(k, v) for k, v in (
        ("CompanyName", "Heinz Jager"),
        ("FileDescription", description),
        ("FileVersion", version),
        ("InternalName", product),
        ("LegalCopyright", "© 2026 Heinz Jager"),
        ("OriginalFilename", filename),
        ("ProductName", product),
        ("ProductVersion", version),
    )]
    table = _block("040904B0", children=strings, vtype=1, vlen=0)
    sfi = _block("StringFileInfo", children=[table], vtype=1, vlen=0)
    var = _block("Translation", struct.pack("<HH", 0x0409, 0x04B0), vtype=0)
    vfi = _block("VarFileInfo", children=[var], vtype=1, vlen=0)
    return _block("VS_VERSION_INFO", fixed, children=[sfi, vfi], vtype=0, vlen=len(fixed))


# ---- COFF object with a .rsrc section -------------------------------------------

def rsrc_section(res: dict[int, dict[int, bytes]]) -> tuple[bytes, list[int]]:
    """Resource directory tree -> (section bytes, offsets of fields needing relocation)."""
    types = sorted(res)
    n_names = sum(len(res[t]) for t in types)
    dir_size = lambda n: 16 + 8 * n  # noqa: E731
    root_size = dir_size(len(types))
    type_dirs = sum(dir_size(len(res[t])) for t in types)
    lang_dirs = n_names * dir_size(1)
    data_entries_at = root_size + type_dirs + lang_dirs
    blobs_at = data_entries_at + 16 * n_names
    blobs_at += -blobs_at % 8

    out = bytearray()
    relocs: list[int] = []

    def directory(entries: list[tuple[int, int]]) -> bytes:
        return struct.pack("<IIHHHH", 0, 0, 0, 0, 0, len(entries)) + b"".join(struct.pack("<II", i, o) for i, o in entries)

    # root -> type directories
    off, root_entries = root_size, []
    for t in types:
        root_entries.append((t, 0x80000000 | off))
        off += dir_size(len(res[t]))
    out += directory(root_entries)
    # type -> name directories -> language directories
    lang_off, name_index = root_size + type_dirs, 0
    for t in types:
        entries = []
        for name in sorted(res[t]):
            entries.append((name, 0x80000000 | (lang_off + dir_size(1) * name_index)))
            name_index += 1
        out += directory(entries)
    # language directories -> data entries
    for i in range(n_names):
        out += directory([(LANG, data_entries_at + 16 * i)])
    # data entries
    blob_off, blobs = blobs_at, bytearray()
    for t in types:
        for name in sorted(res[t]):
            data = res[t][name]
            relocs.append(len(out))  # OffsetToData is an RVA: the linker fixes it up
            out += struct.pack("<IIII", blob_off, len(data), 0, 0)
            blobs += data + b"\x00" * (-len(data) % 8)
            blob_off += len(data) + (-len(data) % 8)
    out += b"\x00" * (blobs_at - len(out))
    out += blobs
    return bytes(out), relocs


def coff(section: bytes, relocs: list[int]) -> bytes:
    header_size, sec_hdr = 20, 40
    raw_at = header_size + sec_hdr
    reloc_at = raw_at + len(section)
    sym_at = reloc_at + 10 * len(relocs)
    hdr = struct.pack("<HHIIIHH", 0x8664, 1, 0, sym_at, 1, 0, 0)
    sh = struct.pack("<8sIIIIIIHHI", b".rsrc", 0, 0, len(section), raw_at, reloc_at, 0, len(relocs), 0, 0x40000040)
    rel = b"".join(struct.pack("<IIH", r, 0, 3) for r in relocs)  # IMAGE_REL_AMD64_ADDR32NB -> symbol 0
    sym = struct.pack("<8sIhHBB", b".rsrc", 0, 1, 0, 3, 0)  # section symbol, IMAGE_SYM_CLASS_STATIC
    strtab = struct.pack("<I", 4)
    return hdr + sh + section + rel + sym + strtab


def main() -> None:
    import argparse

    ap = argparse.ArgumentParser(description="Build a Windows resource .syso (icon, manifest, version details).")
    ap.add_argument("version", nargs="?", default="")
    ap.add_argument("--product", default="Wodan")
    ap.add_argument("--filename", default="Wodan.exe")
    ap.add_argument("--description", default="Wodan")
    ap.add_argument("--admin", action="store_true", help="ask Windows for administrator rights on start")
    ap.add_argument("--out", default=str(HERE))
    a = ap.parse_args()
    version = a.version or (HERE.parent / "VERSION").read_text().strip()
    out_dir = Path(a.out)
    nums = [int(n) for n in re.findall(r"\d+", version)[:4]] + [0, 0, 0, 0]
    images = icon_images()
    res = {
        RT_ICON: {i: data for i, (_, data) in enumerate(images, start=1)},
        RT_GROUP_ICON: {1: group_icon(images)},
        RT_VERSION: {1: version_info(version, a.product, a.filename, a.description)},
        RT_MANIFEST: {1: MANIFEST.format(v4=".".join(map(str, nums[:4])), level="requireAdministrator" if a.admin else "asInvoker",
                                         ident="Wodan." + a.product.replace(" ", ""), product=a.product).encode("utf-8")},
    }
    section, relocs = rsrc_section(res)
    (out_dir / "rsrc_windows_amd64.syso").write_bytes(coff(section, relocs))
    if out_dir == HERE:  # a normal .ico and a preview, handy for shortcuts and docs
        render().resize((256, 256), Image.LANCZOS).save(HERE / "wodan.ico", sizes=[(s, s) for s in SIZES])
        render().resize((256, 256), Image.LANCZOS).save(HERE / "icon-preview.png")
    print(f"{out_dir / 'rsrc_windows_amd64.syso'}: {len(images)} icon sizes, version {version}, "
          f"{'administrator' if a.admin else 'standard'} manifest, {len(relocs)} resources")


if __name__ == "__main__":
    main()
