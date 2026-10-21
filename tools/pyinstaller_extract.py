#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""

@file: PyInstaller CArchive + PYZ extractor

@brief: recovers the bundled .pyc modules from a PyInstaller one-file executable,
        which is how the fast RX mode protocol documented in
        doc/uwb-capture-research.md was read out of the vendor's extcap plugin.

        MUST run under a CPython whose minor version matches the bundle, because
        marshal cannot load code objects produced by a different version. The
        vendor's Linux plugins are built with CPython 3.11:

            uv python install 3.11
            ~/.local/bin/python3.11 tools/pyinstaller_extract.py <exe> <outdir>

        The extracted .pyc are then read with the stdlib disassembler, again under
        the matching interpreter:

            python3.11 -c "import dis, marshal; \
                f = open('<outdir>/PYZ/ForthinkSniffer/Pcap.pyc','rb'); f.read(16); \
                dis.dis(marshal.load(f))"

"""

import importlib.util
import marshal
import os
import struct
import sys
import zlib

#  CArchive trailer cookie, written at the very end of the executable
MAGIC = b'MEI\014\013\012\013\016'
COOKIE_FMT = '!8sIIii64s'
COOKIE_SIZE = struct.calcsize(COOKIE_FMT)
#  per entry: entry length, offset, compressed length, uncompressed length,
#  compression flag, type code, then a null padded name
TOC_FMT = '!iIIIBc'
TOC_SIZE = struct.calcsize(TOC_FMT)

PYZ_MAGIC = b'PYZ\x00'
PYC_MAGIC = importlib.util.MAGIC_NUMBER


def parse_carchive(data):
    '''
        Locate the trailer cookie and read the table of contents.

        Returns a list of entry dicts with absolute file offsets.
    '''
    cookie_pos = data.rfind(MAGIC)
    if cookie_pos < 0:
        raise SystemExit('not a PyInstaller one-file executable: no MEI cookie')
    _, pkg_len, toc_off, toc_len, pyvers, pylib = struct.unpack_from(
        COOKIE_FMT, data, cookie_pos)
    pkg_start = cookie_pos + COOKIE_SIZE - pkg_len
    print(f'archive at {pkg_start}, python {pyvers}, '
          f'{pylib.rstrip(bytes(1)).decode()}')

    entries = []
    position = pkg_start + toc_off
    end = position + toc_len
    while position < end:
        entry_len, offset, data_len, uncompressed_len, compressed, type_code = \
            struct.unpack_from(TOC_FMT, data, position)
        name = data[position + TOC_SIZE:position + entry_len]
        entries.append(dict(offset=pkg_start + offset,
                            data_len=data_len,
                            uncompressed_len=uncompressed_len,
                            compressed=compressed,
                            type_code=type_code.decode(),
                            name=name.rstrip(bytes(1)).decode('utf8', 'replace')))
        position += entry_len
    return entries


def entry_bytes(data, entry):
    raw = data[entry['offset']:entry['offset'] + entry['data_len']]
    return zlib.decompress(raw) if entry['compressed'] else raw


def write_pyc(path, code_bytes):
    '''
        Wrap a marshalled code object in a .pyc header so tooling accepts it.
    '''
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'wb') as pyc_file:
        pyc_file.write(PYC_MAGIC + bytes(12) + code_bytes)


def extract_pyz(blob, outdir):
    '''
        Inflate every module of the embedded PYZ archive.
    '''
    if blob[:4] != PYZ_MAGIC:
        raise SystemExit(f'unexpected PYZ magic: {blob[:8]!r}')
    toc_offset = struct.unpack('!I', blob[8:12])[0]
    toc = marshal.loads(blob[toc_offset:])
    items = toc.items() if isinstance(toc, dict) else toc

    count = 0
    for name, (entry_type, offset, length) in items:
        payload = zlib.decompress(blob[offset:offset + length])
        relative = name.replace('.', os.sep)
        if entry_type == 1:
            # a package, its code object is the __init__
            relative = os.path.join(relative, '__init__')
        write_pyc(os.path.join(outdir, relative + '.pyc'), payload)
        count += 1
    print(f'{count} modules -> {outdir}')


def main(argv):
    if len(argv) != 3:
        print(__doc__)
        return 2
    source, outdir = argv[1], argv[2]
    with open(source, 'rb') as executable:
        data = executable.read()

    entries = parse_carchive(data)
    os.makedirs(outdir, exist_ok=True)
    for entry in entries:
        if entry['type_code'] == 'z':
            extract_pyz(entry_bytes(data, entry), os.path.join(outdir, 'PYZ'))
        elif entry['type_code'] in 'smM':
            # top level scripts and modules, already marshalled code objects
            write_pyc(os.path.join(outdir, 'top', entry['name'] + '.pyc'),
                      entry_bytes(data, entry))

    print('\ntop level entries:')
    for entry in entries:
        if entry['type_code'] in 'smMz':
            print(f"  {entry['type_code']} {entry['uncompressed_len']:>9} "
                  f"{entry['name']}")
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
