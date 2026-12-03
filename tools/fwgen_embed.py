#!/usr/bin/env python3
"""Replace one embedded firmware byte array inside include/FwBinary.cpp.

Usage:
  fwgen_embed.py <FwBinary.cpp> <array_name> <binary_file> [--zlib] [--level N] [--bufmul M]

The driver stores firmware as a zlib stream and inflates at load time:
  - ucode: fw_rawsize = compressed_len * 4
  - pnvm : pnvm_rawsize = compressed_len * 20
Callers do NOT check the inflate return value, so an uncompressed array
silently yields garbage and fails the magic check (EINVAL).
--zlib (default ON) compresses with zlib so the array is a valid stream.
--bufmul is used only to assert compressed_len * bufmul >= raw_len.

Rewrites only the leading data block; the trailing
`const long int <name>_size = sizeof(<name>);` line follows automatically.
"""
import sys
import zlib

def main():
    args = sys.argv[1:]
    zlib_on = True
    level = 9
    bufmul = None
    pos = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == '--zlib':
            zlib_on = True
        elif a == '--no-zlib':
            zlib_on = False
        elif a == '--level':
            i += 1
            level = int(args[i])
        elif a == '--bufmul':
            i += 1
            bufmul = int(args[i])
        else:
            pos.append(a)
        i += 1

    if len(pos) != 3:
        sys.exit('usage: fwgen_embed.py <FwBinary.cpp> <array_name> <binary_file> [--zlib|--no-zlib] [--level N] [--bufmul M]')
    fwcpp, name, binpath = pos

    with open(binpath, 'rb') as f:
        raw = f.read()
    payload = zlib.compress(raw, level) if zlib_on else raw

    if bufmul is not None and len(payload) * bufmul < len(raw):
        sys.exit('buffer too small: %d * %d = %d < raw %d' % (
            len(payload), bufmul, len(payload) * bufmul, len(raw)))
    if zlib_on:
        if zlib.decompress(payload) != raw:
            sys.exit('zlib round-trip check failed')

    start_marker = 'const unsigned char %s[] = {' % name
    end_marker = '};\nconst long int %s_size' % name

    with open(fwcpp, 'r', encoding='utf-8') as f:
        content = f.read()

    i = content.find(start_marker)
    if i < 0:
        sys.exit('start marker not found for %s' % name)
    i += len(start_marker)
    j = content.find(end_marker, i)
    if j < 0:
        sys.exit('end marker not found for %s' % name)

    old_len = j - i
    tokens = ['0x%02X' % b for b in payload]
    lines = []
    for k in range(0, len(tokens), 16):
        lines.append(', '.join(tokens[k:k + 16]))
    new_body = ',\n'.join(lines) + ',\n'

    content = content[:i] + new_body + content[j:]
    with open(fwcpp, 'w', encoding='utf-8') as f:
        f.write(content)

    print('%s: raw=%d payload=%d (%.2fx)%s (was %d chars)' % (
        name, len(raw), len(payload), len(raw) / max(len(payload), 1),
        ' zlib' if zlib_on else ' raw', old_len))

if __name__ == '__main__':
    main()
