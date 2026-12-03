#!/usr/bin/python
# -*- coding: utf-8 -*-
# zlib_compress_fw.py
#
#  Created by qcwap on 2020/9/3.
#  See NOTICE for upstream copyright and license notices.

import zlib
import os
import struct
import sys

copyright = '''
//  itlwm
//
//  See NOTICE for upstream copyright and license notices.
#include "FwData.h"
'''

def compress(data):
    return zlib.compress(data)
    
def format_file_name(file_name):
    return file_name.replace(".", "_").replace("-", "_")

def write_single_file(target_file, path, file):
    with open(path, "rb") as src_file:
        src_data = compress(src_file.read())
    src_len = len(src_data)

    fw_var_name = format_file_name(file)
    target_file.write("\nconst unsigned char ")
    target_file.write(fw_var_name)
    target_file.write("[] = {")
    index = 0
    while True:
        block = src_data[index:index + 16]
        index += 16
        if len(block) < 16:
            if block:
                for b in block:
                    target_file.write("0x{:02X}, ".format(b))
                target_file.write("\n")
            break
        target_file.write("0x{:02X}, 0x{:02X}, 0x{:02X}, 0x{:02X}, "
                "0x{:02X}, 0x{:02X}, 0x{:02X}, 0x{:02X}, "
                "0x{:02X}, 0x{:02X}, 0x{:02X}, 0x{:02X}, "
                "0x{:02X}, 0x{:02X}, 0x{:02X}, 0x{:02X},\n"
                .format(*struct.unpack("BBBBBBBBBBBBBBBB", block)))
    target_file.write("};\n")
    target_file.write("const long int ")
    target_file.write(fw_var_name)
    target_file.write("_size = sizeof(")
    target_file.write(fw_var_name)
    target_file.write(");\n")


def process_files(target_file, dir):
    target_dir = os.path.dirname(target_file)
    if target_dir and not os.path.exists(target_dir):
        os.makedirs(target_dir)
    target_file_handle = open(target_file, "w")
    target_file_handle.write(copyright)
    for root, dirs, files in os.walk(dir):
        files = sorted(file for file in files
                       if not file.startswith(".") and
                       os.path.splitext(file)[1] in ("", ".ucode", ".pnvm"))
        for file in files:
            path = os.path.join(root, file)
            write_single_file(target_file_handle, path, file)
            
        target_file_handle.write("\n")
        target_file_handle.write("const struct FwDesc fwList[] = {")
        
        for file in files:
            target_file_handle.write('{IWL_FW("')
            target_file_handle.write(file)
            target_file_handle.write('", ')
            fw_var_name = format_file_name(file)
            target_file_handle.write(fw_var_name)
            target_file_handle.write(", ")
            target_file_handle.write(fw_var_name)
            target_file_handle.write("_size)},\n")
            
        target_file_handle.write("};\n")
        target_file_handle.write("const int fwNumber = ")
        target_file_handle.write(str(len(files)))
        target_file_handle.write(";\n")
            
    target_file_handle.close()

if __name__ == '__main__':
    process_files(sys.argv[1], sys.argv[2])
