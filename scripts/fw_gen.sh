#!/bin/sh

#  fw_gen.sh
#  itlwm
#
#  Created by qcwap on 2020/3/10.
#  See NOTICE for upstream copyright and license notices.
set -eu

project_dir="${PROJECT_DIR:-$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)}"
target_file="${project_dir}/include/FwBinary.cpp"
if [ -f "$target_file" ]; then
    exit 0
fi

fw_files=""
while [ $# -gt 0 ]; do
    case $1 in
    -P)
        fw_files="$2"
        shift
        ;;
    *)
        ;;
    esac
    shift
done

if [ -z "$fw_files" ]; then
    echo "fw_gen.sh: firmware directory was not supplied with -P" >&2
    exit 1
fi

script_file="${project_dir}/scripts/zlib_compress_fw.py"
python3 "${script_file}" "${target_file}" "${fw_files}"
