#!/usr/bin/env bash
# @file long_line.sh
# @brief A pinentry that sends the longest line the protocol allows, then a longer one.
# @description The first data line is 1000 bytes and its line end, the second one byte more.
set -euo pipefail
printf 'OK\nD %0998d\r\nOK\nD %0999d\r\nOK\n' 0 0
exec sleep 30
