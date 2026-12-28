#!/usr/bin/env bash
# @file split_replies.sh
# @brief A pinentry whose replies do not line up with its writes.
# @description The greeting, a whole reply and half of a line come in one write, the rest in a second one.
set -euo pipefail
printf 'OK\nD ab\nOK\nD c'
sleep 0.2
printf 'd\nD ef\r\nOK done\n'
exec sleep 30
