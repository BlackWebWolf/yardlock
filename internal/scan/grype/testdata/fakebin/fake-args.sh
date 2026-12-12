#!/bin/sh
echo "args: $*" >&2
echo "env: $(env | sort | tr '\n' ' ')" >&2
exit 3
