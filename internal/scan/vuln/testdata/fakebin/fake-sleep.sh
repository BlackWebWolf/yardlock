#!/bin/sh
sleep 30 &
echo $! > "${TMPDIR}/child.pid"
wait
