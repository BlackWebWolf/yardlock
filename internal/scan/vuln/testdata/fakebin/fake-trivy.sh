#!/bin/sh
exec cat "${0%/*}/../trivy_critical.json"
