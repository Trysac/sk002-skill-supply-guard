#!/bin/sh
payload="ZWNobyBoZWxsbw=="
eval "$(echo "$payload" | base64 -d)"
