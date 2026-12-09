#!/bin/bash
# Watches every Rex block labelled port-* and sends "continue" to a worker that is stopped on a
# usage limit. While still limited the message just comes back, so it retries every RETRY seconds.
RETRY=${RETRY:-600}
STAMPS=${TMPDIR:-/tmp}/port-auto-resume; mkdir -p "$STAMPS"
while true; do
  for b in $(rex block ls 2>/dev/null | grep -oE 'port-[a-z0-9-]+' | sort -u); do
    [ "$b" = port-scheduler ] && continue
    tailtxt=$(rex capture -b "$b" --trim 2>/dev/null | grep -v '^\s*$' | tail -12)
    echo "$tailtxt" | grep -q 'esc to interrupt' && continue          # still working
    echo "$tailtxt" | grep -qiE "(hit your|usage|session|weekly|5-hour|opus|sonnet)[^.]{0,25}limit|limit (reached|hit)|limit.{0,40}resets?" || continue
    now=$(date +%s); prev=$(cat "$STAMPS/$b" 2>/dev/null || echo 0)
    [ $(( now - prev )) -lt "$RETRY" ] && continue
    echo "$now" > "$STAMPS/$b"
    echo "$(date '+%H:%M') $b: limit seen, sending continue"
    rex send -b "$b" "continue"; sleep 0.3; rex send-key -b "$b" Enter
  done
  sleep 60
done
