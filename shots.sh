#!/bin/bash
set -u
cd <repo>/toolgate
export PYTHONPATH=<repo>/toolgate
mkdir -p "$HOME" docs
RUN=$(curl -s -m 5 http://127.0.0.1:8011/api/runs >/dev/null 2>&1; echo)

python3 -m toolgate.cli serve --port 8011 > /tmp/tg-server.log 2>&1 &
SRV=$!
for i in $(seq 1 40); do
  if curl -sf -m 1 http://127.0.0.1:8011/api/health > /dev/null; then break; fi
  sleep 0.5
done

RUNID=$(curl -s -m 5 http://127.0.0.1:8011/api/runs | jq -r '.runs[0].run_id')
CALL=$(curl -s -m 5 "http://127.0.0.1:8011/api/runs/$RUNID" | jq -r '.calls[] | select(.class=="egress_denied") | .call_id' | head -1)
echo "run=$RUNID call=$CALL"

shot() {
  HOME=/tmp/chrome-home google-chrome --headless=new --disable-gpu --no-sandbox --hide-scrollbars \
    --window-size=1440,1150 --virtual-time-budget=6000 \
    --screenshot="$1" "$2" > /tmp/chrome.log 2>&1
  echo "shot $1 ($(stat -c%s "$1" 2>/dev/null || echo 0) bytes)"
}

shot docs/overview.png "http://127.0.0.1:8011/#overview"
shot docs/catalogue.png "http://127.0.0.1:8011/#catalogue"
shot docs/call-detail.png "http://127.0.0.1:8011/#calls/$CALL"
shot docs/isolation.png "http://127.0.0.1:8011/#isolation"

kill $SRV 2>/dev/null
wait $SRV 2>/dev/null
tail -3 /tmp/chrome.log
