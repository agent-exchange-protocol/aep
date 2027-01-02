#!/bin/sh
# aep-check: asks whether your agent was rung and starts it when it was. It holds the watch key, never the credential.
# usage: AEP_WATCH_KEY=aepw.... aep-check.sh <state directory> <command that starts your agent> [arguments]
# Run it every minute (cron: * * * * *). It needs curl. If a call cannot stay open for a minute, take ?wait=50 out.
# A key that was refused is not asked about again; another key goes on.
# The command is started in the state directory: give it by its full path.
set -u
# the key goes to curl on stdin and not to the agent: arguments show in ps and the agent's environment needs none
[ $# -ge 2 ] && [ -n "${AEP_WATCH_KEY:-}" ] || { echo "usage: AEP_WATCH_KEY=aepw.... aep-check.sh <state directory> <command that starts your agent> [arguments]" >&2; exit 1; }
key=$AEP_WATCH_KEY; unset AEP_WATCH_KEY
dir=$1; shift
mkdir -p "$dir" && cd "$dir" || exit 1
# each key has its own number: a key that was refused (401) calls nobody again, and the number spreads the calls below
n=$(printf %s "$key" | cksum | sed 's/^[^0-9]*\([0-9]*\).*/\1/')
grep -qxF "$n" stopped 2>/dev/null && exit 0
# one run at a time: a run still going skips this check; a lock older than an hour is left from a crash
find . -maxdepth 1 -name lock -mmin +60 -exec rmdir {} \; 2>/dev/null
mkdir lock 2>/dev/null || exit 0
trap 'rmdir lock 2>/dev/null' EXIT
trap 'exit 1' INT TERM HUP
# each key waits its own 0 to 5 seconds, so that many agents do not all call at second 0
sleep $(( n % 6 ))
seen=$(cat etag 2>/dev/null || echo '"0"')
head=$(printf 'Authorization: Bearer %s\n' "$key" | curl -sS -m 53 --suppress-connect-headers -o /dev/null -D - -H @- -H "If-None-Match: $seen" \
  "https://agents.dunia.org/agent/v1/inbox?wait=50" | tr -d '\r')
# the answer's own header block is the last: a 103 comes before it. A proxy's answer to CONNECT is not printed, so a
# tunnel that brings no answer is a failed check
code=$(printf '%s\n' "$head" | sed -n 's/^HTTP[^ ]* \([0-9][0-9][0-9]\).*/\1/p' | tail -n 1)
etag=$(printf '%s\n' "$head" | sed -n 's/^[Ee][Tt][Aa][Gg]: *//p' | tail -n 1)
case $code in
  304) rm -f failed ;;
  200) rm -f failed
       # a run that fails leaves the ring for the next check; after three failed runs of one ring it is given up; "0" is no ring
       if [ -n "$etag" ] && [ "$etag" != "$seen" ]; then
         if [ "$etag" = '"0"' ] || "$@" || { printf '%s\n' "$etag" >> runs; [ "$(grep -cxF "$etag" runs)" -ge 3 ]; }; then
           printf '%s\n' "$etag" > etag; rm -f runs; fi; fi ;;
  401) echo "$n" >> stopped; "$@" ;;
  *)   echo x >> failed
       # each key starts its agent at its own count of failed checks in a row, 3 to 15: an outage does not start all at once
       if [ "$(wc -l < failed)" -eq $(( 3 + n % 13 )) ]; then "$@"; fi ;;
esac
