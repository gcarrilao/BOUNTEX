#!/bin/sh
# Routes nuclei, httpx and ffuf through the task's recording proxy. These tools
# ignore HTTP_PROXY / HTTPS_PROXY and honour only their own proxy flag; the
# worker sandbox has no route but the proxy, so without the flag they cannot
# reach anything (and nothing would be recorded or scope-checked). Installed as
# /usr/local/bin/<tool> -> this script; the real binaries live in /opt/pd.
name="$(basename "$0")"
real="/opt/pd/$name"
proxy="${HTTPS_PROXY:-${HTTP_PROXY:-}}"
case "$name" in
  nuclei) flag=-proxy ;;
  httpx) flag=-http-proxy ;;
  ffuf) flag=-x ;;
  *) exec "$real" "$@" ;;
esac
explicit=""
for a in "$@"; do
  case "$a" in
    -p|-proxy|-proxy=*|-http-proxy|-http-proxy=*|-x|-x=*) explicit=1 ;;
  esac
done
if [ -n "$proxy" ] && [ -z "$explicit" ]; then
  set -- "$flag" "$proxy" "$@"
fi
# The template set is baked into the image (read-only): never self-update.
case "$name" in
  nuclei|httpx) set -- -duc "$@" ;;
esac
exec "$real" "$@"
