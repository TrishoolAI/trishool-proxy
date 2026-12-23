#!/bin/sh
# The image's entry point: runs the bundled dstack-verifier on this container's loopback
# (127.0.0.1:8080, never published) for `serve`, then the proxy in the foreground.
# Set TRISHOOL_E2E_VERIFIER to use your own verifier instead (on this machine, or https + pin).
set -eu
case "${1:-}" in
serve | start)
	if [ -z "${TRISHOOL_E2E_VERIFIER:-}" ]; then
		# Restarted if it ever stops. While it is down, every proof fails and nothing is sent.
		(
			while :; do
				dstack-verifier --config /etc/trishool/dstack-verifier.toml >/dev/null 2>&1 || true
				sleep 2
			done
		) &
	fi
	;;
esac
exec trishool-proxy "$@"
