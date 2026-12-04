#!/usr/bin/env bash
# Run one command as the utexo user in utexo.slice, the only slice that can open
# a vsock socket. Root runs the parent CLI and nitro-cli console through it.
# The command keeps the working directory, terminal and environment of the
# caller; runuser sets HOME, SHELL, USER and LOGNAME for utexo. The command can
# read and write only what utexo can. Its exit status is the one of the command.
set -euo pipefail
[ "$#" -gt 0 ] || { echo "usage: utexo-run <command> [argument...]" >&2; exit 2; }
# Some versions of systemd-run expand ${...} in the arguments of a scope. The
# command gets its arguments as they are.
HELP="$(systemd-run --help)" || { echo "utexo-run: cannot read the options of systemd-run" >&2; exit 1; }
LITERAL=
case "$HELP" in
  *--expand-environment=*) LITERAL=--expand-environment=no ;;
esac
# A scope runs the command as a child of the caller, so timeout and Ctrl-C stop it.
# The scope starts after the guard unit, as the services do, so the guard allows
# the slice also when the slice starts again with a new cgroup. In the scope, the
# guard check runs as root, and only when it passes does the command run. The
# fixed description keeps the command and its arguments out of the journal.
exec systemd-run --quiet --scope ${LITERAL:+"$LITERAL"} --slice=utexo.slice --description=utexo-run \
  --property=Wants=utexo-vsock-guard.service --property=After=utexo-vsock-guard.service \
  -- /bin/sh -c '/usr/local/lib/utexo/vsock-guard check >/dev/null && exec runuser -u utexo -- "$@"' \
  utexo-run "$@"
