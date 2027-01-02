#!/usr/bin/python3 -I
"""Guest detached-only observer for the #12 terminal read-only paired trial.

Installed privately as /root/initial-detached beside /root/initial-observer
and its trusted modules, and run only as the fixed SSH remote command
`exec /root/initial-detached` under an isolated interpreter. No arguments.
Uses the SAME independently provisioned /root/initial-pins and the same
`initial_observer` checks, but serves only seq 0..3 (one preflight and one
detached binding frame for this node) through `initial_stream.serve_detached`,
then waits for EOF. The mode is fixed here, never read from argv or the wire.
"""

import os
import sys

if __name__ == "__main__":
    sys.path.insert(0, "/root")
    import initial_observer
    os._exit(initial_observer.main(None, _detached=True))
