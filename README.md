CRIU Coordinator
====================

_criu-coordinator_ enables checkpoint coordination among multiple processes, containers, or Kubernetes Pods.

Usage Example
-------------

1. Start coordinator server

```console
criu-coordinator server --address 127.0.0.1 --port 8080
```

2. Create directory for CRIU image files and copy `criu-coordinator.json`

```console
mkdir /tmp/test
cp example-config/criu-coordinator.json /tmp/test/
```

3. Configure CRIU to use criu-coordinator

```console
mkdir -p /etc/criu/
echo action-script="$(which criu-coordinator)" | sudo tee /etc/criu/default.conf
```

A configured action hook and the `client` command exit with an error if the
coordinator fails to acknowledge the request. Set `CRIU_COORDINATOR_TIMEOUT`
to a positive number of seconds to override the default of 120 seconds. The
deadline covers the connection and the initial reply, including time spent
waiting for dependencies. After the initial reply, the streamer captures images
in the background. The same timeout bounds stalled socket reads and writes
during transfer. Unconfigured processes skip coordination.

Concurrent checkpoint attempts
------------------------------

Set `CRIU_COORDINATOR_ATTEMPT_ID` in the environment of each participating
CRIU invocation or `client` command. Use the same value for all members of
one attempt and a new value for the next dump or restore. Two attempts can
then use the same member names without satisfying each other's dependencies.
The coordinator stores streamed images under
`/tmp/server-images/attempts/<attempt>/<member>/`. The attempt and member
names must each be a single filename component.

On the wire, wrap the usual request as follows:

```json
{"version":1,"attempt_id":"capture-a","request":{"id":"leader","action":"pre-dump","dependencies":"follower"}}
```

Use this envelope for every hook and dependency registration in the attempt.
With the environment variable unset, clients use the original request format.

License
-------

criu-coordinator is licensed under the
[Apache 2.0 license](https://www.apache.org/licenses/LICENSE-2.0).

Preserving TCP connections within a group
----------------------------------------

Capture each member with CRIU's `--tcp-established`. Isolate all communicating
members before any source socket disappears. Keep traffic isolated through
restore until every member has recreated its sockets. The coordinator barrier
orders participants. The caller supplies the network isolation, including
during retries.

Create one manifest for the complete group. Each path is relative to the
manifest and points to the member's completed CRIU image directory.

```json
{"members":[{"id":"A","images":"a"},{"id":"B","images":"b"}]}
```

On a machine with access to the images and CRIT installed, generate a restore
configuration for each member. For example:

```sh
criu-coordinator tcp-config --group group.json --member A > a.restore.conf
```

The command indexes established TCP sockets using their original addresses
and ports. It preserves a socket only when it finds a unique reverse endpoint
in the group. Other sockets are restored disconnected. Missing images,
ambiguous pairs and partially closed connections cause planning to fail.
Use the generated file only with its corresponding immutable checkpoint.
Regenerate it when membership or images change.

Members share one directly routed address space by default. For overlapping
networks, set a distinct `network` string per routing domain. Loopback is
local to each imaged namespace unless members explicitly name the same
capture namespace with `shared_netns`. Link-local connections require
interface identity and are currently rejected. NAT and proxies can hide
the reverse tuple, in which case the socket is disconnected.

Restore every member with the same absolute `CRIU_COORDINATOR_TCP_GROUP`
manifest path (or a local copy) and the same **fresh** restore attempt ID.
Configure the coordinator client/server as above. Each client ID must match
its entry in the manifest. For member A, run:

```sh
criu restore -D a --config a.restore.conf --action-script "$(command -v criu-coordinator)"
```

The group hook waits in CRIU's post-restore stage before traffic is unlocked
or tasks resume. A missing member or a failed acknowledgement aborts the
waiting restore. Use a new attempt ID for a retry. If the group relocates,
pass each member the same old-to-new address mappings with CRIU's
`--plugin-option=inet-remap.map=OLD,NEW`. The target namespaces must
already have the new addresses. This requires CRIU with selective TCP
restore and, for address translation, the inet-remap plugin.

Run the mixed internal/external TCP regression with `make test-tcp-group`.
Set the Make variable `CRIU` to the CRIU binary to test. The target runs
in private PID and network namespaces and requires CRIT and iptables.
