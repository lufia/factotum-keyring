# factotum-keyring
Secret service API implementation via factotum

## Build

```console
go build
```

## Run

```console
./factotum-keyring
```

Use `-d` to print a startup message:

```console
./factotum-keyring -d
```

## Secstore

The first request that reads or changes keyring data loads the `keyring` file
from secstore and installs its `proto=pass service=keyring` entries in the
running factotum. Changes are written back to that secstore file.

Each Secret Service item is stored as one Factotum key. Its collection and
item identifiers and display labels are metadata fields; lookup attributes
are stored as `attr='name=value'`, and the secret bytes are Base64-encoded in
the private `!password` field. Attribute names containing `=` and fields
containing line breaks cannot be represented and are rejected.

Set `SECSTORE_PASSWORD` in the daemon's environment. `SECSTORE` may specify
the secstore address (default `secstore:5356`), and `SECSTORE_USER` may
override the current operating-system user. If the secstore account requires
an additional PIN, set `SECSTORE_PIN`.

The password is not stored in the source or retained as application state, but
an environment variable can be visible to other processes with sufficient
permissions. This is a temporary input mechanism until an interactive prompt
is implemented.

The service keeps item metadata in memory but retrieves secret values from
Factotum when needed. It clears temporary secret buffers that it owns after
loading or saving, and clears input buffers after item creation. The buffers
returned for D-Bus replies must remain valid until the D-Bus library sends them;
the library's internal copies are outside the service's control. The `plain`
session sends secrets unencrypted over D-Bus.

Optionally build with `GOEXPERIMENT=runtimesecret go build` to use Go's
experimental `runtime/secret` for secstore operations and Factotum secret RPC
I/O. On supported platforms it also clears temporary stack and register state;
unreachable heap allocations are erased only when the garbage collector
reclaims them. It does not cover the D-Bus library's request and reply handling.
