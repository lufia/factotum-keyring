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

Only the default `login` collection is supported. It starts locked. Unlocking
reads the encrypted `keyring.login` file from secstore and loads its keys into
Factotum; locking deletes only this collection's keys from Factotum. A missing
file is created on the first `CreateItem`, not on unlock. Before its metadata
has been loaded, the collection label is `Login` and its timestamps are zero.
Once loaded, collection metadata remains available while locked.
Deleting the unlocked collection removes its secstore file and Factotum keys
and resets it to an empty `login` collection. The `default` alias is fixed to
`login`; other aliases and changes to `default` are not supported.

The decrypted file starts with collection metadata (`label`, `ctime`, and
`mtime`), followed by one `key` line per item. Each key has a collection ID and
an item ID, and stores its label, `ctime`, `mtime`, and `mimetype`. Lookup
attributes are stored as `attr='name=value'`, with `%` and `=` in names escaped
as `%25` and `%3D`. The private `!password` field stores `text/*` secrets as
UTF-8 text and other secrets as Base64. Text secrets containing NUL or line
breaks, invalid UTF-8, and fields containing line breaks are rejected. The
`mimetype` is quoted text, not Base64. Session parameters are not persisted.
Earlier keyring formats are not migrated.

Unlocking the login collection starts a Secret Service prompt. Calling its
`Prompt` method asks the configured pinentry program for the secstore password;
if secstore requests an additional PIN, pinentry asks for that too. Install a
pinentry program and optionally select it with `pinentry-program` in
`~/.gnupg/gpg-agent.conf`. When `GPG_TTY` is set, it is passed to pinentry.
Authentication failures and unavailable pinentry programs leave the collection
locked; retry by calling `Unlock` again.

Each secstore operation opens a connection and closes it when the operation
finishes. Saving or deleting data asks for the password again, and for a PIN
when required. The password and derived file key are not retained between
operations. This reduces the time an affected plan9port secstored can leave
its account file empty after authentication; it does not fix that server-side
issue or eliminate the risk of concurrent authentication or server failure.
`secstore` may specify the secstore host or address (default `secstore:5356`),
for example `secstore=store.example`, `secstore=store.example:5356`, or
`secstore='tcp!store.example!5356'`, and
`SECSTORE_USER` may override the current operating-system user.
The pinentry library returns credentials as Go strings, whose memory cannot be
reliably erased; mutable copies owned by the service are cleared promptly.

The service retrieves item metadata and secret values from Factotum when needed,
without retaining item records between requests. It clears temporary secret
buffers that it owns after
loading or saving, and clears input buffers after item creation. The buffers
returned for D-Bus replies must remain valid until the D-Bus library sends them;
the library's internal copies are outside the service's control. The service
supports both `plain` and `dh-ietf1024-sha256-aes128-cbc-pkcs7` sessions. The
`plain` session sends secrets unencrypted over D-Bus. The DH session encrypts
secret values in transit, but does not authenticate the exchange or protect
other D-Bus metadata. Its session key is cleared on close or disconnect, but
Go's big integer operations are not constant-time and their temporary memory
cannot be reliably erased.

Locked searches use per-item indexes under
`$XDG_STATE_HOME/factotum-keyring` (or `~/.local/state/factotum-keyring` when
`XDG_STATE_HOME` is unset or relative), separated by secstore address and user.
Indexes contain attribute names and SHA-256 hashes of attribute values, not
secrets. Names, item counts and guessable attribute values can still be exposed.
Missing indexes produce no matches; unlocking rebuilds them from secstore.
An interrupted index update leaves a `.tmp` file: the next search asks for
credentials and rebuilds the indexes before returning. Other item metadata
remains unavailable while locked.

Writes first retain the existing encrypted secstore file in memory. An
uncertain write is checked against the old and new contents; unexpected
contents trigger one attempt to restore the old file. A per-collection
`keyring.login.hash` records a pending write to detect a delayed update at the
next save, including after a restart. This check cannot prevent a still later
write: if a failed write of B takes effect after a subsequent save of C has
checked and written its contents, B can overwrite C. Only one client may modify
the secstore keyring, and system backups are needed for recovery if the
secstore state cannot be determined or restored.

Sessions are bound to the D-Bus client that
opened them; other clients cannot use or close them, and sessions are removed
when their client disconnects. Unlock prompts are coalesced while authentication
is in progress.

Optionally build with `GOEXPERIMENT=runtimesecret go build` to use Go's
experimental `runtime/secret` for secstore operations and Factotum secret RPC
I/O. On supported platforms it also clears temporary stack and register state;
unreachable heap allocations are erased only when the garbage collector
reclaims them. It does not cover the D-Bus library's request and reply handling.
