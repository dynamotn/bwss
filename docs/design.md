# bwss — redesign

This design follows the **dybw data model, version 1.6**
(`docs/data-model.md` in the dybw umbrella repository). That spec is
normative and wins over this document; this document adds the `bwss`
namespace's own rules (its fields are registered in dybw's
`docs/namespaces.md`). A change to a shared rule goes through a dybw ADR,
then the spec, then this document. Section references written "spec §n"
point into the data model.

Since M4 bwss runs on **dybw-core**, the dybw Rust core shared with the
other tools: it brings the crypto (legacy and COSE keys), the API client,
the marker scan, the read and write rules of the spec, the write queue and
the notifications hub. This document says what bwss adds around them: the
Secret Service, the collections, the access control, the device state it
keeps, and the order in which it calls the core (§13).

This document describes bwss rebuilt from scratch around one idea: **a
vault item belongs to the keyring because the user marked it, not because of
where it sits.** It replaces the folder-based design now on the `legacy`
branch (a keyring folder plus `whole_vault`). It is written for whoever
builds it. Choices the author made without the user are marked
*(builder's call, revisable)*.

## 1. Intent

bwss gives Linux the macOS Keychain experience, with Bitwarden as the store.
Every Secret Service client (libsecret and `secret-tool`, Chromium and
Electron, NetworkManager, python `keyring` and `secretstorage`, `oo7`) reads
and writes secrets that live in the user's Bitwarden vault and follow them to
every device.

The redesign exists because the user wants the **whole vault** usable from
apps, without exposing the whole vault to every process on the session bus.
The model is borrowed from the obsidian-keychain-bitwarden plugin, which
solves the same problem for Obsidian:

- any item, in any folder or none, joins the keyring when it carries the
  custom field `bwss:id`;
- unmarked items are never decrypted beyond their field names;
- a changed secret is written back where it was read (spec §6.1), so a
  hand-marked login stays the one source for the browser, the official
  clients and apps; a new secret never lands in a password or notes the
  user owns;
- deleting from an app removes bwss's fields before it ever considers the
  Bitwarden trash.

### Goals

- Read and write marked items wherever they are, with the same rules for
  items bwss created and items the user marked by hand.
- Never lose user data: no app action may overwrite or trash anything the
  user put into an item.
- Keep every decision synced: ids, attributes, collections and "Always
  allow" rules travel inside the item to every device.
- Keep the keychain experience: one unlock, per-app confirmation, offline
  use, automatic sync.

### Non-goals

- Organization items in the first version (see §12 for how they fit
  later). COSE (type 7) accounts and blob ciphers are read and written
  (§8.2).
- Cards, identities and SSH key items.
- A PAM module, the Flatpak secret portal, `ChangeLock`, and aliases other
  than `default`.

### Anti-goals

These would make it a failure even if every test passed:

- Any unmarked item's name, username, URI, password or note reaching the
  bus, the cache in plain text, or a log.
- An app writing outside bwss's fields and the value source of the item
  it read, putting a new secret into a password or notes the user owns, or
  trashing an item that still holds something the user put there.
- Two devices disagreeing on which items exist or what their ids are.

## 2. Vocabulary

| Term | Meaning |
|---|---|
| Marker | A custom field named `bwss:id` with a non-empty value after trimming |
| Marked item | A personal login or secure note, not trashed, carrying a marker |
| bwss field | Any custom field whose name starts with `bwss:` |
| Value source | Where a marked item's secret was read from (§3.2, spec §5) |
| Foreign content | Everything in an item that is not a bwss field (see §5.4), including other tools' fields |
| Keyring folder | The folder new items are created in, `secret-service` by default |

## 3. Item model

### 3.1 Fields

| Field | Kind | Meaning |
|---|---|---|
| `bwss:id` | text | The marker and the item's stable id. bwss generates a UUID (32 hex digits) for items it creates; the user may type any value on items they mark. |
| `bwss:password` | hidden | Holds the secret when the field is present, even empty. New items keep their secret here. |
| `bwss:label` | text | The Secret Service label, when present. Label edits go here. |
| `bwss:attr:<name>` | text | One lookup attribute each: a common field of the data model (spec §3.4), matched exactly in the `bwss` namespace only, values compared without trimming. |
| `bwss:collection` | text | Collection id; absent means `login` (alias `default`). |
| `bwss:content-type` | text | Content type of the secret; absent means `text/plain`. |
| `bwss:encoding` | text | Compared after trimming like `bwss:location`. `base64` when the stored secret is base64 of non-UTF-8 bytes. Valid only with a source bwss owns: `bwss:password`, or the notes with `bwss:location=notes`. |
| `bwss:location` | text | `notes` when bwss itself moved an oversize secret into the notes (§5.2). Compared after trimming: only `notes` is a mark, a blank value counts as absent, anything else skips the item (spec §3.2, ADR 0010, ADR 0014). |
| `bwss:acl` | hidden | Executables allowed without asking, one path per line. |
| `bwss:created` | text | Unix seconds when the item joined the keyring. |

Field names are matched exactly (case-sensitive). If an item carries the
same field twice, the first in field order counts, a write that changes a
value changes only that one, and a write that removes a field removes every
field of that name (spec §3.1, ADR 0014). Every field bwss does not own is kept on write: other
namespaces (`obsidian:*`, the reserved `dybw:*`), fields with no namespace,
and `bwss:` fields this version does not know, so newer versions can add
some.

### 3.2 Reading

For a marked item:

- **Label**: `bwss:label` if non-empty, else the `bwss:id` (ADR 0015).
- **Secret** (spec §5), from the first **present** source:
  1. the `bwss:password` field, when it exists, even with an empty value;
  2. the notes, when `bwss:location=notes`;
  3. `login.password` for a login, the notes for a secure note.

  Then base64-decode when `bwss:encoding=base64`. That is only valid with
  source 1 or 2: an item whose source is its login password or a secure
  note's own text and that carries `bwss:encoding=base64` is invalid. bwss
  skips it, logs it, lists it in `bwss status`, and never decodes the
  user's password (spec §5, ADR 0005). An empty result is a valid
  empty secret. bwss remembers the value source of each item; presence, not
  content, decides step 1, so the source does not change when a value
  becomes empty.
- **Attributes**: the `bwss:attr:*` fields, plus derived attributes that
  let a hand-marked item be found without typing attributes:
  `bwss:id`, `bwss:name` (item name), `bwss:username` and `bwss:uri` (first
  URI), each left out when empty. The `bwss:` prefix keeps ordinary app
  queries (`service=…`) from matching them by accident. A `bwss:attr:` field
  can not override a derived attribute. *(builder's call, revisable)*
- **Created / modified**: `bwss:created` (falling back to `creationDate`)
  and `revisionDate`.

### 3.3 Ids and object paths

- The id is the marker's value, trimmed. It is shared by every device
  because it is stored in the item, and Bitwarden syncs it like any field.
- The D-Bus path element is a **reversible** escape of the id: ASCII letters
  and digits stay, every other byte becomes `_xx` (lowercase hex), and `_`
  itself becomes `_5f`. Two different ids can therefore never share a path.
  UUIDs that bwss generates are unchanged by the escape.
- **Duplicate ids** (the usual cause is "Clone item" in a Bitwarden client,
  which copies the marker), spec §7: a personal item over an organization
  item (once those are read, §12), then the oldest `creationDate` (an item
  without one sorts last), then the lowest cipher id, wins on every
  device. The others are left out of
  the keyring, a warning is logged, and `bwss status` lists them so the
  user can fix them.
- `creationDate` is unauthenticated server data, so a device that already
  binds the id to a cipher (§8.1, the bindings) keeps that cipher while it
  is still marked and readable, even when the order above would pick
  another, and reports the conflict (spec §7, ADR 0019).

### 3.4 Unmarked items

To find markers, bwss decrypts the item key (when the item has one) and the
**names** of the custom fields, nothing else (spec §4). Values, item names,
notes, logins and URIs of unmarked items stay ciphertext in memory and on
disk.

An item bwss cannot inspect (a key it cannot unwrap, field names it cannot
decrypt, a newer ciphertext format, an organization item) is skipped with a
warning but is **not** treated as deleted: if it was in the keyring before
a refresh, it stays there as last read, without `ItemDeleted`, until it can
be read again or the keyring is locked. Marked items of another type
(card, identity, SSH key) are skipped and reported, as are items with a
`bwss:location` or `bwss:encoding` value this version does not know.

**Blob ciphers** (spec §4.2, ADR 0021) keep the whole item in one sealed
`cipher.data`. A personal blob is decrypted whole, in memory, and only its
field names are looked at until the marker is found; an unmarked blob is
wiped at once and nothing of it is logged, cached or kept. A marked blob is
read and written like any other item, its value source inside the blob. A
blob that fails a check is uninspectable, as above. On an account at
security state 2 or higher, a new item is created as a blob, as the
official clients do.

**Required features** (spec §4.1, ADR 0020): an item whose `dybw:requires`
names a `bwss:` or `dybw:` feature this version does not implement is not
used at all, neither read, written nor served as last read, and `bwss
status` lists it as needing a newer bwss. Like an uninspectable item it is
never treated as deleted: its binding stays (§8.1), so no later write or
create takes over its id. Features of other namespaces are ignored.

## 4. Collections

- Membership comes from `bwss:collection`, not from folders. Moving an item
  between folders in Bitwarden changes nothing for apps.
- Collection ids are lowercase. The field value is trimmed and lowercased;
  `default` means `login`. `session` is refused (the item stays in `login`,
  with a warning), because `session` is memory only.
- `login` (alias `default`) always exists. `session` always exists and is
  never stored.
- **Collection registry**: an app can create an empty collection, so
  collections need a record of their own. bwss keeps one secure note in the
  keyring folder, marked `bwss:id=_collections` and `bwss:kind=collections`,
  whose notes hold JSON: `{ "<id>": { "label": "...", "created": <secs> } }`.
  It is never exposed as an item. Unlike other items it is merged, never
  overwritten: several registry notes (two devices creating one while
  apart) are read as the union of their entries, and a write that hits an
  out-of-date rejection is redone on the fresh copy entry by entry. A
  deleted collection stays as `{ "deleted": true }` so a merge does not
  bring it back. *(builder's call, revisable)* The collections shown are the union of
  `login`, the registry and every collection id that marked items use.
  *(builder's call, revisable: the alternative is one sub-folder per
  collection, which is what `legacy` does and what this design moves away
  from.)*
- **Deleting a collection** applies the delete rule (§5.4) to every item in
  it, after authorizing each one, then removes its registry entry. `login`
  and `session` can not be deleted.

## 5. Writing

All writes go through one rule (spec §6.3, invariant 2): **bwss changes
only its own fields and the value source of the item it read.** Everything
else passes through unchanged.

### 5.1 Creating an item

- `CreateItem` makes a **secure note** (spec §6.2) in the keyring folder,
  personal (`organizationId: null`), named after the label, with empty
  notes and no login, and the fields `bwss:id` (new UUID), `bwss:password`
  (hidden, never the notes), `bwss:attr:*`, `bwss:collection` (unless
  `login`), `bwss:label` (unless it is the id), `bwss:content-type` (unless
  `text/plain`), `bwss:acl` (the creator) and `bwss:created`.
- `replace=true` looks for an item in the same collection with exactly the
  same `bwss:attr:*` attributes (derived attributes do not count) and
  updates it instead.
- A `CreateItem` that answered `IsLocked` because the keyring locked in the
  middle of the write has still stored the item; a client that retries with
  `replace=false` after unlocking creates a duplicate.
- The keyring folder is created on first need, matched by exact name; with
  duplicate folder names the lowest id wins.

### 5.2 Changing the secret

- The new value goes back to the **value source** it was read from
  (spec §6.1):
  - `bwss:password`: the field is updated; the login password, the notes
    and the password history are left alone;
  - the notes (`bwss:location=notes`, or a secure note without
    `bwss:password`): the notes are updated;
  - `login.password`: the password is updated the way the official clients
    do it: the old password goes first into `passwordHistory` (at most 5
    entries) and `login.passwordRevisionDate` is set.

  So an app rotating the token of a hand-marked login updates that login,
  and the browser and the official clients see the new value. A user who
  wants an app-only value adds a `bwss:password` field to the item.
- **Binary values** (bytes that are not UTF-8) only go where bwss owns the
  storage (spec §6.1, ADR 0005):
  - when the source is `bwss:password` or bwss's notes, the value is
    stored as base64 with `bwss:encoding=base64`;
  - when the source is the login password or a secure note's own text,
    bwss instead adds a hidden `bwss:password` holding the base64, and
    `bwss:encoding=base64`, and leaves the password, its history and the
    notes untouched. That field is the source from then on (presence
    rule), so later writes, text or binary, go to it. The size rules below
    apply to it: a value too large for the field can only go to the notes
    when they are empty or already hold bwss's secret, which for a
    hand-marked note usually means the write fails.
  - Writing text removes `bwss:encoding`; text keeps going back where it
    was read.
- **Size** (spec §6.4): Bitwarden limits a field value to 5,000 encrypted
  characters, the login password to 5,000 and the notes to 10,000. A
  value that does not fit `login.password` fails. When a value whose
  source is `bwss:password` does not fit the field:
  - if the notes are empty or already hold bwss's secret
    (`bwss:location=notes`), it goes into the notes with
    `bwss:location=notes`, and `bwss:password` is removed;
  - otherwise the write fails with an error: bwss never overwrites notes
    the user wrote.
  - Above 10,000 the write fails.
- **Stale copy** (spec §6.4, ADR 0010): when a write puts a value into
  `bwss:password` and it fits, while the notes carry
  `bwss:location=notes`, bwss clears the notes and removes
  `bwss:location` in the same write, because they hold an older copy of
  its secret.

### 5.3 Changing the label or attributes

- Label: written to `bwss:label`. The item name is left alone, except on
  creation.
- Attributes: the `bwss:attr:*` set is replaced as a whole. Derived
  attributes can not be set.

### 5.4 Deleting an item

1. Remove every bwss field. When `bwss:location=notes`, clear the notes too
   (they hold bwss's secret).
2. If what remains has **no foreign content**, move the item to the
   Bitwarden trash (restorable for 30 days). Otherwise save it, and it
   simply leaves the keyring.

Foreign content (spec §8.2) is any of: a non-empty login username,
password, TOTP or URI; non-empty notes; a custom field of **another
namespace** (for example `obsidian:id`) or with no namespace; an
attachment; a passkey (`login.fido2Credentials`); a non-empty password
history. The item name alone does not count. An item another tool also
marked is therefore never trashed by bwss.

The decision is made against the server's copy, never a stale one:
step 1 is saved first with `lastKnownRevisionDate`, and step 2 looks at
what the server returned (spec §8.2). If the save is rejected as out of
date, bwss refetches and starts over at step 1 (a user edit made elsewhere
in the meantime therefore keeps the item). A delete waiting in the offline
queue is stored as "delete item X", not as "trash X", and runs these same
steps when replayed.

An item bwss created and nobody edited therefore goes to the trash; a login
the user marked by hand keeps its password and only loses its bwss fields.
Removing all bwss fields, not just `bwss:password`, matters: otherwise the
item would stay in the keyring with its old login password and the app
would find it again after "deleting" it.

### 5.5 Passing items through

Every write (spec §6.3) starts from the cipher exactly as the server last
returned it and removes only response-only metadata (`id`, `revisionDate`,
`creationDate`, `deletedDate`, `object`, `edit`, `viewPassword`,
`permissions`, `collectionIds`, `attachments`, `organizationUseTotp`,
`data`). Unknown properties (newer item types, archive state), passkeys,
URIs, TOTP, the folder and other tools' fields survive. It keeps the item
key (`cipher.key`) and encrypts under it, always sends `passwordHistory`
back (the server replaces it with what it receives), and sends
`lastKnownRevisionDate` and `encryptedFor`.

### 5.6 Conflicts

When the server rejects a write as out of date (spec §6.5), bwss refetches
the item and re-applies **its own changes** (never a stale whole body) to
the fresh copy, then retries. Edits made elsewhere to parts bwss is not
changing are never clobbered. Then:

- if the **value source** changed on the server since bwss read it, bwss
  does not overwrite it: the write fails with an error to the app, and the
  next refresh shows the server's value. *(builder's call, revisable:
  Secret Service has no conflict UI, so failing is the only policy offered;
  the spec also allows a user-chosen policy.)*
- `bwss:acl` merges as the union of lines, so an "Always allow" given on
  another device survives;
- other bwss fields changed on both sides take bwss's value;
- the retry is abandoned, with an error to the app, when the fresh copy is
  trashed or deleted, no longer carries the same `bwss:id`, or now has
  notes where bwss meant to put an oversize secret. bwss never re-marks an
  item the user unmarked.

The daemon keeps the item as the backend shows it after the write, merged
values and revoked ACL lines included, never the copy it sent: that copy
would put the old secret or the revoked line back with the next change. A line
that went in a merge also loses its confirmation on this device (§6). After a
write that failed, a cancelled queued change (`bwss answer <id> cancel`) or a
failed pull, the daemon takes over whatever the backend shows differently by
then, without waiting for the next pull.

Inside the daemon, changes take turns: creating, changing and deleting items,
creating and deleting collections, saving an "Always allow" and loading a pull
each hold one lock from reading the keyring to updating it, so none starts
from a copy another one replaces. Items of the session collection have a lock
of their own, so their changes never wait for the server. Such a lock is never
held while the user is asked (access, §6, or the password history, ADR 0016):
the change then starts over from the keyring as it is after the answer, and a
`CreateItem` with `replace` that finds another item by then needs permission
for that one. Reading secrets and locking do not wait for it.

## 6. Access control

- Every read of a secret (`GetSecret(s)`), every change (`SetSecret`,
  `Label`, `Attributes`, `CreateItem` with `replace`) and every delete
  checks the caller's executable against `bwss:acl`. Anyone else gets a
  fail-closed pinentry confirmation: "Allow / Deny", then "Always allow /
  Only this time". Only an explicit OK grants anything.
- **When it is checked.** A change is checked when its turn comes (§5.6), not
  when it arrives: a line that allowed it may have been revoked by the pull it
  waited for. It then needs a line that counts now, or the user's own yes to
  this very request ("Only this time" included), which lasts for that request.
  After a history question it is checked again.
- **Caller identity.** A unique bus name is pinned to the process behind
  it: pid, start time (`/proc/<pid>/stat` field 22) and identity (below).
  The pid comes from `GetConnectionCredentials`: through its `ProcessFD`
  (a pidfd, read via `/proc/self/fdinfo`, which must still name the same
  live process after the reads) when the bus provides one, otherwise from
  `ProcessID`. The pin is taken when the name appears on the bus
  (`NameOwnerChanged` with no old owner), or at its first call if that
  comes first. Every call re-reads all three; any difference (the pid was
  reused, or the process exec'd another binary) makes the caller an
  unknown application. The pin is dropped when the name leaves the bus;
  `reap_departed` sweeps any left behind. Without a pidfd, a pid reused
  between the client's connect and the daemon handling that signal is
  still taken for the new process: a window of one bus round trip.
  When `/proc/self/fdinfo` cannot be read (a non-dumpable daemon has a
  root-owned `/proc/self`, and kernels before about 5.17-5.19 refuse it),
  the pidfd is ignored and the caller is resolved as on a bus without
  `ProcessFD`, by `ProcessID` and the start time; it does not become an
  unknown application. A pidfd that names a gone process still does.
- **Non-dumpable clients.** A client that is not dumpable (gpg-agent,
  sandboxed browsers, anything that called `PR_SET_DUMPABLE 0`) has an
  unreadable `/proc/<pid>/exe`. It is an `(unknown application)`: asked every
  time and never offered Always. This is intended.
- **Identity.** The executable (`/proc/<pid>/exe`, a ` (deleted)` suffix
  dropped), unless it is an interpreter: an executable whose basename is
  `python*`, `perl*`, `ruby*`, `node`, `nodejs`, `deno`, `bun`, `sh`,
  `bash`, `zsh`, `fish`, `dash`, `busybox`, `lua*`, `php*` or `java`.
  An interpreter running a script file is that script. The script is the
  first argument in `/proc/<pid>/cmdline` after the interpreter that is
  not an option, after `--`, or after flags that take no value in that
  interpreter only: python `-u -B -I -O -OO -q -s -S -E`; perl
  `-w -W -X -T -t`; ruby `-w`; sh, bash, zsh, dash `-e -u -x -v`; none for
  node, nodejs, fish, lua and php. A flag plain in one interpreter takes a
  value in another (`ruby -I dir`, `lua -l mod`), so the lists are per
  family. Every argument before the script must be on that list, or a
  `--` where it means "the script follows" (python, perl, ruby, the
  shells, node; not php, where `php --` reads stdin, nor fish or lua).
  Any other argument before it, any argument starting with `+` (`bash +e`,
  `+O name`), or a script name that is exactly `-` (stdin to python,
  perl, ruby and node, even after `--`), starts with `+`, or starts with
  `-` other than after `--`, means no script. `deno`, `bun`, `busybox` and
  `java` (subcommands, applets, `-jar`) never get a script identity. The
  script is resolved against `/proc/<pid>/cwd`, canonicalized, and must be
  an existing regular file. The identity, and
  ACL line, is then `<interpreter>/<script>`: both canonical absolute
  paths joined by one `/`, so the line holds the only `//` (a canonical
  path never contains one); prompts show "`<interpreter>` running
  `<script>`". A script file is treated like an application: "Always
  allow", creator lines and per-device confirmation all apply. This is a
  speed bump, like the executable: the command line is whatever the
  process says it is, so a same-user process can claim any script; and
  the environment can make a granted script run other code
  (`PYTHONPATH` or a `sitecustomize`, `PERL5OPT`, `RUBYOPT`,
  `NODE_OPTIONS`, `BASH_ENV`). A process that rewrites its title, or
  `chdir`s after starting a script given by a relative path, no longer
  resolves to a script file: if that happens after its name was pinned, it
  becomes "(unknown application)", asked every time (Allow / Deny only).
- An identity holding a control character (a newline in a path could
  plant a second `bwss:acl` line) is an unknown application.
- **Unknown applications and interpreters without a script file** (any
  other option, such as `-c`, `-m`, `-e`, `-s`, `-` for stdin, an option
  with a value, or no script argument) are asked every time with "Allow /
  Deny" only, and the prompt says why: a grant would cover every such use.
  No ACL line ever counts for these callers, they never get one when they
  create an item, and the old shared `(unknown application)` line grants
  nothing.
- **Grants are confirmed per device.** "Always allow" appends to
  `bwss:acl` in the item, so it syncs, and a creating app gets the first
  line. But a line counts on a device only once that device confirmed it.
  The set of confirmed lines is device state
  (`$XDG_STATE_HOME/dybw/tools/bwss/acl-confirmed`, mode 0600, never
  synced): tags `HMAC(K, bwss:id ‖ 0x00 ‖ exe)` with
  `K = user_key.derive("acl-confirm")` (MAC half), sealed as a whole under
  `K` as `{ "format": 2, "set": "<EncString>" }`; sealed like the write queue,
  as format 2.
  - A grant made on this device (an "Always allow", or the creator's line)
    is recorded when it is made.
  - A line found in the item but not in the set triggers a one-time
    "Allow `<exe>`, granted on another device?" (Allow / Deny). Allow
    records it; Deny records a denial, so that caller is refused on this
    device without asking until the line changes. Only the user's own
    answer is recorded: a prompt that fails or times out denies that one
    request and records nothing.
  - When a line is gone from the item, so is whatever was recorded about
    it: every keyring rebuild (unlock, a refresh that brings changes)
    keeps only the tags of the (`bwss:id`, line) pairs the items hold, a
    write that finds a line revoked on the server drops its tag, and a call
    by a caller whose line is absent drops its tag too. A line revoked
    elsewhere and added back later is asked about again.
  - A file that is not `format: 2` is set aside. One that cannot be read
    or opened with `K` (another account, damage) reads as empty and is
    never overwritten; decisions then stay in memory until the daemon
    exits, with a warning in the log.
  - The opened set stays in memory while the keyring is unlocked, so a
    check never waits for the vault. Every lock drops it with its key, and
    so does every unlock, before the new items show: a decision under an
    earlier user key never counts.
  - The memory backend's items never leave the daemon, so its lines count
    without confirmation.
- `bwss acl off` disables checks on this device (gnome-keyring
  behaviour); it is device state, never a config key (§10). The `session`
  collection is exempt.
- Labels and attributes of marked items are readable by any process on the
  bus while unlocked; that is how the Secret Service API works. This is why
  marking is opt-in: the user decides which items' metadata apps may see.
- Limits: this is a speed bump, not a sandbox. Same-user processes can
  ptrace each other (§10, §11). Pinning stops pid reuse and an exec after
  the first call, but not a process that connects, forks, and execs an
  allowed binary in the parent before its child's first call: the bus
  still reports the parent, which now runs that binary. A check based on
  the process cannot close this.

## 7. Unlocking, locking and the locked index

Unchanged from `legacy`:

- One Bitwarden master password unlocks everything, through pinentry (3
  attempts) on the first request or `bwss unlock`. Failed CLI unlocks (a
  wrong `--password-stdin`, or a `bwss unlock` prompt that ends locked) are
  delayed 2 s: attempts take turns and the delay never holds the interactive
  unlock. A `--password-stdin` while the keyring is already unlocked
  succeeds at once: the password is not tried, so there is nothing to
  delay. This is a speed bump against other processes of the
  same user, not a defence against one that can also read the bus.
- Per bus client: at most 64 sessions (its oldest is closed first; 4096 in
  all) and 16 outstanding prompts (its oldest
  unstarted one is dismissed). Only the bus name that opened a session may
  close it, and only the bus name that asked for a prompt may start or
  dismiss it (prompt paths are predictable). When a client leaves the bus
  its sessions and prompts are freed. A prompt it already started is
  cancelled too: its action (an item to create, with its secret) is
  dropped, while a password dialog already on screen may still unlock the
  keyring. At the global limit, departed clients are reaped first, then the
  oldest session of the client holding the most is closed.
- Lock on request, after `lock_timeout_minutes` (default 60), and on SIGTERM: keys and
  decrypted items are zeroized, the API session is dropped. A lock always
  reaches the vault, even while an unlock is in flight; an unlock that returns
  after it is dropped, never shown, a pull is given up at once, and a flush
  stops after the write in flight.
  `lock_timeout_minutes = 0` turns off the idle lock only.
- Lock when the machine sleeps or the screen locks (TM-013). bwss listens on
  the system bus to systemd-logind for `Manager.PrepareForSleep(true)` and
  for the `Lock` signal of its own session (found by process id, then by
  `XDG_SESSION_ID`); either one locks the keyring. A daemon that belongs
  to no session (a systemd user unit, the usual install) has no session of
  its own, so it listens to the `Lock` signal of every session and locks
  only when that session's `User` property names its own real uid; the lock
  of another user's session is ignored, but a session whose user cannot be
  read locks (fail closed). A `Lock` is accepted only from logind's
  unique name, because a unicast signal from any local client reaches bwss
  whatever match rule it added. That name is looked up once when bwss starts
  listening and then followed through the bus's `NameOwnerChanged`, so a
  restarted logind is recognised; while logind has no name, session locks
  are ignored, which is logged once. Signals from anyone else are dropped
  with one warning, then at most one count per minute. zbus reads every
  stream and every reply from one socket and stops at a full stream, so a
  flood of spoofed signals left unread would stall it for good. Once
  listening, the listener never waits for the bus: the `User` of a session
  is read in a task of its own, which locks by itself. Setting up does wait
  for replies, one at a time, but never while a stream any client can feed
  sits unread: the lookups of logind's name and of the session come before
  bwss subscribes to logind's signals (the owner changes come from the bus
  itself only), and the sleep signals are read, and lock, while the `Lock`
  subscription waits for its reply. Waking up does not unlock. Without a system bus or
  without logind, bwss logs a warning and goes on. The listener is not tied
  to `lock_timeout_minutes`.
- The locked index (`~/.cache/bwss/locked-index.json`, `"format": 3`)
  keeps, per marked item, its id, its collection and
  SHA-256(salt ‖ name ‖ 0 ‖ value) of each attribute the app set, with a
  random per-install salt, so libsecret can find and unlock a locked item
  after a restart. It covers marked items only.
  - **What it reveals.** Which items exist, in which collection, and the
    non-derived attributes apps set: the salt sits in the same file, so
    anyone who can read it can test guesses of those values offline,
    without the master password (never the secrets). This is accepted
    because locked lookups must work before the first unlock: libsecret
    unlocks only the items a search reported as locked. The long-term
    answer is the `login` protector of dybw ADR 0006 (`pam_bwss`), which
    unlocks at login, before apps search.
  - **Derived attributes stay out by default.** `bwss:id`, `bwss:name`,
    `bwss:username` and `bwss:uri` are the item's name, username, URIs and
    id, guessable offline from such a file. They are not indexed unless
    this device opted in with `bwss derive on` (§10), which keeps
    them in a separate `derived` list per item. While the keyring is
    unlocked they match as always. While it is locked, a search that names
    one of them matches nothing: `SearchItems` returns two empty lists, no
    unlock prompt appears, and `secret-tool lookup bwss:name …` prints
    nothing and fails, as for an unknown item. Searching by an attribute
    the app set (or unlocking first, `bwss unlock`) works.
  - **When it changes.** The daemon reads the device flag at start and at
    every index write (unlock, refresh, any change), so turning it on or
    off takes effect at the latest on the next write. With the flag off, a
    stored `derived` list is dropped from the file at start. An index of
    another format (format 2 mixed derived attributes in) is not read: it
    is replaced at start with an empty one under a new salt, and is
    rebuilt at the next unlock; until then locked lookups find nothing.

## 8. Data model and sync

### 8.1 Data model

Three layers, from the server inward:

```mermaid
flowchart LR
  S[(Bitwarden server<br/>ciphers, folders, profile)]
  C[Vault cache<br/>sync.json: ciphertext]
  M[Marked set<br/>decrypted marked items]
  K[Keyring<br/>D-Bus objects]
  Q[Write queue<br/>queue.json: patches]
  S -- /sync --> C
  C -- scan --> M
  M --> K
  K -- app writes --> P{{Patch}}
  P -- online --> S
  P -- offline --> Q
  Q -- flush --> S
  P -- applied locally --> C
```

**Vault cache** (`~/.cache/bwss/sync.json`, mode 0600). The last `/sync`
response as the server sent it, so everything in it is still ciphertext,
plus the KDF parameters and the account revision date. Every successful
write replaces the cipher it touched with the server's answer. It is the
only copy of the vault on disk and the source for offline unlock.

**Marked set** (memory only, while unlocked). Built by scanning the cache:

```
MarkedItem {
  cipher_id, revision_date        // which server object, which version
  id                              // value of bwss:id
  collection, label, attributes   // explicit bwss:attr:* + derived
  secret: Zeroizing<Vec<u8>>, content_type
  secret_source: Field | BwssNotes | NoteBody | LoginPassword
  secret_mark                     // keyed fingerprint of the decrypted value
  acl: Vec<String>, created, modified
}
duplicates: Vec<(id, cipher_ids)>
registry: BTreeMap<collection id, { label, created, deleted }>
```

`secret_source` records the value source (§3.2), so a write knows which
part it may replace. `secret_mark` is HMAC-SHA256 of
`bwss:id ‖ 0x00 ‖ text` under a key derived from the user key (HKDF,
purpose `value-mark`), where `text` is the value source's **decrypted**
text before any base64 decoding; the Obsidian plugin computes its mark the
same way. A retry can then tell whether the value source changed on the
server (§5.6) without keeping a second copy of the value (spec §10).
The mark is never taken over ciphertext: official clients re-encrypt every
value with a fresh IV on any save, so an unchanged value would look
changed. The id keeps two items holding the same secret from sharing a
mark. A per-cipher scan cache keyed by
`(cipher_id, revision_date)` remembers "unmarked" for ciphers that have not
changed, so a refresh only decrypts field names of changed ciphers.

**Keyring** (memory only). The Secret Service view: collections and items
keyed by `id`, the escaped object paths, and the locked index. It knows
nothing about Bitwarden.

**Patch**: every write, online or queued, is expressed as a change to
bwss's own parts of one item, never as a whole item body:

```
Op =
  | Create  { id, collection, body }            // the full new secure note
  | Patch   { id, base_revision, cipher_id?,
              set: [(field, value, hidden)],    // bwss fields to write
              remove: [field],                  // bwss fields to drop
              acl_add: [line],                  // merged as a union
              value: Keep                       // or write the value source:
                   | Set { source, value, base_mark, owned } }
                                                // §5.2; base_mark detects a
                                                // changed source; owned: an
                                                // earlier binary write made
                                                // bwss:password the source
  | Delete  { id, base_revision, cipher_id? }   // §5.4, decided on replay
  | Registry{ collection, entry }               // merged, §4
```

An op names its item by `id`, not by cipher id, because a queued create
has no cipher id yet. The cipher id is looked up when the op runs. The
optional `cipher_id` on `Patch` and `Delete` records the cipher the op was
read from, as a hint only: when the item cannot be found by `id`, the op
waits only while *that* cipher is still there but cannot be read right now,
and is dropped as gone otherwise. One unreadable item elsewhere in the
vault can therefore never hold up the queue. Ops written without it keep
the older behaviour.

**Write queue** (`~/.local/state/bwss/queue.json`, mode 0600). The ordered
list of ops not yet accepted by the server, sealed as a whole, with this
device's write records (ADR 0016) beside it. The file is format 4:
`{ "format": 4, "user_key_id": "<id>", "count": N, "set": "<EncString>" }`.
The EncString, under the queue key (the user key derived for `"queue"`),
holds `{ "user_key_id", "ops": [core op], "registry": [registry op],
"records": { bwss:id: record } }`: every op with its ids, fields, values,
marks, cipher ids and revision dates. Only the format, the id of the user
key and the number of queued changes are plain, so a queue of another user
key is set aside without being opened (ADR 0023): it is renamed
`queue.<old id>.bak` (numbered, never over an earlier one), and `bwss
status` says how many changes were lost. A set whose own `user_key_id`
differs from the header's or the unlocked key's does not open.

The item bindings (ADR 0019, `tool-state/core/bindings`) map each
`bwss:id` to the cipher this device last served for it. They are the
device's base for the server integrity checks: a duplicate keeps its bound
cipher (§3.3), a cipher sent older than the cached copy is held back as a
rollback (§8.2), and an item that is present but cannot be used now
(uninspectable, or held by `dybw:requires`) stays bound, so its id is not
cleared or taken by another cipher. They are sealed with a
key of their own, the user key derived for `"bindings"`, so neither file
can pass for the other. Bindings an older build sealed with the queue key
are read once, when they hold at least one binding, and sealed again.

The user key itself must not open the queue: a process of the same user
that can create an item gets text of its choice encrypted under the user
key (new ciphers have no item key, so their field values are), and could
copy that into `queue.json` as forged ops that bypass the ACL when they are
replayed. Older bwss sealed the queue that way, as format 2, so there is a
one-time migration window, closed by the device flag
`$XDG_STATE_HOME/dybw/tools/bwss/queue-key-migrated`:

- While the flag is absent, a format-2 queue is opened with the user key at
  unlock, migrated to format 4 at once, and the flag is set. If that
  fails, the file stays as it was and the window stays open for the next
  unlock.
- A format-3 queue (bwss's own ops under the queue key) is migrated the
  same way: every op in order becomes the core's (a create its new item,
  named and laid out as bwss always wrote it; ACL lines a line append to
  `bwss:acl`), registry ops stay bwss's, and the write records kept in
  `state/write-records` move into the file. A non-empty old file is kept as
  `queue.json.v3.bak` until a flush sends or drops one of its changes.
- The flag is also set when the daemon starts, or a queue is loaded, with
  no queue file, and when a format-3 or format-4 queue opens with the queue
  key.
- Once it is set, a format-2 queue, or any queue that does not open with
  the queue key, is renamed `queue.json.unsealable` with a warning, never
  deleted, and its ops are not replayed.

A same-user process that deletes the flag reopens the window. Like the
other same-user checks (R13), this is a speed bump, not a boundary.

The queue, the cache and the locked
index are device state (spec §10): they are never synced or copied to
another device. A queued op is applied to the cache right away, so reads on
this device see it before the server does.

**Locked index** (`~/.cache/bwss/locked-index.json`), as in §7.

### 8.2 Unlocking

1. Online, through dybw-core's `profile` unlock: prelogin, API-key login,
   `GET /sync`, then the master key derived with the KDF parameters that
   come with the key they open (`userDecryption.masterPasswordUnlock` when
   the server sends it, prelogin otherwise; ADR 0022), and the user key
   opened with it. Legacy (AES-CBC with HMAC) and COSE (XChaCha20-Poly1305)
   user keys both open. Only `Unlocked.sync` is saved as the cache.
2. Offline, when step 1 fails transiently (connection errors, 429, 5xx):
   the core's `unlock_cached` opens the cache instead, with the same checks.
   The password check is identical (the protected user key must open).
3. Device state checked on every unlock (spec §10):
   - the **KDF pin** (ADR 0017): parameters weaker than the ones this
     device pinned stop the unlock; `bwss kdf accept` shows them in the
     pinentry and accepts them once confirmed. Parameters below the floors
     for a new pin unlock with a warning in `bwss status`;
   - the **security state** (ADR 0019): on a v2 account a version older
     than the highest one seen stops the unlock until `bwss security accept
     <version>`;
   - the **user key id** (ADR 0023): a queue or ACL confirmation sealed for
     another user key is set aside, never opened (§8.1);
   - **rollbacks** (ADR 0019): a bound cipher the server sends older than
     the offline copy keeps the copy; `bwss status` lists it, and `bwss sync
     --accept-rollback` takes the server's versions of exactly those ciphers
     in the next sync. With bindings from an earlier unlock but no readable
     offline copy there is nothing to compare, and `bwss status` says that
     rollback protection was off for this unlock.
4. Load the queue (format 4) and re-apply every queued op to the loaded
   cache, so pending writes stay visible.
5. Scan (dybw-core): for every personal login or secure note not in the
   trash, decrypt the item key and the field names (a blob whole, §3.4);
   for marked ones, decrypt the rest and build a `MarkedItem`. Resolve
   duplicate ids (§3.3). Read the registry, which stays bwss's own.
6. Build the keyring and the locked index, write the bindings, flush the
   queue, and start following the notifications hub (§8.4).

bwss's own keys come from the user key through the core's
`derive_bwss(purpose)` (ADR 0023): `"queue"` (the queue and the write
records), `"bindings"`, and `"acl-confirm"` (§6). For a legacy key they are
the same bytes as before, so existing files keep working; for a COSE key
they are derived from the key's own PRK.

### 8.3 Writing

```mermaid
sequenceDiagram
  participant A as App
  participant D as bwss
  participant S as Server
  A->>D: SetSecret / Label / Attributes / Delete / CreateItem
  D->>D: authorize (§6), build op
  D->>S: PUT/POST with lastKnownRevisionDate
  alt accepted
    S-->>D: new cipher
    D->>D: replace cipher in cache, rescan it, emit signal
  else out of date
    D->>S: GET /ciphers/{id}
    D->>D: abort checks (§5.6), re-apply op to fresh copy
    D->>S: PUT again (at most 3 attempts)
  else transient failure
    D->>D: append op to queue, apply to cache, emit signal
  end
  D-->>A: result
```

- Applying an op always means: take the current copy of the cipher (the
  server's on retry or flush, the cache's when queuing), run the abort
  checks (including the `base_mark` check on the value source), apply the
  op's field changes and merges (`bwss:acl` union, registry union), write
  the value source with password history when it is the login password,
  and send the result.
- Order is kept per item. A live op queues when an op of the same item is
  already queued, when that item's rollback is held, or when nothing can be
  sent at all; other items' writes go on. A collection registry change
  queues only behind a queued registry change.
  The flush keeps order per item too (dybw-core's queue): an item that has to
  wait (it cannot be read now, keeps changing, or waits for an answer)
  keeps its ops queued in order, and the other items' ops go on. A cause
  every op shares (the network, the login, the clock) stops the flush, and
  so does a lock, after the op in flight. `queue.json` is saved after every
  op, so an op the server took is never replayed.
  Collection registry changes are replayed after the item ops, in order.
- Writes go through dybw-core (`sync::{update, create, delete}` live,
  `sync::{enqueue, flush_until}` queued). ACL lines are a `bwss:acl` line
  union (`append_lines`), so a retry after an out-of-date answer keeps the
  lines another device added.
- ADR 0016: before a write to a login password that is the first from this
  device, or that would push out of a full history a password this device
  did not write, bwss asks. A live write asks through the pinentry (write
  to the login, keep the app's value separate, cancel); a queued one waits,
  `bwss status` lists it and `bwss answer <id> login|separate|cancel`
  answers it. The command line is no consent: the daemon puts the same
  question in its own pinentry, and applies `login` or `separate` only when
  the user gives that answer there. `cancel` drops only the value change,
  with no prompt; the item's other queued changes stay. What this device wrote to each login password is kept,
  sealed with the queue key, beside the queue.
- ADR 0019: an op for an item whose server copy is held back as a rollback
  waits, queued and listed, until the rollback is accepted or the server
  moves forward; it is never sent over the older copy.
- A `Delete` saves the stripped item first and trashes it only if the
  server's answer holds no foreign content (§5.4).
- A permanent error (4xx other than out-of-date and 429) drops the op,
  logs it and rescans the item from the server, so the local view returns
  to the truth.

### 8.4 Refreshing

Every `sync_interval_seconds` (default 300), on `bwss sync`, right after
an unlock, and two seconds after the notifications hub reports a change
(every report within those two seconds folds into the one refresh). While
unlocked, and unless `[bwss] notifications = false`, the vault worker keeps
one connection to the server's hub (SignalR over a WebSocket, dybw-core's
`api::hub`, which skips this device's own changes and paces reconnects); a
lock closes it. A notification only triggers this refresh, it is never read
for content, so the timer stays the fallback when the hub is down. The hub
URL carries the access token and is never logged; tungstenite, which traces
the raw handshake, logs at info and above only, whatever `BWSS_LOG` says.

1. Flush the queue (§8.3). A transient failure stops the flush; the rest
   stays queued. When the flush sent anything, the vault is read again.
2. `GET /accounts/revision-date`. If it equals the cached one, stop here.
   *(builder's call, revisable: this saves a full `/sync` on most ticks.)*
3. `GET /sync` (up to 300 s while data keeps coming, any other request 30 s in
   all: a write in flight outlives a lock), replace the cache, re-apply ops still queued.
4. Rescan, only changed ciphers (§8.1), and diff the marked set by `id`:
   - new id: `ItemCreated` (this includes an item the user just marked);
   - id gone: `ItemDeleted` (unmarked, trashed or deleted elsewhere), but
     not for an item that became uninspectable (§3.4);
   - same id, new revision: `ItemChanged`;
   - collections appearing or disappearing: `CollectionCreated` /
     `CollectionDeleted`.
5. Rewrite the locked index.

No sync happens while locked: the user key and the API token are gone.

### 8.5 Across devices

- Everything apps can see lives in the item: id, label, attributes,
  collection, content type, ACL, and the secret. Two devices that have
  both synced therefore show the same keyring.
- Until the next refresh, a device does not see another device's changes:
  a few seconds with the notifications hub, up to `sync_interval_seconds`
  without it.
- Two devices creating the same item while apart produce two items with
  different ids, and apps searching by attributes see two matches. bwss
  does not merge them; `bwss status` lists items with identical collection
  and `bwss:attr:*` sets.
- Concurrent edits of the same item merge field by field (§5.6); the
  registry and `bwss:acl` merge as unions; a value source changed on both
  sides fails the app's write rather than overwriting.
- The mass-clear guard of spec §10 applies to tools that keep local
  copies of values. bwss keeps none (it reads values from the encrypted
  vault cache), so per the spec it has nothing to clear and nothing to
  guard: an item leaving the keyring is still in Bitwarden.

## 9. Sessions, prompts and the bus

Unchanged from `legacy`: `plain` and `dh-ietf1024-sha256-aes128-cbc-pkcs7`
sessions owned by the opening bus name (at most 4,096); pinentry over
Assuan with 120 s timeouts; `Prompt.Completed` carries a result of the
success type even when dismissed; the control interface
`io.github.dynamotn.bwss.Control1`.

Bus names. The daemon must be the primary owner of both
`io.github.dynamotn.bwss` and `org.freedesktop.secrets`, or it exits with an
error naming the current owner's executable and pid, after releasing a name
it already took. Both are requested with `DO_NOT_QUEUE` and without
`ALLOW_REPLACEMENT`, so no other client can take them over with
`REPLACE_EXISTING`. `--replace` adds `REPLACE_EXISTING` for
`org.freedesktop.secrets` only, to take over from another provider that
allows it; the control name is claimed first and never replaced, since
whoever holds it would receive `bwss unlock --password-stdin`.

Control methods: `UnlockInteractive() -> b` (the daemon prompts through its
own pinentry, so no password crosses the bus; throttled like a failed
password, which Secret Service prompts (`Service.Unlock` then `Prompt`) are not), `UnlockWithPassword(s)`, `Lock()`, `Sync()` and
`Status() -> (b, u, s)`.

Object tree. zbus keeps its object tree locked for the whole of a property Get
or Set, and a setter of `Label` or `Attributes` can wait for the user (§6), for
a pull that holds the change lock (§5.6) or for the server. So:

- Nothing a property needs may wait for the tree. Every change of the keyring
  leaves what to export and signal in one queue, in the order of the changes;
  creating, deleting and refreshing wait until it is worked off, changing an
  item does not, so its reply can come before `ItemChanged`. Nor does "Always
  allow", which signals `ItemChanged` when its write brought back an item that
  differs from the one served before.
- Interface methods never take `&mut self`: zbus locks that interface for it
  alone, which a method of the same object that waits for the tree never lets go.
- Adding or removing an object never stands in line for the tree, where it would
  hold up every later call: it tries for 50 ms, then lets the calls through for 200 ms.
  One change tries at a time, the others wait for their turn: many trying one
  after another would leave the calls no gap. A try may be given up only while
  zbus's `object-manager` feature is off.
- What still waits for such a setter to end: calls that need a new object or
  remove one (`OpenSession`, `CreateItem`, `CreateCollection`, deleting, a new
  prompt). Everything else is answered. A lock waits at most one second for the
  bus, after everything is locked, and so do a shutdown and an unlock, which
  can then end before the objects of new items are there.

`UnlockWithPassword` is refused, before the password is tried, unless the
caller (identified as in §6) runs the daemon's own executable
(`current_exe()`, canonical paths, ` (deleted)` ignored): it exists for
`bwss unlock --password-stdin` only. This is a speed bump with the
same-user limits of §10: a process of the user can exec the bwss binary or
ptrace it.

## 10. Configuration and CLI

bwss reads the file every dybw tool shares, `$XDG_CONFIG_HOME/dybw/config.toml`
(dybw ADR 0008, profiles §1). It has no file of its own.

```toml
default = "personal"

lock_timeout_minutes = 60        # shared by every profile
sync_interval_seconds = 300
pinentry = "pinentry-gnome3"

[profiles.personal]
server_url = "https://vault.bitwarden.com"
email = "you@example.com"

[bwss]
profile = "personal"             # default: `default`
folder = "secret-service"        # where new items are created
backend = "bitwarden"            # or "memory" (with memory_password) for tests and demos
notifications = true             # follow the server's notifications hub (§8.4)
```

- **One profile.** bwss serves `[bwss] profile`, or the file's `default`.
  The account (`server_url`, `email`) comes from that profile.
  `lock_timeout_minutes`, `sync_interval_seconds` and `pinentry` resolve
  from the profile, then the top level, then the built-in default (60,
  300, `pinentry`). `auth` must resolve to `"api-key"`, the only login bwss
  has. The memory backend needs no profile.
- **Validation.** bwss checks the top level and the profile it serves
  against the key registry of profiles §1, and `[bwss]` against its five
  keys (`profile`, `folder`, `backend`, `memory_password`,
  `notifications`). An unknown key
  there is an error, and so is a shared key (`default`,
  `clipboard_clear_seconds`) inside a profile. Every other table
  (`[ssh_agent]`, `[obsidian]`, other profiles, a newer tool's section) is
  ignored, whatever it holds. The registry is a test fixture
  (`tests/fixtures/config-registry.toml`) that mirrors the table in dybw.
- **Nothing in the file weakens a check**, because it may be synced:
  - an `acl` key at the top level, in the served profile or in `[bwss]` is
    an error (other tools' tables are theirs). Turning the ACL off is device
    state: `bwss acl off` (asked on the terminal, refused when stdin is not
    one) creates `$XDG_STATE_HOME/dybw/tools/bwss/acl-off`, and `bwss acl
    on` removes it. The daemon reads it at start. The confirmation stops a
    synced file or a script without a terminal from turning the ACL off; it
    is a speed bump, not a defence against local malware, which can create
    the file itself.
  - `index_derived_attributes` in `[bwss]` is an error that names `bwss
    derive on`. Showing derived attributes to apps and putting them in the
    locked index (§7, ADR 0015) is device state: `bwss derive on` (asked on
    the terminal, saying that names, usernames and URIs become visible to
    apps and guessable offline from `~/.cache`; refused when stdin is not
    one) creates `$XDG_STATE_HOME/dybw/tools/bwss/derive-on`, and `bwss
    derive off` (no question) removes it; a running daemon rebuilds at once.
    `bwss index derived on | off` is a deprecated alias, and the old
    `index-derived` flag is read once as `derive-on`.
  - `pinentry` is resolved to an absolute path: a bare name through `PATH`,
    then every symlink (`canonicalize`). bwss runs that resolved path. It is
    accepted, and the daemon logs which rule accepted it, when either
    - neither the program nor any directory above it, up to `/`, is
      writable by the user (owned by them, writable by a group they are in
      or by anyone). A sticky, world-writable directory such as `/tmp`
      does not count when it is owned by someone else and the entry below
      it is not the user's either. Checking every ancestor is stricter than
      the ADR (controller ruling R14); or
    - the install-prefix rule (the Homebrew case; controller ruling R15,
      which matches ADR 0008) applies, which needs all of:
      - bwss's own resolved executable is writable by the user, so a
        pinentry beside it adds nothing an attacker could not already do
        by replacing bwss (a root-owned `/usr/bin/bwss` never needs this
        rule);
      - the prefix is the parent of a `Cellar` directory in that path (a
        Homebrew keg: `/opt/homebrew` for
        `/opt/homebrew/Cellar/bwss/1.0/bin/bwss`), otherwise the
        executable's grandparent;
      - the prefix is not `/`, not `$HOME`, not above `$HOME` and not
        inside it (so `~/.cargo`, `~/.local` and `~/bin` never qualify);
      - the pinentry lies in `<prefix>/bin`, `<prefix>/sbin`,
        `<prefix>/opt/*/bin` or `<prefix>/Cellar/*/*/bin`.

      The refusal names the condition that failed.

    Otherwise the daemon refuses to start. The rule is checked again right
    before every pinentry start, which is refused if it no longer holds.
  - bwss never runs as root (every command refuses uid 0): it holds one
    user's vault, and root can write every path, so the pinentry rule
    could never hold.
- **The API key** lives in `$XDG_STATE_HOME/dybw/profiles/<profile>/credentials`
  (TOML with exactly `identity_origin`, `client_id`, `client_secret`; an
  unknown or missing key is an error), mode 0600,
  shared with the dybw CLI. It must be a regular file owned by the user,
  not a link. `identity_origin` is the `scheme://host[:port]` of the
  identity URL it was entered for. When the profile's server resolves to
  another origin, the daemon refuses to start and asks for `bwss login`;
  the stored key is kept, not cleared. `Api::login` checks the same binding
  before every token request.
- **Device id:** `$XDG_STATE_HOME/dybw/profiles/<profile>/devices/bwss`.
  The cache (`$XDG_CACHE_HOME/bwss`), the queue (`$XDG_STATE_HOME/bwss`) and
  the locked index keep their paths. The daemon creates these directories,
  or tightens them, to 0700.
- **Migration.** When `~/.config/bwss/config.toml` exists and the dybw file
  has no `[bwss]`, every command that reads the config stops and names
  `bwss config migrate`. That command reuses a profile with the same server
  and email or adds `[profiles.bwss]`; moves `folder` and `backend` (and
  `memory_password` for the memory backend) into `[bwss]`; turns a non-zero
  `idle_lock_minutes` into a `lock_timeout_minutes` override and a
  `prompter` into a `pinentry` override, after checking it as above;
  makes `acl = "off"` device state only if the user confirms it on the
  terminal; moves the API key (bound to the profile's origin) and the
  device id. It edits the dybw file as text, so comments survive, and
  writes nothing unless the result passes validation. Old files are renamed
  `*.migrated`, never deleted.

```
bwss daemon [--replace]
bwss unlock [--password-stdin]
bwss lock | sync | status
bwss login --client-id ID [--client-secret-stdin]
bwss acl off | on
bwss derive on | off          (alias: bwss index derived on | off)
bwss config migrate
bwss kdf accept
bwss security accept VERSION
```

`bwss unlock` calls `UnlockInteractive`: the daemon shows the pinentry and
no password crosses the bus. This is the safe way to unlock.

`--password-stdin` is for login hooks that accept the risk below: the
password crosses the session bus, and the owner check is best effort. Plain
`bwss unlock` stays the default and documented path. Before sending the
password the CLI resolves the owner of `io.github.dynamotn.bwss`
(`GetNameOwner`, `GetConnectionUnixProcessID`) and refuses, naming what
failed, unless all of these hold:

- the real uid in `/proc/<pid>/status` is the CLI's own;
- `argv[0]` of `/proc/<pid>/cmdline` canonicalizes to the CLI's own
  `current_exe()` (a bare name is looked up in `PATH`; a ` (deleted)` suffix
  from an upgrade is ignored) and the command line is
  `<bwss> daemon [--replace]`;
- the start time in `/proc/<pid>/stat` is the same before and after those
  checks, so a pid reused in between is caught.

The daemon is not dumpable (§11), so `/proc/<pid>/exe` is unreadable for
other processes and the check uses the command line instead. That is weaker
against `argv[0]` spoofing, and it is accepted: a same-uid process that
forks and execs the real binary defeats any pid check anyway (R13). The call
then goes to that unique name, so the owner cannot change in between. The
command line matters because the bus reports the pid of whoever opened the
connection: a squatter can fork, keep the connection in the child and exec a
blocking `bwss unlock` in the parent. Without `/proc` (non-Linux),
`--password-stdin` is refused. The CLI and the daemon must be the same
installed file. A relative `argv[0]` containing a slash is resolved against
the CLI's cwd, because the daemon's cwd is unreadable, so `./bwss daemon` is
refused unless the CLI runs from the same directory. Failing closed is intended.

What the owner check stops: a squatter that is not running bwss, and the
fork form that execs `bwss unlock`. What it cannot stop: a process of the
same user that forks, keeps the name in the child and execs a real
`bwss daemon` in the parent (pointed at another bus, hung before it claims
its names, or stopped with SIGSTOP), so that the user, `argv[0]` and the
command line all pass; or one that can ptrace the daemon or the CLI. A check based on
the pid cannot close this. Processes of the same user are not a security
boundary for `--password-stdin`.

`bwss status` additionally reports duplicate ids and likely duplicate items
(§3.3, §8), by id and label only, never secrets.

## 11. Security model

| Asset | Protection |
|---|---|
| Unmarked items | Only field names are decrypted; nothing reaches the bus, the index or logs |
| Marked items' metadata | On the bus while unlocked, by the user's choice (marking) |
| Secrets | ACL plus fail-closed confirmation; DH-AES sessions on the bus |
| User data in marked items | Writes touch bwss fields and the value source only; a new secret never goes into the user's password or notes; trash only when no foreign content (other tools' fields included) is left |
| Master password, user key | Local only, zeroized, dropped on lock |
| API key | 0600 regular file owned by the user, bound to its identity origin and never sent to another; https only except loopback, redirects disabled |
| Settings that weaken a check | Never read from the synced config file: ACL off is device state, `pinentry` must be a program the user cannot replace or one under bwss's own prefix (§10); bwss refuses to run as root |
| Disk | Bitwarden ciphertext only (cache; queue, bindings and ACL confirmations each under their own key derived from the user key, ADR 0023); hashed locked index without derived attributes unless this device opted in (§7) |
| Server input | KDF bounds, MAC checked before decrypt, response bodies capped at 256 MiB while they are read, error text stripped of control characters (ANSI escapes included) and invisible format characters, then clipped |
| A hostile or restored server | Device state it cannot rewrite (§8.2): the KDF pin (ADR 0017), the highest security state version, rollbacks held back and bound duplicates kept (ADR 0019); items needing a newer bwss are left alone (ADR 0020); the hub's notifications only trigger a sync and are never read for content |
| Prompt text | The caller's path and the item label are shown on one line: line breaks, other control characters and invisible format characters (category Cf, bidi overrides and isolates included, and U+2028/U+2029) become U+FFFD |

Notes:

- The marker is ciphertext under the user key, so the server can not mark
  a personal item on its own. (For organization items it could, through
  any member with write access; see §12.)
- bwss holds the security invariants of spec §11 as written there.
- Process hardening (Linux, at daemon start): no core dump
  (`RLIMIT_CORE` 0) and not dumpable (`prctl(PR_SET_DUMPABLE, 0)`), so a
  crash or an unprivileged attach does not write keys to disk. A failure is
  logged and does not stop the daemon. `mlock` is not used: the keys are
  zeroized on lock rather than pinned, locking memory needs an
  `RLIMIT_MEMLOCK` that desktop users usually do not have, and it would not
  stop a same-user attacker who can already read the process (controller
  ruling, TM-013).
- The bus names are never replaceable. Plain `bwss unlock` keeps the
  password inside the daemon and is the safe path. `bwss unlock
  --password-stdin` sends it only to a `bwss daemon` process running the
  CLI's own file by `argv[0]` (§10). That stops look-alike services that are not bwss,
  but not a process of the same user that forks and execs a real
  `bwss daemon`, nor one that can ptrace. Same-user processes are not a
  security boundary for `--password-stdin`.
- `bwss:acl` comes from the item, and anyone who can edit the item in
  Bitwarden can add a line. A line counts on a device only after that
  device granted or confirmed it (§6), so a line slipped in elsewhere
  asks first.

## 12. Later: organization items

Left out of the first version. When they arrive, bwss adopts spec §9 as
written; in bwss's terms:

- Organization keys are RSA-OAEP encrypted to the user's public key; the
  private key is in `profile.privateKey`, encrypted with the user key. Use
  an RSA implementation without RUSTSEC-2023-0071 (for example
  `aws-lc-rs`), not the `rsa` crate.
- Opt-in in the config, per organization later.
- A personal item always wins over an organization item with the same id
  (§3.3).
- **Claims**: an organization item claiming a `bwss:id` the device already
  knows (a base entry or a keyring item with that id, even with the same
  value) is shown to apps only after the user confirms it through
  pinentry. Only an id new to the device is taken without asking. This
  needs a device-local base (cipher id, revision, value mark per id),
  never synced.
- bwss never writes an app's value into an organization item unless the
  base already binds the id to that cipher. Declining a claim keeps the
  local value as a new personal item (§5.1), which then wins.
- Items with `edit: false` are read-only to apps; items with
  `viewPassword: false` are skipped.
- `bwss:acl` on an organization item grants nothing without a local
  confirmation.
- **A binding is pull-only until the user confirms a write** (spec §9,
  ADR 0009). This holds for a binding made by a silent pull and for one
  made by a confirmed claim.
- **The first write of a local value into an organization item needs a
  pinentry confirmation** that names the organization (its name from the
  sync profile, or its id). The app's write waits for the answer and
  fails when the user declines. The confirmation belongs to one cipher
  and is stored in that id's entry of the device-local base; a different
  cipher, for example after a new claim, starts without one.
- `CreateItem(replace=true)` never writes into an organization item
  without that confirmation (TM-004). An item with `edit: false` is
  reported as not uploaded and never asked about.

## 13. Architecture

The module split of `legacy` is kept, with dybw-core underneath since M4.

dybw-core's futures are not `Send`, so every core object lives on one
**vault worker** thread (`backend/worker.rs`): a `current_thread` runtime
and a `LocalSet` that own the `Bitwarden` backend, its client, keys,
queue and hub task. The D-Bus side reaches it through `WorkerHandle`, which
is `Send + Sync` and sends one command per `Backend` method; only `Send`
reply data comes back. Each command runs as a task of its own, so a `lock`
is handled between two awaits of a running unlock or flush. A command that
panics fails its call, the vault is locked, and the worker goes on; if that
lock fails, the worker stops, and every later call fails. Either way the
daemon hears of it (a watch channel the worker marks, and which closes when
the worker stops) and locks its keyring, so the secrets it holds are no
longer served.

| Module | Change from `legacy` |
|---|---|
| `bw/*` | Removed (M4): the crypto, the API client, the marker scan, the read and write rules of §3 and §5, the foreign-content check and the field-level re-apply on conflict come from dybw-core; `core_ports/` gives the core its ports and `backend/worker.rs` hosts it |
| `backend/bitwarden.rs` | Snapshot built from marked items and the collection registry over the core's scan; unlock, device-state checks, bindings and rollbacks, the hub task; no sub-folders, no `whole_vault`, no `vault-acl` |
| `backend/runner.rs`, `backend/ops.rs` | bwss's write plan over the core's writer and queue; the registry ops; the format 4 queue file and its migrations |
| `backend/worker.rs` | The vault worker thread (above) |
| `core_ports/` | The core's ports: HTTP (reqwest, rustls, no redirects, capped bodies), storage (`tool-state/core/`), clock, random, Argon2id on the blocking pool, and the hub's WebSocket (tokio-tungstenite, rustls) |
| `model.rs` | No `read_only`; reversible path escape |
| `daemon.rs`, `dbus.rs` | No `vault` collection or read-only checks; delete calls the §5.4 rule |
| `acl.rs`, `acl_confirm.rs` | Caller identity pinned per bus name; interpreter detection; the device-local confirmation set (§6) |
| `config.rs`, `migrate.rs` | The shared dybw file (§10): registry validation, profile resolution, the `pinentry` rule, origin-bound credentials, `bwss config migrate` |
| `keyring.rs` | Derived attributes stay out of the locked index unless `bwss derive on` (ADR 0015); `bwss:id` is always indexed |
| `session.rs`, `prompter.rs`, `fsutil.rs`, `main.rs` | Unchanged apart from removing `whole_vault`; `main.rs` adds `bwss acl`, `bwss derive`, `bwss config migrate`, `bwss kdf accept` (ADR 0017), `bwss security accept` (ADR 0019), `bwss answer` (ADR 0016) and `bwss sync --accept-rollback` (ADR 0019) |

## 14. Compatibility with `legacy`

None for vault items, by decision: there is no special case for items or
cache files that the folder-based bwss (branch `legacy`) wrote. Its config
file is migrated like any older bwss config, with `bwss config migrate`
(§10).

- Items `legacy` created carry `bwss:id`, so they are simply marked items
  under the rules above. Their secret is read from `login.password` or the
  notes, and an app's next write goes back there (with password history
  for a login). Their password or notes count as foreign content, so a
  delete strips the bwss fields and keeps the item. Users who want a clean
  start delete those items, or their bwss fields, by hand.
- Collections `legacy` built from sub-folders are not recognised; their
  items show up in `login` until they get `bwss:collection`.
- `whole_vault` is an unknown key of the old `~/.config/bwss/config.toml`,
  so `bwss config migrate` refuses that file until the key is removed.
- The cache, queue and locked index keep their paths but carry
  `"format": 2`. A file without it (left by `legacy`) is not read: the
  cache and the index are rebuilt, and a queue is renamed
  `queue.json.legacy` with a warning, never replayed. `vault-acl` is not
  read.

## 15. Verification

- **Unit tests** for each rule here, in particular:
  - reading precedence (label, secret), including a present but empty
    `bwss:password` and a duplicated field (the first counts), derived
    attributes;
  - unmarked items: only field names decrypted (assert that decrypting the
    name, notes or login of an unmarked cipher never happens, for example
    with a counting key in tests);
  - path escape is reversible and collision-free;
  - duplicate ids resolved the same way regardless of order;
  - write-back to each value source: `bwss:password`, bwss's notes, a
    note's text, the login password with history (at most 5) and
    `passwordRevisionDate`; everything else, `obsidian:*` and `dybw:*`
    fields included, untouched; a new item never uses the notes; size
    fallback to notes and its refusal when the notes hold user text;
  - binary values (ADR 0005): a binary write to a hand-marked login
    creates a hidden `bwss:password` with `bwss:encoding=base64` and
    leaves `login.password` and its history unchanged; the same on a
    hand-marked note leaves its text unchanged; a later text write goes to
    that field and removes `bwss:encoding`; an item whose source is the
    login password (or a note's text) and that carries
    `bwss:encoding=base64` is skipped and reported, never decoded;
  - delete: trash versus strip, for each kind of foreign content,
    including another namespace's marker;
  - conflict re-apply keeps a concurrent foreign edit, and fails when the
    value source changed;
  - an uninspectable item is not reported deleted;
  - the collection registry round trip.
- **End-to-end** (pytest under `dbus-run-session`, against Vaultwarden,
  checked by the independent Python client in `tests/e2e/bwclient.py`):
  - an item marked by the other client appears after `bwss sync`, findable
    by `bwss:name`; an app write on that login updates its password, with
    the old one in the history, and the other client sees it;
  - a login with a `bwss:password` field: the app write lands in the
    field and the login password stays;
  - a binary secret stored on a hand-marked login lands in a new
    `bwss:password`, and the other client still sees the old login
    password with an unchanged history;
  - an item carrying both `bwss:id` and `obsidian:id` is not trashed by a
    delete;
  - deleting a hand-marked login strips bwss fields and keeps the item;
    deleting an item bwss created trashes it;
  - unmarking in the other client removes it from the keyring;
  - a cloned item does not change which item apps see;
  - all existing scenarios from `legacy` (unlock, ACL, offline queue,
    locked index, collections, sessions).
- **Conformance vectors** (`cargo test --features vectors vectors::`, with
  `DYBW_VECTORS_DIR`): dybw-core's read, write and sync vectors run through
  bwss's glue; the only failures allowed are listed in
  `tests/vectors-expected-failures.txt`.
- `cargo fmt --check`, `cargo clippy --locked --all-targets`,
  `cargo test --locked`, the ignored perf test, `cargo audit`, the MSRV
  check, and `scripts/coverage.sh`: 100% line coverage of `src/`, unit and
  end-to-end combined.

## 16. Left to the builder

- Internal structure inside each module, error types, log wording.
- Exact layout of `bwss status` output.
- Whether to port code from `legacy` or rewrite it, module by module.
