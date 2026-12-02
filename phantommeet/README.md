# PhantomMeet

PhantomMeet adds meeting workflows to [PhantomOrg](../phantomorg/) personas.
It provisions persona tools and meeting instructions, records verified meeting
orders, and integrates with a self-hosted Jitsi deployment for scheduled access,
moderation, and post-meeting work.

| Capability | What it provides |
| --- | --- |
| Scheduled invitations | Verified meeting orders, a shared agenda, and proposed alternatives when a slot is occupied |
| Attendee and moderator access | A common participant link and moderator access through a configured, verified route |
| Persona participation | Text participation through PhantomBridge, with presenter functions on equipped deployments |
| Presenter catalogs | Scoped upload, reuse, and deletion of meeting media |
| Recording and follow-up | Optional recording, transcription, summaries, and artifact delivery through the deployment's integrations |

Read the [meeting workflow](docs/meeting-workflow.md) for the human experience or
[scheduled access](docs/scheduled-access.md) to provision the server components.

## Install and preview

Run these commands from the `phantommeet/` directory in the repository. The CLI
requires Python 3.10 or later. The generated shell tools require Bash. The
scheduled order delegate and organizer service require Linux.
Use a Linux checkout to preserve Unix line endings in shell scripts. If you
prepare a deployment archive on Windows, run `git -c core.autocrlf=false archive`
so the archive keeps Unix line endings.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install .
pm --help
pm validate --manifest examples/example-org.yaml
```

Derive an organization manifest from its PhantomOrg model and a deployment base.
See the [example base](examples/base.example.yaml) and
[complete example manifest](examples/example-org.yaml) for the file structure.
Use `pm discover --help` to locate existing persona directories and organization
models before choosing the apply target.

```bash
pm derive-manifest --org ./org.yaml --base ./meet.base.yaml --out ./meet.yaml

persona_dir="$HOME/.local/share/phantombot/personas"
pm validate --manifest ./meet.yaml
pm apply --manifest ./meet.yaml --target "$persona_dir" --dry-run
pm apply --manifest ./meet.yaml --target "$persona_dir"
pm check-infra --manifest ./meet.yaml --target "$persona_dir"
```

`apply` manages manifest-declared tools, marked sections in `MEMORY.md` and the
meeting protocol, and its relay entries in `phantomchat.json`. It keeps the bridge
in the untrusted relay tier and records its relay changes for reversal. Reapply
regenerates tool-owned content from the manifest. `check-infra` compares the
installed persona state with the expected rendering and runs the probes declared
in the manifest. Use `--host vps` for host-specific probes and `--no-log` to skip
the default local log.

For a rollback of the managed memory, protocol, and relay changes, see
`pm unapply --help`. Keep separate backups of server settings and generated
tools before a production rollout.

## Schedule and join

1. A verified human requests a meeting through an authorized runtime. PhantomOrg
   determines whether the persona may convene and the requester may use that
   department. A configured persona route alone leaves the meeting unscheduled
   until an authorized, verified requester is available.
2. The common writer checks the agenda, verifies the order, and publishes the
   window. The window runs from early opening up to, but excluding, the end.
   `allowConcurrentMeetings` is an operator-owned writer setting and defaults to
   `0`, which blocks overlapping windows on that agenda. A conflicting request
   receives the next available time. The writer checks availability again if
   the requester asks to book that alternative.
3. With the native invitation flow, the bot replies in the authenticated chat.
   The email draft carries the common attendee link. The moderator uses personal
   access in their verified chat or the deployment's configured browser
   verification mechanism. The requester reviews and sends the draft.
4. Scheduled entry and direct Jitsi access obey the same window. The verified
   organizer obtains moderation for the scheduled room. Guests join as
   participants.

Run `pm invitation-fields` to inspect the structured contract. See
[single-link invitations](docs/single-link-invitations.md) for the JSON fields,
native listener requirements, browser access, and retry behavior.

### Existing shell tools

Set `invite.legacy_scheduled_orders` in the base manifest for configured
flag-based tools that must keep using the common writer after reapply. The
configuration can retain a fixed project department, request resolver, or room
enroller for an individual route. The trusted writer still validates the
PhantomOrg identity and scope and uses the configured Workspace identity.

Use `--order-only` to write the order without sending an invitation notification
or enrolling a group. For a migrated shell route, use `--dry-run` to check the
route and agenda without storing a reservation. Before sending a notification,
the shell tool checks recorder readiness. Use `--force` to convene without
recording when the recorder is unavailable. The flag-based notification flow
supports an optional invitation card. `pm apply --ask-card` configures that
card, and `--card-file FILE` supplies one for a single apply.

See [reapplying scheduled-order routes](docs/scheduled-access.md#reapplying-existing-scheduled-order-routes)
and [department routing](docs/explicit-routing.md) for configuration examples.

## Present and follow up

On an enabled presenter deployment, an operator can upload approved PDFs, MP4s,
and WebMs using the organization's HTTPS endpoint and a credential scoped to
the persona and department. Supply the credential through
`PHANTOMMEET_UPLOAD_TOKEN` from your local secret store. Use the room name from
the verified order.

```bash
pm upload-media --endpoint https://meet.example.org/presenter-upload \
  --room meeting-123 --persona example --type pdf --alias agenda agenda.pdf
```

A moderator can ask an equipped persona to show catalog media, present an
approved Drive file, open a public webpage, or stop sharing. Use `pm copy-media`
to reuse an alias within the same department and `pm delete-catalog` to remove
copies with the appropriate deletion grant. Catalog media has its own lifecycle.
Uploads preserve existing aliases. Run `pm copy-media --help` and
`pm delete-catalog --help` for room and department options.

Recording and follow-up depend on the enabled deployment integrations. The
[reference workflow](docs/SPEC.md#6-meeting-lifecycle-generic) uses Jibri for
recording, Whisper for transcription, and a configured delivery destination
such as Google Drive. The meeting room name is also used for the recording
filename. The [Drive upload reference](docs/SPEC.md#61-storing-artifacts--google-drive-api-upload-reference-case)
describes the Workspace credentials and delivery workflow.

## Deployment and verification

- Provision the identity model and persona runtime, then install the bridge
  and meeting infrastructure required by the features you enable. For
  scheduled access, configure the verified order writer, organizer issuer,
  access service, HTTPS entry point, and matching Prosody modules. Keep writer
  settings, signing keys, and service credentials in operator-managed storage.
  [Scheduled access provisioning](docs/scheduled-access.md#provisioning)
- When the organization publishes new convening roles, use `pm derive-routes`
  to reconcile the trusted writer and access configurations with PhantomOrg.
  Deploy the native listener adapter for authenticated chat requests.
  [Route derivation](docs/scheduled-access.md#deriving-routes-from-phantomorg)
- Preview and apply the manifest, run `check-infra` on each relevant host, and
  verify the deployed flow with separate moderator and guest sessions. Check a
  free reservation, a rejected overlap with concurrency disabled, the proposed
  alternative, and entry before opening and after closing. Verify enabled
  recording and delivery integrations separately.
  [Infrastructure and maintenance](docs/SPEC.md#11-infrastructure-third-party-software--maintenance)

## Development

From this directory, install the development dependencies and run the test suite
on Linux. The repository CI runs Ruff, Bandit, pytest, and a packaged CLI
smoke test.

```bash
python -m pip install -e '.[dev]'
python -m pytest -q
```

See the [changelog](CHANGELOG.md) for changes and the [specification](docs/SPEC.md)
for design details. PhantomMeet is distributed under the [MIT license](LICENSE).
