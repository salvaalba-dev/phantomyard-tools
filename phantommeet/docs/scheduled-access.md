# Scheduled meeting access

PhantomMeet can send calendar-safe entry links when a verified meeting order is
filed. The guest link goes into the normal invitation and the separate host
link is returned to the verified requester. Neither link contains credentials.
The host page prepares the exact request in the configured Telegram conversation.
The requester confirms with **Send** and the existing verified command returns
the signed Jitsi link in that conversation. The page has no signing credentials.

The access window includes opening and excludes closing. Jitsi independently
rejects room creation and joins outside the window, even on a direct Jitsi
URL. Existing occupants can finish their call after closing, but cannot rejoin.
Scheduled rooms reserve Jitsi moderation for signed organizers and the
configured Jitsi infrastructure accounts. Existing unprefixed rooms retain
their deployment policy.

## Provisioning

Apply the server-side components before enabling the invitation option.

1. Provision an absolute, root-owned schedule directory with mode `0755`,
   for example `/var/lib/phantommeet/windows`. Add it as
   `scheduleDirectory` in the trusted order delegate and organizer issuer
   settings. Set the delegate's `defaultOpeningMinutes` for the
   organization. It defaults to 10 and accepts whole minutes from 0 to 1440.
   The order delegate writes the window after the existing order writer
   verifies the order. The directory must be protected from writes by web,
   Prosody and persona accounts.
2. Install `prosody/mod_phantommeet_schedule.lua` in the Prosody plugin
   path. Enable `phantommeet_schedule` on each Jitsi conference MUC
   component accepting these room names. Set
   `phantommeet_schedule_directory` to the same directory and keep
   `token_verification`, `token_affiliation`, and the existing
   `phantommeet_organizer_issuer` configured on that component. Set
   `phantommeet_schedule_service_owners` to the exact bare JID of any
   infrastructure account that requires owner privileges, such as the
   configured Jicofo focus account. Do not list guests or persona accounts.
   The module depends on Prosody's MUC create, join, pre-affiliation and
   pre-role events. Verify the installed stack with the checks below.
3. Run `python3 -m phantommeet.scheduled_access --config CONFIG --port PORT`
   as an unprivileged user. Publish only `/phantommeet/access/` through
   the TLS reverse proxy, preserving the path and disabling proxy caching.
   Configure proxy timeouts and limits as for any public entry page. Its
   independent JSON settings contain only non-credential values:

   ```json
   {
     "jitsiHost": "meet.example.test",
     "scheduleDirectory": "/var/lib/phantommeet/windows",
     "telegramUsernames": {"coordinator": "ExampleMeetingBot"},
     "language": "en"
   }
   ```

   Map each convening persona to its already verified Telegram conversation.
   The existing command remains responsible for authorization and delivery.
4. Set `invite.scheduled_access_origin: https://access.example.test` in the
   organization manifest, with `invite.order_writer` pointing to the
   updated delegate. The rendered tool reserves the `pm-s-` room prefix
   and requires an explicit offset on start and end. For example:

   ```sh
   meeting-invite.sh --title "Project review" \
     --datetime 2027-01-05T15:00:00+01:00 --ends-at 2027-01-05T16:00:00+01:00 \
     --opening-minutes 30 --recipients "@coordinator" \
     --department operations --requester organizer
   ```

The separate host link must be returned through the verified request channel.
The existing invitation broadcast carries the guest link. An installation
without a Telegram route can continue using its existing verified command
channel; it needs a corresponding browser-to-channel adapter to offer a host
button in that channel.

## Reapplying existing scheduled-order routes

For personas that still use the flag-based `meeting-invite.sh` interface, keep
their route options in the base manifest used for derive and apply. Use the same
fixed delegate launcher for scheduled orders. List only personas that already
have a legacy route in the trusted writer settings.

```yaml
invite:
  tool:
    template: tools/meeting-invite.sh.j2
    dest: tools/meeting-invite.sh
    chmod: 0o755
  roles: [office, project]
  legacy_scheduled_orders:
    scheduled_access_origin: https://access.example.test
    order_writer: [/usr/bin/sudo, -n, /opt/phantommeet/delegate]
    routes:
      office:
        org_file: /etc/phantommeet/public-org.yaml
        request_resolver: [/opt/example/python3, -m, phantommeet.request_defaults]
      project:
        org_file: null
        fixed_department: demonstration-project
        room_enroller: [/opt/example/enroll-room]
```

The `roles` list still controls tool installation. Apply adds
`--legacy-scheduled-order` to the launcher only for the listed routes, including
when other personas use `invite.single_link`. An office route without a fixed
department uses the existing resolver or an explicit department. Set
`request_resolver` to an operator-owned argv when the requester resolver is
installed outside the persona's Python environment. A project route with a
fixed department rejects a different explicit destination. Set `org_file` to
`null` to require an explicit requester and disable the inherited resolver.
`--dry-run` checks the same route and calendar through `--check-only`.
`--order-only` returns the verified order and its entry links without invoking
the notification or enrollment commands.

The operator-owned writer settings must retain `allowConcurrentMeetings: 0`,
the existing `legacyInvitation` policy entry, and `legacyScheduledWriter`
(`credentialsFile` and `subject`) for each opted-in listener. The delegate checks
the existing PhantomOrg identity and department catalog and runs the order
writer under the caller’s Unix account with its configured Workspace identity.
The deployment’s sudo rule for those accounts should allow the fixed launcher
only with the `--legacy-scheduled-order` argument prefix. Keep credential
contents and the trusted writer settings outside the persona manifest.

## Deriving routes from PhantomOrg

Publish the roles that can convene meetings in their own departments in the
PhantomOrg model. Each role must reference a department in that model.

```yaml
policies:
  # Include the organization's existing access_levels and security_categories.
  phantommeet:
    convening_roles: [training_coordinator, project_coordinator]
```

For a base manifest with scheduled access and an invitation tool, rerun
`phantommeet derive-manifest` and the normal persona provisioning step after
publishing the policy. The derived manifest enables the invitation tool for the actors
holding those roles and preserves existing explicit grants.

Run the following command as the operator after publishing the same policy.
The files must be trusted, absolute paths and share the same schedule and Jitsi
deployment. The issuer configuration provides the existing trusted accounts;
PhantomOrg provides the authorization and the actor's public Telegram handle.

```sh
phantommeet derive-routes --writer /etc/phantommeet/writer.json \
  --issuer /etc/phantommeet/issuer.json --access /etc/phantommeet/access.json
```

The command prints the reconciled `writer` and `access` configurations. Install
each object using the deployment's normal configuration publisher and reload
the access service. Keep the existing delegate launcher and account allowlist
in sync with the writer listeners. The command preserves preexisting manual
routes and removes routes it generated when the role or account is no longer
present. Roles and department membership are checked against the current policy
when a managed account submits an order. Requester authorization remains
independent: the requester must have a verified channel and an existing route
to the convening department. An actor without a published Telegram handle has
no automatically generated Telegram button route.

## Verification

Use an isolated Jitsi stack or a dedicated conference component before enabling
the manifest. File a synthetic meeting via `--order-only`. Test both buttons
and try joining the direct Jitsi URL before opening, during the window, and
at closing. Use separate sessions to verify that the first guest remains a
participant, that the verified organizer becomes moderator, and that someone
else cannot redeem the host request. Recheck a legacy room and validate that
the recorder and document processing retain their normal configuration.
