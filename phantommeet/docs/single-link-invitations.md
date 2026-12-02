# Single-link invitations

The invitation tool returns a validated meeting summary, a single scheduled
link and an email draft. The requester reviews and sends the draft. The same
contract serves every persona authorized to convene by PhantomOrg.

## Input and output

Run `phantommeet invitation-fields` or `tools/meeting-invite.sh --fields`
to discover the versioned fields, defaults and accepted formats. The caller
converts unambiguous natural-language dates to ISO 8601 using its conversation
date. A date and time without an offset uses the requester's configured IANA
time zone or the organization default. Keep the start time unresolved when
the requester supplies no time. A repeated or skipped local time requires
an explicit offset.

```json
{
  "purpose": "Project review",
  "starts_at": "2027-01-05T16:00",
  "attendees": ["colleague@example.test"],
  "opening_minutes": 20
}
```

In this example, a 30-minute meeting starts at 16:00 and opens at 15:40 in
the configured zone. With the opening margin omitted it opens at 15:50.
The verified requester is the default moderator. A named moderator must have
a unique PhantomOrg email and belong to the meeting department. Attendees
can be supplied by name, ID, or email. An empty list produces a draft with
no recipients. The requester's authorized persona supplies the department.

An authenticated runtime invokes the tool with `--request-id`,
`--sender-channel` and `--sender-id`, and passes meeting fields on standard
input. These three options are runtime metadata. Derive them from the
authenticated request, with a stable request ID for retries of the same
operation. Never take them from conversation text, inbound email bodies or
tool parameters generated from the user's wording. Only provision this adapter
for trusted direct invocations. The delegate verifies the Unix account, the
current PhantomOrg role and the registered requester's authority in that
department before writing.

A `needs_input` response contains one `fields` object with the unresolved
inputs. Ask for those together. A `created` response contains the confirmed
fields, room, opening time, link and an `email_draft` with `to`, `subject`
and `body`. A successful retry returns the same link. Reusing the request ID
with changed confirmed fields is rejected. This operation creates a room and
draft only.

Scheduled reservations share one calendar per schedule directory. Meeting
windows occupy the calendar from early opening up to (but excluding) the end.
On overlap, `status: "conflict"` returns `next_available` with `opens_at`,
`starts_at` and `ends_at` in the requested time zone. The alternative keeps the
requested duration and opening margin. It is an offer and has no room, links,
draft, or hold. Submit the proposed time as a new request to reserve it. The
writer checks availability again in the same transaction that records the order.

## Personal access in the authenticated chat

The native listener submits the meeting fields and verified sender envelope
to `POST /invitation-request` on the existing organizer Unix socket. The
issuer checks the listener's PID and UID, the current PhantomOrg scope, and
the sender before returning a response. Creation uses
`persona, channel, sender, sent_at, request_id, fields` as JSON.
The listener must allow the order writer's transaction to complete and
return the response in the same authenticated private conversation.

When the requester is the moderator, the response contains
`moderator_access.private_link` and the common `link`. Keep the personal
link in that private reply. The draft always contains the common link only.
When the meeting names a different moderator, the requester gets
`moderator_access.status: requires_moderator_chat`. The designated moderator
can claim access in their own verified chat. The listener uses the same
endpoint, with `room` in place of `request_id` and `fields`.

The moderator clicks their personal link when the room opens. The browser
redeems it automatically, with no email verification. Re-entry from the
same browser uses a room-bound cookie until closing. The common link
enters as a participant. Before opening or after closing, neither link enters.

Set `invitationPersonalKeyFile` on the writer and issuer to the same fixed
root-private 32-byte key. Set `invitationWriterFile` on the issuer to the
trusted writer configuration. Set `invitationPersonalOrigin` on the access
service to the public HTTPS origin. Give only the existing access-service
account access to the browser issuer route. Deploy the native listener adapter
before enabling the personal flow for conversational requests. The regular
persona CLI deliberately cannot assert a sender and obtain a bearer link
by supplying its own flags.

The issuer records one-use redemptions in its existing writable
`issuedRoomsDirectory`. The schedule directory can remain read-only to the
issuer.

## Enable the tool and browser entry

Use the existing scheduled access deployment and verified order writer. Set
`invite.single_link: true` in the base manifest, retain its scheduled access
origin and order writer, and provision the manifest-derived invite tool for
the authorized personas. The mode uses the existing tool path with the JSON
contract. Older configurations and previously issued host and guest URLs use
their established entry points.

Add these writer settings to the trusted delegate configuration.

```json
{
  "invitationOrigin": "https://meet.example.test",
  "defaultTimeZone": "Europe/Madrid",
  "invitationLanguage": "es",
  "allowConcurrentMeetings": 0
}
```

An optional `requesterTimeZones` mapping overrides the organization default
by verified PhantomOrg human ID. The existing `defaultOpeningMinutes` setting
continues to override the standard 10 minutes for an organization.
The operator-owned writer setting `allowConcurrentMeetings` defaults to
`0` (one simultaneous window). Set it to `1` to allow overlaps for
scheduled rooms sharing that writer. It never changes department grants or
existing reservations. Using `0` again checks new reservations against every
existing window, including windows created while concurrency was enabled.
Legacy scheduled entry points that publish a window separately from their
verified order must use the same writer setting and the shared
`reserve_window` function. They can call it with `check_only=True` to offer
an alternative before writing the order, then recheck at publication.

An established Telegram route whose order destinations predate role-based
department routing can use a root-owned `legacyInvitationCatalog`. Its
listener entry specifies `legacyInvitation.role` and
`legacyInvitation.department`. A fixed department preserves a project route.
A null department resolves the destination from the requester's role or the
meeting subject, with an explicit catalog department when needed. The route
still requires the existing authenticated private chat and current PhantomOrg
identity. A role change removes access to the legacy route.

The deployment can verify moderators by email using SMTP on loopback port 25.
Configure `invitationEmailVerification` in the access application. The
directory must already exist, be private to the scheduled access service and
be owned by that service's Unix account.

```json
{
  "invitationEmailVerification": {
    "origin": "https://meet.example.test",
    "directory": "/var/lib/phantommeet-email",
    "from": "phantommeet@example.test"
  }
}
```

During the window, the moderator can choose to identify themselves from the
shared link and enter their registered email. PhantomMeet sends a single-use,
room-bound link, valid for up to 10 minutes. An explicit confirmation redeems
the link, so a mail preview cannot consume it. A room-bound secure browser
cookie allows re-entry until the room closes. The email link fragment is
excluded from HTTP requests and is cleared by the verification page.
The issuer checks that the email is uniquely assigned to the designated
moderator before sending and again before signing their entry.

Alternatively, mount the scheduled access WSGI application behind an existing
browser authentication gateway. The gateway must set WSGI `REMOTE_USER` to a
verified email from its session. Keep the application private behind that
gateway. Client headers are ignored for authentication. Use either email
verification or the external gateway's sign-in route.

Set `invitationIssuerSocket` in the access application to the existing Unix
issuer socket. Set `invitationWebUid` in the issuer to the dedicated access
application UID, and grant that account access to the socket. Use a UID
separate from all native listeners. Keep the signing key with the issuer.
The new link works as a guest link for visitors without the designated
identity. If the gateway offers an optional sign-in route, set
`invitationLoginPath` to that same-origin path. It must accept a local
`next` path and return to it after signing in. The shared link then offers
sign-in and guest entry when a visitor lacks a session. An authenticated
moderator goes straight to the conference during the scheduled window.

Verify the gateway with a moderator and a separate guest session. Check
blocked access before opening and after closing on both the shared link and
the direct Jitsi address. Check that the signed role is scoped to the exact
room and that the browser can authenticate from a fresh session. The
conference component still enforces the common scheduled-access window.
