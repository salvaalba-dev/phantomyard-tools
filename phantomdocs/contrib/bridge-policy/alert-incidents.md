# Policy incident queue

The standalone alert entry point now loads `workflow_policy_incidents.py` from
the same directory. The bundled router accepts the new structured incident
event in addition to its original event schema. Review and copy the dispatcher,
incident module and router together for a compatible private profile.

All dispatchers for the same alert profile, including manual probes and the
optional drain service, use one local, persistent, private state directory
owned by the alert service identity. Create it with mode 0700 and run
`workflow_policy_alert.py --state-dir <directory> --initialize-state` once as
that identity before enabling dispatch. State is tied to a stable lock file
and updated by atomic replacement. Missing, unreadable or corrupt state blocks
delivery. Do not remove the lock or reset the budget to work around that state.
If the state is irrecoverable, quiesce the dispatcher and its transports for a
full hour before separately initializing a fresh state directory.

The limit applies to handler launches from this alert profile: all units,
incidents, notification phases, probes and retries share four slots in any
rolling hour, including both endpoints. The configured router invokes each
transport at most once per launch. Completion timestamps and a 15-minute minimum spacing make the
limit conservative even for slow calls. A process killed during dispatch leaves
its reservation durable. When the machine boot ID changes, the first dispatcher
starts a one-hour hold on delivery while observations and the queue remain active.
Keep the state on a local filesystem. A second state directory or a transport
invoked directly for diagnostics is outside this accounting boundary.

Use the inert drain service and timer examples to review a private schedule for
`--drain`. It can retry queued notifications or deliver reminders without new
failure observations. Run it under the same identity and with the same state
directory, handler, environment and enablement gate as the failure unit.
The disabled profile needs its own equivalent gate on the drain.

OnFailure supplies one observation per monitored invocation. The default cause
is unit-local `INTERNAL_ERROR`. Trusted producers may pass `--domain`,
`--cause`, `--cycle-seconds` and an explicit `--invocation-id`. Only units with
a verified common cause and domain should be grouped. Source drift is eligible
for immediate opening; other failures use two distinct observations.
For recovery, a trusted producer calls the same entry point with `--healthy`,
the same domain and unit, and a distinct invocation ID after its policy and
functional checks succeed. A drain or an absence of failures is not a health
observation. Each affected unit needs two successes at least one configured
cycle apart. Existing generic OnFailure producers keep their original trigger;
typed causes and health observations require wiring from checks that know them.

One stable notification ID follows delivery retries. The current transports
cannot guarantee exactly-once delivery after timeouts or partial channel
acknowledgement. A retry is still charged to the global attempt budget.
