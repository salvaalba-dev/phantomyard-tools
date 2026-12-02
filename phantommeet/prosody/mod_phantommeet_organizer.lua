-- Emit evidence of a room-bound organizer JWT verified by mod_auth_token.
local hmac = require "util.hashes".hmac_sha256;
local jid = require "util.jid";
local ns = "urn:phantommeet:organizer:1";
local issuer = module:get_option_string("phantommeet_organizer_issuer");
local filename = module:get_option_string("phantommeet_organizer_key_file");
assert(issuer and filename, "PhantomMeet organizer identity requires an issuer and key file");
local file = assert(io.open(filename, "r"));
local key = file:read("*a"):match("^%s*([0-9a-f]+)%s*$");
file:close();
assert(key and #key == 64, "Invalid PhantomMeet organizer key");

local function stamp(event)
    local stanza, session = event.stanza, event.origin;
    if not stanza then return; end
    stanza:remove_children("organizer", ns);
    if not session or not session.auth_token or stanza.attr.type then return; end

    local user = session.jitsi_meet_context_user;
    if type(user) ~= "table" or session.jitsi_meet_auth_issuer ~= issuer then return; end
    local room, component, nick = jid.split(stanza.attr.to);
    if type(room) ~= "string" or not nick or component ~= module.host
        or session.jitsi_meet_room ~= room then return; end
    local identity, expires = user.phantommeet_organizer, user.phantommeet_expires;
    local now = os.time();
    if type(identity) ~= "string" or #identity ~= 64 or not identity:match("^[0-9a-f]+$")
        or type(expires) ~= "number" or expires % 1 ~= 0 or expires <= now or expires > now + 600
        or session.full_jid ~= stanza.attr.from then return; end
    local expiry = string.format("%.0f", expires);
    local data = table.concat({ns, stanza.attr.to, session.full_jid, identity, expiry}, "\n");
    stanza:tag("organizer", {xmlns = ns, identity = identity, exp = expiry,
        mac = hmac(key, data, true)}):up();
end

-- Run after Jitsi has checked the exact room on join. Stamp subsequent
-- presence updates as well so moderator-role changes can be observed.
module:hook("muc-occupant-pre-join", stamp, 90);
module:hook("presence/full", stamp, 90);
