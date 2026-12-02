-- Enforce scheduled rooms at the MUC boundary for direct and web entry.
local jid = require "util.jid";
local st = require "util.stanza";
local directory = module:get_option_string("phantommeet_schedule_directory");
local issuer = module:get_option_string("phantommeet_organizer_issuer");
local services = module:get_option_set("phantommeet_schedule_service_owners", {});
assert(directory and directory:sub(1, 1) == "/" and issuer,
    "PhantomMeet schedule directory and organizer issuer are required");

local verified = setmetatable({}, { __mode = "k" });

local function room_name(room)
    local node = jid.split(room.jid);
    if node and node:lower():sub(1, 5) == "pm-s-" then
        return node:lower();
    end
end

local function window(room)
    if #room > 128 or not room:match("^pm%-s%-[a-z0-9_%-]+$") then return; end
    local file = io.open(directory .. "/" .. room, "r");
    if not file then return; end
    local record = file:read(81);
    file:close();
    if not record or #record > 80 then return; end
    local opens, closes, persona = record:match("^(%d+) (%d+) ([a-z0-9_%-]+)\n$");
    if not opens or #opens > 12 or #closes > 12 or #persona > 48 then return; end
    opens, closes = tonumber(opens), tonumber(closes);
    if opens >= closes or closes > 253402300799 then return; end
    return opens, closes;
end

local function gate(event)
    local room = room_name(event.room);
    if not room then return; end
    local opens, closes = window(room);
    local now = os.time();
    if not opens or now < opens or now >= closes then
        event.origin.send(st.error_reply(event.stanza, "cancel", "not-allowed",
            "This meeting is outside its scheduled access window."));
        return true;
    end
end

local function authorize_host(event)
    local room = room_name(event.room);
    if not room then return; end
    local session = event.origin;
    local user = session.jitsi_meet_context_user;
    local expires = type(user) == "table" and user.phantommeet_expires;
    local identity = type(user) == "table" and user.phantommeet_organizer;
    local _, closes = window(room);
    if not session.auth_token or session.jitsi_meet_auth_issuer ~= issuer
        or session.jitsi_meet_room ~= room or session.full_jid ~= event.stanza.attr.from
        or type(identity) ~= "string" or #identity ~= 64 or not identity:match("^[0-9a-f]+$")
        or user.moderator ~= true or type(expires) ~= "number" or expires <= os.time()
        or not closes or expires > closes then return; end
    local hosts = verified[event.room] or {};
    hosts[event.occupant.bare_jid] = expires;
    verified[event.room] = hosts;
end

local function can_moderate(room, user)
    if user and services:contains(user) then return true; end
    local hosts = verified[room];
    return hosts and hosts[user] and hosts[user] > os.time();
end

module:hook("muc-room-pre-create", gate, 110);
module:hook("muc-occupant-pre-join", gate, 110);
-- The Jitsi room-token check runs at 99, before authorizing an owner here.
module:hook("muc-occupant-pre-join", authorize_host, 98);

module:hook("muc-pre-set-affiliation", function (event)
    if room_name(event.room) and (event.affiliation == "owner" or event.affiliation == "admin")
        and not can_moderate(event.room, event.jid) then
        event.allowed = false;
        return true;
    end
end, 100);

module:hook("muc-pre-set-role", function (event)
    if room_name(event.room) and event.role == "moderator"
        and not can_moderate(event.room, event.occupant.bare_jid) then
        event.allowed, event.error, event.condition = false, "cancel", "not-allowed";
        return true;
    end
end, 100);

-- Some token affiliation plugins set the occupancy role after trying to
-- set the affiliation. Keep an unverified session out of that role too.
module:hook("muc-occupant-pre-join", function (event)
    if room_name(event.room) and event.occupant.role == "moderator"
        and not can_moderate(event.room, event.occupant.bare_jid) then
        event.occupant.role = "participant";
    end
end, -10);
