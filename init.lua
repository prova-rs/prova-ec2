-- prova-ec2: disposable EC2 instances, driven with the AWS CLI, ssh and scp through shell.run.
-- docs/design/contract.md is the spec; each claim below is proven in proofs/.
--
-- `ec2.instance(ctx, { target = …, … })` launches one instance in the target, returns once ssh
-- answers, and removes everything it made when ctx's scope ends. The same function is the
-- `instance` topology, so `prova up` and `prova start` hold one too.
--
-- The target (region, and account by id or name) is separate from the request: preflight confirms
-- the account before anything is created, every AWS call passes the target's region, and a request
-- cannot name a region, an account, or an instance type outside the target's allow-list.
--
-- Each instance is self-contained (its own key pair and security group), hardened (IMDSv2,
-- encrypted volumes) and mortal: it shuts itself down to terminate after max_life, and carries
-- Prova, ProvaRun, Owner and ProvaExpires tags, so `sweep` can find what a dead holder left behind.

local M = { capabilities = {}, topologies = {} }

--- Time limits, overridable by a consumer: AWS calls, waits on an instance's state, ssh and scp,
--- and how long teardown keeps retrying a security group that is still in use.
M.timeouts = { aws = "120s", wait = "600s", ssh = "300s", release = "120s", cloud_init = "10m" }

-- AWS's public parameter for the current Ubuntu 24.04 image, in whatever region the target names.
local IMAGE_PARAMETER = "/aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id"
local DEFAULT_TYPES = { "t3.*" }
local DEFAULT_MAX_LIFE = "4h"
local REQUEST_KEYS = {
	target = true, type = true, image = true, disk = true, user = true,
	authorized_keys = true, max_life = true, ready = true, gone = true, ssh_cidr = true, user_data = true,
}
-- EC2 caps user data at 16 KB once base64-encoded, which is 12288 bytes before encoding.
local USER_DATA_LIMIT = 12288
-- cloud-init part types, by the first line of the part. Longer prefixes come first, so
-- #cloud-config-archive is not read as #cloud-config.
local PART_TYPES = {
	{ "#cloud-config-archive", "text/cloud-config-archive" },
	{ "#cloud-config-jsonp", "text/cloud-config-jsonp" },
	{ "#cloud-config", "text/cloud-config" },
	{ "#cloud-boothook", "text/cloud-boothook" },
	{ "#part-handler", "text/part-handler" },
	{ "#include", "text/x-include-url" },
	{ "## template: jinja", "text/jinja2" },
	{ "#!", "text/x-shellscript" },
}
local READY = { ssh = true, running = true }
-- How far down teardown waits: terminate-instances itself answers shutting-down.
local GONE = { terminated = true, ["shutting-down"] = true }
local MIN_SSH_PREFIX = 16

local function join(...)
	local all = {}
	for _, list in ipairs({ ... }) do
		for _, v in ipairs(list) do all[#all + 1] = v end
	end
	return all
end

local function trim(s)
	return ((s or ""):gsub("%s+$", ""))
end

local function warn(msg)
	io.stderr:write("ec2: " .. msg .. "\n")
end

local function check_target(target)
	if type(target) ~= "table" or not target.region or not (target.account or target.account_name) then
		error("ec2: a target names its region and its account (account or account_name)", 0)
	end
	if target.env ~= nil and type(target.env) ~= "table" then
		error("ec2: a target's env is a table of environment variables", 0)
	end
end

-- Every call names the target's profile and region: never a default or the environment's. The
-- target's env goes to AWS commands only, never to ssh, scp or curl.
-- The argv is only the command, so prova's narration of a slow call says what the call does. The
-- target's region and profile ride in the environment instead: AWS_REGION and AWS_DEFAULT_REGION
-- outrank a profile's region and replace the caller's, and with a profile the credential variables
-- are blanked, because AWS_PROFILE ranks below them where a --profile flag ranked above.
local function aws_env(target)
	local env = {}
	for k, v in pairs(target.env or {}) do env[k] = v end
	env.AWS_REGION, env.AWS_DEFAULT_REGION = target.region, target.region
	if target.profile then
		env.AWS_PROFILE = target.profile
		env.AWS_ACCESS_KEY_ID, env.AWS_SECRET_ACCESS_KEY, env.AWS_SESSION_TOKEN = "", "", ""
	end
	return env
end

local function call(target, args, timeout)
	return shell.run(join({ "aws" }, args), { timeout = timeout or M.timeouts.aws, env = aws_env(target) })
end

-- Flags whose value may carry a credential: an error names the flag, never its value.
local PRIVATE_FLAGS = { ["--user-data"] = true }

local function describe(args)
	local out, hide = {}, false
	for _, a in ipairs(args) do
		out[#out + 1] = hide and "<elided>" or a
		hide = PRIVATE_FLAGS[a] or false
	end
	return table.concat(out, " ")
end

local function must(target, args, timeout)
	local r = call(target, args, timeout)
	if not r:ok() then
		error("aws " .. describe(args) .. " failed:\n" .. trim((r.stdout or "") .. (r.stderr or "")), 0)
	end
	return trim(r.stdout)
end

local function local_cmd(argv, timeout)
	local r = shell.run(argv, { timeout = timeout or M.timeouts.aws })
	if not r:ok() then
		error(table.concat(argv, " ") .. " failed:\n" .. trim((r.stdout or "") .. (r.stderr or "")), 0)
	end
	return trim(r.stdout)
end

-- "4h", "90m", "2m" -> minutes.
local function minutes(span)
	local n, unit = tostring(span):match("^(%d+)([hm])$")
	if not n then error("ec2: max_life is minutes or hours, like 90m or 4h; got " .. tostring(span), 0) end
	return tonumber(n) * (unit == "h" and 60 or 1)
end

local function type_allowed(target, itype)
	for _, pattern in ipairs(target.instance_types or DEFAULT_TYPES) do
		local lua = "^" .. pattern:gsub("[%.%-]", "%%%0"):gsub("%*", ".*") .. "$"
		if itype:match(lua) then return true end
	end
	return false
end

--- Confirm the session acts in target's account: by id (`account`), by name (`account_name`), or
--- both. Raises on a mismatch; returns what it confirmed.
function M.preflight(target)
	check_target(target)
	local who = call(target, { "sts", "get-caller-identity", "--query", "[Account,UserId]", "--output", "text" })
	if not who:ok() then
		error("ec2: no AWS session for profile " .. tostring(target.profile) .. ":\n" .. trim(who.stderr), 0)
	end
	local account, user_id = trim(who.stdout):match("^(%S+)%s+(%S+)$")
	if not account then
		error("ec2: sts get-caller-identity answered no account and user id: " .. trim(who.stdout), 0)
	end
	local confirmed = { account = account, user_id = user_id, region = target.region, profile = target.profile }
	if target.account and confirmed.account ~= target.account then
		error(string.format("ec2: wrong AWS account: the session is in %s, the target is %s",
			confirmed.account, target.account), 0)
	end
	if target.account_name then
		local info = call(target, { "account", "get-account-information", "--query", "AccountName", "--output", "text" })
		confirmed.account_name = trim(info.stdout)
		if not info:ok() or confirmed.account_name ~= target.account_name then
			error(string.format("ec2: wrong AWS account: the session is in %q, the target is %q",
				confirmed.account_name, target.account_name), 0)
		end
	end
	return confirmed
end

--- Whether the session can act in target: the `aws-session` capability.
function M.capabilities.aws_session(target)
	return (pcall(M.preflight, target))
end

--- An instance's state name ("running", "terminated", ...), or nil once the API no longer lists it.
function M.state(id, target)
	M.preflight(target)
	local r = call(target, { "ec2", "describe-instances", "--instance-ids", id,
		"--query", "Reservations[0].Instances[0].State.Name", "--output", "text" })
	if not r:ok() then return nil end
	return trim(r.stdout)
end

-- Rows of "<id>\t<ProvaExpires>" whose expiry has passed.
local function expired(text, now)
	local ids = {}
	for id, at in (text or ""):gmatch("(%S+)%s+(%d+)") do
		if tonumber(at) <= now then ids[#ids + 1] = id end
	end
	return ids
end

-- The Owner tag: the user the process runs as. OwnerUserId, the session's sts UserId, tells apart
-- callers that share a local user name, such as every GitHub runner's `runner`.
local function owner()
	return local_cmd({ "whoami" })
end

-- A role session's UserId is "<role id>:<session name>", and many tools name a new session each run,
-- so a role's resources match on the role id. An IAM user's UserId has no session part.
local function mine(user_id, all_owners)
	if all_owners then return { "Name=tag:Prova,Values=ec2" } end
	local principal = user_id:match("^([^:]+):")
	local owner_id = principal and (principal .. ":*") or user_id
	return { "Name=tag:Prova,Values=ec2", "Name=tag:Owner,Values=" .. owner(), "Name=tag:OwnerUserId,Values=" .. owner_id }
end

local SWEEP_KEYS = { all_owners = true }

local function sweep_opts(opts)
	opts = opts or {}
	if type(opts) ~= "table" then error("ec2: sweep and expired take an options table, like { all_owners = true }", 0) end
	for k in pairs(opts) do
		if not SWEEP_KEYS[k] then error("ec2: " .. tostring(k) .. " is not a sweep option", 0) end
	end
	return opts
end

--- List expired prova resources: instances, security groups and key pairs tagged Prova=ec2 whose
--- ProvaExpires has passed, and, unless opts.all_owners, the caller's own: Owner=<whoami> and an
--- OwnerUserId of the same user, or of the same role in any session. Changes nothing.
function M.expired(target, opts)
	opts = sweep_opts(opts)
	local confirmed = M.preflight(target)
	local filters, now = mine(confirmed.user_id, opts.all_owners), os.time()
	return {
		instances = expired(must(target, join({ "ec2", "describe-instances", "--filters" }, filters,
			{ "Name=instance-state-name,Values=pending,running,stopping,stopped",
				"--query", "Reservations[].Instances[].[InstanceId,Tags[?Key=='ProvaExpires']|[0].Value]",
				"--output", "text" })), now),
		security_groups = expired(must(target, join({ "ec2", "describe-security-groups", "--filters" }, filters,
			{ "--query", "SecurityGroups[].[GroupId,Tags[?Key=='ProvaExpires']|[0].Value]", "--output", "text" })), now),
		key_pairs = expired(must(target, join({ "ec2", "describe-key-pairs", "--filters" }, filters,
			{ "--query", "KeyPairs[].[KeyName,Tags[?Key=='ProvaExpires']|[0].Value]", "--output", "text" })), now),
	}
end

--- Remove what `expired` lists: terminate the instances, then delete the security groups and key
--- pairs. A failure warns and the sweep goes on. Returns what it removed. opts.all_owners sweeps
--- every owner's expired resources, for a scheduled sweep under its own role.
function M.sweep(target, opts)
	local found = M.expired(target, opts)
	local swept = { instances = {}, security_groups = {}, key_pairs = {} }
	if #found.instances > 0 then
		local stop = call(target, join({ "ec2", "terminate-instances", "--instance-ids" }, found.instances))
		if not stop:ok() then
			warn("could not terminate expired instances " .. table.concat(found.instances, " ") .. ": " .. trim(stop.stderr))
		elseif not call(target, join({ "ec2", "wait", "instance-terminated", "--instance-ids" }, found.instances), M.timeouts.wait):ok() then
			warn("expired instances " .. table.concat(found.instances, " ") .. " did not reach terminated")
		else
			swept.instances = found.instances
		end
	end
	for _, sg in ipairs(found.security_groups) do
		if call(target, { "ec2", "delete-security-group", "--group-id", sg }):ok() then
			swept.security_groups[#swept.security_groups + 1] = sg
		else
			warn("could not delete expired security group " .. sg)
		end
	end
	for _, key in ipairs(found.key_pairs) do
		if call(target, { "ec2", "delete-key-pair", "--key-name", key }):ok() then
			swept.key_pairs[#swept.key_pairs + 1] = key
		else
			warn("could not delete expired key pair " .. key)
		end
	end
	return swept
end

local function part_type(text)
	for _, t in ipairs(PART_TYPES) do
		if text:sub(1, #t[1]) == t[1] then return t[2] end
	end
	return nil
end

--- The user data an instance boots with. Without `extra`, the package's own #cloud-config: the
--- authorized keys, and a runcmd shutdown after `life` minutes. With it, a MIME multipart: the keys
--- as #cloud-config, the shutdown as its own #!/bin/sh part, which cloud-init never merges, so no
--- part of the caller's can drop it, and `extra`. Raises when `extra` is no cloud-init type or the
--- whole exceeds EC2's limit.
---@param authorized_keys? string[]
---@param life integer
---@param extra? string
---@return string
function M.user_data(authorized_keys, life, extra)
	local cloud = { "#cloud-config" }
	if authorized_keys and #authorized_keys > 0 then
		cloud[#cloud + 1] = "ssh_authorized_keys:"
		for _, key in ipairs(authorized_keys) do
			cloud[#cloud + 1] = "  - " .. string.format("%q", key)
		end
	end
	cloud[#cloud + 1] = "runcmd:"
	cloud[#cloud + 1] = string.format('  - [shutdown, -P, "+%d"]', life)
	local own = table.concat(cloud, "\n") .. "\n"
	local out = own
	if extra ~= nil then
		if type(extra) ~= "string" or extra == "" then
			error("ec2.instance: user_data is a non-empty string of cloud-init input", 0)
		end
		local ctype = part_type(extra)
		if not ctype then
			error("ec2.instance: user_data must start with a cloud-init type line (#cloud-config, #!, #include, "
				.. "#cloud-boothook, #part-handler, ## template: jinja); got " .. string.format("%q", extra:sub(1, 40)), 0)
		end
		local keys = { "#cloud-config" }
		for i = 2, #cloud - 2 do keys[#keys + 1] = cloud[i] end
		local keys_part = table.concat(keys, "\n") .. "\n"
		local shutdown = string.format("#!/bin/sh\nshutdown -P +%d\n", life)
		local boundary = "==prova-ec2-" .. string.format("%08x", math.random(0, 0x7fffffff)) .. "=="
		while keys_part:find(boundary, 1, true) or extra:find(boundary, 1, true) do
			boundary = "==prova-ec2-" .. string.format("%08x", math.random(0, 0x7fffffff)) .. "=="
		end
		local function part(content_type, name, body, merge)
			local head = {
				"--" .. boundary,
				'Content-Type: ' .. content_type .. '; charset="utf-8"',
				"MIME-Version: 1.0",
				"Content-Transfer-Encoding: 8bit",
				'Content-Disposition: attachment; filename="' .. name .. '"',
			}
			if merge then head[#head + 1] = "Merge-Type: list(append)+dict(recurse_array)+str()" end
			return table.concat(head, "\n") .. "\n\n" .. body .. (body:sub(-1) == "\n" and "" or "\n")
		end
		out = table.concat({
			'Content-Type: multipart/mixed; boundary="' .. boundary .. '"',
			"MIME-Version: 1.0",
			"",
			(#keys > 1 and part("text/cloud-config", "prova-ec2.cfg", keys_part, false) or "")
				.. part("text/x-shellscript", "prova-ec2-max-life.sh", shutdown, false)
				.. part(ctype, "user-data", extra, ctype == "text/cloud-config")
				.. "--" .. boundary .. "--",
		}, "\n") .. "\n"
	end
	if #out > USER_DATA_LIMIT then
		error(string.format("ec2.instance: the user data is %d bytes, over EC2's limit of %d (16 KB once base64-encoded)",
			#out, USER_DATA_LIMIT), 0)
	end
	return out
end

-- run, copy and cloud_init over ssh, given ssh's options and the user@host to reach.
local function bind(inst, ssh, at)
	--- Run argv on the instance over ssh; returns stdout and raises on a non-zero exit.
	function inst:run(argv, run_opts)
		local quoted = {}
		for i, a in ipairs(argv) do quoted[i] = "'" .. a:gsub("'", "'\\''") .. "'" end
		return local_cmd(join({ "ssh" }, ssh, { "--", at, table.concat(quoted, " ") }),
			(run_opts or {}).timeout or M.timeouts.ssh)
	end

	--- Copy a local file to a path on the instance.
	function inst:copy(src, dst, run_opts)
		local_cmd(join({ "scp", "-q" }, ssh, { "--", src, at .. ":" .. dst }), (run_opts or {}).timeout or M.timeouts.ssh)
	end

	--- Wait for cloud-init to finish and return its status, decoded: `status` ("done" when it
	--- finished), `extended_status`, `errors`, …. cloud-init exits 2 when it finished with recoverable
	--- problems, so its exit code is no verdict and the status is.
	function inst:cloud_init(opts)
		local out = self:run({ "sh", "-c", "cloud-init status --wait --format json || true" },
			{ timeout = (opts or {}).timeout or M.timeouts.cloud_init })
		local ok, status = pcall(json.decode, out)
		if not ok or type(status) ~= "table" then
			error("ec2: cloud-init status on " .. tostring(self.id) .. " answered no JSON: " .. (out:match("[^\n]*") or ""), 0)
		end
		return status
	end

	return inst
end

---@param ctx prova.Context
---@param opts table
function M.instance(ctx, opts)
	opts = opts or {}
	for k in pairs(opts) do
		if not REQUEST_KEYS[k] then
			error("ec2.instance: " .. k .. " is not a request option; the region and account come from opts.target", 0)
		end
	end
	local target = opts.target
	check_target(target)
	local itype = opts.type or "t3.micro"
	if not type_allowed(target, itype) then
		error("ec2.instance: " .. itype .. " is not an allowed instance type ("
			.. table.concat(target.instance_types or DEFAULT_TYPES, ", ") .. ")", 0)
	end
	local life = minutes(opts.max_life or DEFAULT_MAX_LIFE)
	local gone = opts.gone or "terminated"
	if not GONE[gone] then
		error("ec2.instance: gone is \"terminated\" or \"shutting-down\"; got " .. tostring(gone), 0)
	end
	local ready = opts.ready or "ssh"
	if not READY[ready] then
		error("ec2.instance: ready is \"ssh\" or \"running\"; got " .. tostring(ready), 0)
	end
	if opts.ssh_cidr ~= nil then
		local a, b, c, d, prefix = tostring(opts.ssh_cidr):match("^(%d+)%.(%d+)%.(%d+)%.(%d+)/(%d+)$")
		local octets_ok = a and tonumber(a) <= 255 and tonumber(b) <= 255 and tonumber(c) <= 255 and tonumber(d) <= 255
		if not octets_ok then
			error("ec2.instance: ssh_cidr is an IPv4 CIDR, like 203.0.113.7/32; got " .. tostring(opts.ssh_cidr), 0)
		end
		-- Wider than /16 stops being the launching machine's network and starts being the internet.
		if tonumber(prefix) < MIN_SSH_PREFIX or tonumber(prefix) > 32 then
			error(string.format("ec2.instance: ssh_cidr must be /%d to /32; %s would open ssh too widely",
				MIN_SSH_PREFIX, opts.ssh_cidr), 0)
		end
	end
	local user_data = M.user_data(opts.authorized_keys, life, opts.user_data)
	local confirmed = M.preflight(target)
	local vpc = must(target, { "ec2", "describe-vpcs", "--filters", "Name=is-default,Values=true",
		"--query", "Vpcs[0].VpcId", "--output", "text" })
	if vpc == "" or vpc == "None" then
		error("ec2.instance: " .. target.region .. " has no default VPC to launch into", 0)
	end

	local user = opts.user or "ubuntu"
	local runid = string.format("prova-%d-%06d", os.time(), math.random(0, 999999))
	local expires = os.time() + life * 60
	local tags = string.format(
		"[{Key=Name,Value=%s},{Key=Prova,Value=ec2},{Key=ProvaRun,Value=%s},{Key=Owner,Value=%s},{Key=OwnerUserId,Value=%s},{Key=ProvaExpires,Value=%d}]",
		runid, runid, owner(), confirmed.user_id, expires)

	-- Teardown runs LIFO, so each piece is deferred as it is made: the instance is terminated
	-- before its security group and key pair are deleted, which AWS requires.
	local dir = ctx:tempdir("ssh")
	local keyfile = dir .. "/id_ed25519"
	local_cmd({ "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", runid, "-f", keyfile })
	must(target, { "ec2", "import-key-pair", "--key-name", runid, "--public-key-material", "fileb://" .. keyfile .. ".pub",
		"--tag-specifications", "ResourceType=key-pair,Tags=" .. tags })
	ctx:defer(function()
		if not call(target, { "ec2", "delete-key-pair", "--key-name", runid }):ok() then
			warn("could not delete key pair " .. runid .. "; `ec2.sweep` removes it once it expires")
		end
	end)

	local sg = must(target, { "ec2", "create-security-group", "--group-name", runid, "--vpc-id", vpc,
		"--description", "ssh to " .. runid .. " from the machine that launched it",
		"--tag-specifications", "ResourceType=security-group,Tags=" .. tags, "--query", "GroupId", "--output", "text" })
	ctx:defer(function()
		local function release() return call(target, { "ec2", "delete-security-group", "--group-id", sg }):ok() end
		-- An instance still shutting down holds its group, so with gone = "shutting-down" one try is
		-- the whole budget and the sweep finishes the job.
		local released
		if gone == "shutting-down" then
			released = release()
		else
			released = pcall(prova.retry, release, { timeout = M.timeouts.release, every = "5s" })
		end
		if not released then
			warn("could not delete security group " .. sg .. "; `ec2.sweep` removes it once it expires")
		end
	end)
	local me = opts.ssh_cidr
	if not me then
		local seen = local_cmd({ "curl", "-fsS", "https://checkip.amazonaws.com" })
		local o1, o2, o3, o4 = seen:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
		if not (o1 and tonumber(o1) <= 255 and tonumber(o2) <= 255 and tonumber(o3) <= 255 and tonumber(o4) <= 255) then
			error("ec2.instance: checkip.amazonaws.com answered " .. string.format("%q", seen) .. ", not an IPv4 address", 0)
		end
		me = seen .. "/32"
	end
	must(target, { "ec2", "authorize-security-group-ingress", "--group-id", sg, "--protocol", "tcp", "--port", "22",
		"--cidr", me })


	local image = opts.image or must(target, { "ssm", "get-parameter", "--name", IMAGE_PARAMETER,
		"--query", "Parameter.Value", "--output", "text" })
	-- The mapping must name the image's own root device, or it attaches a second volume and the root
	-- volume keeps the image's defaults: unencrypted, at the image's size.
	local root = must(target, { "ec2", "describe-images", "--image-ids", image,
		"--query", "Images[0].RootDeviceName", "--output", "text" })
	if root == "" or root == "None" then
		error("ec2.instance: image " .. image .. " has no root device name", 0)
	end
	-- user_data may carry a credential: it reaches the CLI as a 0600 file in a 0700 directory, never
	-- in argv (which narration, ps and errors show), and the file is gone once run-instances returns.
	local private = ctx:tempdir("user-data")
	local_cmd({ "chmod", "700", private })
	local user_data_file = private .. "/user-data"
	fs.write(user_data_file, user_data)
	local_cmd({ "chmod", "600", user_data_file })
	local launched, id = pcall(must, target, { "ec2", "run-instances", "--image-id", image, "--instance-type", itype,
		"--key-name", runid, "--security-group-ids", sg,
		"--metadata-options", "HttpTokens=required,HttpEndpoint=enabled",
		"--instance-initiated-shutdown-behavior", "terminate",
		"--user-data", "file://" .. user_data_file,
		"--block-device-mappings", string.format(
			"DeviceName=%s,Ebs={VolumeSize=%d,VolumeType=gp3,Encrypted=true,DeleteOnTermination=true}", root, opts.disk or 20),
		"--tag-specifications", "ResourceType=instance,Tags=" .. tags, "ResourceType=volume,Tags=" .. tags,
		"--query", "Instances[0].InstanceId", "--output", "text" })
	pcall(fs.remove_all, private)
	if not launched then error(id, 0) end
	ctx:defer(function()
		local find = " (find it by tag ProvaRun=" .. runid .. ")"
		local stop = call(target, { "ec2", "terminate-instances", "--instance-ids", id })
		if not stop:ok() then
			error("ec2: terminating " .. id .. " failed" .. find .. ":\n" .. trim(stop.stderr), 0)
		end
		if gone == "terminated" then
			local waited = call(target, { "ec2", "wait", "instance-terminated", "--instance-ids", id }, M.timeouts.wait)
			if not waited:ok() then
				error("ec2: " .. id .. " did not reach terminated" .. find .. ":\n" .. trim(waited.stderr), 0)
			end
		end
	end)

	must(target, { "ec2", "wait", "instance-running", "--instance-ids", id }, M.timeouts.wait)
	local placed = must(target, { "ec2", "describe-instances", "--instance-ids", id, "--query",
		"Reservations[0].Instances[0].[PublicIpAddress,PrivateIpAddress,Placement.AvailabilityZone]", "--output", "text" })
	local ip, private_ip, zone = placed:match("^(%S+)%s+(%S+)%s+(%S+)$")
	if ready == "ssh" and (not ip or ip == "None") then
		error("ec2.instance: " .. id .. " has no public IP address to reach over ssh (subnet without public IPs?)", 0)
	end
	local at = user .. "@" .. ip
	local ssh = { "-i", keyfile, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=accept-new", "-o", "UserKnownHostsFile=" .. dir .. "/known_hosts",
		"-o", "ConnectTimeout=5" }

	-- Running is the API's word; ready is ssh answering, which is what a consumer uses. A request
	-- for "running" never reaches the instance, so it suits an API stand-in whose addresses are
	-- not the instance's.
	if ready == "ssh" then
		prova.retry(function()
			return shell.run(join({ "ssh" }, ssh, { "--", at, "true" }), { timeout = "30s" }):ok()
		end, { timeout = M.timeouts.wait, every = "5s", message = "ssh never answered on " .. ip })
	end

	local inst = {
		url = "ssh://" .. at,
		id = id,
		ip = ip,
		private_ip = private_ip,
		zone = zone,
		user = user,
		run_tag = runid,
		expires = expires,
		ssh = table.concat(join({ "ssh" }, ssh, { at }), " "),
	}

	if ready == "ssh" then
		bind(inst, ssh, at)
	else
		local function unreachable() error("ec2: " .. id .. " was launched with ready = \"" .. ready .. "\"; it is not reached over ssh", 0) end
		inst.run, inst.copy, inst.cloud_init = unreachable, unreachable, unreachable
	end
	return inst
end

--- An instance handle from what a held topology hands a run: its data (`id`, `ip`, `ssh`, …),
--- with `run`, `copy` and `cloud_init` rebuilt from its `ssh` command. A live handle is returned
--- as it is.
function M.attach(value)
	if type(value) ~= "table" then error("ec2.attach: an instance's value is a table", 0) end
	if type(value.run) == "function" then return value end
	if type(value.ssh) ~= "string" or not value.ssh:match("^ssh ") then
		error("ec2.attach: this value carries no ssh command (an instance launched with ready = \"running\", or not an ec2 instance)", 0)
	end
	local words = {}
	for w in value.ssh:gmatch("%S+") do words[#words + 1] = w end
	local at = table.remove(words)
	table.remove(words, 1)
	local inst = {}
	for k, v in pairs(value) do inst[k] = v end
	return bind(inst, words, at)
end

M.topologies.instance = M.instance

return M
