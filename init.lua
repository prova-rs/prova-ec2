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
M.timeouts = { aws = "120s", wait = "600s", ssh = "300s", release = "120s" }

-- AWS's public parameter for the current Ubuntu 24.04 image, in whatever region the target names.
local IMAGE_PARAMETER = "/aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id"
local DEFAULT_TYPES = { "t3.*" }
local DEFAULT_MAX_LIFE = "4h"
local REQUEST_KEYS = {
	target = true, type = true, image = true, disk = true, user = true,
	authorized_keys = true, max_life = true, ready = true, ssh_cidr = true,
}
local READY = { ssh = true, running = true }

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
local function aws_argv(target, args)
	local argv = { "aws" }
	if target.profile then argv = join(argv, { "--profile", target.profile }) end
	return join(argv, { "--region", target.region }, args)
end

local function call(target, args, timeout)
	return shell.run(aws_argv(target, args), { timeout = timeout or M.timeouts.aws, env = target.env })
end

local function must(target, args, timeout)
	local r = call(target, args, timeout)
	if not r:ok() then
		error("aws " .. table.concat(args, " ") .. " failed:\n" .. trim((r.stdout or "") .. (r.stderr or "")), 0)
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
	local who = call(target, { "sts", "get-caller-identity", "--query", "Account", "--output", "text" })
	if not who:ok() then
		error("ec2: no AWS session for profile " .. tostring(target.profile) .. ":\n" .. trim(who.stderr), 0)
	end
	local confirmed = { account = trim(who.stdout), region = target.region, profile = target.profile }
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

-- The Owner tag: the user the process runs as.
local function owner()
	return local_cmd({ "whoami" })
end

local function mine()
	return { "Name=tag:Prova,Values=ec2", "Name=tag:Owner,Values=" .. owner() }
end

--- List the caller's expired prova resources: instances, security groups and key pairs tagged
--- Prova=ec2 and Owner=<whoami> whose ProvaExpires has passed. Changes nothing.
function M.expired(target)
	M.preflight(target)
	local filters, now = mine(), os.time()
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
--- pairs. Returns what it removed.
function M.sweep(target)
	local found = M.expired(target)
	local swept = { instances = found.instances, security_groups = {}, key_pairs = {} }
	if #found.instances > 0 then
		must(target, join({ "ec2", "terminate-instances", "--instance-ids" }, found.instances))
		must(target, join({ "ec2", "wait", "instance-terminated", "--instance-ids" }, found.instances), M.timeouts.wait)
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
	local ready = opts.ready or "ssh"
	if not READY[ready] then
		error("ec2.instance: ready is \"ssh\" or \"running\"; got " .. tostring(ready), 0)
	end
	if opts.ssh_cidr ~= nil and not tostring(opts.ssh_cidr):match("^%d+%.%d+%.%d+%.%d+/%d+$") then
		error("ec2.instance: ssh_cidr is an IPv4 CIDR, like 203.0.113.7/32; got " .. tostring(opts.ssh_cidr), 0)
	end
	M.preflight(target)

	local user = opts.user or "ubuntu"
	local runid = string.format("prova-%d-%06d", os.time(), math.random(0, 999999))
	local expires = os.time() + life * 60
	local tags = string.format(
		"[{Key=Name,Value=%s},{Key=Prova,Value=ec2},{Key=ProvaRun,Value=%s},{Key=Owner,Value=%s},{Key=ProvaExpires,Value=%d}]",
		runid, runid, owner(), expires)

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

	local vpc = must(target, { "ec2", "describe-vpcs", "--filters", "Name=is-default,Values=true",
		"--query", "Vpcs[0].VpcId", "--output", "text" })
	local sg = must(target, { "ec2", "create-security-group", "--group-name", runid, "--vpc-id", vpc,
		"--description", "ssh to " .. runid .. " from the machine that launched it",
		"--tag-specifications", "ResourceType=security-group,Tags=" .. tags, "--query", "GroupId", "--output", "text" })
	ctx:defer(function()
		local released = pcall(prova.retry, function()
			return call(target, { "ec2", "delete-security-group", "--group-id", sg }):ok()
		end, { timeout = M.timeouts.release, every = "5s" })
		if not released then
			warn("could not delete security group " .. sg .. "; `ec2.sweep` removes it once it expires")
		end
	end)
	local me = opts.ssh_cidr or (local_cmd({ "curl", "-fsS", "https://checkip.amazonaws.com" }) .. "/32")
	must(target, { "ec2", "authorize-security-group-ingress", "--group-id", sg, "--protocol", "tcp", "--port", "22",
		"--cidr", me })

	-- cloud-init: the keys people use, and the shutdown that ends the instance after max_life.
	local cloud = { "#cloud-config" }
	if opts.authorized_keys and #opts.authorized_keys > 0 then
		cloud[#cloud + 1] = "ssh_authorized_keys:"
		for _, key in ipairs(opts.authorized_keys) do
			cloud[#cloud + 1] = "  - " .. string.format("%q", key)
		end
	end
	cloud[#cloud + 1] = "runcmd:"
	cloud[#cloud + 1] = string.format('  - [shutdown, -P, "+%d"]', life)

	local image = opts.image or must(target, { "ssm", "get-parameter", "--name", IMAGE_PARAMETER,
		"--query", "Parameter.Value", "--output", "text" })
	-- The mapping must name the image's own root device, or it attaches a second volume and the root
	-- volume keeps the image's defaults: unencrypted, at the image's size.
	local root = must(target, { "ec2", "describe-images", "--image-ids", image,
		"--query", "Images[0].RootDeviceName", "--output", "text" })
	if root == "" or root == "None" then
		error("ec2.instance: image " .. image .. " has no root device name", 0)
	end
	local id = must(target, { "ec2", "run-instances", "--image-id", image, "--instance-type", itype,
		"--key-name", runid, "--security-group-ids", sg,
		"--metadata-options", "HttpTokens=required,HttpEndpoint=enabled",
		"--instance-initiated-shutdown-behavior", "terminate",
		"--user-data", table.concat(cloud, "\n") .. "\n",
		"--block-device-mappings", string.format(
			"DeviceName=%s,Ebs={VolumeSize=%d,VolumeType=gp3,Encrypted=true,DeleteOnTermination=true}", root, opts.disk or 20),
		"--tag-specifications", "ResourceType=instance,Tags=" .. tags, "ResourceType=volume,Tags=" .. tags,
		"--query", "Instances[0].InstanceId", "--output", "text" })
	ctx:defer(function()
		local find = " (find it by tag ProvaRun=" .. runid .. ")"
		local stop = call(target, { "ec2", "terminate-instances", "--instance-ids", id })
		if not stop:ok() then
			error("ec2: terminating " .. id .. " failed" .. find .. ":\n" .. trim(stop.stderr), 0)
		end
		local gone = call(target, { "ec2", "wait", "instance-terminated", "--instance-ids", id }, M.timeouts.wait)
		if not gone:ok() then
			error("ec2: " .. id .. " did not reach terminated" .. find .. ":\n" .. trim(gone.stderr), 0)
		end
	end)

	must(target, { "ec2", "wait", "instance-running", "--instance-ids", id }, M.timeouts.wait)
	local placed = must(target, { "ec2", "describe-instances", "--instance-ids", id, "--query",
		"Reservations[0].Instances[0].[PublicIpAddress,PrivateIpAddress,Placement.AvailabilityZone]", "--output", "text" })
	local ip, private_ip, zone = placed:match("^(%S+)%s+(%S+)%s+(%S+)$")
	local at = user .. "@" .. ip
	local ssh = { "-i", keyfile, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=accept-new", "-o", "UserKnownHostsFile=" .. dir .. "/known_hosts",
		"-o", "ConnectTimeout=5" }

	-- Running is the API's word; ready is ssh answering, which is what a consumer uses. A request
	-- for "running" never reaches the instance, so it suits an API stand-in whose addresses are
	-- not the instance's.
	if ready == "ssh" then
		prova.retry(function()
			return shell.run(join({ "ssh" }, ssh, { at, "true" }), { timeout = "30s" }):ok()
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

	--- Run argv on the instance over ssh; returns stdout and raises on a non-zero exit.
	function inst:run(argv, run_opts)
		if ready ~= "ssh" then error("ec2: " .. id .. " was launched with ready = \"" .. ready .. "\"; it is not reached over ssh", 0) end
		local quoted = {}
		for i, a in ipairs(argv) do quoted[i] = "'" .. a:gsub("'", "'\\''") .. "'" end
		return local_cmd(join({ "ssh" }, ssh, { at, table.concat(quoted, " ") }),
			(run_opts or {}).timeout or M.timeouts.ssh)
	end

	--- Copy a local file to a path on the instance.
	function inst:copy(src, dst, run_opts)
		if ready ~= "ssh" then error("ec2: " .. id .. " was launched with ready = \"" .. ready .. "\"; it is not reached over ssh", 0) end
		local_cmd(join({ "scp", "-q" }, ssh, { src, at .. ":" .. dst }), (run_opts or {}).timeout or M.timeouts.ssh)
	end

	return inst
end

M.topologies.instance = M.instance

return M
