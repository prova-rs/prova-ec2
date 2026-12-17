-- Self-test for prova-ec2, scripted tier: `shell.run` is replaced by a fake AWS CLI (and ssh, scp,
-- ssh-keygen, curl) that records every call and answers as AWS would. These prove the commands the
-- package sends, in order, and what it does with each answer. They run everywhere and cost nothing.
-- docs/design/contract.md, "What is proven where".

local ec2 = require("ec2")
local C = "docs/design/contract.md#"

local TARGET = { account_name = "test (dev)", region = "us-east-2" }
-- The real shell.run, kept before any proof replaces it: a fake nested in another must still reach it.
local REAL_RUN = shell.run

local function result(code, stdout, stderr)
	return {
		code = code,
		stdout = stdout or "",
		stderr = stderr or "",
		ok = function(self) return self.code == 0 end,
	}
end

local DEFAULTS = {
	{ "sts get-caller-identity", "111122223333\tAROATESTROLE:tester" },
	{ "account get-account-information", "test (dev)" },
	{ "describe-vpcs", "vpc-1" },
	{ "create-security-group", "sg-1" },
	{ "ssm get-parameter", "ami-1" },
	{ "describe-images", "/dev/sda1" },
	{ "run-instances", "i-1" },
	{ "--instance-ids i-1 --query Reservations[0].Instances[0].[", "3.3.3.3\t10.0.0.1\tus-east-2a" },
	{ "checkip", "1.2.3.4" },
	{ "whoami", "tester" },
}

-- Replace shell.run for the rest of the proof. `answers` maps a substring of the joined argv to a
-- result (checked before the defaults). Returns the record of calls: { line, opts }.
local function scripted(t, answers)
	local calls = {}
	local real = shell.run
	shell.run = function(argv, opts)
		if argv[1] == "chmod" then return REAL_RUN(argv, opts) end
		local raw = table.concat(argv, " ")
		-- `line` shows what reaches AWS: a --user-data file:// read as the CLI reads it. `raw` is the argv.
		local line, mode = raw, nil
		local path = raw:match("%-%-user%-data file://(%S+)")
		if path then
			line = raw:gsub("file://" .. path:gsub("%p", "%%%0"), (fs.read(path):gsub("%%", "%%%%")), 1)
			mode = REAL_RUN({ "ls", "-l", path }, { timeout = "10s" }).stdout:sub(1, 10)
		end
		calls[#calls + 1] = { line = line, raw = raw, user_data_file = path, user_data_mode = mode, opts = opts or {} }
		for pattern, answer in pairs(answers or {}) do
			if line:find(pattern, 1, true) then return answer end
		end
		for _, d in ipairs(DEFAULTS) do
			if line:find(d[1], 1, true) then return result(0, d[2]) end
		end
		return result(0)
	end
	t:defer(function() shell.run = real end)
	return calls
end

-- A stand-in for a fixture context: it records what the package defers, so the proof can run the
-- teardown itself and see exactly what it does.
local function recording_ctx()
	local deferred, dirs = {}, {}
	local ctx = {
		defer = function(_, fn) deferred[#deferred + 1] = fn end,
		tempdir = function(_, name)
			dirs[name or ""] = dirs[name or ""] or fs.tempdir()
			return dirs[name or ""]
		end,
	}
	return ctx, function()
		for i = #deferred, 1, -1 do deferred[i]() end
	end
end

local function lines(calls, pattern)
	local found = {}
	for _, c in ipairs(calls) do
		if c.line:find(pattern, 1, true) then found[#found + 1] = c end
	end
	return found
end

local function launch(t, request, answers)
	local calls = scripted(t, answers)
	local ctx, teardown = recording_ctx()
	local req = { target = TARGET }
	for k, v in pairs(request or {}) do req[k] = v end
	local inst = ec2.instance(ctx, req)
	return inst, calls, teardown
end

prova.test("the namespace carries the functions, the capability and the topology", { covers = C .. "namespace" }, function(t)
	for _, name in ipairs({ "instance", "preflight", "sweep", "expired", "state", "attach" }) do
		t:expect(type(ec2[name]), name):equals("function")
	end
	t:expect(type(ec2.capabilities.aws_session)):equals("function")
	t:expect(type(ec2.topologies.instance)):equals("function")
end)

prova.test("nothing runs without a target", { covers = C .. "target-required" }, function(t)
	local calls = scripted(t)
	local ctx = recording_ctx()
	for _, call in ipairs({
		function() return ec2.instance(ctx, {}) end,
		function() return ec2.preflight(nil) end,
		function() return ec2.sweep({ region = "us-east-2" }) end,
		function() return ec2.state("i-1", { account = "1" }) end,
	}) do
		local ok, err = pcall(call)
		t:expect(ok):is_false()
		t:expect(tostring(err)):contains("target")
	end
	t:expect(#calls, "commands run"):equals(0)
end)

prova.test("another account is refused before anything is changed", { covers = C .. "account-guard" }, function(t)
	local calls = scripted(t)
	local ctx = recording_ctx()
	local ok, err = pcall(ec2.instance, ctx, { target = { account_name = "someone else", region = "us-east-2" } })
	t:expect(ok):is_false()
	t:expect(tostring(err)):contains("wrong AWS account")
	ok, err = pcall(ec2.preflight, { account = "999999999999", region = "us-east-2" })
	t:expect(ok):is_false()
	t:expect(tostring(err)):contains("wrong AWS account")
	for _, verb in ipairs({ "import-key-pair", "create-security-group", "run-instances" }) do
		t:expect(#lines(calls, verb), verb):equals(0)
	end
end)

prova.test("every AWS command runs in the target's region, and a request cannot choose one", { covers = C .. "region-pinned" }, function(t)
	local profiled = { account_name = TARGET.account_name, region = TARGET.region, profile = "sandbox",
		env = { AWS_REGION = "eu-west-1", AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE" } }
	local _, calls = launch(t, { target = profiled })
	for _, c in ipairs(calls) do
		if c.line:match("^aws ") then
			-- The command line is only the command: the word after `aws` is the service.
			t:expect(c.line:match("^aws (%S+)"):sub(1, 1), c.line):never():equals("-")
			t:expect(c.line:find("--region", 1, true), c.line):is_nil()
			t:expect(c.line:find("--profile", 1, true), c.line):is_nil()
			t:expect(c.opts.env.AWS_REGION, c.line):equals("us-east-2")
			t:expect(c.opts.env.AWS_DEFAULT_REGION, c.line):equals("us-east-2")
			t:expect(c.opts.env.AWS_PROFILE, c.line):equals("sandbox")
			t:expect(c.opts.env.AWS_ACCESS_KEY_ID, "the target's env keys yield to its profile"):equals("")
			t:expect(c.opts.env.AWS_SESSION_TOKEN, c.line):equals("")
		end
	end
	local _, bare = launch(t)
	local first = lines(bare, "sts get-caller-identity")[1]
	t:expect(first.opts.env.AWS_PROFILE, "no profile, no AWS_PROFILE"):is_nil()
	t:expect(first.opts.env.AWS_ACCESS_KEY_ID, "no profile, credentials untouched"):is_nil()
	for _, bad in ipairs({ { region = "eu-west-1" }, { account = "1" }, { bogus = true } }) do
		local calls2 = scripted(t)
		local req = { target = TARGET }
		for k, v in pairs(bad) do req[k] = v end
		local ok, err = pcall(ec2.instance, recording_ctx(), req)
		t:expect(ok):is_false()
		t:expect(tostring(err)):contains("not a request option")
		t:expect(#calls2, "commands run"):equals(0)
	end
end)

prova.test("only allowed instance types launch", { covers = C .. "types-allowed" }, function(t)
	local calls = scripted(t)
	local ok, err = pcall(ec2.instance, recording_ctx(), { target = TARGET, type = "m5.24xlarge" })
	t:expect(ok):is_false()
	t:expect(tostring(err)):contains("m5.24xlarge")
	t:expect(#calls, "commands run"):equals(0)
	local _, launched = launch(t, { type = "t3.small" })
	t:expect(#lines(launched, "--instance-type t3.small")):equals(1)
	local wide = { account_name = TARGET.account_name, region = TARGET.region, instance_types = { "g5.*" } }
	local _, gpu = launch(t, { target = wide, type = "g5.xlarge" })
	t:expect(#lines(gpu, "--instance-type g5.xlarge")):equals(1)
end)

prova.test("the launch requires IMDSv2, encrypts its volumes and terminates on shutdown", { covers = C .. "hardened-launch" }, function(t)
	local _, calls = launch(t)
	local run = lines(calls, "run-instances")[1].line
	t:expect(run):contains("HttpTokens=required")
	t:expect(run):contains("Encrypted=true")
	t:expect(run):contains("--instance-initiated-shutdown-behavior terminate")
	t:expect(run):contains("DeviceName=/dev/sda1,")
	local _, other = launch(t, { image = "ami-al2023" }, { ["describe-images --image-ids ami-al2023"] = result(0, "/dev/xvda\n") })
	t:expect(lines(other, "run-instances")[1].line, "an image whose root device is /dev/xvda"):contains("DeviceName=/dev/xvda,")
end)

prova.test("an instance ends itself after its max life", { covers = C .. "max-life" }, function(t)
	local before = os.time()
	local _, calls = launch(t)
	local run = lines(calls, "run-instances")[1].line
	t:expect(run):contains("shutdown")
	t:expect(run):contains("+240")
	local expires = tonumber(run:match("Key=ProvaExpires,Value=(%d+)"))
	t:expect(expires, "ProvaExpires"):gte(before + 4 * 3600)
	t:expect(expires, "ProvaExpires"):lte(os.time() + 4 * 3600)
	local _, short = launch(t, { max_life = "90m" })
	t:expect(lines(short, "run-instances")[1].line):contains("+90")
end)

prova.test("each instance gets its own key pair and security group, tagged", { covers = C .. "self-contained" }, function(t)
	local _, calls = launch(t)
	t:expect(#lines(calls, "ssh-keygen -q -t ed25519")):equals(1)
	t:expect(#lines(calls, "import-key-pair")):equals(1)
	t:expect(#lines(calls, "create-security-group")):equals(1)
	t:expect(lines(calls, "authorize-security-group-ingress")[1].line):contains("--cidr 1.2.3.4/32")
	for _, verb in ipairs({ "import-key-pair", "create-security-group", "run-instances" }) do
		local line = lines(calls, verb)[1].line
		for _, key in ipairs({ "Key=Prova,Value=ec2", "Key=ProvaRun,", "Key=Owner,Value=tester", "Key=OwnerUserId,Value=AROATESTROLE:tester", "Key=ProvaExpires," }) do
			t:expect(line, verb):contains(key)
		end
	end
end)

prova.test("authorized keys go in through cloud-init, never into an agent", { covers = C .. "authorized-keys" }, function(t)
	local _, calls = launch(t, { authorized_keys = { "ssh-ed25519 AAAAexample me@laptop" } })
	t:expect(lines(calls, "run-instances")[1].line):contains("ssh-ed25519 AAAAexample me@laptop")
	t:expect(#lines(calls, "ssh-add"), "ssh-add calls"):equals(0)
end)

prova.test("the handle is returned once ssh answers", { covers = C .. "ready-over-ssh" }, function(t)
	local inst, calls = launch(t)
	local probes = 0
	for _, c in ipairs(calls) do
		if c.line:match("^ssh %-i ") then probes = probes + 1 end
	end
	t:expect(probes, "ssh before return"):gte(1)
	t:expect(lines(calls, "ssh -i ")[1].line, "the probe"):contains(" -- ubuntu@3.3.3.3 true")
	t:expect(inst.id):equals("i-1")
	t:expect(inst.ip):equals("3.3.3.3")
	t:expect(inst.private_ip):equals("10.0.0.1")
	t:expect(inst.zone):equals("us-east-2a")
	t:expect(inst.url):equals("ssh://ubuntu@3.3.3.3")
	inst:run({ "echo", "it's" })
	local last = calls[#calls].line
	t:expect(last):contains("-i ")
	t:expect(last):contains("'it'\\''s'")
end)

prova.test("every command has a time limit", { covers = C .. "bounded" }, function(t)
	local inst, calls = launch(t)
	for _, c in ipairs(calls) do
		t:expect(c.opts.timeout, c.line):never():is_nil()
	end
	t:expect(lines(calls, "sts get-caller-identity")[1].opts.timeout):equals("120s")
	t:expect(lines(calls, "wait instance-running")[1].opts.timeout):equals("600s")
	inst:run({ "true" })
	t:expect(calls[#calls].opts.timeout):equals("300s")
	inst:run({ "true" }, { timeout = "5s" })
	t:expect(calls[#calls].opts.timeout):equals("5s")
end)

prova.test("teardown terminates, then deletes the security group, then the key pair", { covers = C .. "teardown" }, function(t)
	local _, calls, teardown = launch(t)
	local from = #calls
	teardown()
	local order = {}
	for i = from + 1, #calls do
		for _, verb in ipairs({ "terminate-instances", "wait instance-terminated", "delete-security-group", "delete-key-pair" }) do
			if calls[i].line:find(verb, 1, true) then order[#order + 1] = verb end
		end
	end
	t:expect(table.concat(order, ",")):equals("terminate-instances,wait instance-terminated,delete-security-group,delete-key-pair")
end)

prova.test("a failed termination raises, and a failed delete only warns", { covers = C .. "teardown" }, function(t)
	local inst, _, teardown = launch(t, nil, { ["terminate-instances"] = result(1, "", "boom") })
	local ok, err = pcall(teardown)
	t:expect(ok):is_false()
	t:expect(tostring(err)):contains(inst.run_tag)

	local saved = ec2.timeouts.release
	ec2.timeouts.release = "1s"
	t:defer(function() ec2.timeouts.release = saved end)
	local _, calls, teardown2 = launch(t, nil, {
		["delete-security-group"] = result(1, "", "DependencyViolation"),
		["delete-key-pair"] = result(1, "", "nope"),
	})
	ok = pcall(teardown2)
	t:expect(ok, "teardown with failed deletes"):is_true()
	t:expect(#lines(calls, "delete-key-pair"), "key pair still attempted"):gte(1)
end)

prova.test("sweep removes only the caller's expired, tagged resources", { covers = C .. "sweep" }, function(t)
	local past, future = tostring(os.time() - 60), tostring(os.time() + 3600)
	local calls = scripted(t, {
		["describe-instances --filters"] = result(0, "i-old\t" .. past .. "\ni-new\t" .. future .. "\n"),
		["describe-security-groups --filters"] = result(0, "sg-old\t" .. past .. "\nsg-new\t" .. future .. "\n"),
		["describe-key-pairs --filters"] = result(0, "key-old\t" .. past .. "\nkey-new\t" .. future .. "\n"),
	})
	local swept = ec2.sweep(TARGET)
		for _, verb in ipairs({ "describe-instances --filters", "describe-security-groups --filters", "describe-key-pairs --filters" }) do
		local line = lines(calls, verb)[1].line
		t:expect(line, verb):contains("Name=tag:Prova,Values=ec2")
		t:expect(line, verb):contains("Name=tag:Owner,Values=tester")
		t:expect(line, verb):contains("Name=tag:OwnerUserId,Values=AROATESTROLE:*")
	end
	t:expect(lines(calls, "terminate-instances")[1].line):contains("i-old")
	t:expect(lines(calls, "terminate-instances")[1].line):never():contains("i-new")
	t:expect(#lines(calls, "--group-id sg-old")):gte(1)
	t:expect(#lines(calls, "--group-id sg-new")):equals(0)
	t:expect(#lines(calls, "--key-name key-old")):equals(1)
	t:expect(#lines(calls, "--key-name key-new")):equals(0)
	t:expect(table.concat(swept.instances, ",")):equals("i-old")
end)

prova.test("expired lists the caller's expired, tagged resources and changes nothing", { covers = C .. "sweep" }, function(t)
	local past, future = tostring(os.time() - 60), tostring(os.time() + 3600)
	local calls = scripted(t, {
		["describe-instances --filters"] = result(0, "i-old\t" .. past .. "\ni-new\t" .. future .. "\n"),
		["describe-security-groups --filters"] = result(0, "sg-old\t" .. past .. "\n"),
		["describe-key-pairs --filters"] = result(0, ""),
	})
	local found = ec2.expired(TARGET)
	t:expect(table.concat(found.instances, ",")):equals("i-old")
	t:expect(table.concat(found.security_groups, ",")):equals("sg-old")
	t:expect(#found.key_pairs):equals(0)
	for _, verb in ipairs({ "terminate-instances", "delete-security-group", "delete-key-pair" }) do
		t:expect(#lines(calls, verb), verb):equals(0)
	end
end)

prova.test("a target's env goes to every AWS command and nothing else", { covers = C .. "target-env" }, function(t)
	local env = { AWS_ENDPOINT_URL = "https://127.0.0.1:1", AWS_PROFILE = "default" }
	local target = { account_name = TARGET.account_name, region = TARGET.region, env = env }
	local inst, calls, teardown = launch(t, { target = target })
	inst:run({ "true" })
	teardown()
	local aws, other = 0, 0
	for _, c in ipairs(calls) do
		if c.line:match("^aws ") then
			aws = aws + 1
			for k, v in pairs(env) do t:expect(c.opts.env[k], c.line .. " " .. k):equals(v) end
			t:expect(c.opts.env.AWS_REGION, c.line):equals("us-east-2")
		else
			other = other + 1
			t:expect(c.opts.env, c.line):is_nil()
		end
	end
	t:expect(aws, "aws commands"):gte(10)
	t:expect(other, "ssh, scp, curl and ssh-keygen commands"):gte(3)
	local ok, err = pcall(ec2.preflight, { account_name = "x", region = "us-east-2", env = "AWS_PROFILE=default" })
	t:expect(ok):is_false()
	t:expect(tostring(err)):contains("env")
end)

prova.test("ready = running returns without ssh, and the handle refuses ssh", { covers = C .. "ready-over-ssh" }, function(t)
	local inst, calls = launch(t, { ready = "running" })
	for _, c in ipairs(calls) do
		t:expect(c.line:match("^ssh ") == nil, c.line):is_true()
	end
	t:expect(#lines(calls, "wait instance-running")):equals(1)
	t:expect(inst.id):equals("i-1")
	local ok, err = pcall(inst.run, inst, { "true" })
	t:expect(ok):is_false()
	t:expect(tostring(err)):contains("ready")
	ok = pcall(inst.copy, inst, "/etc/hosts", "/tmp/hosts")
	t:expect(ok, "copy"):is_false()
	local calls2 = scripted(t)
	ok, err = pcall(ec2.instance, recording_ctx(), { target = TARGET, ready = "soon" })
	t:expect(ok):is_false()
	t:expect(tostring(err)):contains("ready")
	t:expect(#calls2, "commands run"):equals(0)
end)

prova.test("ssh_cidr replaces the launching address and skips the lookup", { covers = C .. "self-contained" }, function(t)
	local _, calls = launch(t, { ssh_cidr = "203.0.113.7/32" })
	t:expect(#lines(calls, "checkip"), "address lookups"):equals(0)
	t:expect(lines(calls, "authorize-security-group-ingress")[1].line):contains("--cidr 203.0.113.7/32")
	local calls2 = scripted(t)
	for _, bad in ipairs({ "everyone", "0.0.0.0/0", "10.0.0.0/8", "10.1.0.0/15", "300.1.2.3/32", "10.1.2.3/33" }) do
		local ok, err = pcall(ec2.instance, recording_ctx(), { target = TARGET, ssh_cidr = bad })
		t:expect(ok, bad):is_false()
		t:expect(tostring(err), bad):contains("ssh_cidr")
	end
	t:expect(#calls2, "commands run"):equals(0)
	local _, wide = launch(t, { ssh_cidr = "10.1.0.0/16" })
	t:expect(lines(wide, "authorize-security-group-ingress")[1].line, "a /16"):contains("--cidr 10.1.0.0/16")
end)

prova.test("a sweep whose terminate fails still deletes the security groups and key pairs", { covers = C .. "sweep" }, function(t)
	local past = tostring(os.time() - 60)
	local calls = scripted(t, {
		["describe-instances --filters"] = result(0, "i-old\t" .. past .. "\n"),
		["describe-security-groups --filters"] = result(0, "sg-old\t" .. past .. "\n"),
		["describe-key-pairs --filters"] = result(0, "key-old\t" .. past .. "\n"),
		["terminate-instances"] = result(1, "", "UnauthorizedOperation"),
	})
	local swept = ec2.sweep(TARGET)
	t:expect(#swept.instances, "instances swept"):equals(0)
	t:expect(#lines(calls, "--group-id sg-old"), "security group delete"):gte(1)
	t:expect(#lines(calls, "--key-name key-old"), "key pair delete"):equals(1)
	t:expect(table.concat(swept.key_pairs, ",")):equals("key-old")
end)

-- A launch that fails part-way leaves its teardown behind: running it removes whatever was made.
local function cleaned(t, calls, teardown, made_instance)
	local from = #calls
	teardown()
	local verbs = {}
	for i = from + 1, #calls do
		for _, verb in ipairs({ "terminate-instances", "delete-security-group", "delete-key-pair" }) do
			if calls[i].line:find(verb, 1, true) then verbs[verb] = true end
		end
	end
	t:expect(verbs["terminate-instances"] == true, "instance terminated"):equals(made_instance)
	t:expect(verbs["delete-security-group"], "security group deleted"):is_true()
	t:expect(verbs["delete-key-pair"], "key pair deleted"):is_true()
end

prova.test("a launch that fails part-way is torn down as far as it got", { covers = C .. "teardown" }, function(t)
	local saved = ec2.timeouts.wait
	ec2.timeouts.wait = "1s"
	t:defer(function() ec2.timeouts.wait = saved end)
	for _, case in ipairs({
		{ name = "run-instances fails", answers = { ["run-instances"] = result(1, "", "InsufficientInstanceCapacity") }, instance = false },
		{ name = "the instance never runs", answers = { ["wait instance-running"] = result(255, "", "Waiter InstanceRunning failed") }, instance = true },
		{ name = "ssh never answers", answers = { ["ssh -i"] = result(255, "", "Connection refused") }, instance = true },
		{ name = "no public IP", answers = { ["--instance-ids i-1 --query Reservations[0].Instances[0].["] = result(0, "None\t10.0.0.1\tus-east-2a") }, instance = true },
	}) do
		local calls = scripted(t, case.answers)
		local ctx, teardown = recording_ctx()
		local ok = pcall(ec2.instance, ctx, { target = TARGET })
		t:expect(ok, case.name):is_false()
		cleaned(t, calls, teardown, case.instance)
	end
end)

prova.test("no default VPC or a bad address lookup is refused before anything is made", { covers = C .. "self-contained" }, function(t)
	for _, case in ipairs({
		{ answers = { ["describe-vpcs"] = result(0, "None\n") }, says = "no default VPC" },
		{ answers = { ["checkip"] = result(0, "<html>captive portal</html>") }, says = "not an IPv4 address" },
		{ answers = { ["checkip"] = result(0, "999.1.2.3") }, says = "not an IPv4 address" },
	}) do
		local calls = scripted(t, case.answers)
		local ctx, teardown = recording_ctx()
		local ok, err = pcall(ec2.instance, ctx, { target = TARGET })
		t:expect(ok):is_false()
		t:expect(tostring(err)):contains(case.says)
		t:expect(#lines(calls, "run-instances"), "instances launched"):equals(0)
		teardown()
	end
end)

prova.test("ssh and scp end their options before the destination", { covers = C .. "ready-over-ssh" }, function(t)
	local inst, calls = launch(t, { user = "-oProxyCommand=evil" })
	inst:run({ "true" })
	t:expect(calls[#calls].line):contains(" -- -oProxyCommand=evil@3.3.3.3 ")
	inst:copy("/etc/hosts", "/tmp/hosts")
	t:expect(calls[#calls].line):contains(" -- /etc/hosts -oProxyCommand=evil@3.3.3.3:/tmp/hosts")
end)

prova.test("user_data boots beside the package's cloud-config, and is refused when unknown or too big", { covers = C .. "user-data" }, function(t)
	local _, plain = launch(t)
	local single = lines(plain, "run-instances")[1].line
	t:expect(single):contains("--user-data #cloud-config")
	t:expect(single):never():contains("multipart")

	local mine = "#cloud-config\nruncmd:\n  - [sh, -c, 'echo hi > /var/tmp/x']\n"
	local _, calls = launch(t, { user_data = mine, max_life = "90m", authorized_keys = { "ssh-ed25519 AAAAk me" } })
	local run = lines(calls, "run-instances")[1].line
	t:expect(run):contains("Content-Type: multipart/mixed; boundary=")
	t:expect(run):contains('Content-Disposition: attachment; filename="prova-ec2.cfg"')
	t:expect(run):contains("ssh-ed25519 AAAAk me")
	-- The shutdown is its own shell part, which cloud-init runs and never merges with cloud-config.
	t:expect(run):contains('Content-Type: text/x-shellscript; charset="utf-8"')
	t:expect(run):contains('filename="prova-ec2-max-life.sh"')
	t:expect(run):contains("#!/bin/sh\nshutdown -P +90\n")
	t:expect(run:find("[shutdown, -P", 1, true), "no runcmd shutdown to be merged away"):is_nil()
	t:expect(run):contains("echo hi > /var/tmp/x")
	t:expect(run):contains("Merge-Type: list(append)+dict(recurse_array)+str()")
	local _, n = run:gsub('Content%-Type: text/cloud%-config; charset="utf%-8"', "")
	t:expect(n, "cloud-config parts"):equals(2)

	local _, nokeys = launch(t, { user_data = mine })
	local bare = lines(nokeys, "run-instances")[1].line
	t:expect(bare:find('filename="prova-ec2.cfg"', 1, true), "no keys, no package cloud-config part"):is_nil()
	t:expect(bare):contains("shutdown -P +240")

	-- Every way cloud-config can arrive leaves the shutdown part alone.
	for first, ctype in pairs({
		["#!/bin/sh\necho hi\n"] = "text/x-shellscript",
		["#cloud-config-archive\n- type: text/cloud-config\n  content: 'runcmd: [x]'\n"] = "text/cloud-config-archive",
		["#cloud-config-jsonp\n[{ \"op\": \"remove\", \"path\": \"/runcmd\" }]\n"] = "text/cloud-config-jsonp",
		["#include\nhttps://example.com/x\n"] = "text/x-include-url",
		["## template: jinja\n#cloud-config\nruncmd: [x]\n"] = "text/jinja2",
	}) do
		local _, c = launch(t, { user_data = first })
		local line = lines(c, "run-instances")[1].line
		t:expect(line, ctype):contains("Content-Type: " .. ctype .. ";")
		t:expect(line, ctype):contains("#!/bin/sh\nshutdown -P +240\n")
		t:expect(line:find("[shutdown, -P", 1, true), ctype .. ": no runcmd shutdown"):is_nil()
	end

	local calls2 = scripted(t)
	for _, bad in ipairs({ "echo no type line", "", "#cloud-config\n" .. string.rep("x", 13000) }) do
		local ok, err = pcall(ec2.instance, recording_ctx(), { target = TARGET, user_data = bad })
		t:expect(ok, bad:sub(1, 20)):is_false()
		t:expect(tostring(err), bad:sub(1, 20)):contains("user")
	end
	t:expect(#calls2, "commands run"):equals(0)
end)

prova.test("an IAM user's sweep matches its UserId exactly, and all_owners sweeps every owner", { covers = C .. "sweep" }, function(t)
	local calls = scripted(t, { ["sts get-caller-identity"] = result(0, "111122223333\tAIDAUSERID\n") })
	ec2.expired(TARGET)
	t:expect(lines(calls, "describe-key-pairs --filters")[1].line):contains("Name=tag:OwnerUserId,Values=AIDAUSERID ")
	local all = scripted(t)
	ec2.sweep(TARGET, { all_owners = true })
	for _, verb in ipairs({ "describe-instances --filters", "describe-security-groups --filters", "describe-key-pairs --filters" }) do
		local line = lines(all, verb)[1].line
		t:expect(line, verb):contains("Name=tag:Prova,Values=ec2")
		t:expect(line:find("Name=tag:Owner", 1, true), verb .. " filters no owner"):is_nil()
	end
	local ok, err = pcall(ec2.sweep, TARGET, { everyone = true })
	t:expect(ok):is_false()
	t:expect(tostring(err)):contains("not a sweep option")
end)

prova.test("user_data reaches AWS as a private file, never in argv or a failure, and is gone after", { covers = C .. "user-data-private" }, function(t)
	local marker = "BOOTSTRAP_TOKEN=eyJmarker.secret-value-42"
	local user_data = "#cloud-config\nwrite_files:\n  - path: /etc/x/install.env\n    content: '" .. marker .. "'\n"
	for _, case in ipairs({
		{ name = "a launch that succeeds", answers = {} },
		{ name = "a failed run-instances", answers = { ["run-instances"] = result(1, "", "InsufficientInstanceCapacity") } },
	}) do
		local calls = scripted(t, case.answers)
		local ctx, teardown = recording_ctx()
		local ok, err = pcall(ec2.instance, ctx, { target = TARGET, user_data = user_data })
		local run = lines(calls, "run-instances")[1]
		t:expect(run.raw, case.name):contains("--user-data file://")
		t:expect(run.line, case.name .. ": the CLI reads the caller's user data"):contains(marker)
		t:expect(run.user_data_mode, case.name .. ": the file is private"):equals("-rw-------")
		t:expect(fs.exists(run.user_data_file), case.name .. ": the file is removed"):is_false()
		for _, c in ipairs(calls) do
			t:expect(c.raw:find(marker, 1, true), case.name .. ": user data in an argv"):is_nil()
		end
		if case.answers["run-instances"] then
			t:expect(ok, case.name):is_false()
			t:expect(tostring(err)):contains("--user-data <elided>")
			t:expect(tostring(err):find(marker, 1, true), "user data in the error"):is_nil()
			t:expect(tostring(err):find("file://", 1, true), "the file path in the error"):is_nil()
		else
			t:expect(ok, tostring(err)):is_true()
		end
		teardown()
	end
end)

prova.test("gone = shutting-down fires the termination and moves on; the default waits for terminated", { covers = C .. "gone" }, function(t)
	local saved = ec2.timeouts.release
	ec2.timeouts.release = "1s"
	t:defer(function() ec2.timeouts.release = saved end)
	local held = result(254, "", "An error occurred (DependencyViolation): resource sg-1 has a dependent object")
	for _, case in ipairs({
		{ gone = "shutting-down", waits = 0, sg_tries = function(n) return n == 1 end },
		{ gone = nil, waits = 1, sg_tries = function(n) return n >= 1 end },
	}) do
		local name = case.gone or "the default"
		local calls = scripted(t, { ["delete-security-group"] = held })
		local ctx, teardown = recording_ctx()
		local ok, err = pcall(ec2.instance, ctx, { target = TARGET, gone = case.gone })
		t:expect(ok, name .. ": " .. tostring(err)):is_true()
		local from = #calls
		local torn = pcall(teardown)
		t:expect(torn, name .. ": a group still held warns, it does not raise"):is_true()
		local after = {}
		for i = from + 1, #calls do after[#after + 1] = calls[i] end
		t:expect(#lines(after, "terminate-instances"), name .. ": terminated"):equals(1)
		t:expect(#lines(after, "wait instance-terminated"), name .. ": waits for terminated"):equals(case.waits)
		local tries = #lines(after, "delete-security-group")
		t:expect(case.sg_tries(tries), name .. ": security group tries, got " .. tries):is_true()
		t:expect(#lines(after, "delete-key-pair"), name .. ": key pair deleted"):equals(1)
	end
	local calls = scripted(t)
	local ok, err = pcall(ec2.instance, recording_ctx(), { target = TARGET, gone = "stopped" })
	t:expect(ok):is_false()
	t:expect(tostring(err)):contains('gone is "terminated" or "shutting-down"')
	t:expect(#calls, "no command ran"):equals(0)
end)

prova.test("attach rebuilds run, copy and cloud_init from the data a held topology hands a run", { covers = C .. "attach" }, function(t)
	local inst, calls = launch(t)
	local data = {}
	for k, v in pairs(inst) do
		if type(v) ~= "function" then data[k] = v end
	end
	data = json.decode(json.encode(data))
	local held = ec2.attach(data)
	t:expect(held.id):equals(inst.id)
	inst:run({ "echo", "it's" })
	local live_run = calls[#calls].line
	held:run({ "echo", "it's" })
	t:expect(calls[#calls].line, "the same ssh command as the live handle"):equals(live_run)
	inst:copy("/etc/hosts", "/tmp/h")
	local live_copy = calls[#calls].line
	held:copy("/etc/hosts", "/tmp/h")
	t:expect(calls[#calls].line, "the same scp command"):equals(live_copy)
	t:expect(ec2.attach(inst), "a live handle comes back as it is"):equals(inst)
	local ok, err = pcall(ec2.attach, { id = "i-1" })
	t:expect(ok):is_false()
	t:expect(tostring(err)):contains("carries no ssh command")
	t:expect((pcall(ec2.attach, "i-1"))):is_false()
end)

prova.test("cloud_init waits on cloud-init and judges by its status, not its exit code", { covers = C .. "cloud-init" }, function(t)
	local degraded = json.encode({ status = "done", extended_status = "degraded done", errors = {} })
	local inst, calls = launch(t, nil, { ["cloud-init status"] = result(0, degraded) })
	local status = inst:cloud_init()
	t:expect(status.status):equals("done")
	t:expect(status.extended_status):equals("degraded done")
	local call = calls[#calls]
	t:expect(call.line):contains("cloud-init status --wait --format json || true")
	t:expect(call.opts.timeout, "the default bound"):equals("10m")
	inst:cloud_init({ timeout = "2m" })
	t:expect(calls[#calls].opts.timeout):equals("2m")

	local garbled = launch(t, nil, { ["cloud-init status"] = result(0, "cloud-init: command not found\n") })
	local ok, err = pcall(garbled.cloud_init, garbled)
	t:expect(ok):is_false()
	t:expect(tostring(err)):contains("answered no JSON: cloud-init: command not found")

	local api_only = launch(t, { ready = "running" })
	local ok2, err2 = pcall(api_only.cloud_init, api_only)
	t:expect(ok2):is_false()
	t:expect(tostring(err2)):contains("is not reached over ssh")
end)
