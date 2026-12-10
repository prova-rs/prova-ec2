-- Self-test for prova-ec2, emulated tier: the package's real AWS CLI commands against AWS Emulator
-- (the aws_emulator package), with what they made read back through the same API. Needs Docker,
-- curl and the AWS CLI. Never connects to an instance: the emulator's instances run nothing, and
-- the addresses it reports can be real AWS addresses. docs/design/contract.md, "What is proven where".

local ec2 = require("ec2")
local emulator = require("aws_emulator")
local C = "docs/design/contract.md#"
local NEEDS = { "docker", "curl", "aws", "ssh-keygen" }
local CIDR = "203.0.113.7/32"
local AL2023 = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"

local emu = prova.fixture("emulator", Scope.File, function(ctx)
	return emulator.container(ctx, { account_name = "prova-emulated" })
end)

local function target(e, overrides)
	local tg = { region = e.region, account = e.account, account_name = "prova-emulated", env = e.env }
	for k, v in pairs(overrides or {}) do tg[k] = v end
	return tg
end

local function aws_json(e, args)
	local all = { "--output", "json" }
	for i = #args, 1, -1 do table.insert(all, 1, args[i]) end
	return json.decode(e:aws(all))
end

local function tags(list)
	local by = {}
	for _, tag in ipairs(list or {}) do by[tag.Key] = tag.Value end
	return by
end

local function whoami()
	return (shell.run({ "whoami" }, { timeout = "10s", check = true }).stdout:gsub("%s+$", ""))
end

local function user_id(e)
	return e:aws({ "sts", "get-caller-identity", "--query", "UserId", "--output", "text" })
end

local function launch(ctx, e, extra)
	local req = {
		target = target(e), ready = "running", ssh_cidr = CIDR,
		image = e:aws({ "ssm", "get-parameter", "--name", AL2023, "--query", "Parameter.Value", "--output", "text" }),
	}
	for k, v in pairs(extra or {}) do req[k] = v end
	return ec2.instance(ctx, req)
end

local held = prova.fixture("instance", Scope.File, function(ctx)
	local e = ctx:use(emu)
	return { e = e, inst = launch(ctx, e) }
end)

local function described(e, id)
	return aws_json(e, { "ec2", "describe-instances", "--instance-ids", id }).Reservations[1].Instances[1]
end

prova.test("the account guard passes the emulator's account and refuses another before anything is made", { requires = NEEDS, timeout = "600s", covers = C .. "account-guard" }, function(t)
	local e = t:use(emu)
	local confirmed = ec2.preflight(target(e))
	t:expect(confirmed.account):equals("000000000000")
	t:expect(confirmed.account_name):equals("prova-emulated")
	local count = function()
		return #aws_json(e, { "ec2", "describe-key-pairs", "--filters", "Name=tag:Prova,Values=ec2" }).KeyPairs
	end
	local before = count()
	for _, wrong in ipairs({ { account_name = "someone else" }, { account = "111122223333" } }) do
		local ok, err = pcall(launch, t, e, { target = target(e, wrong) })
		t:expect(ok):is_false()
		t:expect(tostring(err)):contains("wrong AWS account")
	end
	t:expect(count(), "key pairs after the refusals"):equals(before)
end)

prova.test("the key pair, security group, instance and volume carry their own tags, and ssh is admitted from one address", { requires = NEEDS, timeout = "600s", covers = C .. "self-contained" }, function(t)
	local h = t:use(held)
	local e, inst = h.e, h.inst
	local want = { Prova = "ec2", ProvaRun = inst.run_tag, Owner = whoami(), OwnerUserId = user_id(e), ProvaExpires = tostring(inst.expires) }
	local function has_tags(what, list)
		local got = tags(list)
		for k, v in pairs(want) do t:expect(got[k], what .. " " .. k):equals(v) end
	end

	local key = aws_json(e, { "ec2", "describe-key-pairs", "--key-names", inst.run_tag }).KeyPairs[1]
	has_tags("key pair", key.Tags)

	local i = described(e, inst.id)
	has_tags("instance", i.Tags)
	t:expect(i.KeyName):equals(inst.run_tag)
	t:expect(#i.SecurityGroups, "security groups"):equals(1)

	local sg = aws_json(e, { "ec2", "describe-security-groups", "--group-ids", i.SecurityGroups[1].GroupId }).SecurityGroups[1]
	has_tags("security group", sg.Tags)
	t:expect(#sg.IpPermissions, "ingress rules"):equals(1)
	local rule = sg.IpPermissions[1]
	t:expect(rule.IpProtocol):equals("tcp")
	t:expect(rule.FromPort):equals(22)
	t:expect(rule.ToPort):equals(22)
	t:expect(#rule.IpRanges, "ingress ranges"):equals(1)
	t:expect(rule.IpRanges[1].CidrIp):equals(CIDR)

	local volumes = aws_json(e, { "ec2", "describe-volumes", "--filters", "Name=attachment.instance-id,Values=" .. inst.id }).Volumes
	t:expect(#volumes, "volumes"):gte(1)
	for _, v in ipairs(volumes) do has_tags("volume " .. v.VolumeId, v.Tags) end
end)

prova.test("the instance requires IMDSv2, its volumes are encrypted, and it terminates on shutdown", { requires = NEEDS, timeout = "600s", covers = C .. "hardened-launch" }, function(t)
	local h = t:use(held)
	local e, inst = h.e, h.inst
	t:expect(described(e, inst.id).MetadataOptions.HttpTokens):equals("required")
	local attr = aws_json(e, { "ec2", "describe-instance-attribute", "--instance-id", inst.id, "--attribute", "instanceInitiatedShutdownBehavior" })
	t:expect(attr.InstanceInitiatedShutdownBehavior.Value):equals("terminate")
	for _, v in ipairs(aws_json(e, { "ec2", "describe-volumes", "--filters", "Name=attachment.instance-id,Values=" .. inst.id }).Volumes) do
		t:expect(v.Encrypted, v.VolumeId):is_true()
	end
end)

prova.test("every AWS command reaches the emulator through the target's env", { requires = NEEDS, timeout = "600s", covers = C .. "target-env" }, function(t)
	local h = t:use(held)
	t:expect(ec2.state(h.inst.id, target(h.e))):equals("running")
	t:expect(h.inst.id):matches("^i%-")
end)

local gone = prova.fixture("gone", Scope.File, function() return {} end)

local scoped = prova.test("an instance held by a test", { requires = NEEDS, timeout = "600s", covers = C .. "teardown" }, function(t)
	local e = t:use(emu)
	local inst = launch(t, e)
	local g = t:use(gone)
	g.id, g.key = inst.id, inst.run_tag
	g.sg = described(e, inst.id).SecurityGroups[1].GroupId
end)

prova.test("is terminated, and its security group and key pair deleted, when the test ends", { requires = NEEDS, depends_on = { scoped }, timeout = "120s", covers = C .. "teardown" }, function(t)
	local e, g = t:use(emu), t:use(gone)
	t:expect(ec2.state(g.id, target(e))):equals("terminated")
	local sg = shell.run({ "aws", "ec2", "describe-security-groups", "--group-ids", g.sg }, { env = e.env, timeout = "60s" })
	t:expect(sg:ok(), "security group still described"):is_false()
	local key = shell.run({ "aws", "ec2", "describe-key-pairs", "--key-names", g.key }, { env = e.env, timeout = "60s" })
	t:expect(key:ok(), "key pair still described"):is_false()
end)

prova.test("sweep removes only the caller's expired, tagged resources", { requires = NEEDS, timeout = "600s", covers = C .. "sweep" }, function(t)
	local e = t:use(emu)
	local me, uid, past, future = whoami(), user_id(e), tostring(os.time() - 60), tostring(os.time() + 3600)
	local image = e:aws({ "ssm", "get-parameter", "--name", AL2023, "--query", "Parameter.Value", "--output", "text" })
	local vpc = e:aws({ "ec2", "describe-vpcs", "--filters", "Name=is-default,Values=true", "--query", "Vpcs[0].VpcId", "--output", "text" })
	local kinds = {
		{ name = "mine-old", owner = me, uid = uid, expires = past },
		{ name = "mine-new", owner = me, uid = uid, expires = future },
		{ name = "theirs-old", owner = "someone-else", uid = uid, expires = past },
		{ name = "same-name-other-session-old", owner = me, uid = "AROAOTHERSESSION:runner", expires = past },
	}
	local made = {}
	for _, k in ipairs(kinds) do
		local spec = string.format("Tags=[{Key=Prova,Value=ec2},{Key=Owner,Value=%s},{Key=OwnerUserId,Value=%s},{Key=ProvaExpires,Value=%s}]", k.owner, k.uid, k.expires)
		local name = "sweep-" .. k.name .. "-" .. os.time()
		made[k.name] = {
			key = name,
			sg = e:aws({ "ec2", "create-security-group", "--group-name", name, "--vpc-id", vpc, "--description", name,
				"--tag-specifications", "ResourceType=security-group," .. spec, "--query", "GroupId", "--output", "text" }),
			id = e:aws({ "ec2", "run-instances", "--image-id", image, "--instance-type", "t3.micro",
				"--tag-specifications", "ResourceType=instance," .. spec, "--query", "Instances[0].InstanceId", "--output", "text" }),
		}
		e:aws({ "ec2", "create-key-pair", "--key-name", name, "--tag-specifications", "ResourceType=key-pair," .. spec,
			"--query", "KeyName", "--output", "text" })
	end

	local found = ec2.expired(target(e))
	t:expect(table.concat(found.instances, ","), "expired instances"):equals(made["mine-old"].id)
	t:expect(table.concat(found.security_groups, ","), "expired security groups"):equals(made["mine-old"].sg)
	t:expect(table.concat(found.key_pairs, ","), "expired key pairs"):equals(made["mine-old"].key)

	local swept = ec2.sweep(target(e))
	t:expect(table.concat(swept.instances, ",")):equals(made["mine-old"].id)
	t:expect(ec2.state(made["mine-old"].id, target(e))):equals("terminated")
	t:expect(shell.run({ "aws", "ec2", "describe-key-pairs", "--key-names", made["mine-old"].key }, { env = e.env, timeout = "60s" }):ok()):is_false()
	for _, keep in ipairs({ "mine-new", "theirs-old", "same-name-other-session-old" }) do
		t:expect(ec2.state(made[keep].id, target(e)), keep):never():equals("terminated")
		t:expect(e:aws({ "ec2", "describe-key-pairs", "--key-names", made[keep].key, "--query", "KeyPairs[0].KeyName", "--output", "text" }), keep):equals(made[keep].key)
		t:expect(e:aws({ "ec2", "describe-security-groups", "--group-ids", made[keep].sg, "--query", "SecurityGroups[0].GroupId", "--output", "text" }), keep):equals(made[keep].sg)
	end
end)

-- Two sessions of one role: a sweep in the second finds what the first left, and all_owners finds
-- every owner's. The emulator enforces IAM for an assumed role, so the role is given ec2 and sts.
prova.test("a role's later session sweeps what an earlier session left, and all_owners sweeps everyone's", { requires = NEEDS, timeout = "600s", covers = C .. "sweep" }, function(t)
	local e = t:use(emu)
	local role = aws_json(e, { "iam", "create-role", "--role-name", "prova-sweeper-" .. os.time(), "--assume-role-policy-document",
		'{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}]}' }).Role
	e:aws({ "iam", "put-role-policy", "--role-name", role.RoleName, "--policy-name", "sweep", "--policy-document",
		'{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["ec2:*","sts:*","account:*"],"Resource":"*"}]}' })
	local function session(name)
		local c = aws_json(e, { "sts", "assume-role", "--role-arn", role.Arn, "--role-session-name", name }).Credentials
		local env = {}
		for k, v in pairs(e.env) do env[k] = v end
		env.AWS_ACCESS_KEY_ID, env.AWS_SECRET_ACCESS_KEY, env.AWS_SESSION_TOKEN = c.AccessKeyId, c.SecretAccessKey, c.SessionToken
		return env
	end
	local first, second = session("first-" .. os.time()), session("second-" .. os.time())
	local first_id = (shell.run({ "aws", "sts", "get-caller-identity", "--query", "UserId", "--output", "text" },
		{ env = first, timeout = "60s", check = true }).stdout:gsub("%s+$", ""))
	local past = tostring(os.time() - 60)
	local function key(name, owner_id)
		shell.run({ "aws", "ec2", "create-key-pair", "--key-name", name, "--tag-specifications",
			string.format("ResourceType=key-pair,Tags=[{Key=Prova,Value=ec2},{Key=Owner,Value=%s},{Key=OwnerUserId,Value=%s},{Key=ProvaExpires,Value=%s}]",
				whoami(), owner_id, past) }, { env = first, timeout = "60s", check = true })
	end
	local left, other = "role-left-" .. os.time(), "other-owner-" .. os.time()
	key(left, first_id)
	key(other, "AIDASOMEONEELSE")

	local mine = ec2.expired(target(e, { env = second })).key_pairs
	t:expect(table.concat(mine, ","), "the second session's own expired key pairs"):contains(left)
	t:expect(table.concat(mine, ","), "another owner's key pair"):never():contains(other)
	local everyone = ec2.expired(target(e, { env = second }), { all_owners = true }).key_pairs
	t:expect(table.concat(everyone, ","), "all_owners"):contains(left)
	t:expect(table.concat(everyone, ","), "all_owners"):contains(other)
	local swept = ec2.sweep(target(e, { env = second }), { all_owners = true })
	t:expect(table.concat(swept.key_pairs, ","), "swept"):contains(other)
end)
