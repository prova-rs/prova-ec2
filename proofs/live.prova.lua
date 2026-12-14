-- Self-test for prova-ec2, live tier: real instances in the account named by PROVA_EC2_ACCOUNT_NAME
-- (or PROVA_EC2_ACCOUNT) and PROVA_EC2_REGION. They skip without that target or a live session.
-- docs/design/contract.md, "What is proven where".

local ec2 = require("ec2")
local C = "docs/design/contract.md#"
local needs = { "aws", "ssh", "scp", "ssh-keygen", "curl" }

local function target(t)
	local region = os.getenv("PROVA_EC2_REGION")
	local name, id = os.getenv("PROVA_EC2_ACCOUNT_NAME"), os.getenv("PROVA_EC2_ACCOUNT")
	if not region or not (name or id) then
		t:skip("set PROVA_EC2_REGION and PROVA_EC2_ACCOUNT_NAME (or PROVA_EC2_ACCOUNT) to run on a real account")
	end
	local tg = { region = region, account_name = name, account = id, profile = os.getenv("AWS_PROFILE") }
	if not ec2.capabilities.aws_session(tg) then t:skip("no AWS session for that target") end
	return tg
end

local seen = prova.fixture("seen", Scope.File, function() return {} end)

local function aws(tg, args)
	local argv = { "aws" }
	for _, a in ipairs(args) do argv[#argv + 1] = a end
	local env = { AWS_REGION = tg.region, AWS_DEFAULT_REGION = tg.region }
	if tg.profile then
		env.AWS_PROFILE = tg.profile
		env.AWS_ACCESS_KEY_ID, env.AWS_SECRET_ACCESS_KEY, env.AWS_SESSION_TOKEN = "", "", ""
	end
	return json.decode(shell.run(argv, { timeout = "120s", env = env, check = true }).stdout)
end

local up = prova.test("a real instance comes up and answers over ssh", { requires = needs, timeout = "900s",
	covers = C .. "provisions-an-instance" }, function(t)
	local tg = target(t)
	local i = ec2.instance(t, { target = tg, type = "t3.micro" })
	t:use(seen).id, t:use(seen).target = i.id, tg
	t:expect(i:run({ "cat", "/etc/os-release" })):contains("noble")
	-- The root volume is the only volume, encrypted, on the image's own root device.
	local inst = aws(tg, { "ec2", "describe-instances", "--instance-ids", i.id, "--output", "json" }).Reservations[1].Instances[1]
	local volumes = aws(tg, { "ec2", "describe-volumes", "--filters", "Name=attachment.instance-id,Values=" .. i.id, "--output", "json" }).Volumes
	t:expect(#volumes, "volumes attached"):equals(1)
	t:expect(volumes[1].Attachments[1].Device, "the volume's device"):equals(inst.RootDeviceName)
	t:expect(volumes[1].Encrypted, "root volume encrypted"):is_true()
end)

prova.test("it is terminated when its scope ends", { requires = needs, depends_on = { up }, timeout = "300s", covers = C .. "provisions-an-instance" }, function(t)
	t:expect(ec2.state(t:use(seen).id, t:use(seen).target)):equals("terminated")
end)

prova.test("an instance with a short max life ends itself", { requires = needs, timeout = "1200s", covers = C .. "ends-itself" }, function(t)
	local tg = target(t)
	local i = ec2.instance(t, { target = tg, type = "t3.micro", max_life = "2m" })
	prova.retry(function()
		return ec2.state(i.id, tg) == "terminated"
	end, { timeout = "900s", every = "15s", message = i.id .. " did not end itself" })
end)

prova.test("user_data runs on first boot beside the max-life shutdown", { requires = needs, timeout = "900s", covers = C .. "user-data-boots" }, function(t)
	local tg = target(t)
	local nonce = string.format("prova-%d-%06d", os.time(), math.random(0, 999999))
	local i = ec2.instance(t, { target = tg, type = "t3.micro", max_life = "60m",
		user_data = "#cloud-config\nruncmd:\n  - [sh, -c, 'echo " .. nonce .. " > /var/tmp/prova-user-data']\n" })
	i:run({ "cloud-init", "status", "--wait" }, { timeout = "600s" })
	t:expect(i:run({ "cat", "/var/tmp/prova-user-data" })):equals(nonce)
	t:expect(i:run({ "sh", "-c", "test -f /run/systemd/shutdown/scheduled && echo scheduled" }), "max-life shutdown still scheduled"):equals("scheduled")
end)
