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

local up = prova.test("a real instance comes up and answers over ssh", { requires = needs, timeout = "900s", covers = C .. "provisions-an-instance" }, function(t)
	local i = ec2.instance(t, { target = target(t), type = "t3.micro" })
	t:use(seen).id, t:use(seen).target = i.id, target(t)
	t:expect(i:run({ "cat", "/etc/os-release" })):contains("noble")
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
