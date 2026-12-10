-- What this package waits on upstream. prova.toml heeds the `upstream` tag, so a due reminder
-- fails the run until someone acts on it. `prova reminders --tags upstream` lists them.

local github = require("prova.github")

-- Due once prova-aws-emulator has any release; no release yet (a 404) is watching.
local function released(repo)
	return function()
		local ok, latest = pcall(github.api, "repos/" .. repo .. "/releases/latest")
		if not ok then
			if tostring(latest):find("404", 1, true) then return false end
			error(latest, 0)
		end
		return repo .. " " .. latest.tag_name .. " is released"
	end
end

prova.remind("prova-aws-emulator has a release", {
	tags = { "upstream" },
	requires = { "network" },
	when = released("prova-rs/prova-aws-emulator"),
}, "move aws_emulator in prova.toml from its rev pin to tag = \"v1\", run the suite, then delete this reminder")
