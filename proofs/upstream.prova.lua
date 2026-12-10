-- What this package waits on upstream. prova.toml heeds the `upstream` tag, so a due reminder
-- fails the run until someone acts on it. `prova reminders --tags upstream` lists them.

local github = require("prova.github")

prova.remind("prova-aws-emulator#1 has merged", {
	tags = { "upstream" },
	requires = { "network" },
	when = github.merged("prova-rs/prova-aws-emulator#1"),
}, "move aws_emulator in prova.toml from its rev pin to the released tag (run prova-aws-emulator's "
	.. "Release workflow first if no v1 release exists), run the suite, then delete this reminder")
