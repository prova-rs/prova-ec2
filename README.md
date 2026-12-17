# prova-ec2

A package for [Prova](https://github.com/prova-rs/prova): disposable EC2 instances as a **topology**,
to black-box test what needs a real machine in a real cloud account — an install, a kernel, a GPU,
a node that joins a cluster.

In Prova a **package** is one `prova.toml`-rooted unit that exports a namespace and runs its own
proofs. The factory lives in `init.lua`, its proofs in `proofs/`. It drives the AWS CLI, `ssh` and
`scp` through `shell.run` (zero native code).

## Use it

Declare it in your project's `prova.toml` (prova 0.30.18 or later) and register the topology with a
target in `options`:

```toml
[dependencies]
ec2 = { git = "https://github.com/prova-rs/prova-ec2", tag = "v1" }

[topologies]
instance = { package = "ec2", topology = "instance", startup = "15m",
             options = { target = { account_name = "my-sandbox", region = "us-east-2" } } }
```

Then `prova up instance` holds one until Ctrl-C. In a test, use the factory directly:

```lua
local ec2 = require("ec2")
local target = { account_name = "my-sandbox", region = "us-east-2" }

prova.test("the instance runs Ubuntu 24.04", { requires = { "aws", "ssh" } }, function(t)
  local i = ec2.instance(t, { target = target, type = "t3.micro" })  -- terminated with the test
  t:expect(i:run({ "cat", "/etc/os-release" })):contains("noble")
end)
```

Most projects bind their target once, in a small local package, and route the capability, the
topology and every request through it.

## API

- `ec2.instance(ctx, request)` launches one instance and returns once ssh answers. The request is
  `{ target, type?, image?, disk?, user?, authorized_keys?, max_life?, ready?, gone?, ssh_cidr?, user_data? }`; anything
  else, a region or an account included, is refused. `ready = "running"` returns once the instance
  is running, without ssh (its `run` and `copy` then raise).
- **`instance:cloud_init{ timeout? }`** waits for cloud-init to finish and returns its status,
  decoded. Judge it by `status == "done"`, not by an exit code: cloud-init exits 2 when it finished
  with recoverable problems.
- **`ec2.attach(value)`** turns a held instance back into a handle. A topology held by
  `prova start` reaches a run as data only, so `run`, `copy` and `cloud_init` are gone. `attach`
  rebuilds them from the value's `ssh` command, as the same commands the live handle runs.
- **`gone = "shutting-down"`** makes teardown stop once termination is under way, instead of
  waiting about 45 s for `terminated`. It tries the security group once, since a shutting-down
  instance still holds it. If that fails, the group is left to `ec2.sweep`, which removes it once it
  expires. The default is `"terminated"`. `ssh_cidr` admits ssh from that CIDR,
  /16 or narrower, instead of the launching machine's address, which is otherwise looked up. The
  handle is `{ id, ip, private_ip, zone, url, run_tag, expires, run(argv, { timeout? }),
  copy(src, dst, { timeout? }) }`.
- `user_data` is any cloud-init input (`#cloud-config`, a `#!` script, `#include`, ...). It boots as a
  MIME part beside the package's own: the authorized keys as `#cloud-config`, and the `max_life`
  shutdown as a `#!/bin/sh` part of its own, which cloud-init never merges, so nothing you send can
  drop it. A `#cloud-config` of yours appends to the package's lists. The whole must fit EC2's 16 KB
  limit.
- `ec2.preflight(target)` confirms the session's account (by `account` id, `account_name`, or both)
  and raises on a mismatch. Every other function runs it first.
- `ec2.expired(target, { all_owners? })` lists your own expired resources and changes nothing;
  `ec2.sweep(target, { all_owners? })` removes them, warning and carrying on past any it can't:
  instances, security groups and key pairs tagged `Prova=ec2`, `Owner=<whoami>` and an
  `OwnerUserId` of yours whose `ProvaExpires` has passed. A role matches in any session, so a new
  session name each run (aws-vault, OIDC) still finds earlier launches. `all_owners = true` covers
  every owner, for a scheduled sweep under its own role.
- `ec2.state(id, target)` is an instance's state name.
- `ec2.capabilities.aws_session(target)` backs a capability: a live session in the target account.
- `ec2.timeouts` holds the time limits (`aws`, `wait`, `ssh`, `release`); a consumer may change them.

A target is `{ region, account? , account_name?, profile?, instance_types?, env? }`.
`instance_types` is an allow-list of patterns, `t3.*` by default. `env` is a table of environment
variables every AWS command runs with, and nothing else. Set it to
[prova-aws-emulator](https://github.com/prova-rs/prova-aws-emulator)'s `env` to aim the package at
AWS Emulator.

## What an instance gets

- Its own ed25519 key pair and its own security group (ssh only from the launching address). Nothing
  shared is changed, and no key goes into an ssh agent; `authorized_keys` lets people in through
  cloud-init.
- IMDSv2 required, encrypted volumes, and shutdown behaviour `terminate`. The volume settings apply
  to the image's own root device, whatever its name.
- A maximum life (`max_life`, default `4h`): cloud-init schedules `shutdown -P`, so an instance whose
  holder died ends itself, if the guest runs that shutdown. It doesn't on a hung guest, after a
  reboot, after `shutdown -c`, or on an image without cloud-init. Only `ec2.sweep` removes what's left
  then, and the package never runs it by itself: schedule it (a cron workflow, for example) wherever
  instances are launched unattended.
- Tags `Prova=ec2`, `ProvaRun`, `Owner`, `OwnerUserId` and `ProvaExpires` on everything it creates.
  `OwnerUserId` is the session's `UserId` from `sts get-caller-identity`. It tells apart callers that
  share a user name, such as every GitHub runner's `runner`.

Teardown runs in reverse: terminate and wait (a failure raises, naming the run tag), then delete the
security group and the key pair (a failure warns).

## Requirements

The AWS CLI with a session for the target account, `ssh`, `scp`, `ssh-keygen` and `curl`. Gate
anything that provisions with `requires` and a session capability, so it skips where they are absent.
The live self-test reads `PROVA_EC2_ACCOUNT_NAME` (or `PROVA_EC2_ACCOUNT`) and `PROVA_EC2_REGION`, and
skips without them.

## Design

The package's contract lives in [`docs/design/contract.md`](docs/design/contract.md), declared as
Prova's spec source in `prova.toml`. Each normative statement there carries a `<!-- claim: id -->`
anchor, and each proof in `proofs/` names the claims it proves with `covers`.

Most claims are proven everywhere, CI included, against a scripted AWS CLI that records each call and
answers as AWS would. Several are proven again against AWS Emulator, through the real AWS CLI, with
what was made read back: tags, the ingress rule, IMDSv2, encryption, teardown and sweep. Those need
Docker, curl and the AWS CLI, and never connect to an instance. Three claims, `provisions-an-instance`,
`user-data-boots` and `ends-itself`, need a real account.
CI checks each of the other claims by address with `prova attest <claim>`; `prova attest` with no
address passes only where the live tier can run.

## Develop

```bash
prova                        # run proofs/ (the live tier skips without its target)
prova reminders              # what this package waits on upstream; a due one fails the run
prova package lint init.lua  # check the namespacing grammar
prova attest                 # every claim proven; needs the live tier's target and session
prova specs backfill         # every proof backed by a claim
```

To run the live tier, sign in to an AWS session for a sandbox account and set its target:

```bash
PROVA_EC2_ACCOUNT_NAME="my-sandbox" PROVA_EC2_REGION=us-east-2 AWS_PROFILE=my-sandbox prova
```

It launches two `t3.micro` instances for a few minutes and terminates them.

When you change the API, update the contract first, then the proof that covers the claim, then the
code.

The **Test** workflow runs the self-test on every push; the **Release** workflow (dispatched
manually) tags the next version so consumers can pin `prova-rs/prova-ec2@vX.Y.Z`.

MIT licensed.
