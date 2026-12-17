# Contract

This document states what `prova-ec2` guarantees to the projects that depend on it. It is the
package's spec.

Each normative statement carries a `<!-- claim: id -->` anchor. A proof in `proofs/` names the claims
it proves with `covers`. `prova attest` fails on a claim that no passing proof covers, and `prova
specs backfill` fails on a proof that no claim backs.

## What is proven where

The package drives the AWS CLI, `ssh` and `scp`. Most claims are proven hermetically: the proof
replaces `shell.run` with a scripted CLI that records every call and answers as AWS would, so it
proves the commands the package sends, in order, and what it does with each answer. Those proofs
run everywhere, including CI, and cost nothing.

Some claims are also proven against [AWS Emulator](https://github.com/aws/aws-emulator), run by the
`aws_emulator` package: the same commands go through the real AWS CLI to an API that answers as AWS
does, and the proofs read back what was made. That shows the commands are well formed and their
results are what the claims say, which the scripted CLI cannot. These proofs need Docker, curl and
the AWS CLI, and never connect to an instance: the emulator's instances run nothing, and the
addresses it reports can be real AWS addresses.

Three claims, `provisions-an-instance`, `user-data-boots` and `ends-itself`, need a real AWS account. Their proofs read
the target from `PROVA_EC2_ACCOUNT_NAME` (or `PROVA_EC2_ACCOUNT`) and `PROVA_EC2_REGION`, and skip
without them or without a live session.

## The namespace

<!-- claim: namespace -->
`require("ec2")` returns a table with `instance`, `preflight`, `expired`, `sweep`, `state` and `attach`, the
`aws_session` capability, and the `instance` topology.

## Where it acts

<!-- claim: target-required -->
Every function acts in a target: a table naming `region` and the account, by `account` (its id),
`account_name` (`aws account get-account-information`), or both. Without one it raises an error
naming the target, before it runs any command.

<!-- claim: account-guard -->
`preflight(target)` confirms the session's account matches the target by id, by name, or both, and
raises on a mismatch. `instance` runs it before its first command that changes anything.

<!-- claim: region-pinned -->
Every AWS command runs in the target's region, never a profile's or the caller's: the target's
region is set as `AWS_REGION` and `AWS_DEFAULT_REGION` in the command's environment, over the
caller's and over the target's `env`. A target's `profile` is set as `AWS_PROFILE`, with the
credential variables (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`) blanked so
the profile is what signs. The command line carries neither, so a command line cut short still says
what it does. A request that names a `region`, an `account`, or any option the request does
not take is refused before any command runs.

<!-- claim: target-env -->
A target may carry `env`, a table of environment variables that every AWS command runs with, such
as `aws_emulator`'s `env`, under the region and profile the target names. `ssh`, `scp`, `curl` and
`ssh-keygen` never run with it.

<!-- claim: types-allowed -->
A request's instance type must match one of the target's `instance_types` patterns (default
`t3.*`). Any other type is refused before any command runs.

## Launching an instance

<!-- claim: self-contained -->
Each instance gets its own key pair, made from a fresh ed25519 key, and its own security group
that admits ssh only from the launching machine's address (looked up, and refused unless it is an
IPv4 address), or from the request's `ssh_cidr` when it names one, which must be /16 or narrower. It
launches into the region's default VPC, and without one it raises before anything is made. Nothing
shared is changed. The instance, its volumes, its security group and its key pair carry the tags
`Prova=ec2`, `ProvaRun=<run id>`, `Owner=<user>` (the user the process runs as, from `whoami`),
`OwnerUserId=<user id>` (the session's `UserId` from `sts get-caller-identity`, which tells apart
callers sharing a user name, such as every CI runner's `runner`) and `ProvaExpires=<epoch seconds>`.

<!-- claim: hardened-launch -->
The instance requires IMDSv2 (`HttpTokens=required`), every EBS volume is encrypted, and it shuts
down to `terminate`. The volume settings, `disk` included, apply to the image's own root device,
whatever its name.

<!-- claim: max-life -->
The instance ends itself after `max_life` (default `4h`): cloud-init schedules `shutdown -P`, and
shutting down terminates it. `ProvaExpires` is the launch time plus `max_life`. A holder that dies
without tearing down does not leave the instance running past it, as long as the guest runs that
shutdown. That depends on the guest: it does not fire on a hung guest, after a reboot, after
`shutdown -c`, or on an image without cloud-init. Only `sweep` removes what the guest leaves, and the
package never runs it on its own; schedule it where instances are launched unattended.

<!-- claim: authorized-keys -->
Public keys in the request's `authorized_keys` are let in through cloud-init, besides the
instance's own key, which never goes into an ssh agent.

<!-- claim: user-data -->
A request may carry `user_data`, any cloud-init input whose first line names its type
(`#cloud-config`, `#!`, `#include`, `#cloud-boothook`, `#part-handler`, `## template: jinja`). It
boots in a MIME multipart beside the package's own parts: the authorized keys as `#cloud-config`,
and the `max_life` shutdown as a `#!/bin/sh` part of its own, which cloud-init runs and never
merges, so nothing the caller sends (cloud-config of any kind, a template, an include, an archive,
a patch) can drop it. A caller's `#cloud-config` appends to the package's lists. Without
`user_data` the instance boots with the package's `#cloud-config` alone, its shutdown a `runcmd`. A `user_data` of no known type, or user data over EC2's limit (16 KB once
base64-encoded), is refused before any command runs.

<!-- claim: ready-over-ssh -->
`instance` returns only once ssh answers. A request with `ready = "running"` returns once the
instance is running instead, never connects to it, and its `run` and `copy` raise. The handle carries `id`, `ip`, `private_ip`, `zone`,
`url` (`ssh://<user>@<ip>`) and `run_tag`, with `run(argv)` and `copy(src, dst)` over the
instance's own key. `ssh` and `scp` take `--` before the destination and the paths, so no part of a
request is read as an option. An instance without a public address raises at once instead of
waiting on ssh.

<!-- claim: cloud-init -->
`instance:cloud_init({ timeout? })` runs `cloud-init status --wait --format json` on the instance and
returns its status, decoded (`status`, `extended_status`, `errors`, …). It waits up to
`timeouts.cloud_init` (default 10 minutes), or the given timeout. cloud-init exits 2 when it
finished with recoverable problems, so the exit code is ignored and `status == "done"` is the
verdict. An answer that isn't JSON raises, carrying its first line. An instance launched with
`ready = "running"` raises, as `run` does.

<!-- claim: attach -->
`attach(value)` turns what a held topology hands a run, the instance's data as `prova start`
projects it, back into a handle. `run`, `copy` and `cloud_init` are rebuilt from its `ssh`
command, so they run exactly the commands the live handle runs. A live handle comes back as it is.
A value without an `ssh` command (an instance launched with `ready = "running"`, or something
else) raises.

<!-- claim: bounded -->
Every command has a time limit. AWS calls default to 120 seconds, waits for an instance's state to
600 seconds, and `run` and `copy` to 300 seconds; `run` and `copy` take a `timeout` that overrides
theirs.

## Tearing down

<!-- claim: teardown -->
Teardown runs in reverse: the instance is terminated and waited on, then its security group is
deleted, then its key pair. A failed termination raises, naming the run tag that finds the
instance. A failed security group or key pair deletion warns on stderr and does not raise. A launch
that fails part-way, at `run-instances`, while waiting for it to run, or while waiting for ssh, is
torn down as far as it got.

<!-- claim: gone -->
A request's `gone` sets how far down teardown waits.
- `"terminated"`, the default, waits for the instance to reach terminated, then retries deleting
  its security group for up to `timeouts.release`.
- `"shutting-down"` stops once `terminate-instances` has answered, which AWS does with the instance
  shutting down. It tries the security group once, since a shutting-down instance still holds it.
  If that try fails, it warns and leaves the group to `sweep`.

The key pair is deleted either way. Any other `gone` is refused before any command runs.

<!-- claim: sweep -->
`expired(target)` lists the caller's instances, security groups and key pairs: those tagged
`Prova=ec2` with the caller's `Owner` and `OwnerUserId`, whose `ProvaExpires` has passed. For a role
session, whose `UserId` is `<role id>:<session name>`, `OwnerUserId` matches the role in any
session, so a later session finds what an earlier one left; an IAM user's matches exactly.
`expired(target, { all_owners = true })` lists every owner's, for a scheduled sweep under a role of
its own. It changes nothing. `sweep(target)` terminates those instances, then deletes those security groups and key
pairs, and returns what it removed; it takes the same `all_owners`. A failure warns and the sweep
goes on to the rest. Neither touches anything without those tags, nor, without `all_owners`,
anything owned by someone else. Resources tagged before `OwnerUserId` existed carry none, and only
`all_owners` finds them.

## On a real account

<!-- claim: provisions-an-instance -->
In a real account, an instance comes up with its root volume as its only volume, encrypted, on the
image's own root device, answers over ssh, and is terminated when its scope ends.

<!-- claim: user-data-private -->
User data may carry a credential, so it never appears in a command line or an error. It reaches
the AWS CLI as `--user-data file://<path>`, a 0600 file in a 0700 directory. The file is removed as
soon as `run-instances` returns, whether the launch succeeded or failed. A failed AWS call's error
names `--user-data <elided>`, never its value.

<!-- claim: user-data-boots -->
In a real account, a request's `user_data` runs on first boot, and the `max_life` shutdown is still
scheduled beside it.

<!-- claim: ends-itself -->
In a real account, an instance with a short `max_life` terminates itself with nothing else acting
on it.
