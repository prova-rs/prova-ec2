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

Two claims, `provisions-an-instance` and `ends-itself`, need a real AWS account. Their proofs read
the target from `PROVA_EC2_ACCOUNT_NAME` (or `PROVA_EC2_ACCOUNT`) and `PROVA_EC2_REGION`, and skip
without them or without a live session.

## The namespace

<!-- claim: namespace -->
`require("ec2")` returns a table with `instance`, `preflight`, `expired`, `sweep` and `state`, the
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
Every AWS command names the target's region with `--region`, never a profile's or the
environment's default. A request that names a `region`, an `account`, or any option the request does
not take is refused before any command runs.

<!-- claim: target-env -->
A target may carry `env`, a table of environment variables that every AWS command runs with, such
as `aws_emulator`'s `env`. `ssh`, `scp`, `curl` and `ssh-keygen` never run with it.

<!-- claim: types-allowed -->
A request's instance type must match one of the target's `instance_types` patterns (default
`t3.*`). Any other type is refused before any command runs.

## Launching an instance

<!-- claim: self-contained -->
Each instance gets its own key pair, made from a fresh ed25519 key, and its own security group
that admits ssh only from the launching machine's address, or from the request's `ssh_cidr` when it
names one. Nothing shared is changed. The
instance, its volumes, its security group and its key pair carry the tags `Prova=ec2`,
`ProvaRun=<run id>`, `Owner=<user>` (the user the process runs as, from `whoami`) and `ProvaExpires=<epoch seconds>`.

<!-- claim: hardened-launch -->
The instance requires IMDSv2 (`HttpTokens=required`), every EBS volume is encrypted, and it shuts
down to `terminate`. The volume settings, `disk` included, apply to the image's own root device,
whatever its name.

<!-- claim: max-life -->
The instance ends itself after `max_life` (default `4h`): cloud-init schedules `shutdown -P`, and
shutting down terminates it. `ProvaExpires` is the launch time plus `max_life`. A holder that dies
without tearing down cannot leave the instance running past it.

<!-- claim: authorized-keys -->
Public keys in the request's `authorized_keys` are let in through cloud-init, besides the
instance's own key, which never goes into an ssh agent.

<!-- claim: ready-over-ssh -->
`instance` returns only once ssh answers. A request with `ready = "running"` returns once the
instance is running instead, never connects to it, and its `run` and `copy` raise. The handle carries `id`, `ip`, `private_ip`, `zone`,
`url` (`ssh://<user>@<ip>`) and `run_tag`, with `run(argv)` and `copy(src, dst)` over the
instance's own key.

<!-- claim: bounded -->
Every command has a time limit. AWS calls default to 120 seconds, waits for an instance's state to
600 seconds, and `run` and `copy` to 300 seconds; `run` and `copy` take a `timeout` that overrides
theirs.

## Tearing down

<!-- claim: teardown -->
Teardown runs in reverse: the instance is terminated and waited on, then its security group is
deleted, then its key pair. A failed termination raises, naming the run tag that finds the
instance. A failed security group or key pair deletion warns on stderr and does not raise.

<!-- claim: sweep -->
`expired(target)` lists the caller's instances, security groups and key pairs tagged `Prova=ec2`
whose `ProvaExpires` has passed, and changes nothing. `sweep(target)` terminates those instances,
then deletes those security groups and key pairs, and returns what it removed. Neither touches
anything without those tags or owned by someone else.

## On a real account

<!-- claim: provisions-an-instance -->
In a real account, an instance comes up, answers over ssh, and is terminated when its scope ends.

<!-- claim: ends-itself -->
In a real account, an instance with a short `max_life` terminates itself with nothing else acting
on it.
