---@meta ec2
--- prova-ec2: disposable EC2 instances as a topology. Editor-only type stub for `require("ec2")`;
--- keep it in sync with init.lua's public API.

---@class ec2.Target
---@field region string               the region every call goes to
---@field account? string             the account id the session must be in
---@field account_name? string        the account name the session must be in
---@field profile? string             the AWS profile to use
---@field instance_types? string[]    allowed instance type patterns (default { "t3.*" })
---@field env? table<string,string>   environment every AWS command runs with (e.g. aws_emulator's env)

---@alias ec2.Gone "terminated"|"shutting-down"

---@class ec2.Request
---@field target ec2.Target           where to act; a request cannot name a region or account of its own
---@field type? string                instance type (default t3.micro), within target.instance_types
---@field image? string               AMI id (default: AWS's current Ubuntu 24.04 amd64)
---@field disk? integer               root volume in GiB (default 20)
---@field user? string                ssh user (default ubuntu)
---@field authorized_keys? string[]   public keys let in besides the instance's own (through cloud-init)
---@field max_life? string            how long before it ends itself, like "90m" or "4h" (default "4h")
---@field ready? "ssh"|"running"      return once ssh answers (default) or once it is running, never connecting
---@field gone? ec2.Gone              teardown waits for terminated (default), or stops once termination is under way
---@field ssh_cidr? string            admit ssh from this IPv4 CIDR (/16 or narrower) instead of the launching address
---@field user_data? string           cloud-init input, booted as a second part beside the package's own

---@class ec2.RunOpts
---@field timeout? string             overrides ec2.timeouts.ssh

---@class ec2.Instance
---@field url string        ssh://user@ip
---@field id string         the instance id
---@field ip string         its public address
---@field private_ip string its address inside the VPC
---@field zone string       its availability zone
---@field user string       the ssh user
---@field run_tag string    its ProvaRun tag
---@field expires integer   its ProvaExpires (epoch seconds)
---@field ssh string        the ssh command that reaches it with its own key
local Instance = {}

--- Run argv on the instance over ssh; returns stdout and raises on a non-zero exit, or when the
--- instance was launched with ready = "running".
---@param argv string[]
---@param opts? ec2.RunOpts
---@return string
function Instance:run(argv, opts) end

--- Copy a local file to a path on the instance.
---@param src string
---@param dst string
---@param opts? ec2.RunOpts
function Instance:copy(src, dst, opts) end

--- Wait for cloud-init to finish and return its status, decoded. Judge it by `status == "done"`:
--- cloud-init exits 2 when it finished with recoverable problems.
---@param opts? { timeout?: string }   default ec2.timeouts.cloud_init ("10m")
---@return { status: string, extended_status?: string, errors?: string[] }
function Instance:cloud_init(opts) end

local ec2 = { capabilities = {}, topologies = {} }

--- Time limits: AWS calls, waits on an instance's state, ssh and scp, and how long teardown keeps
--- retrying a security group that is still in use.
---@type { aws: string, wait: string, ssh: string, release: string }
ec2.timeouts = {}

--- Launch an instance in request.target and return once ssh answers. Teardown (terminate, then
--- delete its security group and key pair) is tied to ctx.
---@param ctx prova.Context
---@param request ec2.Request
---@return ec2.Instance
function ec2.instance(ctx, request) end

--- Confirm the session is in target's account (by id, name or both); raises on a mismatch.
---@param target ec2.Target
---@return { account: string, user_id: string, account_name?: string, region: string, profile?: string }
function ec2.preflight(target) end

--- The user data an instance boots with: the package's #cloud-config (authorized keys, the shutdown
--- after `life` minutes), plus `extra` as a second MIME part when given. Raises when `extra` is no
--- cloud-init type or the result is over EC2's 16 KB (base64) limit.
---@param authorized_keys? string[]
---@param life integer   minutes
---@param extra? string
---@return string
function ec2.user_data(authorized_keys, life, extra) end

---@class ec2.SweepOpts
---@field all_owners? boolean   every owner's expired resources, not only the caller's

--- List expired prova resources in target: tagged Prova=ec2 and past ProvaExpires, and unless
--- all_owners, the caller's own (Owner=<whoami>, OwnerUserId of the same user, or the same role in
--- any session). Changes nothing.
---@param target ec2.Target
---@param opts? ec2.SweepOpts
---@return { instances: string[], security_groups: string[], key_pairs: string[] }
function ec2.expired(target, opts) end

--- Remove what `expired` lists, warning and going on past failures; returns what it removed.
---@param target ec2.Target
---@param opts? ec2.SweepOpts
---@return { instances: string[], security_groups: string[], key_pairs: string[] }
function ec2.sweep(target, opts) end

--- An instance's state name, or nil once the API no longer lists it.
---@param id string
---@param target ec2.Target
---@return string|nil
function ec2.state(id, target) end

--- A handle from what a held topology hands a run (the instance's data): `run`, `copy` and
--- `cloud_init` rebuilt from its `ssh` command. A live handle is returned as it is.
---@param value table
---@return ec2.Instance
function ec2.attach(value) end

--- Whether the session can act in target.
---@param target ec2.Target
---@return boolean
function ec2.capabilities.aws_session(target) end

ec2.topologies.instance = ec2.instance

return ec2
