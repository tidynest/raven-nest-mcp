# About Raven Nest

[Home](../README.md) · [Guides](GUIDES.md) · [First session](START.md) · [Keeping data on your machine](PRIVACY.md)

[What it does](#what-it-does) · [Is this for you](#is-this-for-you) · [Demo](#demo) · [What is safe, what is gated, what is logged](#what-is-safe-what-is-gated-what-is-logged) · [Beyond running tools](#beyond-running-tools) · [How it compares](#how-it-compares) · [Community and contributing](#community-and-contributing) · [Project status](#project-status)

## What it does

**An [MCP](https://modelcontextprotocol.io/) server that lets an AI agent run
nmap, nuclei, sqlmap and 19 other pentesting tools, plus Metasploit, without
giving the agent a shell.**

**The problem:**
The quick way to let an agent pentest is to hand it a terminal. Then the model
writes every command line, and an invented flag or a line of hostile text in a
scan result is enough to ***run something you never approved***.

**What Raven Nest does:**
It puts a fixed interface in between. The model picks a tool and fills in
typed fields. The server then
- checks the target,
- builds the arguments itself,
- starts the binary with no shell,
- limits how aggressive it can be,
- writes down what ran.

**What you get:**

- **The model never writes a command line**. Tools take presets and typed
  fields. Unknown parameters are rejected and ***no tool accepts a raw flag
  string***.
- **You decide what it may touch**. A scope allowlist of CIDR ranges and
  domains rejects every other target, and ***a deny entry always wins***. A
  second allowlist does the same for which binaries may run.
- **The intrusive parts start switched off**. Metasploit and credentialed
  NetExec stay disabled until you enable them. sqlmap, hydra, masscan and john
  run under ***limits the model cannot raise***.
- **It works with a small local model**. Output is parsed into short
  summaries and fitted to a context budget, so an 8B model on an 8 GB GPU can
  get through a multi-step session. Your targets and findings then ***stay on
  your machine***.
- **There is a record**. Each subprocess the server runs is appended to a
  JSON audit log with ***credentials redacted***.
- **Findings become a report**. Save findings as you go and export Markdown,
  HTML, JSON or SARIF.

## Is this for you

**It probably is if you**

- already use these tools and would like an agent to drive recon and the
  routine scanning while you watch and decide,
- test under a contract or NDA and ***cannot send client data to a hosted AI
  service***,
- build agent workflows and would like a tool layer with fixed, typed inputs,
- practise on labs such as Juice Shop or DVWA and would like to see how far a
  local model gets.

**It probably is not if you**

- **would like a scanner with a user interface**. This is a server, and it
  does nothing until an MCP client and a model drive it.
- **would like to leave an agent unattended on a production network**. The
  controls here narrow what a model can do. ***They do not make it right***.
- **need native Windows or ARM builds**. See
  [Project status](#project-status).
- **need a tool that has been through an independent security audit**. This
  one has not.

## Demo

These recordings are real MCP traffic to the tools with ***no model in the
loop***, so they replay the same way every time.

The targets are the public test hosts `example.com` and `scanme.nmap.org`.

**A scan, a saved finding and a report**

![Scan to structured finding to report](assets/report.gif)

**Recon: connectivity, ports and web stack**

![Recon flow: ping, nmap, whatweb](assets/recon.gif)

**Metasploit module search.** This needs a build with Metasploit enabled. The
container image does not include Metasploit.

![Metasploit search and module info](assets/metasploit.gif)

## What is safe, what is gated, what is logged

| | |
|---|---|
| **Always enforced** | The tool allowlist. Target validation that rejects shell metacharacters and anything that is not an IP, CIDR, `host:port`, URL or hostname. Presets in place of raw flags. Strict schemas that reject unknown parameters. Wordlists and scan paths confined to `/usr/share/`, `/usr/lib/` and the output directory. A timeout per tool and a limit on parallel processes. |
| **Off until you turn it on** | The engagement scope. Metasploit. NetExec. trufflehog's live verification of found secrets. Running any tool through `sudo`. |
| **Asks before an exploit** | `msf_exploit`. A client that supports MCP elicitation is asked for a yes. Otherwise the first call returns the plan, and a second call with every parameter unchanged, within two minutes, runs it. |
| **Capped** | sqlmap level and risk, hydra parallel tasks, masscan packet rate and john run time. The model can ask for less and never more. |
| **Written to the audit log** | Every subprocess the server started and how it ended, including timeouts and cancelled runs. Every call refused before launch, with the reason. Every `http_request` that got a response, every Metasploit call, and saving or deleting findings and generating reports. Credential values are redacted. |

**Four things a sceptical reader should know before trusting that table:**

1. **The scope allowlist is off by default**. Out of the box the server
   ***accepts any target that is well formed***. Turn `[scope]` on before you
   point an agent at anything that matters.
2. **An exploit needs approval**. A client that supports MCP elicitation is
   asked for a human yes, and the exploit runs only on it. Without that, the
   fallback is two calls from the same model, which forces the plan into the
   open but is not itself human approval, so use your client's own approval
   prompt.
3. **The audit log is an ordinary file**. The user that runs the server
   ***can edit it***, so ship it somewhere else if you need a tamper-evident
   record. An `http_request` that fails before a response and a call turned
   away for capacity are not in it. See
   [SAFETY.md](SAFETY.md#audit-log).
4. **In version 0.4.2 and earlier, a config that fails to load is skipped**.
   If the file in `RAVEN_CONFIG` is missing or broken, those versions warn on
   stderr and start on the next config they find, which can mean ***built-in
   defaults with the scope off***. Check the first log line. Later versions
   refuse to start.

**Also worth knowing:**

- **The wrapped tools are the stock binaries**. sqlmap and hydra can disrupt
  a target while doing exactly what they were built to do.
- **Nothing here inspects scan output** for text aimed at the model.
- **This is pre-1.0 software from one maintainer**, and it has had ***no
  outside security audit***.

**Read more:**
- [SAFETY.md](SAFETY.md) has the full account, including what each
  control does not cover and a hardening checklist,
- [SECURITY.md](../SECURITY.md) says how to report a way past any of these
  controls.

## Beyond running tools

- **Findings and reports.** Findings are stored one file each and survive
  restarts. `generate_report` writes Markdown or HTML with a summary, a
  methodology section, scope and timeline, and numbered findings carrying
  severity, CVSS, CVE and OWASP category. JSON and SARIF are there for other
  tooling. See [Findings and reports](USAGE.md#findings-and-reports).
- **Engagements.** `set_engagement` gives each client or target its own
  findings and reports, kept apart from the others. See
  [Engagement](USAGE.md#engagement).
- **Background scans.** Long scans run in the background and are polled by
  ID. Finished results survive a server restart, and a scan that was cut off
  shows up as failed. See
  [Scan persistence](USAGE.md#scan-persistence-and-restart-recovery).
- **Discovery tracking and scan diffing.** nmap results build up a record
  per host of open ports and service versions, with first-seen and last-seen
  times. `diff_scans` compares two scans and lists what changed. See
  [Target discovery tracking](USAGE.md#target-discovery-tracking).
- **Structured results and MCP resources.** nmap and nuclei return
  machine-readable results next to the text. Saved findings and scans can
  also be browsed as `raven://` resources. See
  [Structured outputs](USAGE.md#structured-outputs) and
  [MCP resources](USAGE.md#mcp-resources).
- **Authenticated scanning.** `http_request` keeps a cookie jar for the
  session. The subprocess tools do not share it, so you pass the cookie to
  each one. See [Cookie jar](USAGE.md#cookie-jar).
- **Output quality warnings.** The server flags empty results and signs of
  rate limiting or a WAF, so the model can slow down and try again. See
  [Output processing](USAGE.md#output-processing).

## How it compares

The usual alternative is an agent with a shell or a generic "run command"
tool. This is how the two differ, going only by what this code does:

| | Agent with a shell | Raven Nest |
|---|---|---|
| Who writes the command line | the model | the server, from presets and typed fields |
| Which programs can run | anything the shell can reach, unless your client restricts it | only the names on the allowlist |
| Which targets | nothing checks | syntax always, and a scope allowlist when enabled |
| How aggressive | whatever flags the model picks | caps set in config |
| Exploitation | a command like any other | off by default, then an approval step |
| Output | raw, straight into the context window | parsed summaries fitted to a budget |
| Record | your client's transcript | an audit log, plus findings and reports on disk |
| Flexibility | everything the tools can do | only what the handlers expose |

**The last row is the cost.**
If a tool flag is not exposed as a preset, ***the agent cannot use it***, and
you run that step yourself or open a discussion asking for it.

**What about other MCP servers for security tools?**
They exist. I have not run them side by side with this one, so there is no
feature table against them here. If you maintain one and would like a fair
comparison written up, start a thread in
[Discussions](https://github.com/tidynest/raven-nest-mcp/discussions).

## Community and contributing

- **Questions and ideas** go to
  [Discussions](https://github.com/tidynest/raven-nest-mcp/discussions).
  [DISCUSSIONS.md](DISCUSSIONS.md) says what belongs in which
  category.
- **Bugs** go to [Issues](https://github.com/tidynest/raven-nest-mcp/issues).
- **Security problems** are reported privately. See
  [SECURITY.md](../SECURITY.md).
- **Code** is welcome. [CONTRIBUTING.md](../CONTRIBUTING.md) covers building,
  testing, the checks a pull request has to pass, and how to add a tool
  wrapper without opening a hole.

## Project status

- **Pre-1.0 and maintained by one person**. Minor versions can change tool
  parameters and config keys, and the [changelog](../CHANGELOG.md) says when
  they do.
- **x86_64 Linux only**. That goes for both the container image and the
  release binary. The code has ***not been tested on macOS or Windows***.
- **Client and server share a version number**.
  [raven-nest-client](https://github.com/tidynest/raven-nest-client) is
  released together with the server.
