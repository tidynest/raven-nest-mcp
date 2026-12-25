# Keeping engagement data on your machine

[Home](../README.md) · [Guides](GUIDES.md) · [Local AI setup](LOCAL_AI_INTEGRATION.md) · [Data flow](DATA_FLOW.md)

**In short:**
Drive the server with a model on your own machine, and ***nothing is sent to
a third-party AI service*** while you test someone's systems.

**Why it matters:**
When an agent runs a pentest, every tool result passes through the model.
That includes
- target addresses,
- service banners,
- findings,
- any credentials that turn up.

With a hosted model, all of that goes to the provider. Under a contract or an
NDA that is often not allowed.

**What the server itself does:**
Raven Nest was built to be driven by a small model running on the same
machine. The server is a local process that talks to its client over stdio.
It has ***no telemetry and no AI provider client*** in it.

The only network connections it opens itself are
- the requests you make with `http_request`,
- the RPC connection to your own `msfrpcd`, if you enable Metasploit.

So with a local model the whole loop stays on your hardware:

```
local model  <->  MCP client  <->  raven-server  <->  scanners  <->  target
```

**How it meets small models halfway:**
Small models have short context windows and make more tool-calling mistakes,
so the server does some work for them.

- **A context budget** tracks how much output the session has used and
  shrinks each tool's allowance as it fills. When it runs out, scan tools are
  refused and the model is told to ***save findings and write the report***.
- **Parsed output**. Each tool's raw output is turned into a short summary
  before the model sees it.
- **Forgiving input, clear errors**. A wrong parameter name gets an error
  that names the field, and a number sent as a string is accepted.
- **Auto-save**. When you turn it on, the server saves findings straight from
  scanner output, so the report does not depend on the model remembering to
  do it.

**What I have tested,** on a laptop with an 8 GB GPU through Ollama:

- **Qwen3 8B at a 64K context** completes an eight-step session and is the
  one I use interactively.
- **Qwen3.5 9B** writes better findings, and ***only when given all the
  steps in a single prompt***.
- **Most other models I tried**, 14 in total, could not call tools reliably
  enough to be useful.

The full table, the client setup and the failure modes are in
[LOCAL_AI_INTEGRATION.md](LOCAL_AI_INTEGRATION.md).

**What this does not promise:**

- **A local model is weaker than a large hosted one**. Expect to guide it
  step by step and to check what it reports.
- **If you connect a hosted model, every tool result goes to that provider**.
  The server ***cannot tell the difference*** and does not try to.
- **Some wrapped tools contact third parties** as part of their normal work:
  - subfinder queries public data sources about the domain,
  - nmap's `vuln` scan type runs scripts that look up service versions
    online,
  - wpscan sends data to its vulnerability API when you pass a token,
  - trufflehog tests found secrets against the issuing service if you ask it
    to verify.

  Leave those out of the tool allowlist if the engagement rules them out.
  [DATA_FLOW.md](DATA_FLOW.md#what-leaves-the-machine) has the
  list.
