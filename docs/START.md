# Connect a client and make a practice report

[Guides](GUIDES.md) · [All tools](TOOLS.md) · [Settings](SETTINGS.md)

The **server** runs programs and owns the files. A **client** starts the server and asks it to do something. MCP is the message format they use. Raven uses standard input and output (stdio), not a web address. You do not need to start a second server in another window.

## Choose a client

- **I want to type commands.** Follow the [terminal client setup](https://github.com/tidynest/raven-nest-client). Open its prompt, then continue with the practice session below.
- **I have an app with MCP support.** Choose a local stdio server in that app. Use the Docker or local settings below.
- **I want a local model.** First check the connection without a model. Then follow [local AI integration](LOCAL_AI_INTEGRATION.md). Check [where data goes](DATA_FLOW.md) before sharing any records.

## Docker settings

Install [Docker](https://docs.docker.com/get-started/get-docker/) and start it. Run `docker version` in a terminal. Look for both Client and Server. Download the image with `docker pull ghcr.io/tidynest/raven-nest-mcp:0.5.0`.

If your app accepts an `mcpServers` object, add this entry. Merge it with existing entries instead of replacing them. If the app has separate boxes, enter `docker` as the command and each item in `args` as a separate argument.

```json
{
  "mcpServers": {
    "raven": {
      "command": "docker",
      "args": ["run", "--rm", "-i", "--init", "-v", "raven-nest-data:/var/lib/raven-nest", "ghcr.io/tidynest/raven-nest-mcp:0.5.0"]
    }
  }
}
```

`-i` keeps the input open. `--init` helps the container exit when the client closes. `--rm` removes the container. `-v` keeps your records in a named volume. Use a separate volume for practice if you already have real data. Do not add `-t`: this connection carries messages, not a terminal screen.

The example names version 0.5.0, so every start uses the same release. In that image [`run_testssl`](tool-run_testssl.md) fails to start, and [`run_gitleaks`](tool-run_gitleaks.md) cannot check Git history.

## Local settings

[Install the binary](INSTALL.md#prebuilt-binary) or [build it](INSTALL.md#build-from-source). Use the absolute path to `raven-server` as the command. Leave the argument list empty. Set `RAVEN_CONFIG` in the app's environment if you want a specific file. Only install external programs you need. The practice session uses none.

## Check the connection

Restart the client. In an MCP app, open the tool list and select `list_findings` with no fields. In the terminal client, type `call list_findings`. An empty result is normal for a new project.

- **No tools:** check that the app can start Docker or the local executable. Look at its server log. A bad config path can stop startup.
- **No prompt when running the server directly:** it is waiting for MCP messages. Stop it and open the client instead.
- **Tool listed but unavailable:** registration, installation and permission are separate. A refusal is not a successful check.

## Practice session

At the Raven prompt, type one line at a time:

```text
engagement set demo
finding save title=Review severity=info description="Check logs" target=demo tool=manual
findings
report title="Practice report" format=html
quit
```

In an MCP app, use [set_engagement](tool-set_engagement.md), [save_finding](tool-save_finding.md), [list_findings](tool-list_findings.md) and [generate_report](tool-generate_report.md) in that order. Enter the same fields in the form. Keep one connection open.

Look for a finding ID, then a report path. Docker paths refer to the container. With the named volume above, files under `/var/lib/raven-nest/data` survive `quit`. Reopen the same engagement to see them. A running job cannot survive a server restart.

## Before your first scan

The practice session contacts no other machine. A scan does. Do this first:

1. **Turn on the scope list.** It is off by default, so the server accepts any target that is well formed. [Settings](SETTINGS.md#permissions) shows how to list what you may test.
2. **Keep your records.** Without the `-v` part of the Docker command, findings and the audit log are lost when the container exits.

Then try something small, against a host you may scan. In an AI app, write:

```text
Ping scanme.nmap.org, run a quick nmap scan, and save anything notable as a finding.
```

In the terminal client, type:

```text
call ping_target target=scanme.nmap.org
call run_nmap target=scanme.nmap.org scan_type=quick
```

`scanme.nmap.org` is a test host run by the Nmap project. It allows light scans.
