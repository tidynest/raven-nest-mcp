# Check local connectivity: `ping_target`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

The example checks the server itself. In Docker that is the container. The packet count defaults to 4 and is limited to 1 through 10. A missing reply can mean that the system blocks ping. It does not prove a service is down.

## At the Raven prompt

```text
call ping_target target=127.0.0.1
```

## Fields

- `target` (required): Local IP address or host name.
- `count` (optional): Number of packets.

## Command combinations

Choose one line. Replace sample values before running it. Different field orders have the same meaning.

```text
call ping_target target=127.0.0.1
call ping_target target=127.0.0.1 count=2
```

Next: [Review saved hosts](tool-list_targets.md).
