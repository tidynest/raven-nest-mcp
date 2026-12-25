# Check local files for exposed secrets: `run_trufflehog`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

Use a private directory under the server output directory. Default detection does not validate credentials with providers. Keep verification off. Treat matches as potential exposures and contact the owner to rotate affected keys.

## At the Raven prompt

```text
call run_trufflehog path=/var/lib/raven-nest/data/project
```

## Fields

- `path` (required): Directory visible to the server. Replace the Docker example with your own directory.
- `verify` (optional): Default false. Live verification can send credentials to external services.

## Local checks

Keep sensitive fields out of shell commands. These examples use no credentials.

```text
call run_trufflehog path=/var/lib/raven-nest/data/project verify=false
```

Next: [Review your repository for leaked secrets](tool-run_gitleaks.md).
