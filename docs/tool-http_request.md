# Check a local HTTP service: `http_request`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

Use a test service you own. The example assumes one listens on port 8080 in the server environment. A connection error means there was no HTTP response. Read the status code separately from the tool status. Cookies can appear in the reply and in session_cookies.json. Keep both private.

## At the Raven prompt

```text
call http_request url=http://127.0.0.1:8080/
```

## Fields

- `url` (required): Full HTTP or HTTPS address.
- `auth_token` (optional): Sensitive bearer credential. Do not put credentials in terminal history.
- `body` (optional): Text to send. Defaults to form encoding if no content type is supplied.
- `follow_redirects` (optional): Default true. Use false to inspect the first response.
- `headers` (optional): Map of header names to text values. Requires structured MCP input, not CLI text.
- `method` (optional): GET by default. Also HEAD, OPTIONS, POST, PUT, PATCH and DELETE. Some methods change data.
- `timeout_secs` (optional): Seconds to wait. Default 30, maximum 120.

## Local checks

Keep sensitive fields out of shell commands. These examples use no credentials.

```text
call http_request url=http://127.0.0.1:8080/ method=HEAD
call http_request url=http://127.0.0.1:8080/ method=HEAD follow_redirects=false timeout_secs=10
```

Next: [Check local connectivity](tool-ping_target.md).
