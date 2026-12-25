# Read a saved host record: `get_target_info`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

Use the address shown by `list_targets`, without a URL prefix. Compare the observation time with the date of your review. Stored services and versions may have changed.

## At the Raven prompt

Replace the capitalised values with identifiers from your own records.

```text
call get_target_info host=HOST
```

## Fields

- `host` (required): Identifier copied from `list_targets`.

Next: [Review saved hosts](tool-list_targets.md).
