# Security Log Triage

Review exported authentication events and produce evidence-linked alerts for repeated failures against one account, a source with failures across many accounts, and a successful login after repeated failures. The analyzer runs offline with Python 3.10+ and uses only the standard library.

```sh
python triage.py examples/auth-events.jsonl --output report.json
python -m unittest -v
```

## Input and output

Provide one JSON object per line with `event_id`, `timestamp`, `source_ip`, `account`, and `outcome`. Timestamps must include a UTC offset, and outcomes are `success` or `failure`. The included fixture uses documentation IP addresses and synthetic accounts.

The analyzer normalizes IP addresses and timestamps, collapses exact duplicate events, and reports conflicting event IDs with their input line number. Alerts include event IDs for analyst review. Source/account rules use an inclusive rolling window and combine consecutive threshold crossings while the threshold stays met.

## Triage

| Signal | Default threshold |
| --- | --- |
| Repeated failures | Five failures for a source and account in ten minutes |
| Multiple accounts | Five distinct failed accounts per source in ten minutes |
| Success after failures | Three preceding failures for the same source and account in ten minutes |

Use `--help` to see rule controls. Shared egress IPs, identity-provider retries, and long troubleshooting sessions can generate alerts. Review identity-provider, endpoint, and network context before escalating a case. The analyzer expects an exported batch and never connects to a host or changes an account.
