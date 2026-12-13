# Site security check

## What it does

Check a domain's website posture and public mail DNS records with Node 22 and no package dependencies. Each of ten checks returns pass, warn or fail with evidence and a short explanation.

This gives a support technician a repeatable starting point for a website or email-security ticket. It records what was measured so an unavailable answer is visible as a warning.

## Quick start

```sh
node examples/demo.mjs
node scan.mjs example.com --format text
node scan.mjs example.com --format json
node scan.mjs example.com --out new-report.json
```

The demo uses local HTTP and HTTPS servers with a certificate made at runtime. The other commands query the domain you supply. Output files are created only when they do not already exist. Exit codes: 0 for no failed checks, 1 for a failed check, and 2 for a command error. Warnings can still need investigation.

## Example output

Captured from `node examples/demo.mjs`; see [examples/output.txt](examples/output.txt).

```text
example.com: 10 pass, 0 warn, 0 fail
PASS website: The HTTPS homepage is reachable and plain HTTP on the domain and its www host redirects to HTTPS.
PASS certificate: The certificate covers this domain and expires in 4768 days.
PASS security_headers: All requested homepage security headers are present with basic protective values.
PASS security_txt: The security.txt file is present and its Expires date has not passed.
PASS mixed_content: No plain HTTP resources or form actions were found in the static homepage HTML.
PASS homepage_links: 0 sampled same-site links had no 404 or server errors.
PASS mx: Mail receiving servers and their priorities are published.
PASS spf: Exactly 1 SPF policy was found and its evaluated DNS lookup-term count is within 10.
PASS dmarc: DMARC requests enforcement for all messages and includes a report address.
PASS dkim: A public DKIM key was found under a common selector; message signatures were not tested.
```

## Checks

| Check | What it measures |
| --- | --- |
| Website | HTTPS reachability and HTTP redirects on the domain and its www host |
| Certificate | Host coverage and validity dates, with a warning below 21 days left |
| Security headers | Basic values for common response security headers |
| security.txt | A non-HTML contact file and its Expires timestamp |
| Mixed content | Plain HTTP references in static homepage markup |
| Homepage links | Up to 30 same-site HTTPS links using HEAD, with GET fallback |
| MX | Mail exchanger records, including null MX |
| SPF | Address syntax and recursive lookup-term counting, with permissive policies flagged |
| DMARC | Policy tags and reporting configuration |
| DKIM | Public-key syntax under a small list of common selectors |

## How it works

The command handler accepts an explicit resolver and HTTP connector for tests. Normal runs use Node's DNS resolver and HTTP modules. Web requests stay on the domain or its www host. Private and reserved DNS answers are refused. Redirects cannot leave those hosts or downgrade HTTPS. SPF dependencies may trigger DNS queries in other domains, without web requests there.

The scan has a 60 second deadline and an 8 second maximum per request. Response bodies stop at 512 KiB. At most two link requests run at once. Evidence strings are capped at 500 characters and truncation locations are listed in JSON.

## Tests

```sh
node --test test/*.test.mjs
```

Tests call the public command handler with local transports and parse the serialized JSON. Invalid-input tests invoke the CLI process. Tests record request methods and paths, including refused redirects.

## Current limitations

- This is a configuration snapshot. It reads the homepage's static HTML and up to 30 same-site links. It does not run JavaScript or look for vulnerabilities.
- Headers get basic checks. The full Content Security Policy is not analyzed.
- SPF checks count DNS lookups. They do not test a specific sender or expand macros.
- The DKIM check tries nine common selector names and warns when none match. A published key does not prove that mail is being signed.
- Reports can quote text from the site being checked. Read one before you share it.

## What's next

- Add a `--selector` option for domains that use another DKIM selector.
- Say in the text report how many links were left out when a homepage has more than 30.
