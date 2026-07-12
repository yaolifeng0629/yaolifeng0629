# Google Search Console CLI

The local service account key is read from:

```text
~/.config/gsc/service-account.json
```

No package installation is required. Use Node.js 18 or newer.

The CLI uses `HTTPS_PROXY` when set. On Windows, it also detects the enabled system proxy automatically.

## Verify access

```powershell
node scripts/gsc.mjs sites
```

The access token is cached at `~/.config/gsc/token-cache.json` and reused for 55 minutes.

## Query search performance

The default window is seven days ending three days ago, because recent GSC data is not yet stable.

```powershell
node scripts/gsc.mjs query --dim query --days 7 --limit 100
node scripts/gsc.mjs query --dim page --days 28
node scripts/gsc.mjs query --dim query,page --from 2026-06-01 --to 2026-06-30
node scripts/gsc.mjs query --query-contains "Claude" --device mobile
node scripts/gsc.mjs query --page-contains "/blog/" --json
```

Available dimensions are `query`, `page`, `country`, `device`, and `date`. Filters include `--page-contains`, `--query-contains`, `--country`, and `--device`. The maximum `--limit` is 25000; use `--offset` for later pages.

## Inspect a URL

```powershell
node scripts/gsc.mjs inspect https://yaolifeng.com/
```

This shows Google's indexing verdict, coverage state, fetch state, canonical URL, and last crawl time.

## Check sitemaps

```powershell
node scripts/gsc.mjs sitemaps
```

This lists submitted sitemaps with their latest processing time, warning count, and error count.

## Select a property

When the service account can access more than one property, pass the exact property returned by `sites`:

```powershell
node scripts/gsc.mjs query --site "sc-domain:yaolifeng.com" --days 7
```

For repeated use, set `GSC_SITE_URL` in the current terminal:

```powershell
$env:GSC_SITE_URL = "sc-domain:yaolifeng.com"
```

Set `GSC_SERVICE_ACCOUNT` only when the key is stored somewhere other than the default path.

## Troubleshooting

- A 403 response usually means the service account email has not been added under Search Console's users and permissions with Full permission.
- An empty result may be valid for a new property, a narrow filter, or a period without search traffic.
- `--json` prints the original API response for follow-up analysis or automation.
