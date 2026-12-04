# Judith's front door

Judith and the Spider in front of a website you already have. It watches and tells a
person. It does not block, slow or change anything.

> **Research prototype.** Tested against a simulated website and simulated visitors on
> one Linux machine. It has never run in front of a real website. Try it on a test copy
> of your site first.

## What it does

The front door is a small reverse proxy. Visitors connect to it; it passes every
request to your real site and every answer back, unchanged. On the way through:

| Part | What it does | What you hear |
|---|---|---|
| **Bait** | A few paths your site does not have (`/backup/`, `/.env`, `/.git/`, `/internal/`) are answered by Judith with generated fakes: folders, files and keys that lead nowhere. | A single probe is only counted. Going two levels in is a medium alert. Using a fake key anywhere on your site is a high alert. |
| **The Spider** | Keeps a ledger of page views per visitor address. | A high alert when one address reads more than 150 different pages in a day, walks pages number by number, or requests them on a timer. |
| **Summary** | Counts everything. | One message a day: page views, visitors, the busiest addresses, bait probes, flags. |

Verified search crawlers (Google, Bing, Apple, checked by DNS) are never recorded.

## Set it up

Python 3.10 or newer. Nothing else is installed.

```
# 1. Settings. --upstream is where your real site answers today.
python -m darwin.judith.frontdoor init ~/frontdoor --upstream http://127.0.0.1:8000 --name our-website

# 2. Edit ~/frontdoor/config.json: where alerts go, and trusted_proxies (below)

# 3. Can it reach the site? Do any bait paths clash with real pages?
python -m darwin.judith.frontdoor check ~/frontdoor

# 4. Does an alert reach you?
python -m darwin.judith.frontdoor test ~/frontdoor

# 5. Run it (it listens on 127.0.0.1:8080)
python -m darwin.judith.frontdoor run ~/frontdoor
```

Then point your web server at the front door instead of at the site. With nginx that
is one changed line and two added (an example; not tested as part of this project):

```
location / {
    proxy_pass http://127.0.0.1:8080;          # was: http://127.0.0.1:8000
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
}
```

and in `config.json`:

```json
"trusted_proxies": ["127.0.0.1"]
```

**Keep your web server in front.** It should go on doing HTTPS, size limits and
protection against slow clients. The front door is not built to face the internet
alone.

**`trusted_proxies` matters.** Without it, every visitor appears to come from your web
server's own address, and the Spider sees one enormous visitor. With it, the front
door takes the visitor's address from `X-Forwarded-For`, and only from the servers you
list.

Alerts are set up exactly as in the [tripwire kit](TRIPWIRE.md): `alerts.email` or
`alerts.webhook`.

## Connecting it to the other plants

Optional. With a `comms` block in `config.json` the front door listens for Hercules
decoy farms and a tripwire kit over the protected channel
([PHASE3.md](PHASE3.md) has the set-up). It then also tells you when two decoy farms
report a sweep, when a visitor that two witnesses reported arrives on your site, when
a fake key a decoy farm handed out is used here, and when the channel itself is being
blocked or lied on. A Spider flag counts as the site's own sighting of a visitor, so
one decoy farm plus the Spider makes two witnesses. Tested between processes on one
machine only.

## Tuning it to your site

- **Shared addresses.** A school, an office or a campus behind one address will pass
  150 pages a day between them. List those addresses in `spider.crowd_nets`
  (`"spider": {"crowd_nets": "203.0.113.0/24,198.51.100.7"}`). A listed address rings
  only when one browser on it passes the limit alone, or the whole address passes 600.
- **The limit.** The daily summary lists your busiest addresses. If ordinary ones come
  near 150, raise `spider.breadth`.
- **Your own tools.** Put uptime monitors and site-search indexers in `spider.ignore`.
- **Bait paths.** List only paths your site does not use. At start-up the front door
  asks the real site for each one and refuses to use any that exists.
- **The fake API.** `bait.api` (for example `"/api/v1/"`) adds Judith's fake key API.
  It is off by default because many real sites have an API.
- **The AI gateway bait.** `bait.ai` answers a few paths as if an AI gateway had been
  left exposed, which scanners and agents now look for the way they look for `/.env`:
  `/health/liveliness` and `/health/readiness`, `/v1/models`, `/openapi.json`,
  `/v1/keys`, `/v1/usage`, `/v1/chat/completions`, and an MCP endpoint (the protocol AI
  agents use to call tools) at `/api/mcp` and `/mcp`, with `/sse` pointing to it. The
  MCP tools hand out fake keys, fake provider credentials, usage figures and logs, a
  page at a time, for as long as the caller keeps asking, and make a new key on
  request. No model is behind any of it and no prompt is ever answered or kept; the
  gateway, its model names, its providers and its key prefixes are invented. Looking at
  these paths is only counted. Calling a tool or sending a key is reported ("working
  the AI gateway bait"), and a key from it used anywhere on the site is reported like
  any other fake key. It is off by default. To turn all of it on: `"ai": "all"`, which
  also takes in any path a later version adds. Or list the paths you want from
  `darwin/judith/aibait.py`; one the real site answers is never used. When it is on,
  the fake `/.env` points to it.
- **Leaving with something.** The AI bait is built so that a visitor believes what it
  took is worth keeping. `/v1/usage` says its key is active with most of a budget
  unspent. `/v1/chat/completions` says the model behind the gateway is overloaded and
  to retry shortly, three times, and after that to retry after the hour. The key is
  never the problem. That is a reason to keep the key, hand it on, and come back, and
  each of those is something the trail can see.
- **A story that agrees with itself.** A careful visitor compares answers. What the
  gateway says about a key (budget, models, spend) is worked out from the key itself,
  so the listing, the reply that made it and `/v1/usage` always match, also after a
  restart. A key just made has spent nothing and has its whole hour of requests.
  `/v1/keys` and the `list_api_keys` tool show the same keys, page after page. A cursor
  is accepted only if this server issued it, for that listing. A provider's key is
  refused as a gateway key (and its use is still reported).
- **The trail.** Every fake key served and every use of one is written to
  `trail.jsonl` in the front door's folder: the time, the visitor's address and browser
  string, where the key was planted, and a fingerprint of the key (never the key). A
  key handed out before a restart is still recognised after it. When a key is used
  from an address that was never handed it, the alert says so ("a fake key came back
  from an address that was never handed it") and names who was. A key made by
  `create_api_key` is shown to one visitor only, so for those there is no doubt how it
  got to the second address: it was passed on, or one visitor is using several
  addresses. The trail cannot tell those two apart.

## What the trial showed

`python -m simulations.frontdoor.trial` puts the front door in front of a pretend
school-district site of 340 pages (an invented district) and sends simulated visitors
through, each from its own address. Run on 1 December 2026, Linux, one run:

| Visitor | Result |
|---|---|
| Every page, the stylesheet, an image, missing pages and a 200 KB form post, fetched both ways | 345 of 345 identical to the real site, byte for byte |
| Added delay | 0.6 ms direct, 1.2 ms through the front door (same machine) |
| 150 people reading 3 to 15 pages each (1,456 page views) | No alerts |
| 80 people behind one address, address not listed | One false alarm: together they read 180 different pages |
| The same, with the address listed as shared | No alerts |
| Verified search crawler reading all 340 pages | No alerts |
| Fast copier walking 300 pages in order | Flagged three ways; first alert after 2 s, about 58 pages in |
| Patient copier, 200 pages in random order with irregular gaps | Flagged once it passed the limit; the alert arrived when it held 155 pages |
| Copier spread over 100 addresses, 4 pages each | **Not detected** |
| Scanner probing 25 well-known paths | No alerts; 10 bait requests counted for the summary |
| The scanner going three levels into the bait, then trying a key from it on a real page | Two alerts: bait explored, fake key used |

What to take from this:

- **It did not change what visitors received**, for the kinds of request tried.
- **A copier working from one address was caught**, quickly if it was careless and at
  the limit if it was careful. A site with fewer than 150 pages can never trip the
  limit; lower it.
- **A copier with many addresses was not.** The Spider's site-wide rule needs two days
  of traffic before it can fire, and this trial lasted two minutes. That rule has only
  been tested in the nightly simulations.
- **Nothing was stopped.** The copiers got every page they asked for. The front door
  gives a person early, specific warning; acting on it is up to them.
- **Shared addresses need listing**, or they will ring.

## Limits

- **Alert-only.** No sealing, no shadow site, no slowing. Those exist only in the
  demonstration shop, which controls its own pages.
- **A small, simple proxy.** Threads and one new connection to your site per request.
  No WebSockets, no HTTP/2, no uploads without a declared length. Fine for a small
  site behind a real web server; not for heavy traffic.
- **A "page" is a successful GET that returns HTML.** A site that loads its content
  through an API after the first page is mostly invisible to the Spider.
- **Memory.** The ledger keeps a day of page views per address, without a size limit.
- **Bait is not linked from anywhere**, so only visitors who guess well-known paths
  find it. The front door never changes your pages or your robots.txt.
- **Anyone who can read the folder** can read the bait secret and the settings.
- **Never run on real traffic.** The simulated people and copiers were written by the
  same team as the front door.
- **Privacy.** The ledger and the alert log hold visitor addresses and browser
  strings. The rules on visitor data in the
  [responsible-use charter](RESPONSIBLE_USE.md) apply; say so in your privacy notice.
