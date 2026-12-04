# Veneto — OSINT seed discovery

Veneto takes **only a company's primary domain** and searches public sources for what is linked to it:

- secondary domains (other domains the company registered)
- subdomains (enumeration)
- external IP blocks (subnets)
- countries where the company has assets
- brand names
- social network accounts (Instagram, LinkedIn, X/Twitter, plus Facebook, YouTube and TikTok when found)
- the main web page
- the business segment, when it can be determined

The result is saved, can be viewed again later, and exports to **TXT** and **PDF**. It's meant as the seed (input) list for
**FortiRecon**. Veneto collects no vulnerabilities, open ports, technologies or certificate details. Certificate Transparency
logs are read only to find host names.

There are **no automatic processes.** The server sits idle until someone presses *Search* (or POSTs `/api/search`). There is
no scheduler and no background polling of sources.

## Running it
### Docker Compose (recommended)
```
cp .env-example .env && chmod 600 .env     # add your Shodan key, LAN address, timezone
docker compose up -d --build
```
Then open **http://VENETO_BIND:8450/** (by default `127.0.0.1`, this machine only). On first start a random password is
generated. The username is `admin`:
```
cat data/initial-password.txt
docker compose exec -it veneto python3 set_password.py     # choose your own; deletes that file
```
`.env` (mode 600, never committed) holds `SHODAN_API_KEY` (the default for Settings → Shodan API key), `VENETO_BIND` /
`VENETO_PORT` (where the UI is published) and `TZ`.

### Without Docker
`python3 server.py`. The defaults are `HOST=0.0.0.0`, `PORT=8450` and data in `./data`. `dig` (dnsutils) is used when it's
installed. Without it, DNS falls back to DNS-over-HTTPS (dns.google).

## Using it
- **Search:** type `company.com` (a URL or subdomain is reduced to the registrable domain). The live page shows each phase,
  every source's status and the activity log. *Stop search* keeps what was found so far.
- **Add Google results (optional):** under the search box. It gives Google search links for the domain (`site:`, "Who is
  … company?", social accounts, other domains). Open them in your browser, copy each whole results page and paste it into
  the box before pressing *Search*. Veneto reads only the pasted text and never contacts google.com.
- **Collection and analysis health:** a 0–100 score of how complete the report is, shown next to the primary domain on the
  organization page, on the first page of both exports and in the organizations table as **Coverage** (see below). The
  **i** button next to the Coverage header explains it: the amount of information collected, and what each colour means.
- **Organization page:** KPIs, secondary domains (with confidence and evidence), leads to review, subdomains (filters:
  resolving only, new only), IP blocks, all resolved IPs, countries, brands, social accounts, per-source results for that search,
  supporting DNS/registration evidence and the search log.
- **Search again:** each search is stored separately. Findings that weren't in the previous search get a **NEW** badge. The
  *Results from* selector switches between searches, or to **All searches (merged)**.
- **Delete:** every row of *Saved organizations* has a **Delete** button (the organization page has one too). After a
  confirmation it removes the organization and all its searches from the database: findings, source statistics and logs.
  It can't be undone, and it's refused while a search for that organization is running. Searching the domain again starts
  over as its first search. The deleted searches also leave the all-time source ranking.
- **Export TXT / PDF:** the same report model in both. The TXT is plain lists you can paste into FortiRecon.
- **Sources:** the all-time **ranking** with an on/off switch per source, a *Test* button, a form to **add a source without code**
  (URL template + optional regex) and a box to **install a Python plugin**. New sources are used by the next search; no restart is needed.
  Every column of the ranking table has an **i** button that explains it (rank and score formula, category and phase,
  success rate, average time, status values).
- **Settings:** API keys, search-engine pages, brute-force size, TLD sweep, timeouts and caps.
- **About:** version, technologies, how it works, release notes and the application log (`data/veneto.log`).

## How a search works
1. **discover:** every enabled source runs in parallel (8 at a time, with a 150 s per-source timeout).
2. **validate:** each secondary-domain candidate is scored. Evidence includes a shared TLS certificate (+2), a redirect to the
   primary domain (+4), the same SOA (+3), own name servers (+3), the same MX (+2), the same registrant (+3), a link from the home
   page (+2), Wikidata official website (+4) and the brand in the name (+1). A score of 5 or more is high confidence, 3–4 is medium,
   1–2 is low ("leads to review", which are not exported as secondary domains).
3. **resolve:** every host is resolved, and wildcard DNS is detected.
4. **ip:** ip-api.com gives country, ISP and ASN, and marks cloud, CDN and hosting providers.
5. **ip2:** non-provider IPs get RDAP (registered block and registrant), RIPEstat (BGP prefix and origin ASN; an ASN whose holder
   matches the company is expanded to all its prefixes), reverse DNS, Shodan InternetDB and reverse IP.
6. **correlate:** blocks are classified as **Company-registered**, **Related / assigned** (non-cloud: sub-assigned to another
   organization, in the SPF record, PTR points to the company, or a small own ASN), **ISP pool** or **Cloud / CDN / hosting**.
   Only the first two are exported as the company's IP blocks; the rest are listed as context. Countries come from IP geolocation
   (split into company/non-cloud vs. cloud), ccTLDs, RDAP and Wikidata. The segment comes from Wikidata's industry or, failing
   that, a keyword classifier on the home page (English/Portuguese/Spanish).

## Collection and analysis health
Each search gets a score out of 100 from what its report delivers (`health.py`):

| Report item | Points | How the points are earned |
|---|---|---|
| Secondary domains | 15 | 1–2 confirmed: 8 · 3–5: 12 · 6 or more: 15 |
| Subdomains | 15 | 1–4: 5 · 5–19: 10 · 20 or more: 15 |
| External IP blocks | 15 | 1 company/related block: 12 · 2 or more: 15 · only third-party networks: 6 |
| Social networks | 15 | Instagram, LinkedIn and X: 4 each · any other network: 3 |
| Countries | 10 | 1: 7 · 2 or more: 10 |
| Brands | 10 | 1–2: 6 · 3 or more: 10 |
| Business segment | 10 | high confidence: 10 · medium: 7 · low: 4 |
| Main web page | 5 | the home page was reached |
| Organization name | 5 | a name was identified |

Colours: **green ≥ 70** (a lot was found and compiled), **amber 40–69** (part of the picture is missing),
**red < 40** (almost nothing was collected). A search that finds every item scores 90–100.

## Sources (built in)
| Source | What it gives | Key |
|---|---|---|
| crt.sh, Cert Spotter | Host names from Certificate Transparency; other domains on the same certificate | no |
| HackerTarget host search | Passive DNS host names (50/day) | no |
| AlienVault OTX | Passive DNS | optional |
| urlscan.io | Hosts seen in public scans | optional |
| Anubis-DB, RapidDNS | Subdomain databases | no |
| Wayback Machine CDX, Common Crawl | Hosts in archived URLs | no |
| Google, Bing, DuckDuckGo (site: dork, Sublist3r style) | Hosts in result links, up to N pages | no |
| Google results (pasted) | You run the Google searches in your browser and paste the results; subdomains, social accounts, leads, segment text | no |
| Google Knowledge Graph | "Who is the company?": name, description, Wikipedia abstract (segment) | yes (free) |
| DNS records (dig) | NS/MX/SOA/TXT/SPF/DMARC/CAA; SPF ip4/ip6 → IP blocks | no |
| Zone transfer (AXFR) | Everything, if a server is misconfigured | no |
| DNS brute force | ~240 or ~420 common names, with wildcard detection | no |
| TLD sweep | brand.<tld> leads | no |
| Company website | Main page, title, description, social links, JSON-LD, brands, links to company domains (falls back to a Wayback snapshot when the site blocks bots) | no |
| RDAP domain | Registrar, registrant, country | no |
| Wikidata | Name, industry, country, HQ, social IDs, other official websites, brands, subsidiaries | no |
| ip-api.com | Geolocation, ISP, ASN, provider detection | no |
| RDAP IP, RIPEstat, reverse DNS | Block ownership, BGP prefix, ASN expansion | no |
| Shodan InternetDB | Host names on company IPs | no |
| HackerTarget reverse IP | Other domains on company IPs (3 per search) | no |
| Shodan API | Free facet counts (`/shodan/host/count`, no query credits): certificate host names, other domains on the company's hosts, the company's own Shodan organisation → countries and ASNs (company ASNs expanded through RIPEstat). `/dns/domain` only on a membership plan | yes |

MXToolbox, DNSChecker and nslookup.io are web front-ends to the same DNS queries; Veneto runs them locally with `dig`. bgp.he.net
is replaced by RIPEstat, which has a real API. bgp.he.net, viewdns.info, ThreatMiner and BGPView were tested and aren't used (see
RELEASE_NOTES).

## Adding sources
- **No code:** Sources → *Add a source*. Give a URL template with `{domain}` or `{label}`, what it returns, and an optional regex
  and headers. It's stored in `data/custom_sources.json`.
- **Python plugin:** drop a `.py` file into `data/plugins/` or paste it on the Sources page. It's compiled and loaded before
  it's saved. See `plugins-examples/example_hackertarget_dns.py` and the template in the GUI. A plugin with the same id replaces a
  built-in source. Plugins run with the app's permissions, so install only code you trust.

## Private data and Git
Nothing private is tracked: `.env` (API key, LAN address, timezone) and `data/` (database, API keys typed in Settings,
login hash, initial password, logs, plugins, custom sources) are in `.gitignore`. Exports (`veneto_*.txt/pdf`) and any
`*.db`/`*.log` are ignored too.

## Layout
- `server.py`: HTTP server, sign-in, JSON API, the search worker, exports
- `engine.py`: phases, the source context (`ctx`), domain validation, block classification, correlation
- `registry.py`: the `@source` decorator; loads built-ins, plugins and custom sources at the start of every search
- `sources/`: built-in sources (`ct.py`, `passive.py`, `search.py`, `dnsrec.py`, `web.py`, `registry_src.py`, `ipintel.py`)
- `net.py`: HTTP, DNS (`dig`/DoH), domain and IP helpers, the cloud/CDN provider list
- `store.py`: SQLite schema, settings and the ranking
- `report.py`: the report model, TXT and PDF; `health.py`: the collection and analysis health score; `pdf.py`: the stdlib PDF writer
- `segment.py`, `countries.py`: the segment classifier and ISO country / ccTLD tables
- `static/`: the single-page UI and the Look & Feel kit (6 looks, light/dark)
- `data/`: `veneto.db`, `settings.json`, `custom_sources.json`, `plugins/`, `veneto.log`, `auth.env`, `shodan-plan.json`

## Known limitations
- **Search engines block scripts.** Google answers with a JavaScript wall, DuckDuckGo with HTTP 202 and Bing often returns only
  a few results. Veneto never solves or bypasses CAPTCHAs; the source is marked *blocked*. For Google results use **Add Google
  results** on the Search page: you search in your own browser and paste the result pages. (The Google Custom Search JSON API
  is closed to new customers and shuts down on 1 January 2027, so Veneto no longer has that source.)
- **The free Shodan key (plan "oss") has 0 query credits.** `/shodan/host/search`, `/dns/*` and the `ip`/`net` facets need a
  membership. Veneto uses only `/shodan/host/count` with facets, which is free on every plan: 1–2 calls per search (setting
  *Shodan calls per search*, default 3; the third is `/dns/domain`, skipped for 24 h after the plan refuses it).
- **No reverse WHOIS.** Free reverse-WHOIS services require keys or block bots, and most registrants are redacted (GDPR). Secondary
  domains come from certificates, links, DNS, Wikidata, TLD sweep, reverse IP, and validation.
- The registrable-domain logic uses a built-in list of common two-level suffixes (`com.br`, `co.uk`…), not the full Public Suffix List.
- Free APIs rate-limit: HackerTarget 50/day per IP (shared by host search and reverse IP), OTX without a key, crt.sh is often slow
  (timeouts are reported, not hidden), and Cert Spotter allows about 100/hour.
- IP block categories are heuristics. "Related / assigned" blocks are listed with their registrant so an analyst can confirm them.
- The segment classifier is keyword-based when Wikidata has no industry, and shows its confidence.
- One search at a time. A container restart marks a running search as *interrupted*.
- Plain HTTP. Keep it on localhost or a trusted LAN; don't port-forward 8450 to the internet.
