# Release Notes — Veneto

## v1.6.0 — 2026-12-04 (current)
- **Google results, pasted (new source "Google results (pasted)").** Google blocks scripts, and Veneto never bypasses bot
  detection, so the Search page now has an optional **Add Google results** box. It shows ready-made Google search links for
  the typed domain (`site:domain -site:www.domain`, `site:*.domain`, "Who is <company> company?", social accounts,
  other domains with the company name). You open them in your own browser, copy the whole results page and paste it;
  any number of pages, up to 300,000 characters. Veneto never contacts google.com for this source. From the text:
  host names under the domain become subdomains, the company's own Instagram/LinkedIn/X/Facebook/YouTube/TikTok pages
  become social accounts (only handles containing the company name), other domains containing the company name become
  secondary-domain leads that go through the normal validation, and the result snippets feed the business-segment
  classifier. A live counter shows how many host names the pasted text contains.
- **Google Knowledge Graph (new source, free key).** Google's official Knowledge Graph Search API answers "who is this
  company?" with one request per search: organisation name, short description and a Wikipedia abstract, which also feed
  the business segment. Only an entity whose official website is the primary domain, or whose name equals the domain label,
  is used. The key goes in Settings → *Google Knowledge Graph API key*.
- **Google Programmable Search API source removed.** Google closed the Custom Search JSON API to new customers and shuts it
  down on 1 January 2027; it had been skipped in all 14 searches (no key). Its settings are gone. The scraping source
  *Google search (site: dork)* stays, and is still blocked by Google's challenge page; switch it off on the Sources page if
  you prefer.
- **Ranking fix:** a source that was skipped in every search (no API key, switched off, nothing pasted) no longer gets a
  score of 0 and the last rank. It shows "–" for rank, score and success, and is listed after the ranked sources.
- **Host-name extraction fix (all sources):** a name such as `7me.iatec.com.br` was also read as the false subdomain
  `7me.iatec.com` when searching iatec.com. A host name is now only taken when it really ends at the primary domain.

## v1.5.0 — 2026-12-04
- **"i" buttons on the Sources page.** Every column of the *Sources and ranking* table (#, On, Source, Category, Score,
  Found, Unique, Searches, Success, Avg time, Last status) has an **i** button with a short explanation of that source
  characteristic: how the rank and score are calculated (unique findings count triple), what each category and phase
  (discover / ip / ip2) means, how the success rate treats blocked, error, timeout and skipped runs, the 150 s time limit,
  and what each status means.
- The popups share one component with the Coverage button: one popup at a time, closed with Esc, a click outside, scrolling,
  or the button again.

## v1.4.0 — 2026-12-04
- **"Health" column renamed "Coverage"** in the *Saved organizations* table: it measures the amount of information
  collected, not the state of the system. The score and its colours are unchanged; the organization page and the exports keep
  the full name, *collection and analysis health*.
- **"i" button** next to the Coverage header. It opens a short explanation: the amount of information collected (a 0–100
  score of how complete the latest search's report is), the items that earn points, what green / amber / red mean, and why a
  score can be low. It closes with Esc, a click outside, or the button again.

## v1.3.0 — 2026-12-04
- **Delete button on every saved organization.** The *Saved organizations* table now has **Delete** next to
  *Search again*. After a confirmation that names the domain and the number of saved searches, it permanently removes the
  organization and every search of it from the SQLite database (findings, source statistics, search logs) and from the list.
  It's disabled, and refused by the server, while a search for that organization is running.
- Searching a deleted domain again creates a new organization, so the search is reported as its **first search** with no
  NEW badges.
- Deleted searches no longer count in the all-time source ranking, because their source statistics are removed too.

## v1.2.0 — 2026-12-03
- **Shodan now contributes to every search with the free key.** Until now the Shodan source only called `/dns/domain`,
  which the free "oss" plan refuses, so it was blocked or skipped in all 11 searches made so far and found nothing. The key
  itself is valid (`/api-info`: plan "oss", 0 query credits). The source was rewritten around `/shodan/host/count` with
  facets, which costs no credits on any plan:
  1. `hostname:<domain>`: certificate common names (new subdomains and brand domains), other domains that appear on the
     same hosts (leads for secondary domains; a name without the brand must be on at least a tenth of the hosts, and CDN/ISP
     names are dropped), and the organisations and ASNs that run them (shown under supporting evidence).
  2. If one of those organisations is the company itself (it contains the domain label, or two distinctive words of the
     company's names), `org:"<company>"`: the countries of the company's own networks, more names, and the company's ASNs.
     An ASN whose holder is the company is expanded to its announced prefixes through RIPEstat; cloud ASNs that merely
     carry the company's hosts (Google Cloud, Oracle ...) are not.
  3. `/dns/domain` only when the plan allows it (the refusal is still cached for 24 h).
  At most 2 Shodan calls per search on the free plan (3 on a paid plan), 1 request per second.
- **Results:** natura.com.br search #12: Shodan returned 42 findings, 24 that no other source had. Shodan contributed to
  13 of the 27 confirmed secondary domains, to Natura's own block 45.7.60.0/22 (AS266561) and to Brazil; the search found
  38 new subdomains and 5 new secondary domains. A Shodan-only test of fortinet.com found Fortinet's AS40934 (357 prefixes),
  hosts in 38 countries, 82 subdomains and 12 brand domains (fortinet.net, fortinet.com.au, myfortinet.com, fortisase.com ...).
- Shodan InternetDB (no key) is unchanged: it still looks only at IPs outside cloud/CDN networks, so it reports "no
  non-provider IPs" for a company hosted entirely on providers. That is expected, not a failure.

## v1.1.0 — 2026-12-01
- **Collection and analysis health:** every search now gets a 0–100 score that says how complete its report is. It shows on
  the first page next to the primary domain (the organization page, and the first page of the PDF and TXT exports), in the
  *Saved organizations* table, and with a per-item breakdown so you can see what is missing.
  Searches made before v1.1.0 are scored the first time the list or their page is opened (no background job).
  The score counts what the report delivers, not how many sources failed; the number of sources that answered is shown beside it.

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

## v1.0.0 — 2026-12-01
- **Prepared for a public GitHub repository:** the published address, port and timezone moved from `docker-compose.yml`
  into `.env` (`VENETO_BIND`, `VENETO_PORT`, `TZ`; see `.env-example`). `.gitignore` keeps `.env`, `data/`, databases,
  logs and exports out of Git.

First release. Veneto takes only a company's primary domain and returns secondary domains, subdomains, external IP blocks,
countries, brands, social accounts (Instagram, LinkedIn, X, plus Facebook, YouTube and TikTok), the main web page and the business
segment. It exports them as TXT and PDF seeds for FortiRecon.
- **27 built-in sources** in 5 phases: discover → validate secondary domains → resolve → IP geo/ISP → IP ownership → correlate.
- **Secondary-domain scoring** with evidence. A shared TLS certificate, redirect, SOA, MX, name servers, registrant, home-page
  links, Wikidata and the brand in the name each add points; the result is high, medium or low confidence. Low ones are kept as
  "leads to review", not exported as secondary domains.
- **IP blocks** are classified as company-registered / related (non-cloud) / ISP pool / cloud-CDN-hosting, using RDAP,
  RIPEstat BGP, reverse DNS and SPF. Only the first two are exported as the company's blocks. An ASN whose holder matches the
  company is expanded to every prefix it announces.
- **Saved organizations** with a history of searches. A re-search marks what's **NEW** since the previous one, and an
  **All searches (merged)** view keeps what earlier searches found.
- **Source ranking** (all-time and per search): results found, unique results, success rate and average time. Each source has
  an on/off switch and a Test button.
- **New sources without a restart:** a no-code URL-template source, or a Python plugin (paste it in the GUI or drop it in `data/plugins/`).
- **Settings** (API keys, search pages, brute force, TLD sweep, timeouts, caps) and **About** (technologies, how it works,
  release notes, application log).
- **No automatic processes:** no scheduler. The server is idle until Search is pressed.
- Look & Feel kit (six looks, light/dark), PBKDF2 sign-in, strict CSP, Docker Compose (published address set in `.env`).

### Source ranking after the test searches
Seven complete searches ran (iatec.com ×3, fortinet.com ×2, natura.com.br ×3, plus one interrupted by a rebuild). The score is
(found + 2 × unique) per search the source ran.

| # | Source | Found | Unique | Success | Avg time | Notes |
|---|---|---|---|---|---|---|
| 1 | crt.sh | 3102 | 2660 | 86% | 27 s | By far the richest. Slow, and one attempt failed. |
| 2 | Cert Spotter | 1055 | 630 | 71% | 2 s | Fast. The free tier (≈100 req/h) ran out on the 2nd fortinet search. |
| 3 | Company website | 190 | 130 | 100% | 9 s | Social, brands, links. iatec.com and natura.com.br block bots (Akamai), so the Wayback snapshot was used. |
| 4 | RapidDNS | 221 | 46 | 100% | 1 s | |
| 5 | DNS records (dig) | 114 | 93 | 100% | 1 s | SPF ranges and NS/MX hosts. |
| 6 | DNS brute force | 131 | 64 | 100% | 3 s | |
| 7 | TLD sweep | 79 | 58 | 100% | 3 s | Mostly leads; validation confirms the real ones. |
| 8 | HackerTarget host search | 64 | 21 | 29% | 1 s | 50 queries/day, used up during testing. |
| 9 | RDAP (IP blocks) | 64 | 12 | 100% | 7 s | |
| 10 | Wikidata | 45 | 18 | 100% | 1 s | Industry (segment), social IDs, other official websites. |
| 11 | RIPEstat | 58 | 6 | 100% | 33 s → ~10 s | Parallelized during testing. |
| 12 | Wayback CDX | 23 | 8 | 71% | 23 s | |
| 13–18 | ip-api, urlscan, reverse DNS, InternetDB, RDAP domain, Bing | 3–35 each | 0–6 | 100% | | ip-api feeds the classification rather than adding findings. |
| – | HackerTarget reverse IP | 3 | 0 | 14% | | Shares the 50/day quota. |
| – | Anubis, Common Crawl, Google, DuckDuckGo, OTX | 0 | 0 | 0% | | Blocked or down: Cloudflare 403, CC index 504/disconnects, Google JS wall, DDG 202, OTX 429 without a key. |
| – | AXFR | 0 | 0 | 100% | | Refused everywhere (expected). |
| – | Google Programmable Search, Shodan API | 0 | 0 | skipped | | No CSE key. Shodan plan "oss" has no /dns/domain. |

### Results of the test searches
- **fortinet.com** (164–199 s): 24 secondary domains, all high/medium and all plausibly Fortinet's (fortinet.net, .de, .co.uk,
  fortiguard.com, forticloud.com, myfortinet.com, fortinetfederal.com …). 1,902 subdomains (1,411 on the re-search without
  Cert Spotter). Segment "Computer security" from Wikidata. Instagram, LinkedIn, X, Facebook, YouTube. 16 countries.
- **natura.com.br** (117–139 s after the fixes): 25 secondary domains across Latin America (natura.com, natura.cl,
  natura-avon.com.mx, naturacosmeticos.com.ar …). The company-registered blocks 45.7.60.0/22 and 189.2.144.128/26 belong to
  NATURA COSMETICOS S/A. Segment "Cosmetics industry". Instagram, LinkedIn, X, Facebook, YouTube, TikTok.
- **iatec.com** (35–73 s): 28–30 subdomains and five social accounts. No confirmed secondary domain: the TLD-sweep and
  reverse-IP leads (educadventista.org, adventistas.org.br …) stay low confidence. Related blocks: 177.72.126.0/24 (Rede Novo
  Tempo, the company's PTRs) and 201.72.57.208/28 (assigned to Superbom by Claro). Segment "IT / Software" (low confidence, keywords).

### Testing
- Every source candidate in the brief was probed by hand against iatec.com first (curl, Python urllib, dig).
  - **Not used:** bgp.he.net (JavaScript challenge), viewdns.info reverse WHOIS (bot wall), ThreatMiner (HTTP 522), BGPView (shut
    down), Clearbit autocomplete (no match for the company) and subdomainfinder.c99.nl (no usable output).
  - **Replaced:** MXToolbox, DNSChecker and nslookup.io run the same queries locally with `dig`.
- Ran the engine from the command line, then ran searches through the API in the Docker container.
  - Exports: the TXT was read, and the PDF was rendered with pdftoppm and checked page by page.
- In the GUI (browser pane, local copy of the database on 127.0.0.1): search page, organization report, the merged view on a
  1,900-row report, Sources, Settings and About. At 375 px wide there's no horizontal scroll.
- Plugin install (valid file, and a syntax error, which was rejected), adding and removing a custom source, and the source Test
  button (Cert Spotter on fortinet.com) all worked.
- Security: anonymous API calls return 401, and a POST without the `X-Requested-With: veneto` header returns 403.

### Bugs found and fixed during testing
- Search engines echo the query (`site:…`, `-site:www…`) into the page, so `www` was credited to Google and Bing. Hosts are now taken
  only from result links and `<cite>`, after the query is removed. Google is correctly reported as *blocked*.
- The Wayback fallback took the newest capture, which was the archived bot-wall 403. It now walks back a year at a time.
- Small RDAP blocks had no ASN, so a block assigned by Claro to Superbom was called an ISP pool. The ASN now comes from the IPs
  inside the block.
- Large SPF ranges (SendGrid /16s) skipped the provider check and showed as "related". One address of every SPF range now goes
  through ip-api.
- A single PTR record promoted a whole Claro /16 to "related". The PTR and small-ASN rules now apply only to small blocks.
  Registrants named like ISPs (provedor, telecom …) are classed as ISP. SPF /32s inside a company block merge into it.
- The second validation pass re-checked all 80 candidates instead of only new ones, and RIPEstat ran sequentially (140 s). Each
  candidate is now validated once and RIPEstat runs 6 lookups in parallel: natura.com.br went from 368 s to 117 s.
- Brand junk from copyright lines (`s">`, "Todos os direitos reservados …") is filtered. LinkedIn URLs with escaped
  backslashes are cleaned.
- The ranking SQL had an ambiguous `status` column, and the empty "busy" pill showed while idle.

### Limits — worth knowing
- **Google, Bing and DuckDuckGo block automated searches.** Google never returned results; Bing returned only a few. CAPTCHAs are
  never solved or bypassed. For the "site: … read 5 pages" technique, add a free Google Programmable Search key in Settings.
  It's implemented and wired up, but **I couldn't test it without a key.**
- **The Shodan key is the free "oss" plan.** `/dns/domain` answers "Requires membership". Veneto used **2 calls** in total (one
  `api-info`, which is free, and one refused `dns/domain`). It then cached the refusal, so later searches spend **0 calls** for
  24 h. Shodan InternetDB (free, no key) is used instead.
- The HackerTarget daily quota (50/IP) was exhausted by testing on 2026-12-01, so host search and reverse IP show *blocked* until tomorrow.
- Results vary between searches when free tiers rate-limit (Cert Spotter, OTX). The merged view exists for that reason.
- IP-block categories and the keyword segment are heuristics. Review "Related" blocks before using them as seeds.
- The registrable-domain logic uses a curated suffix list, not the full Public Suffix List.
- I didn't sign in to the container's published address in a browser: the GUI was checked on a local copy at 127.0.0.1. The container
  itself was tested through the API.
