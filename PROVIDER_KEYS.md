# Chiavi API e connettori — OSINTR

- **Data della verifica:** 2026-12-12
- **Fonti nel codice:** `osintr/config.py` (`CONFIG_KEYS`, 22 voci),
  `osintr/app.py` (`SECRET_KEYS`, wiring dei servizi),
  `osintr/sources/infrastructure.py`, `osintr/sources/public_web.py`,
  `osintr/sources/registries.py`, `osintr/sources/web_content.py`,
  `osintr/sources/gemini.py`, `osintr/sources/openai_chat.py`,
  `osintr/sources/ai_chain.py`, `osintr/sources/ai_common.py`,
  `osintr/sources/blockchain.py`, `osintr/sources/abusech.py`,
  `osintr/sources/securitytrails.py`, `osintr/sources/explorers.py`,
  `osintr/sources/geoint.py`, `osintr/sources/crtsh.py`,
  `osintr/satellite/copernicus.py`,
  `osintr/cli.py` (`run_check_keys`, `--setup`).
- **Nessuna chiave è riportata in questo file e nessuna è stata inserita:**
  i valori non sono mai stati letti né scritti. Le stringhe qui sotto sono
  solo i **nomi** delle variabili.
- **Stato attuale (verificato 2026-12-11):** sul VM di lavoro sono
  configurate in `~/.osintr/config.json` `GOOGLE_API_KEY`,
  `GROQ_API_KEY`, `OPENROUTER_API_KEY`, `COMPANIES_HOUSE_KEY`,
  `OPENSANCTIONS_API_KEY`, `OTX_API_KEY`, `VIRUSTOTAL_API_KEY` e
  `ABUSECH_API_KEY` (inserite il 10-11 dicembre 2026). La chiave abuse.ch
  è stata verificata valida con chiamata diretta a ThreatFox
  (HTTP 200, no_result su example.com, 11 dicembre 2026) e con il modulo
  `AbuseChSource` (lookup example.com: URLhaus solo offline, ThreatFox
  no_result). Le chiavi Groq e OpenRouter sono state verificate valide
  con chiamate dirette (Groq: `openai/gpt-oss-120b` OK; OpenRouter:
  `openrouter/free` OK); il client del tool sul VM non riesce a
  raggiungerle per la guardia anti-SSRF + proxy di egresso (stesso
  blocco di Gemini), quindi la verifica con `osintr --ai-test` va fatta
  sul dispositivo dell'utente. Restano da creare le chiavi gratuite
  Tronscan e Mapillary (vedi sotto). SecurityTrails è a pagamento
  (verificato dall'utente il 12 dicembre 2026). BscScan non ha una
  chiave separata: usa l'API unificata Etherscan V2 (`chainid=56`)
  con la stessa `ETHERSCAN_API_KEY`, ma la BNB Chain richiede un
  piano Etherscan a pagamento (chainlist ufficiale, verificata live
  il 12 dicembre 2026: chainid 56 = "Paid Plan required", chainid 1
  Ethereum = "Free-tier available").
  Il file di configurazione **non viaggia con lo zip del progetto**: su
  ogni altra macchina le chiavi vanno inserite di nuovo (con
  `osintr --setup` o a mano in `~/.osintr/config.json`). I connettori
  a chiave restano non testabili contro i servizi reali finché le chiavi
  non sono configurate sulla macchina che esegue la scansione; con mock
  funzionano (vedi `tests/test_providers_mock.py`,
  `tests/test_new_providers_v2.py`).

## Dove inserire le chiavi

Priorità di lettura (`Config.api_key`, `osintr/config.py`):

1. **Variabile d'ambiente** con il nome esatto (vince sul file);
2. **`~/.osintr/config.json`** (file JSON, permessi `0600`, scritto dal
   wizard `osintr --setup`).

Il wizard `--setup` chiede **tutte e 23 le chiavi attive** di `CONFIG_KEYS`
(24 slot totali: 23 attive + Instagram disabilitata per scelta; dal 10 dicembre 2026
anche `COMPANIES_HOUSE_KEY`, `OPENSANCTIONS_API_KEY` e
`OPENCORPORATES_API_KEY`, prima impostabili solo a mano; e
`GROQ_API_KEY` e `OPENROUTER_API_KEY` per la sintesi AI di riserva;
dall'11 dicembre 2026 anche `ABUSECH_API_KEY`,
`SECURITYTRAILS_API_KEY`, `TRONSCAN_API_KEY` e
`MAPILLARY_API_KEY`; dal 12 dicembre 2026 lo slot separato
BscScan è stato rimosso: BscScan riusa `ETHERSCAN_API_KEY` via Etherscan V2
`chainid=56`, con BNB Chain a pagamento; sempre il 12 dicembre 2026
(v0.4.0) è stato aggiunto `HUNTER_API_KEY`, chiave gratuita Hunter.io:
il modulo resta dormiente finché l'utente non crea l'account gratuito
e inserisce la chiave; sempre il 12 dicembre 2026 (v0.5.0) è stato
aggiunto `OPENCELLID_API_KEY`, chiave gratuita OpenCelliD con
registrazione su opencellid.org: modulo dormiente finché Analista non
crea l'account e inserisce la chiave). Nessuna chiave è più solo manuale: in alternativa si può
sempre impostare una variabile d'ambiente con lo stesso nome, oppure
aggiungerla a `~/.osintr/config.json` (stesso formato JSON, chiave =
nome variabile). `GEMINI_MODELS`, `GROQ_MODELS` e `OPENROUTER_MODELS`
sono solo env (opzionali).

Comportamento senza chiave: il connettore restituisce `skipped` con il
motivo (es. "ABUSEIPDB_API_KEY non configurata") e **non effettua alcuna
chiamata di rete**. Verificato con mock in `tests/test_providers_mock.py`
(`test_no_key_no_http_call`).

## Connettori con chiave (richiesta)

| # | Variabile / file | Servizio e uso nel codice | Dove si ottiene (dal codice) | Nel wizard `--setup`? |
|---|---|---|---|---|
| 1 | `ABUSEIPDB_API_KEY` | **AbuseIPDB** — reputazione IP (`InfrastructureSources.reputation`, `api.abuseipdb.com/api/v2/check`, header `Key:`) | https://www.abuseipdb.com | Sì |
| 2 | `SHODAN_API_KEY` | **Shodan Host API** — porte/servizi/CVE di un IP (`InfrastructureSources.shodan`, `api.shodan.io/shodan/host/{ip}?key=...`) | https://account.shodan.io | Sì |
| 3 | `CENSYS_API_TOKEN` | **Censys Search v2** — host/porte/servizi (`InfrastructureSources.censys`, `search.censys.io/api/v2/hosts/{ip}`, Bearer) | https://accounts.censys.io/register | Sì |
| 4 | `NETLAS_API_KEY` | **Netlas** — porte/servizi (`InfrastructureSources.netlas`, `app.netlas.io/api/host/{ip}/`, header `Authorization: Bearer`) | https://app.netlas.io/profile/ | Sì (Community: 50 richieste/giorno) |
| 5 | `INTELX_API_KEY` | **IntelligenceX** — ricerca leak/dark web (`PublicWebSources.intelligence_x`, `free.intelx.io`, header `x-key:`) | https://intelx.io/signup | Sì |
| 6 | `GOOGLE_API_KEY` | **Gemini (Google AI Studio)** — sintesi/analisi dei risultati (`GeminiSource`, `generativelanguage.googleapis.com`, header `x-goog-api-key:`) | https://aistudio.google.com | Sì |
| 7 | `GROQ_API_KEY` | **Groq** — sintesi/analisi di riserva, stesso prompt di Gemini (`GroqSource`, `api.groq.com/openai/v1/chat/completions`, header `Authorization: Bearer`) — modelli `openai/gpt-oss-120b` (default) e `openai/gpt-oss-20b`; i Llama sono dismessi dal 16 agosto 2026 | https://console.groq.com | Sì |
| 8 | `OPENROUTER_API_KEY` | **OpenRouter** — sintesi/analisi di riserva, stesso prompt di Gemini (`OpenRouterSource`, `openrouter.ai/api/v1/chat/completions`, header `Authorization: Bearer`) — modello `openrouter/free` (router sui modelli gratuiti, che ruotano) | https://openrouter.ai/keys | Sì |
| 9 | `ETHERSCAN_API_KEY` | **Etherscan V2** — token transfer di un wallet EVM (`BlockchainSources.explorer_tokentx`) e saldo BNB + trasferimenti BEP-20 BscScan (`BscScanSource`, `api.etherscan.io/v2/api?chainid=56`, param `apikey`): **una sola chiave, nessuno slot BscScan separato**. Attenzione: Ethereum (chainid 1) è nel piano gratuito, la BNB Chain (chainid 56) richiede un piano a pagamento (chainlist ufficiale verificata live il 12 dicembre 2026) | https://etherscan.io/apis | Sì |
| 10 | `TRADE_GOV_API_KEY` | **Trade.gov Consolidated Screening List** — screening sanzioni per nome (`WebContentSources.sanctions_screening`, `data.trade.gov/.../v1/search`, header `subscription-key:`) | https://developer.trade.gov (account gratuito, sottoscrivere la CSL API) | Sì |
| 11 | `INSTAGRAM_SESSION_ID` | **Instagram / Toutatis** — cookie `sessionid` del login personale dell'utente (`ScannerConfig.instagram_session_id`, `scanners/username.py`) — **non è una chiave API**: è un cookie di sessione, scade e va rinnovato dopo un login. **Disabilitata per scelta dell'utente (10 dicembre 2026): modulo spento, non chiesta dal wizard** | Login Instagram personale (vedi documentazione Toutatis) | No (scelta utente) |
| 12 | `OPENCORPORATES_API_KEY` | **OpenCorporates** — ricerca società (`RegistrySources.opencorporates`, `api.opencorporates.com/v0.4/companies/search`, param `api_token`) — **API a pagamento** | https://opencorporates.com | Sì |
| 13 | `COMPANIES_HOUSE_KEY` | **Companies House (UK)** — ricerca società GB (`RegistrySources.companies_house`, `api.company-information.service.gov.uk`, Basic auth `key:`) | https://developer.company-information.service.gov.uk | Sì |
| 14 | `OPENSANCTIONS_API_KEY` | **OpenSanctions** — match sanzioni/PEP per nome società (`RegistrySources.opensanctions`, `api.opensanctions.org/match/default`, header `ApiKey`) | https://www.opensanctions.org | Sì |
| 15 | `VIRUSTOTAL_API_KEY` | **VirusTotal** — verdetto 70+ motori su dominio/IP/URL/hash (`VirusTotalSource`, `www.virustotal.com/api/v3`, header `x-apikey`) — gratis: 500 richieste/giorno, 4/minuto | https://www.virustotal.com | Sì |
| 16 | `OTX_API_KEY` | **AlienVault OTX** — IOC, DNS passivo, pulse (`OTXSource`, `otx.alienvault.com/api/v1`, header `X-OTX-API-KEY`) — gratis: circa 10.000 richieste/giorno | https://otx.alienvault.com | Sì |
| 17 | `URLSCAN_API_KEY` | **urlscan.io** — scansioni sito (`UrlscanSources`, `urlscan.io/api/v1`, header `API-Key`) — opzionale: la ricerca funziona senza chiave; scansioni gratis: 5.000 pubbliche/giorno | https://urlscan.io/user/signup/ | Opzionale |
| 18 | `GREYNOISE_API_KEY` | **GreyNoise Community** — rumore di massa (`greynoise_check`, `api.greynoise.io/v3/community`, header `key`) — opzionale: senza chiave 10 ricerche/giorno, con account gratuito 50/settimana | https://viz.greynoise.io/signup | Opzionale |
| 19 | `ABUSECH_API_KEY` | **abuse.ch** — URLhaus + ThreatFox + MalwareBazaar (`AbuseChSource`, `urlhaus-api.abuse.ch`, `threatfox-api.abuse.ch`, `mb-api.abuse.ch`, header `Auth-Key`) — **OBBLIGATORIA dal giugno 2025: senza chiave risponde 401**. Verificata valida l'11 dicembre 2026 (ThreatFox HTTP 200) | https://auth.abuse.ch | Sì |
| 20 | `SECURITYTRAILS_API_KEY` | **SecurityTrails** — sottodomini, storia DNS, WHOIS storico (`SecurityTrailsSource`, `api.securitytrails.com/v1`, header `APIKEY`) — **a pagamento** (verificato dall'utente il 12 dicembre 2026; senza chiave il modulo resta dormiente) | https://securitytrails.com/app/account/credentials | Sì |
| 21 | `TRONSCAN_API_KEY` | **Tronscan** — saldo TRX, saldi e trasferimenti TRC-20 (`TronScanSource`, `apilist.tronscanapi.com/api`, header `TRON-PRO-API-KEY`) — gratis | https://tronscan.org/#/api | Sì |
| 22 | `MAPILLARY_API_KEY` | **Mapillary** — foto a livello strada intorno a coordinate (`MapillarySource`, `graph.mapillary.com/images`, param `access_token`) — gratis | https://www.mapillary.com/dashboard/developers | Sì |
| 23 | `HUNTER_API_KEY` | **Hunter.io** — email pubbliche di un dominio (`HunterSource`, `api.hunter.io/v2/domain-search`, header `X-API-Key`) — gratis con quota mensile piccola; verificato live il 12 dicembre 2026 fino al 401 senza chiave; senza chiave il modulo è dormiente (skipped), come SecurityTrails | https://hunter.io/api-keys | Sì |

**Copernicus Data Space (senza voce in `CONFIG_KEYS`):** il download
del prodotto completo richiede le credenziali dell'account gratuito
(variabili d'ambiente `COPERNICUS_USERNAME` e `COPERNICUS_PASSWORD`,
mai scritte in `config.json` né nei report); la ricerca prodotti nel
catalogo OData è senza chiave. Il ritaglio raster di una singola banda
richiede rasterio/GDAL (`pip install rasterio`); senza rasterio il
comando salva solo i metadati (degrado gentile).

Variabili opzionali / secondarie:

| Variabile | Uso |
|---|---|
| `GEMINI_MODELS` (solo env) | Elenco modelli Gemini separati da virgola, sovrascrive i default in `osintr/sources/gemini.py`. Esempio: `GEMINI_MODELS=gemini-3.5-flash-lite,gemini-3.5-flash`. Default dal 10 dicembre 2026: `gemini-3.5-flash-lite` (primo, quello che Google raccomanda al posto del ritirato `gemini-2.5-flash`), poi `gemini-3.5-flash`, `gemini-3.7-flash`, `gemini-3.8-flash`, `gemini-3.6-flash` |
| `GROQ_MODELS` (solo env) | Elenco modelli Groq separati da virgola, sovrascrive i default in `osintr/sources/openai_chat.py`. Default: `openai/gpt-oss-120b`, `openai/gpt-oss-20b` (i Llama sono dismessi dal 16 agosto 2026) |
| `OPENROUTER_MODELS` (solo env) | Elenco modelli OpenRouter separati da virgola, sovrascrive il default `openrouter/free` in `osintr/sources/openai_chat.py` |
| `OSINTR_REPORTER_COUNTRY` (solo env) / `REPORTER_COUNTRY` in `config.json` | Paese del reporter per il PDF (codice ISO 2 lettere); non è una chiave |
| `GITHUB_TOKEN` | Citato solo da `cli.py run_check_keys` ("chiave presente (non testata qui)"); **nessun codice lo usa** — verificarne l'uso prima di crearlo |

## Connettori / servizi SENZA chiave (funzionano senza configurazione)

Verificati nel codice (non testati contro i servizi reali in questa fase:
i test usano mock; le chiamate reali richiedono rete):

| Servizio | Uso | Endpoint / nota |
|---|---|---|
| WHOIS (binario di sistema `whois`) | `InfrastructureSources.whois` | Richiede il binario `whois` installato |
| DNS (resolver di sistema / `dnspython` se presente) | `InfrastructureSources.dns`, zone transfer | Record A/AAAA/MX/TXT/NS/CNAME/SOA |
| crt.sh (Certificate Transparency) | `certificate_transparency` (sottodomini) e `CrtShSource.organization_search` (certificati per nome organizzazione) | `https://crt.sh/` — gratuito; la ricerca per organizzazione è per sottostringa sull'identità del certificato (omonimi possibili) |
| Wayback Machine | `wayback` | `archive.org/wayback/available`, CDX API — gratuito |
| HackerTarget reverse IP + host search | `HackerTargetSource` (`reverse_ip`, `host_search`) | `api.hackertarget.com/reverseiplookup/`, `api.hackertarget.com/hostsearch/` — gratuito, limite giornaliero per IP (quota esaurita = errore in italiano); verificato live il 12 dicembre 2026 |
| ip-api.com | `ip_info` | `http://ip-api.com/json/{ip}` — gratuito, con limiti |
| Shodan InternetDB | `shodan_internetdb` | `https://internetdb.shodan.io/{ip}` — gratuito, **non** richiede `SHODAN_API_KEY`; verificato live l'11 dicembre 2026 (8.8.8.8: porte 53, 443) |
| Overpass API / OpenStreetMap | `OverpassSource.pois` | `https://overpass-api.de/api/interpreter` — gratuito, senza chiave; **dal VM di lavoro è inutilizzabile** (IP del proxy condiviso bannato / server a capacità, vedi avvertenze) — da ritestare sul dispositivo dell'utente |
| Copernicus Data Space (ricerca) | `CopernicusSource.search_products` | `https://catalogue.dataspace.copernicus.eu/odata/v1/Products` — gratuito, senza chiave; verificato live l'11 dicembre 2026 (Roma, gennaio 2026: 3 prodotti con cloud cover) |
| NVD (NIST) | `nvd_by_cpe` / `nvd_by_keyword` | `services.nvd.nist.gov/rest/json/cves/2.0` — gratuito (senza chiave: rate limit più basso) |
| VIES (validazione partita IVA UE) | `RegistrySources.vies` | `ec.europa.eu/taxation_customs/vies/rest-api/` — gratuito |
| BrasilAPI CNPJ | `RegistrySources.cnpj` | `brasilapi.com.br/api/cnpj/v1/` — gratuito |
| GLEIF (ricerca LEI) | `GleifSource.search` (+ `RegistrySources.gleif`) | `api.gleif.org/api/v1/lei-records` — gratuito, senza chiave; verificato live il 12 dicembre 2026 |
| RDAP | `RegistrySources.rdap_domain` | `https://rdap.org/domain/{dominio}` — gratuito |
| DuckDuckGo HTML | `PublicWebSources.search` | `https://html.duckduckgo.com/html/` — gratuito |
| Nominatim (OpenStreetMap) | `GeocodingSources.geocode` | `nominatim.openstreetmap.org/search` — gratuito, ritardo min. 1 s |
| XposedOrNot (breach email) | `WebContentSources.breaches` | `api.xposedornot.com/v1/check-email/` — gratuito, copertura parziale; verificato live il 12 dicembre 2026 |
| Bitcoin (mempool.space) | `BitcoinSource.address` | `mempool.space/api/address/{indirizzo}` — gratuito, senza chiave; verificato live il 12 dicembre 2026 (indirizzo genesis) |
| ICIJ Offshore Leaks | `IcijSource.search` | `offshoreleaks.icij.org/api/v1/reconcile` (POST, Reconciliation API) — gratuito, senza chiave; verificato live il 12 dicembre 2026 |
| RIPEstat | `RipeStatSource.lookup` | `stat.ripe.net/data/{network-info,abuse-contact-finder,as-overview}/data.json` — gratuito, senza chiave; verificato live il 12 dicembre 2026 |
| LeakCheck (breach email) | `LeakCheckSource.lookup` | `leakcheck.io/api/public?check={email}` — gratuito, senza chiave; verificato live il 12 dicembre 2026 |
| Hudson Rock Cavalier (infostealer) | `HudsonRockSource` (email/username/domain) | `cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-*` — gratuito, senza chiave; verificato live il 12 dicembre 2026 (alcuni domini riservati/comuni: 400, limite del servizio) |
| Arctic Shift (archivio Reddit) | `ArcticShiftSource.lookup` | `arctic-shift.photon-reddit.com/api/{posts,comments}/search` — gratuito, senza chiave; verificato live il 12 dicembre 2026 |
| Metadati PDF/EXIF locali | `osintr/media/pdf_metadata.py`, `exif_local.py` | Nessuna rete, nessuna chiave: pypdf/Pillow se presenti, altrimenti parser stdlib (degrado gentile su iSH) |
| Gravatar / GitHub signup check | `WebContentSources.gravatar`, `github_email` | Gratuiti |
| OFAC SDN (cache locale) | `SanctionsCache` | Scarica `treasury.gov/ofac/downloads/sdn.csv` — gratuito, nessun account |
| TLS probe / reverse DNS | `InfrastructureSources.tls`, `reverse_dns` | Socket locali, nessuna chiave |
| Threat intel locale | `osintr/threatintel/ioc.py` | Analisi IOC, feed come strutture dati — **nessuna rete, nessuna chiave** |
| Provider policy | `osintr/providers/api.py` | Rate limit, retry, cache, fallback, costi — **modulo puro, nessuna rete** |

## Test con mock (nessuna chiave reale, nessuna rete)

File: `tests/test_providers_mock.py` (creato 2026-12-10, 28 test) +
1 test MCC/MNC in `tests/test_radio.py` +
`tests/test_new_providers_v2.py` (creato 2026-12-11, 41 test: crt.sh,
abuse.ch, SecurityTrails, BscScan, Tronscan, Overpass, Mapillary,
Copernicus, Maigret, Sherlock, theHarvester, verdetto abuse.ch,
cablaggio scanner, nuovi sottocomandi CLI).

Copertura mock (tutti con `FakeHttp` da `osintr/testing/fakes.py` e chiavi
fittizie `"TEST-KEY-NON-REALE"`):

- **Skipped senza chiave** (9 test): AbuseIPDB, Shodan, Censys, Netlas,
  IntelX, Trade.gov, Gemini, OpenCorporates, Companies House,
  OpenSanctions; verificato anche che senza chiave non parte alcuna
  chiamata HTTP.
- **Mock con chiave fittizia**: AbuseIPDB (score 85, 401 → error), Shodan
  (porte/CVE, 404 → "not found" non errore, 401 → error), Shodan
  InternetDB senza chiave, Censys, Netlas (ok e 401), IntelX (ricerca +
  risultati), Trade.gov CSL (match OFAC), Gemini (primo modello),
  OpenCorporates, Companies House, OpenSanctions.
- **Senza chiave, con mock**: NVD per CPE (CVE + severità), ip-api.
- **Nuovi provider (11 dicembre 2026)**: abuse.ch (skipped senza
  chiave; lookup pulito; hit URLhaus online = malevolo; URL solo
  offline = storico, non malevolo; hash via MalwareBazaar; 401 in
  italiano), SecurityTrails (skipped senza chiave; sottodomini +
  storia DNS; WHOIS storico), BscScan via Etherscan V2 chainid=56 (saldo + trasferimenti token; errore piano gratuito tradotto in italiano),
  Tronscan (saldo TRX + TRC-20), crt.sh (sottodomini + ricerca
  organizzazione), Overpass (POI parsati), Mapillary (skipped senza
  chiave; immagini parsate), Copernicus (ricerca prodotti senza chiave;
  download rifiuta host non consentiti; ritaglio raster senza rasterio
  = degrado gentile), Maigret/Sherlock/theHarvester (cablaggio scanner
  con processi fittizi), verdetto abuse.ch (+40 online, −5 pulito, il
  pulito non cancella il rischio forte).
- **Config**: `CONFIG_KEYS` copre le 24 chiavi totali, di cui 23 attive (Instagram è disabilitata per scelta dell'utente e non viene chiesta); `api_key`
  preferisce env al file.
- **Wizard**: `tests/test_setup_wizard.py` (7 test + rimozione chiave): il wizard chiede
  tutte e 23 le chiavi attive (Instagram disabilitata per scelta, non viene chiesta), INVIO mantiene quelle esistenti, nessun valore
  viene mostrato in chiaro, file salvato con permessi 0600; `--check-keys`
  allineato a `GOOGLE_API_KEY`.
- **Retry Gemini**: `tests/test_gemini_retry.py` (10 test, HTTP fittizio
  a sequenze): 503/429/500 con retry e ok al secondo giro, 401 senza
  retry con messaggio chiave non valida, 404 con passaggio al modello
  successivo, errore di rete ritentato, attese di backoff verificate
  (1 s, 5 s, 2 s).

Esecuzione: `cd ~/workspace/osintr && .venv/bin/python -m unittest discover -s tests`
→ **1151 test OK** (14 saltati con il venv del progetto, 2026-12-12, v0.5.0; +31 test in `tests/test_new_providers_v4.py` per le fonti INT: OpenSky, AIS, OpenCelliD dormiente, KEV/EPSS con verdetto +15, EDGAR, Eurostat/INE, TECHINT, 74 sottocomandi, 24/23 chiavi, allowlist).

## Cosa NON è testabile contro i servizi reali (mancano le chiavi dell'utente)

Sul VM di lavoro sono configurate `COMPANIES_HOUSE_KEY`,
`OPENSANCTIONS_API_KEY`, `GOOGLE_API_KEY`, `GROQ_API_KEY`,
`OPENROUTER_API_KEY`, `OTX_API_KEY`, `VIRUSTOTAL_API_KEY` e
`ABUSECH_API_KEY`; restano non testabili contro i servizi reali:
AbuseIPDB, Shodan, Censys, Netlas, IntelligenceX, Etherscan,
Trade.gov, OpenCorporates, SecurityTrails (a pagamento), Tronscan,
Mapillary. BscScan: endpoint V2 chainid=56 verificato live senza
chiave il 12 dicembre 2026 (HTTP 200, "Free API access is not
supported for this chain": BNB Chain a pagamento, non un 404); con
la chiave gratuita di Analista l'esito atteso è lo stesso errore di
piano, tradotto in italiano dal modulo. Verificati live senza chiave: crt.sh (sottodomini
example.com, 10 nomi), BrasilAPI CNPJ (LOTTERIA ESEMPIO LTDA, ATIVA),
Shodan InternetDB (8.8.8.8), Copernicus ricerca prodotti (Roma,
gennaio 2026). Non verificabili dal VM: Overpass (IP del proxy
condiviso bannato / server a capacità), Copernicus download completo
(serve account gratuito), Maigret/Sherlock/theHarvester live (da
ritestare dopo l'installazione, vedi avvertenze).
Per testarli serve che Analista inserisca le sue chiavi (env o
`osintr --setup` / `~/.osintr/config.json`), poi si può eseguire
`osintr --check-keys` (una richiesta reale per chiave, senza stamparla).
Instagram è disabilitata per scelta dell'utente (10 dicembre 2026): il
modulo è spento e il sessionid non verrà fornito.

## Discrepanze / avvertenze trovate

1. ~~**`cli.py run_check_keys` controlla `GEMINI_API_KEY`, ma il codice usa
   `GOOGLE_API_KEY`**~~ — **CORRETTO il 10 dicembre 2026**: `run_check_keys`
   controlla ora `GOOGLE_API_KEY`, lo stesso nome usato da `GeminiSource`
   e da `config.py` (test in `tests/test_setup_wizard.py`).
2. **`GITHUB_TOKEN`** è citato solo in `--check-keys` e non è usato da
   nessun connettore: non è chiaro a cosa serva.
3. ~~**Modelli Gemini di default** in `osintr/sources/gemini.py`
   (`FALLBACK_MODELS = gemini-3.8-flash, gemini-3.6-flash,
   gemini-3.5-flash-lite`): nomi non verificabili senza chiave e senza
   accesso a Google AI Studio; se un modello non esiste, `GeminiSource`
   prova il successivo in lista. Verificare con chiave reale.~~ —
   **MITIGATO il 10 dicembre 2026**: il primo modello provato è ora
   `gemini-2.5-flash` (stabile e documentato); i nomi 3.x restano solo
   come fallback successivi. Inoltre `GeminiSource` ora ritenta i
   fallimenti transitori (429/500/502/503/504, errore di rete): primo giro
   con 1 s tra i modelli, secondo giro dopo 5 s con attesa raddoppiata
   (backoff esponenziale). Nella scansione ESEMPIO del 10 dicembre 2026
   l'analisi era fallita in 2 scansioni su 13, sempre con 503 su tutti i
   modelli e senza retry. Il 401 ferma tutto senza retry; il messaggio
   d'errore distingue chiave non valida, sovraccarico temporaneo e
   modello non disponibile. Test in `tests/test_gemini_retry.py`
   (10 test, HTTP fittizio). Resta da verificare con chiave reale che
   `gemini-2.5-flash` risponda.
4. **Shodan 403**: con chiave valida ma piano senza ricerca per IP, il
   connettore restituisce `skipped` e rimanda a InternetDB (gratuito).
5. **Instagram `INSTAGRAM_SESSION_ID`** è un cookie di sessione personale:
   scade, va rinnovato dopo un login, e non va confuso con una chiave API.
   L'utente ha deciso il 10 dicembre 2026 di non fornirlo: il modulo è
   disabilitato per sua scelta e il wizard non lo chiede.
6. **Censys — rigenerare il token (10 dicembre 2026).** Legacy Search è
   stato dismesso il 30 settembre 2026: il vecchio token non funziona più
   sull'endpoint Search v2 (errore 403) e il codice è già su v2. Passi:
   accedi a https://accounts.censys.io → Impostazioni → Personal Access
   Tokens (https://accounts.censys.io/settings/personal-access-tokens) →
   crea un nuovo Personal Access Token (viene mostrato una sola volta) →
   `osintr --setup` alla voce `CENSYS_API_TOKEN` → verifica con
   `osintr --check-keys`. Attenzione: con il piano gratuito della nuova
   piattaforma la ricerca via API richiede un piano a pagamento (Starter,
   con organizzazione); solo la consultazione di un singolo asset è
   gratuita. Se hai solo un account gratuito, Censys resterà in errore
   anche con il nuovo token: usa Shodan o Netlas per porte e servizi.
7. **Netlas — sostituisce ZoomEye (12 dicembre 2026).** I crediti
   gratuiti di ZoomEye erano esauriti: il provider è stato rimosso dal
   tool e sostituito da Netlas (piano Community gratuito, 50
   richieste/giorno, chiave su https://app.netlas.io/profile/). Oltre la
   quota giornaliera l'API risponde 429 e il report mostra "Quota Netlas
   esaurita". Senza chiave Netlas viene saltato e la scansione continua.
8. **Nuovi provider gratuiti (10 dicembre 2026).** VirusTotal: account
   gratuito su https://www.virustotal.com → nome utente → "API key".
   AlienVault OTX: account gratuito su https://otx.alienvault.com →
   Settings → "OTX Key". urlscan.io (opzionale): account gratuito su
   https://urlscan.io/user/signup/ → profilo → Settings & API → New API
   key. GreyNoise (opzionale): account gratuito su
   https://viz.greynoise.io/signup → Account → API Key. Tutte si
   inseriscono con `osintr --setup` e si verificano con
   `osintr --check-keys`; senza chiave i provider sono disabilitati e la
   scansione continua senza questi dati (urlscan e GreyNoise funzionano
   anche senza chiave, con limiti: ricerca urlscan keyless, GreyNoise
   10 ricerche/giorno in anonimo).
9. **Rimozione chiavi dal wizard (10 dicembre 2026).** In
   `osintr --setup`, per cancellare una chiave già impostata digita
   `rimuovi` quando te la chiede: viene cancellata solo se lo digiti
   esplicitamente, mai da sola. INVIO mantiene la chiave, un valore
   nuovo la sostituisce.
10. **Nuovi provider (11 dicembre 2026) — avvertenze verificate live.**
    - **abuse.ch, chiave obbligatoria**: dal giugno 2025 senza chiave
      risponde 401. La chiave gratuita è su https://auth.abuse.ch e si
      inserisce con `osintr --setup` (voce `ABUSECH_API_KEY`). Verificata
      valida l'11 dicembre 2026. Attenzione: URLhaus elenca anche URL
      solo offline e URL di test di honeypot (`example.com` compare con
      6 URL storici, tutti offline): il modulo conta come "malevolo"
      solo gli URL attualmente online, gli altri restano "storico"
      (vedi VERDICT_RULES.md).
    - **Overpass dal VM non funziona**: l'IP del proxy di egresso
      condiviso è bannato da overpass-api.de ("Your queries are
      permanently banned...") e il server risponde spesso 502 "at
      capacity". Il modulo è corretto (test con mock) ma va ritestato
      sul dispositivo dell'utente, con un altro IP. I mirror pubblici
      provati (kumi.systems, private.coffee) non rispondono
      utilmente dal VM.
    - **theHarvester: `pip install theHarvester` NON funziona**: il
      pacchetto PyPI è fermo alla 0.0.1 (2015) e non installa né il
      modulo né il comando. L'installazione corretta è da GitHub, tag
      4.10.1 (Python ≥ 3.12, aiohttp 3.13.3, compatibile con maigret):
      `pip install "git+https://github.com/laramies/theHarvester.git@4.10.1"`.
      Il master attuale richiede Python ≥ 3.14; il tag 4.6.0 richiede
      aiohttp 3.9.3 e **rompe maigret** (che vuole aiohttp ≥ 3.10) se
      installato nello stesso venv. `install.sh` installa il tag 4.10.1
      da GitHub (serve `git`); se fallisce avvisa e continua, e lo
      scanner salta theHarvester senza errori.
    - **sherlock-project 0.16.2**: il modulo importabile è
      `sherlock_project` (non più `sherlock`); il comando resta
      `sherlock`. `install.sh` e `--doctor` controllano il modulo
      giusto e il comando.
    - **Tronscan, Mapillary**: chiavi gratuite ancora da creare
      (vedi tabella sopra). Senza chiave i moduli saltano e la
      scansione continua. **SecurityTrails è a pagamento** (modulo
      dormiente senza chiave). **BscScan**: nessuna chiave separata,
      riusa `ETHERSCAN_API_KEY` via Etherscan V2 `chainid=56`, ma la
      BNB Chain richiede un piano Etherscan a pagamento.
    - **Copernicus**: la ricerca prodotti è senza chiave (verificata
      live); il download del prodotto completo richiede l'account
      gratuito (env `COPERNICUS_USERNAME` / `COPERNICUS_PASSWORD`) e
      non è stato verificato live (nessun account); il ritaglio raster
      richiede rasterio/GDAL, altrimenti solo metadati.

## Prove concrete (v0.6.0, 2026-12-12): nessuna nuova chiave

- **ESMA/CONSOB** (`threat regulators`): CSV pubblici ESMA
  CASPS/NCASP, senza chiave. Host allowlist `www.esma.europa.eu`.
- **Registro PT eInforma** (`threat portugal`): scheda gratuita per
  NIF, senza chiave. Host allowlist `www.einforma.pt`.
- **Red flag contenuto**: analisi locale della homepage già
  scaricata, nessuna richiesta aggiuntiva.
- Wizard invariato: 24 slot / 23 attive. Sottocomandi 74 → 76.

## InSAR EGMS/HyP3 (v0.14.0, 2026-12-13): credenziali solo ambiente/file

- **EGMS (Copernicus Land)**: Explorer pubblico; download dati con
  EU Login gratuito e service key CLMS (land.copernicus.eu, profilo
  -> API Tokens). File JSON in `~/.osintr/clms-service-key.json` o
  env `EGMS_SERVICE_KEY_FILE`; mai in chat/git/archivio. In
  alternativa CSV scaricato dall'Explorer + `geo insar --egms-csv`.
  Licenza Copernicus libera e gratuita, citare EGMS/CLMS.
- **ASF HyP3 (NASA)**: account Earthdata Login gratuito
  (urs.earthdata.nasa.gov), 8.000 crediti/mese HyP3 Basic, prodotti
  14 giorni, job pubblici. Credenziali solo env
  `EARTHDATA_USERNAME` / `EARTHDATA_PASSWORD` (come Copernicus),
  mai nel wizard/config/chat. Invio job solo con `--hyp3-submit`.
- Wizard invariato: 24 slot / 23 attive. Sottocomandi 90 -> 91.
