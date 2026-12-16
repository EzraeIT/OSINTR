# OSINTR / GeoSintr

[![CI](https://github.com/EzraeIT/OSINTR/actions/workflows/ci.yml/badge.svg)](https://github.com/EzraeIT/OSINTR/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)

**Strumento OSINT in Python che non si limita a raccogliere dati: da' un
giudizio motivato.** Da un dominio, un nome, un telefono o una societa'
costruisce segnali, correlazioni e un verdetto leggibile —
**PULITO / DA VERIFICARE / SOSPETTO / ALTO RISCHIO** — con punteggio e
ragioni esplicite, pesi documentati in [`VERDICT_RULES.md`](VERDICT_RULES.md).

![Demo offline di osintr](docs/assets/demo.svg)

## Perche' osintr

- **Verdetto, non solo dati**: ogni segnale ha un peso dichiarato; un
  verdetto PULITO richiede zero segnali di rischio. Le prove deboli e le
  omonimie sono segnalate come tali, non nascoste in un elenco.
- **Registri societari e regolatori**: Brasile (BrasilAPI/Receita
  Federal), Portogallo (NIF e scheda registro), Regno Unito (Companies
  House), registro ESMA dei CASP autorizzati e non conformi MiCA
  (incluse le decisioni CONSOB). Per la due diligence su societa' e
  piattaforme crypto e' il pezzo che gli altri tool non hanno.
- **Red flag del contenuto**: noindex, area clienti, promesse di
  arbitraggio/rendimento, contraddizioni con l'oggetto sociale.
- **143 sottocomandi, core solo libreria standard**: domini, email,
  telefoni, username, aziende, wallet crypto, geospaziale, satellite,
  radio, threat intel. Gira anche su iPhone/iSH.
- **Italiano nativo** in output, errori e guida ([`GUIDA.md`](GUIDA.md)); manuale completo comandi/combinazioni in [`COMANDI.md`](COMANDI.md).
- **Chiavi gratuite e opzionali**: senza chiavi il connettore viene
  saltato; con le chiavi gratuite dei provider si sblocca il resto
  ([`PROVIDER_KEYS.md`](PROVIDER_KEYS.md)).

## Installazione

```sh
pip install .                 # da sorgente, in questa cartella
pip install ".[libs]"         # + librerie opzionali di precisione (sotto)
pip install ".[all]"          # + PDF/media, librerie, strumenti email/username
docker build -t osintr . && docker run --rm osintr --demo
sh install.sh                 # installazione completa con strumenti esterni
```

Requisiti: Python 3.10+. Il core non ha dipendenze esterne; i PDF
richiedono `reportlab`. Librerie opzionali di precisione (fallback
stdlib sempre attivo, stato in `osintr --doctor`): dnspython,
tldextract (snapshot offline), phonenumbers, beautifulsoup4 (parser
stdlib), rapidfuzz (su iSH puo' non installarsi: fallback difflib),
networkx (centralita' grafo pivot).

IA opt-in, consultiva (le regole decidono punteggio e verdetto, l'AI
spiega e propone): `--ai-explain` spiegazione investigativa con
evidenze citate, `--ai-entities` risoluzione entita' strutturata
(probabile/possibile/improbabile, schema validato), `--ai-pivot`
ranking suggerito e falsi positivi probabili senza cambiare la coda
a regole. Catena Gemini -> Groq -> OpenRouter; senza chiave AI le
sezioni sono saltate con messaggio in italiano.

Prove e profondita' web (0.9.0): `--evidence-bundle` salva snapshot,
header redatti, hash SHA-256 e manifest verificabile
(`--verify-evidence`); cache locale SQLite per GET idempotenti (mai
segreti, `--no-cache`/`--refresh`); `--workers` per fonti/pivot in
parallelo con resume da checkpoint; URL storici passivi
(Wayback/Common Crawl/OTX/urlscan) e crawl statico JS con segreti
riportati solo redatti, mai in chiaro.

Superficie ed esposizioni (0.10.0): sottodomini passivi multi-fonte
con provenienza (crt.sh, HackerTarget, SecurityTrails/urlscan/OTX con
chiave, URL storici, SAN), permutazioni parole comuni verificate solo
via DNS con filtro wildcard, raggruppamento per IP/ASN; check
esposizioni mirati (`.env`/`.git`/backup pubblici provati solo con
hash e riga mascherata, contenuto segreto mai scaricato, takeover
sottodomini, bucket cloud existence-only, fingerprint stack/WAF e ID
analytics per correlare siti specchio). Solo ricognizione leggera su
target pubblico, metodo dichiarato in output.

Casi, timeline, watch e forensics (0.11.0): archivio casi locale
SQLite (`~/.osintr/cases.db`, `osintr case list|create|show|export`),
registrazione automatica di scansioni/pivot con `--case-ref`;
timeline unificata in ogni report (solo date da evidenze, con fonte e
confidenza) e `timeline from-report`; watch manuale
`--watch-check` (diff con severità rispetto allo snapshot precedente,
nessun daemon); forensics locali `osintr media email --file x.eml`
(header, SPF/DKIM/DMARC, spoofing, allegati mai aperti) e
`osintr media document --file doc.pdf|.docx` (metadati, macro/JS mai
eseguiti, link esterni, date incoerenti).

Grafo HTML ed export (0.12.0): report HTML interattivo locale in
file unico offline (`--html`, `--html-network`, grafo SVG cliccabile
con filtri/ricerca, finding, timeline, AI separata, hash prove;
esempio `docs/assets/demo-graph.html`) ed export interoperabili da
scansione/pivot/caso/file salvati: `osintr export html|stix|misp|csv|json|jsonl|graphml`
(STIX 2.1 con UUID deterministici e marking TLP, MISP con attributi
tipizzati, CSV entità/finding/correlazioni, JSONL timeline), anche
`--export-format` in scansione e `case export --format html|stix|...`.
Segreti sempre redatti, co-presenza nel grafo mai esportata come
attribuzione.

Tool esterni, preset e crypto euristico (0.13.0, chiusura roadmap):
orchestrazione opt-in di tool già installati su PC/VM (subfinder,
httpx ProjectDiscovery, dnsx, amass, bbot, wafw00f, whatweb,
theHarvester, sherlock, maigret, exiftool, trufflehog, gitleaks,
gowitness; attivi nuclei/nmap/ffuf/gobuster/wpscan/katana solo con
`--authorized-active` su target propri/autorizzati), rilevati in
`--doctor`, assenti su iPhone = saltati con nota, finding importati
con fonte e comando redatto. Preset indagine trasparenti
`--preset crypto-company|scam-domain|person|company|wallet|email`
(flag espliciti vincono). Crypto euristico in ogni scansione wallet:
controparti, peel chain/pass-through/importi tondi, cluster co-spend,
esposizione sanzioni/mixer solo da liste documentate o label locali
`~/.osintr/crypto_labels.json`; mai attribuzione di identità.

## Quickstart in 3 comandi

```sh
osintr --demo                 # caso campione offline, nessuna chiave
osintr --setup                # wizard chiavi gratuite (una volta sola)
osintr esempio.com --pdf      # prima scansione con rapporto PDF
```

Esempio di verdetto (dati fittizi, dalla demo):

```text
VERDETTO: SOSPETTO (punteggio 33)
Motivo: servizi crypto ai clienti senza autorizzazione CASP, sito
nascosto ai motori di ricerca e oggetto sociale in contraddizione
con l'area clienti. Non e' una prova di truffa: e' un giudizio
motivato sui segnali, da verificare con le fonti.
```

Target multipli e correlazione in un solo comando:

```sh
osintr --targets esempio.com "Nome Cognome" +391234567890 --correlate --pdf-network rete.pdf --case-ref CASO-001
```

## Cosa analizza

| Target | Esempi di controlli |
|---|---|
| Dominio/sito | WHOIS, DNS, certificati, typosquat, header, contenuto e red flag, reputazione |
| Societa' | registri BR/PT/UK, soci e amministratori, partita IVA/VIES, regolatori ESMA/CONSOB |
| Email/telefono | validazione, breach, footprint pubblico, correlazione a societa' |
| Username/persona | presenza su piattaforme, omonimie dichiarate, mai verdetto PULITO automatico |
| Wallet crypto | BTC/ETH/BNB/Tron, OFAC, transazioni |
| Geo/radio/satellite | OSM/Overpass, Mapillary, OpenSky, AIS, OpenCelliD, Copernicus Sentinel |

## Limiti onesti

Leggi [`LIMITS.md`](LIMITS.md) prima di usarlo. Analisi di dati
pubblici, dataset e infrastrutture: niente sorveglianza, niente
tracciamento live, niente localizzazione esatta di telefoni privati,
niente profilazione di privati. Alcune fonti sono a pagamento o
limitate nei piani gratuiti e restano dormienti senza chiave; il
tool lo dichiara invece di fingere copertura. Un verdetto SOSPETTO
non e' una prova di illecito.

## Documentazione

- [`GUIDA.md`](GUIDA.md) — guida d'uso completa in italiano
- [`VERDICT_RULES.md`](VERDICT_RULES.md) — pesi e regole del verdetto
- [`PROVIDER_KEYS.md`](PROVIDER_KEYS.md) — chiavi gratuite e limiti
- [`LIMITS.md`](LIMITS.md) — limiti d'uso e legali
- [`CHANGELOG.md`](CHANGELOG.md) — storia delle versioni

## Licenza

MIT — vedi [`LICENSE`](LICENSE), [`NOTICE`](NOTICE) e inventario di rilascio/licenze/dipendenze in [`RELEASE_INVENTORY.md`](RELEASE_INVENTORY.md). Copyright (c) 2026 Giorgio Carollo
(EzraeIT). Uso lecito e responsabile a carico di chi lo usa.

---

## Comandi principali

```sh
osintr esempio.com --pdf
osintr esempio.com --no-analyze              # salta la sintesi AI
osintr esempio.com --output ./report_caso     # cartella di output
osintr --pivot esempio.com                  # pivot automatico a cascata con verdetto di rete
osintr esempio.com --follow-leads            # segue le diramazioni (solo domini)
osintr esempio.com --diff                    # mostra solo cosa è cambiato
osintr --correlate                           # correla i report già salvati
osintr --report ./osint_reports/esempio.com_20260101_120000.json
osintr --targets qzxbank.com.br "Nome Cognome" +558540000001 22.333.444/0001-81 --pdf-network rete.pdf --pdf-ofac --analyst "Analista" --case-ref CASO-001
osintr_ext addr 0x1111111111111111111111111111111111111111 --ofac
.venv/bin/python -m unittest discover -s tests -v   # suite completa offline (test live solo con OSINTR_LIVE_TESTS=1)
python3 -m unittest discover -s tests -v   # senza venv: alcuni test PDF/opzionali possono essere saltati
```

### Pivot automatico

`osintr --pivot <target>` parte da un target e scansiona a cascata le
entita' collegate trovate dagli scanner: societa' dichiarata sul sito
(CNPJ/NIF/Partita IVA), email e telefoni di contatto e registrati,
wallet, handle social ufficiali, sottodomini, soci/gerenti da registro.
Coda a priorita' (identificatori forti prima, persone per ultime e
sempre con avvertenza omonimia), anti-ciclo, tetti per tipo,
infrastruttura condivisa (Cloudflare, Google, registrar) mai pivotata.
Default prudenti: `--depth 2 --max-targets 25 --budget-seconds 1500`; timeout seed 600s, target successivi 240s (`--target-timeout`, 0 disattiva). Progresso per fonte; al timeout report parziale con verdetto provvisorio se esistono sezioni completate.
Output: albero dei pivot (chi ha generato chi e perche'), JSON completo
con provenienza/confidenza/motivi di scarto, correlazioni e verdetto di
rete motivato; con `--pdf-network` anche il rapporto PDF di rete.
Funziona anche da piu' seed: `osintr --targets a.com 12.345.678/0001-90 --pivot`.

Tutti i comandi con esempi reali e copiabili sono in `GUIDA.md` § 3.
L'aiuto completo è in `osintr --help` (l'epilog elenca esempi d'uso).

## Nuovi sottocomandi CLI (fase 3, 10 dicembre 2026)

I nuovi moduli sono esposti anche da riga di comando in `osintr/cli_new.py`
(13 gruppi, 85 sottocomandi, output JSON): geospaziale, satellite, radio,
movimenti, timeline, dataset, threat intel, social pubblico, media, grafi e
workflow. Sintassi verificata il 10 dicembre 2026 con esecuzione reale di
tutti i sottocomandi (dati sintetici, offline; 74 dal 12 dicembre 2026):

```sh
python3 -m osintr geo parse "41.9028, 12.4964"
python3 -m osintr geo distance --from 45.4642,9.19 --to 41.9028,12.4964
python3 -m osintr geo bearing --from 45.4642,9.19 --to 41.9028,12.4964
python3 -m osintr geo geohash --coordinate 45.4642,9.19
python3 -m osintr geo bbox --points punti.json
python3 -m osintr geo geojson --file punti.geojson
python3 -m osintr geo density --points punti.json --cell-size 0.5
python3 -m osintr geo map --points punti.json --format svg --output mappa.svg
python3 -m osintr satellite stats --file raster.json
python3 -m osintr satellite ndvi --file bande.json
python3 -m osintr satellite change --file change.json
python3 -m osintr satellite quality --file raster.json
python3 -m osintr satellite report --title T --area A --images immagini.json
python3 -m osintr radio cell --mcc 222 --mnc 1 --cid 12345
python3 -m osintr radio coverage --file celle.json
python3 -m osintr radio geojson --file celle.json
python3 -m osintr radio wifi --file wifi.json
python3 -m osintr radio triangulate --tower 222,1,12345,45.4642,9.19,-85 --authorized --case-ref CASE-001 --provenance "dataset autorizzato"
python3 -m osintr movement reconstruct --file posizioni.json --authorized --case-ref CASE-001 --provenance "dataset autorizzato"
python3 -m osintr movement from-geotags --file geotags.json --output posizioni.json
python3 -m osintr movement crosscheck --file eventi_geotag.json
python3 -m osintr timeline build --file eventi.json
python3 -m osintr timeline conflicts --file eventi.json
python3 -m osintr timeline intervals --file eventi.json
python3 -m osintr dataset validate --file dati.json --schema schema.json
python3 -m osintr dataset stats --file dati.json --fields value
python3 -m osintr dataset dedup --file dati.json --keys id
python3 -m osintr dataset merge --left dati.json --right destra.json --key id
python3 -m osintr dataset anomalies --file dati.json --field value
python3 -m osintr dataset export --file dati.json --format csv
python3 -m osintr threat ioc 8.8.8.8 esempio.com
python3 -m osintr threat phishing http://paypal-secure-login.example.com/login --brand paypal
python3 -m osintr threat brand paypal-secure-login.example.com --brands paypal
python3 -m osintr threat wallet 0x742d35Cc6634C0532925a3b844Bc454e4438f44e
python3 -m osintr threat fraud-report --case-id CASE-1 --indicators indicatori.json
python3 -m osintr social analyze --file post.json
python3 -m osintr social impersonation --candidate candidato.json --brand Brand --handle brand
python3 -m osintr social scam --profile profilo.json
python3 -m osintr media image --file foto.jpg
python3 -m osintr media video --metadata video.json
python3 -m osintr media report --title Report --items voci.json
python3 -m osintr graph build --file grafo.json
python3 -m osintr graph metrics --file grafo.json
python3 -m osintr graph clusters --file grafo.json
python3 -m osintr workflow validate --file workflow.json
python3 -m osintr workflow export --file workflow.json
python3 -m osintr workflow schedule --name daily --cron "0 8 * * *" --action scan
python3 -m osintr threat abusech esempio.com
python3 -m osintr threat securitytrails esempio.com
python3 -m osintr threat crtsh esempio.com
python3 -m osintr threat crtsh --org "Nome Organizzazione"
python3 -m osintr threat harvester esempio.com
python3 -m osintr geo overpass --coordinate 41.9028,12.4964 --radius-m 500
python3 -m osintr geo mapillary --coordinate 41.9028,12.4964 --radius-m 500
python3 -m osintr satellite download --bbox 12.4,41.8,12.6,42.0 --start 2026-01-01 --end 2026-01-31 --out immagini
python3 -m osintr social maigret nomeutente
python3 -m osintr social sherlock nomeutente
python3 -m osintr threat bitcoin 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa
python3 -m osintr threat gleif "Google"
python3 -m osintr threat icij "Societa Sintetica"
python3 -m osintr threat ripestat 8.8.8.8
python3 -m osintr threat hackertarget 8.8.8.8
python3 -m osintr threat hackertarget esempio.com --hosts
python3 -m osintr threat breach nome@esempio.com
python3 -m osintr threat hudsonrock nome@esempio.com
python3 -m osintr threat hunter esempio.com
python3 -m osintr social arcticshift nomeutente
python3 -m osintr media pdf --file documento.pdf
python3 -m osintr geo flight --bbox 41.5,12.0,42.2,12.9
python3 -m osintr geo vessel --bbox 37.5,-1.0,38.5,0.5
python3 -m osintr geo stats --geo ES
python3 -m osintr geo insar --coordinate "38.2699,-0.7126"
python3 -m osintr radio opencellid --mcc 222 --mnc 1 --lac 1 --cid 1
python3 -m osintr threat cve CVE-2021-44228
python3 -m osintr threat edgar Apple
python3 -m osintr threat regulators alfacripto.com
python3 -m osintr threat portugal 512345678
```
Sintassi verificata il 10 dicembre 2026 con esecuzione reale: `geo distance`
restituisce 476.885 km Milano-Roma; `radio triangulate` rifiuta senza
`--authorized --case-ref --provenance` e con l'autorizzazione restituisce
una stima di zona con incertezza (3.679 km con 2 torri) e confidenza bassa.
I 9 sottocomandi aggiunti l'11 dicembre 2026 (`threat abusech`,
`threat securitytrails`, `threat crtsh`, `threat harvester`,
`geo overpass`, `geo mapillary`, `satellite download`,
`social maigret`, `social sherlock`) sono verificati live sul VM di
lavoro: `threat abusech example.com` → `malicious: false`;
`threat crtsh example.com` → 10 sottodomini; `threat crtsh --org "QZX
LOTTERIA LTDA"` → 0 certificati (nessun certificato con quel nome);
`threat harvester example.com` → 0 email del dominio (l'email del
banner di theHarvester non viene contata); `satellite download` su Roma
gennaio 2026 → 5 prodotti Copernicus, metadati salvati;
`geo overpass` non raggiungibile dal VM (IP del proxy condiviso bannato
da overpass-api.de / server a capacità: da ritestare sul dispositivo
dell'utente); `social sherlock octocat` → 86 riscontri in ~3 minuti;
`social maigret octocat --top-sites 10` → 3 riscontri (GitHub, YouTube,
GitHubGist); `social sherlock` e `social maigret` usano gli strumenti
installati con `install.sh` (passo 4).

I 10 sottocomandi aggiunti il 12 dicembre 2026 (v0.4.0: `threat bitcoin`,
`threat gleif`, `threat icij`, `threat ripestat`, `threat hackertarget`,
`threat breach`, `threat hudsonrock`, `threat hunter`,
`social arcticshift`, `media pdf`) integrano dieci fonti gratuite
verificate dal vivo prima dell'integrazione: mempool.space (saldo BTC;
indirizzi Bitcoin legacy/P2SH/bech32 ora riconosciuti come wallet),
GLEIF LEI (entità legali per nome), ICIJ Offshore Leaks (Reconciliation
API; solo match forte score ≥ 90 conta nel verdetto, +15 con avvertenza
omonimia), RIPEstat (ASN/prefisso/contatto abuse), HackerTarget
(reverse IP e host search, limite giornaliero), LeakCheck (breach
email, complementare a XposedOrNot: segnale +15 una sola volta),
Hudson Rock (log infostealer: email/username +20, dominio con
dipendenti infetti +10), Arctic Shift (archivio Reddit pubblico) e
metadati PDF locali (pypdf se presente, altrimenti parser stdlib:
funziona su iSH senza dipendenze). Hunter.io (email pubbliche di un
dominio) richiede la chiave gratuita `HUNTER_API_KEY` — verificato
live fino al 401 senza chiave; modulo dormiente senza chiave, come
SecurityTrails. Wizard: 23 slot chiave, 22 attive. Dettagli in
`GUIDA.md` § 3ter, pesi in `VERDICT_RULES.md`, limiti in `LIMITS.md`.

I 6 sottocomandi aggiunti il 12 dicembre 2026 (v0.5.0, secondo giro
INT da dati pubblici leciti: `geo flight`, `geo vessel`, `geo stats`,
`radio opencellid`, `threat cve`, `threat edgar`) integrano: OpenSky
(voli ADS-B pubblici per ICAO24/area/callsign, senza chiave, limiti
giornalieri anonimi), AIS navi via Open Waters (REST anonima
bbox/MMSI/nome; AISHub solo per stazioni qualificate, VesselFinder/
MarineTraffic a pagamento, aisstream.io in chiusura 31 dicembre 2026),
CISA KEV + EPSS (CVE sfruttate attivamente: cablato nello scanner
dominio sulle CVE già trovate, +15 nel verdetto una sola volta; EPSS
informativo), SEC EDGAR (società quotate USA per nome/CIK, cablato
nello scanner società, User-Agent dichiarativo), Eurostat/INE
(popolazione, disoccupazione, pernottamenti turistici; serie INE per
codice) e ampliamento TECHINT (circa 35 nuove firme tecnologie da
header/cookie/meta/HTML già raccolti, nessuna richiesta aggiuntiva).
OpenCelliD (celle telefoniche) richiede la chiave gratuita
`OPENCELLID_API_KEY` con registrazione: verificato live fino al 401
senza chiave, modulo dormiente finché Giorgio non crea l'account.
Wizard: 24 slot chiave, 23 attive. SIGINT/COMINT/ELINT vera/MASINT/
HUMINT restano non integrabili (intercettazioni, sensori, fonti umane:
servono autorità e infrastrutture statali). Dettagli in `GUIDA.md`
§ 3quater, pesi in `VERDICT_RULES.md`, limiti in `LIMITS.md`.

Triangolazione e ricostruzione movimenti rifiutano se manca anche uno solo
tra autorizzazione esplicita, riferimento al caso e provenienza dei dati.

## Integrazione forense (fase 3, 10 dicembre 2026)

`osintr/use_cases/forensic_integration.py` è il punto di ingresso per
allegare al caso forense i risultati di geospaziale, satellite, radio,
movimenti, timeline, grafi e threat intel. Ogni allegato ha tipo, titolo,
fonte obbligatoria, provenienza/riferimento al caso, limitazioni mai vuote
e incertezza; la triangolazione è sempre presentata come cerchio di
incertezza, mai come posizione esatta, e non alza la valutazione del caso.
Il report PDF del caso include una sezione dedicata agli allegati. Per
gli allegati di movimento, se i record sono forniti
(`movement_attachment(..., records=[...])`), il PDF include anche una
mappa statica: punti numerati in ordine cronologico, cerchi di
incertezza proporzionali ad `accuracy_m` e colori per affidabilità
della fonte (verde alta, blu media, arancione bassa, rosso molto
bassa), con legenda.

## Le 5 migliorie (10 dicembre 2026)

Senza dati reali di vittime: tutto implementato e verificato con dati
sintetici/di prova, offline.

1. **Conversione automatica dei geotag** (`osintr/geospatial/geotags.py`,
   `movement from-geotags`): un file JSON o CSV con città + data/ora
   (+ fonte, fuso orario, lingua, paese) diventa `posizioni.json` per
   `movement reconstruct`. Geocoding con tabella interna offline di 50
   città (coordinate del centro, raggio documentato: metropoli 25 km,
   grande 15 km, media 10 km, piccola 5 km); città non trovata = errore
   chiaro, mai coordinate inventate. Nominatim solo con
   `--geocoder nominatim` esplicito (rete). Esempio di input:
   `{"city": "Milano", "timestamp": "2026-11-20T14:30:00", "source":
   "Instagram, post del 20/11/2026, geotag Milano"}`.
2. **Affidabilità della fonte** (`osintr/geospatial/movement.py`): ogni
   record ha un peso 0..1 — GPX/forense 0.9, GPS 0.85, geotag 0.3, città
   dichiarata in bio 0.1, neutro 0.5 se non deducibile dalla fonte.
   Tratti e soste ereditano l'affidabilità minima dei record (anello
   debole); il riepilogo riporta affidabilità media/minima e avverte se
   la media è bassa. Retrocompatibilità: record senza affidabilità
   assumono il valore neutro documentato.
3. **Verifica incrociata** (`osintr/geospatial/crosscheck.py`,
   `movement crosscheck`): confronta la città del geotag con fuso
   orario, lingua e paese (dichiarato o da IP) dello stesso post. Le
   incoerenze sono finding di severità bassa/media — indizi, mai prove
   (un fuso o una lingua diversi non dimostrano che il geotag sia
   falso). Segnali assenti = controllo non eseguito, nessun finding.
4. **Mappa dei movimenti nel PDF** (`osintr/presentation/movement_map.py`):
   vedi "Integrazione forense" qui sopra.
5. **Giro di prova dei sottocomandi CLI** (58 all'epoca, 68 dal 12 dicembre 2026): eseguiti tutti con dati
   sintetici offline (73 casi + ~30 casi limite): 73 OK, 0 rotti al
   primo giro. Sistemati 2 difetti in `cli_new.py`: stdout di
   `movement from-geotags` ora è un unico JSON (prima iniziava con
   "Salvato in: ...") e `timeline build` rifiuta `--window-seconds`
   negativo. Solo `from-geotags --geocoder nominatim` non è testabile
   offline (rete, solo su richiesta).

## Target misti in un solo comando (10 dicembre 2026)

`--targets` accetta ora target di tipi misti in una sola invocazione e produce
un unico rapporto di rete PDF con `--pdf-network`. Ogni target è classificato
con la logica esistente (`classify_target`) e scansionato con lo scanner del
suo tipo; poi i report vengono correlati (identificatori condivisi: CNPJ,
wallet, telefono, IP, ecc.) e riuniti nel PDF, dove anche i target
non-dominio compaiono come nodi con identità, fonti, limiti e incertezza
(le persone solo come ricerca pubblica con evidenza debole; per i wallet è
riportato l'esito del controllo OFAC). `--analyst` e `--case-ref` finiscono
nell'intestazione del PDF. Compatibilità: `--targets` con soli domini si
comporta come prima.

```sh
python3 -m osintr --targets qzxbank.com.br ce.qzx lotteria.example sorte10.com.br "Paulo Sintetico" "Ana Sintetica Lima Silva" amministrazione@esempio.invalid +558540000001 "Marco Sintetico" 22.333.444/0001-81 33.444.555/0001-81 44.555.666/0001-81 PT50000000000000000000001 TA4Y62o6YC2Zsck9rZVGTvqW1AQ7X9zTnj 0x1111111111111111111111111111111111111111 0x2222222222222222222222222222222222222222 +5585999990002 --pdf-network rete_caso_cta.pdf --pdf-ofac --analyst "Analista" --case-ref CASO-CTA-001 --no-analyze --output ./report_caso
```

Sintassi verificata il 10 dicembre 2026: il comando viene accettato dal
parser (17 target, tipi verificati uno a uno) e la scansione combinata è
stata eseguita end-to-end con scanner finti offline (17 report salvati,
1 identificativo condiviso trovato, PDF di rete valido). La scansione reale
dei target sopra non è stata eseguita in questa verifica: richiede rete e,
per i connettori a chiave, le chiavi di Giorgio.

Triangolazione e movimenti NON fanno parte di questa scansione: richiedono
dati di celle/posizioni in possesso legittimo e restano comandi separati con
gate di autorizzazione (`radio triangulate`, `movement reconstruct`).

## Verifica dati statici e chiavi provider (fase 3, 10 dicembre 2026)

- Tabelle MCC/MNC verificate il 10 dicembre 2026 (vedere
  `MCC_MNC_VERIFICATION.md`): 36 MCC confermati (ITU-T E.212) e corretti
  2 errori per la Spagna (MCC 214): (214,1) ora "Vodafone Spagna",
  (214,5) ora "Movistar (MVNO)", aggiunti (214,4) "Yoigo" e (214,6)
  "Vodafone Spagna (MVNO)". L'elenco ufficiale GSMA non è liberamente
  scaricabile senza account e non è stato consultato direttamente.
- Chiavi provider: vedere `PROVIDER_KEYS.md` — 21 chiavi attive
  (AbuseIPDB, Shodan, Censys, Netlas, IntelligenceX, Gemini, Groq,
  OpenRouter, Etherscan, Trade.gov, Instagram sessionid, OpenCorporates,
  Companies House, OpenSanctions). Dal 10 dicembre 2026 il wizard
  `osintr --setup` chiede **tutte e 14 le chiavi** (prima Companies
  House, OpenSanctions e OpenCorporates erano impostabili solo a mano);
  INVIO mantiene la chiave già impostata e nessun valore viene mostrato
  in chiaro. Il controllo `osintr --check-keys` è stato allineato: per
  Gemini controlla ora `GOOGLE_API_KEY`, lo stesso nome usato dal codice
  (prima controllava `GEMINI_API_KEY` e segnalava la chiave come mancante
  anche quando era impostata). Sul VM di lavoro sono configurate solo
  Companies House e OpenSanctions; il file di configurazione non viaggia
  con lo zip, quindi su ogni altra macchina le chiavi vanno inserite di
  nuovo. Nessuna chiave è riportata o inserita nel progetto.

## Analisi Gemini robusta (10 dicembre 2026)

Nella scansione QZX l'analisi Gemini è fallita in 2 scansioni su 13,
sempre con 503 su tutti i modelli e senza alcun retry. Ora
`osintr/sources/gemini.py` ritenta: primo giro su tutti i modelli con
1 s di attesa tra un modello e l'altro, poi — solo per i fallimenti
transitori (429/500/502/503/504 o errore di rete) — un secondo giro dopo
5 s, con attesa raddoppiata (backoff esponenziale). Il 401 (chiave non
valida) ferma tutto subito senza retry; 400/403/404 passano al modello
successivo senza secondo giro. Il messaggio d'errore distingue i casi:
chiave non valida, sovraccarico temporaneo ("riprova tra qualche
minuto"), modello non disponibile. Il primo modello provato è ora
`gemini-3.5-flash-lite` (quello che Google stessa raccomanda al posto del
ritirato `gemini-2.5-flash`), seguito da `gemini-3.5-flash`,
`gemini-3.7-flash`, `gemini-3.8-flash` e `gemini-3.6-flash` — tutti
verificati con la lista modelli reale dell'API il 10 dicembre 2026.
La lista dei modelli si sovrascrive con la variabile d'ambiente
`GEMINI_MODELS` (nomi separati da virgola, es.
`GEMINI_MODELS=gemini-3.5-flash-lite,gemini-3.5-flash`). Test in
`tests/test_gemini_retry.py` (10 test con HTTP fittizio, nessuna rete).

## Correzioni al rapporto di rete e alla correlazione telefonica (10 dicembre 2026)

Il PDF di rete dell'indagine QZX (`rete_caso_cta.pdf`) aveva errori di
layout e di contenuto, e la correlazione perdeva un collegamento forte.
Corretto il **generatore** (`osintr/presentation/network_pdf.py` e i moduli
che usa), non il PDF: così ogni rapporto futuro nasce corretto.

- **Layout**: titolo con interlinea corretta (niente più sovrapposizione
  al sottotitolo); piè di pagina su due righe, con il numero di pagina
  separato dalla frase; identificativi lunghi (wallet, IBAN) troncati con
  ellissi nella tabella riepilogativa, mai spezzati a metà parola (il
  valore intero resta nella scheda di dettaglio); colonna delle fonti più
  larga, così i nomi lunghi (`discovered_contacts_analysis`) restano interi.
- **Stato delle fonti**: ora deriva dalla presenza effettiva dei dati
  (`_has_content` in `osintr/use_cases/scan_network.py`), non da un flag:
  WHOIS, DNS, AbuseIPDB, `brasilapi_cnpj` e le altre fonti con dati
  risultano "dati trovati"; i campi di solo errore (`https_error`,
  `http_error`) non contano come dati. Una fonte in errore che ha
  comunque restituito dati (es. `additional_scan_engines`: Shodan ok,
  Censys/Netlas in errore) risulta "dati trovati" con dettaglio
  "Dati parziali".
- **Scheda qzxbank**: il finding HIGH "nessun soggetto giuridico
  dichiarato" è spiegato (riferito al contenuto visibile del sito; la
  società nella scheda viene dal registro pubblico); l'intestazione mostra
  il nome della società invece del CNPJ nudo.
- **Etichette**: "Nome persona" ha la sua spiegazione (corrispondenza
  debole, possibile omonimia — un nome non è un elemento
  infrastrutturale); "di entrambi i target" sostituito da "dei target
  indicati"; "1 fonte" al singolare; "Società" con accento; "Wix.com
  Inc."; codici interni (es. "T19") rimossi dai dettagli; errori dei
  provider tradotti in italiano chiaro (Censys dismesso il 30 settembre
  2026, quota Netlas esaurita).
- **Schede CNPJ**: tutti i soci/amministratori con ruolo, non solo quelli
  dirigenziali (123 EXEMPLO: 11 soci; QZX LOTTERIA EXEMPLO SPE: 4).
- **Ortografia**: la discrepanza tra il nome del target ("Ana Sintetica
  Bezerra Lima") e il nome registrato ("ANA SYNTHETICA LIMA SILVA") è
  segnalata nel rapporto.
- **Correlazione telefonica** (`osintr/analysis/correlation.py`): i
  telefoni sono normalizzati (solo cifre, forma canonica con prefisso 55
  per i numeri brasiliani) e confrontati con i campi telefono dei
  registri (`ddd_telefone_1`, `telefone_1`); i numeri segnaposto (tutti
  zeri o stessa cifra) sono esclusi. Ora il telefono +558540000001 risulta
  collegato FORTE a 123 EXEMPLO PARTICIPACOES LTDA e QZX LOTTERIA EXEMPLO SPE
  LTDA. Test in `tests/test_phone_correlation.py` (11 test) e
  `tests/test_network_pdf_fixes.py` (13 test, di cui 3 di rendering PDF).
- **Rigenerazione offline** (`osintr/use_cases/scan_case.py`):
  `case_from_scan_offline` ricostruisce dai dati persistiti anche i
  finding di sito (ENT_NO_ENTITY, WEB_HEADERS_MISSING, WEB_COOKIES) e di
  costituzione societaria, e imposta l'entità dal registro: il PDF di
  rete si rigenera dagli stessi JSON senza nuova scansione. Limite noto:
  i finding visti solo dal vivo (cookie Wix non persistiti, analisi
  JS/economica) non sono ricostruibili, quindi nel PDF rigenerato
  qzxbank risulta MEDIUM invece di HIGH (il finding HIGH resta il primo
  della lista); il 4° finding mostrato diventa INF_EXPOSED_PORTS (porta
  445 nota a Shodan) al posto di WEB_COOKIES.

## Struttura

| Package | Contenuto |
| --- | --- |
| `osintr/scanners/` | Scanner per dominio, email, telefono, persona, azienda, username, wallet |
| `osintr/sources/` | Adapter di rete: geocoding (Nominatim), infrastruttura, blockchain, sanzioni, web pubblico |
| `osintr/analysis/` | Analisi pure: indirizzi, catene crypto, contenuti, correlazione, entità, web, **grafo** |
| `osintr/geospatial/` | **Nuovo.** Coordinate, GeoJSON, KML/GPX/CSV, densità spaziale, outlier, griglie, DEM, idrografia, confini, landmark, mappe; **ricostruzione movimenti** (`movement.py`, solo dati in possesso legittimo, con gate di autorizzazione e audit log) |
| `osintr/satellite/` | **Nuovo.** Analisi di immagini/raster territoriali, confronto e change detection, qualità, NDVI, report |
| `osintr/radio/` | **Nuovo.** Validazione e analisi di dataset cellulari (MCC/MNC/CID/LAC/TAC) e Wi-Fi — solo dataset pubblici, mai tracking; **triangolazione** (`triangulation.py`, stima di zona con incertezza, solo dati in possesso legittimo, con gate di autorizzazione e audit log) |
| `osintr/analysis/audit.py` | **Nuovo.** Gate di autorizzazione (`require_authorization`) e audit log (`AuditLog`) per le analisi sensibili |
| `osintr/validation/` | **Nuovo.** Rischio email, domini temporanei, parsing E.164, validazione IBAN/codice fiscale/partita IVA/UUID/hash |
| `osintr/collection/` | **Nuovo.** Metadati web, robots.txt, snapshot e monitoraggio di pagine pubbliche, diff, documenti, evidenze web |
| `osintr/infrastructure/` | **Nuovo.** Sottodomini, similarità e typosquatting, hosting, storia domini, reputazione IP, fingerprint, header HTTP |
| `osintr/social/` | **Nuovo.** Contenuti pubblici, impersonificazione di brand, indicatori di account fraudolenti, organizzazioni |
| `osintr/media/` | **Nuovo.** Hash di immagini (SHA-256, aHash), integrità, metadati video, OCR (testo fornito), report multimediali |
| `osintr/timeline/` | **Nuovo.** Timeline, normalizzazione timestamp, dedup, conflitti temporali, export JSON/CSV/Markdown |
| `osintr/dataset/` | **Nuovo.** Schema, dedup, merge, conflitti, statistiche, anomalie, attribuzione fonti, lineage |
| `osintr/threatintel/` | **Nuovo.** IOC, feed, phishing, scam, brand abuse, frode, reputazione URL, indicatori wallet |
| `osintr/providers/` | **Nuovo.** Rate limit, retry, timeout, cache, fallback, normalizzazione risposte, costi, test di integrazione |
| `osintr/automation/` | **Nuovo.** Pipeline, scheduler, workflow condizionali, retry, log, export, controlli di sicurezza |
| `osintr/reporting/` | **Nuovo.** Report Markdown/JSON/CSV/HTML, mappe, grafi, timeline, evidenze, fonti, confidenza, contraddizioni, hash di integrità |
| `osintr/domain/`, `osintr/persistence/`, `osintr/ports/` | Modello di dominio, archiviazione, interfacce (port) |
| `osintr/use_cases/`, `osintr/presentation/` | Casi d'uso (scansione, correlazione, forense) e report (PDF, Markdown, terminale) |
| `osintr/testing/` | Demo e fake per selftest offline |
| `tests/` | Suite `unittest` completa (solo stdlib nel core, nessun accesso di rete nella suite normale; esempi docs verificati automaticamente) |
| `tests/test_live.py` | **Nuovo (solidità).** Suite live separata su servizi gratuiti senza chiave (BrasilAPI, RDAP, crt.sh, Nominatim, OFAC); eseguita solo con `OSINTR_LIVE_TESTS=1` |
| `osintr/providers/errors.py` | **Nuovo (solidità).** Traduzione centralizzata degli errori provider in italiano chiaro |
| `osintr/persistence/reports.py` | **Nuovo (solidità).** `persist_site_findings`: salva tutti i finding di sito nel JSON del target |
| `scripts/regenerate_network_pdf.py` | **Nuovo (report).** Rigenera il PDF di rete dai JSON salvati, senza nuova scansione |
| `GEMINI_TEST.md` | **Nuovo (solidità).** Nota sul comando `osintr --gemini-test` e sull'esito della verifica live |
| `GUIDA.md` | **Nuovo (10 dicembre 2026).** Guida d'uso vera per l'utente finale: installazione, chiavi, comandi, lettura dei report, FAQ |
| `osintr/cli_new.py` | **Nuovo (fase 3).** CLI dei nuovi moduli: 13 gruppi, 85 sottocomandi |
| `osintr/sources/openai_chat.py`, `osintr/sources/ai_chain.py`, `osintr/sources/ai_common.py` | **Nuovi (provider AI).** Sintesi AI via Groq e OpenRouter (stesso prompt e stessa politica di retry di Gemini), catena di fallback Gemini -> Groq -> OpenRouter, logica di retry condivisa |
| `tests/test_groq_openrouter.py`, `tests/test_ai_test_command.py` | **Nuovi (provider AI).** 17 test provider+catena (mock, nessuna rete) e 5 test comando `--ai-test` |
| `osintr/geospatial/geotags.py`, `osintr/geospatial/crosscheck.py` | **Nuovi (5 migliorie).** Conversione geotag e verifica incrociata |
| `osintr/presentation/movement_map.py` | **Nuovo (5 migliorie).** Mappa dei movimenti per il PDF forense |
| `osintr/use_cases/forensic_integration.py` | **Nuovo (fase 3).** Allegati forensi per i nuovi moduli |
| `MCC_MNC_VERIFICATION.md`, `PROVIDER_KEYS.md` | **Nuovi (fase 3).** Verifica MCC/MNC e chiavi provider richieste |

## Esempi dei nuovi moduli

```python
from osintr.geospatial import Coordinate, haversine_km, validate_geojson
from osintr.geospatial.formats import parse_kml, parse_gpx
from osintr.validation import validate_iban, normalize_e164
from osintr.radio import validate_cell_record
from osintr.radio.triangulation import TowerObservation, estimate_position
from osintr.geospatial.movement import PositionRecord, reconstruct_movement
from osintr.timeline import TimelineEngine
from osintr.dataset import validate_schema, deduplicate_dataset
from osintr.threatintel import analyze_ioc
from osintr.reporting import ReportEngine

km = haversine_km(Coordinate(45.4642, 9.1900), Coordinate(41.9028, 12.4964))  # Milano-Roma
print(validate_iban("IT60X0542811101000000123456"))
print(analyze_ioc("http://esempio-sospetto.xyz/login"))

# Triangolazione analitica (solo dati in possesso legittimo):
stima = estimate_position(
    [TowerObservation(222, 1, 12345, 45.4642, 9.19, rssi_dbm=-85)],
    authorized=True, case_ref="CASE-001",
    provenance="dataset autorizzato, dispositivo proprio",
)
print(stima.to_dict())  # stima di zona con uncertainty_km, mai posizione esatta
```

## Test

```sh
python3 -m unittest discover -s tests -v
# Ran 1151 tests — OK, 14 skipped con il venv del progetto (12 dicembre 2026, v0.5.0, anche dall'archivio estratto)
# (test live, eseguiti solo con OSINTR_LIVE_TESTS=1, e test che
# richiedono dipendenze opzionali; senza venv i test di rendering PDF
# vengono saltati)
# Il fallimento noto di tests/test_provider_errors.py::test_timeout_dns
# (10 dicembre 2026) è stato corretto: la suite ora passa interamente.
# Verificato il 10 dicembre 2026, dopo le 3 fasi: CLI (15 test nuovi),
# integrazione forense (25 test) e verifica provider con mock (28 test)
# + 1 test radio Spagna; poi target misti in un solo comando (12 test
# nuovi), le 5 migliorie (26 test geotag/crosscheck + 12 mappa PDF +
# 4 giro di prova CLI), il wizard --setup con le 22 chiavi attive (7 test),
# l'analisi Gemini robusta (10 test), le correzioni al rapporto di rete
# e alla correlazione telefonica (11 test correlazione + 13 test PDF),
# la solidità (16 test errori provider + 5 test comando Gemini + 5 test live)
# e la persistenza dei finding (11 test), i provider AI Groq/OpenRouter
# e la catena di fallback (24 test: 17 provider+catena, 5 comando --ai-test,
# 2 wizard/check-keys); la professionalizzazione (31 test: controllo
# pre-scansione --doctor e installazione in un comando); i 12 provider
# dell'11 dicembre 2026 e Netlas (v0.3.x, 1090 test); le 10 fonti
# gratuite del 12 dicembre 2026 (30 test in tests/test_new_providers_v3.py:
# moduli, wiring scanner, segnali verdetto, riconoscimento BTC, Hunter
# dormiente, metadati PDF, 68 sottocomandi, 23/22 chiavi).
```

I test usano solo la libreria standard e non accedono alla rete.
Nel file ZIP originale caricato non era presente alcuna suite di test:
i 440 test sono stati creati in questo ampliamento.

### Test live (solo su richiesta)

```sh
OSINTR_LIVE_TESTS=1 python3 -m unittest tests.test_live -v
```

Colpisce solo servizi gratuiti senza chiave: BrasilAPI CNPJ (CNPJ pubblici di societa quotate,
verificati ATIVA), RDAP, crt.sh, Nominatim e OFAC. Ogni test viene saltato
se manca la rete o se il servizio risponde con un errore transitorio
(404/403 occasionali). Eseguito il 10 dicembre 2026 dal VM: 4 pass e 1-2 skip
per flakiness dei servizi, nessun fallimento reale.

### Verifica Gemini

```sh
osintr --gemini-test
```

Prova un'analisi minima reale e stampa modello usato, latenza ed esito in
italiano. Senza chiave Google dice chiaramente che manca e rimanda a
`osintr --setup`. Dettagli in `GEMINI_TEST.md`.

**Supporto proxy (10 dicembre 2026, opt-in).** Il client HTTP ora
supporta un proxy con allowlist chiusa di 76 host dei provider
(vedi `LIMITS.md`): si attiva solo con
`OSINTR_HTTP_PROXY="http://127.0.0.1:8080"` e viene usato per tutto il
traffico dello scanner (VirusTotal, OTX, urlscan, OFAC, DoH, catena AI),
mai per i target di scansione; la guardia anti-SSRF
resta attiva per tutto il resto. Sul VM di lavoro la verifica live
(`osintr --ai-test`) può ora riuscire impostando la variabile con
l'URL del proxy di egresso del VM. Senza la variabile il comportamento
è invariato e la verifica va fatta sul dispositivo di Giorgio, con
`osintr --gemini-test` (atteso: `Gemini: OK`, modello
`gemini-3.5-flash-lite`).

## Verdetto, pivot dai registri e DNS verificabile (10 dicembre 2026)

**Verdetto per target.** Ogni scansione produce ora un verdetto —
PULITO / DA VERIFICARE / SOSPETTO / ALTO RISCHIO — con punteggio e
ragioni in chiaro che citano le evidenze (`osintr/analysis/verdict.py`,
regole in `VERDICT_RULES.md`). Il verdetto è nei report JSON, TXT,
Markdown e nel PDF di rete. Si basa solo sulle evidenze raccolte: con
dati insufficienti il verdetto è DA VERIFICARE, mai inventato. Una
persona non è mai PULITA (omonimia). **I finding di sito contano:**
ogni codice di finding (es. `ENT_NO_ENTITY` 25 punti, `WEB_COOKIES` 3
punti) ha un peso documentato e il verdetto viene ricalcolato quando i
finding di sito vengono persistiti e ogni volta che un report viene
scritto o mostrato, così JSON, TXT, Markdown e PDF di rete restano
coerenti. Se i finding di sito mancano (sito non raggiunto), il
verdetto lo dice come copertura insufficiente, non come assenza di
rischio.

**Pivot dai registri per singolo target.** Telefono, email e persona
ora confrontano il target con i dati di registro già raccolti nella
stessa cartella di output (`osintr/scanners/registry_pivot.py`): un
telefono trova le società di cui è il numero registrato, un'email
trova dominio/WHOIS/reputazione, una persona trova i ruoli di
socio/amministratore (debole, per omonimia). I collegamenti citano il
file sorgente. Non esiste lookup inverso telefono→CNPJ o email→CNPJ
su API pubbliche: senza dati di registro già raccolti il pivot lo dice
esplicitamente e non inventa collegamenti.

**DNS verificabile (DoH).** Su reti con proxy di egresso il DNS di
sistema risolve ogni host in CGNAT 198.18.x.x (indirizzi del proxy,
non reali). Ora la risoluzione A/AAAA riprova via DNS-over-HTTPS
(`osintr/sources/doh.py`, Google poi Cloudflare) quando il DNS di
sistema restituisce solo indirizzi non globali, e la guardia anti-SSRF
rifiuta i CGNAT come "non verificabili" invece di analizzarli. Il
WHOIS, se il binario non risponde (porta 43 bloccata), riprova via
RDAP su HTTPS. `osintr --doctor` controlla ora anche gli strumenti
esterni (`whois`, `phonenumbers`, `holehe`, `socialscan`) e dice in
italiano cosa manca e come installarlo. Dal 11 dicembre 2026
`install.sh` li installa da solo (whois con apk/apt-get/brew, gli
altri tre con pip nel venv); se l'installazione automatica fallisce,
avvisa in italiano con il comando manuale e continua comunque.

## Solidità e rapporto professionale (10 dicembre 2026)

**Errori provider in italiano chiaro.** `osintr/providers/errors.py`
centralizza la traduzione: Censys Legacy Search dismesso il 30 settembre
2026, Netlas "quota esaurita" (50 richieste/giorno sul piano gratuito), 403,
429, 401, 5xx, timeout e DNS. Il messaggio italiano finisce nei report e
nei JSON; il testo grezzo originale resta in `dettaglio_tecnico`.

**Persistenza completa dei finding.** Ora `http_fingerprint` persiste tutti
i cookie Set-Cookie e il testo visibile del sito (fino a 20.000 caratteri);
`persist_site_findings` salva i finding di sito nel JSON del target, e la
rigenerazione offline li rilegge come autoritativi. Le scansioni future non
perdono più finding. Limite onesto sui dati QZX già raccolti: i cookie Wix
del PDF live non erano in nessun JSON, quindi nel PDF rigenerato qzxbank
resta MEDIUM (3 dei 4 finding originali) invece di HIGH — e anche con il
finding cookie il punteggio sarebbe 6.9, sotto la soglia HIGH di 7.0,
perché l'HIGH live dipendeva anche da finding su pagine legali/JS i cui
input non erano persistiti.

**Rapporto di rete professionale.** `osintr/presentation/network_pdf.py`
ora produce un vero rapporto: copertina (titolo, pratica, analista, data,
versione, numero target), indice con numeri di pagina reali, mappa della
rete disegnata con ReportLab (17 nodi, archi continui per gli identificativi
FORTI, tratteggiati per quelli DA VERIFICARE, legenda), fonti citate per
ogni affermazione di rischio, sezioni a pagina nuova. Il PDF QZX rigenerato
dagli stessi JSON ha 13 pagine (era 11) ed è in `Archivio_corretto.zip`.
Rigenerazione senza nuova scansione:

```sh
python3 scripts/regenerate_network_pdf.py
```

## Provider AI Groq e OpenRouter (10 dicembre 2026)

**Stesso lavoro di Gemini, altri due provider.** Groq e OpenRouter fanno
esattamente la sintesi che faceva Gemini da solo: stesso prompt
(`osintr/sources/ai_common.py`), stessa sintesi in italiano in tre
sezioni, stessa politica di retry/backoff. Cambia solo il trasporto
(chat completions compatibile OpenAI, `Authorization: Bearer`).

**Catena di fallback automatica.** Ordine: Gemini, poi Groq, poi
OpenRouter. Se un provider fallisce del tutto si passa al successivo
senza intervento; un provider senza chiave viene saltato (non è un
errore: sono tutti facoltativi). Se falliscono tutti, il report lo dice
in italiano chiaro. La provenienza (`provider` + `model_used`) è
registrata nel JSON del target (`gemini_analysis`) e mostrata nel
report Markdown, nel TXT e nella scheda del PDF di rete.

```sh
osintr esempio.com                       # catena automatica (default)
osintr esempio.com --ai-provider groq    # solo Groq
osintr esempio.com --ai-provider gemini  # solo Gemini (come prima)
osintr --ai-test                         # prova ogni provider configurato
```

**Chiavi (gratis, da creare e inserire con `osintr --setup`, wizard
ora a 21 chiavi attive):**

| Provider | Modelli di default | Limiti gratuiti verificati il 10 dicembre 2026 | Dove si ottiene |
|---|---|---|---|
| Groq (`GROQ_API_KEY`) | `openai/gpt-oss-120b`, riserva `openai/gpt-oss-20b` | 30 richieste/minuto, 1.000/giorno, 8.000 token/minuto, 200.000 token/giorno per modello | https://console.groq.com |
| OpenRouter (`OPENROUTER_API_KEY`) | `openrouter/free` (il router sceglie tra i modelli gratuiti, che ruotano) | 50 richieste/giorno senza crediti acquistati, 1.000/giorno dopo 10$ di crediti | https://openrouter.ai/keys |

Attenzione ai nomi dei modelli Groq: i Llama (`llama-3.3-70b-versatile`,
`llama-3.1-8b-instant`) sono stati dismessi per i piani gratuiti il
16 agosto 2026; i sostituti ufficiali sono `openai/gpt-oss-120b` e
`openai/gpt-oss-20b` (verificato live il 10 dicembre 2026: la chiave
risponde 404 `model_not_found` sui nomi Llama e 200 su gpt-oss-120b).
Liste sovrascrivibili con `GROQ_MODELS` / `OPENROUTER_MODELS` (env).

**Verifica live del 10 dicembre 2026.** `osintr --ai-test` sul VM di
lavoro falliva per tutti e tre i provider con lo stesso blocco
dell'ambiente (guardia anti-SSRF: il DNS del proxy risolve
`generativelanguage.googleapis.com`, `api.groq.com` e `openrouter.ai`
in CGNAT 198.18.x.x) — non è un problema di chiavi. Con il supporto
proxy (10 dicembre 2026) il blocco non si applica più se si imposta
`OSINTR_HTTP_PROXY` con l'URL del proxy di egresso del VM
(dettagli in `LIMITS.md`). Con chiamate
dirette (stesse chiavi, aggirando la guardia) le chiavi risultano
valide: **Groq OK** (`openai/gpt-oss-120b`, 0,6 s, risposta ricevuta),
**OpenRouter OK** (router `openrouter/free` -> modello
`meta/muse-ember-1.1:free`, 2,0 s, risposta ricevuta). La verifica con
il client del tool (`osintr --ai-test`) va fatta sul dispositivo di
Giorgio, dove non c'è il proxy: atteso `Gemini: OK` (già verificato il
10 dicembre 2026 con `gemini-3.5-flash-lite`), `Groq: OK` e
`OpenRouter: OK`.

## Nuovi provider e sistemazioni (10 dicembre 2026)

**Threat intelligence (nuovi, gratuiti, disabilitati senza chiave).**
Lo scanner di dominio ora interroga anche:

| Provider | Cosa aggiunge | Chiave | Limiti gratuiti |
|---|---|---|---|
| VirusTotal (`VIRUSTOTAL_API_KEY`) | Verdetto di 70+ motori su dominio/IP/URL/hash | Gratis, su virustotal.com | 500 richieste/giorno, 4/minuto |
| AlienVault OTX (`OTX_API_KEY`) | IOC, DNS passivo, pulse | Gratis, su otx.alienvault.com | circa 10.000 richieste/giorno |
| urlscan.io (`URLSCAN_API_KEY`, opzionale) | Ricerca di scansioni esistenti (keyless), screenshot/DOM/domini contattati/verdetto | Ricerca senza chiave; scansioni con chiave gratuita su urlscan.io | 5.000 scansioni pubbliche/giorno |
| GreyNoise Community (`GREYNOISE_API_KEY`, opzionale) | Distingue IP scanner-di-massa (rumore) da attacchi mirati | Senza chiave 10/giorno; con account gratuito 50/settimana | vedi colonna chiave |

Senza chiave i provider vengono saltati (la scansione continua senza
questi dati); gli errori 401/429/5xx sono in italiano chiaro. I
risultati finiscono nel JSON del dominio e nelle fonti del rapporto di
rete. Le chiavi si inseriscono con `osintr --setup` (wizard ora a 17
chiavi attive) e si verificano con `osintr --check-keys`.

**Favicon hash.** Ogni scansione di dominio calcola anche l'hash
favicon (MurmurHash3, stile Shodan) per correlare domini gemelli:
stesso hash = possibile stesso sito/template. È un indicatore debole
(favicon di default, CDN o template comuni danno lo stesso hash) e
non prova la stessa proprietà.

**EXIF da file locali.** `osintr media exif --file foto.jpg` estrae
EXIF reale da un file fornito (GPS, data/ora, fotocamera) e, se c'è
il GPS, restituisce un record di posizione (affidabilità 0.85, stessa
dei GPS) riutilizzabile da ricostruzione movimenti e mappa.

**Open-Meteo (senza chiave).** `osintr movement from-geotags --file geotags.json --output posizioni.json --weather`
aggiunge a ogni geotag convertito il contesto meteo del giorno e del
luogo (temperature, precipitazioni, vento, quota): "che tempo faceva
lì, allora". L'archivio parte dal 1940.

**Metadati STAC Sentinel-2/Landsat (senza chiave).**
`osintr satellite stac-search --bbox minlon,minlat,maxlon,maxlat --start AAAA-MM-GG --end AAAA-MM-GG [--max-cloud N]`
elenca le scene satellitari disponibili per area e date, con copertura
nuvolosa e risoluzione. Solo metadati e riferimenti: nessun raster
scaricato in questo giro.

**Censys.** Il codice era già sulla Search v2: l'errore "Legacy Search
dismesso" (403) dipende dal token legacy. Rigenerare il token su
accounts.censys.io → Impostazioni → Personal Access Tokens e
reinserirlo con `osintr --setup`, poi verificare con
`osintr --check-keys`. Attenzione: con il piano gratuito della nuova
piattaforma la ricerca via API richiede un piano a pagamento (Starter);
solo la consultazione di un singolo asset è gratuita. Se hai solo un
account gratuito, Censys resterà in errore anche con il nuovo token:
usa Shodan o Netlas per porte e servizi esposti.

**Netlas.** Ha sostituito ZoomEye il 12 dicembre 2026 (crediti
gratuiti ZoomEye esauriti). Piano Community gratuito: 50
richieste/giorno, chiave su app.netlas.io/profile. Oltre la quota
l'API risponde 429 e il report mostra "Quota Netlas esaurita".

**Ambiente di test.** Venv persistente del progetto in `.venv`
(reportlab, pypdf): `.venv/bin/python -m unittest discover -s tests`
esegue la suite completa con soli 6 test saltati (5 live + 1
shellcheck). Il venv va escluso dallo zip.

## Report di ampliamento

Il report riassuntivo in italiano è `OSINTR-ampliamento-report.pdf`
(moduli esistenti, moduli nuovi per sezione, test, limiti, prossimi passi).


## Novita 0.16.0
Fonti lente deduplicate/retry/errori specifici; verdetto calibrato con
breakdown segnale per segnale; theHarvester fallback diretto Alpine;
`case compare`, watch alerts locali senza invio, `--forensic-pdf`,
`crypto-labels` locale validato e plugin opt-in default disabled con
manifest/permissions/timeout. Plugin: subprocess+audit hook non e'
sandbox OS completa, abilitare solo autori fidati. Dataset crypto:
fonti pubbliche dichiarate, nessun download automatico, update URL
solo esplicito HTTPS con hash consigliato.

## Novita 0.17.0

Base solida v0.16.0 preservata per rollback. Aggiunte complete, opt-in/offline dove possibile:

| Scenario | Comando | Quando usarlo | Limiti |
|---|---|---|---|
| Registri paesi | `osintr registries list` | Vedere FR/NO/FI/CZ/PL/EE/CH, regolatori, licenze e limiti | CH/Zefix dormiente senza credenziali gratuite UFRC |
| Registro FR | `osintr registries search --country FR --id 380129866` | SIREN/SIRET/P.IVA o nome, fonte ufficiale Annuaire Entreprises | Omonimia possibile, nessuna attribuzione |
| Registro NO | `osintr registries search --country NO --id 923609016` | Organisasjonsnummer/nome Brønnøysund | Dirigenti non riportati |
| Registro FI | `osintr registries search --country FI --id 0112038-9` | Business ID/nome PRH YTJ | Attribuzione PRH, codici stato grezzi |
| Registro CZ | `osintr registries search --country CZ --id 00177041` | ICO/nome ARES | Organi non riportati |
| Registro PL | `osintr registries search --country PL --id 0000028860 --register P` | KRS imprese/associazioni | Nessuna ricerca nome API, rimando manuale |
| Registro EE | `osintr registries search --country EE --id 12345678` | Codice registro/nome e-Business Register RIK (ricerca portale) | Solo dati base, entita' cancellate non restituite, nessun SLA |
| Dataset rischio fonti | `osintr risk-datasets sources` | OFAC/EU/UK/UN ufficiali dichiarate | Nessun download automatico, conversione schema v1 |
| Dataset rischio elenco | `osintr risk-datasets list --category sanzioni --limit 50` | Voci locali filtrate | Copia locale puo' essere vecchia/parziale |
| Dataset rischio valida | `osintr risk-datasets validate etichette.json` | Prima import | Schema v1 |
| Dataset rischio import | `osintr risk-datasets import etichette.json` | Merge locale atomico 0600 | `--replace` propaga rimozioni |
| Dataset rischio export | `osintr risk-datasets export etichette.json` | Backup/condivisione controllata | Contiene dati dataset |
| Dataset rischio update | `osintr risk-datasets update-url https://esempio.invalid/etichette.json --sha256 HASH` | Solo URL HTTPS fidato esplicito | Hash consigliato, niente auto-download |
| Dataset rischio check | `osintr risk-datasets check "Nome Esempio" --country IT` | Matching esatto/normalizzato/identificativo | Mai fuzzy, omonimia dichiarata |
| Grafo analitica | `osintr graph analyze --file rete.json --format text` | Centralita', cluster, componenti, ponti | Non prova proprieta'/controllo/illecito |
| Grafo percorso | `osintr graph path --file rete.json esempio.com 11222333000181` | Percorso prova piu' breve, anello debole | Arco debole limita conclusione |
| Report caso | `osintr case report CASO-FULL-157 --html caso.html --pdf caso.pdf` | Dossier completo offline | PDF richiede reportlab, HTML sempre offline |
| Watch piano | `osintr watch plan esempio.com --case-ref CASO-001 --interval daily --time 08:41 --platform ish` | Piano cron/launchd/iSH locale | Nessuna installazione/daemon/invio automatico; iOS niente cron background |
| Watch riepilogo | `osintr watch summary --case-ref CASO-001` | Cambiamenti/alert locali ordinati | Solo dati locali |
| Doctor live elenco | `osintr doctor-live list` | Catalogo 53 fonti senza rete | Pagati/scelti esclusi dichiarati |
| Doctor live run | `osintr doctor-live run --source crtsh --source virustotal --timeout 4 --workers 3` | Probe innocue opt-in rete vera | Classifica ambiente/chiave/quota, nessuna chiave output |
| Doctor live rapido | `osintr --doctor-live` | Tutte fonti configurate/gratuite | Puo' durare, cache TTL |

Sottocomandi 0.17.0: `registries list`, `registries search`, `risk-datasets sources`, `risk-datasets list`, `risk-datasets validate`, `risk-datasets import`, `risk-datasets export`, `risk-datasets update-url`, `risk-datasets check`, `graph analyze`, `graph path`, `case report`, `watch plan`, `watch summary`, `doctor-live run`, `doctor-live list`. Totale sottocomandi: 119.

Combinazione consigliata: `osintr doctor-live run --timeout 4 --workers 3` prima di banda completa; poi `osintr case report CASO-001 --html caso.html --pdf caso.pdf` e `osintr watch summary --case-ref CASO-001`.

## Novita 0.18.0
Forge offline originale: citazioni claim->fonte/linea/record/hash, indipendenza fonti, confronto versioni pagine/CSV/report, ipotesi alternative/contraddizioni, sottotitoli SRT/VTT, documenti, storico browser locale opt-in minimizzato, export/import caso verificato SHA256. Identity: pivot review handle/email con unavailable vs rate_limit, doppia sonda DNS wildcard deterministica senza enumerazione, ghost identity control falsi positivi, provider senza chiavi selezionabili. Attribuzioni/licenze in NOTICE; nessun codice/runtime altrui copiato. ESMA CASP PT live 2026-12-14: Banco Exemplo, S.A. e Exemplo Digital Assets Europe, Unipessoal Lda, 2 righe Banco de Portugal. Totale sottocomandi: 135. Esempi scenari in COMANDI.md.

## Novita 0.18.5

Fix CI: test scanner dominio ermetici. GreyNoise senza chiave risultava "ok" in CI e skipped/error in locale perche' i test con HTTP fittizio usavano ancora resolver DNS/TLS/processi reali di default: in CI example.com risolve su IP globale e GreyNoise keyless riceveva il 404 del fake (IP non osservato = ok). Ora doppi ermetici condivisi `hermetic_infrastructure_kwargs` in `osintr/testing/fakes.py` (DNS vuoto, host/TLS/zone-transfer disabilitati, FakeRunner) in tutti i test che scansionano domini con HTTP fittizio, asserzione GreyNoise skipped deterministica senza chiamate, audit statico e regressione `tests/test_regression_0185_hermetic_ci.py` con DNS CI simulato. Nessun cambio di comportamento delle scansioni reali.

## Novita 0.18.4

Fix CI Python 3.10: timestamp ISO con suffisso Z e offset compatti (+0000/+02) ora parsati anche su 3.10 tramite helper condiviso `osintr/domain/timeparse.py` (movement, geotag, crosscheck, collection, EXIF, mappa movimenti; `datetime.fromisoformat` li accetta solo da 3.11). Date meteo/STAC troncate a YYYY-MM-DD. Test install ermetici: il python finto delega a `sys.executable` della matrice CI, non al python3 di sistema del runner, e `PYTHONNOUSERSITE=1`. Conteggio chiavi note verificato coerente (24 config / 23 attive / catalogo doctor-live). Regressione `tests/test_regression_0184_py310_ci.py`. Nessun cambio di comportamento delle scansioni.

## Novita 0.18.3

Fix CI export pubblico sanitizzato: chiamate fixture con trattino corrette in identificatori Python validi, NIF portoghese sintetico con checksum societario valido (500000000), fixture banca-esempio con target coerente per punteggio typosquat, assert di versione dinamici allineati a pyproject, test install offline senza pip reale per le librerie opzionali (OSINTR_SKIP_LIBS nei test, percorso esercitato col pip finto). Rimossi dai fixture pubblici telefono/titolare/IP reali residui. Nessun cambio di comportamento delle scansioni.

## Novita 0.18.2

Fix compatibilita' Python 3.10: rimossa l'unica sintassi PEP 701 (backslash in espressione f-string, valida solo da Python 3.12) in `osintr/analysis/verdict.py`; output invariato. Scansione completa del codice: nessun'altra sintassi post-3.10 (`except*`, `type`, parametri di tipo generici, riuso virgolette/commenti in f-string). Nuova regressione `tests/test_regression_0182_python310.py`: parse AST `feature_version=(3, 10)` di tutti i sorgenti piu' controllo tokenize PEP 701, cosi' la CI 3.10 non si rompe piu' in silenzio. Nessun cambio di comportamento.

## Novita 0.18.1

Fix `identity wildcard` bloccato su iSH-AOK: progresso immediato in italiano su stderr, timeout duro per sonda (default 4 s, `--timeout` per sonda non per query), query parallele in thread daemon, prompt sempre restituito senza Ctrl+C anche se un resolver resta appeso. Fallback dichiarato Google DoH -> Cloudflare DoH -> DNS sistema (solo indirizzi globali; vuoto sistema non definitivo). NXDOMAIN/nessun record DoH sono risposte definitive, rete/timeout danno `unavailable` onesto, non assenza wildcard. Corrette risposte CNAME DoH. Ghost/providers invariati. Test mock resolver bloccato in `tests/test_regression_0181_wildcard.py`. Comando: `osintr identity wildcard alfacripto.com`.

## Novita 0.18.10
Ponte nome/marchio -> registro Brasile (v0.18.10): lo scanner nome societa' interroga la ricerca pubblica gratuita Casa dos Dados sulla base aperta Receita Federal (POST api.casadosdados.com.br/v5/public/cnpj/pesquisa, filtro nome_empresa, senza chiave; verificata live 2026-12-15). Candidati CNPJ accettati in cascata solo con match forte (ragione sociale/nome fantasia contiene tutti i token del nome, o match esatto); totale ambiguo >20 senza match esatto, match deboli e nomi generici restano dichiarati degraded/skipped con motivo, nessun CNPJ inventato e nessuna omonimia scansionata. Varianti LOTTERIA/LOTERIA provate; ATIVA prima, poi senza filtro situazione. La scheda completa (soci, telefono) arriva dalla cascata sul CNPJ via BrasilAPI/Minha Receita; soci riscoperti in piu' societa' salgono in coda e il tetto per tipo si applica alla selezione, cosi' amministratori e soci comuni non vengono tagliati dai soci di una sola societa'. Flag coverage societa' allineato (fonti decisive web_search/brazil_name_search, degraded = copertura insufficiente). Mappa PDF di rete: archi di provenienza pivot (blu puntinato, con lista) distinti dalle correlazioni. Simulazione da fixture anonimizzate: depth2 10 nodi pertinenti con 4 CNPJ societa' collegate e telefono condiviso; depth3 raggiunge amministratori/soci comuni e telefoni registrati. Regressione tests/test_brazil_name_bridge_01810.py.

## Novita 0.18.9
Cascata pivot senza rumore: menzioni/review dorking, JS esterni e match ICIJ su acronimo breve non generano target; username verificato depth1 prima dei rami deboli; verdetto rete solo su rami pertinenti; dorking vuoto dichiarato degraded. Dettaglio in CHANGELOG.md.

## Novita 0.18.8
Relevance gating cascata pivot: societa' candidate da fonti deboli (ICIJ/GLEIF/EDGAR/regolatori/dorking/darkweb/tool esterni) entrano in coda solo con token distintivo condiviso col contesto (target + antenati cascata + marchi strutturati), oppure token generici (CLUB/LOTERIA/GROUP) + paese coerente, oppure dominio/identificatore collegato. Omonimie su soli token generici scartate in `discarded_entities` con motivo (token condivisi, paese candidato/contesto). Registro, partner soci e societa' collegate strutturate restano esenti: mai perse dal cancello. Comando invariato.

## Novita 0.18.7
Cascata pivot vera: da un dominio parcheggiato entrano in coda anche handle e titolo marchio Telegram (nuovo tipo `company_name`, scanner nome societa' con dorking CNPJ/contatti), organizzazione WHOIS/Hunter, email/host Hunter e theHarvester, social pivot annidato (email gmail incluse), link esterni JS/pagine non infrastrutturali, identificatori validati nei risultati dorking (CNPJ/IBAN/wallet/telefono/domini), registry_pivot/domain_pivot (linked_targets e societa' dichiarata), soci persone giuridiche con CNPJ, tutte le controparti/cluster wallet e IBAN validati mod-97. Priorita': identificatori forti e societa' prima, amministratori prima dei soci generici. Nessun filtro silenzioso: il JSON pivot porta `entities_discovered`, `skipped` (depth/max/budget/tetti/anti-ciclo) e `discarded_entities` (infrastruttura/example/sentry/generici/checksum) con motivi, piu' `queue_stats`; albero testuale e modello HTML li elencano. Triage CodeQL in CODEQL_TRIAGE.md (veri positivi corretti: decompressione documenti limitata/no DTD, raster COG solo https; nessuna soppressione cieca). Comando invariato: `osintr --pivot esempio.com --depth 2 --max-targets 25`.

## Novita 0.18.6
Correlazioni provvisorie con revisione citata (identificatore uguale non prova identita') ed errore anti-bot/blocco separato dal verdetto (coverage.source_outcomes/blocked_sources). Checklist gh secure: GH_SECURE_CHECKLIST.md.

## Novita 0.18.17
Sicurezza/prestazioni: redirect cross-origin o downgrade senza Authorization/cookie/chiavi API; host IP numerici non canonici rifiutati e IPv4 incorporati in NAT64/6to4/Teredo/mapped validati; download dataset e Copernicus HTTPS con DNS pinnato, token non inoltrato cross-host, screenshot evidence solo urlscan.io HTTPS. Cache/report non conservano header firmati, URL pre-firmati, Basic/cookie/JSON segreti. Prestazioni senza ridurre copertura: cache DNS validata 60s, contesto TLS riusato, throttle per-host atomico in parallelo, cache SQLite WAL. Regressione tests/test_security_perf_01817.py, solo sintetici.

## Novita 0.18.16
Audit domini/crypto/telefono/email: postura email da DNS pubblico senza chiave (`email_auth`: MX/null-MX, SPF, DMARC, MTA-STS, TLS-RPT, CAA, BIMI; DKIM dichiarato non determinabile senza selettore/messaggio; assenza solo da risposta definitiva, guasti resolver = lacuna copertura; finding aggregato debole EMAIL_AUTH_WEAK +3). Senza dnspython i record non-A usano fallback DoH gratuito (TXT/MX/CAA inclusi) o errore onesto, mai vuoti falsi. Crypto: famiglie XRP (XRPL pubblico) e Stellar/XLM (Horizon) verificate live 2026-12-15 con indirizzi sintetici (conto inesistente = not-activated, non errore), checksum XRP/XLM/EIP-55/segwit validati, LTC/DOGE/SOL/XRP/XLM classificati e scansionati in cascata, estrazione sito checksum-aware per tutte le famiglie. Email: validazione rigorosa (punti/label/TLD/IDNA punycode), analisi locale disposable/free integrata nello scanner (EMAIL_DISPOSABLE +8). Telefono: validazione stdlib sempre affiancata a phonenumbers, zero iniziale fissi preservato, carrier con caveat portabilita', fiducia verdetto solo se numero valido (non solo possibile). Regressione tests/test_domain_crypto_contact_01816.py, solo sintetici.

## Novita 0.18.15
Report caso: prima pagina/sintesi esecutiva limitata, timeline con precisione anno/mese/giorno/ora, risoluzione entita' con omonimie/infrastruttura condivisa distinte e confidenza evidenza calibrata 0-100 con fattori. Collegamenti non attribuiscono identita'/proprieta'; confidenza = solidita' della prova, non probabilita' di illecito.

## Novita 0.18.14
Registro Estonia EE (e-Business Register RIK, ricerca pubblica senza chiave verificata live 2026-12-15 per nome/codice esatto/vuoto; solo dati base, entita' cancellate non restituite, nessun SLA: dichiarato). Audit altre fonti gratuite: Lituania JAR HTTP 500 e Slovacchia RPO HTTP 503 alla verifica live, non integrate; Danimarca/Irlanda/Svezia/Croazia richiedono credenziali gratuite, fuori finche' non ci sono. Stabilita' ripresa pivot: checkpoint con impronta seed/opzioni/versione, scadenza 7 giorni, report riusati solo se nella cartella output, completi e coerenti target/tipo (scarti dichiarati); checkpoint cancellato a cascata completata e file _parziale rimosso a scansione completa. Regressione tests/test_registries_checkpoint_01814.py, solo fixture sintetiche. Audit finale: impronta checkpoint include fast/preset/plugin/tool esterni/cache/evidence (report fast mai riusato in full), checkpoint conservato se cascata incompleta, data futura/tipo mancante scartati; verdetto rete PULITO vietato con target saltati per budget/tetto o score incoerente; chiavi candidato IA lunghe via ID brevi K1..; EE status non-OK = errore e zero iniziale codice preservato, help registries include EE; test install ermetici (-S), phone/PDF robusti a versioni librerie. Regressione tests/test_audit_finale_01814.py.

## Novita 0.18.13
Audit cascata IA e giudizio rete: pertinenza NaN/infinita/fuori range scartata senza crash; prompt IA mai troncato (citazioni come ID brevi ritradotti in riferimenti esatti, candidati omessi dichiarati e riproposti); timeout IA limitato dal budget residuo e circuit breaker dopo errore/timeout (niente chiamate ripetute/thread sovrapposti); riscoperta trasversale invalida pertinenza IA stale; entities_discovered riallineate ai campi IA finali. Verdetto rete: PULITO solo con copertura pertinente completa (errori/parziali/senza verdetto lo vietano), score malformati robusti, correlazioni forti deduplicate, coverage/decision_basis/next_checks espliciti. Report pivot mostra priorita' IA per nodo, sintesi ondate, copertura e prossime verifiche. Regressione tests/test_ai_cascade_audit_01813.py, solo fixture sintetiche.

## Novita 0.18.12
Cascata pivot assistita da IA (opt-in con --ai-pivot o --ai-advanced): durante la cascata l'IA propone pertinenza 0-100, motivazione e citazioni per i target gia' scoperti e ammessi dalle regole; il motore valida chiavi e citazioni (inventate = proposta scartata) e riordina solo dentro fasce deterministiche (profondita', forza, classe identificatore). Inclusione, tetti per tipo, budget, score e verdetto restano a regole; senza IA, in errore o timeout (45s) ordine a regole identico. Registro in ai_priority (ondate, applicate, scartate, provider). Test tests/test_ai_cascade_01812.py, solo fixture sintetiche.

## Novita 0.18.11
Fixture e documentazione anonimizzate: rimossi da codice, tests, script, docs, esempi e PDF nomi/siti/persone e identificatori dei casi di prova reali; sostituiti con entita' sintetiche equivalenti (checksum validi per CNPJ/NIF/IBAN/wallet, score e comportamento preservati). Test live su target pubblici generici. Nuovo guard tests/test_no_real_identifiers_01811.py: scan pacchetto/nomi file/PDF contro hash SHA-256 di identificatori noti, senza valori reali leggibili nel test.

> v0.18.20: export JSON modello grafo versionato e GraphML (Gephi/yEd) in scansione/offline/caso, --csv-section anche in scansione; CSV neutro contro formula injection, JSON/JSONL con redazione ricorsiva e niente NaN/infiniti. Report HTML accessibili: skip link, focus visibile, nodi descritti/aria-pressed, live region filtri/dettaglio, tabelle caption/scope, reduced-motion/forced-colors.
> v0.18.19: qualita' dati — duplicati e alias della stessa catena di dati (RDAP/WHOIS, mirror di registro, sito/homepage) contano una volta; indipendenza = famiglie di provenienza distinte verificate dai dati persistiti, contraddizioni deduplicate e mostrate in sintesi esecutiva (sezione data_quality), dedup finding/correlazioni/timeline normalizzato.
> v0.18.18: errori CLI brevi in italiano con suggerimento typo, valori fuori range rifiutati, doctor con probe parallele e controllo scrivibilita output, install con quoting sicuro percorsi.

> v0.18.40: Provider IA cascata in gara parallela, prima risposta valida vince, prompt ranking compatto; inclusione/budget/verdetto a regole. Fix CI: test timeout partial, audit ermetico, import inutilizzato.
>
> v0.18.39: Correzioni dal test v48 sul telefono: budget pivot totale incluso seed, target scoperti e sintesi IA finale (riserva finalizzazione, seed al massimo 40% del budget se la cascata puo' scoprire target, sintesi IA con deadline dura nel budget); chiusura rapida per nome DNS che non risolve (fonti dipendenti dal sito vivo saltate con motivo, passive storiche raccolte); report parziale sempre persistito in timeout anche senza snapshot (username incluso, nodo partial con verdetto provvisorio); fallback schema ai-advanced (sintesi non ancorata scartata, sezioni valide salvate, sintesi deterministica citata); case_ref propagato a executive e prove chiave dai contributi reali del verdetto (evidenze generiche SRC_* fuori dalle prove chiave). Regressione tests/test_v48_budget_dns_ai_01839.py, solo sintetici. Nessuno zip e nessuna pubblicazione GitHub in questa fase.

> v0.18.38: Concorrenza/thread/cache/database: singleflight GET cache HTTP e DNS/TLS/GreyNoise, chiave cache sensibile a varianti header, statistiche atomiche, righe cache malformate scartate, pruning/tetti memoria, chiusura cache thread-safe; database casi con connessioni chiuse, WAL/busy-timeout, indici, upsert atomico e snapshot coerente; timeout fonti dominio dall'avvio reale con cancellazione cooperativa dei task in coda, batch pivot con deadline budget, guard DoH per-thread, throttle atomici crt.sh/VirusTotal, copie difensive cache in memoria. Regressione tests/test_concurrency_cache_db_01838.py, solo sintetici. Nessuno zip e nessuna pubblicazione GitHub in questa fase.
> v0.18.35: documentazione/esempi sintetici verificati automaticamente in suite — esempi Python eseguiti offline, JSON parsati, sintassi shell, comandi documentati parsati dai parser reali, link interni e tabelle Markdown controllati, versione e conteggio sottocomandi allineati al codice. Audit bug docs: esempio haversine con Coordinate, bbox negativo con --bbox=..., pipe escapati nelle tabelle, placeholder shell quotato, conteggi/versioni obsolete rimossi, email esempio su dominio riservato, esempio plugin con consenso esplicito. Solo sintetici.
> v0.18.34: qualita' codice mirata senza refactor — rimossi 41 import inutilizzati verificati (nessun re-export), guard statico in suite (grammatica Python 3.10 su codice/tests/script, niente except nudi/default mutabili/==None/definizioni duplicate/eval/exec/pickle/shell=True/verify=False, import inutilizzati nel pacchetto), config ruff/mypy anti-bug in pyproject applicata anche senza tool installati. Solo sintetici nei test.
> v0.18.33: spiegazioni IA citate — affermazioni/limiti/sintesi con citazioni validate, identificatori non ancorati e verdetto/punteggio contraddetti scartati, fonte saltata mai raccontata pulita; entita'/pivot solo ID noti, probabile senza corroborazione declassato; evidenze provider redatte, JSON valido potatura strutturale, dati non fidati anti prompt-injection. Solo sintetici nei test.
> v0.18.32: Geo/indirizzi/coordinate prudenti: Nominatim valuta fino a 5 candidati con componenti civico/via/CAP/localita'/paese, precisione e stato corroborated/plausible/ambiguous/inconclusive (ambiguita' mai paese sbagliato dal primo risultato, identita' mai attribuita); coordinate bool/NaN e DMS contraddittori rifiutati, bounding box antimeridiano, griglia ai bordi, GeoJSON GeometryCollection/bbox/CRS, KML/GPX/CSV con limiti e DTD rifiutata, mappe centrate/antimeridiano, geotag esterni ambigui rifiutati e accuracy non sotto raggio luogo. Solo sintetici nei test.
> v0.18.31: Societa'/amministratori/soci normalizzati (ruolo reale, presente nel registro vs cessato dichiarato, date ingresso/uscita, rappresentante legale annidato, socio persona giuridica, omonimia mai identita'); timeline ingresso/nomina/uscita, watch/confronto con cambi soggetti e caveat cessazione non provata. Solo sintetici nei test.
> v0.18.30: Username/social anti-omonimia: nuovo classificatore deterministico (specificita' handle generico/corto, esatto/variante/somiglianza visiva, corroborazioni link ufficiale/reciproco e identificatori pubblici condivisi, conflitti, inconcludenti separati da assenza; identita' mai attribuita). Scanner username espone social_matching e annota i contatti: profilo non corroborato = possibile omonimo e pivot a confidenza bassa; nel pivot da sito solo le piattaforme linkate ufficialmente sono corroborate. Audit bug: link social letti dagli href reali con host esatti e percorsi riservati esclusi (max.com non e' x.com, groups/login/share non sono profili), URL Maigret inclusi nei contatti con deduplica canonica, parser Sherlock senza righe di servizio, socialscan 'not available' non piu' invertito, alias Maigret validati, fallback HTTP con login-wall/soft-404 inconcludente, titoli generici/email di ruolo non diventano contatti, handle con trattino in cascata e generici da fonti deboli fermati, impersonificazione brand con handle ufficiale esatto non piu' alto rischio. Regressione tests/test_social_match_01830.py, solo sintetici.
>
> v0.18.29: Sanzioni/PEP/watchlist anti-omonimia: classificatore deterministico unico (categoria sanzioni/PEP/watchlist, nome esatto/specificita' token, riscontri identificativo/data/paese/tipo, conflitti, ambiguita' multi-voce, dedupe; score provider secondario, NaN/infinito scartato). Punti: sanzioni corroborata 30/probabile 15/possibile 8, watchlist 20/10/5, PEP contesto 0, omonimia debole/conflitto 0; identita' mai attribuita. OpenSanctions parsato con schema persona/societa', alias/topic/date/paesi/identificatori; CSL trade.gov con alias/ID/programmi/paesi e contesto paese/tipo/identificativo dagli scanner. Audit bug: finding OpenSanctions non vale piu' 25 punti per sola omonimia, nome provider OpenSanctions non classifica tutto come sanzioni, ICIJ generico e regolatore ESMA per sottostringa generica a 0 punti (dominio esatto resta forte), report salvati riclassificati offline. Dataset rischio locale: categoria pep e classificazione/punti per match. Regressione tests/test_watchlist_01829.py, solo sintetici.
> v0.18.28: Metadati immagini/documenti sicuri: EXIF locale ora anche PNG (chunk eXIf con CRC verificato + testi tEXt/iTXt/zTXt limitati), WebP (chunk EXIF) e TIFF diretto oltre a JPEG; coordinate GPS validate (intervallo, minuti/secondi, riferimento emisfero, denominatore zero) e scartate con avviso se impossibili, altitudine con segno da GPSAltitudeRef, data/ora GPS combinata UTC, offset fuso EXIF applicato e assunzione UTC dichiarata (timezone_assumed_utc), date future segnalate. Valori metadato ripuliti ovunque (controlli/escape terminale/bidi rimossi, segreti redatti, lunghezza limitata): EXIF, PDF Info, proprieta' OOXML, link/nomi incorporati. PDF: decompressione stream limitata (anti zip-bomb), date validate con fuso (impossibili scartate), JavaScript/azioni rilevati anche con nomi escape esadecimali (/J#61vaScript). OOXML: link esterni da .rels parsate (qualsiasi schema, anche file://), campi DDE/INCLUDETEXT rilevati, autori revisioni/commenti e proprieta' custom, tetti parti. Forensics documento senza crash (immagine senza EXIF/PDF illeggibile = esito dichiarato), mismatch estensione/contenuto segnalato, hash in streaming e tetto 128 MB dichiarato. Formato immagini: dimensioni WebP VP8/VP8L/VP8X, validazioni JPEG/PNG/BMP, pixel NaN rifiutati. Nuovi codici DOC_EXTERNAL_FIELDS/DOC_FORMAT_MISMATCH/DOC_DATE_FUTURE con pesi documentati. Regressione tests/test_metadata_safe_01828.py, solo sintetici.
> v0.18.27: Archivi web/snapshot/confronto nel tempo: primo/ultimo snapshot Wayback CDX o urlscan confrontati (similarita' testo, titolo, percorsi, host, identificatori e red flag aggiunti/rimossi, caveat dichiarati); Wayback HTTPS validato con sintesi versioni distinte e copertura parziale degraded (errore API mai assenza provata, INF_NO_WAYBACK solo copertura completa); snapshot futuri/altra homepage/status non-200 scartati. URL storici normalizzati senza fondere path case-sensitive, query sensibili redatte, fuori dominio/date future esclusi o dichiarati, osservazioni per fonte e troncamenti espliciti. Regressione tests/test_archive_compare_01827.py, solo sintetici.
> v0.18.26: Sicurezza plugin/tool esterni: ambiente subprocess senza segreti della shell (chiavi/token/passphrase OSINTR_*) ne' variabili di iniezione codice; tool attivi mai eseguiti neppure per probe versione senza --authorized-active, binari solo da PATH assoluti, cwd temporanea, timeout finito con probe incluso e limiti rlimit, target privati/locali solo attivi autorizzati. Plugin: valori segreti redatti nel report, hook blocca anche kill/listdir fuori radici/chmod/link/symlink, limiti stderr/file temporanei, timeout totale serie, entrypoint rivalidato, enable solo se scoperto, finding plugin con cap verdetto 15 (interpretazione non verificata). Runner interno: output limitato 4 MB/stream, stdin chiuso. Regressione tests/test_plugin_external_security_01826.py, solo sintetici.
> v0.18.25: backup/ripristino config+casi (`backup create|verify|restore`) — manifest/hash, snapshot SQLite coerente con segreti noti redatti, config pubblica in allowlist, chiavi solo cifrate con passphrase prompt/env (mai argomento/report), verifica anti-manomissione, restore validato con copie di sicurezza e preservazione chiavi se backup senza segreti. Audit: output/report caso redigono anche chiavi note non etichettate; wizard non sovrascrive config corrotta. Totale sottocomandi: 143.
> v0.18.24: lingua report IT/EN coerente — modulo i18n unico, `case report --lang it|en`, grafo HTML con lang, etichette verdetto tradotte solo in presentazione (CLEAN/NEEDS CHECKING/SUSPICIOUS/HIGH RISK), dettagli sorgente invariati e dichiarati; testi finding completi IT/EN (aggiunti REGISTRY_PIVOT_*/SRC_WEB_SEARCH_EVIDENCE), liste parametri formattate.
> v0.18.23: evidence bundle manifest v2 (integrity root_sha256/file_count/total_bytes, scritture atomiche, cartelle uniche); verifica offline rigorosa (traversal/duplicati/extra ricorsivi/symlink/dimensioni) con ancora esterna `--expected-manifest-sha256` — senza, autenticita' non provata.
> v0.18.22: gestione casi con stato (aperto/in-corso/in-attesa/chiuso/archiviato), note utente e decisioni datate con motivo (`case note|decide|status`, filtro `case list --status`); confronto scansioni nel tempo con dedupe duplicati, andamento (delta/cambi verdetto/giorni) e avvertenze se modalita'/copertura differiscono (assenze non confrontabili).
> v0.18.21: salute provider per host con cooldown Retry-After/quota dichiarata (attesa lunga = nessuna nuova chiamata), retry solo GET idempotenti/transitori, POST mai ritentata dal client; scanner dominio/DDG/registri/AI non martellano piu' su 429.
