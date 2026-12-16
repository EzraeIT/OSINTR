# Guida d'uso — OSINTR / GeoSintr

Guida pratica per l'utente finale. Niente teoria: installazione, chiavi,
comandi con esempi copiabili, come leggere i report e cosa fare quando
qualcosa non funziona.

> **Prima di tutto, i limiti.** Leggi `LIMITS.md`: lo strumento analizza
> dati pubblici, dataset e infrastrutture. Niente sorveglianza, niente
> tracciamento live, niente localizzazione esatta di telefoni privati,
> niente profilazione di privati. Triangolazione e ricostruzione dei
> movimenti sono consentite solo in forma analitica, su dati in possesso
> legittimo, con autorizzazione esplicita e audit log.

Manuale completo di tutti i comandi, combinazioni consigliate, limiti, tempi iPhone e output: [`COMANDI.md`](COMANDI.md).

Versione del progetto: **0.18.40** (in `osintr/__init__.py`, stampata da
`osintr --version`).
Suite test completa offline: `.venv/bin/python -m unittest discover -s tests` (conteggio stampato dal runner; esempi e comandi di questa guida sono verificati automaticamente dai parser reali).
Il fallimento noto di `test_timeout_dns` in `tests/test_provider_errors.py`
è stato corretto: la suite ora passa interamente.

---

## 0. Provalo subito, senza chiavi

```sh
osintr --demo
```

Mostra un caso campione incorporato nel programma (dati fittizi,
nessuna rete, nessuna chiave): segnali, correlazioni e verdetto
SOSPETTO con le ragioni. E' il modo piu' veloce per capire cosa fa
lo strumento prima di configurarlo.

Installazione con pip (alternativa a `install.sh`):

```sh
pip install .            # dalla cartella del progetto
pip install ".[all]"     # con PDF e strumenti email/telefono
osintr --version
osintr --demo
```

Da Docker: `docker build -t osintr . && docker run --rm osintr --demo`.

---

## 1. Installazione in un comando

**Cosa serve:** Python 3.10 o superiore (verificato con Python 3.12.3),
nessuna dipendenza esterna per il cuore dello strumento. Solo il
generatore dei report PDF richiede `reportlab` (se manca, i PDF non si
generano e i relativi test vengono saltati, ma tutto il resto funziona).

**Strumenti esterni:** `install.sh` li installa da solo: il binario di
sistema `whois` con il gestore di pacchetti del sistema (`apk` su
Alpine/iSH, `apt-get` su Debian/Ubuntu, `brew` su macOS) e le librerie
Python `phonenumbers`, `holehe` e `socialscan` con pip nel venv, più
(dall'11 dicembre 2026) `maigret`, `sherlock-project` e `theHarvester`
(da GitHub, tag 4.10.1: `pip install theHarvester` NON funziona, il
pacchetto PyPI è fermo alla 0.0.1 e non installa niente). Se
qualcosa non si installa (es. rete assente), lo script avvisa in
italiano con il comando manuale e continua comunque: le funzioni
corrispondenti restano disattivate finché non installi lo strumento
a mano. Per saltare questo passo: `OSINTR_SKIP_TOOLS=1 sh install.sh`.

```sh
cd cartella-del-progetto   # quella che contiene la cartella osintr/
sh install.sh
```

Cosa fa `install.sh`, passo passo:

1. Controlla di essere nella cartella giusta (deve trovare `osintr/` e
   `osintr/cli.py`, altrimenti si ferma con un messaggio).
2. Sceglie l'interprete Python: usa `.venv/bin/python` se esiste un
   virtualenv del progetto, altrimenti `python3`.
3. Crea (o riusa) l'ambiente virtuale in `.venv`; se non riesce,
   ripiega sul Python di sistema.
4. Installa `reportlab` (serve solo per i PDF) se manca; se non
   riesce, avvisa e continua comunque.
5. Installa gli strumenti esterni controllati da `osintr --doctor`:
   `whois` con il gestore di pacchetti del sistema, `phonenumbers`,
   `holehe` e `socialscan` con pip nel venv. Se qualcosa non si
   installa, avvisa in italiano con il comando manuale e continua
   comunque, senza bloccare l'installazione. Un secondo lancio non
   reinstalla ciò che c'è già.
6. Sceglie la cartella dei comandi: `/usr/local/bin` se è scrivibile,
   altrimenti `~/.local/bin` (in quel caso controlla che sia nel PATH).
7. Crea i due comandi `osintr` e `osintr_ext`: sono piccoli script che
   lanciano il progetto da quella cartella, senza copiarlo altrove.
8. Verifica che `osintr --version` e `osintr --check-keys` funzionino.

Alla fine stampa come verificare:

```sh
osintr --help
```

**Senza installare nulla** (utile per provare o su un altro computer):

```sh
sh bin/osintr --help
python3 -m osintr --help
```

**Su iOS con iSH** (il dispositivo di Giorgio): il progetto funziona;
il file di configurazione è `~/.osintr/config.json` e le chiavi vanno
inserite lì, perché il file di configurazione **non viaggia con lo zip
del progetto**: su ogni macchina le chiavi vanno messe di nuovo.

Limite noto su iSH (Alpine 32 bit): maigret, sherlock-project e
theHarvester possono non installarsi, perché le loro dipendenze
(pandas/numpy per sherlock, aiohttp recente per maigret e
theHarvester) non hanno pacchetti precompilati per musllinux i686 e la
compilazione da sorgente fallisce; anche i pacchetti apk
`py3-pandas`/`py3-aiohttp` della branch Alpine corrente possono essere
troppo vecchi per i requisiti. In quel caso sul dispositivo resta
socialscan per la ricerca username, e `install.sh` mostra le ultime
righe dell'errore pip per capire la causa invece di un avviso generico.

---

## 2. Primo setup: le chiavi con `osintr --setup`

```sh
osintr --setup
```

Il wizard chiede **tutte e 23 le chiavi attive** (24 slot in tutto: Instagram è disabilitata per tua scelta e non viene chiesta), una alla volta, e per ognuna
mostra descrizione e link di registrazione. Le chiavi vengono salvate
in `~/.osintr/config.json` (file leggibile solo dal tuo utente,
permessi `0600`). Regole del wizard:

- **INVIO** salta una chiave che non hai o non vuoi impostare ora;
- **INVIO** su una chiave già impostata **la mantiene** (non viene
  cancellata né mostrata in chiaro);
- i valori non vengono mai stampati a schermo;
- il wizard chiede anche il tuo paese (codice ISO a 2 lettere, es. `IT`
  o `ES`): serve per indicare le autorità competenti nel rapporto PDF.
  Viene chiesto una volta sola e salvato; si può cambiare con
  `--setup` o con il flag `--reporter-country IT` a ogni scansione.

In alternativa a `~/.osintr/config.json` puoi impostare una variabile
d'ambiente con lo stesso nome (l'ambiente **vince** sul file):

```sh
export GOOGLE_API_KEY="la-tua-chiave"
```

### Quali chiavi servono davvero

**Indispensabile (almeno una delle tre) — la sintesi AI.**
Senza nessuna chiave AI la scansione funziona lo stesso, ma salta la
sintesi automatica in italiano dei risultati. Se vuoi la sintesi,
basta **una** delle tre: la catena di fallback è automatica,
**Gemini → Groq → OpenRouter**. Se un provider fallisce si passa al
successivo senza che tu faccia nulla; un provider senza chiave viene
saltato (non è un errore). Per forzare un solo provider:
`osintr esempio.com --ai-provider groq` (scelte: `auto`, `gemini`,
`groq`, `openrouter`; default `auto`). Per saltare la sintesi:
`osintr esempio.com --no-analyze`.

| Chiave | A cosa serve | Dove si ottiene | Limiti gratuiti |
|---|---|---|---|
| `GOOGLE_API_KEY` | Gemini — sintesi/analisi dei risultati (primo della catena) | https://aistudio.google.com | Account gratuito Google AI Studio |
| `GROQ_API_KEY` | Groq — sintesi di riserva, stesso prompt di Gemini | https://console.groq.com | Gratis: 30 richieste/minuto, 1.000/giorno, 8.000 token/minuto, 200.000 token/giorno per modello |
| `OPENROUTER_API_KEY` | OpenRouter — sintesi di riserva, stesso prompt di Gemini | https://openrouter.ai/keys | Gratis: 50 richieste/giorno senza crediti acquistati, 1.000/giorno dopo 10$ di crediti |

**Opzionali — arricchiscono la scansione, ma non sono obbligatorie.**
Senza chiave il connettore restituisce `skipped` con il motivo e
**non effettua alcuna chiamata di rete**. Molte fonti funzionano già
senza chiave: WHOIS, DNS, crt.sh, Wayback Machine, BrasilAPI CNPJ,
RDAP, Nominatim, OFAC, NVD, VIES, GLEIF, Shodan InternetDB,
XposedOrNot, DuckDuckGo (vedi `PROVIDER_KEYS.md` per l'elenco completo).

| Chiave | A cosa serve | Dove si ottiene | Note |
|---|---|---|---|
| `ABUSEIPDB_API_KEY` | Reputazione IP | https://www.abuseipdb.com | Account gratuito |
| `INTELX_API_KEY` | IntelligenceX — ricerca leak/dark web | https://intelx.io/signup | Account gratuito |
| `ETHERSCAN_API_KEY` | Etherscan — movimenti di un wallet Ethereum | https://etherscan.io/apis | Chiave API gratuita |
| `TRADE_GOV_API_KEY` | Trade.gov — screening sanzioni per nome | https://developer.trade.gov | Account gratuito; sottoscrivere la CSL API |
| `CENSYS_API_TOKEN` | Censys — porte/servizi esposti di un IP | https://accounts.censys.io/register | **A pagamento.** Attenzione: Censys Legacy Search è stato dismesso il **30 settembre 2026** (vedi § 6) |
| `NETLAS_API_KEY` | Netlas — porte/servizi esposti | https://app.netlas.io/profile/ | Piano Community gratuito: 50 richieste/giorno; oltre, il provider risponde "quota esaurita" (vedi § 6) |
| `SHODAN_API_KEY` | Shodan — porte, servizi e CVE di un IP | https://account.shodan.io | Account gratuito; con piano senza ricerca per IP il connettore viene saltato e rimanda a InternetDB (gratuito, senza chiave) |
| `COMPANIES_HOUSE_KEY` | Companies House — ricerca società del Regno Unito | https://developer.company-information.service.gov.uk | Account sviluppatore gratuito |
| `OPENSANCTIONS_API_KEY` | OpenSanctions — match sanzioni/PEP per nome società | https://www.opensanctions.org | Account gratuito |
| `OPENCORPORATES_API_KEY` | OpenCorporates — ricerca società | https://opencorporates.com | **API a pagamento** |
| `VIRUSTOTAL_API_KEY` | VirusTotal — verdetto 70+ motori su dominio/IP/URL/hash | https://www.virustotal.com | Gratis: 500 richieste/giorno, 4/minuto |
| `OTX_API_KEY` | AlienVault OTX — IOC, DNS passivo, pulse | https://otx.alienvault.com | Gratis: circa 10.000 richieste/giorno |
| `URLSCAN_API_KEY` | urlscan.io — scansioni sito (la ricerca funziona senza chiave) | https://urlscan.io/user/signup/ | Opzionale: scansioni gratis, 5.000 pubbliche/giorno |
| `GREYNOISE_API_KEY` | GreyNoise — rumore di massa (senza chiave 10/giorno) | https://viz.greynoise.io/signup | Opzionale: con account gratuito 50/settimana |
| `INSTAGRAM_SESSION_ID` | Instagram (Toutatis) — analisi username | Login Instagram personale | **Non è una chiave API**: è il cookie `sessionid` del tuo login. Scade e va rinnovato dopo un nuovo login. **Disabilitata per scelta (10 dicembre 2026): il wizard non la chiede, il modulo è spento** |

Per cancellare una chiave già impostata, in `osintr --setup` digita
`rimuovi` quando te la chiede: viene cancellata solo se lo digiti
esplicitamente, mai da sola. INVIO mantiene la chiave, un valore
nuovo la sostituisce.

### Verificare che le chiavi funzionino

```sh
osintr --check-keys
```

Prova le chiavi configurate e stampa l'esito **senza mai stampare la
chiave**. Attenzione a cosa testa davvero:

- **con una richiesta reale**: AbuseIPDB, Shodan, Netlas, Censys,
  VirusTotal, AlienVault OTX, GreyNoise (una richiesta di test
  sull'IP `8.8.8.8`) e urlscan.io (ricerca di test su `example.com`);
- **solo presenza** (chiave presente / non impostata, senza chiamata):
  IntelligenceX, Gemini, Groq, OpenRouter, GitHub.

Nota: `GITHUB_TOKEN` compare nell'output di `--check-keys` ma **nessun
connettore lo usa**: non serve crearlo.

Per provare solo la sintesi AI:

```sh
osintr --gemini-test   # solo Gemini
osintr --ai-test       # tutti i provider AI configurati, in ordine
```

Fanno un'analisi minima con un prompt fisso e **nessun dato reale**, e
stampano in italiano provider, modello usato, latenza in secondi ed
esito. Esito atteso con chiave valida: `Gemini: OK` (modello
`gemini-3.5-flash-lite`, latenza circa 13 s nella verifica del
10 dicembre 2026). Senza chiave spiegano che manca e rimandano a
`osintr --setup`, senza errori grezzi. Dettagli in `GEMINI_TEST.md`.

> **Sul VM di lavoro la verifica live non può riuscire senza proxy**
> (vedi § 6): va fatta sul tuo dispositivo, dove la rete è diretta,
> oppure impostando `OSINTR_HTTP_PROXY` con l'URL del proxy di egresso
> del VM (supporto proxy opt-in, 10 dicembre 2026).

### Controllo pre-scansione e versione

```sh
osintr --doctor    # controllo pre-scansione
osintr --version   # stampa la versione installata
```

`osintr --doctor` controlla l'ambiente prima di scansionare e stampa
un rapporto in italiano chiaro, con un rimedio per ogni problema. I 6
controlli (in `osintr/doctor.py`):

1. **Python e dipendenze** — serve Python 3.10+; se manca `reportlab`
   è un avviso (i PDF non saranno disponibili, i report JSON
   funzionano comunque).
2. **Chiavi API configurate** — quante delle 22 sono impostate e quali
   mancano (solo i nomi, mai i valori); se mancano tutte le chiavi AI
   avvisa che la sintesi sarà saltata.
3. **Rete e provider** — prova la connessione TCP (porta 443) a 16
   host: `generativelanguage.googleapis.com`, `api.groq.com`,
   `openrouter.ai`, `brasilapi.com.br`, `crt.sh`, `urlhaus-api.abuse.ch`,
   `api.securitytrails.com`, `api.etherscan.io`,
   `apilist.tronscanapi.com`, `graph.mapillary.com`,
   `catalogue.dataspace.copernicus.eu`, `overpass-api.de`. Non invia
   credenziali e non fa richieste HTTP.
4. **Modelli AI** — per ogni provider AI configurato elenca i modelli
   di default che verranno provati (es. Gemini:
   `gemini-3.5-flash-lite, gemini-3.5-flash, gemini-3.7-flash,
   gemini-3.8-flash, gemini-3.6-flash`).
5. **Spazio disco** — spazio libero nella cartella dei report
   (`./osint_reports`): sotto 100 MB è un errore (la scansione non può
   partire), sotto 1 GB è un avviso.

6. **Strumenti esterni** — `whois`, `phonenumbers`, `holehe`,
   `socialscan`, `maigret`, `sherlock`, `theHarvester`: se mancano, le
   funzioni corrispondenti restano disattivate ma la scansione
   continua.

Esito: ogni controllo è `OK`, `AVVISO` o `ERRORE`. Il comando esce con
codice **0** se non ci sono errori (anche con avvisi: "Puoi procedere,
ma leggi gli avvisi") e **1** se c'è almeno un errore. Usalo quando
qualcosa non funziona: ti dice cosa manca prima di lanciare una
scansione lunga. Esempio sul VM di lavoro (12 dicembre 2026):
4 OK, 2 avvisi (mancano gli strumenti esterni nel venv del progetto e
13 delle 21 chiavi), 0 errori.

Per i dettagli tecnici degli errori durante una scansione c'è anche
`--verbose` (senza di esso vedi solo un messaggio in italiano chiaro).

---

## 3. I comandi principali

Tutti gli esempi qui sotto sono copiabili così come sono. L'output
predefinito va in `./osint_reports` (cartella con file JSON per ogni
target); cambiala con `--output`.

### Scansione singola

```sh
osintr esempio.com
osintr nome@esempio.com
osintr +391234567890
osintr username123
osintr 12.345.678/0001-90        # CNPJ brasiliano
osintr IT02117980405             # Partita IVA italiana/UE
osintr 512345678                 # NIF portoghese (societa' PT, non telefono)
```

Il tipo di target viene riconosciuto da solo (dominio, email,
telefono, username, CNPJ, partita IVA, NIF portoghese). Aggiungi `--pdf` per il
rapporto PDF tecnico-forense (**solo domini**, richiede reportlab):

```sh
osintr esempio.com --pdf
osintr esempio.com --pdf rapporto.pdf --pdf-lang en --reporter-country IT
```

Altre opzioni utili sulla scansione singola:

```sh
osintr esempio.com --no-analyze              # salta la sintesi AI, più veloce
osintr esempio.com --output ./report_caso     # cartella di output personalizzata
osintr esempio.com --ai-provider groq        # solo Groq per la sintesi
osintr esempio.com --follow-leads            # segue le diramazioni (sottodomini,
                                             # typosquat registrati, CNPJ/PIVA trovati,
                                             # reverse-IP significativi)
osintr esempio.com --follow-leads --max-depth 2 --max-leads 6
osintr esempio.com --follow-leads --resume   # riprende un'esecuzione interrotta
osintr --pivot esempio.com                  # pivot automatico a cascata (vedi sotto)
osintr esempio.com --diff                    # rilancia e mostra solo cosa è cambiato
                                             # rispetto all'ultima scansione
osintr --correlate                           # trova collegamenti tra tutti i report
                                             # già salvati, senza nuova scansione
osintr esempio.com --correlate               # scansiona, poi correla con l'archivio
```

### Pivot automatico a cascata

Dal target iniziale il tool estrae le entita' collegate dai risultati
degli scanner e le scansiona da solo, come SpiderFoot in piccolo:
dominio -> societa' dichiarata (CNPJ/NIF/PIVA) -> soci, telefono ed
email registrati -> altre societa' con lo stesso telefono.

```sh
osintr --pivot esempio.com
osintr esempio.com --pivot --depth 2 --max-targets 25 --budget-seconds 1500
osintr --targets esempio.com 12.345.678/0001-90 --pivot --pdf-network rete.pdf
```

Regole: identificatori forti prima (CNPJ/NIF/email/telefono/wallet),
persone per ultime e solo da registro (omonimia possibile, segnalata);
infrastruttura condivisa (Cloudflare, Google, registrar, provider
email) mai pivotata e mai prova di collegamento; anti-ciclo e tetti
per tipo; un target che fallisce non blocca la cascata; sintesi AI
disattivata in cascata. Alla fine: albero dei pivot con il perche' di
ogni diramazione, correlazioni forti/deboli, verdetto di rete motivato
e JSON `pivot_<target>_<data>.json` con provenienza, confidenza e
motivi di ogni scarto (budget, profondita', duplicati).

### Librerie opzionali e IA consultiva (0.8.0)

`sh install.sh` installa anche un gruppo separato di librerie
opzionali (saltabile con `OSINTR_SKIP_LIBS=1`): dnspython (record DNS
MX/TXT/NS/CNAME), tldextract (dominio registrabile con suffissi
composti tipo com.br/co.uk, snapshot offline senza rete),
phonenumbers (tipo linea, operatore, regione), beautifulsoup4 con
parser stdlib (contatti da mailto:/tel:/href), rapidfuzz (nomi simili
come correlazione debole "da verificare"; ha parti compilate e su
iSH puo' non installarsi), networkx (centralita' del grafo pivot).
Senza librerie osintr usa i fallback stdlib: funziona tutto, con meno
precisione dove dichiarato. `osintr --doctor` elenca presenti/mancanti
e cosa abilitano.

L'IA propone e spiega, le regole decidono punteggio e verdetto.
Flag opt-in (default spenti, serve una chiave Gemini/Groq/OpenRouter):

```sh
osintr esempio.com --ai-explain                 # spiega il verdetto a regole
osintr --pivot esempio.com --ai-explain --ai-entities --ai-pivot
```

- `--ai-explain`: riassunto investigativo con evidenze citate, limiti
  e prossimi passi; sezione "Sintesi AI" separata in terminale, JSON,
  Markdown/TXT e PDF di rete.
- `--ai-entities`: valuta coppie candidate (nomi simili/stesso nome)
  con esito strutturato probabile/possibile/improbabile, confidenza,
  evidenze citate e cosa manca per confermare. Risposte fuori schema
  scartate. Consultivo: non crea collegamenti provati.
- `--ai-pivot`: pertinenza IA in cascata entro fasce a regole (citazioni validate, fallback identico) + ranking/falsi positivi a fine cascata
  probabili. Solo suggerimento: la coda pivot a regole non cambia.

### Superficie dominio ed esposizioni (0.10.0)

Ogni scansione dominio include automaticamente, senza flag:

- `domain_surface`: sottodomini aggregati da crt.sh, HackerTarget,
  SecurityTrails/urlscan/OTX (con chiave), URL storici e SAN del
  certificato, con provenienza e prima/ultima vista; permutazioni di
  parole comuni (dev/staging/backup/admin/api/clienti...) verificate
  SOLO via DNS con controllo wildcard (limiti iSH-safe, host generati
  marcati come tali, confidenza media nel pivot); risoluzione
  A/AAAA/CNAME e raggruppamento per IP/ASN. IP CGNAT del proxy non
  contano mai come risoluzione.
- `exposures`: GET limitate a percorsi noti (`/.env`, `/.git/HEAD`,
  backup, phpinfo, `.DS_Store`, server-status, admin, directory
  listing) con contenuto segreto MAI scaricato/mostrato (solo status,
  hash SHA-256, prima riga mascherata); rischio takeover da CNAME
  verso servizi noti (solo segnalazione); bucket S3/GCS/Azure
  existence-only (nessun download); fingerprint stack/WAF/generator,
  ID analytics (GA/GTM/Meta/TikTok: condivisi = correlazione forte)
  e hash favicon SHA-256/mmh3 (debole). Metodo e limiti dichiarati
  nel JSON. Pesi verdetto in VERDICT_RULES.md.

```sh
osintr esempio.com                 # superficie + esposizioni incluse
osintr --pivot esempio.com --depth 2 --pdf-network rete.pdf
```

### Casi, timeline, watch, forensics (0.11.0)

Archivio casi locale SQLite `~/.osintr/cases.db` (permessi 0600,
nessun server/multi-utente; `OSINTR_CASES_DB` lo sposta). Con
`--case-ref` ogni scansione/pivot viene registrata automaticamente
(target, verdetto, percorso report, bundle prove).

```sh
osintr case create ALFACRIPTO-110 --title "Alfa Cripto"
osintr --pivot alfacripto.com --depth 2 --case-ref ALFACRIPTO-110 --watch-check
osintr case list
osintr case show ALFACRIPTO-110 --format markdown
osintr case export ALFACRIPTO-110 --format markdown --output caso.md
osintr timeline from-report --file report.json --format markdown
osintr watch list
osintr watch diff vecchio.json nuovo.json --format text
osintr media email --file messaggio.eml --case-ref ALFACRIPTO-110
osintr media document --file contratto.pdf --case-ref ALFACRIPTO-110
osintr media document --file documento.docx
```

- Timeline: ogni report contiene `timeline` con eventi datati solo da
  evidenze (scansione, dominio, certificati, registri società, URL
  storici, wallet, regolatori), fonte e confidenza data
  certa/approssimata. Date mai inventate.
- Watch manuale: `--watch-check` confronta con l'ultimo snapshot
  (verdetto, finding, sottodomini, DNS/WHOIS/certificato, hash
  homepage, entità, avvisi regolatori), severità alta/media/bassa,
  diff JSON salvato. Nessun daemon su iOS e nessun invio automatico;
  su PC si può programmare con cron esterno, es.
  `0 8 * * * osintr esempio.com --watch-check --case-ref CASO-001`.
- Forensics email: header Received, esiti SPF/DKIM/DMARC dichiarati
  dal ricevente, allineamento From/Return-Path/Reply-To, allegati
  solo hash/tipo (mai aperti), URL nel corpo, segnali spoofing.
  Header falsificabili a monte: limiti dichiarati in output.
- Forensics documenti: PDF (metadati, JS/azioni, incorporati, testo
  base, date incoerenti), Office OOXML (proprietà, macro presenti mai
  eseguite, link esterni, oggetti incorporati), immagini EXIF.
  Metadati falsificabili: segnali da corroborare, non prova di falso.

### Grafo HTML ed export interoperabili (0.12.0)

Report HTML interattivo locale in un unico file autosufficiente
(CSS/JS inline, nessuna risorsa esterna/CDN: si apre offline anche su
iPhone): grafo SVG target-entità-correlazioni con layout
deterministico, nodi cliccabili con dettaglio (tipo, verdetto,
ragioni, provenienza), filtri per tipo/forza, ricerca nodo, legenda,
tabella finding, timeline, sintesi AI separata e riferimenti prove
con hash. Dati del target sempre escapati (anti-XSS), segreti mai in
chiaro. Esempio già pronto: `docs/assets/demo-graph.html`.

```sh
osintr esempio.com --html
osintr --pivot esempio.com --depth 2 --html-network rete.html --export-format stix
osintr --targets esempio.com altro.com --html-network rete.html
osintr --report ./osint_reports/pivot_esempio.json --html --export-format misp
osintr --demo --html demo.html
osintr export html ./osint_reports/pivot_esempio.json --output rete.html
osintr export stix report.json --output caso.stix.json
osintr export misp report.json --tlp TLP:AMBER
osintr export csv report.json --csv-section findings
osintr export jsonl report.json
osintr case export CASO-001 --format html --output caso.html
osintr export stix --case CASO-001 --output caso.stix.json
```

Export da file salvati anche offline (report singolo, pivot, caso,
più report = rete con correlazioni): STIX 2.1 (identity,
observed-data, indicator, relationship `related-to`, report; UUID
deterministici, marking TLP default `TLP:AMBER`), MISP (attributi
tipizzati dominio/email/telefono/wallet/hash, tag TLP/verdetto,
`to_ids` sempre falso), CSV (entità/finding/correlazioni), JSONL
(timeline/finding/entità). Provenienza e confidenza preservate; la
co-presenza nel grafo non viene mai esportata come stesso
proprietario né attribuzione, e le persone restano con avvertenza
omonimia.

### Tool esterni, preset, crypto euristico (0.13.0)

```sh
osintr --doctor    # sezione Tool esterni orchestrazione: presenti/assenti
osintr esempio.com --external-preset passive
osintr esempio.com --external-tools subfinder,httpx,theharvester
osintr esempio.com --external-tools nuclei,nmap --authorized-active
osintr --preset scam-domain esempio.com --case-ref CASO-001
osintr --preset crypto-company esempio.com
osintr --preset wallet 0xAbC... --depth 1
osintr --preset person "Nome Cognome"
```

- Tool esterni: opt-in, default spenti, solo subprocess se già
  installati su PC/VM (osintr non installa binari pesanti e non li
  include nell'archivio). Passivi: subfinder, httpx ProjectDiscovery
  (distinto dal pacchetto Python httpx), dnsx, amass, bbot, wafw00f,
  whatweb, theHarvester, sherlock, maigret, exiftool (file locali),
  trufflehog/gitleaks (repo, segreti solo redatti, verifica live
  disattivata), gowitness. Attivi: katana, nuclei, nmap, ffuf,
  gobuster, wpscan — solo con `--authorized-active`, avvertenza
  legale stampata: usarli solo su target propri o con autorizzazione
  scritta. Su iPhone/iSH sono assenti: saltati con nota, scansione
  interna completa. Risultati importati come entità/finding con
  fonte tool, versione e comando redatto; timeout per tool
  `--external-timeout`.
- Preset: `crypto-company`, `scam-domain`, `person`, `company`,
  `wallet`, `email`. Impostano pivot/profondità/evidence/HTML/AI/
  tool esterni in modo trasparente: all'avvio stampa cosa attiva e
  gli override espliciti, che vincono sempre. Il preset non cambia
  regole di verdetto.
- Crypto euristico: in ogni scansione wallet, sezione
  `crypto_heuristic` con controparti principali (importi, frequenza,
  prima/ultima vista), pattern peel chain/pass-through rapido/
  importi tondi/deposit debole con soglie dichiarate, cluster
  co-spend BTC, esposizione sanzioni (OFAC) e mixer/bridge/exchange
  solo da label documentate. Mai attribuzione di identità, mai label
  proprietarie inventate. Dataset locale aggiornabile:
  `~/.osintr/crypto_labels.json` (o `OSINTR_CRYPTO_LABELS`) con
  `{"indirizzo": {"type": "mixer|bridge|exchange|altro", "label":
  "...", "source": "fonte pubblica/documentata"}}`; label senza
  fonte vengono rifiutate. Controparti forti entrano nel pivot con
  tetto 5 per wallet.

### Prove, cache, URL storici e JS (0.9.0)

```sh
osintr esempio.com --evidence-bundle --case-ref CASO-001 --analyst "Analista"
osintr --verify-evidence "./osint_reports/evidenze/<cartella-bundle>"
osintr --pivot esempio.com --evidence-bundle --workers 4
osintr --pivot esempio.com --resume        # riprende dal checkpoint
osintr esempio.com --refresh               # cache riscritta fresca
osintr esempio.com --no-cache              # nessuna cache locale
```

- `--evidence-bundle` (opt-in, domini): bundle in
  `<output>/evidenze/` con snapshot HTML homepage, header redatti
  (mai cookie/token), timestamp UTC+locale, hash SHA-256 per file,
  manifest con catena di custodia semplice e screenshot urlscan solo
  se davvero disponibile (mai finto). Riferimento+hash nel JSON; con
  `--pdf` il manifest entra tra le prove hashate del PDF.
  `--verify-evidence` ricalcola gli hash e segnala manomissioni.
- Cache SQLite `~/.osintr/cache.db`: solo GET idempotenti con TTL per
  fonte (storico 7 giorni, registri 24 ore, default 1 ora). URL con
  chiavi/token e richieste con Authorization/Cookie non vengono mai
  cachati. Statistiche in `osintr --doctor` e nel JSON pivot.
- `--workers N` (default 4, max 16): fonti indipendenti e batch pivot
  in parallelo, elaborazione in ordine deterministico. Su iPhone
  `--workers 1` resta l'opzione piu' prudente.
- Resume pivot: checkpoint `pivot_checkpoint_<seed>.json` in output
  dopo ogni nodo; `--resume` ricarica i report completati senza
  riscansionarli.
- URL storici passivi (Wayback CDX, Common Crawl, OTX con chiave,
  urlscan): solo metadati, provenienza e prima/ultima vista per URL,
  percorsi interessanti/sensibili segnalati. Un URL storico da solo
  non e' rischio (WEB_HISTORICAL_SENSITIVE +5 solo per backup/config/
  .env/.sql/.git).
- Crawl statico JS (solo script stesso dominio, nessuna esecuzione):
  endpoint API, email, wallet, handle; segreti riportati SOLO redatti
  (tipo, maschera, hash), mai in chiaro e mai verificati dal vivo.
  Chiavi pubblicabili per design (Stripe pk_, Google browser key) a
  parte. Segreto esposto: WEB_SECRET_EXPOSED +20.

### Più target insieme e rapporto di rete (il caso QZX)

`--targets` accetta target di tipi misti in una sola invocazione
(domini, nomi di persona tra virgolette, email, telefoni, CNPJ, IBAN,
wallet EVM/TRON) e con `--pdf-network` produce **un unico rapporto di
rete PDF** con copertina, indice, mappa della rete e correlazioni.
Esempio anonimizzato, 17 target sintetici (10 dicembre 2026):

```sh
python3 -m osintr --targets qzxbank.com.br ce.qzx lotteria.example sorte10.com.br "Paulo Sintetico" "Ana Sintetica Lima Silva" amministrazione@esempio.invalid +558540000001 "Marco Sintetico" 22.333.444/0001-81 33.444.555/0001-81 44.555.666/0001-81 PT50000000000000000000001 TA4Y62o6YC2Zsck9rZVGTvqW1AQ7X9zTnj 0x1111111111111111111111111111111111111111 0x2222222222222222222222222222222222222222 +5585999990002 --pdf-network rete_caso_cta.pdf --pdf-ofac --analyst "Analista" --case-ref CASO-CTA-001 --no-analyze --output ./report_caso
```

Note su questo comando:

- `--pdf-ofac` controlla gli indirizzi crypto sulla lista OFAC SDN.
- `--analyst` e `--case-ref` finiscono nell'intestazione del PDF.
- `--no-analyze` salta la sintesi AI (17 target = 17 analisi, lenta).
- Triangolazione e ricostruzione dei movimenti **non** fanno parte di
  questa scansione: restano comandi separati con gate di
  autorizzazione (vedi § 5).

**Rigenerare il PDF di rete senza rifare la scansione** (legge solo i
JSON già salvati, ricalcola le correlazioni e riscrive il PDF):

```sh
python3 scripts/regenerate_network_pdf.py \
    --input-dir ./report_caso \
    --output ./report_caso/rete_caso_cta.pdf \
    --analyst Analista --case-ref CASO-CTA-001
```

### Rileggere un report già salvato, senza rifare la scansione

```sh
osintr --report ./osint_reports/esempio.com_20260101_120000.json
osintr --report ./osint_reports/esempio.com_20260101_120000.json --pdf
```

### I 76 sottocomandi dei nuovi moduli

Undici gruppi — `geo`, `satellite`, `radio`, `movement`, `timeline`,
`dataset`, `threat`, `social`, `media`, `graph`, `workflow` — per
lavorare su coordinate, immagini satellitari, celle radio, movimenti,
timeline, dataset, threat intel, social pubblico, media e grafi.
Quelli con `(offline, su dati locali)` lavorano su argomenti o file
JSON e restituiscono JSON. Alcuni esempi:

```sh
python3 -m osintr geo parse "41.9028, 12.4964"
python3 -m osintr geo distance --from 45.4642,9.19 --to 41.9028,12.4964
python3 -m osintr threat ioc 8.8.8.8 esempio.com
python3 -m osintr timeline build --file eventi.json
python3 -m osintr dataset validate --file dati.json --schema schema.json
python3 -m osintr graph build --file grafo.json
python3 -m osintr media exif --file foto.jpg
python3 -m osintr satellite stac-search --bbox 9,45,10,46 --start 2026-12-01 --end 2026-12-10 --max-cloud 20
python3 -m osintr movement from-geotags --file geotag.json --output posizioni.json --weather
```

I 9 sottocomandi aggiunti l'11 dicembre 2026 usano la rete e i nuovi
provider (vedi § 3bis):

```sh
python3 -m osintr threat abusech esempio.com
python3 -m osintr threat securitytrails esempio.com
python3 -m osintr threat crtsh esempio.com
python3 -m osintr threat crtsh --org "QZX LOTTERIA LTDA"
python3 -m osintr threat harvester esempio.com
python3 -m osintr geo overpass --coordinate 41.9028,12.4964 --radius-m 500
python3 -m osintr geo mapillary --coordinate 41.9028,12.4964 --radius-m 500
python3 -m osintr satellite download --bbox 12.4,41.8,12.6,42.0 --start 2026-01-01 --end 2026-01-31 --out immagini
python3 -m osintr social maigret nomeutente
python3 -m osintr social sherlock nomeutente
```

L'elenco completo con tutti i 76 sottocomandi è nel `README.md`
(sezione "Nuovi sottocomandi CLI"); la sintassi di ognuno è verificata
con esecuzione reale del 10 dicembre 2026. Per l'aiuto di un gruppo:

```sh
python3 -m osintr geo --help
python3 -m osintr radio triangulate --help
```

---

### 3bis. I nuovi provider (11 dicembre 2026)

Dodici nuovi provider, tutti integrati nelle scansioni e nei
sottocomandi qui sopra. Quattro voci chiave nuove
(`ABUSECH_API_KEY`, `SECURITYTRAILS_API_KEY`, `TRONSCAN_API_KEY`,
`MAPILLARY_API_KEY`): il wizard ne chiedeva 21 in tutto, Instagram
esclusa per tua scelta (22 dal 12 dicembre 2026 con `HUNTER_API_KEY`, § 3ter). BscScan non ha una chiave separata: riusa
`ETHERSCAN_API_KEY` via API unificata Etherscan V2 (`chainid=56`).
Senza chiave, il provider salta e la scansione continua (avviso in
italiano, nessun errore).

**Senza chiave, già attivi:**

- **crt.sh** — sottodomini dai log Certificate Transparency e ricerca
  per nome organizzazione. Esempio reale: `threat crtsh example.com`
  → 10 sottodomini; `threat crtsh --org "QZX LOTTERIA LTDA"` → 0
  certificati (nessun certificato porta quel nome: risultato
  legittimamente vuoto, non un errore). La ricerca per organizzazione
  è per sottostringa: possibili omonimi, incrocia con i registri
  societari prima di attribuire un dominio.
- **BrasilAPI CNPJ** — la lookup già usata per il caso QZX (es.
  `11.222.333/0001-81` → QZX LOTTERIA LTDA, ATIVA) è ora cablata
  nello scanner società.
- **Shodan InternetDB** — ricognizione rapida IP, senza chiave (la
  chiave Shodan resta solo per la ricerca Shodan completa). Esempio
  reale: `8.8.8.8` → porte 53, 443.
- **Overpass / OpenStreetMap** — punti di interesse intorno a
  coordinate. **Attenzione: dal VM di lavoro non funziona** — l'IP
  del proxy condiviso è bannato da overpass-api.de e il server
  risponde spesso "a capacità". Rilancialo sul tuo dispositivo:
  `osintr geo overpass --coordinate "41.9028, 12.4964" --radius-m 500`.
- **Copernicus Data Space (ricerca)** — prodotti Sentinel-2 senza
  chiave. Esempio reale: Roma, gennaio 2026 → 5 prodotti con
  percentuale di nuvole. Il download del prodotto completo
  (`satellite download --full`) richiede l'account gratuito
  (variabili d'ambiente `COPERNICUS_USERNAME` e
  `COPERNICUS_PASSWORD`, mai nel file di configurazione) e non è
  stato verificato live: fallo sul tuo dispositivo dopo aver creato
  l'account su dataspace.copernicus.eu. Il ritaglio raster richiede
  `rasterio`/GDAL: senza di essi, solo i metadati.

**Con chiave gratuita:**

- **abuse.ch** (URLhaus + ThreatFox + MalwareBazaar) — chiave
  obbligatoria dal giugno 2025 (senza chiave: 401). Esempio reale:
  `threat abusech example.com` → `malicious: false`. Attenzione:
  URLhaus elenca anche URL solo offline e URL di test di honeypot
  (example.com compare con 6 URL storici, tutti offline): lo
  strumento conta come "malevolo" solo gli URL attualmente online;
  un riscontro online vale **+40** nel verdetto (SOSPETTO da solo),
  un esito pulito vale −5. Vedi `VERDICT_RULES.md`.
- **SecurityTrails** — DNS storico, sottodomini, WHOIS storico.
  **È a pagamento** (verificato il 12 dicembre 2026): senza chiave
  salta e resta dormiente.
- **BscScan** — saldo BNB e token BEP-20 via API unificata
  Etherscan V2 (`chainid=56`), stessa `ETHERSCAN_API_KEY` di
  Ethereum, nessuna chiave separata. Attenzione: la BNB Chain
  **non è nel piano gratuito** Etherscan (chainlist ufficiale:
  chainid 56 = "Paid Plan required", verificato live il
  12 dicembre 2026): con la chiave gratuita il modulo segnala
  l'errore di piano in italiano; Ethereum continua a funzionare.
- **Tronscan** — saldo TRX e token TRC-20. Senza chiave salta.
- **Mapillary** — foto a livello strada intorno a coordinate. Senza
  chiave salta.

**Strumenti esterni (installati da `install.sh`, passo 4):**

- **Maigret** — username su migliaia di siti, con scoperta alias.
  Esempio reale: `social maigret octocat --top-sites 10` → 3
  riscontri (GitHub, YouTube, GitHubGist). La prima esecuzione
  scarica il database dei siti (~18.000 siti) in `~/.maigret/`.
- **Sherlock** — username su ~400 siti. Esempio reale:
  `social sherlock octocat` → 86 riscontri in ~3 minuti. Il modulo
  importabile della versione 0.16.2 è `sherlock_project` (il comando
  resta `sherlock`).
- **theHarvester** — email e host di un dominio. Esempio reale:
  `threat harvester example.com` → 0 email del dominio.
  **Attenzione: `pip install theHarvester` NON funziona** (il
  pacchetto PyPI è fermo alla 0.0.1 del 2015 e non installa niente):
  `install.sh` lo installa da GitHub, tag 4.10.1 (serve `git`; il
  tag 4.6.0 romperebbe Maigret, il master richiede Python ≥ 3.14).
  Le email contate sono solo quelle del dominio cercato: l'email
  dell'autore nel banner di theHarvester non viene contata.

**Chiavi gratuite ancora da creare:** Tronscan, Mapillary
(abuse.ch già presente e verificata; SecurityTrails è a pagamento;
BscScan riusa la chiave Etherscan, ma la BNB Chain richiede un
piano Etherscan a pagamento). Le crei sui
siti dei provider e le inserisci con `osintr --setup` (o come
variabili d'ambiente), poi verifichi con `osintr --check-keys`.

---

### 3ter. Dieci nuove fonti gratuite (12 dicembre 2026, v0.4.0)

Dieci fonti aggiunte e verificate dal vivo prima dell'integrazione
(Hunter.io verificato fino alla risposta 401 senza chiave: la chiave
gratuita la crei tu, vedi sotto). Nove funzionano senza chiave; una
sola nuova voce nel wizard: `HUNTER_API_KEY` (ora 23 slot, 22 attive).
Tutte sono cablate nelle scansioni (dominio, email, società, persona,
username, wallet) e hanno un sottocomando dedicato. I pesi nel
verdetto sono in `VERDICT_RULES.md`.

**Senza chiave, già attive:**

- **Bitcoin (mempool.space)** — saldo, ricevuto/speso e transazioni
  recenti di un indirizzo BTC. Gli indirizzi Bitcoin (legacy `1...`,
  P2SH `3...`, bech32 `bc1...`, con controllo del checksum) ora sono
  riconosciuti come wallet nella scansione singola, come ETH/Tron.
  Informativo nel verdetto. Esempio:
  `python3 -m osintr threat bitcoin 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa`
- **GLEIF LEI** — entità legali mondiali per nome: ragione sociale,
  stato, giurisdizione, città/paese, data di registrazione. Cablato
  nello scanner società (sulla ragione sociale dal registro).
  Possibili omonimi; l'assenza di un LEI non prova nulla.
  `python3 -m osintr threat gleif "Google"`
- **ICIJ Offshore Leaks** — ricerca nei Panama/Pandora Papers e altri
  leak (Reconciliation API pubblica). Cablato negli scanner persona e
  società. **Attenzione omonimie:** solo un match forte (score ≥ 90)
  conta nel verdetto (**+15**, con avvertenza esplicita); comparire
  nei leak non prova un illecito (disclaimer ICIJ nel report).
  `python3 -m osintr threat icij "Societa Sintetica"`
- **RIPEstat** — per l'IP di un dominio: ASN, titolare della rete,
  prefisso annunciato, contatto abuse. Informativo: descrive la rete,
  non chi usa il sito ospitato.
  `python3 -m osintr threat ripestat 8.8.8.8`
- **HackerTarget** — reverse IP (domini sullo stesso IP) e host
  search (hostname noti di un dominio). Gratis con limite giornaliero
  per IP: se la quota finisce, errore in italiano e la scansione
  continua. Un IP condiviso (hosting/CDN) non prova proprietà comune.
  `python3 -m osintr threat hackertarget 8.8.8.8` ·
  `python3 -m osintr threat hackertarget esempio.com --hosts`
- **LeakCheck (breach email)** — in quali violazioni di dati è finita
  un'email, con fonti datate e tipi di campi esposti. Complementare a
  XposedOrNot (già presente): nel verdetto il segnale breach vale
  **+15 una sola volta** anche se entrambe confermano.
  `python3 -m osintr threat breach nome@esempio.com`
- **Hudson Rock (infostealer)** — email/username nei log di malware
  infostealer (credenziali rubate da macchine infette: **+20** nel
  verdetto, rischio compromissione, non un illecito del titolare);
  per un dominio, dipendenti/utenti infetti (**+10** se ci sono
  dipendenti infetti). Alcuni domini riservati/comuni vengono
  rifiutati dal servizio (400): è un limite del servizio, non un
  esito sul target.
  `python3 -m osintr threat hudsonrock nome@esempio.com` ·
  `--username` · `--domain`
- **Arctic Shift (archivio Reddit)** — post e commenti pubblici per
  username, con subreddit frequentati. Informativo; possibili
  omonimi. `python3 -m osintr social arcticshift nomeutente`
- **Metadati PDF locali** — autore, titolo, producer/creator, date e
  pagine da un PDF sul dispositivo, senza rete. Usa `pypdf` se c'è,
  altrimenti un parser integrato (solo libreria standard): su iSH
  funziona senza installare niente. I metadati sono dichiarati da chi
  ha prodotto il file: indizi, non prove. (Gli EXIF foto c'erano già:
  `media exif`.)
  `python3 -m osintr media pdf --file documento.pdf`

**Con chiave gratuita (da creare):**

- **Hunter.io** — email pubbliche di un dominio (pattern, organizzazione,
  indirizzi con confidenza). Richiede la chiave gratuita: crea
  l'account su hunter.io, copia la chiave da
  https://hunter.io/api-keys e inseriscila con `osintr --setup`
  (`HUNTER_API_KEY`), poi verifica con `osintr --check-keys`.
  Senza chiave il modulo resta dormiente (come SecurityTrails) e la
  scansione continua. La quota gratuita è piccola (poche ricerche al
  mese): se finisce, errore in italiano.
  `python3 -m osintr threat hunter esempio.com`

### 3quater. Fonti INT da dati pubblici (12 dicembre 2026, v0.5.0)

Secondo giro approvato da Giorgio ("aggiungi quelli fattibili"):
solo equivalenti leciti da dati pubblici delle discipline INT.
SIGINT, COMINT, ELINT vera, MASINT e HUMINT **non** sono integrabili
(servono intercettazioni, sensori, fonti umane e autorità statale).
Sei nuovi sottocomandi (74 totali), una sola nuova voce nel wizard:
`OPENCELLID_API_KEY` (ora 24 slot, 23 attive).

- **OpenSky (TRACINT voli)** — voli ADS-B pubblici per codice ICAO24
  o area, filtro callsign. Senza chiave, limiti giornalieri anonimi
  (429 in italiano se esauriti). Copertura da ricevitori volontari:
  aerei militari/privati possono mancare. Informativo.
  `python3 -m osintr geo flight --bbox 41.5,12.0,42.2,12.9` ·
  `--icao24 4ca242`
- **AIS navi (Open Waters)** — posizioni AIS pubbliche per area,
  MMSI o nome. Senza chiave (120 richieste/minuto, area anonima max
  100 gradi quadrati). Verificato: AISHub concede l'API solo a
  stazioni riceventi qualificate, VesselFinder/MarineTraffic sono a
  pagamento, aisstream.io chiude il 31 dicembre 2026. Copertura
  costiera parziale; nome/destinazione dichiarati dall'equipaggio.
  `python3 -m osintr geo vessel --bbox 37.5,-1.0,38.5,0.5` ·
  `--mmsi 224583000` · `--name MSC`
- **CISA KEV + EPSS (CTI)** — la CVE è nel catalogo USA delle
  vulnerabilità con sfruttamento attivo confermato? Con punteggio
  EPSS (probabilità di sfruttamento entro 30 giorni). Senza chiave.
  Cablato nello scanner dominio: sulle CVE già trovate da NVD/
  InternetDB, una CVE in KEV vale **+15 nel verdetto una sola volta**
  (da valutare: non prova che il sito sia vulnerabile/non patchato).
  `python3 -m osintr threat cve CVE-2021-44228`
- **SEC EDGAR (FININT)** — società quotate USA per nome e documenti
  recenti per CIK (10-K, 10-Q, 8-K...). Senza chiave, User-Agent
  dichiarativo come chiede la SEC. Cablato nello scanner società.
  Solo emittenti con obblighi SEC: l'assenza non prova nulla.
  `python3 -m osintr threat edgar Apple` · `--cik 320193`
- **Registri regolatori ESMA/CONSOB (prove concrete)** — registro
  interim MiCA di ESMA senza chiave: CASP autorizzati (430 righe) e
  entità non conformi (221 righe, la maggior parte decisioni CONSOB
  di oscuramento). Ricerca per dominio o ragione sociale; cablato
  negli scanner dominio e società. Presenza in lista nera = +40 nel
  verdetto; assenza CASP con servizi crypto ai clienti sul sito =
  +20 (dal 1 luglio 2026 l'autorizzazione MiCA è obbligatoria
  nell'UE; chi opera solo sul patrimonio proprio non ne ha bisogno:
  l'assenza da sola non prova un illecito).
  `python3 -m osintr threat regulators alfacripto.com`
- **Registro societario portoghese** — scheda gratuita eInforma per
  NIF (9 cifre, riconosciuto come target società PT, non telefono):
  denominazione, sede, CAE, anzianità, ultime modifiche. NON è la
  certidão permanente ufficiale e la scheda gratuita non mostra
  gerente, capitale né oggetto sociale (link di consultazione
  manuale nel JSON). Cablato nello scanner società (target NIF e
  P.IVA PT).
  `python3 -m osintr threat portugal 512345678`
- **Red flag di contenuto sito** — dalla homepage già scaricata:
  noindex/nofollow, area clienti/piattaforma, arbitraggio crypto,
  rendimenti garantiti (IT/EN/PT/ES). Finding WEB_NOINDEX +5,
  WEB_CLIENT_AREA +5, WEB_CRYPTO_ARBITRAGE +15,
  WEB_RETURN_PROMISE +20: singoli deboli, conta la combinazione.
- **Eurostat / INE (SOCINT)** — contesto territoriale ufficiale:
  popolazione, disoccupazione, pernottamenti turistici per paese o
  regione NUTS; serie INE Spagna per codice. Senza chiave.
  `python3 -m osintr geo stats --geo ES` · `--ine-serie IPC206449`
- **InSAR EGMS/HyP3 (deformazione suolo)** — velocità di movimento
  del terreno da Sentinel-1, in mm/anno. EGMS (Copernicus): link
  Explorer sulle coordinate e tile Ortho 100 km; il download dati
  richiede EU Login gratuito (service key CLMS in
  `~/.osintr/clms-service-key.json`, mai in chat) oppure scarichi il
  CSV dall'Explorer e lo analizzi in locale: punti vicini, statistiche
  e serie temporale, lettura in streaming adatta a iSH.
  `python3 -m osintr geo insar --coordinate "38.2699,-0.7126"` ·
  `--egms-csv EGMS_L2B_....csv --radius-m 1000` · `--format json`
  HyP3 (NASA ASF): InSAR on-demand in cloud, account Earthdata
  gratuito, 8.000 crediti/mese, prodotti 14 giorni, job pubblici.
  Credenziali solo in ambiente `EARTHDATA_USERNAME` /
  `EARTHDATA_PASSWORD`; invio solo con `--hyp3-submit` e due
  `--granule` Sentinel-1 SLC, stato con `--hyp3-job ID`. Senza
  credenziali dormiente con istruzioni. Limiti: LOS non è verticale
  pura, nessun punto = assenza di misura (decorrelazione), non suolo
  stabile; il movimento non prova da solo un danno.
- **TECHINT ampliato** — circa 35 nuove firme tecnologie (Next.js,
  Laravel, Django, LiteSpeed, Akamai, Intercom, Matomo, Sentry,
  hCaptcha, Klarna...) rilevate da header/cookie/meta generator/HTML
  già raccolti dallo scanner dominio: nessuna richiesta aggiuntiva,
  finding informativi con evidenza.
- **OpenCelliD (celle telefoniche)** — posizione stimata dell'antenna
  per MCC/MNC/LAC/CID o celle in area. Richiede chiave gratuita con
  registrazione su opencellid.org: crea l'account, copia la chiave e
  inseriscila con `osintr --setup` (`OPENCELLID_API_KEY`), poi
  verifica con `osintr --check-keys`. Senza chiave dormiente.
  Coordinate dell'antenna crowd-sourced, mai di un telefono/persona.
  `python3 -m osintr radio opencellid --mcc 222 --mnc 1 --lac 1 --cid 1`

---

## 4. Come leggere un report

### Livelli di rischio: cosa significano

Ogni report raccoglie dei **finding** (evidenze o limiti). Ogni finding
ha una **severità** (`critical`, `high`, `medium`, `low`, `info`), una
**confidenza** (`high`, `medium-high`, `medium`, `low`) e un **tipo**:
`fact` (fatto), `interpretation` (interpretazione) o `limit` (limite
della fonte o dei dati).

Il **livello di rischio complessivo** del target è una sintesi euristica
(`osintr/domain/findings.py`, funzione `assess`): il punteggio è la
somma, su tutti i finding tranne i `limit`, di
**peso severità × peso confidenza**.

| Severità | Peso | | Confidenza | Peso |
|---|---|---|---|---|
| critical | 5 | | high | 1,0 |
| high | 3 | | medium-high | 0,8 |
| medium | 2 | | medium | 0,6 |
| low | 1 | | low | 0,3 |
| info | 0 | | | |

Soglie del livello complessivo:

- **critical**: punteggio ≥ 12, oppure almeno 2 finding `critical` con
  confidenza alta;
- **high**: punteggio ≥ 7, oppure almeno 1 finding `critical` con
  confidenza alta;
- **medium**: punteggio ≥ 3;
- **low**: sotto 3.

Esempio anonimizzato (dati sintetici): nel PDF di rete rigenerato, qzxbank risulta
**MEDIUM** con 3 dei 4 finding originali; anche aggiungendo il finding
dei cookie il punteggio sarebbe 6,9, sotto la soglia HIGH di 7,0
(vedi § 6). **Il punteggio è euristico**: va sempre letto insieme alle
evidenze citate, e la decisione finale spetta a chi analizza. I finding
di tipo `limit` non alzano il punteggio: segnalano solo ciò che non si
è potuto verificare.

### Il verdetto: PULITO / DA VERIFICARE / SOSPETTO / ALTO RISCHIO

Oltre al livello di rischio, ogni report ha ora un **verdetto** con
punteggio (0–100) e ragioni in chiaro che citano le evidenze
(`osintr/analysis/verdict.py`, regole in `VERDICT_RULES.md`):

- **PULITO**: nessun segnale di rischio nelle fonti consultate **e**
  controlli decisivi eseguiti e puliti (es. VirusTotal 0 malevoli,
  nessun breach, società ATIVA, OFAC verificato). Anche un solo
  segnale di rischio impedisce il PULITO: il verdetto scende a
  DA VERIFICARE con il segnale in chiaro tra le ragioni;
- **DA VERIFICARE**: dati insufficienti per giudicare — è il verdetto
  onesto quando le fonti decisive sono in errore o saltate;
- **SOSPOTTO**: segnali di rischio deboli/moderati;
- **ALTO RISCHIO**: segnali forti (es. match OFAC, VirusTotal
  malevolo, società BAIXADA/INAPTA).

Il verdetto si basa solo sulle evidenze raccolte: non inventa dati.
Una persona non è mai PULITA (omonimia: un nome da solo non identifica
nessuno). Il verdetto è nel JSON del target, nel TXT, nel Markdown e
nella tabella del PDF di rete.

**I finding di sito contano nel verdetto.** Ogni codice di finding
del sito ha un peso documentato in `VERDICT_RULES.md` (es.
`ENT_NO_ENTITY` — nessun soggetto giuridico dichiarato — 25 punti;
`WEB_HEADERS_MISSING` e `WEB_COOKIES` 3 punti ciascuno). Il verdetto
viene ricalcolato quando i finding di sito vengono persistiti e ogni
volta che un report viene scritto o mostrato (JSON, TXT, Markdown, PDF
di rete), così il giudizio in testa al report non resta fermo al
punteggio calcolato prima del loro arrivo. Se i finding di sito mancano
(sito non raggiunto o analisi non eseguita), il verdetto lo dice come
copertura insufficiente, non come assenza di rischio.

### Correlazioni: FORTE e DA VERIFICARE

Nel rapporto di rete i collegamenti tra target sono di due tipi:

- **FORTE** (arco continuo nella mappa della rete): due o più target
  condividono un identificatore concreto — stesso CNPJ, stesso wallet,
  stesso telefono, stesso IP. Esempio verificato: il telefono
  **+558540000001** risulta collegato FORTE a **123 EXEMPLO
  PARTICIPACOES LTDA** e a **QZX LOTTERIA EXEMPLO SPE LTDA**.
- **DA VERIFICARE** (arco tratteggiato): collegamento debole, da
  confermare con altre fonti — ad esempio hosting o IP condiviso, o un
  nome di persona (un nome da solo è evidenza debole: possibile
  omonimia, un nome non è un elemento infrastrutturale).

Regola d'oro (da `LIMITS.md`): **le correlazioni non sono prove**.
Hosting condiviso, IP condivisi, certificati condivisi e semplice
co-occorrenza in un grafo non dimostrano proprietà comune. Un
collegamento richiede evidenze documentate e fonti indipendenti.

### Cosa significa "non verificato" / "skipped"

Quando un report dice che una fonte è saltata o un dato è "non
verificato", di solito è uno di questi casi:

- **chiave non configurata**: il connettore è saltato e non ha fatto
  alcuna chiamata di rete (vedi § 2);
- **errore del provider**: il messaggio in italiano spiega il motivo
  (crediti esauriti, servizio dismesso, chiave non valida, sovraccarico
  temporaneo) e il testo grezzo resta in `dettaglio_tecnico` nel JSON;
- **fonte senza dati**: nel PDF di rete lo stato delle fonti deriva
  dalla presenza effettiva dei dati, non da un flag: una fonte con dati
  parziali (es. Shodan ok, Censys/Netlas in errore) risulta "dati
  parziali";
- **evidenza debole**: un nome di persona, un geotag (evidenza debole,
  affidabilità 0,3; una città dichiarata in bio vale 0,1), una
  corrispondenza di nome con possibile omonimia — nel report è scritto
  esplicitamente.

### Dove finiscono i risultati

- **JSON** per ogni target in `./osint_reports` (o nella cartella di
  `--output`): contiene tutti i dati grezzi, i finding, la provenienza
  della sintesi AI (`provider` + `model_used`) e gli errori dei
  provider in italiano. È la fonte da cui si rigenerano i report.
- **Markdown** leggibile con `--report <file.json>`.
- **PDF tecnico-forense** con `--pdf` (solo domini, richiede reportlab).
- **PDF di rete** con `--pdf-network` (con `--targets`, richiede
  reportlab): copertina, indice con numeri di pagina reali, mappa
  della rete, fonti citate per ogni affermazione di rischio.

---

## 5. Triangolazione e movimenti: solo con autorizzazione

`radio triangulate` e `movement reconstruct` lavorano
**solo su dati già in possesso legittimo** (consenso, ordine
dell'autorità, caso forense autorizzato, dispositivo proprio) e
**rifiutano** se manca anche uno solo tra autorizzazione esplicita,
riferimento al caso e provenienza dei dati. Il risultato è sempre una
**stima di zona con incertezza**, mai una posizione esatta; la
ricostruzione dei movimenti non colma i gap con ipotesi e non inferisce
abitudini, domicilio o identità oltre i dati forniti. Ogni operazione
viene registrata in un audit log.

```sh
python3 -m osintr radio triangulate --tower 222,1,12345,45.4642,9.19,-85 --authorized --case-ref CASE-001 --provenance "dataset autorizzato"
python3 -m osintr movement reconstruct --file posizioni.json --authorized --case-ref CASE-001 --provenance "dataset autorizzato"
```

Da un file di geotag (città + data/ora) si ricava `posizioni.json`:

```sh
python3 -m osintr movement from-geotags --file geotags.json --output posizioni.json
```

Il geocoding usa una tabella interna offline di 50 città (coordinate
del centro, raggio documentato); una città non trovata dà errore
chiaro, **mai coordinate inventate**. Nominatim solo con
`--geocoder nominatim` esplicito (rete).

---

## 6. FAQ e risoluzione dei problemi

### "Gemini: ERRORE — sovraccarico" / 503

È un **sovraccarico temporaneo di Google**, non un problema della
chiave. Lo strumento ritenta da solo: primo giro su tutti i modelli
con 1 s di attesa tra un modello e l'altro, poi — solo per i fallimenti
transitori (429/500/502/503/504 o errore di rete) — un secondo giro
dopo 5 s, con attesa raddoppiata. Il messaggio dice "riprova tra
qualche minuto". Se falliscono tutti i provider, la catena passa a
Groq e poi a OpenRouter; se falliscono tutti e tre, il report lo dice
in italiano chiaro. Nella scansione QZX l'analisi era fallita in 2
scansioni su 13 proprio con 503 su tutti i modelli e senza retry: ora
il retry c'è.

### "Netlas: quota esaurita"

Il piano Community gratuito di Netlas permette 50 richieste al giorno:
oltre, l'API risponde 429 e il report mostra "Quota Netlas esaurita".
Soluzioni: riprovare il giorno dopo, passare a un piano a pagamento su
app.netlas.io, oppure rimuovere la chiave con `osintr --setup`
digitando `rimuovi` quando ti chiede `NETLAS_API_KEY` (INVIO mantiene,
un valore nuovo sostituisce). Senza chiave il connettore viene saltato
e la scansione continua con le altre fonti. Netlas ha sostituito
ZoomEye il 12 dicembre 2026 (crediti gratuiti ZoomEye esauriti).

### "Censys dismesso" / Censys non risponde

**Censys Legacy Search è stato dismesso il 30 settembre 2026.**
Il messaggio italiano nel report lo segnala. Per usare di nuovo
Censys: accedi a https://accounts.censys.io → Impostazioni →
Personal Access Tokens → crea un nuovo token (viene mostrato una sola
volta) → `osintr --setup` alla voce `CENSYS_API_TOKEN` → verifica con
`osintr --check-keys`. Attenzione: con il piano gratuito della nuova
piattaforma la ricerca via API richiede un piano a pagamento (Starter);
solo la consultazione di un singolo asset è gratuita. Se hai solo un
account gratuito, Censys resterà in errore anche con il nuovo token:
usa Shodan o Netlas per porte e servizi. Censys è comunque un
servizio **a pagamento**: se non hai un piano attivo, lascia la chiave
non impostata e il connettore viene saltato.

### "Modello Gemini non disponibile" / 404 su gemini-2.5-flash

`gemini-2.5-flash` è stato **ritirato per le chiavi nuove**: l'API
risponde 404 ("no longer available to new users", verificato il
10 dicembre 2026 con la lista modelli reale; Google raccomanda
`gemini-3.5-flash-lite` al suo posto). Il primo modello provato ora è
`gemini-3.5-flash-lite`, seguito da `gemini-3.5-flash`,
`gemini-3.7-flash`, `gemini-3.8-flash` e `gemini-3.6-flash`. Se un
modello non esiste, lo strumento prova il successivo in lista. La
lista si sovrascrive con la variabile d'ambiente `GEMINI_MODELS`
(nomi separati da virgola).

### "Llama non trovato" / 404 su Groq

I modelli Llama (`llama-3.3-70b-versatile`, `llama-3.1-8b-instant`)
sono stati **dismessi per i piani gratuiti Groq il 16 agosto 2026**
(la chiave risponde 404 `model_not_found`, verificato live il
10 dicembre 2026). I default ora sono `openai/gpt-oss-120b` e
`openai/gpt-oss-20b`. La lista si sovrascrive con `GROQ_MODELS`
(`OPENROUTER_MODELS` per OpenRouter).

### `--gemini-test` / `--ai-test` falliscono sul VM di lavoro

**È un limite dell'ambiente, non delle chiavi.** Il VM esce tramite
proxy e la guardia anti-SSRF del client HTTP del progetto rifiuta gli
indirizzi risolti dal DNS del proxy (`generativelanguage.googleapis.com`,
`api.groq.com` e `openrouter.ai` risolvono in `198.18.x.x`). Le chiavi
sono valide (verificate con chiamate dirette il 10 dicembre 2026:
Groq OK in 0,6 s, OpenRouter OK in 2,0 s, Gemini OK sul dispositivo di
Giorgio in 13,4 s). **Dal 10 dicembre 2026 c'è il supporto proxy
opt-in**: imposta `OSINTR_HTTP_PROXY="http://<indirizzo-proxy>:8080"`
e il client usa il proxy solo per gli host dei provider (allowlist
chiusa di 56 host, vedi `LIMITS.md`), mai per i target di scansione;
la guardia anti-SSRF resta attiva per tutto il resto. In alternativa
**la verifica live va fatta sul tuo dispositivo**, dove la rete è
diretta: atteso `Gemini: OK`, `Groq: OK`, `OpenRouter: OK`.

### "Chiave non valida" / 401

Il 401 ferma tutto subito, senza retry: la chiave è sbagliata,
revocata o scaduta. Reinseriscila con `osintr --setup` (controlla di
non aver copiato spazi o andate a capo: il wizard li toglie da solo).
Per Instagram, il `sessionid` **scade**: va rinnovato dopo un nuovo
login.

### Il PDF di rete "perde" dei finding / qzxbank MEDIUM invece di HIGH

**Nelle scansioni nuove non succede più**: ora tutti i finding di sito
vengono salvati nel JSON del target (`persist_site_findings`) e la
rigenerazione offline li rilegge come autoritativi. Il problema
riguardava solo i dati QZX già raccolti: i cookie Wix visti dal vivo
non erano in nessun JSON, quindi nel PDF rigenerato qzxbank risulta
MEDIUM (3 dei 4 finding originali). Onestà sui numeri: anche con il
finding cookie il punteggio sarebbe 6,9, sotto la soglia HIGH di 7,0.

### Un telefono non risulta collegato a una società

**Corretto il 10 dicembre 2026**: i telefoni ora sono normalizzati
(solo cifre, forma canonica con prefisso 55 per i numeri brasiliani) e
confrontati con i campi telefono dei registri (`ddd_telefone_1`,
`telefone_1`); i numeri segnaposto sono esclusi. Il telefono
+558540000001 ora risulta collegato FORTE a 123 EXEMPLO PARTICIPACOES
LTDA e QZX LOTTERIA EXEMPLO SPE LTDA. Se con dati nuovi un collegamento
manca ancora, controlla nel JSON che il numero e i campi del registro
siano presenti: la correlazione lavora solo sui dati salvati.

### `--check-keys` dice "chiave non impostata" ma l'hai inserita

Controlla il nome esatto della variabile: per Gemini il codice usa
`GOOGLE_API_KEY` (non `GEMINI_API_KEY` — il controllo è stato allineato
il 10 dicembre 2026). Ricorda che l'ambiente vince sul file e che il
file di configurazione non viaggia con lo zip: su un'altra macchina le
chiavi vanno inserite di nuovo.

### Il PDF non si genera / i test PDF vengono saltati

Serve `reportlab`: senza di esso `--pdf` e `--pdf-network` non possono
generare il PDF e i test di rendering vengono saltati (23 test saltati
nel Python di sistema). Il resto dello strumento funziona con la sola
libreria standard.

### La scansione è lenta o si ferma su un provider

Usa `--no-analyze` per saltare la sintesi AI (la parte più lenta) e
`--pdf-no-discover` per non leggere gli endpoint/pagine citati dal sito
(meno richieste, meno indirizzi trovati). Un provider in errore non
blocca la scansione: viene segnalato nel report e si va avanti con le
altre fonti.

---

## 7. Per saperne di più

| Documento | Contenuto |
|---|---|
| `README.md` | Panoramica tecnica, architettura, moduli, test, cronologia delle modifiche |
| `PROVIDER_KEYS.md` | Dettaglio di tutte le 21 chiavi attive, connettori senza chiave, test con mock |
| `GEMINI_TEST.md` | Nota operativa su `osintr --gemini-test` e sull'esito della verifica live |
| `LIMITS.md` | Limiti d'uso dello strumento (da leggere prima di usarlo) |
| `MCC_MNC_VERIFICATION.md` | Verifica delle tabelle MCC/MNC |
| `OSINTR-ampliamento-report.pdf` | Report riassuntivo dell'ampliamento (moduli, test, limiti, prossimi passi) |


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

> v0.18.40: Provider IA cascata in gara parallela; fix CI.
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
