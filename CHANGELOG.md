# Changelog

## 0.18.11 — 2026-12-15
Fixture e documentazione anonimizzate: rimossi da codice, tests, script, docs, esempi e PDF nomi/siti/persone e identificatori dei casi di prova reali; sostituiti con entita' sintetiche equivalenti (checksum validi per CNPJ/NIF/IBAN/wallet, score e comportamento preservati). Test live su target pubblici generici. Nuovo guard tests/test_no_real_identifiers_01811.py: scan pacchetto/nomi file/PDF contro hash SHA-256 di identificatori noti, senza valori reali leggibili nel test.

## 0.18.10 — 2026-12-15
Ponte nome/marchio -> registro Brasile (v0.18.10): lo scanner nome societa' interroga la ricerca pubblica gratuita Casa dos Dados sulla base aperta Receita Federal (POST api.casadosdados.com.br/v5/public/cnpj/pesquisa, filtro nome_empresa, senza chiave; verificata live 2026-12-15). Candidati CNPJ accettati in cascata solo con match forte (ragione sociale/nome fantasia contiene tutti i token del nome, o match esatto); totale ambiguo >20 senza match esatto, match deboli e nomi generici restano dichiarati degraded/skipped con motivo, nessun CNPJ inventato e nessuna omonimia scansionata. Varianti LOTTERIA/LOTERIA provate; ATIVA prima, poi senza filtro situazione. La scheda completa (soci, telefono) arriva dalla cascata sul CNPJ via BrasilAPI/Minha Receita; soci riscoperti in piu' societa' salgono in coda e il tetto per tipo si applica alla selezione. Flag coverage societa' allineato (fonti decisive web_search/brazil_name_search, degraded = copertura insufficiente). Mappa PDF di rete: archi di provenienza pivot (blu puntinato, con lista) distinti dalle correlazioni. Regressione tests/test_brazil_name_bridge_01810.py.

## 0.18.9 — 2026-12-15
Cascata senza rumore: dorking mention/review, JS/link esterni, URL storici e urlscan non generano target salvo stesso registrable, brand distintivo o analytics condiviso; da dorking solo identificatori forti citati. Acronimi brevi non distintivi: ICIJ richiede tipo Entity/Officer/Intermediary, match forte e nome completo, dedupe; match debole nessun nodo e nessun +15. Priorita' per profondita' (username verificato depth1 prima dei deboli depth2). Verdetto rete ponderato solo su rami pertinenti. Dorking vuoto degraded. Schema HTML principale solo pertinenti, skipped/discarded separati. Regressione tests/test_pivot_noise_0189.py.

## 0.18.8 — 2026-12-15
Relevance gating cascata pivot (fix screenshot v0.18.7: da un marchio generico tipo "QZX CLUB" la cascata scansionava club omonimi a Barbados/Malta da match ICIJ sul solo token CLUB). Candidati societa' da fonti deboli (ICIJ/GLEIF/EDGAR/regolatori/sanzioni/dorking/darkweb/Telegram-search/tool esterni non alta, walker incluso) entrano in coda solo con token distintivo condiviso col contesto (target, antenati nella cascata, marchi/ragioni sociali strutturate; match composto tipo QZX dentro QZXLOTERIA), oppure token generici + paese coerente, oppure dominio/identificatore collegato, oppure nome esatto con score forte/sanzioni. Omonimie deboli scartate con motivo in discarded_entities (token generici condivisi, paese candidato vs contesto); domini/CNPJ dello stesso record omonimo non entrano. Registro/partner/linked/WHOIS/Hunter/Telegram-title restano esenti (fonte strutturata): societa' reali da CNPJ/partner mai perse. Regressione tests/test_pivot_relevance_0188.py con nomi screenshot, paese coerente e cascata completa seed->marchio->CNPJ->partner.

## 0.18.7 — 2026-12-15
Cascata pivot vera (fix dominio parcheggiato che pivotava solo sottodominio/variante): estrazione completa dalle sezioni strutturate rilevanti — Telegram handle+titolo marchio come nuovo tipo `company_name` (scanner dedicato, dorking CNPJ/contatti, registry prior, wiring CLI/grafo/export/caps/priorita'; forma giuridica riconosciuta anche da CLI), WHOIS/Hunter organizzazione, Hunter/theHarvester, social_profile_pivot e contatti scoperti annidati (email su provider gratuiti incluse, dominio provider scartato con motivo), JS/link esterni non infrastrutturali, dorking/darkweb con identificatori validati (CNPJ checksum, IBAN mod-97, wallet, telefoni, domini), registry_pivot linked_targets/domain_links, domain_pivot societa' dichiarata, registri con ragione sociale/nome commerciale scansionabili e soci persone giuridiche con CNPJ (CPF mascherato scartato con motivo), IBAN strutturati, tutte le controparti e cluster wallet (niente tetto interno top-5). Mai raw_sources/segreti/HTML grezzo/sintesi AI. Priorita' forti/societa' prima, amministratori prima dei soci generici (rank), tetti per tipo piu' generosi. Schema pivot: `discarded_entities` + `queue_stats` accanto a discovered/skipped, tutti con motivo; render tree elenca saltati e scartati; modello HTML porta `pivot_queue` completa e dichiara eventuali troncamenti grafo. Triage CodeQL (14 alert residui v0.18.6, elenco puntuale non accessibile dall'ambiente: triage per classe in CODEQL_TRIAGE.md, nessuna soppressione): veri positivi corretti decompressione OOXML/PDF limitata e DTD mai parsate, raster COG solo https remoto. Test: tests/test_pivot_cascade_0187.py (fixture sintetica seed parcheggiato -> marchio/handle -> CNPJ -> telefono/amministratore/email/wallet/IBAN -> nuovi target, depth/max/budget/tetti con motivi), tests/test_regression_0187_codeql_triage.py.

## 0.18.6 — 2026-12-14
Idee Feed inserite (concetti generici, implementazione originale; fonti MIT verificate in NOTICE): correlazioni provvisorie con revisione citata — ogni match ha review.status=provisional, identity_assertion=false, citazioni per target, gruppi di fonti indipendenti e cosa confermerebbe/refuterebbe; identificatore uguale non prova stessa identita'/organizzazione. Errore anti-bot/blocco separato dal verdetto: coverage.source_outcomes classifica ok/skipped/error_blocked/error_rate_limit/error_auth/error_network, blocked_sources esplicite, errore mai punti di rischio ne' prova di assenza, PULITO resta vietato con copertura insufficiente. Checklist gh secure in GH_SECURE_CHECKLIST.md (non applicata: branch protection impatterebbe i push diretti). Regressione tests/test_regression_0186_feed_review.py.

## 0.18.5 — 2026-12-14
Fix CI: test scanner dominio ermetici. GreyNoise senza chiave risultava "ok" in CI e skipped/error in locale perche' i test con HTTP fittizio usavano ancora resolver DNS/TLS/processi reali di default: in CI example.com risolve su IP globale e GreyNoise keyless riceveva il 404 del fake (IP non osservato = ok). Ora doppi ermetici condivisi `hermetic_infrastructure_kwargs` in `osintr/testing/fakes.py` (DNS vuoto, host/TLS/zone-transfer disabilitati, FakeRunner) in tutti i test che scansionano domini con HTTP fittizio, asserzione GreyNoise skipped deterministica senza chiamate, audit statico e regressione `tests/test_regression_0185_hermetic_ci.py` con DNS CI simulato. Nessun cambio di comportamento delle scansioni reali.

## 0.18.4 — 2026-12-14
Fix CI Python 3.10: timestamp ISO con suffisso Z e offset compatti (+0000/+02) ora parsati anche su 3.10 tramite helper condiviso `osintr/domain/timeparse.py` (movement, geotag, crosscheck, collection, EXIF, mappa movimenti; `datetime.fromisoformat` li accetta solo da 3.11). Date meteo/STAC troncate a YYYY-MM-DD. Test install ermetici: il python finto delega a `sys.executable` della matrice CI, non al python3 di sistema del runner, e `PYTHONNOUSERSITE=1`. Conteggio chiavi note verificato coerente (24 config / 23 attive / catalogo doctor-live). Regressione `tests/test_regression_0184_py310_ci.py`. Nessun cambio di comportamento delle scansioni.

## 0.18.3 — 2026-12-14
Fix CI export pubblico: fixture sanitizzate coerenti (identificatori, NIF sintetico valido, target banca-esempio), versioni dinamiche nei test, test install offline senza pip reale per librerie opzionali, rimozione dati reali residui dai fixture pubblici. Nessun cambio scansioni.

## 0.16.0 — 2026-12-13
Tutto insieme, completezza prima: fonti reverse_ip/HackerTarget deduplicate
(una chiamata, quota italiana, riuso dichiarato), GreyNoise 429 specifico,
TLS retry IPv4/IPv6 ed errori specifici, media non-JPEG skip per file.
Verdetto calibrato banda ESEMPIO reale: cripto-esempio 66->56 SOSPETTO forte,
lotteria-esempio 49->44, banca-esempio 32; breakdown finding_contributions con
raw/counted/group/duplicate_or_cap_reason, cap regolatorio crypto 30,
typosquat graduato, DOM_YOUNG 5. install theHarvester fallback diretto
Alpine musl/Python>=3.14 senza errore rumoroso.
Nuovo: case compare, watch alerts locali (nessun invio), PDF forense
singolo --forensic-pdf, dataset crypto-labels locale validato/fonti
pubbliche dichiarate/update esplicito, plugin opt-in default disabled
manifest/permissions/timeout/subprocess isolato/esempio offline.
Limiti: plugin non sandbox OS completa; liste OFAC/EU/UK conversione
manuale schema v1; geo CSV reale e pubblicazione esclusi.

## 0.15.7 — 2026-12-13
Fix installazione theHarvester 4.10.1 su Alpine/iSH-AOK Python 3.14:
playwright==1.58.0 puo' non avere distribuzione (osservate 1.65+).
install.sh prova prima installazione standard, poi fallback dichiarato
Playwright compatibile >=1.58,<2 senza browser, dipendenze runtime
esplicite e theHarvester --no-deps; verifica import theHarvester.__main__
e comando theHarvester --help. osintr usa email/host, non screenshot.
Audit pin optional: versione pyproject allineata, soupsieve/dateutil
vincolati. Fallimento fallback dichiarato, scansioni continuano.

## 0.15.6 — 2026-12-13
Fix urgente NameError local_rt in scansione singola e banda --targets
(evidence bundle usava runtime pivot non definito): ora runtime corretto
in single/targets, local_rt solo nel pivot dove e definito. Audit statico
nomi/runtime e regressioni mock complete single/targets/pivot/evidence/AI.

## 0.15.5 — 2026-12-13
Pivot sottodomini completo come dominio (nessuna scansione leggera):
timeout sottodomini 600s, budget pivot default 3600s configurabile,
snapshot parziali persistiti durante scansione e recuperati a timeout
con sezioni completate, runtime separato per worker con cache HTTP
condivisa, retry prudente una volta su errori transitori per fonte,
correlazione debole seed-sottodominio dichiarata non proprieta'.
Pin soupsieve>=2.6,<3 e python-dateutil>=2.8.1,<4.

## 0.15.4 — 2026-12-13
Patch da screenshot installazione iSH-AOK: install.sh crea
`/tmp` (o fallback progetto dichiarato) prima di venv/pip/log, cosi'
maigret/sherlock/theHarvester non falliscono piu' per log mancante;
errori pip reali di tool e librerie opzionali (networkx incluso)
mostrati con ultime righe e codice, import verificato dopo install;
tool/librerie gia' presenti non reinstallati. beautifulsoup4 ora con
soupsieve (solo pezzi mancanti) in install.sh, doctor, optional libs
e pyproject: niente UserWarning bs4. Correlazioni persona deduplicate
stesso valore/target: Socio/Amministratore assorbono il generico Nome
persona, tipo piu' specifico e provenance unite. Regressioni
tests/test_regression_0154.py. Nessun update-file/auto-update.

## 0.15.3 — 2026-12-13
Correzioni da prova sul dispositivo v0.15.2 (CNPJ riconosciuti ma BrasilAPI
irraggiungibile, correlazioni 0; --ai-advanced Gemini schema invalido
senza fallback; lotteria-esempio fast score 27). HTTP generale: IPv4 prima
di IPv6 conservando fallback, ricerca IPv4 via DoH A se DNS di sistema
restituisce solo IPv6, errore specifico per famiglia/Errno 113.
Registro CNPJ: retry BrasilAPI su rete/429/5xx, fallback pubblico
Minha Receita (GET minhareceita.org/{cnpj}, stesso schema Receita
Federal, senza chiave) dichiarato in fonte/note/metadata, cache
registro 24h e stale-if-error dichiarata se entrambi irraggiungibili;
se falliscono tutti, messaggio specifico e correlazioni da registro
non calcolabili, nessun dato inventato. IA: schema invalido passa al
provider successivo (Gemini -> Groq -> OpenRouter) per advanced,
entita' e pivot; parsing JSON/markdown tollerante, alias schema,
citazioni stringa e confidenza percentuale normalizzati;
provider_tentati registrato senza chiavi. Verdetto fast lotteria-esempio
verificato coerente: finding 33 (opacita' legale cap 25 + WEB_NOINDEX
8) + typosquat 4 - fiducia max 10 = DA VERIFICARE 27, copertura fast
insufficiente/non confrontabile; aggiunto score_breakdown e dettaglio
finding nelle ragioni. Regressioni tests/test_regression_0153.py.

## 0.15.2 — 2026-12-13
Progresso pivot con wording pulito sul tempo residuo stimato.
`--fast` dichiara in `performance.skipped_sources` e
`verdict.coverage` tutte le fonti saltate, `comparable_to_full=false`
e verdetto non confrontabile con full; se sono saltate fonti che
possono produrre finding decisivi (additional_pages, discovered_*,
domain_surface, exposures, historical_urls, js_analysis) copertura
insufficiente esplicita, `insufficient_data=true` e niente PULITO.
Nuovo opt-in `--ai-advanced`: una chiamata sulla catena Gemini ->
Groq -> OpenRouter con fallback, output strutturato separato
`ai_insights.advanced` (confronto fonti/contraddizioni, risoluzione
entita'/omonimie, prossimi pivot motivati, controllo qualita' report,
sintesi caso), citazioni a target/fonte/finding validate contro le
evidenze reali e citazioni inventate rimosse; nessuna modifica a
score/verdetto/correlazioni/coda pivot, provider falliti non bloccano
la scansione. Regressioni tests/test_regression_0152.py.

## 0.15.1 — 2026-12-13
Correzioni da prova ESEMPIO completa: CNPJ 14 cifre senza formattazione
riconosciuti con checksum prima del telefono (6 CNPJ ESEMPIO testati) ed
estratti dal contenuto solo se checksum valido. Correlazioni da
registro societario completo (telefono, email, soci, indirizzo,
ragione sociale/nome commerciale, dominio/homepage, CNPJ normalizzato
e societa scoperta dal sito) con forza, provenienza per target e
motivo; soci/indirizzo deboli per omonimia/uffici condivisi.
Calibrazione verdetto: opacita legale correlata cap gruppo 25,
AbuseIPDB ridotto su IP CDN/hosting condiviso, IntelligenceX per
numero/tipo bucket, duplicati INF_* rimossi. Fixture: lotteria-esempio.com
SOSPETTO 41 (non ALTO RISCHIO 76), cripto-esempio.com DA VERIFICARE 1 con
1 hit WHOIS +2. Errori HackerTarget/additional_pages/archived_homepage
deduplicati con messaggi italiani unici. Regressioni
tests/test_regression_0151.py.

## 0.15.0 — 2026-12-13
Correttezza prima della velocita' (correzione richiesta): default full
completo, timeout lunghi mantenuti (seed pivot 600s, altri 240s,
fonte dominio 180s), nessuna deadline rigida e nessun taglio fonti
decisive. Fonti dominio indipendenti in parallelo prudente con
timeout per fonte, profilo tempi in report (`performance`,
`elapsed_seconds` per fonte, fonti lente/pending nominate nel
progresso pivot), snapshot iniziale/parziale sempre disponibile.
`--fast` opt-in salta solo arricchimenti opzionali dichiarati;
`--full` esplicito. Cache HTTP SQLite persistente riusata tra
run/versioni/nodi pivot. Verdetto: fiducia non azzera segnali
concreti (typosquat resta score >=1), snapshot vecchio senza red
flag non cancella segnali attuali ne' prova PULITO. Regressioni
tests/test_regression_0150.py.

Storia sintetica delle versioni. Le date sono quelle di consegna
all'autore; il dettaglio tecnico e' in `OSINTR-ampliamento-report.pdf`.

## 0.14.4 — 2026-12-13
Fallback homepage archiviata da prova iPhone (curl cripto-esempio/www
timeout, example.com Cloudflare 200: blocco/limitazione specifica
sito/IP, non rete iSH): se homepage diretta timeout o HTTP
401/403/429/503, prova snapshot Wayback piu' recente, poi DOM di
scansione urlscan pubblica gia' esistente (mai nuova scansione, mai
evasioni Cloudflare). Red flag solo su contenuto archiviato, finding
ARCHIVED_WEB_* separati con fonte/data/eta', peso ridotto per eta'
(50% <=90 giorni, 40% <=1 anno, 30% <=2 anni, 25% oltre), CASP
assente da archivio +10/+5 invece di +20; snapshot non prova il
contenuto attuale e impedisce PULITO. Evidence bundle include
archived_homepage.html/.json con fonte/data/hash se diretto assente.
Regressioni tests/test_regression_0144.py.

## 0.14.3 — 2026-12-13
Ottimizzazione iPhone da prova v0.14.2 (seed partial 600s, homepage
timeout, verdetto 0): homepage/red flag, favicon, regolatori,
varianti e robots in parallelo all'inizio (max 4 worker), collect
in ordine di completamento; snapshot parziale con finding sito
subito. http_fingerprint: fallback dichiarato https apex, https
www, http apex, niente retry a cascata (prima fino a 12 tentativi
da 15s); client scansione timeout 10s retries 0; IPv4 prima di
IPv6 (Errno 113 iSH) max 4 indirizzi; TLS timeout 8s.
Regressioni tests/test_regression_0143.py.

## 0.14.2 — 2026-12-13
Timeout pivot da prova iSH-AOK depth1: seed/depth0 600s, target
successivi 240s, budget totale 1500s; --target-timeout esplicito
imposta i successivi e seed almeno 600 (0 disattiva). Progresso
per fonte dominio con elapsed e heartbeat pivot ogni 15s. Snapshot
parziale dopo ogni fonte: al timeout report salvato con sezioni
completate, nodo partial e verdetto provvisorio, non 0 target se
esistono dati; checkpoint resume solo per nodi completi.
Regressioni tests/test_regression_0142.py. Nuovo COMANDI.md completo (91 sottocomandi, combinazioni, PDF/OFAC, limiti/tempi/output), linkato da README/GUIDA e verificato contro parser/help.

## 0.14.1 — 2026-12-13
Correzioni da prova reale pivot cripto-esempio su iSH-AOK: tetto fiducia
10 punti (cripto-esempio SOSPETTO 45 dalla fixture anonimizzata, non DA VERIFICARE 4),
red flag homepage conteggiate anche senza site_findings, PULITO solo
con fonti decisive complete, provider_typo solo su dominio
registrabile, HttpClientAdapter.post accetta params/json (fix AI e
abuse.ch via cache), pivot non segue abuse/registrar/hosting noti
(hostinger), timeout target 240s, thread pivot daemon e subprocess
terminati a fine processo, timeout sherlock/maigret ridotti.
Regressioni tests/test_regression_0141.py.

## 0.14.0 — 2026-12-13
InSAR deformazione suolo (`geo insar`, 91 sottocomandi): EGMS
Copernicus (link Explorer, tile Ortho EPSG:3035, analisi CSV locale
L2/L3 in streaming con punti vicini/statistiche/serie temporale;
download richiede EU Login/service key CLMS, nessuna API pubblica
puntuale senza account, verificato live) e ASF HyP3 NASA (InSAR
on-demand, Earthdata gratuito 8.000 crediti/mese, credenziali solo
env EARTHDATA_USERNAME/PASSWORD, invio job solo con --hyp3-submit,
dormiente senza credenziali; API verificata live, 401 senza token).
Limiti LOS/decorrelazione dichiarati, nessun dato inventato.

## 0.13.1 — 2026-12-13
Correzione bug critico trovato sul dispositivo: pivot dominio
falliva con `TypeError: safe_call() got an unexpected keyword
argument 'otx_api_key'` (0 entità, verdetto rete DA VERIFICARE 0).
Causa: `safe_call` non accettava `**kwargs`, passati dallo scanner
dominio a historical_urls/js_analysis/domain_surface/exposures;
la suite non lo vedeva perché i test dominio non impostavano
`services.http`. Fix: `safe_call` inoltra i kwargs; catena AI: un
provider che solleva un'eccezione non aborta più la catena, passa
al successivo; dettaglio errore AI con messaggio. Regressione
`tests/test_regression_safe_call.py`.

## 0.13.0 — 2026-12-12
Ultimo blocco roadmap: orchestrazione tool esterni PC/VM, preset
indagine, crypto euristico. Tool esterni opt-in default spenti
(`--external-tools`, `--external-preset passive`), subprocess solo se
presenti, rilevati in `--doctor` con versione/percorso (httpx
ProjectDiscovery distinto dal pacchetto Python): subfinder, httpx,
dnsx, amass, bbot, wafw00f, whatweb, theHarvester, sherlock, maigret,
exiftool, trufflehog/gitleaks (segreti solo redatti, verifica live
disattivata), gowitness; attivi katana/nuclei/nmap/ffuf/gobuster/
wpscan solo con `--authorized-active` e avvertenza legale (target
propri/autorizzati). Assenti su iPhone/iSH = saltati con nota.
Finding/entità importati con fonte tool+versione+comando redatto,
deduplica, pesi verdetto EXT_* documentati. Preset trasparenti
`--preset crypto-company|scam-domain|person|company|wallet|email`
(flag espliciti vincono, override stampati). Crypto euristico in
ogni scansione wallet: controparti, peel chain/pass-through/importi
tondi/deposit debole, cluster co-spend BTC, esposizione sanzioni
OFAC e mixer/bridge/exchange solo da label documentate o dataset
locale `~/.osintr/crypto_labels.json` validato; mai attribuzione di
identità, mai label proprietarie. Pesi CRYPTO_* in VERDICT_RULES.md,
controparti forti nel pivot con tetto. Plugin/dataset: dataset
locale label con validazione; plugin system completo rimandato
dichiarato (interfaccia moduli interni già separata).

## 0.12.0 — 2026-12-12
Grafo HTML interattivo locale in file unico autosufficiente
(CSS/JS inline, nessuna CDN/risorsa esterna, offline su iPhone):
`--html` singola/report/demo, `--html-network` pivot/rete,
`osintr export html`, `case export --format html`; grafo SVG con
layout deterministico, nodi cliccabili (tipo, verdetto, ragioni,
provenienza), filtri tipo/forza, ricerca, legenda, tabella
finding, timeline, sintesi AI separata, riferimenti prove/hash,
escape anti-XSS e segreti redatti. Esempio `docs/assets/demo-graph.html`.
Export interoperabili da scansione/pivot/caso/file salvati offline:
`osintr export stix|misp|csv|jsonl`, `--export-format` ripetibile,
`case export --format stix|misp|csv|jsonl`; STIX 2.1 (identity,
observed-data, indicator, relationship related-to, report; UUID
deterministici, TLP default AMBER), MISP (attributi tipizzati,
tag TLP/verdetto, to_ids falso), CSV entità/finding/correlazioni,
JSONL timeline/finding/entità. Provenienza/confidenza preservate,
co-presenza nel grafo mai esportata come attribuzione.

## 0.11.0 — 2026-12-12
Case management locale SQLite (`~/.osintr/cases.db` 0600, comandi
`case list|create|show|export`, registrazione automatica con
`--case-ref`), timeline unificata in ogni report (solo date da
evidenze, fonte + confidenza) e `timeline from-report`, watch
manuale `--watch-check` con snapshot/diff a severita' (nessun
daemon/invio automatico) e `watch list|diff`, forensics email
`media email` (.eml: Received, SPF/DKIM/DMARC dichiarati,
allineamento mittente, allegati solo hash) e documenti
`media document` (PDF JS/azioni/incorporati/date, Office OOXML
macro/link esterni/oggetti, EXIF immagini; macro/JS mai eseguiti).
Pesi verdetto forensics documentati in VERDICT_RULES.md.

## 0.10.0 — 2026-12-12
Superficie dominio completa (`domain_surface`): sottodomini passivi
multi-fonte con provenienza (crt.sh, HackerTarget, SecurityTrails/
urlscan/OTX con chiave, URL storici, SAN), permutazioni alterx-style
prudenti verificate solo via DNS con filtro wildcard e limiti
iSH-safe (host generati marcati, IP CGNAT del proxy mai contati),
risoluzione A/AAAA/CNAME, raggruppamento IP/ASN, integrazione pivot.
Check esposizioni mirati (`exposures`): percorsi critici
`.env`/`.git`/backup/phpinfo/`.DS_Store`/server-status/admin e
directory listing con contenuto segreto mai scaricato (solo
status/hash/riga mascherata, fallback SPA escluso), rischio takeover
da CNAME verso servizi noti (solo segnalazione), bucket cloud
S3/GCS/Azure existence-only senza download, fingerprint stack/WAF/
generator, ID analytics GA/GTM/Meta/TikTok (condivisi = correlazione
forte) e favicon SHA-256/mmh3 (debole). Nuovi pesi verdetto:
WEB_ENV_EXPOSED/WEB_GIT_EXPOSED +25, WEB_BACKUP_EXPOSED/
WEB_TAKEOVER_RISK/WEB_PUBLIC_BUCKET +20, WEB_PHPINFO_EXPOSED/
WEB_DIR_LISTING +15, WEB_DS_STORE/WEB_SERVER_STATUS +8,
WEB_ADMIN_PANEL +3. Solo ricognizione leggera su target pubblico.

## 0.9.0 — 2026-12-12
Bundle prove verificabile (`--evidence-bundle`, verifica con
`--verify-evidence <dir>`): snapshot HTML homepage, header redatti,
timestamp UTC+locale, hash SHA-256 per file, manifest con catena di
custodia semplice, screenshot urlscan solo se davvero disponibile
(mai finto); riferimento+hash nel JSON e manifest tra le prove
hashate nel PDF. Cache locale SQLite (`~/.osintr/cache.db`) per GET
idempotenti con TTL per fonte, mai segreti in cache (URL con
chiavi/token e header Authorization/Cookie esclusi), `--no-cache` e
`--refresh`, statistiche in output pivot e `osintr --doctor`.
Concorrenza prudente `--workers` (default 4, max 16) per fonti
indipendenti e batch pivot con ordine deterministico; resume pivot
da checkpoint (`--resume`): i target completati non si riscansionano.
URL storici passivi (Wayback CDX, Common Crawl, OTX con chiave,
urlscan) con provenienza/prima-ultima vista e percorsi sensibili
segnalati; crawl statico JS stesso dominio (endpoint API, email,
wallet, handle) con segreti riportati SOLO redatti (tipo, maschera,
hash; mai in chiaro, mai verificati dal vivo; chiavi pubblicabili
per design classificate a parte). Nuovi pesi verdetto:
WEB_SECRET_EXPOSED +20, WEB_HISTORICAL_SENSITIVE +5.

## 0.8.0 — 2026-12-12
Librerie opzionali di precisione con fallback stdlib sempre attivo
(`install.sh` gruppo separato, `pip install ".[libs]"`, stato in
`osintr --doctor`): dnspython (record DNS MX/TXT/NS/CNAME), tldextract
(dominio registrabile con suffissi composti, snapshot offline),
phonenumbers (tipo/operatore/regione), beautifulsoup4 con parser stdlib
(contatti da mailto:/tel:/href), rapidfuzz (nomi simili come
correlazione debole da verificare; fallback difflib, su iSH puo' non
installarsi), networkx (centralita' grafo pivot; fallback stdlib).
IA opt-in che propone/spiega senza mai decidere verdetto o punteggio:
`--ai-explain` (spiegazione investigativa con evidenze citate),
`--ai-entities` (risoluzione entita' strutturata JSON validata,
probabile/possibile/improbabile), `--ai-pivot` (ranking suggerito e
falsi positivi probabili, coda a regole invariata). Catena esistente
Gemini -> Groq -> OpenRouter, risposte malformate scartate, senza
chiave AI sezione saltata in italiano.

## 0.7.0 — 2026-12-12
Pivot automatico a cascata (`osintr --pivot <target>`): dal target
estrae entita' collegate dai risultati degli scanner (email, telefoni,
domini, CNPJ/NIF/PIVA, wallet, username, soci/gerenti da registro) e le
scansiona automaticamente con profondita', tetto target e budget tempo
controllati; coda a priorita' (identificatori forti prima, persone per
ultime), anti-ciclo, esclusione infrastruttura condivisa, albero dei
pivot con provenienza/confidenza, correlazioni e verdetto di rete
motivato. Compatibile con `--targets` e `--pdf-network`.

## 0.6.1 — 2026-12-12
Presentabilita' pubblica: licenza MIT, README vetrina con demo,
`osintr --demo` offline senza chiavi, packaging pip (`pyproject.toml`),
Dockerfile, CI GitHub Actions, questo changelog. Nessuna nuova fonte.

## 0.6.0 — 2026-12-12
Controlli "prove concrete": registri regolatori ESMA MiCA (CASP
autorizzati e non conformi, incluse righe CONSOB), registro societario
portoghese con target NIF, red flag del contenuto del sito (noindex,
area clienti, arbitraggio crypto, promesse di rendimento). 76
sottocomandi.

## 0.5.1 — 2026-12-12
Correzione bug Hunter.io: limite risultati allineato al piano gratuito.

## 0.5.0 — 2026-12-12
Fonti "INT" da dati pubblici: voli OpenSky, navi AIS, OpenCelliD,
CISA KEV/EPSS, SEC EDGAR, statistiche Eurostat/INE, TECHINT ampliata.
74 sottocomandi.

## 0.4.0 — 2026-12-12
Dieci fonti gratuite aggiunte: Bitcoin mempool.space, GLEIF LEI, ICIJ
Offshore Leaks, RIPEstat, HackerTarget, breach email, Hudson Rock,
Hunter.io, Arctic Shift Reddit, metadati PDF locali. 68 sottocomandi.

## 0.3.x — 2026-12-12
Provider OSINT/GEOINT: crt.sh, BrasilAPI, Overpass/OSM, Shodan
InternetDB, abuse.ch, Tronscan, Mapillary, Maigret, Sherlock,
theHarvester, Copernicus; ZoomEye sostituito da Netlas.

## 0.2.0 — 2026-12-11
Comando multi-target misto, motore di verdetto con pesi documentati,
catena AI Gemini/Groq/OpenRouter, PDF di rete professionale,
installazione in un comando.

## Novita 0.17.0

Base solida v0.16.0 preservata per rollback. Aggiunte complete, opt-in/offline dove possibile:

| Scenario | Comando | Quando usarlo | Limiti |
|---|---|---|---|
| Registri paesi | `osintr registries list` | Vedere FR/NO/FI/CZ/PL/CH, regolatori, licenze e limiti | CH/Zefix dormiente senza credenziali gratuite UFRC |
| Registro FR | `osintr registries search --country FR --id 380129866` | SIREN/SIRET/P.IVA o nome, fonte ufficiale Annuaire Entreprises | Omonimia possibile, nessuna attribuzione |
| Registro NO | `osintr registries search --country NO --id 923609016` | Organisasjonsnummer/nome Brønnøysund | Dirigenti non riportati |
| Registro FI | `osintr registries search --country FI --id 0112038-9` | Business ID/nome PRH YTJ | Attribuzione PRH, codici stato grezzi |
| Registro CZ | `osintr registries search --country CZ --id 00177041` | ICO/nome ARES | Organi non riportati |
| Registro PL | `osintr registries search --country PL --id 0000028860 --register P` | KRS imprese/associazioni | Nessuna ricerca nome API, rimando manuale |
| Dataset rischio fonti | `osintr risk-datasets sources` | OFAC/EU/UK/UN ufficiali dichiarate | Nessun download automatico, conversione schema v1 |
| Dataset rischio elenco | `osintr risk-datasets list --category sanzioni --limit 50` | Voci locali filtrate | Copia locale puo' essere vecchia/parziale |
| Dataset rischio valida | `osintr risk-datasets validate etichette.json` | Prima import | Schema v1 |
| Dataset rischio import | `osintr risk-datasets import etichette.json` | Merge locale atomico 0600 | `--replace` propaga rimozioni |
| Dataset rischio export | `osintr risk-datasets export etichette.json` | Backup/condivisione controllata | Contiene dati dataset |
| Dataset rischio update | `osintr risk-datasets update-url https://esempio.invalid/etichette.json --sha256 HASH` | Solo URL HTTPS fidato esplicito | Hash consigliato, niente auto-download |
| Dataset rischio check | `osintr risk-datasets check "Nome Esempio" --country IT` | Matching esatto/normalizzato/identificativo | Mai fuzzy, omonimia dichiarata |
| Grafo analitica | `osintr graph analyze --file rete.json --format text` | Centralita', cluster, componenti, ponti | Non prova proprieta'/controllo/illecito |
| Grafo percorso | `osintr graph path --file rete.json esempio.com 11222333000181` | Percorso prova piu' breve, anello debole | Arco debole limita conclusione |
| Report caso | `osintr case report ESEMPIO-FULL-157 --html caso.html --pdf caso.pdf` | Dossier completo offline | PDF richiede reportlab, HTML sempre offline |
| Watch piano | `osintr watch plan esempio.com --case-ref CASO-001 --interval daily --time 08:41 --platform ish` | Piano cron/launchd/iSH locale | Nessuna installazione/daemon/invio automatico; iOS niente cron background |
| Watch riepilogo | `osintr watch summary --case-ref CASO-001` | Cambiamenti/alert locali ordinati | Solo dati locali |
| Doctor live elenco | `osintr doctor-live list` | Catalogo 53 fonti senza rete | Pagati/scelti esclusi dichiarati |
| Doctor live run | `osintr doctor-live run --source crtsh --source virustotal --timeout 4 --workers 3` | Probe innocue opt-in rete vera | Classifica ambiente/chiave/quota, nessuna chiave output |
| Doctor live rapido | `osintr --doctor-live` | Tutte fonti configurate/gratuite | Puo' durare, cache TTL |

Sottocomandi 0.17.0: `registries list`, `registries search`, `risk-datasets sources`, `risk-datasets list`, `risk-datasets validate`, `risk-datasets import`, `risk-datasets export`, `risk-datasets update-url`, `risk-datasets check`, `graph analyze`, `graph path`, `case report`, `watch plan`, `watch summary`, `doctor-live run`, `doctor-live list`. Totale sottocomandi: 119.

Combinazione consigliata: `osintr doctor-live run --timeout 4 --workers 3` prima di banda completa; poi `osintr case report CASO-001 --html caso.html --pdf caso.pdf` e `osintr watch summary --case-ref CASO-001`.

## Novita 0.17.1

Fix doctor-live: crt.sh/VirusTotal HTTP 200 con JSON valido non sono piu' classificati bloccata anti-bot per parole nei dati (cloudflare/captcha). Nei JSON decidono solo campi errore espliciti (error/message/detail); challenge solo marker HTML reali. Aggiunti content-type e snippet redatto agli esiti. Regressioni mock JSON200/HTML captcha/429/auth in `tests/test_regression_0171_doctor_live.py`. Base v0.16.0/v32 e v0.17.0/v33 preservate.

## Novita 0.18.0
Forge offline originale: citazioni claim->fonte/linea/record/hash, indipendenza fonti, confronto versioni pagine/CSV/report, ipotesi alternative/contraddizioni, sottotitoli SRT/VTT, documenti, storico browser locale opt-in minimizzato, export/import caso verificato SHA256. Identity: pivot review handle/email con unavailable vs rate_limit, doppia sonda DNS wildcard deterministica senza enumerazione, ghost identity control falsi positivi, provider senza chiavi selezionabili. Attribuzioni/licenze in NOTICE; nessun codice/runtime altrui copiato. ESMA CASP PT live 2026-12-14: Banco Exemplo, S.A. e Exemplo Digital Assets Europe, Unipessoal Lda, 2 righe Banco de Portugal. Totale sottocomandi: 135. Esempi scenari in COMANDI.md.

## Novita 0.18.2

Fix compatibilita' Python 3.10: rimossa l'unica sintassi PEP 701 (backslash in espressione f-string, valida solo da Python 3.12) in `osintr/analysis/verdict.py`; output invariato. Scansione completa del codice: nessun'altra sintassi post-3.10 (`except*`, `type`, parametri di tipo generici, riuso virgolette/commenti in f-string). Nuova regressione `tests/test_regression_0182_python310.py`: parse AST `feature_version=(3, 10)` di tutti i sorgenti piu' controllo tokenize PEP 701, cosi' la CI 3.10 non si rompe piu' in silenzio. Nessun cambio di comportamento.

## Novita 0.18.1

Fix `identity wildcard` bloccato su iSH-AOK: progresso immediato in italiano su stderr, timeout duro per sonda (default 4 s, `--timeout` per sonda non per query), query parallele in thread daemon, prompt sempre restituito senza Ctrl+C anche se un resolver resta appeso. Fallback dichiarato Google DoH -> Cloudflare DoH -> DNS sistema (solo indirizzi globali; vuoto sistema non definitivo). NXDOMAIN/nessun record DoH sono risposte definitive, rete/timeout danno `unavailable` onesto, non assenza wildcard. Corrette risposte CNAME DoH. Ghost/providers invariati. Test mock resolver bloccato in `tests/test_regression_0181_wildcard.py`. Comando: `osintr identity wildcard cripto-esempio.com`.
