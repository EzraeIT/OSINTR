# Regole del verdetto (osintr)

Il motore di verdetto (`osintr/analysis/verdict.py`, funzione
`compute_verdict`) assegna a ogni singolo target un giudizio —
**PULITO / DA VERIFICARE / SOSPETTO / ALTO RISCHIO** — con un punteggio
numerico di rischio (0–100) e ragioni in chiaro che citano le evidenze
raccolte. Il verdetto compare nel JSON e nel TXT del report
(`osintr/persistence/reports.py`), nel Markdown
(`osintr/presentation/markdown.py`) e nel PDF di rete
(`osintr/presentation/network_pdf.py`, via `build_network_case`).

## Principio fondamentale

**Il verdetto si basa solo sulle evidenze reali raccolte** (finding,
errori e skip delle fonti, esiti strutturati delle fonti). Non inventa
mai dati per far tornare il giudizio: l'assenza di un segnale non è un
segnale di pulizia, e un errore di una fonte non è un esito negativo.
Se le evidenze sono insufficienti, il verdetto è **DA VERIFICARE** con
le ragioni dell'incertezza.

La sintesi AI (`gemini_analysis`) **non viene mai usata** per il
verdetto: è un testo generato, non un'evidenza.

## Segnali di rischio (punti positivi, somma limitata a 100)

| Segnale | Punti | Evidenza citata |
|---|---|---|
| Corrispondenza OFAC / sanzioni | +60 | `ofac_matches` non vuoto (da solo porta ad ALTO RISCHIO) |
| VirusTotal: motori malevoli > 0 | +40 | `virustotal.motori_malevoli` / `totale_motori` |
| abuse.ch: URL attualmente online in URLhaus, IOC in ThreatFox o campione in MalwareBazaar | +40 | `abusech.malicious` (solo riscontri **online**: vedi sotto) |
| VirusTotal: motori sospetti > 0 | +15 | `virustotal.motori_sospetti` |
| OTX: target in pulse | +25 (+35 con ≥ 3 pulse) | `otx.in_pulse` / `numero_pulse` |
| AbuseIPDB: punteggio abuso ≥ 75 / ≥ 50 / ≥ 25 | +35 / +25 / +12; su IP CDN/hosting condiviso peso ×0,35 arrotondato per eccesso | `abuseipdb.abuse_confidence_score`, ISP/server/co-hosted: segnalazioni possono riguardare altri siti |
| GreyNoise: IP malevolo / sospetto | +30 / +12 | `greynoise.classification` |
| urlscan.io: scansioni malevole | +35 | `urlscan_search.malicious_count` / `verdict` |
| Email in violazioni di dati (breach) | +15 | `modern_checks.breaches.found_in_breaches` (XposedOrNot) e/o `modern_checks.leakcheck.found_in_breaches` (LeakCheck): **una sola volta** anche se entrambe confermano (nessun doppio conteggio, 12 dicembre 2026) |
| Hudson Rock: email/username in log infostealer | +20 | `modern_checks.hudsonrock.in_stealer_logs` / `hudsonrock.in_stealer_logs` (credenziali rubate da macchina infetta: rischio compromissione/impersonificazione, non un illecito del titolare) |
| Hudson Rock: dipendenti infetti per un dominio | +10 | `hudsonrock.employees_infected` > 0 |
| Registri regolatori: presenza in NCASP ESMA (entità non conformi, decisioni CONSOB incluse) | +40 | `regulators.non_compliant` (provvedimento di un'autorità nazionale per servizi crypto senza autorizzazione) |
| Registri regolatori: servizi crypto ai clienti sul sito ma assenza dal registro CASP autorizzati MiCA | +20 grezzi, conteggiati solo fino al **cap gruppo regolatorio 30** insieme ad arbitraggio/area clienti/promesse già conteggiati come finding (v0.16.0) | `regulators` vuoto + `http_fingerprint.content_red_flags` (area clienti/arbitraggio/promesse + menzione crypto). Solo in combinazione: chi opera solo sul patrimonio proprio non ha bisogno di autorizzazione, l'assenza da sola non è punita |
| Registri regolatori: CASP autorizzato MiCA presente | fiducia −10 | `regulators.authorized_casp` |
| Finding WEB_NOINDEX / WEB_CLIENT_AREA / WEB_CRYPTO_ARBITRAGE / WEB_RETURN_PROMISE | +8 / +5 / +15 / +20 | red flag di contenuto homepage (`content_red_flags`); singoli deboli (un login clienti non è una truffa), combinazione arbitraggio+area clienti+noindex = 28; arbitraggio/area clienti/promesse + assenza CASP sono la **stessa condotta** (offerta crypto ai clienti senza autorizzazione accertata) e insieme valgono al massimo **30** (gruppo `regolatorio_crypto`, cap v0.16.0): da soli non portano ad ALTO RISCHIO, serve un provvedimento NCASP (+40, fuori cap) o altra prova concreta. La fiducia da threat intel pulita (tetto −10) non cancella comunque la combinazione |
| Finding ARCHIVED_WEB_* (homepage archiviata) | base WEB_* × 50% (≤90 giorni), 40% (≤1 anno), 30% (≤2 anni), 25% (oltre), arrotondato per eccesso | solo se diretto irraggiungibile; snapshot Wayback/urlscan esistente con fonte/data/età dichiarate; non prova il contenuto attuale, impedisce PULITO; assenza CASP da archivio +10 (≤1 anno) o +5 grezzi, con cap gruppo archiviato 30 insieme alle red flag archiviate (già ridotte per età) |
| ICIJ Offshore Leaks: match forte (score ≥ 90) | +15 | `icij.strong_match` (Panama/Pandora Papers; avvertenza omonimia nella ragione; match deboli = 0 punti, informativi) |
| Riscontri IntelligenceX | scala logaritmica per numero/tipo, cap +20: 1 WHOIS/DNS +2, mix 6 hit QZX +6, 10 leaks.logs +12 | `darkweb.count/results[].bucket`; DNS/WHOIS dataset pubblici non provano leak, leaks.logs possibile esposizione credenziali non illecito titolare |
| Varianti typosquat registrate e risolventi | +8 (≥ 10) / +4 (2–9) / **+2 (1 sola variante**, può essere omonimo/registrazione difensiva; scala graduata v0.16.0) | `similar_domains.registered_found` |
| Dominio email a 1 carattere da un provider noto | +15 | confronto con lista provider (gmail, yahoo, hotmail, outlook, …): euristica di possibile typosquatting, **non una prova** |
| Finding: critical / high / medium / low | +40/+25 / +25/+15 / +8 / +3 (info 0), pesati per confidenza; contributo finding max 50 | `findings` + `site_findings` (i finding di tipo `limit` non contano) |

I finding noti hanno un **peso fisso per codice** (tabella in
`osintr/analysis/verdict.py`, `_FINDING_CODE_POINTS`): il codice conta
più della severità dichiarata, perché descrive il tipo di rischio. I
codici non in tabella usano la regola generica severità × confidenza
della riga sopra (con l'eccezione dei codici a severità variabile —
`ECO_HIGH_RETURN`, `WEB_CORS`, `INF_ABUSE_IP` — che usano sempre la
regola generica).

| Codice finding | Punti | Perché |
|---|---|---|
| `CODE_RANDOM_UPLOADED` | 40 | codice casuale caricato sul sito (possibile backdoor) |
| `ONC_PASSTHROUGH_FLOW` | 40 | flusso di pagamento che passa per il sito senza intermediario noto |
| `ENT_NO_ENTITY` | 25 | nessun soggetto giuridico dichiarato sul sito |
| `WEB_LEGAL_MISSING` | 25 | pagine legali assenti (termini/privacy/contatti) |
| `WEB_LEGAL_THIN` | 25 | pagine legali presenti ma vuote o generiche |
| `ECO_GUARANTEED` | 25 | rendimento garantito promesso sul sito |
| `INF_SANCTIONS_NAME` / `ENT_SANCTION_MATCH` | dinamici 0-30 | classificazione anti-omonimia: sanzioni corroborata 30, probabile 15, possibile 8; watchlist 20/10/5; PEP/debole/conflitto 0; identita mai attribuita |
| `ENT_DOMAIN_BEFORE_INCORP` | 6 | dominio registrato prima della costituzione della società |
| `WEB_OLD_SERVER` | 6 | server web obsoleto e non aggiornato |
| `INF_TYPO_SAME_IP` | 5, **0 se segnale typosquat strutturato conteggiato** | variante typosquat sullo stesso IP del target; duplicato di `similar_domains` |
| `GEO_COUNTRY_MISMATCH` | 5 | paese del server incoerente con il paese dichiarato |
| `WEB_HEADERS_MISSING` | 3 | security header assenti o incompleti |
| `WEB_COOKIES` | 3 | cookie non sicuri o di tracciamento |
| `GEO_ADDRESS_VAGUE` | 2 | indirizzo dichiarato vago o incompleto |
| `INF_TYPO_REGISTERED` | 1, **0 se segnale typosquat strutturato conteggiato** | varianti simili registrate; duplicato di `similar_domains` |
| `DOM_YOUNG` | 5 | dominio registrato di recente: contesto debole, peso fisso prudente v0.16.0 (prima generico medium/high 8) |
| `INF_ABUSE_IP` | generico severità×confidenza, **0 se AbuseIPDB strutturato ≥25 conteggiato** | IP segnalato ad AbuseIPDB; duplicato del segnale strutturato (su IP condiviso il strutturato è ridotto ×0,35) |
| `INF_EXPOSED_PORTS` | 2 | porte esposte sul server |
| `INF_DARKWEB_HITS` | 1, 0 se segnale IntelligenceX strutturato presente | evita doppio conteggio |
| `INF_SUBDOMAINS` | 0 | sottodomini trovati (informativo) |
| `INF_NO_WAYBACK` | 2 | nessuno snapshot su Wayback Machine |
| `INF_RELATED_DOMAINS` | 1 | domini correlati sullo stesso IP |
| `INF_CO_HOSTED` | 1 | domini co-ospitati sullo stesso IP |
| `ENT_LEI_NOT_FOUND` | 0 | LEI non trovato (informativo) |
| `INF_SANCTIONS_EMPTY` | 0 | lista sanzioni vuota (informativo) |
| `INF_SOCIAL_HANDLES` | 0 | profili social dichiarati (informativo) |
| `INF_WALLET_ADDRESS` | 0 | indirizzo wallet dichiarato (informativo) |

Il verdetto **non conta due volte lo stesso segnale**: le ragioni
riportano i finding con più punti, ma il punteggio è la somma di
tutti i finding con punti (limitata a 50 in totale, contributi più
deboli ridotti per primi). Occorrenze ripetute dello stesso segnale
(finding + site_finding) contano una volta sola.

### Breakdown strutturato (v0.16.0)

`score_breakdown.finding_contributions` elenca **segnale per
segnale** (finding e segnali strutturati): `code`, `raw_points`
(peso prima di duplicati/cap), `counted_points` (peso effettivo),
`group` (es. `opacita_legale`, `regolatorio_crypto`, `typosquat`,
`intelligencex`, `reputazione_ip`) e `duplicate_or_cap_reason`
(motivo di azzeramento/riduzione, `null` se conteggiato per intero).
Aritmetica coerente e verificabile: **somma di `counted_points` =
`punti_rischio`** e `score_breakdown.formula` dichiara
`min(100, max(0, punti_rischio − sconto_fiducia)) = punteggio_finale`.

Gruppi con cap: `opacita_legale` 25 (soggetto giuridico/pagine
legali), `regolatorio_crypto` 30 (contenuto crypto ai clienti +
assenza CASP; il CASP conta solo il residuo del cap, es. arbitraggio
15 + area clienti 5 → CASP grezzo 20 conteggiato 10),
`regolatorio_crypto_archiviato` 30 (input già ridotti per età), totale finding 50. Duplicati
azzerati con motivo: `INF_TYPO_*` vs typosquat strutturato,
`INF_DARKWEB_HITS` vs IntelligenceX, `INF_ABUSE_IP` vs AbuseIPDB.

### Calibrazione banda sintetica QZX (13 dicembre 2026, v0.16.0)

Ricalcolo dai JSON reali della banda (nessun dato inventato):
**alfacripto.com 66 → 56 SOSPETTO forte** (finding 50 con cap,
gruppo regolatorio 30 = arbitraggio 15 + area clienti 5 + CASP
conteggiato 10, IntelligenceX 2, typosquat 4, fiducia −10: opacità +
arbitraggio + CASP + VAT invalida + typosquat non bastano per ALTO
RISCHIO senza provvedimento/vittime/prova di illecito);
**qzxlotteria.com 49 → 44 SOSPETTO** (opacità legale cap 25,
DOM_YOUNG 5, noindex 8, admin 3, AbuseIPDB condiviso 12→5,
IntelligenceX 6, 1 variante typosquat +2, fiducia −10);
**qzxbank.com.br 32 SOSPETTO** (opacità 25 + dominio prima della
costituzione 6 + header 3 + indirizzo vago 2 + porte 2, typosquat
5 varianti +4, fiducia −10).

### Quando i finding di sito mancano

Per un target dominio, se la chiave `site_findings` **non esiste** nel
report (sito non raggiunto o analisi del sito non eseguita — di solito
perché il PDF forense non è stato generato), il verdetto aggiunge una
ragione `"copertura insufficiente: i finding di sito non sono
disponibili …"`: il giudizio **non tiene conto del contenuto del
sito** e non va letto come assenza di rischio. Una lista **vuota**,
invece, significa che l'analisi è stata eseguita e non ha trovato
nulla. Il verdetto non inventa mai finding di sito.

### Ricalcolo del verdetto (regola di coerenza)

`compute_verdict` è deterministico sul report: lo stesso report dà
sempre lo stesso verdetto. Il verdetto **viene ricalcolato ogni volta
che i dati vengono scritti o mostrati** e il valore salvato nel JSON
non viene mai riusato alla cieca:

- `write_report` ricalcola il verdetto sui dati che sta scrivendo
  (JSON e TXT escono coerenti);
- `persist_site_findings` ricalcola il verdetto dopo aver aggiunto i
  finding di sito e riscrive anche il TXT compagno, se esiste;
- `generate_markdown_report` e `build_network_case` ricalcolano il
  verdetto dai dati che stanno mostrando (Markdown e PDF di rete
  coerenti anche per report vecchi con verdetto stale);
- nella scansione di rete (`cli.py`), dopo `persist_site_findings` i
  dati in memoria vengono riletti dal JSON su disco, così correlazioni
  e rapporto di rete usano i finding di sito e il verdetto aggiornato.

Questo perché i finding di sito arrivano **dopo** il verdetto calcolato
durante la scansione: senza ricalcolo, il giudizio in testa al report
resterebbe fermo al punteggio senza di loro (fixture sintetica: qzxbank,
vedi sotto).

### Esempio anonimizzato: qzxbank.com.br (fixture QZX, 10 dicembre 2026)

Il verdetto salvato durante la scansione era **DA VERIFICARE, score
0** (solo typosquat), perché calcolato prima che i finding di sito
fossero persistiti. Ricalcolato sui dati completi — 9 site_findings
(`ENT_NO_ENTITY` high, `ENT_DOMAIN_BEFORE_INCORP` medium,
`WEB_HEADERS_MISSING` e `WEB_COOKIES` low, altri informativi), 5
varianti typosquat, VirusTotal pulito 0/92, OTX senza pulse, WHOIS
presente — diventa **SOSPETTO, score 36** (v0.14.1): finding 42 punti +
typosquat 4 punti − fiducia con tetto 10 punti.
Le ragioni citano entrambi i segnali (`ENT_NO_ENTITY` e le 5 varianti
simili). Gli altri 16 target della stessa riscansione restano sensati
(3 CNPJ restano PULITO, ce.qzx 9 → 13, sorte10 6 → 8, gli altri
invariati).
| Società con situazione BAIXADA / INAPTA / SUSPENSA | +25 | `company_registry.situacao_cadastral` |
| Dominio che risolve su IP non instradabile pubblicamente | +10 | `dns.A` (vedi sotto per l'eccezione 198.18/15) |

## Segnali di fiducia (punti negativi)

VirusTotal pulito (≥ 10 motori) −10 · urlscan.io pulito −8 ·
AbuseIPDB 0 −5 · GreyNoise benigno/RIOT −5 · OTX senza pulse −5 ·
abuse.ch senza riscontri −5 · nessun breach −5 · holehe con servizi trovati −3 · telefono validato
−5 · WHOIS presente −3 · società ATIVA −10 · OFAC verificato senza
corrispondenze −5. **Tetto fiducia: massimo −10 totali** (v0.14.1): threat intel pulita non cancella prove concrete di sito/registro.

### abuse.ch: solo i riscontri online contano (+40); gli URL solo offline no

URLhaus elenca anche URL **offline** (rimossi) e URL di test di
honeypot: caso verificato live l'11 dicembre 2026, `example.com`
compare in URLhaus con 6 URL storici (il primo campionato,
`http://example.com/test_drop_check`, tag `automated`/`cowrie`/
`honeypot`, offline dal 13 ottobre 2026). Per questo il modulo abuse.ch
considera `malicious` solo con almeno un URL **online** in URLhaus,
oppure un IOC in ThreatFox o un campione in MalwareBazaar; gli URL solo
offline restano nel report come `storico: true` (informativo, 0 punti)
e non muovono il verdetto. Un controllo abuse.ch eseguito senza
riscontri vale −5 come segnale di fiducia debole: non cancella mai un
rischio forte da altre fonti (i trust si sommano solo fino al tetto e
il punteggio finale non scende sotto 0 se c'è un rischio).

### crt.sh, Maigret, Sherlock, SecurityTrails, BscScan, Tronscan, Overpass, Mapillary, Copernicus: informativi (0 punti)

Sottodomini crt.sh / SecurityTrails, riscontri Maigret/Sherlock,
storia DNS e WHOIS storico, saldi e token BscScan/Tronscan, POI
Overpass, foto Mapillary e scene Copernicus sono **evidenze di contesto,
non segnali di rischio**: pesano 0 punti e non possono mai superare un
esito pulito da fonte forte. Maigret/Sherlock sono però fonti decisive
per il tipo username (servono a dire se lo username è giudicabile):
un match su stringhe corte o generiche resta debole e va incrociato
(un riscontro su "admin" o "test" non prova nulla da solo).

### Bitcoin, GLEIF, RIPEstat, HackerTarget, Hunter, Arctic Shift, metadati PDF/EXIF: informativi (0 punti)

Dal 12 dicembre 2026 (v0.4.0): saldo/flussi BTC (mempool.space),
record LEI GLEIF, ASN/prefisso/contatto abuse RIPEstat, reverse IP e
host search HackerTarget, email pubbliche Hunter.io, post/commenti
Reddit Arctic Shift e metadati locali PDF/EXIF sono **evidenze di
contesto, 0 punti**: un saldo on-chain non attribuisce un'identità,
un LEI assente non prova nulla, un ASN di hosting non attribuisce il
sito, un IP condiviso non prova proprietà comune, uno username Reddit
può essere un omonimo e i metadati file sono dichiarati da chi li ha
prodotti. Fanno eccezione, con i pesi in tabella sopra, solo:
breach (XposedOrNot/LeakCheck, +15 una sola volta), Hudson Rock
infostealer (+20 identità / +10 dominio) e ICIJ match forte (+15 con
avvertenza omonimia).

### Fonti INT pubbliche (v0.5.0): informative, eccetto KEV +15

Dal 12 dicembre 2026 (v0.5.0): voli OpenSky, navi AIS Open Waters,
celle OpenCelliD, società SEC EDGAR, statistiche Eurostat/INE e
tecnologie TECHINT sono **evidenze di contesto, 0 punti** (traffico
pubblico di mezzi, antenne crowd-sourced, emittenti quotati,
statistiche aggregate e firme tecnologiche non attribuiscono
identità né illeciti). Unica eccezione: una CVE del target presente
nel catalogo **CISA KEV** (sfruttamento attivo confermato) vale
**+15 punti una sola volta**, con ragione esplicita che non prova
vulnerabilità/mancato patching del target; EPSS resta informativo.

## Soglie e decisione

- **Punteggio ≥ 60 → ALTO RISCHIO** (una corrispondenza OFAC porta
  qui direttamente).
- **Punteggio ≥ 30 → SOSPETTO.**
- **Punteggio < 30 → PULITO** solo se sono veri **tutti** i seguenti:
  **nessun segnale di rischio è emerso**, almeno 2 controlli decisivi
  hanno restituito un esito pulito (es. VirusTotal pulito + AbuseIPDB 0),
  **nessuna fonte decisiva è in errore/assente**, per i domini il
  contenuto del sito è stato analizzato **e** almeno metà delle fonti
  consultate ha risposto (`pct_ok ≥ 0,5`).
  Altrimenti **DA VERIFICARE**. Anche un solo segnale (es. dominio
  email a 1 carattere da un provider noto, +15 punti) impedisce il
  PULITO: il verdetto scende a DA VERIFICARE con il segnale in chiaro
  tra le ragioni.
- **Un target persona non è mai PULITO**: un nominativo da solo non
  attribuisce un'identità (possibile omonimia); al massimo DA VERIFICARE.

Fonti decisive per tipo (usate per spiegare l'incertezza):

- dominio: virustotal, urlscan_search, abuseipdb, otx, greynoise, whois, abusech
- email: holehe, socialscan, breaches, gravatar
- telefono: phone_analysis
- persona: web_search (resta comunque mai giudicabile come pulito: omonimia)
- nome società/marchio: web_search, brazil_name_search
- una fonte decisiva `degraded` (es. dorking vuoto su motore fallback)
  conta come mancante: `coverage_insufficient=true` e PULITO vietato,
  come per errore/saltata/assente
- username: holehe, socialscan, sherlock, maigret
- CNPJ/PIVA: registro societario
- wallet: OFAC / screening sanzioni

## Ragioni

Ogni verdetto porta una lista `reasons` in chiaro:

- rischio: `"sospetto perché: …"` con l'evidenza (fonte + valore);
- pulito: `"pulito perché: …"` con i controlli puliti;
- incertezza: `"dati insufficienti perché: …"` (fonti decisive in
  errore/non eseguite, con nomi e stati) e `"dato non affidabile in
  questo ambiente: …"` (vedi sotto).

Il campo `insufficient_data` è `true` quando il verdetto è DA VERIFICARE
con punteggio sotto soglia.

## Eccezione ambiente di lavoro: DNS non affidabile

Il DNS dell'ambiente di lavoro risolve **ogni** host in
`198.18.0.0/15` (CGNAT del proxy di egresso). Un IP in questo
intervallo — e qualunque risoluzione DNS che lo usa (incluso l'elenco
delle varianti typosquat "registrate", che in questo ambiente risultano
tutte risolventi) — **non è un'evidenza sul target reale**: il motore
non assegna punti per questi dati e li segnala come motivo di
incertezza. La verifica va rifatta sul dispositivo dell'utente, dove il
DNS risolve gli IP reali.

## Verdetto di rete (pivot automatico)

Con `osintr --pivot` il verdetto di rete combina i verdetti dei singoli
target con le correlazioni tra loro:

- ALTO RISCHIO se almeno un target e' ALTO RISCHIO;
- SOSPETTO se almeno un target e' SOSPETTO; le ragioni dicono se il
  rischio e' collegato (identificatori forti condivisi: telefono,
  CNPJ/NIF, email, wallet) o isolato sul singolo target;
- PULITO solo se tutti i target sono PULITO e non ci sono segnali
  deboli condivisi;
- altrimenti DA VERIFICARE.

Punteggio di rete = punteggio del target peggiore + bonus per
identificatori forti condivisi (+5 ciascuno, tetto +15). Il bonus da
solo non promuove mai a SOSPETTO (tetto 29 senza target sospetti):
condividere un telefono o un CNPJ collega due target, non prova un
illecito. I segnali deboli (nome persona, IP su hosting condiviso,
reverse DNS) sono elencati come non-prove. La co-presenza nel grafo
pivot indica provenienza dei dati, non stesso proprietario.

## Segreti JS e URL storici (0.9.0)

- `WEB_SECRET_EXPOSED` (+20): segreto non pubblicabile nel codice JS
  pubblico (chiave privata, Stripe sk_live, token GitHub/Slack, AWS,
  JWT, assegnazione generica ad alta entropia). Riportato solo redatto
  (tipo, maschera, hash SHA-256), mai in chiaro e mai verificato dal
  vivo. Le chiavi pubblicabili per design (Stripe pk_, Google browser
  key/Firebase) non generano punti. Placeholder/esempi esclusi.
- `WEB_HISTORICAL_SENSITIVE` (+5): percorsi sensibili (backup, config,
  .env, .sql, .git, dump) negli URL storici di Wayback/Common
  Crawl/OTX/urlscan. Un URL storico da solo non e' rischio: il peso
  basso segnala da verificare se l'esposizione e' ancora attiva.
- Endpoint, email, wallet e handle dal JS entrano nel pivot come
  entita' con provenienza `js_analysis` (handle deboli).

## Esposizioni mirate (0.10.0)

Check leggeri su percorsi noti, contenuto segreto mai scaricato
(solo status/hash/riga mascherata), bucket existence-only, takeover
solo segnalato. Finding persistiti, verdetto ricalcolabile offline.

- `WEB_ENV_EXPOSED` (+25) / `WEB_GIT_EXPOSED` (+25): `.env` o
  `.git/HEAD` pubblici con firma di contenuto valida (fallback SPA
  escluso). Negligenza grave.
- `WEB_BACKUP_EXPOSED` (+20): backup/config pubblico non-HTML.
- `WEB_TAKEOVER_RISK` (+20): CNAME verso servizio noto con risposta
  "non rivendicato" (fingerprint). Rischio, non prova di abuso.
- `WEB_PUBLIC_BUCKET` (+20): bucket cloud con listing pubblico,
  nome derivato dal dominio (collegamento da confermare).
- `WEB_PHPINFO_EXPOSED` (+15) / `WEB_DIR_LISTING` (+15).
- `WEB_DS_STORE` (+8) / `WEB_SERVER_STATUS` (+8).
- `WEB_ADMIN_PANEL` (+3): admin raggiungibile, debole da solo.
- Correlazione: ID analytics condivisi = forte; favicon/stack
  comuni = deboli. Superficie: host interessanti osservati nel pivot
  (media), permutazioni generate risolte (bassa); infrastruttura
  condivisa mai prova di collegamento.

## Forensics email/documenti (0.11.0)

Finding da `media email` / `media document`, persistiti nelle sezioni
`email_forensics`/`document_forensics` e pesati solo dove sensato:
header e metadati sono falsificabili, un segnale non prova un falso.

- `EMAIL_SPOOFING_STRONG` (+25): autenticazione SPF/DKIM/DMARC
  fallita + mittente disallineato (From vs Return-Path/Reply-To).
- `EMAIL_AUTH_FAIL` (+15), `EMAIL_EXECUTABLE_ATTACHMENT` (+20).
- `EMAIL_AUTH_WEAK` (+3): postura SPF/DMARC debole/assente da DNS pubblico
  (finding aggregato unico, segnale tecnico debole, mai prova di frode);
  `EMAIL_DISPOSABLE` (+8): dominio di posta temporanea noto.
- `DOC_MACRO_EXTERNAL_LINKS` (+25): macro VBA + link esterni.
- `DOC_PDF_JAVASCRIPT` (+20), `DOC_EXTERNAL_FIELDS` (+20, campi DDE/link esterni, mai eseguiti), `DOC_DATE_INCONSISTENT` (+8), `DOC_FORMAT_MISMATCH` (+8, estensione diversa dal contenuto), `DOC_DATE_FUTURE` (+3). `DOC_TOO_LARGE`/`DOC_MANY_PARTS` (+0): limiti di copertura dichiarati, non rischio.
- Altri segnali (auth debole, macro da sola, link esterni, autore
  assente) pesano per severita' x confidenza come gli altri finding.

## Crypto euristico e tool esterni (0.13.0)

Crypto euristico (`crypto_heuristic` in ogni scansione wallet):
controparti principali con importi/frequenza/date, pattern di flusso
trasparenti, cluster co-spend BTC, esposizione sanzioni/mixer/bridge/
exchange. Mai attribuzione di identita', mai label proprietarie:
mixer/bridge/exchange solo da label pubbliche o locali documentate
(`~/.osintr/crypto_labels.json`, formato in GUIDA), sanzioni dalla
lista OFAC gia' integrata. Campione limitato ai trasferimenti recenti
degli explorer: dichiarato in output.

- `CRYPTO_SANCTIONED_COUNTERPARTY` (+40): controparte in lista
  sanzioni. Esposizione provata, non identita' del titolare.
- `CRYPTO_MIXER_EXPOSURE` (+25): controparte etichettata mixer da
  label documentata. Senza label, nessun finding mixer.
- `CRYPTO_RAPID_PASSTHROUGH` (+10), `CRYPTO_PEEL_CHAIN` (+8),
  `CRYPTO_ROUND_AMOUNTS` (+3): pattern euristici con soglie e
  confidenza dichiarate; da soli non provano un illecito.
- Label bridge/exchange: esposizione informativa, 0 punti.
- Pivot: controparti forti (label, >=3 tx, o confidenza alta con
  volume) con tetto 5 per wallet, motivo esplicito.

Tool esterni opt-in (`external_tools`, default spenti): subprocess
solo se presenti su PC/VM, rilevati in `--doctor` con versione e
percorso; assenti su iPhone/iSH = saltati con nota. Passivi con
`--external-tools`/`--external-preset passive`; attivi (nuclei, nmap,
ffuf, gobuster, wpscan, katana) solo con `--authorized-active` e
avvertenza legale: solo target propri o autorizzati. Finding
importati con fonte tool+versione+comando redatto, segreti mai in
chiaro, deduplica con le fonti interne.

- `EXT_VULN_CRITICAL` (+30) / `EXT_VULN_HIGH` (+20) /
  `EXT_VULN_MEDIUM` (+8): template nuclei/WPScan, peso prudente.
- `EXT_SECRET_FOUND` (+20): trufflehog/gitleaks, solo detector e
  file, valore mai riportato, verifica live disattivata.
- `EXT_WPSCAN_VULN` (+15), `EXT_OPEN_RISKY_PORT` (+5, nmap).
- Sottodomini/email/profili da tool esterni entrano nel pivot con
  provenienza tool; infrastruttura condivisa mai prova.

Preset indagine (`--preset`): pipeline nominate trasparenti
(crypto-company, scam-domain, person, company, wallet, email) che
impostano pivot/evidence/HTML/AI/tool esterni; i flag espliciti
vincono sempre e gli override vengono stampati. Nessuna magia
nascosta: il preset non cambia regole di verdetto.

## Limiti noti

- Il verdetto del singolo target non tiene conto delle correlazioni;
  quelle entrano nel verdetto di rete del pivot (sezione sopra) e nel
  PDF di rete.
- Un verdetto PULITO significa "nessun segnale di rischio nelle fonti
  consultate", non "il target è certamente legittimo": le fonti sono
  parziali e vanno sempre incrociate dall'analista.
- Le euristiche (typosquatting del provider, IP non globale) sono
  segnali deboli: alzano il punteggio ma da sole non bastano per
  SOSPETTO.


Calibrazione v0.15.1: `ENT_NO_ENTITY`, `WEB_LEGAL_MISSING` e `WEB_LEGAL_THIN` sono opacita legale correlata e insieme valgono al massimo 25 punti. Finding `INF_ABUSE_IP`, `INF_TYPO_*` e `INF_DARKWEB_HITS` non pesano se il segnale strutturato equivalente e gia conteggiato.


Modalita' `--fast` (v0.15.2): le fonti saltate sono elencate in
`performance.skipped_sources` e `verdict.coverage.fast_skipped_sources`;
`comparable_to_full=false` e il verdetto fast non e' confrontabile con
una scansione full. Se sono saltate fonti che possono produrre finding
decisivi (`additional_pages`, `discovered_company_analysis`,
`discovered_contacts_analysis`, `discovered_crypto_analysis`,
`domain_surface`, `exposures`, `historical_urls`, `js_analysis`), la
copertura e' insufficiente in modo esplicito
(`coverage_insufficient=true`, `insufficient_data=true`) e PULITO e'
vietato. L'IA avanzata (`--ai-advanced`) e' consultiva e separata:
non modifica punteggio, verdetto o correlazioni. In cascata
(`--ai-pivot`/`--ai-advanced`, v0.18.12, audit v0.18.13) l'IA puo' proporre solo la
pertinenza dei target gia' ammessi dalle regole, con citazioni
validate dal motore; il riordino avviene dentro fasce deterministiche
(profondita', forza, classe identificatore) e non cambia inclusione,
tetti, budget, punteggio o verdetto. Senza IA o in errore/timeout la
coda e' identica a quella a regole.


Verdetto di rete (v0.18.13): PULITO richiede copertura pertinente completa: ogni target pertinente deve avere scansione completa con verdetto PULITO e nessun segnale debole condiviso. Errori, parziali o verdetti mancanti producono DA VERIFICARE con coverage, decision_basis e next_checks espliciti; le correlazioni forti duplicate contano una sola volta nel bonus.


Spiegazioni IA (v0.18.33): ogni affermazione, limite e sintesi deve citare
evidenze esistenti e pertinenti. Citazioni inventate, identificatori non
presenti nelle evidenze citate, verdetto/punteggio contraddetti e fonti
saltate/in errore raccontate come pulite/negative vengono scartati e
conteggiati. Entita' e pivot IA possono riferirsi solo a ID forniti dal
motore; un nome simile senza corroborazione non puo' restare probabile.
L'IA resta consultiva e non modifica punteggio o verdetto.
