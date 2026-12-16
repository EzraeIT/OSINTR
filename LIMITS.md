# Limiti di OSINTR / GeoSintr

Questo progetto è uno strumento di **analisi di dati pubblici, dataset e
infrastrutture**. I limiti seguenti valgono per **tutti** i moduli, nuovi ed
esistenti, e sono richiamati nei docstring dei moduli sensibili.

## Cosa questo strumento NON fa

1. **Nessuna sorveglianza e nessun tracciamento live.** Non traccia
   persone o dispositivi in tempo reale, non monitora individui nel
   tempo, non interroga servizi per localizzare un telefono. La
   triangolazione e la ricostruzione dei movimenti sono consentite
   SOLO nella forma analitica descritta al punto 2-bis, su dati già
   in possesso legittimo.
2. **Nessuna localizzazione esatta di telefoni privati.** I database
   di antenne (MCC/MNC/CID/LAC/TAC) e le geometrie di copertura
   **non** consentono di ricavare la posizione reale di un telefono
   privato: producono al massimo una stima di zona con ampia
   incertezza. I moduli di validazione e analisi di dataset
   (`osintr/radio/cell.py`, `osintr/radio/wifi.py`) fanno solo
   validazione e analisi statistica di dataset pubblici di copertura.
2-bis. **Triangolazione e ricostruzione dei movimenti (analisi
   autorizzata).** I moduli `osintr/radio/triangulation.py` e
   `osintr/geospatial/movement.py` sono consentiti SOLO con tutte
   queste condizioni:
   - dati già in possesso legittimo dell'utente (consenso
     dell'interessato, ordine dell'autorità, caso forense
     autorizzato, dispositivo proprio);
   - autorizzazione esplicita in ogni chiamata (`authorized=True`),
     con riferimento al caso (`case_ref`) e provenienza documentata
     dei dati (`provenance`); in loro assenza le funzioni sollevano
     `ValueError` e non eseguono alcun calcolo;
   - registrazione dell'operazione in un audit log (`AuditLog`);
   - risultati espressi come stime con incertezza (triangolazione)
     o come fatti derivati dai record forniti (movimenti), con i
     limiti dichiarati: la triangolazione non afferma mai la
     posizione esatta di un telefono; la ricostruzione non colma i
     gap con ipotesi e non inferisce abitudini, domicilio, luogo di
     lavoro o identità oltre i dati forniti.
   Restano VIETATI: tracciamento live, localizzazione di un privato
   senza base legittima, uso di dati ottenuti illecitamente, ricerca
   in tempo reale di dispositivi privati.
2-ter. **Geotag = evidenza debole; affidabilità per fonte; verifica
   incrociata = indizi, non prove.** Un nome di città da un post
   (Instagram o altro) indica solo un'area: la conversione
   (`osintr/geospatial/geotags.py`) usa le coordinate del centro città
   con `accuracy_m` pari al raggio della città e affidabilità bassa
   (0.3); una città dichiarata in bio vale 0.1. Ogni record porta un
   peso di affidabilità (GPX/forense 0.9, GPS 0.85, geotag 0.3, bio
   0.1, neutro 0.5 se non deducibile); tratti e soste ereditano il
   valore minimo dei record che li compongono. La verifica incrociata
   (`osintr/geospatial/crosscheck.py`) segnala incoerenze tra geotag
   e fuso orario, lingua o paese come finding di severità bassa/media:
   sono indizi, mai prove che il geotag sia falso. I geotag vanno
   usati solo da post pubblici e con la fonte citata per ogni record;
   una città non trovata nella tabella interna non viene mai
   geocodificata con coordinate inventate.
3. **Nessuna profilazione di privati.** I moduli in `osintr/social/`
   analizzano solo contenuti pubblici, pagine di brand e organizzazioni,
   impersonificazione e account fraudolenti. Non costruiscono schede
   personali aggregando account, contatti, luoghi e abitudini di un privato.
4. **Satellite e immagini = analisi del territorio.** I moduli in
   `osintr/satellite/` e `osintr/media/` analizzano immagini, raster e
   cambiamenti del territorio. Non localizzano persone e non identificano
   individui: non c'è riconoscimento facciale e l'hash di immagini serve
   solo a confrontare contenuti, non ad attribuire identità.
5. **Correlazioni non sono prove.** Hosting condiviso, IP condivisi,
   certificati condivisi e la semplice co-occorrenza in un grafo **non**
   sono prove di proprietà comune o di collegamento tra entità. Il motore
   di correlazione (`osintr/analysis/`) conserva le evidenze, la loro
   natura, le limitazioni e le eventuali contraddizioni; un collegamento
   richiede evidenze documentate e fonti indipendenti.
6. **Nessuna attribuzione personale non supportata.** I moduli di threat
   intelligence (`osintr/threatintel/`) e di validazione wallet analizzano
   indicatori tecnici (IOC, indirizzi, hash) e verifiche documentali.
   Non attribuiscono reati, frodi o identità a persone sulla base di un
   singolo indicatore.
7. **Nessun accesso di rete non autorizzato.** I moduli di analisi sono
   funzioni pure: lavorano su dati forniti dal chiamante. L'accesso di rete
   avviene solo tramite gli adapter in `osintr/sources/` (con chiavi
   configurate dall'utente) e rispetta robots.txt e le condizioni dei
   provider. I connettori di reputazione preparano solo la richiesta:
   non scaricano nulla da soli.
8. **OCR solo su testo fornito.** Il modulo OCR normalizza e valida testo
   già estratto da un motore esterno; non esegue OCR né riconoscimento
   di persone.

## Proxy HTTP (opt-in, allowlist chiusa)

Il client HTTP (`osintr/sources/http_client.py`, `HttpClientAdapter`)
supporta un proxy HTTP **solo con opt-in esplicito e solo per gli host
dei provider**. Senza opt-in il comportamento è identico a prima: niente
proxy, mai.

**Attivazione.** Solo variabile d'ambiente (nessuna chiave in
`config.json`, nessuna richiesta nel wizard `--setup`):

```sh
export OSINTR_HTTP_PROXY="http://127.0.0.1:8080"
osintr --ai-test
```

Solo URL `http://` (porta di default 8080); i proxy `https://` non sono
supportati e vengono rifiutati, così come le credenziali nell'URL e
l'autenticazione al proxy.

**Allowlist chiusa (76 host).** Il proxy viene usato SOLO per questi
host, mai per domini/IP forniti dall'utente come target di scansione e
mai per altri host: AI (`generativelanguage.googleapis.com`,
`api.groq.com`, `openrouter.ai`); threat intelligence
(`api.virustotal.com`, `www.virustotal.com`, `otx.alienvault.com`,
`urlscan.io`, `api.greynoise.io`); geo/meteo (`archive-api.open-meteo.com`,
`api.open-meteo.com`, `nominatim.openstreetmap.org`, `overpass-api.de`);
infrastruttura (`search.censys.io`, `app.netlas.io`, `api.abuseipdb.com`,
`api.shodan.io`, `internetdb.shodan.io`, `api.hackertarget.com`,
`crt.sh`, `ip-api.com`, `services.nvd.nist.gov`); blockchain
(`api.etherscan.io`, `mempool.space`, `litecoinspace.org`,
`api.blockcypher.com`, `api.trongrid.io`, `api.mainnet-beta.solana.com`,
`solana-rpc.publicnode.com` e gli RPC pubblici EVM); registri/sanzioni
(`free.intelx.io`, `api.company-information.service.gov.uk`,
`api.opensanctions.org`, `api.opencorporates.com`, `api.gleif.org`,
`data.trade.gov`, `www.treasury.gov`,
`sanctionslistservice.ofac.treas.gov`,
`wc2h-sls-prod-public-published.s3.us-gov-west-1.amazonaws.com`,
`ec.europa.eu`, `brasilapi.com.br`, `rdap.org`); DNS-over-HTTPS
(`dns.google`, `cloudflare-dns.com`); web pubblico (`api.github.com`,
`github.com`, `html.duckduckgo.com`, `lite.duckduckgo.com`,
`www.bing.com`, `t.me`, `www.gravatar.com`, `api.xposedornot.com`,
`archive.org`, `web.archive.org`); fonti gratuite del 12 dicembre 2026
(`offshoreleaks.icij.org`, `stat.ripe.net`, `leakcheck.io`,
`cavalier.hudsonrock.com`, `api.hunter.io`,
`arctic-shift.photon-reddit.com`; `mempool.space`, `api.gleif.org` e
`api.hackertarget.com` erano già in elenco). Il confronto è sull'host esatto
(niente wildcard, niente sottodomini).

**DNS avvelenato da proxy di egresso e DoH.** Su reti con proxy di
egresso il DNS di sistema può risolvere ogni host in indirizzi CGNAT
198.18.0.0/15: quegli IP appartengono al proxy, non sono gli indirizzi
reali dei servizi e non vanno mai analizzati come tali (nel dicembre
2026 hanno prodotto una falsa conclusione di "infrastruttura
coordinata" su domini che in realtà erano in parking). Per questo la
risoluzione A/AAAA riprova via DNS-over-HTTPS (`osintr/sources/doh.py`,
Google poi Cloudflare) quando il DNS di sistema restituisce solo
indirizzi non globali, e la guardia anti-SSRF rifiuta gli indirizzi
CGNAT come "non verificabili" invece di analizzarli. Il proxy non viene
mai usato per i target di scansione: il fetch diretto di un sito
target resta fuori dal proxy per disegno di sicurezza.

**Rischio.** Il proxy vede il traffico verso gli host in allowlist,
comprese le chiavi API inviate negli header a quei provider, e potrebbe
registrarlo o modificarlo. Usare solo un proxy di fiducia (tipicamente
il proprio proxy di egresso). La guardia anti-SSRF resta attiva e
invariata per tutti gli host fuori allowlist e per tutti i target di
scansione; per gli host in allowlist la risoluzione DNS la fa il proxy
(necessario dove il DNS locale risolve in CGNAT 198.18.x.x, che la
guardia rifiuterebbe).

## Interpretazione dei risultati

- Ogni risultato è un **indicatore** da rivedere manualmente, non un
  verdetto. I report distinguono fatti, interpretazioni e limiti.
- Il **verdetto** (PULITO / DA VERIFICARE / SOSPETTO / ALTO RISCHIO,
  `osintr/analysis/verdict.py`, regole in `VERDICT_RULES.md`) è un
  giudizio basato solo sulle evidenze raccolte: con dati insufficienti
  è DA VERIFICARE, mai PULITO o SOSPETTO inventati. PULITO richiede
  zero segnali di rischio: anche un solo segnale (es. dominio email
  a 1 carattere da un provider noto) impedisce il PULITO. Una persona
  non è mai PULITA (omonimia).
- I punteggi (rischio, qualità, confidenza) sono euristici e dipendono
  dai dati forniti: vanno sempre letti insieme alle evidenze citate.
- Le tabelle statiche (es. MCC/MNC) sono parziali e vanno confrontate
  con le liste ufficiali (ITU/GSMA) prima di ogni uso operativo.

## Limiti delle fonti gratuite aggiunte il 12 dicembre 2026 (v0.4.0)

- **Bitcoin (mempool.space)**: dati on-chain pubblici; saldo e flussi
  non attribuiscono un'identità al titolare e non provano da soli un
  illecito. Informativo nel verdetto.
- **GLEIF LEI**: ricerca per nome con possibili omonimi; l'assenza di
  un LEI non prova nulla (obbligatorio soprattutto per chi opera sui
  mercati finanziari). Incrociare con il registro nazionale.
- **ICIJ Offshore Leaks**: dati da leak giornalistici (Panama/Pandora
  Papers). Comparire nel database non implica un illecito (disclaimer
  ICIJ riportato nel report) e gli omonimi sono frequenti: nel
  verdetto conta solo un match forte (score ≥ 90, +15) e resta da
  corroborare.
- **RIPEstat**: descrive la rete che annuncia l'IP (ASN/prefisso/
  contatto abuse), non chi usa il sito ospitato; un ASN di hosting/CDN
  non attribuisce il sito al provider.
- **HackerTarget**: limite giornaliero gratuito per IP; reverse IP su
  hosting condiviso/CDN elenca domini senza alcun legame tra loro: un
  IP condiviso non prova proprietà comune.
- **LeakCheck / XposedOrNot (breach)**: indicano che un'email compare
  in violazioni note; non provano che l'account sia compromesso oggi
  né un illecito del titolare. Segnale unico +15 anche se entrambe le
  fonti confermano (nessun doppio conteggio).
- **Hudson Rock (infostealer)**: comparire in un log infostealer prova
  che una macchina è stata infetta e le credenziali rubate: rischio di
  compromissione/impersonificazione (+20 email/username, +10 dominio
  con dipendenti infetti), non un illecito del titolare. Alcuni
  domini vengono rifiutati dal servizio gratuito (400): limite del
  servizio, non esito sul target.
- **Hunter.io**: email pubbliche di un dominio con chiave gratuita a
  quota mensile piccola; senza chiave il modulo è dormiente. Gli
  indirizzi sono quelli pubblicati/raccolti da Hunter: verificarli
  prima di usarli, rispettando privacy e condizioni del provider.
- **Arctic Shift (Reddit)**: archivio di contenuti pubblici; lo stesso
  username può appartenere a persone diverse su servizi diversi
  (omonimia). Informativo nel verdetto.
- **Metadati PDF/EXIF locali**: dichiarati da chi ha prodotto il file,
  possono essere falsificati o assenti (autore/date/GPS sono indizi da
  corroborare, non prove). Senza `pypdf`/`Pillow` il parser stdlib
  integrato estrae il dizionario Info/EXIF di base: su file con
  stream compressi alcuni campi possono mancare, con nota in italiano
  nel risultato, mai un crash.

## Limiti delle fonti INT aggiunte il 12 dicembre 2026 (v0.5.0)

- **OpenSky (voli)**: ADS-B pubblico da ricevitori volontari; copertura
  parziale, ritardi possibili, aerei militari/privati assenti o
  filtrati. Dati di aeromobili, mai localizzazione di persone.
  Informativo nel verdetto.
- **AIS Open Waters (navi)**: posizioni AIS pubbliche con copertura
  costiera parziale (alto mare scoperto); nome/destinazione dichiarati
  dall'equipaggio possono essere errati o vecchi. AISHub API solo per
  stazioni qualificate, VesselFinder/MarineTraffic a pagamento,
  aisstream.io in chiusura 31 dicembre 2026: per questo Open Waters.
- **OpenCelliD (celle)**: coordinate stimate dell'antenna da misure
  crowd-sourced, dataset incompleto/datato; mai posizione di un
  telefono o di una persona. Chiave gratuita con registrazione,
  modulo dormiente senza chiave.
- **CISA KEV + EPSS**: KEV attesta sfruttamento attivo in natura, non
  che il target sia vulnerabile/non patchato (+15 una sola volta, da
  valutare); EPSS è una stima statistica (0 punti).
- **SEC EDGAR**: solo emittenti con obblighi SEC; documenti dichiarati
  dalla società, omonimi possibili, assenza non significativa.
- **Eurostat/INE**: statistiche aggregate ufficiali con mesi di
  ritardo; contesto territoriale, mai evidenza su persone/società.
- **TECHINT**: firme da header/cookie/meta/HTML già raccolti; falsi
  positivi/negativi possibili, evidenza riportata nel finding.
- **Registri regolatori ESMA/CONSOB**: registro interim MiCA
  alimentato dalle autorità nazionali con ritardo (aggiornamento
  settimanale); la CONSOB non pubblica un'API: le sue decisioni
  crypto sono le righe CONSOB del file NCASP ESMA, i comunicati
  consob.it restano la fonte primaria. Assenza CASP ≠ illecito se
  attività solo su patrimonio proprio.
- **Registro societario portoghese**: scheda gratuita eInforma
  (aggregatore), NON certidão permanente ufficiale; gerente,
  capitale e oggetto sociale non sono nella scheda gratuita
  (firmum.eu/rigorbiz.pt li mostrano ma dal VM rispondono con
  challenge Cloudflare/403, verificato live 2026-12-12): restano
  consultazione manuale dai link nel JSON. Un NIF PT di 9 cifre con
  prima cifra societaria e checksum valido è riconosciuto come
  società PT: un telefono spagnolo di 9 cifre resta telefono salvo
  coincidenza del checksum (ambiguità dichiarata).
- **Red flag di contenuto**: indicatori dalla sola homepage
  (noindex, area clienti, arbitraggio, promesse); siti legittimi
  possono averli: contano in combinazione, pesi in VERDICT_RULES.md.
- **Non integrabili**: SIGINT, COMINT, ELINT vera, MASINT, HUMINT
  richiedono intercettazioni, sensori, fonti umane e autorità legale
  statale; MEDINT non pertinente alle indagini dell'utente.

## Uso responsabile

Chi usa questo strumento è responsabile di rispettare le leggi applicabili
(privacy, protezione dei dati, condizioni d'uso delle fonti) e di
verificare ogni conclusione prima di agire sulla base di essa.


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
