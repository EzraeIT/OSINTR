# Changelog

## 0.18.40 — 2026-12-16
Ranking IA cascata resiliente dopo test v49 sul telefono (timeout 45s, fallback a regole, budget 257/300s, verdetto DA VERIFICARE 6): provider IA in gara parallela invece di catena sequenziale (prima Gemini con retry modelli poteva consumare tutto il timeout senza raggiungere Groq/OpenRouter), prima risposta valida entro deadline vince, esiti tardivi ignorati; prompt ranking compatto (6000 caratteri, motivazioni brevi). Inclusione, tetti, budget e verdetto restano deterministici; nessun candidato escluso dall'IA. Regressione tests/test_ai_cascade_race_01840.py, solo sintetici. Zip personale v50, nessuna pubblicazione GitHub.

## 0.18.39 — 2026-12-16
v0.18.39: Correzioni dal test v48 sul telefono: budget pivot totale incluso seed, target scoperti e sintesi IA finale (riserva finalizzazione, seed al massimo 40% del budget se la cascata puo' scoprire target, sintesi IA con deadline dura nel budget); chiusura rapida per nome DNS che non risolve (fonti dipendenti dal sito vivo saltate con motivo, passive storiche raccolte); report parziale sempre persistito in timeout anche senza snapshot (username incluso, nodo partial con verdetto provvisorio); fallback schema ai-advanced (sintesi non ancorata scartata, sezioni valide salvate, sintesi deterministica citata); case_ref propagato a executive e prove chiave dai contributi reali del verdetto (evidenze generiche SRC_* fuori dalle prove chiave). Regressione tests/test_v48_budget_dns_ai_01839.py, solo sintetici. Nessuno zip e nessuna pubblicazione GitHub in questa fase.

## 0.18.38 — 2026-12-16
Concorrenza/thread/cache/database: singleflight GET cache HTTP e DNS/TLS/GreyNoise, chiave cache sensibile a varianti header, statistiche atomiche, righe cache malformate scartate, pruning/tetti memoria, chiusura cache thread-safe; database casi con connessioni chiuse, WAL/busy-timeout, indici, upsert atomico e snapshot coerente; timeout fonti dominio dall'avvio reale con cancellazione cooperativa dei task in coda, batch pivot con deadline budget, guard DoH per-thread, throttle atomici crt.sh/VirusTotal, copie difensive cache in memoria. Regressione tests/test_concurrency_cache_db_01838.py, solo sintetici. Nessuno zip e nessuna pubblicazione GitHub in questa fase.

## 0.18.37 — 2026-12-16
 fuzz/property deterministico locale su parser e input malformati (mutazioni seed fisso, solo sintetici, guard tests/test_fuzz_parsers_01837.py). Bug corretti: verdetto crashava con errors scalare nel report (outcomes), URL IPv6 malformata crashava _host e altri punti hostname (correlazioni, feed, social, archive, public_web, urlscan, evidence, web_content, scanner dominio), csv.Error interno trapelava da CSV dataset crypto/rischio/geo/forge/history e CSV EGMS illeggibile, redact_obj RecursionError su nesting profondo (tetto 32), parse_ai_json accettava nesting migliaia di livelli e surrogati solitari che esplodono in UTF-8 (tetto 64, U+FFFD), errori timestamp con repr illimitata ed epoch NaN/infinito. Proprieta' in suite: score verdetto in [0,100], normalizzazione target idempotente, nessun crash inatteso. Nessuno zip e nessuna pubblicazione in questa fase. Solo sintetici.

## 0.18.36 — 2026-12-16
Preparazione rilascio locale: nuovo RELEASE_INVENTORY.md con file inclusi/esclusi, licenza MIT/NOTICE, dipendenze Python opzionali per extra con licenze upstream dichiarate, strumenti esterni rilevati ma non incorporati e verifica finale wheel/sdist. Audit bug corretti: pypdf/exifread importati opzionalmente ma non dichiarati (extra media), maigret/sherlock-project assenti dagli extra (username-tools), python-dateutil duplicato in all, osintr/radio/README.md assente dalla wheel (package-data), MANIFEST.in senza install.sh/esempi/script/CI/SECURITY/inventario, .dockerignore assente con contesto Docker potenzialmente contenente cache/report/archivi locali, .gitignore senza .osintr_cache/zip/export locali. Dockerfile copia anche NOTICE. Guard tests/test_release_inventory_01836.py. Nessuno zip e nessuna pubblicazione GitHub in questa fase. Solo sintetici.

## 0.18.35 — 2026-12-16
Documentazione/esempi sintetici verificati automaticamente: nuovo guard tests/test_docs_examples_01835.py esegue offline gli esempi Python in README/plugin, parsa i blocchi JSON, controlla sintassi shell, parsa i comandi osintr documentati con i parser reali (placeholder sostituiti da valori sintetici), verifica link interni, tabelle Markdown, versione pyproject/__init__/GUIDA/CHANGELOG e conteggio sottocomandi. Audit bug trovati e corretti nelle docs: esempio haversine_km con Coordinate (prima TypeError), bbox satellite negativo ora --bbox=... (prima argparse lo rifiutava), pipe non escapati in due tabelle COMANDI, placeholder <cartella-bundle> quotato in shell, versione GUIDA e conteggi test/sottocomandi obsoleti rimossi/allineati, pip install osintr non piu' presentato come disponibile, email esempio su dominio riservato .invalid, esempio plugin con enable list esplicita e output stampato. Solo sintetici.

## 0.18.34 — 2026-12-16
Qualita' codice/tipi/lint mirato senza refactor rischiosi: audit statico completo del pacchetto (215 file, ~95.600 righe; nessun except nudo, default mutabile, confronto ==None, is-con-letterale, definizione duplicata, shell=True, verify=False, eval/exec o pickle; compileall senza SyntaxWarning/DeprecationWarning; annotazioni di ritorno su 2666/2744 funzioni). Rimossi 41 import inutilizzati in 27 file dopo verifica che nessuno fosse un re-export usato altrove (resta quello marcato noqa in forensic_integration). Nuovo guard tests/test_code_quality_01834.py applicato in suite senza dipendenze: grammatica Python 3.10 su codice/tests/script (compatibilita' iPhone/iSH), regressioni lint oggettive e import inutilizzati nel pacchetto (rispetta __all__ e noqa di re-export). Config ruff (regole anti-bug E9/F63/F7/F82/F401/B006/B008/E711/E712, target py310) e mypy (python 3.10, ignore_missing_imports) in pyproject per chi ha i tool; qui non installati, quindi non eseguiti: il guard AST copre gli stessi controlli oggettivi. Lasciate di proposito 117 f-string senza placeholder (cosmetiche, edit di massa rischioso) e 6 assert di narrowing su invarianti interne. Solo sintetici nei test.

## 0.18.33 — 2026-12-15
Spiegazioni IA citate/controllo allucinazioni: `--ai-explain` e sintesi AI predefinita non sono piu' testo libero, ma affermazioni/limiti/prossimi passi strutturati con citazioni validate e testo ricostruito deterministicamente; `--ai-advanced` richiede citazioni anche per sintesi caso e limiti. Affermazioni scartate se citazione inventata/assente, identificatore/dominio/data/numero non presente nelle evidenze citate, verdetto o punteggio contraddetti, oppure fonte saltata/in errore raccontata come pulita/negativa (e viceversa). Risoluzione entita' e ranking pivot ancorati a ID noti (candidati/entita' inventati o duplicati scartati; probabile senza corroborazione oltre nome/candidato declassato a possibile, confidenza bool/NaN rifiutata, identita' mai attribuita). Evidenze inviate ai provider: snapshot minimo, segreti redatti, controlli/bidi rimossi, JSON sempre valido con potatura strutturale e troncamento dichiarato, blocco marcato come dati non fidati anti prompt-injection; prompt provider diretti bounded/redatti e mai troncati in silenzio. Parser JSON IA: riparazioni solo fuori dalle stringhe, chiavi duplicate e costanti NaN/Infinity rifiutate. Audit: corretta race plugin stderr oltre limite se processo finiva prima del polling. Regressione tests/test_ai_citations_01833.py, solo sintetici.

## 0.18.32 — 2026-12-15
Geo/indirizzi/coordinate prudenti: Nominatim valuta fino a 5 candidati (coordinate/bbox/importance validate, componenti civico/via/CAP/localita'/stato/paese, precisione building/street/locality/postcode/region, stato corroborated/plausible/ambiguous/inconclusive, alternative distinte dichiarate, identity_assertion sempre false); paese diverso segnalato solo con match non ambiguo e paese atteso assente dalle alternative, componenti in conflitto = inconcludente. CNPJ geocodificato con CEP e paese. Coordinate: bool/stringhe/NaN rifiutati, segno-emisfero contraddittorio e DMS frazionario misto rifiutati, destination/bbox/grid/geohash finiti e ai bordi, bounding box con arco longitudinale piu' corto e attraversamento antimeridiano. Formati: KML/GPX/CSV con tetti, DTD/entita' XML rifiutate, route GPX, CSV BOM/duplicati; GeoJSON GeometryCollection, altitudine/bbox finiti e CRS non WGS84 rifiutato; validazione geometrie completa. Mappe: dimensioni validate, punto singolo centrato, proiezione antimeridiano, tile URL senza segreti/credenziali e segnaposto solo nel percorso, latitudine Mercator clampata. Geotag: citta' esterne ambigue/inconcludenti rifiutate, raggio da bbox, accuracy non sotto raggio luogo, alias rotti rimossi; movimento con soglie finite, stesso timestamp distante = anomalia e centroide longitudine circolare. Regressione tests/test_geo_address_01832.py, solo sintetici.

## 0.18.31 — 2026-12-15
Societa'/amministratori/soci e cambi nel tempo: nuovo normalizzatore unico company_people (ruoli socio/socio-amministratore/amministratore/rappresentante legale multilingue, presente nel registro vs cessato dichiarato, date ingresso/nomina/uscita validate, socio persona giuridica con CNPJ, rappresentante legale annidato QSA come soggetto distinto, dedupe senza fondere societa' diverse, ambiguita' stesso nominativo, identity_assertion sempre false). Scanner societa' espone company_people/summary e linked_people con ruolo reale (prima ogni socio QSA era etichettato amministratore/gerente). Correlazioni distinguono amministratori/rappresentanti/soci ed ex; pivot mantiene ex in cascata a priorita' minore e include rappresentante annidato. Timeline con ingresso/nomina/uscita e dettaglio nominativo/ruolo (persone diverse stessa data non fuse), cambio situazione societaria. Watch/confronto caso includono snapshot societario e firme soggetti: voce scomparsa dichiarata cessazione non provata (copertura/fonte da verificare), baseline assente senza deduzioni. Report markdown/rete elenco completo con ruolo/stato/date. Audit bug: QSA malformato/nullo e nomi numerici non crashano/diventano persone, date invalide non inventate, gerente/consigliere/socio-amministratore riconosciuti. Regressione tests/test_company_people_01831.py, solo sintetici.

## 0.18.30 — 2026-12-15
Username/social anti-omonimia: nuovo classificatore deterministico (specificita' handle generico/corto, esatto/variante/somiglianza visiva, corroborazioni link ufficiale/reciproco e identificatori pubblici condivisi, conflitti, inconcludenti separati da assenza; identita' mai attribuita). Scanner username espone social_matching e annota i contatti: profilo non corroborato = possibile omonimo e pivot a confidenza bassa; nel pivot da sito solo le piattaforme linkate ufficialmente sono corroborate. Audit bug: link social letti dagli href reali con host esatti e percorsi riservati esclusi (max.com non e' x.com, groups/login/share non sono profili), URL Maigret inclusi nei contatti con deduplica canonica, parser Sherlock senza righe di servizio, socialscan 'not available' non piu' invertito, alias Maigret validati, fallback HTTP con login-wall/soft-404 inconcludente, titoli generici/email di ruolo non diventano contatti, handle con trattino in cascata e generici da fonti deboli fermati, impersonificazione brand con handle ufficiale esatto non piu' alto rischio. Regressione tests/test_social_match_01830.py, solo sintetici.

## 0.18.29 — 2026-12-15
Sanzioni/PEP/watchlist anti-omonimia: classificatore deterministico unico (categoria sanzioni/PEP/watchlist, nome esatto/specificita' token, riscontri identificativo/data/paese/tipo, conflitti, ambiguita' multi-voce, dedupe; score provider secondario, NaN/infinito scartato). Punti: sanzioni corroborata 30/probabile 15/possibile 8, watchlist 20/10/5, PEP contesto 0, omonimia debole/conflitto 0; identita' mai attribuita. OpenSanctions parsato con schema persona/societa', alias/topic/date/paesi/identificatori; CSL trade.gov con alias/ID/programmi/paesi e contesto paese/tipo/identificativo dagli scanner. Audit bug: finding OpenSanctions non vale piu' 25 punti per sola omonimia, nome provider OpenSanctions non classifica tutto come sanzioni, ICIJ generico e regolatore ESMA per sottostringa generica a 0 punti (dominio esatto resta forte), report salvati riclassificati offline. Dataset rischio locale: categoria pep e classificazione/punti per match. Regressione tests/test_watchlist_01829.py, solo sintetici.

## 0.18.28 — 2026-12-15
Metadati immagini/documenti sicuri: EXIF locale ora anche PNG (chunk eXIf con CRC verificato + testi tEXt/iTXt/zTXt limitati), WebP (chunk EXIF) e TIFF diretto oltre a JPEG; coordinate GPS validate (intervallo, minuti/secondi, riferimento emisfero, denominatore zero) e scartate con avviso se impossibili, altitudine con segno da GPSAltitudeRef, data/ora GPS combinata UTC, offset fuso EXIF applicato e assunzione UTC dichiarata (timezone_assumed_utc), date future segnalate. Valori metadato ripuliti ovunque (controlli/escape terminale/bidi rimossi, segreti redatti, lunghezza limitata): EXIF, PDF Info, proprieta' OOXML, link/nomi incorporati. PDF: decompressione stream limitata (anti zip-bomb), date validate con fuso (impossibili scartate), JavaScript/azioni rilevati anche con nomi escape esadecimali (/J#61vaScript). OOXML: link esterni da .rels parsate (qualsiasi schema, anche file://), campi DDE/INCLUDETEXT rilevati, autori revisioni/commenti e proprieta' custom, tetti parti. Forensics documento senza crash (immagine senza EXIF/PDF illeggibile = esito dichiarato), mismatch estensione/contenuto segnalato, hash in streaming e tetto 128 MB dichiarato. Formato immagini: dimensioni WebP VP8/VP8L/VP8X, validazioni JPEG/PNG/BMP, pixel NaN rifiutati. Nuovi codici DOC_EXTERNAL_FIELDS/DOC_FORMAT_MISMATCH/DOC_DATE_FUTURE con pesi documentati. Regressione tests/test_metadata_safe_01828.py, solo sintetici.

## 0.18.27 — 2026-12-15
Archivi web/snapshot/confronto contenuti nel tempo: homepage archiviata (Wayback CDX o urlscan esistenti) recupera anche il primo snapshot distinto e confronta primo/ultimo in modo deterministico (similarita' testo su shingle, titolo/meta, percorsi interni, host esterni, email/telefoni/social/crypto/company-id aggiunti/rimossi, red flag cambiate, caveat su dinamico/troncamento; impronte senza HTML/testo grezzo ne' shingle persistiti). Fonte Wayback HTTPS con validazione host homepage/timestamp/status/data futura, sintesi CDX (campione versioni distinte per digest, prima/ultima cattura) e copertura complete/partial/unavailable: errore di una API = degraded, mai assenza provata; INF_NO_WAYBACK solo a copertura completa. Audit bug: snapshot futuri o di altra homepage/status non-200 scartati, UUID urlscan validato e query originale ripulita. URL storici: normalizzazione che preserva path/query case-sensitive, host/IDNA/porte default, query sensibili redatte, URL fuori dominio esclusi, date future/invalide non presentate come osservazioni, osservazioni per fonte con status/mime piu' recenti, totali/troncamenti e copertura parziale dichiarati. Bundle prove include storia/confronto e segnala hash HTML diverso da scansione. Regressione tests/test_archive_compare_01827.py, solo sintetici.

## 0.18.26 — 2026-12-15
Sicurezza plugin/tool esterni: ambiente subprocess senza segreti della shell (chiavi/token/passphrase OSINTR_*) ne' variabili di iniezione codice; tool attivi mai eseguiti neppure per probe versione senza --authorized-active, binari solo da PATH assoluti, cwd temporanea, timeout finito con probe incluso e limiti rlimit, target privati/locali solo attivi autorizzati. Plugin: valori segreti redatti nel report, hook blocca anche kill/listdir fuori radici/chmod/link/symlink, limiti stderr/file temporanei, timeout totale serie, entrypoint rivalidato, enable solo se scoperto, finding plugin con cap verdetto 15 (interpretazione non verificata). Runner interno: output limitato 4 MB/stream, stdin chiuso. Regressione tests/test_plugin_external_security_01826.py, solo sintetici.

## 0.18.25 — 2026-12-15
Backup/ripristino config+casi: nuovi `osintr backup create|verify|restore` (totale 143 sottocomandi). ZIP v1 con manifest/hash SHA-256, snapshot SQLite coerente (backup API) con valori segreti noti e pattern credenziali redatti nella copia, config pubblica solo allowlist non segreta; chiavi API incluse solo con `--include-secrets` in payload cifrato/autenticato PBKDF2-HMAC-SHA256 600k + HMAC-CTR/HMAC, passphrase da prompt o `OSINTR_BACKUP_PASSPHRASE`, mai argomento CLI, manifest o riepilogo. Verifica anti-duplicati/traversal/symlink/zip-bomb/hash/schema/SQLite; restore validato prima di scrivere, rifiuta overwrite senza flag, crea copie `.pre-restore-*` 0600, rollback best-effort e preserva chiavi esistenti se backup senza segreti. Audit bug: output `case list/show/create/note/export/compare/report` redigono pattern `NOME_API_KEY=...` e valori chiave noti anche non etichettati; markdown caso redatto; wizard `--setup` non sovrascrive piu' config.json corrotta; salvataggio config anti-symlink/temp unico/fsync. Regressione tests/test_backup_restore_01825.py, solo sintetici.

## 0.18.24 — 2026-12-15
Lingua report IT/EN coerente: modulo presentation/i18n unico (normalize_lang en-US->en, sconosciuta->it), `osintr case report --lang it|en` per HTML/PDF caso (chrome, sintesi esecutiva, nav, meta, pagina), grafo HTML con lang e legenda/verdetto tradotti, export html con lang. Etichette verdetto tradotte solo in presentazione (CLEAN/NEEDS CHECKING/SUSPICIOUS/HIGH RISK): dati persistiti e dettagli sorgente invariati, nota dichiarata nel report. Audit: codici finding REGISTRY_PIVOT_LINK/REGISTRY_PIVOT_DOMAIN_LINK/SRC_WEB_SEARCH_EVIDENCE senza testi IT/EN aggiunti (tutti i 62 codici bilingui), parametri lista formattati senza repr Python, html lang corretto. Regressione tests/test_report_lang_01824.py, solo sintetici.

## 0.18.23 — 2026-12-15
Integrita' evidence bundle/verifica offline: manifest v2 con sezione integrity (algoritmo, file_count, total_bytes, root_sha256 deterministico sulle voci), scritture atomiche con fsync e cartelle bundle uniche anche nello stesso secondo (niente sovrascrittura). Verifica rigorosa senza crash: accetta cartella o manifest.json, controlla versione, voci malformate/duplicate, nomi non sicuri/traversal, hash/dimensioni, file extra ricorsivi inclusi sottocartelle/symlink/nascosti, manifest.sha256 malformato e coerenza root/totali. Ancora esterna opzionale --expected-manifest-sha256: senza, coerenza interna dichiarata ma autenticita' non provata (manifest+hash interno possono essere riscritti insieme). Audit: manifest non-oggetto/lista files invalida non crashano piu', original_url archiviato ripulito da query sensibili. Regressione tests/test_evidence_integrity_01823.py, solo sintetici.

## 0.18.22 — 2026-12-15
Gestione casi/note/decisioni e confronto nel tempo: stato caso (aperto/in-corso/in-attesa/chiuso/archiviato, migrazione DB vecchi), note utente e decisioni datate con motivo/autore/target (`case note|decide|status`, `case list --status`, sezioni in show/markdown/export). Audit bug: ref con spazi normalizzato ovunque (eventi non piu' orfani), target_type aggiornato su target esistente, NaN/infiniti nei dati evento/snapshot salvati come null (JSON sempre valido). Confronto scansioni: stessa scansione registrata due volte deduplicata e dichiarata, target raggruppati senza distinzione maiuscole, andamento per target (serie punteggi, delta totale, cambi verdetto, giorni prima/ultima), copertura per scansione (modalita', fonti ok/errore) con avvertenze quando modalita' diverse o elementi scomparsi con piu' fonti in errore (copertura ridotta, non rimozione provata); date con offset compatto parsate anche su Python 3.10, score NaN/infinito = n/d. Regressione tests/test_case_notes_compare_01822.py, solo sintetici.

## 0.18.21 — 2026-12-15
Salute provider/rate-limit/quota/retry prudenti: tracker per host nel client HTTP (stato ok/degraded/rate_limit/auth/error, richieste/fallimenti, cooldown, quota dichiarata; snapshot provider_health nel risultato pivot, solo host e metadati, mai URL/query/chiavi). Retry-After parsato in secondi e HTTP-date, header quota comuni (remaining/limit/reset epoch s/ms o delta) normalizzati e persistiti nei metadati fonte con attesa in italiano. Cooldown: attesa breve (<=5s) rispettata, attesa lunga = 429 dichiarato senza nuova chiamata ne' consumo quota; 200 con quota rimanente 0 attiva cooldown fino al reset. Retry di status/rete solo GET idempotenti e transitori (408/425/502/503/504/rete, 429 solo attesa breve) con backoff limitato; POST mai ritentata dal client. Audit bug: scanner dominio non ritenta piu' 429/quota/chiave dopo 1s; DuckDuckGo 429 passa al fallback senza raffica e 202/503 attende; registri Brasile 429 va a fallback/ferma varianti invece di martellare; AI 429 con attesa >60s salta il secondo giro, attesa breve rispettata; parametri HTTP NaN/infiniti rifiutati. Doctor live riusa parser Retry-After (anche HTTP-date). Regressione tests/test_provider_health_01821.py, solo sintetici.

## 0.18.20 — 2026-12-15
Export/accessibilita': JSON modello grafo versionato (schema osintr.graph-model v1, TLP dichiarato) e GraphML tipizzato per Gephi/yEd aggiunti a --export-format, `osintr export json|graphml` e `case export --format graphml` (case json resta caso grezzo per compatibilita'); --csv-section entities|findings|correlations anche in scansione, formati duplicati deduplicati. Audit export: CSV neutralizza formula injection da dati target (=,+,-,@,|,%), score NaN/infiniti/booleani vuoti; JSON/JSONL redazione segreti ricorsiva (annidati inclusi) e valori non finiti a null; GraphML deduplica nodi, scarta archi verso nodi assenti, caratteri di controllo rimossi. Report HTML grafo/caso accessibili: skip link, focus visibile, nodi con aria-label descrittivo e aria-pressed, filtri che rimuovono nodi nascosti dal tab order, live region per conteggio/dettaglio, tabelle con caption e th scope=col, nav etichettata, prefers-reduced-motion e forced-colors. Regressione tests/test_export_a11y_01820.py, solo sintetici.

## 0.18.19 — 2026-12-15
Qualita' dati/deduplica/fonti indipendenti/contraddizioni: famiglie di provenienza (alias/mirror stessa catena — RDAP/WHOIS, BrasilAPI/Minha Receita/Casa dos Dados, sito/homepage/contatti, stesso host URL — contano una fonte sola; input utente/report interno non corroborano). Confidenza: bonus indipendenza solo da famiglie verificabili nella provenienza persistita, numero dichiarato senza supporto senza bonus; contraddizioni deduplicate (anche stringa singola) e penalita' una volta per contraddizione distinta. Risoluzione entita': stesso identificatore riemesso in formati diversi fuso con provenienza/fonti/contraddizioni unite e occorrenze contate, non piu' "piu' identificatori forti" da duplicati; wallet case-sensitive mai fusi. Correlazioni: dedup anche non-persona senza perdere provenienza, review indipendenza per famiglie. Sintesi esecutiva: finding duplicati fuori dalle prove chiave, sezione data_quality (duplicati rimossi, contraddizioni, link a singola famiglia, famiglie fonte), contraddizioni in incertezze/prossime verifiche. Grafo: indipendenza per famiglie, contraddizioni solo negazione stesso concetto o antonimi di stato (niente falsi positivi da relazioni non correlate). Verdetto: dedup finding normalizzato case/accenti/punteggiatura. Feed pivot: due tool sullo stesso profilo/piattaforma non indipendenti. Timeline: merge varianti label/target. Regressione tests/test_data_quality_01819.py, solo sintetici.

## 0.18.18 — 2026-12-15
UX CLI/doctor/install iPhone: errori argparse brevi in italiano (niente usage chilometrico su schermo piccolo), suggerimento opzione simile per typo, intestazioni help italiane; valori numerici fuori range rifiutati con motivo invece di corretti in silenzio (depth/workers/budget/timeout/min-shared), conflitti --fast/--full e --no-cache/--refresh dichiarati, BrokenPipe pulita. Doctor: probe rete parallele limitate (28 host, niente silenzio fino a 84s), progresso immediato, cartella report non scrivibile o file al posto della cartella = ERRORE, guard su ai_sources/cache/tool detection. Install: wrapper con quoting POSIX sicuro per percorsi con spazi/$/apostrofi, errore scrittura wrapper dichiarato, esempio finale corretto e invito a osintr --doctor. Regressione tests/test_cli_ux_01818.py, solo sintetici.

## 0.18.17 — 2026-12-15
Sicurezza/prestazioni: redirect cross-origin o downgrade senza Authorization/cookie/chiavi API; host IP numerici non canonici rifiutati e IPv4 incorporati in NAT64/6to4/Teredo/mapped validati; download dataset e Copernicus HTTPS con DNS pinnato, token non inoltrato cross-host, screenshot evidence solo urlscan.io HTTPS. Cache/report non conservano header firmati, URL pre-firmati, Basic/cookie/JSON segreti. Prestazioni senza ridurre copertura: cache DNS validata 60s, contesto TLS riusato, throttle per-host atomico in parallelo, cache SQLite WAL. Regressione tests/test_security_perf_01817.py, solo sintetici.


## 0.18.16 — 2026-12-15
Audit domini/crypto/telefono/email: postura email da DNS pubblico senza chiave (`email_auth`: MX/null-MX, SPF, DMARC, MTA-STS, TLS-RPT, CAA, BIMI; DKIM dichiarato non determinabile senza selettore/messaggio; assenza solo da risposta definitiva, guasti resolver = lacuna copertura; finding aggregato debole EMAIL_AUTH_WEAK +3). Senza dnspython i record non-A usano fallback DoH gratuito (TXT/MX/CAA inclusi) o errore onesto, mai vuoti falsi. Crypto: famiglie XRP (XRPL pubblico) e Stellar/XLM (Horizon) verificate live 2026-12-15 con indirizzi sintetici (conto inesistente = not-activated, non errore), checksum XRP/XLM/EIP-55/segwit validati, LTC/DOGE/SOL/XRP/XLM classificati e scansionati in cascata, estrazione sito checksum-aware per tutte le famiglie. Email: validazione rigorosa (punti/label/TLD/IDNA punycode), analisi locale disposable/free integrata nello scanner (EMAIL_DISPOSABLE +8). Telefono: validazione stdlib sempre affiancata a phonenumbers, zero iniziale fissi preservato, carrier con caveat portabilita', fiducia verdetto solo se numero valido (non solo possibile). Regressione tests/test_domain_crypto_contact_01816.py, solo sintetici.


## 0.18.15 — 2026-12-15
Report esecutivo una pagina nel report caso HTML/PDF (prima pagina PDF limitata: giudizio, base decisione, max 5 prove, 4 collegamenti, timeline essenziale, incertezze, prossime verifiche, troncamenti dichiarati). Timeline con precisione reale anno/mese/giorno/ora (anno/mese non presentati come 1 gennaio/1 del mese), date future marcate, fonti unite per stesso evento, NaN/invalidi sicuri, markdown protetto. Risoluzione entita': componenti collegate con stati distinti (collegamento forte provvisorio, possibile omonimia, variante nome, infrastruttura condivisa, debole), identity_assertion sempre false, conferme/smentite esplicite. Confidenza evidenza calibrata 0-100 con fattori (dichiarata, classe fonte, specificita', indipendenza, eta', contraddizioni): solidita' prova, non probabilita' illecito; finding noto con confidenza bassa/debole pesa 40% del peso documentato. Audit: graph/report non perdono piu' date_confidence, fonte/confidenza finding; punti NaN/infiniti/booleani scartati. Regressione tests/test_executive_01815.py, solo fixture sintetiche.

## 0.18.14 — 2026-12-15
Registro Estonia EE (e-Business Register RIK, ricerca pubblica senza chiave verificata live 2026-12-15 per nome/codice esatto/vuoto; solo dati base, entita' cancellate non restituite, nessun SLA: dichiarato). Audit altre fonti gratuite: Lituania JAR HTTP 500 e Slovacchia RPO HTTP 503 alla verifica live, non integrate; Danimarca/Irlanda/Svezia/Croazia richiedono credenziali gratuite, fuori finche' non ci sono. Stabilita' ripresa pivot: checkpoint con impronta seed/opzioni/versione, scadenza 7 giorni, report riusati solo se nella cartella output, completi e coerenti target/tipo (scarti dichiarati); checkpoint cancellato a cascata completata e file _parziale rimosso a scansione completa. Regressione tests/test_registries_checkpoint_01814.py, solo fixture sintetiche. Audit finale: impronta checkpoint include fast/preset/plugin/tool esterni/cache/evidence (report fast mai riusato in full), checkpoint conservato se cascata incompleta, data futura/tipo mancante scartati; verdetto rete PULITO vietato con target saltati per budget/tetto o score incoerente; chiavi candidato IA lunghe via ID brevi K1..; EE status non-OK = errore e zero iniziale codice preservato, help registries include EE; test install ermetici (-S), phone/PDF robusti a versioni librerie. Regressione tests/test_audit_finale_01814.py.

## 0.18.13 — 2026-12-15
Audit cascata IA e giudizio rete: pertinenza NaN/infinita/fuori range scartata senza crash; prompt IA mai troncato (citazioni come ID brevi ritradotti in riferimenti esatti, candidati omessi dichiarati e riproposti); timeout IA limitato dal budget residuo e circuit breaker dopo errore/timeout (niente chiamate ripetute/thread sovrapposti); riscoperta trasversale invalida pertinenza IA stale; entities_discovered riallineate ai campi IA finali. Verdetto rete: PULITO solo con copertura pertinente completa (errori/parziali/senza verdetto lo vietano), score malformati robusti, correlazioni forti deduplicate, coverage/decision_basis/next_checks espliciti. Report pivot mostra priorita' IA per nodo, sintesi ondate, copertura e prossime verifiche. Regressione tests/test_ai_cascade_audit_01813.py, solo fixture sintetiche.

## 0.18.12 — 2026-12-15
Cascata pivot assistita da IA (opt-in con --ai-pivot o --ai-advanced): durante la cascata l'IA propone pertinenza 0-100, motivazione e citazioni per i target gia' scoperti e ammessi dalle regole; il motore valida chiavi e citazioni (inventate = proposta scartata) e riordina solo dentro fasce deterministiche (profondita', forza, classe identificatore). Inclusione, tetti per tipo, budget, score e verdetto restano a regole; senza IA, in errore o timeout (45s) ordine a regole identico. Registro in ai_priority (ondate, applicate, scartate, provider). Test tests/test_ai_cascade_01812.py, solo fixture sintetiche.

## 0.18.11 — 2026-12-15
Fixture e documentazione anonimizzate: rimossi da codice, tests, script, docs, esempi e PDF nomi/siti/persone e identificatori dei casi di prova reali; sostituiti con entita' sintetiche equivalenti (checksum validi per CNPJ/NIF/IBAN/wallet, score e comportamento preservati). Test live su target pubblici generici. Nuovo guard tests/test_no_real_identifiers_01811.py: scan pacchetto/nomi file/PDF contro hash SHA-256 di identificatori noti, senza valori reali leggibili nel test.

## 0.18.10 — 2026-12-15
Ponte nome/marchio -> registro Brasile (v0.18.10): lo scanner nome societa' interroga la ricerca pubblica gratuita Casa dos Dados sulla base aperta Receita Federal (POST api.casadosdados.com.br/v5/public/cnpj/pesquisa, filtro nome_empresa, senza chiave; verificata live 2026-12-15). Candidati CNPJ accettati in cascata solo con match forte (ragione sociale/nome fantasia contiene tutti i token del nome, o match esatto); totale ambiguo >20 senza match esatto, match deboli e nomi generici restano dichiarati degraded/skipped con motivo, nessun CNPJ inventato e nessuna omonimia scansionata. Varianti LOTTERIA/LOTERIA provate; ATIVA prima, poi senza filtro situazione. La scheda completa (soci, telefono) arriva dalla cascata sul CNPJ via BrasilAPI/Minha Receita; soci riscoperti in piu' societa' salgono in coda e il tetto per tipo si applica alla selezione, cosi' amministratori e soci comuni non vengono tagliati dai soci di una sola societa'. Flag coverage societa' allineato (fonti decisive web_search/brazil_name_search, degraded = copertura insufficiente). Mappa PDF di rete: archi di provenienza pivot (blu puntinato, con lista) distinti dalle correlazioni. Simulazione da fixture anonimizzate: depth2 10 nodi pertinenti con 4 CNPJ societa' collegate e telefono condiviso; depth3 raggiunge amministratori/soci comuni e telefoni registrati. Regressione tests/test_brazil_name_bridge_01810.py.

## 0.18.9 — 2026-12-15
Cascata senza rumore (fix test su fixture anonimizzata v0.18.8: 20/25 nodi da dorking review ScamAdviser, JS esterni fb.me/w3.org/CDN e match ICIJ sul solo acronimo, username verificato mai scansionato, verdetto rete ALTO RISCHIO 74 contaminato da fb.me). Dorking/darkweb mention/review, JS/link esterni, URL storici e urlscan citano domini di terzi: non sono target salvo stesso registrable, sottodominio, label con token brand distintivo (>=5) o ID analytics condiviso; da dorking entrano solo identificatori forti citati (CNPJ/email/wallet/IBAN/telefono). Acronimi brevi (<=4 lettere) non sono token distintivi: ICIJ richiede tipo Entity/Officer/Intermediary (mai Address), match forte e nome completo, con dedupe; match debole = nessun nodo e nessun +15 (verdetto ricalcolato dai match, flag salvato ignorato). Priorita' coda per profondita': depth1 forti e username Telegram verificato prima dei deboli depth2. Verdetto rete ponderato: solo rami pertinenti, rami deboli esclusi e dichiarati, bonus solo correlazioni forti tra pertinenti. Nome societa' Brasile: query CNPJ/soci rafforzate, dorking vuoto = degraded (copertura ridotta, non assenza). Schema HTML: grafo principale solo target pertinenti scansionati, skipped/discarded nelle liste separate. Simulazione da fixture anonimizzate: 6 nodi (seed, sottodominio, username, due marchi, variante), verdetto rete 9. Regressione tests/test_pivot_noise_0189.py.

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
Verdetto calibrato banda QZX reale: alfacripto 66->56 SOSPETTO forte,
qzxlotteria 49->44, qzxbank 32; breakdown finding_contributions con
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
Patch da screenshot installazione iSH-AOK di Giorgio: install.sh crea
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
Correzioni da prova Giorgio v0.15.2 (CNPJ riconosciuti ma BrasilAPI
irraggiungibile, correlazioni 0; --ai-advanced Gemini schema invalido
senza fallback; qzxlotteria fast score 27). HTTP generale: IPv4 prima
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
provider_tentati registrato senza chiavi. Verdetto fast qzxlotteria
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
Correzioni da prova QZX completa: CNPJ 14 cifre senza formattazione
riconosciuti con checksum prima del telefono (6 CNPJ QZX testati) ed
estratti dal contenuto solo se checksum valido. Correlazioni da
registro societario completo (telefono, email, soci, indirizzo,
ragione sociale/nome commerciale, dominio/homepage, CNPJ normalizzato
e societa scoperta dal sito) con forza, provenienza per target e
motivo; soci/indirizzo deboli per omonimia/uffici condivisi.
Calibrazione verdetto: opacita legale correlata cap gruppo 25,
AbuseIPDB ridotto su IP CDN/hosting condiviso, IntelligenceX per
numero/tipo bucket, duplicati INF_* rimossi. Fixture: qzxlotteria.com
SOSPETTO 41 (non ALTO RISCHIO 76), alfacripto.com DA VERIFICARE 1 con
1 hit WHOIS +2. Errori HackerTarget/additional_pages/archived_homepage
deduplicati con messaggi italiani unici. Regressioni
tests/test_regression_0151.py.

## 0.15.0 — 2026-12-13
Correttezza prima della velocita' (correzione Giorgio): default full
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
Fallback homepage archiviata da prova iPhone (curl alfacripto/www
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
Correzioni da prova pivot alfacripto su iSH-AOK: tetto fiducia
10 punti (alfacripto SOSPETTO 45 dalla fixture anonimizzata, non DA VERIFICARE 4),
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
| Report caso | `osintr case report CASO-FULL-157 --html caso.html --pdf caso.pdf` | Dossier completo offline | PDF richiede reportlab, HTML sempre offline |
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

Fix `identity wildcard` bloccato su iSH-AOK: progresso immediato in italiano su stderr, timeout duro per sonda (default 4 s, `--timeout` per sonda non per query), query parallele in thread daemon, prompt sempre restituito senza Ctrl+C anche se un resolver resta appeso. Fallback dichiarato Google DoH -> Cloudflare DoH -> DNS sistema (solo indirizzi globali; vuoto sistema non definitivo). NXDOMAIN/nessun record DoH sono risposte definitive, rete/timeout danno `unavailable` onesto, non assenza wildcard. Corrette risposte CNAME DoH. Ghost/providers invariati. Test mock resolver bloccato in `tests/test_regression_0181_wildcard.py`. Comando: `osintr identity wildcard alfacripto.com`.
