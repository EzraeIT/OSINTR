# Comandi osintr

Manuale operativo generato/verificato contro parser e `--help` reali. Esempi con dati fittizi, nessuna chiave. Tempi iPhone indicativi: rete, cache e provider possono cambiarli molto.

## Combinazioni consigliate

| Obiettivo | Comando | Perché insieme | Tempo iPhone | Output |
|---|---|---|---|---|
| Indagine dominio completa | `osintr --pivot esempio.com --depth 1 --max-targets 8 --budget-seconds 3600 --evidence-bundle --html-network rete.html --case-ref CASO-001 --ai-explain` | Pivot trova collegamenti, evidence conserva homepage/hash, HTML visualizza, case registra, AI spiega senza decidere | 10–60 min possibili; seed/sottodomini completi max 600s ciascuno, altri 240s, budget default 3600s | report JSON/TXT, pivot JSON, rete.html, evidenze/ |
| Dominio + PDF forense | `osintr esempio.com --pdf rapporto.pdf --evidence-bundle --case-ref CASO-001 --analyst Analista` | PDF leggibile + prove verificabili + caso | 2–10 min | JSON/TXT/PDF/evidenze |
| Dominio crypto/wallet | `osintr esempio.com --pdf rapporto.pdf --pdf-ofac --case-ref CASO-001` | OFAC controlla indirizzi crypto scoperti nel PDF | +10–60s download/cache lista | PDF con esito OFAC |
| Target misti noti | `osintr --targets esempio.com nome@esempio.com +391234567890 --pdf-network rete.pdf --html-network rete.html --case-ref CASO-001` | Correlazioni tra tipi diversi senza cascata incontrollata | 2–15 min | report singoli, PDF/HTML rete |
| Monitoraggio | `osintr esempio.com --watch-check --case-ref CASO-001 --html` | Diff snapshot + storia caso + grafo | come scansione singola | diff, snapshot, HTML |
| Offline da report | `osintr --report osint_reports/esempio.com_20260101_120000.json --html rete.html --export-format stix --export-format csv` | Nessuna nuova rete, export immediati | secondi | HTML/STIX/CSV |
| Dominio rapido opt-in | `osintr esempio.com --fast --evidence-bundle --case-ref CASO-001` | Fonti saltate dichiarate in performance/coverage; verdetto non confrontabile con full | Variabile, di solito meno del full | JSON/TXT/evidenze |
| Fast + IA avanzata | `osintr esempio.com --fast --ai-advanced --case-ref CASO-001` | Controllo qualita' segnala copertura fast e fonti saltate | Fast + una chiamata AI | JSON/TXT con ai_insights.advanced |
| Full + IA avanzata | `osintr esempio.com --full --ai-advanced --evidence-bundle --case-ref CASO-001` | Giudizio completo + confronto fonti/contraddizioni/sintesi caso | Full + una chiamata AI | JSON/TXT/evidenze |
| Pivot + IA avanzata | `osintr --pivot esempio.com --depth 1 --max-targets 8 --ai-advanced --html-network rete.html --case-ref CASO-001` | Entita'/omonimie, prossimi pivot motivati, qualita' rete | Pivot + una chiamata AI | pivot JSON/HTML/report singoli |
| Correlate + IA avanzata | `osintr --targets esempio.com 55666777000181 --correlate --ai-advanced --html-network rete.html --case-ref CASO-001` | Confronto correlazioni e sintesi caso con citazioni validate | Somma scansioni + una chiamata AI | report singoli/correlazioni JSON/HTML |
| Preset rapido | `osintr --preset scam-domain esempio.com --case-ref CASO-001` | Imposta pipeline trasparente; flag espliciti vincono | 2–12 min | secondo preset |
| Wallet singolo | `osintr --preset wallet 0x0000000000000000000000000000000000000000 --case-ref CASO-001` | Euristiche/controparti senza attribuzione identità | 30s–5 min | JSON/TXT |
| Email/documento sospetto | `osintr media email --file messaggio.eml --case-ref CASO-001` | Header/auth/spoofing offline, allegati mai aperti | secondi | JSON/finding |
| Deformazione suolo | `osintr geo insar --coordinate "38.2477,-0.5219" --radius-m 1000` | Link/tile EGMS; con `--egms-csv file.csv` misure locali | secondi; CSV minuti | testo/JSON |

## `--pdf-ofac`: serve ancora?

Sì, ma solo con `--pdf` o `--pdf-network` quando il sito/target può esporre indirizzi crypto o hai una transazione da contestualizzare. Scarica/usa cache lista OFAC SDN e controlla gli indirizzi trovati: un match è segnale forte da verificare, nessun match non rende pulito il sito. Non serve per dominio senza crypto, email/telefono/persona senza wallet, pivot senza PDF, export HTML/STIX, geo/media/case. In pivot non è un flag della cascata: fai prima pivot, poi PDF mirato sul dominio/wallet rilevante. Lista non scaricabile = controllo saltato dichiarato, non esito negativo.

## Comandi base e flag principali

| Comando | Sintassi | Esempio | Quando | Limiti/tempi/output |
|---|---|---|---|---|
| Installazione/aggiornamento | `sh install.sh` | `sh install.sh && osintr --version` | Prima installazione e ogni aggiornamento da zip estratto; crea `/tmp` se assente (iSH-AOK), installa solo tool/librerie mancanti inclusi beautifulsoup4+soupsieve, mostra errori pip reali | Minuti con rete; chiavi/config/report preservati; nessun auto-update |
| Versione/help | `osintr --version` / `osintr --help` | `osintr --version` | Verifica installazione/sintassi | Secondi, offline |
| Setup | `osintr --setup` | `osintr --setup` | Inserisci/rimuovi chiavi una volta | Interattivo; config ~/.osintr/config.json, mai condividere |
| Check chiavi | `osintr --check-keys` | `osintr --check-keys` | Dopo setup/rotazione | 10–60s rete; non stampa chiavi |
| Doctor | `osintr --doctor` | `osintr --doctor` | Python/dipendenze/chiavi/rete/disco | Secondi/minuti |
| Demo | `osintr --demo [--html file]` | `osintr --demo --html demo.html` | Prova offline senza chiavi | Secondi; HTML opzionale |
| AI test | `osintr --ai-test` / `--gemini-test` | `osintr --ai-test` | Verifica provider AI | 5–60s; richiede chiave |
| Target singolo | `osintr TARGET [flag]` | `osintr esempio.com` | Dominio/email/telefono/username/CNPJ/PIVA/NIF/wallet/IBAN/persona tra virgolette | Dominio 1–6 min iPhone (homepage/red flag nei primi secondi; fonti lente dopo); altri 10s–5 min; JSON/TXT in osint_reports/ |
| Target multipli | `osintr --targets T1 T2 ...` | `osintr --targets esempio.com 11.222.333/0001-81 55666777000181 --correlate --html-network rete.html` | Tipi misti e correlazioni; CNPJ formattato o 14 cifre con checksum valido riconosciuto prima del telefono | Somma scansioni; JSON/TXT singoli; correlazioni con provenienza/forza |
| Fast/full | `--fast` / `--full` | `osintr esempio.com --full` | Default full completo e timeout lunghi; fast dichiara fonti saltate e verdetto non confrontabile con full; finding decisivi saltati = copertura insufficiente, niente PULITO | Nessun obiettivo rigido minuti: correttezza/completamento prima |
| Output/cache/workers | `--output DIR --workers N --no-cache\|--refresh` | `osintr esempio.com --output report_caso --workers 2` | Organizza/riprova dati freschi | iPhone workers 1–4 prudente; cache accelera resume |
| Follow leads | `osintr TARGET --follow-leads [--max-depth N --max-leads N --resume]` | `osintr esempio.com --follow-leads --max-depth 1 --max-leads 3` | Diramazioni limitate vecchio stile | Preferisci pivot per budget/verdetto rete |
| Pivot | `osintr --pivot TARGET [--depth N --max-targets N --budget-seconds S --target-timeout S --resume]` | `osintr --pivot esempio.com --depth 1 --max-targets 8 --budget-seconds 3600` | Cascata entità collegate | Seed e sottodomini scansione completa 600s, altri 240s, budget default 3600s configurabile; snapshot parziali persistiti, progresso per fonte; timeout con dati = nodo partial/verdetto provvisorio, nessuna sezione completata persa |
| Correlate | `osintr [TARGET] --correlate [--min-shared N]` | `osintr --targets esempio.com 55666777000181 --correlate --min-shared 2` | Collegamenti da registro società, telefoni, soci, indirizzi, email, domini/homepage; soci/indirizzo deboli per omonimia/uffici condivisi | Secondi offline se senza target; con targets somma scansioni |
| Preset | `osintr --preset NOME TARGET` | `osintr --preset scam-domain esempio.com` | crypto-company/scam-domain/person/company/wallet/email | Flag espliciti vincono; leggi override stampati |
| Evidence | `--evidence-bundle` / `osintr --verify-evidence DIR` | `osintr esempio.com --evidence-bundle --case-ref CASO-001` | Snapshot/hash/manifest; verifica manomissioni | Bundle in output/evidenze; screenshot solo se urlscan lo fornisce |
| PDF singolo | `osintr dominio --pdf [FILE] [flag PDF]` | `osintr esempio.com --pdf rapporto.pdf --pdf-lang it --reporter-country IT` | Solo domini, reportlab richiesto | Minuti; --pdf-no-discover più leggero/meno indirizzi |
| PDF rete | `osintr --targets ... --pdf-network [FILE]` | `osintr --targets esempio.com nome@esempio.com --pdf-network rete.pdf` | Target misti/pivot con almeno 2 report | Minuti; reportlab richiesto |
| PDF OFAC/TX/evidence | `--pdf-ofac --tx HASH --tx-chain CHAIN --evidence FILE` | `osintr esempio.com --pdf rapporto.pdf --pdf-ofac --evidence screenshot.png` | Crypto/transazione/prove da hashare | TX solo EVM; evidence ripetibile; no-redact solo copie riservate |
| HTML/export in scansione | `--html [FILE] --html-network [FILE] --export-format FMT --tlp TLP` | `osintr esempio.com --html rete.html --export-format stix --export-format jsonl` | Grafo offline/STIX/MISP/CSV/JSON/JSONL/GraphML | html singolo, html-network targets/pivot; export ripetibile |
| Report offline | `osintr --report JSON [--html FILE] [--export-format FMT] [--pdf]` | `osintr --report osint_reports/esempio.com_20260101_120000.json --html rete.html` | Rileggi/esporta senza riscansionare | PDF da report può ripetere verifiche passive sito/blockchain |
| Diff/watch | `osintr TARGET --diff` / `--watch-check [--case-ref REF]` | `osintr esempio.com --watch-check --case-ref CASO-001` | Cambiamenti nel tempo | Watch salva snapshot; nessun invio automatico |
| AI | `--ai-explain --ai-entities --ai-pivot --ai-advanced --ai-provider auto\|gemini\|groq\|openrouter --no-analyze` | `osintr esempio.com --full --ai-advanced --ai-provider auto` | Explain/entita'/ranking; advanced = confronto fonti/contraddizioni, omonimie, prossimi pivot, controllo qualita', sintesi caso con citazioni target/fonte/finding validate | Sezione separata ai_insights.advanced; catena Gemini -> Groq -> OpenRouter con fallback; non cambia score/verdetto; provider falliti non bloccano la scansione |
| Tool esterni | `--external-preset passive` / `--external-tools LISTA [--authorized-active]` | `osintr esempio.com --external-preset passive` | PC/VM con tool installati | Su iPhone assenti saltati; attivi solo target propri/autorizzati |
| Verbose | `--verbose` | `osintr esempio.com --verbose` | Dettagli tecnici errori | Può mostrare più dati tecnici, non chiavi |

Flag incompatibili o da non combinare alla cieca: `--pdf` è solo domini; `--pdf-network` richiede `--targets` o pivot con report sufficienti; `--html-network` richiede targets/pivot; `--ai-pivot` richiede pivot; `--target-timeout/depth/max-targets/budget-seconds` hanno effetto pivot; `--resume` serve follow-leads/pivot; `--no-cache` e `--refresh` sono alternative; `--external-tools` attivi senza `--authorized-active` vengono saltati; `--pdf-ofac` senza PDF non fa nulla di utile. `--workers` alto su iPhone può saturare rete/memoria: 2–4 consigliato.


## geo

Coordinate, POI, voli/navi, statistiche e InSAR. Tempi: Offline secondi; overpass/mapillary/flight/vessel/stats/insar con rete 5–60s. Output: JSON/testo a terminale; map/insar possono scrivere file se richiesto. Limiti: Coordinate non identificano persone; EGMS senza CSV non inventa misure.

| Comando | Sintassi reale | Esempio copiabile | Quando usarlo |
|---|---|---|---|
| `geo parse` | `osintr geo parse [-h] coordinate` | `osintr geo parse "41.9028, 12.4964"` | Coordinate, POI, voli/navi, statistiche e InSAR. |
| `geo distance` | `osintr geo distance [-h] --from FROM_COORD --to TO_COORD` | `osintr geo distance --from "41.9028, 12.4964" --to "45.4642, 9.1900"` | Coordinate, POI, voli/navi, statistiche e InSAR. |
| `geo bearing` | `osintr geo bearing [-h] --from FROM_COORD --to TO_COORD` | `osintr geo bearing --from "41.9028, 12.4964" --to "45.4642, 9.1900"` | Coordinate, POI, voli/navi, statistiche e InSAR. |
| `geo geohash` | `osintr geo geohash [-h] [--coordinate COORDINATE] [--decode DECODE] [--precision PRECISION]` | `osintr geo geohash --coordinate "41.9028, 12.4964" --precision 8` | Coordinate, POI, voli/navi, statistiche e InSAR. |
| `geo bbox` | `osintr geo bbox [-h] [--points FILE] [--center CENTER] [--radius-km RADIUS_KM]` | `osintr geo bbox --points punti.json` | Coordinate, POI, voli/navi, statistiche e InSAR. |
| `geo geojson` | `osintr geo geojson [-h] --file FILE` | `osintr geo geojson --file punti.geojson` | Coordinate, POI, voli/navi, statistiche e InSAR. |
| `geo density` | `osintr geo density [-h] --points FILE [--cell-size CELL_SIZE] [--outliers]` | `osintr geo density --points punti.json --cell-size 0.5` | Coordinate, POI, voli/navi, statistiche e InSAR. |
| `geo map` | `osintr geo map [-h] --points FILE [--format {svg,html}] [--title TITLE] [--label LABEL] [--output FILE]` | `osintr geo map --points punti.json --format html --output mappa.html` | Coordinate, POI, voli/navi, statistiche e InSAR. |
| `geo overpass` | `osintr geo overpass [-h] --coordinate COORDINATE [--radius-m RADIUS_M] [--poi POI]` | `osintr geo overpass --coordinate "38.2699,-0.7126" --radius-m 1000` | Coordinate, POI, voli/navi, statistiche e InSAR. |
| `geo mapillary` | `osintr geo mapillary [-h] --coordinate COORDINATE [--radius-m RADIUS_M]` | `osintr geo mapillary --coordinate "38.2699,-0.7126" --radius-m 500` | Coordinate, POI, voli/navi, statistiche e InSAR. |
| `geo flight` | `osintr geo flight [-h] [--icao24 ICAO24] [--bbox BBOX] [--callsign CALLSIGN]` | `osintr geo flight --bbox "37.5,-1.5,39.5,0.5"` | Coordinate, POI, voli/navi, statistiche e InSAR. |
| `geo vessel` | `osintr geo vessel [-h] [--mmsi MMSI] [--name NAME] [--bbox BBOX]` | `osintr geo vessel --bbox "37.5,-1.5,39.5,0.5"` | Coordinate, POI, voli/navi, statistiche e InSAR. |
| `geo stats` | `osintr geo stats [-h] [--geo GEO] [--ine-serie INE_SERIE]` | `osintr geo stats --geo ES` | Coordinate, POI, voli/navi, statistiche e InSAR. |
| `geo insar` | `osintr geo insar [-h] [--coordinate COORDINATE] [--lat LAT] [--lon LON] [--radius-m RADIUS_M] [--source {auto,egms,hyp3}] [--egms-csv FILE] [--hyp3-submit] [--granule GRANULE] [--hyp3-job ID] [--format {testo,json}]` | `osintr geo insar --coordinate "38.2477,-0.5219" --radius-m 1000` | Coordinate, POI, voli/navi, statistiche e InSAR. |

## satellite

Raster locali, ricerca scene e download Copernicus. Tempi: Locale secondi/minuti; stac-search 10–60s; download minuti e file grandi. Output: JSON/Markdown o raster scaricato. Limiti: Download completo pesante su iPhone; preferisci stac-search prima.

| Comando | Sintassi reale | Esempio copiabile | Quando usarlo |
|---|---|---|---|
| `satellite stats` | `osintr satellite stats [-h] --file FILE` | `osintr satellite stats --file raster.json` | Raster locali, ricerca scene e download Copernicus. |
| `satellite ndvi` | `osintr satellite ndvi [-h] --file FILE` | `osintr satellite ndvi --file bande.json` | Raster locali, ricerca scene e download Copernicus. |
| `satellite change` | `osintr satellite change [-h] --file FILE [--threshold THRESHOLD]` | `osintr satellite change --file raster.json --threshold 0.2` | Raster locali, ricerca scene e download Copernicus. |
| `satellite quality` | `osintr satellite quality [-h] --file FILE [--metadata FILE]` | `osintr satellite quality --file raster.json --metadata metadati.json` | Raster locali, ricerca scene e download Copernicus. |
| `satellite report` | `osintr satellite report [-h] --title TITLE --area AREA [--images FILE] [--finding FINDING] [--format {json,markdown}] [--output FILE]` | `osintr satellite report --title "Area esempio" --area "Elche" --format markdown --output satellite.md` | Raster locali, ricerca scene e download Copernicus. |
| `satellite stac-search` | `osintr satellite stac-search [-h] --bbox BBOX --start START --end END [--max-cloud MAX_CLOUD] [--limit LIMIT]` | `osintr satellite stac-search --bbox="-0.8,38.1,-0.4,38.4" --start 2026-01-01 --end 2026-01-31 --max-cloud 20` | Raster locali, ricerca scene e download Copernicus. |
| `satellite download` | `osintr satellite download [-h] --bbox BBOX --start START --end END [--band BAND] [--max-cloud MAX_CLOUD] --out OUT [--full]` | `osintr satellite download --bbox="-0.8,38.1,-0.4,38.4" --start 2026-01-01 --end 2026-01-31 --out sentinel2.zip` | Raster locali, ricerca scene e download Copernicus. |

## radio

Celle, Wi-Fi pubblici e triangolazione autorizzata. Tempi: Locale secondi; OpenCelliD 5–30s. Output: JSON/GeoJSON. Limiti: Triangulate solo dati legittimi/autorizzati con case/provenance.

| Comando | Sintassi reale | Esempio copiabile | Quando usarlo |
|---|---|---|---|
| `radio cell` | `osintr radio cell [-h] --mcc MCC --mnc MNC --cid CID [--lac LAC] [--tac TAC] [--lat LAT] [--lon LON] [--radio RADIO] [--source SOURCE]` | `osintr radio cell --mcc 222 --mnc 1 --cid 12345 --lat 45.4642 --lon 9.1900` | Celle, Wi-Fi pubblici e triangolazione autorizzata. |
| `radio opencellid` | `osintr radio opencellid [-h] [--mcc MCC] [--mnc MNC] [--lac LAC] [--cid CID] [--bbox BBOX]` | `osintr radio opencellid --bbox "45.4,9.1,45.5,9.2"` | Celle, Wi-Fi pubblici e triangolazione autorizzata. |
| `radio coverage` | `osintr radio coverage [-h] --file FILE` | `osintr radio coverage --file celle.json` | Celle, Wi-Fi pubblici e triangolazione autorizzata. |
| `radio geojson` | `osintr radio geojson [-h] --file FILE [--skip-invalid] [--output FILE]` | `osintr radio geojson --file celle.json --output celle.geojson` | Celle, Wi-Fi pubblici e triangolazione autorizzata. |
| `radio wifi` | `osintr radio wifi [-h] --file FILE` | `osintr radio wifi --file wifi.json` | Celle, Wi-Fi pubblici e triangolazione autorizzata. |
| `radio triangulate` | `osintr radio triangulate [-h] --tower TOWER [--authorized] [--case-ref CASE_REF] [--provenance PROVENANCE] [--actor ACTOR]` | `osintr radio triangulate --tower 222,1,1,45.4642,9.1900,-70 --tower 222,1,2,45.4742,9.2000,-90 --authorized --case-ref CASO-001 --provenance "dataset autorizzato"` | Celle, Wi-Fi pubblici e triangolazione autorizzata. |

## movement

Movimenti da record/geotag autorizzati. Tempi: Secondi/minuti secondo dataset. Output: JSON/posizioni. Limiti: Solo dati in possesso legittimo e autorizzazione; mai tracking privato.

| Comando | Sintassi reale | Esempio copiabile | Quando usarlo |
|---|---|---|---|
| `movement reconstruct` | `osintr movement reconstruct [-h] --file FILE [--max-speed-kmh MAX_SPEED_KMH] [--authorized] [--case-ref CASE_REF] [--provenance PROVENANCE] [--actor ACTOR]` | `osintr movement reconstruct --file posizioni.json --authorized --case-ref CASO-001 --provenance "dataset autorizzato"` | Movimenti da record/geotag autorizzati. |
| `movement from-geotags` | `osintr movement from-geotags [-h] --file FILE --output OUTPUT [--geocoder {tabella,nominatim}] [--weather]` | `osintr movement from-geotags --file geotag.json --output posizioni.json` | Movimenti da record/geotag autorizzati. |
| `movement crosscheck` | `osintr movement crosscheck [-h] --file FILE` | `osintr movement crosscheck --file geotag.json` | Movimenti da record/geotag autorizzati. |

## timeline

Timeline da eventi/report, conflitti e intervalli. Tempi: Secondi offline. Output: JSON/CSV/testo/Markdown/HTML secondo formato. Limiti: Date solo da evidenze; from-report non inventa date.

| Comando | Sintassi reale | Esempio copiabile | Quando usarlo |
|---|---|---|---|
| `timeline build` | `osintr timeline build [-h] --file FILE [--format {json,csv,text,markdown,html}] [--title TITLE] [--dedup] [--window-seconds WINDOW_SECONDS] [--output FILE]` | `osintr timeline build --file eventi.json --format markdown --output timeline.md` | Timeline da eventi/report, conflitti e intervalli. |
| `timeline conflicts` | `osintr timeline conflicts [-h] --file FILE` | `osintr timeline conflicts --file eventi.json` | Timeline da eventi/report, conflitti e intervalli. |
| `timeline intervals` | `osintr timeline intervals [-h] --file FILE` | `osintr timeline intervals --file eventi.json` | Timeline da eventi/report, conflitti e intervalli. |
| `timeline from-report` | `osintr timeline from-report [-h] --file FILE [--format {json,markdown}] [--output FILE]` | `osintr timeline from-report --file osint_reports/esempio.com_20260101_120000.json --format markdown --output timeline.md` | Timeline da eventi/report, conflitti e intervalli. |

## dataset

Validazione e pulizia dataset JSON locali. Tempi: Secondi/minuti secondo dimensione. Output: JSON/CSV/XML o file output. Limiti: Offline; controlla schema/chiavi prima di merge/dedup.

| Comando | Sintassi reale | Esempio copiabile | Quando usarlo |
|---|---|---|---|
| `dataset validate` | `osintr dataset validate [-h] --file FILE --schema FILE` | `osintr dataset validate --file dati.json --schema schema.json` | Validazione e pulizia dataset JSON locali. |
| `dataset stats` | `osintr dataset stats [-h] --file FILE [--fields FIELDS]` | `osintr dataset stats --file dati.json` | Validazione e pulizia dataset JSON locali. |
| `dataset dedup` | `osintr dataset dedup [-h] --file FILE --keys KEYS` | `osintr dataset dedup --file dati.json --keys id` | Validazione e pulizia dataset JSON locali. |
| `dataset merge` | `osintr dataset merge [-h] --left FILE --right FILE --key KEY [--strategy {left,right}]` | `osintr dataset merge --left a.json --right b.json --key id` | Validazione e pulizia dataset JSON locali. |
| `dataset anomalies` | `osintr dataset anomalies [-h] --file FILE --field FIELD [--method {zscore,iqr}] [--threshold THRESHOLD]` | `osintr dataset anomalies --file dati.json --field valore --method iqr` | Validazione e pulizia dataset JSON locali. |
| `dataset export` | `osintr dataset export [-h] --file FILE [--format {csv,json,xml}] [--output FILE]` | `osintr dataset export --file dati.json --format csv --output dati.csv` | Validazione e pulizia dataset JSON locali. |

## threat

Indicatori, registri, reputazione e fonti threat mirate. Tempi: 5–60s con rete; harvester minuti. Output: JSON/testo a terminale. Limiti: Alcune fonti richiedono chiave gratuita; assenza non prova pulizia.

| Comando | Sintassi reale | Esempio copiabile | Quando usarlo |
|---|---|---|---|
| `threat ioc` | `osintr threat ioc [-h] [--file FILE] [value ...]` | `osintr threat ioc esempio.com 8.8.8.8` | Indicatori, registri, reputazione e fonti threat mirate. |
| `threat phishing` | `osintr threat phishing [-h] [--brand BRAND] [--page-text-file FILE] url` | `osintr threat phishing https://esempio.com/login --brand Esempio` | Indicatori, registri, reputazione e fonti threat mirate. |
| `threat brand` | `osintr threat brand [-h] --brands BRANDS domain` | `osintr threat brand esempio-sospetto.com --brands Esempio` | Indicatori, registri, reputazione e fonti threat mirate. |
| `threat wallet` | `osintr threat wallet [-h] address` | `osintr threat wallet 0x0000000000000000000000000000000000000000` | Indicatori, registri, reputazione e fonti threat mirate. |
| `threat fraud-report` | `osintr threat fraud-report [-h] --case-id CASE_ID --indicators FILE [--analyst ANALYST]` | `osintr threat fraud-report --case-id CASO-001 --indicators indicatori.json` | Indicatori, registri, reputazione e fonti threat mirate. |
| `threat abusech` | `osintr threat abusech [-h] target` | `osintr threat abusech esempio.com` | Indicatori, registri, reputazione e fonti threat mirate. |
| `threat securitytrails` | `osintr threat securitytrails [-h] [--whois] [--whois-history] domain` | `osintr threat securitytrails esempio.com` | Indicatori, registri, reputazione e fonti threat mirate. |
| `threat crtsh` | `osintr threat crtsh [-h] [--org ORG] [domain]` | `osintr threat crtsh esempio.com` | Indicatori, registri, reputazione e fonti threat mirate. |
| `threat harvester` | `osintr threat harvester [-h] domain` | `osintr threat harvester esempio.com` | Indicatori, registri, reputazione e fonti threat mirate. |
| `threat bitcoin` | `osintr threat bitcoin [-h] address` | `osintr threat bitcoin bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq` | Indicatori, registri, reputazione e fonti threat mirate. |
| `threat gleif` | `osintr threat gleif [-h] name` | `osintr threat gleif "Esempio SPA"` | Indicatori, registri, reputazione e fonti threat mirate. |
| `threat regulators` | `osintr threat regulators [-h] query` | `osintr threat regulators esempio.com` | Indicatori, registri, reputazione e fonti threat mirate. |
| `threat portugal` | `osintr threat portugal [-h] nif` | `osintr threat portugal 512345678` | Indicatori, registri, reputazione e fonti threat mirate. |
| `threat icij` | `osintr threat icij [-h] name` | `osintr threat icij "Nome Esempio"` | Indicatori, registri, reputazione e fonti threat mirate. |
| `threat ripestat` | `osintr threat ripestat [-h] resource` | `osintr threat ripestat 8.8.8.8` | Indicatori, registri, reputazione e fonti threat mirate. |
| `threat hackertarget` | `osintr threat hackertarget [-h] [--hosts] target` | `osintr threat hackertarget esempio.com --hosts` | Indicatori, registri, reputazione e fonti threat mirate. |
| `threat breach` | `osintr threat breach [-h] email` | `osintr threat breach nome@esempio.com` | Indicatori, registri, reputazione e fonti threat mirate. |
| `threat hudsonrock` | `osintr threat hudsonrock [-h] [--username] [--domain] target` | `osintr threat hudsonrock esempio.com --domain` | Indicatori, registri, reputazione e fonti threat mirate. |
| `threat hunter` | `osintr threat hunter [-h] domain` | `osintr threat hunter esempio.com` | Indicatori, registri, reputazione e fonti threat mirate. |
| `threat cve` | `osintr threat cve [-h] cve` | `osintr threat cve CVE-2024-3094` | Indicatori, registri, reputazione e fonti threat mirate. |
| `threat edgar` | `osintr threat edgar [-h] [--cik CIK] [name]` | `osintr threat edgar "Esempio Inc"` | Indicatori, registri, reputazione e fonti threat mirate. |

## social

Profili/post pubblici e username. Tempi: ArcticShift secondi; maigret/sherlock minuti e spesso assenti su iPhone. Output: JSON/testo. Limiti: Solo contenuti pubblici; omonimia sempre possibile.

| Comando | Sintassi reale | Esempio copiabile | Quando usarlo |
|---|---|---|---|
| `social analyze` | `osintr social analyze [-h] --file FILE` | `osintr social analyze --file post.json` | Profili/post pubblici e username. |
| `social impersonation` | `osintr social impersonation [-h] --candidate FILE --brand BRAND [--handle HANDLE] [--domain DOMAIN]` | `osintr social impersonation --candidate profilo.json --brand Esempio --domain esempio.com` | Profili/post pubblici e username. |
| `social scam` | `osintr social scam [-h] --profile FILE` | `osintr social scam --profile profilo.json` | Profili/post pubblici e username. |
| `social maigret` | `osintr social maigret [-h] [--top-sites TOP_SITES] username` | `osintr social maigret username123 --top-sites 500` | Profili/post pubblici e username. |
| `social sherlock` | `osintr social sherlock [-h] username` | `osintr social sherlock username123` | Profili/post pubblici e username. |
| `social arcticshift` | `osintr social arcticshift [-h] username` | `osintr social arcticshift username123` | Profili/post pubblici e username. |

## media

Forensics locale immagini/PDF/video/email/documenti. Tempi: Secondi/minuti offline. Output: JSON/testo; finding persistibili con case-ref. Limiti: Allegati/macro/JS mai aperti/eseguiti; metadati falsificabili.

| Comando | Sintassi reale | Esempio copiabile | Quando usarlo |
|---|---|---|---|
| `media image` | `osintr media image [-h] --file FILE [--metadata FILE] [--reverse-url REVERSE_URL] [--compare-hash COMPARE_HASH]` | `osintr media image --file foto.jpg` | Forensics locale immagini/PDF/video/email/documenti. |
| `media exif` | `osintr media exif [-h] --file FILE` | `osintr media exif --file foto.jpg` | Forensics locale immagini/PDF/video/email/documenti. |
| `media pdf` | `osintr media pdf [-h] --file FILE` | `osintr media pdf --file documento.pdf` | Forensics locale immagini/PDF/video/email/documenti. |
| `media video` | `osintr media video [-h] --metadata FILE [--ocr-text OCR_TEXT] [--ocr-engine OCR_ENGINE]` | `osintr media video --metadata video.json` | Forensics locale immagini/PDF/video/email/documenti. |
| `media report` | `osintr media report [-h] --title TITLE --items FILE [--summary SUMMARY] [--format {json,markdown}] [--output FILE]` | `osintr media report --title "Media esempio" --items elementi.json --format markdown --output media.md` | Forensics locale immagini/PDF/video/email/documenti. |
| `media email` | `osintr media email [-h] --file FILE [--case-ref CASE_REF]` | `osintr media email --file messaggio.eml --case-ref CASO-001` | Forensics locale immagini/PDF/video/email/documenti. |
| `media document` | `osintr media document [-h] --file FILE [--case-ref CASE_REF]` | `osintr media document --file documento.pdf --case-ref CASO-001` | Forensics locale immagini/PDF/video/email/documenti. |

## graph

Grafo locale, metriche e cluster. Tempi: Secondi offline. Output: JSON/CSV. Limiti: Co-presenza nel grafo non prova stesso proprietario.

| Comando | Sintassi reale | Esempio copiabile | Quando usarlo |
|---|---|---|---|
| `graph build` | `osintr graph build [-h] --file FILE [--format {json,csv}] [--output FILE]` | `osintr graph build --file grafo.json --output grafo-normalizzato.json` | Grafo locale, metriche e cluster. |
| `graph metrics` | `osintr graph metrics [-h] --file FILE` | `osintr graph metrics --file grafo.json` | Grafo locale, metriche e cluster. |
| `graph clusters` | `osintr graph clusters [-h] --file FILE` | `osintr graph clusters --file grafo.json` | Grafo locale, metriche e cluster. |

## workflow

Validazione workflow/schedule, senza esecuzione automatica. Tempi: Secondi offline. Output: JSON normalizzato. Limiti: Schedule valida solo in memoria, non crea cron.

| Comando | Sintassi reale | Esempio copiabile | Quando usarlo |
|---|---|---|---|
| `workflow validate` | `osintr workflow validate [-h] --file FILE` | `osintr workflow validate --file workflow.json` | Validazione workflow/schedule, senza esecuzione automatica. |
| `workflow export` | `osintr workflow export [-h] --file FILE [--output FILE]` | `osintr workflow export --file workflow.json --output workflow-normalizzato.json` | Validazione workflow/schedule, senza esecuzione automatica. |
| `workflow schedule` | `osintr workflow schedule [-h] --name NAME --cron CRON --action ACTION` | `osintr workflow schedule --name controllo --cron "0 8 * * *" --action "osintr esempio.com --watch-check"` | Validazione workflow/schedule, senza esecuzione automatica. |

## case

Archivio casi locale SQLite e export. Tempi: Secondi offline. Output: JSON/Markdown/HTML/STIX/MISP/CSV/JSON/JSONL/GraphML. Limiti: Database locale ~/.osintr/cases.db; backup fuori da iSH-AOK.

| Comando | Sintassi reale | Esempio copiabile | Quando usarlo |
|---|---|---|---|
| `case list` | `osintr case list [-h] [--status STATUS]` | `osintr case list --status in-corso` | Elenca casi, filtro per stato. |
| `case note` | `osintr case note [-h] [--author AUTHOR] [--target TARGET] ref text` | `osintr case note CASO-001 "Verificare registro"` | Nota utente datata. |
| `case decide` | `osintr case decide [-h] [--motivo MOTIVO] [--author AUTHOR] [--target TARGET] ref text` | `osintr case decide CASO-001 "Attendere" --motivo "prove insufficienti"` | Decisione utente con motivo. |
| `case status` | `osintr case status [-h] ref status` | `osintr case status CASO-001 in-attesa` | Stato: aperto/in-corso/in-attesa/chiuso/archiviato. |
| `case create` | `osintr case create [-h] [--title TITLE] [--notes NOTES] [--status STATUS] ref` | `osintr case create CASO-001 --title "Caso esempio"` | Archivio casi locale SQLite e export. |
| `case show` | `osintr case show [-h] [--format {json,markdown}] [--output FILE] ref` | `osintr case show CASO-001 --format markdown --output caso.md` | Archivio casi locale SQLite e export. |
| `case export` | `osintr case export [-h] [--format {json,markdown,html,stix,misp,csv,jsonl,graphml}] [--tlp {TLP:CLEAR,TLP:GREEN,TLP:AMBER,TLP:AMBER+STRICT,TLP:RED}] [--csv-section {entities,findings,correlations}] [--output FILE] ref` | `osintr case export CASO-001 --format html --output caso.html` | Archivio casi locale SQLite e export. |

## watch

Snapshot e diff manuali tra scansioni. Tempi: Secondi offline. Output: JSON/testo diff. Limiti: Nessun daemon/invio automatico.

| Comando | Sintassi reale | Esempio copiabile | Quando usarlo |
|---|---|---|---|
| `watch list` | `osintr watch list [-h]` | `osintr watch list` | Snapshot e diff manuali tra scansioni. |
| `watch diff` | `osintr watch diff [-h] [--format {json,text}] VECCHIO_JSON NUOVO_JSON` | `osintr watch diff vecchio.json nuovo.json --format text` | Snapshot e diff manuali tra scansioni. |

## export

Export offline da report/pivot/caso salvati. Tempi: Secondi offline. Output: HTML/STIX/MISP/CSV/JSON/JSONL/GraphML. Limiti: TLP default AMBER; relazioni sempre related-to, non attribuzione.

| Comando | Sintassi reale | Esempio copiabile | Quando usarlo |
|---|---|---|---|
| `export html` | `osintr export html [-h] [--case REF] [--case-ref CASE_REF] [--analyst ANALYST] [--title TITLE] [--tlp {TLP:CLEAR,TLP:GREEN,TLP:AMBER,TLP:AMBER+STRICT,TLP:RED}] [--csv-section {entities,findings,correlations}] [--output FILE] [JSON ...]` | `osintr export html osint_reports/pivot_esempio.json --output rete.html` | Export offline da report/pivot/caso salvati. |
| `export stix` | `osintr export stix [-h] [--case REF] [--case-ref CASE_REF] [--analyst ANALYST] [--title TITLE] [--tlp {TLP:CLEAR,TLP:GREEN,TLP:AMBER,TLP:AMBER+STRICT,TLP:RED}] [--csv-section {entities,findings,correlations}] [--output FILE] [JSON ...]` | `osintr export stix osint_reports/esempio.com_20260101_120000.json --output caso.stix.json` | Export offline da report/pivot/caso salvati. |
| `export misp` | `osintr export misp [-h] [--case REF] [--case-ref CASE_REF] [--analyst ANALYST] [--title TITLE] [--tlp {TLP:CLEAR,TLP:GREEN,TLP:AMBER,TLP:AMBER+STRICT,TLP:RED}] [--csv-section {entities,findings,correlations}] [--output FILE] [JSON ...]` | `osintr export misp osint_reports/esempio.com_20260101_120000.json --output caso.misp.json` | Export offline da report/pivot/caso salvati. |
| `export csv` | `osintr export csv [-h] [--case REF] [--case-ref CASE_REF] [--analyst ANALYST] [--title TITLE] [--tlp {TLP:CLEAR,TLP:GREEN,TLP:AMBER,TLP:AMBER+STRICT,TLP:RED}] [--csv-section {entities,findings,correlations}] [--output FILE] [JSON ...]` | `osintr export csv osint_reports/pivot_esempio.json --csv-section findings --output finding.csv` | Export offline da report/pivot/caso salvati. |
| `export jsonl` | `osintr export jsonl [-h] [--case REF] [--case-ref CASE_REF] [--analyst ANALYST] [--title TITLE] [--tlp {TLP:CLEAR,TLP:GREEN,TLP:AMBER,TLP:AMBER+STRICT,TLP:RED}] [--csv-section {entities,findings,correlations}] [--output FILE] [JSON ...]` | `osintr export jsonl osint_reports/pivot_esempio.json --output timeline.jsonl` | Export offline da report/pivot/caso salvati. |
| `export json` | `osintr export json [-h] [--output FILE] [JSON ...]` | `osintr export json osint_reports/pivot_esempio.json --output grafo.json` | Modello grafo JSON versionato offline. |
| `export graphml` | `osintr export graphml [-h] [--output FILE] [JSON ...]` | `osintr export graphml osint_reports/pivot_esempio.json --output grafo.graphml` | GraphML tipizzato per Gephi/yEd offline. |

## Note operative iPhone/iSH-AOK

- Prima scansione: `--doctor`, `--check-keys`, `--demo --html demo.html`.
- Dominio lento: progresso per fonte e heartbeat ogni 15s; seed fino a 600s. Se timeout con sezioni completate, report partial e verdetto provvisorio vengono salvati; rilancia con `--resume` per riusare checkpoint/cache, sapendo che il nodo parziale viene riscansionato.
- Non cancellare app/filesystem senza backup esterno di `~/.osintr/config.json`, casi e report: build TestFlight scadono.
- Chiavi solo in setup/config locale; mai negli esempi, report condivisi o chat.


- v0.14.3: homepage/favicon/regolatori/varianti in parallelo all'inizio; fallback https apex → https www → http apex dichiarato in `attempts/fallback_used`; IPv4 prima di IPv6 su iSH; timeout HTTP 10s senza retry a cascata. Se il seed va in timeout, lo snapshot parziale contiene gia' finding sito e verdetto provvisorio.

- v0.14.4: se homepage diretta timeout/bloccata (401/403/429/503), fallback automatico a snapshot Wayback piu recente, poi DOM urlscan pubblico esistente; red flag archiviate ARCHIVED_WEB_* a peso ridotto per eta, fonte/data dichiarate, non provano il sito attuale; evidence bundle salva archived_homepage.html/.json con hash. Nessuna evasione Cloudflare, nessuna nuova scansione urlscan.

- v0.15.0: default `--full`, timeout lunghi, fonti dominio parallele con profilo tempi `performance`; `--fast` opt-in salta arricchimenti opzionali dichiarati, mai fonti decisive di default.

- v0.15.1: CNPJ 14 cifre con checksum valido riconosciuto prima del telefono; correlazioni registro/soci/indirizzi/email/domini con provenienza; verdetto calibrato (opacita legale cap gruppo 25, AbuseIPDB ridotto su CDN/hosting condiviso, IntelligenceX per numero/tipo); errori duplicati rimossi e messaggi italiani unici.

- v0.15.2: progresso pivot con tempo residuo stimato; `--fast` elenca fonti saltate, verdetto non confrontabile con full e copertura insufficiente se mancano finding decisivi; `--ai-advanced` opt-in strutturato con citazioni validate e fallback provider.

- v0.15.3: HTTP IPv4 prima di IPv6 con fallback DoH A se DNS solo IPv6 ed errore Errno 113 specifico; CNPJ BrasilAPI con retry e fallback pubblico Minha Receita dichiarato, cache registro stale-if-error dichiarata; `--ai-advanced` schema invalido passa a Groq/OpenRouter con `provider_tentati`, parsing JSON/markdown tollerante; verdetto con `score_breakdown` (es. fast qzxlotteria finding 33 + typosquat 4 - fiducia 10 = 27, copertura insufficiente).


## Novita 0.15.6
Fix scansione singola e banda --targets con --evidence-bundle/--ai-advanced: nessun NameError local_rt. Comando banda QZX invariato.


## Novita 0.15.7
Installazione theHarvester: `sh install.sh` prova standard 4.10.1, poi fallback Alpine/Python 3.14 con Playwright compatibile >=1.58,<2 (senza browser/screenshot), dipendenze esplicite e verifica import/comando. Se fallback fallisce, fonte theHarvester disattivata e resto continua.


## Novita 0.16.0

| Comando | Esempio copiabile | Quando usarlo | Limiti |
|---|---|---|---|
| `case compare` | `osintr case compare CASO-FULL-157 --format text` | Confronto scansioni stesso caso per target | File mancanti dichiarati |
| `watch alerts` | `osintr esempio.com --watch-check --watch-alerts --case-ref CASO-001` poi `osintr watch alerts --unacknowledged` | Alert locali cambiamenti | Nessun invio automatico |
| `watch ack` | `osintr watch ack ID` / `osintr watch ack --all` | Segna alert letti | Solo locale |
| `--forensic-pdf` | `osintr --report osint_reports/esempio.com_20260101_120000.json --forensic-pdf forense.pdf --case-ref CASO-001` | PDF singolo curato offline | Richiede reportlab |
| `crypto-labels` | `osintr crypto-labels sources` / `validate etichette.json` / `import etichette.csv` / `export etichette.json` / `list` | Dataset locale validato | Fonti ufficiali conversione manuale; update-url solo esplicito HTTPS |
| `plugins` | `osintr plugins list --plugin-dir examples/plugins` / `osintr plugins enable keyword-offline` / `osintr esempio.com --plugins keyword-offline --plugin-dir examples/plugins` | Plugin opt-in | Default disabled; network/filesystem solo flag espliciti; non sandbox OS completa |

Combinazione completa: `osintr --targets esempio.com 11222333000181 --correlate --evidence-bundle --html-network rete.html --pdf-network rete.pdf --case-ref CASO-001 --ai-advanced --watch-alerts`

Sottocomandi 0.16.0: `case compare`, `watch alerts`, `watch ack`, `crypto-labels list`, `crypto-labels sources`, `crypto-labels validate`, `crypto-labels import`, `crypto-labels export`, `crypto-labels update-url`, `plugins list`, `plugins enable`, `plugins disable`.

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

## Novita 0.17.1

Fix doctor-live falso bloccata: HTTP 200 con JSON valido e' ok anche se i dati contengono parole come cloudflare/captcha/access denied; anti-bot solo marker HTML reali (complete the captcha, verify you are human, cf-challenge, g-recaptcha/h-captcha, checking your browser). Esiti non-ok mostrano content-type e snippet breve redatto. Comando invariato: `osintr doctor-live run --source crtsh --source virustotal --timeout 4 --workers 3`.

## Novita 0.18.0

Implementazione originale ispirata a concetti OSINT Forge Skills (Apache-2.0, attribuzione in NOTICE; nessun runtime copiato) e idee Feed Sherlock/SubX/thousand-eyes/OSINT Terminal (metodi generici, nessun codice altrui). Offline/opt-in, privacy/minimizzazione, nessun invio automatico, AI consultiva e regole decidono score/verdetto.

| Scenario | Comando | Quando usarlo | Limiti |
|---|---|---|---|
| Citazioni claim | `osintr forge citations caso.json --require-quote --require-hash` | Claim->fonte/linea/record/quote/hash | JSON strutturato richiesto |
| Indipendenza fonti | `osintr forge independence fonti.json` | Stessa origine/comunicato/near-duplicate | Similarita' non prova coordinamento |
| Confronto versioni | `osintr forge compare vecchio.html nuovo.html --kind html` | Pagine/CSV/JSON/report cambiati | Liste JSON per indice |
| Ipotesi | `osintr forge hypotheses ipotesi.json` | Alternative pro/contro | Score euristico, non probabilita' |
| Contraddizioni | `osintr forge contradictions asserzioni.json` | Negazioni/conflitti valore/tempo | Asserzioni strutturate |
| Sottotitoli | `osintr forge subtitles video.srt "parola" --context 1` | SRT/VTT timestamp/speaker | Audio non verificato |
| Documento | `osintr forge document nota.md` | Hash/metadati testo locale | Mai esecuzione macro/JS |
| Storico browser | `osintr forge browser-history export.csv --opt-in --aggregate` | Export locale minimizzato dominio/data | Titoli/URL/query solo flag espliciti, redazione sensibili |
| Caso export | `osintr forge case-export cartella_caso caso.zip` | Manifest SHA256 | Symlink saltati |
| Caso verify/import | `osintr forge case-verify caso.zip` / `osintr forge case-import caso.zip destinazione` | Verifica/import anti traversal/zip-bomb | Hash prova byte, non autenticita' |
| Pivot identita' | `osintr identity pivots report_username.json --seed handle` | Handle/email nuovi pivot, unavailable vs rate_limit | Omonimia dichiarata, solo found genera pivot |
| Ghost | `osintr identity ghost --seed CASO-001 --kind username` | Controllo negativo falsi positivi | Praticamente impossibile, non matematico |
| Ghost control | `osintr identity ghost-control reali.json ghost.json --seed CASO-001` | Sottrae piattaforme contaminate | Serve stessa procedura/tool |
| Wildcard | `osintr identity wildcard esempio.com` | Doppia sonda DNS casuale deterministica prima sottodomini | Solo 2 host, timeout duro 4 s/sonda, progresso stderr, fallback DoH/sistema dichiarato, nessuna enumerazione/brute force |
| Provider no-key | `osintr identity providers --target esempio.com --preset scam-domain` | Provider autonomi senza chiavi selezionabili | Selezione non esegue/verifica salute fonti |

ESMA CASP Portogallo verificato live 2026-12-14 su CASPS.csv ufficiale: 2 righe Banco de Portugal/PT, Banco Exemplo, S.A. (19/05/2026) e Exemplo Digital Assets Europe, Unipessoal Lda (11/11/2026). Il controllo resta dinamico sul CSV ESMA, nessuna lista hardcoded.

Sottocomandi 0.18.0: forge citations/independence/compare/hypotheses/contradictions/subtitles/document/browser-history/case-export/case-verify/case-import; identity pivots/ghost/ghost-control/wildcard/providers. Totale sottocomandi: 135.
Elenco esatto: `forge citations`, `forge independence`, `forge compare`, `forge hypotheses`, `forge contradictions`, `forge subtitles`, `forge document`, `forge browser-history`, `forge case-export`, `forge case-verify`, `forge case-import`, `identity pivots`, `identity ghost`, `identity ghost-control`, `identity wildcard`, `identity providers`.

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


## Backup e ripristino config+casi

| Comando | Esempio sintetico | Note |
|---|---|---|
| `backup create` | `osintr backup create backup-sintetico.zip --include-secrets` | Config pubblica allowlist + snapshot casi redatto; chiavi solo cifrate, passphrase prompt/env |
| `backup verify` | `osintr backup verify backup-sintetico.zip --check-secrets` | Manifest/hash/schema/SQLite; decifra solo in memoria, nessun valore stampato |
| `backup restore` | `osintr backup restore backup-sintetico.zip --overwrite` | Valida prima di scrivere; copie di sicurezza `.pre-restore-*`; senza segreti preserva chiavi presenti |

Senza `--include-secrets` le chiavi API sono escluse e dichiarate per nome. La passphrase non va mai messa come argomento: prompt interattivo oppure variabile `OSINTR_BACKUP_PASSPHRASE`. Conserva il backup fuori da iSH-AOK, in luogo sicuro: contiene dati di indagine sensibili anche quando le chiavi sono escluse.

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
