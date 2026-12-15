# Triage CodeQL — v0.18.7

Stato dichiarato: CI e CodeQL di v0.18.6 verdi, 14 alert residui.
L'elenco puntuale degli alert (numero/regola/file) non era accessibile
dall'ambiente di lavoro di questa release (`gh` non autenticato, il
connector GitHub non espone il code scanning): il triage qui sotto e'
per classe di regola, verificato sul codice pubblicato, senza
soppressioni cieche. Alla prossima run CodeQL va confrontato alert per
alert e questo file aggiornato con i numeri.

## Veri positivi corretti in 0.18.7

- **Decompressione illimitata da documenti non fidati** (zip-bomb /
  entity expansion): `osintr/media/document_forensics.py` leggeva i
  membri OOXML con `zf.read()` senza limite e parsava XML con DTD, e
  decomprimeva gli stream PDF senza tetto. Ora: lettura membri limitata
  a 1 MiB, DTD/entita' mai parsate, stream PDF limitati a 5 MiB.
  Test: `tests/test_regression_0187_codeql_triage.py`.
- **Schema arbitrario verso GDAL** (lettura locale/SSRF via driver):
  `raster_crop` passava l'URL COG a `rasterio.open` senza vincoli
  (`file://`, percorsi locali, schemi GDAL). Ora solo URL `https`
  remoti espliciti, host locali rifiutati.

## Classi auditate: mitigati o falsi positivi motivati

- **SSRF (fetch di target forniti dall'utente)**: e' la funzione dello
  strumento OSINT, ma il client principale
  (`osintr/sources/http_client.py`) applica guardia anti-SSRF con
  risoluzione e pinning IP pubblico, rivalutazione a ogni redirect,
  limiti redirect/body e TLS verificato. Il download Copernicus e'
  vincolato a host allowlist con IP pubblico validato. Gli aggiornamenti
  dataset da URL richiedono https esplicito dell'utente, rifiutano
  credenziali/host locali/IP privati letterali e supportano hash
  SHA-256 atteso; limite onesto dichiarato nel codice: la risoluzione
  DNS dell'hostname non e' pinnata in quel percorso opt-in.
- **Command injection / argument injection**: nessun `shell=True`;
  argv costruiti da validatori (dominio/username/URL/repo GitHub) e
  eseguiti con timeout, kill del gruppo, output limitato e ambiente
  ripulito (`external_tools.py`, `process_runner.py`). I plugin sono
  opt-in, disabilitati di default, in subprocess isolato con audit hook
  e limiti dichiarati (non una sandbox OS completa: scritto in chiaro).
- **Path injection / zip-slip**: nomi report sanificati
  (`persistence/reports.py`), import archivio caso con verifica
  completa, percorsi rivalidati dentro la destinazione e tetti
  file/byte (`analysis/forge.py`, mai `extractall`).
- **SQL injection**: query parametrizzate; l'unico `executescript` e'
  lo schema statico locale (`persistence/cases.py`).
- **XSS nei report HTML**: ogni dato del target passa da `html.escape`
  e il JSON incorporato e' neutralizzato (`presentation/html_report.py`);
  il modello grafo redige segreti prima del rendering.
- **Weak cryptography (MD5)**: solo hash Gravatar richiesto dal
  protocollo (`sources/web_content.py`, commento `nosec` motivato);
  nessuna decisione di sicurezza dipende da MD5. Le impronte prove
  sono SHA-256.
- **Clear-text storage/logging di segreti**: chiavi solo da ambiente o
  `~/.osintr/config.json` con directory 0700/file 0600 e scrittura
  atomica; segreti redatti in report, grafo ed export. Le credenziali
  Copernicus restano solo in variabili d'ambiente.
- **Deserializzazione non sicura / eval**: nessun `pickle`/`eval`/`exec`
  su input; parsing JSON/XML con i limiti sopra.

## Da verificare alla prossima run

- Confrontare i 14 alert residui con le classi sopra: se un alert non
  rientra in nessuna classe, va trattato come nuovo vero positivo
  finche' non e' dimostrato il contrario sul codice.
- Nessuna soppressione (`codeql[...]`/dismiss) aggiunta in questa
  release: le chiusure devono arrivare da fix o da dismiss motivata
  alert per alert su GitHub.
