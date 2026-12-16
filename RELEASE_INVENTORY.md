# Inventario di rilascio OSINTR

Versione preparata: **0.18.40**. Questo inventario descrive cosa entra
nel rilascio sorgente, cosa resta fuori e quali componenti di terze
parti possono essere installati opzionalmente. Non e' un archivio di
rilascio: zip e pubblicazione restano passaggi separati e successivi.

## Licenza del progetto

- Codice e documentazione OSINTR: **MIT**, testo in [`LICENSE`](LICENSE).
- Attribuzioni e note su idee/concetti di terze parti: [`NOTICE`](NOTICE).
  Nessun codice, asset, lista di siti o testo di quei progetti e'
  incorporato nel pacchetto; l'implementazione OSINTR e' originale.
- Il core Python non ha dipendenze obbligatorie (`dependencies = []` in
  `pyproject.toml`) e usa solo la libreria standard.

## File inclusi nel rilascio sorgente

| Percorso | Contenuto |
| --- | --- |
| `osintr/` | Pacchetto Python, inclusi i dati di pacchetto dichiarati (`osintr/radio/README.md`) |
| `tests/` | Suite di test con fixture sintetiche |
| `examples/` | Esempio plugin offline sintetico |
| `docs/assets/` | Demo SVG/HTML sintetica |
| `scripts/` | Script di rigenerazione report |
| `.github/` | CI e configurazione Dependabot |
| `install.sh` | Installazione/aggiornamento locale e strumenti opzionali |
| `Dockerfile`, `.dockerignore` | Immagine core e contesto Docker ristretto |
| `pyproject.toml`, `MANIFEST.in` | Metadati, extra opzionali e contenuto sdist |
| `README.md`, `GUIDA.md`, `COMANDI.md` | Documentazione utente |
| `CHANGELOG.md`, `LIMITS.md`, `VERDICT_RULES.md`, `PROVIDER_KEYS.md` | Storia, limiti, regole di verdetto e chiavi provider |
| `LICENSE`, `NOTICE`, `SECURITY.md`, `RELEASE_INVENTORY.md` | Licenza, attribuzioni, segnalazioni e questo inventario |
| `CODEQL_TRIAGE.md`, `GH_SECURE_CHECKLIST.md`, `MCC_MNC_VERIFICATION.md` | Note tecniche e verifiche |

La wheel contiene il pacchetto `osintr/`, i dati di pacchetto dichiarati
e i metadati con `LICENSE`/`NOTICE`; non contiene test, esempi, cache,
report o configurazioni locali. La sdist segue `MANIFEST.in` e include
sorgenti, test, esempi, documentazione e file di installazione sopra
elencati.

## File esclusi sempre

Non devono entrare in wheel, sdist, zip di rilascio, contesto Docker o
export pubblico:

- chiavi e segreti: `.env`, `config.json`, `*.key`, `*.pem`, credenziali;
- stato locale: `.venv/`, `.osintr/`, `.osintr_cache/`, database SQLite;
- output di indagine: `osint_reports/`, report PDF/JSON/HTML generati,
  evidence bundle e backup;
- artefatti di build precedenti: `build/`, `dist/`, `*.egg-info/`,
  `__pycache__/`, `*.py[cod]`;
- archivi ed export locali precedenti: `*.zip`, `github-export/`,
  `github-update-*/`;
- file personali o di casi reali: nel pacchetto restano solo nomi e
  dati sintetici, verificati dal guard anti-identificatori reali.

`.gitignore`, `.dockerignore` e `MANIFEST.in` applicano queste esclusioni
nei rispettivi canali. L'inventario non sostituisce la verifica finale
dell'archivio effettivamente prodotto.

## Dipendenze Python opzionali

Nessuna e' incorporata nel pacchetto OSINTR. Se installate dall'utente,
restano sotto la licenza dichiarata dal rispettivo progetto upstream;
verificare sempre la licenza della versione effettivamente installata,
incluse le dipendenze transitive risolte da pip.

| Extra | Pacchetto | Licenza upstream dichiarata | Uso / fallback |
| --- | --- | --- | --- |
| `pdf` | `reportlab` | BSD-3-Clause | Report PDF; senza, restano JSON/HTML |
| `phone` / `libs` | `phonenumbers` | Apache-2.0 | Validazione telefoni; fallback stdlib |
| `media` | `pypdf` | BSD-3-Clause | Metadati/testo PDF; parser stdlib di ripiego |
| `media` | `exifread` | BSD-3-Clause | EXIF formati non coperti; parser stdlib principale |
| `libs` | `dnspython` | ISC | Record DNS completi; fallback DoH/stdlib |
| `libs` | `tldextract` | BSD-3-Clause | Dominio registrabile offline; euristica stdlib |
| `libs` | `beautifulsoup4` | MIT | Estrazione HTML; fallback `html.parser`/regex |
| `libs` | `soupsieve` | MIT | Selettori per Beautiful Soup |
| `libs` | `python-dateutil` | Apache-2.0 OR BSD-3-Clause | Date per librerie email/HTML |
| `libs` | `rapidfuzz` | MIT | Similarita' nomi; fallback `difflib` |
| `libs` | `networkx` | BSD-3-Clause | Centralita' grafo; fallback stdlib |
| `email-tools` | `holehe` | GPL-3.0 | Comando esterno email, non incorporato |
| `email-tools` | `socialscan` | MPL-2.0 | Comando esterno email/username, non incorporato |
| `username-tools` | `maigret` | MIT | Comando esterno username, non incorporato |
| `username-tools` | `sherlock-project` | MIT | Comando esterno username, non incorporato |

`all` raccoglie gli extra sopra senza duplicati. `install.sh` puo'
installare alcuni di questi componenti e strumenti di sistema; ogni
installazione resta separata dal codice MIT di OSINTR.

## Strumenti esterni rilevati, non incorporati

OSINTR puo' invocare, solo se gia' presenti o installati dall'utente e
con i permessi previsti, questi comandi: `whois`, `subfinder`, `httpx`,
`dnsx`, `katana`, `nuclei`, `amass`, `bbot`, `gowitness`, `trufflehog`,
`gitleaks`, `nmap`, `wafw00f`, `whatweb`, `ffuf`, `gobuster`, `wpscan`,
`exiftool`, `sherlock`, `maigret`, `theHarvester`, `holehe` e
`socialscan`.

Non sono distribuiti con OSINTR e mantengono licenze e condizioni dei
rispettivi progetti/distribuzioni. In particolare `theHarvester` e'
GPL-2.0 e `holehe` e' GPL-3.0 secondo le dichiarazioni upstream;
`whois` ed `exiftool` dipendono dal pacchetto di sistema installato.
Gli strumenti attivi restano disabilitati finche' non autorizzati
esplicitamente per target propri o autorizzati.

## Servizi e dati esterni

Provider API, registri pubblici, feed di rischio e servizi di archivio
non sono dipendenze software incorporate: i dati restano soggetti a
termini, licenze e limiti del fornitore. Le chiavi API sono dell'utente,
restano fuori dal rilascio e non vanno mai incluse in report o archivi.

## Verifica prima della chiusura

1. Suite completa verde sul working tree.
2. Guard inventario, documentazione/esempi, qualita' codice e
   identificatori reali verdi.
3. Wheel e sdist ispezionate: versione, licenza, notice, dati di
   pacchetto, assenza di cache/report/segreti.
4. Solo dopo: zip personale ed export pubblico, secondo l'ordine
   deciso dall'utente, con verifica dell'archivio estratto.
