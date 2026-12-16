# Plugin osintr (opt-in)

I plugin sono **disabilitati di default**. La discovery non esegue
codice e non abilita nulla: un plugin gira solo se il suo nome è in
una enable list esplicita.

## Struttura

Ogni plugin è una directory con un manifest `plugin.json` e un
entrypoint Python:

```
~/.osintr/plugins/mio-plugin/
  plugin.json
  plugin.py
```

Manifest:

```json
{
  "name": "mio-plugin",
  "version": "1.0.0",
  "entrypoint": "plugin.py",
  "permissions": ["read_report"],
  "timeout_seconds": 5,
  "target_types": ["domain", "url"],
  "description": "Cosa fa, in una riga."
}
```

- `permissions`: sottoinsieme di `read_report`, `network`,
  `filesystem`. Senza `read_report` il plugin riceve solo tipo e
  valore del target. `network` e `filesystem` **non** sono concessi
  automaticamente: anche abilitando il plugin, l'esecuzione viene
  rifiutata finché il chiamante non concede esplicitamente quel
  permesso per quella singola esecuzione.
- `timeout_seconds`: 0.1–120. Scaduto il timeout, l'intero process
  group viene ucciso.
- `target_types`: tipi di target gestiti, oppure `["*"]`.

## Protocollo

Input JSON su stdin:

```json
{"schema_version": 1,
 "plugin": {"name": "mio-plugin", "version": "1.0.0"},
 "target_type": "domain", "target": "example.com",
 "report": {}}
```

Il report è ripulito da chiavi che sembrano segreti (api key, token,
password, cookie…) ed è vuoto senza il permesso `read_report`.

Output JSON su stdout:

```json
{"findings": [{"code": "mio-codice", "severity": "low",
               "confidence": "medium", "kind": "interpretation",
               "title": "Titolo", "detail": "Dettaglio"}]}
```

`severity`: `critical|high|medium|low|info`. `confidence`:
`high|medium-high|medium|low` (anche `alta|media|bassa`). Un
`kind: "fact"` viene declassato a `interpretation`: l'output di un
plugin non è un fatto verificato da osintr. Massimo 100 finding,
output massimo 256 KiB di default.

## Esempio

`keyword_offline/` è un plugin offline completo (solo `read_report`,
niente rete/filesystem): segnala domini punycode e parole chiave
sensibili già presenti nel report.

Uso da Python:

```python
from osintr.plugins import discover_plugins, run_plugins

enabled = ["keyword-offline"]  # consenso esplicito, solo per questo esempio
found = discover_plugins(["examples/plugins"], enabled=enabled)
report = run_plugins(found.plugins, {"target_type": "domain",
                                     "target": "xn--esempio.com"},
                     enabled=enabled)
print([finding.code for result in report.results for finding in result.findings])
```

Per abilitarlo, aggiungi `"keyword-offline"` a
`~/.osintr/plugins_enabled.json`:

```json
{"enabled": ["keyword-offline"]}
```

## Limiti onesti

L'esecuzione avviene in un subprocess `python -I` con ambiente minimo
senza chiavi API, cwd temporanea, limiti di tempo/dimensione e un
audit hook che blocca per quanto possibile rete, letture/scritture
fuori da tmp+directory del plugin+stdlib, spawn di processi e
`ctypes`. **Non è una sandbox del sistema operativo**: un plugin
malevolo determinato può cercare vie di fuga. Abilitare un plugin
significa fidarsi del suo autore; per codice non fidato servono
container/VM e permessi OS, non questo runtime.
