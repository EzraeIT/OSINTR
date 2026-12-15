# Verifica tabelle MCC/MNC — `osintr/radio/cell.py`

- **Data del confronto:** 2026-12-10
- **File verificato:** `osintr/radio/cell.py` — `MCC_COUNTRIES` (36 voci) e
  `MNC_OPERATORS` (25 voci prima della correzione, 27 dopo)
- **Ambito:** la tabella è dichiaratamente **parziale e statica** (principali
  paesi UE + Stati Uniti). La verifica copre solo le voci presenti, non
  l'esaustività: decine di MCC/MNC reali non sono in tabella per scelta
  di progetto (es. MCC 212 Monaco, 213 Andorra, 218 Bosnia, 220 Serbia,
  255 Ucraina, 310–316 USA solo in parte). `lookup_*` restituisce `None`
  per le voci assenti: significa "non in tabella", non "inesistente".

## Fonti usate

| Fonte | Cosa copre | Accesso 2026-12-10 |
|---|---|---|
| ITU-T E.212, Annex to ITU Operational Bulletin No. 953 (1 apr 2010) e No. 1117 (1 feb 2017), `itu.int` | MCC (paese per codice) | PDF pubblici raggiungibili via ricerca web |
| ITU-T E.212, Operational Bulletin No. 1280 (15 nov 2023) — elenco completo MNC, citato da Wikipedia e da mobilevalidate.com | MNC | Citato come fonte secondaria; il PDF integrale non è stato scaricato in questa verifica |
| Wikipedia, "Mobile network codes in ITU region 2xx (Europe)" (pagina consultata, crawl 2026-12-01) | Tutti gli MNC europei in tabella | Consultata via ricerca web |
| Wikipedia / fonti secondarie concordanti (SimVala, BroadNet, 5g6gacademy, mcc-mnc.org) | MNC USA 310-410, 310-260, 311-480 | Consultate via ricerca web |
| messaggio.com (elenchi MCC/MNC per paese) | Spagna 214-01/03/04/05/07 | Consultato via ricerca web |

**GSMA:** l'elenco ufficiale GSMA (GSMA MCC/MNC database) non è
liberamente scaricabile senza account/licenza e **non è stato consultato
direttamente** in questa verifica. Le voci sono state confrontate con
ITU E.212 (fonte primaria per gli MCC) e con Wikipedia/mcc-mnc.org, che
a loro volta citano i bollettini operativi ITU. Nessun dato è stato
inventato: le voci non riscontrabili in almeno due fonti concordanti
sono elencate sotto come "non verificabili".

## Esito MCC — 36/36 confermati, 0 correzioni

Tutti i 36 MCC in tabella corrispondono all'assegnazione ITU-T E.212:

202 Grecia, 204 Paesi Bassi, 206 Belgio, 208 Francia, 214 Spagna,
216 Ungheria, 219 Croazia, 222 Italia, 226 Romania, 228 Svizzera,
230 Cechia, 231 Slovacchia, 232 Austria, 234 Regno Unito, 238 Danimarca,
240 Svezia, 242 Norvegia, 244 Finlandia, 246 Lituania, 247 Lettonia,
248 Estonia, 250 Russia, 260 Polonia, 262 Germania, 266 Gibilterra,
268 Portogallo, 270 Lussemburgo, 272 Irlanda, 274 Islanda, 276 Albania,
278 Malta, 280 Cipro, 284 Bulgaria, 286 Turchia, 310/311/312/313/316
Stati Uniti.

Note: 235 (secondo MCC del Regno Unito) e 314/315 (USA) esistono ma non
sono in tabella — lacuna di copertura, non errore. I nomi in italiano
("Paesi Bassi", "Regno Unito", ecc.) sono traduzioni del progetto, non
denominazioni ITU letterali.

## Esito MNC — 23/25 confermati, 2 correzioni, 2 aggiunte

### Correzioni applicate in `osintr/radio/cell.py`

| Coppia | Prima (errato) | Dopo (corretto) | Fonte |
|---|---|---|---|
| (214, 1) | "Movistar" | **"Vodafone Spagna"** | Wikipedia regione 2xx: `214 \| 01 \| Vodafone \| Vodafone Spain`; messaggio.com: `21401 Vodafone`; BroadNet: `Vodafone Spain · 214-01` |
| (214, 5) | "Yoigo" | **"Movistar (MVNO)"** | Wikipedia regione 2xx: `214 \| 05 \| Movistar \| Telefónica Móviles España \| MVNO`; messaggio.com: `21405 Movistar — Used by resellers (Tuenti, TeleCable)` |

### Aggiunte applicate

| Coppia | Valore | Fonte |
|---|---|---|
| (214, 4) | **"Yoigo"** | Wikipedia regione 2xx: `214 \| 04 \| Yoigo \| Grupo MÁSMÓVIL`; messaggio.com: `21404 Yoigo \| Xfera Moviles` |
| (214, 6) | **"Vodafone Spagna (MVNO)"** | Wikipedia regione 2xx / messaggio.com: `21406 Vodafone` (rete MVNO Vodafone Spain) |

(214, 7) "Movistar" era già corretto ed è invariato. L'etichetta
"Movistar (MVNO)" per (214, 5) distingue la rete MVNO di Telefónica
dalla rete principale (214, 7).

### Voci MNC confermate (nessuna modifica)

- Italia: (222, 1) TIM, (222, 10) Vodafone Italia, (222, 50) Iliad Italia,
  (222, 88) WindTre — confermate da Wikipedia/du.ae/celltowerfinder
  (WindTre usa anche 222-99, ex "3 Italia", non in tabella: lacuna, non errore).
- Germania: (262, 1) Telekom Deutschland, (262, 2) Vodafone Germania,
  (262, 3) O2 Germania — confermate da mcc-mnc.org e Wikipedia.
- Francia: (208, 1) Orange Francia, (208, 10) SFR, (208, 20) Bouygues
  Telecom — confermate da Wikipedia (208-01 Orange) e Telebase
  (Orange 01, SFR 10, Bouygues 20, Free 15).
- Regno Unito: (234, 10) O2, (234, 15) Vodafone Regno Unito, (234, 30) EE
  — confermate da Ofcom register / Wikipedia / BroadNet. Nota: Vodafone e
  Three (234-20, non in tabella) si sono fuse in VodafoneThree il
  31 mag 2025; i codici 234-15 e 234-20 restano entrambi in uso durante
  l'integrazione.
- Paesi Bassi: (204, 4) Vodafone Paesi Bassi, (204, 8) KPN — confermate
  da BroadNet/mcc-mnc.dev.
- Belgio: (206, 1) Proximus, (206, 10) Orange Belgio — confermate da
  Wikipedia (206-01 Proximus, 206-10 Orange Belgium, ex Mobistar).
- Austria: (232, 1) A1 Telekom Austria, (232, 5) Drei Austria — confermate
  da Wikipedia (232-01 A1, 232-05 Hutchison Drei Austria).
- Spagna: (214, 3) Orange Spagna, (214, 7) Movistar — confermate (vedi sopra).
- USA: (310, 410) AT&T, (310, 260) T-Mobile US, (311, 480) Verizon —
  confermate da SimVala, BroadNet, 5g6gacademy.

## Voci non verificabili / limiti residui

1. **Elenco GSMA diretto non consultato** (accesso con account/licenza):
   per gli MNC la fonte primaria ITU è il bollettino OB No. 1280
   (15 nov 2023), qui usato tramite citazioni secondarie (Wikipedia,
   mobilevalidate.com). Un controllo diretto sul PDF OB 1280 resta da fare
   in una fase successiva.
2. **Copertura parziale per scelta**: la tabella non include MVNO e
   operatori minori (es. 222-99 WindTre/3 Italia, 214-02/08/21/22, 204-16
   Odido, 208-15 Free Mobile, 234-20 Three, 232-03 Magenta). Non sono
   errori, ma `lookup_mnc_operator` restituisce `None` per quei codici.
3. **MNC soggetti a riassegnazione**: fusioni e rebrand (es. VodafoneThree
   UK 2025, MasOrange in Spagna) possono rendere obsolete le etichette.
   La tabella va riverificata periodicamente contro ITU OB / Wikipedia.
4. **(214, 5) "Movistar (MVNO)"**: il codice è assegnato a Telefónica
   Móviles España e usato da MVNO/rivenditori (Tuenti, TeleCable); la
   dizione "(MVNO)" è una precisazione del progetto, non la denominazione
   ufficiale ITU.

## Test

- Nuovo test `test_mnc_spagna_corretti_verifica_2026_12_10` in
  `tests/test_radio.py` (214-01 Vodafone, 214-03 Orange, 214-04 Yoigo,
  214-07 Movistar, 214-05 Movistar MVNO).
- Suite completa: `python3 -m unittest discover -s tests` → **486 test OK**
  (2026-12-10).
