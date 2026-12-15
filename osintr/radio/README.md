# Radio — nota sul limite fondamentale

I database di antenne e le geometrie di copertura **NON** consentono di
ricavare la posizione reale di un telefono privato.

I moduli in questo package (`cell.py`, `wifi.py`) fanno validazione e
analisi statistica di dataset pubblici o forniti dal chiamante (elenchi di
celle e punti di accesso con coordinate dichiarate): **NON** fanno tracking
e **NON** localizzano dispositivi o persone. Le coordinate in un dataset
sono posizioni dichiarate delle antenne o dei punti di accesso, mai la
posizione di un utente.

La stima di posizione vive nel modulo separato `triangulation.py` ed è
consentita SOLO su dati in possesso legittimo, con autorizzazione
esplicita, riferimento al caso e provenienza documentata (vedere
`LIMITS.md`, punto 2-bis): produce una stima di zona con incertezza,
mai la posizione esatta di un telefono. Niente tracciamento live.

Le tabelle MCC/MNC in `cell.py` sono statiche, minime e parziali (principali
paesi UE + US): vanno confrontate con le liste ufficiali ITU/GSMA aggiornate
per usi operativi.
