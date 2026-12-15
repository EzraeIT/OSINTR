# Security

Segnalazioni: usa Private Vulnerability Reporting su GitHub (Security > Report a vulnerability), non issue pubbliche per vulnerabilita'.

Chiavi API: mai nel repository. osintr le legge da variabili d'ambiente o da `~/.osintr/config.json` locale (directory 0700, file 0600, scrittura atomica). Chiavi esposte vanno ruotate: cancellarle da un commit non basta.
