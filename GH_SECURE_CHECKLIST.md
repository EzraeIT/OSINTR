# Checklist gh secure — EzraeIT/OSINTR

Estensione ufficiale GitHub Security Lab (MIT), repository pubblico.
Non applicata automaticamente: branch protection puo' bloccare i push
diretti usati finora per gli aggiornamenti, quindi decidere prima il
flusso (pull request) o applicare solo le altre protezioni.

```bash
gh extension install GitHubSecurityLab/gh-secure
gh secure status --repo EzraeIT/OSINTR
gh secure --repo EzraeIT/OSINTR --yes --dry-run
# Solo protezioni senza impatto sul flusso push diretto:
gh secure --repo EzraeIT/OSINTR vr ss dep cs -y
# Branch protection solo dopo aver deciso il flusso PR:
# gh secure --repo EzraeIT/OSINTR bp -y
gh secure status --repo EzraeIT/OSINTR
```

- [ ] `status` letto e `dry-run` controllato
- [ ] Secret scanning + push protection attivi (ss) — decisivi: osintr usa chiavi API, nessuna deve entrare nel repo
- [ ] Private vulnerability reporting attivo (vr)
- [ ] Dependabot alerts + security updates attivi (dep)
- [ ] CodeQL default setup attivo (cs), prima run controllata
- [ ] Branch protection (bp): valutare impatto su push diretti/bot prima di attivare
- [ ] Verificare in Settings > Advanced Security che secret scanning base sia attivo (gh secure attiva push protection)
- [ ] SECURITY.md manuale se si vuole policy di segnalazione (gh secure non lo crea)
- [ ] 2FA account e token a privilegio minimo restano responsabilita' del proprietario
