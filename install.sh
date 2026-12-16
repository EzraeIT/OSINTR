#!/bin/sh
# install.sh — installa i comandi "osintr" e "osintr_ext" per l'utente.
#
# Installazione in un solo comando (dalla cartella del progetto,
# quella che contiene la cartella osintr/):
#   sh install.sh
#
# Oppure da qualsiasi altra cartella:
#   sh /percorso/del/progetto/install.sh
#
# Cosa fa, in ordine:
#   1. verifica che ci sia Python 3.10 o superiore;
#   2. crea (o riusa) un ambiente virtuale in .venv nella cartella
#      del progetto; se non riesce, ripiega sul Python di sistema;
#   3. installa reportlab (serve solo per i rapporti PDF) se manca
#      e se pip e rete sono disponibili; altrimenti avvisa e continua
#      comunque: tutto il resto funziona anche senza PDF;
#   4. installa gli strumenti esterni controllati da "osintr --doctor"
#      (whois con il gestore di pacchetti del sistema; phonenumbers,
#      holehe, socialscan, maigret, sherlock-project e theHarvester con
#      pip nel venv): se qualcosa non si installa, avvisa in italiano
#      con il comando manuale e continua comunque, senza bloccare
#      l'installazione;
#   5. installa i comandi "osintr" e "osintr_ext" sul PATH;
#   6. verifica che "osintr --version" e "osintr --check-keys"
#      funzionino.
#
# Lo script è idempotente: si può eseguire più volte, riusa il venv
# e la configurazione esistenti (~/.osintr/config.json non viene
# mai toccata) e rigenera solo i due comandi.
#
# Variabili d'ambiente facoltative:
#   OSINTR_BIN=/percorso/bin        cartella dove installare i comandi
#                                   (altrimenti /usr/local/bin se
#                                   scrivibile, altrimenti ~/.local/bin)
#   OSINTR_PYTHON=/percorso/python3 interprete Python da usare
#                                   (altrimenti python3, poi python)
#   OSINTR_SKIP_PDF=1               salta l'installazione di reportlab
#                                   (i PDF non saranno disponibili)
#   OSINTR_SKIP_TOOLS=1             salta l'installazione degli strumenti
#                                   esterni (whois, phonenumbers, holehe,
#                                   socialscan, maigret, sherlock,
#                                   theHarvester): le funzioni corrispondenti
#                                   resteranno disattivate finché non li
#                                   installi a mano
#   OSINTR_THEHARVESTER_FALLBACK=1  forza il fallback compatibilita'
#                                   theHarvester (Alpine musl/Python
#                                   >=3.14 lo usano gia' da soli)
#   OSINTR_SKIP_LIBS=1              salta le librerie opzionali (dnspython,
#                                   tldextract, beautifulsoup4+soupsieve, rapidfuzz,
#                                   networkx): osintr usa i fallback stdlib
#
# Tutti i messaggi sono in italiano. In caso di errore lo script si
# ferma con un messaggio chiaro e un codice di uscita diverso da 0,
# senza traceback.
#
# Requisiti: POSIX sh (funziona anche su iSH / iOS), Python 3.10+.

set -u

# ---------------------------------------------------------------------------
# Utilità di stampa (tutto in italiano, niente traceback mai)
# ---------------------------------------------------------------------------

info() { printf '%s\n' "[*] $1"; }
ok()   { printf '%s\n' "[OK] $1"; }
warn() { printf '%s\n' "[!] $1"; }
err()  { printf '%s\n' "[ERRORE] $1" >&2; }

die() {
    err "$1"
    exit 1
}

# ---------------------------------------------------------------------------
# Cartella del progetto (funziona da qualsiasi cartella di partenza)
# ---------------------------------------------------------------------------

HERE="$(cd "$(dirname "$0")" && pwd)"

if [ ! -d "$HERE/osintr" ] || [ ! -f "$HERE/osintr/cli.py" ]; then
    die "Cartella osintr/ non trovata in $HERE. Esegui questo script dalla cartella del progetto (quella che contiene la cartella osintr/), oppure lancialo con il percorso completo:  sh /percorso/del/progetto/install.sh"
fi

info "Installazione di osintr dalla cartella: $HERE"

# iSH-AOK/Alpine puo' partire senza /tmp: pip, venv e mktemp ne hanno
# bisogno. Creala prima di qualsiasi log/installazione; se non e'
# scrivibile, usa una cartella temporanea del progetto e dichiaralo.
ensure_tmpdir() {
    _tmp_was_missing=0
    TMPDIR="${TMPDIR:-/tmp}"
    [ -d "$TMPDIR" ] || _tmp_was_missing=1
    if ! mkdir -p "$TMPDIR" 2>/dev/null || [ ! -w "$TMPDIR" ]; then
        warn "Cartella temporanea $TMPDIR non creabile/scrivibile: uso $HERE/.osintr-tmp."
        TMPDIR="$HERE/.osintr-tmp"
        mkdir -p "$TMPDIR" 2>/dev/null || die "Non riesco a creare una cartella temporanea scrivibile ($TMPDIR). Controlla permessi/spazio e riesegui."
        [ -w "$TMPDIR" ] || die "La cartella temporanea $TMPDIR non e' scrivibile. Controlla permessi/spazio e riesegui."
    elif [ "$_tmp_was_missing" -eq 1 ] && [ "$TMPDIR" = "/tmp" ]; then
        chmod 1777 "$TMPDIR" 2>/dev/null || true
    fi
    export TMPDIR
}
ensure_tmpdir

pip_log_file() {
    _log="$(mktemp "$TMPDIR/osintr-pip.XXXXXX" 2>/dev/null)" && [ -n "$_log" ] && {
        printf '%s\n' "$_log"
        return 0
    }
    _log="$HERE/.osintr-pip-$$.log"
    : >"$_log" 2>/dev/null || return 1
    printf '%s\n' "$_log"
}

show_log_tail() {
    _log="$1"
    if [ -s "$_log" ]; then
        tail -n 12 "$_log" 2>/dev/null | while IFS= read -r _line; do
            printf '    %s\n' "$_line"
        done
    else
        warn "pip non ha prodotto output diagnostico."
    fi
}

# run_pip_install ETICHETTA PACCHETTO...: cattura sempre l'errore reale
# in un log esistente e ne mostra le ultime righe; mai mascherarlo.
run_pip_install() {
    _label="$1"
    shift
    _pip_log="$(pip_log_file)" || {
        warn "Non riesco a creare il log temporaneo per $_label in $TMPDIR."
        return 1
    }
    if [ "$VENV_OK" -eq 1 ]; then
        "$PYBIN" -m pip install --quiet --disable-pip-version-check "$@" >"$_pip_log" 2>&1
    else
        "$PYBIN" -m pip install --quiet --disable-pip-version-check --user "$@" >"$_pip_log" 2>&1
    fi
    _pip_status=$?
    if [ "$_pip_status" -eq 0 ]; then
        rm -f "$_pip_log"
        return 0
    fi
    warn "Non sono riuscito a installare $_label: pip ha fallito (codice $_pip_status). Ultime righe dell'errore reale:"
    show_log_tail "$_pip_log"
    rm -f "$_pip_log"
    return "$_pip_status"
}

verify_python_import() {
    _mod="$1"
    _label="$2"
    _import_log="$(pip_log_file)" || return 1
    if "$PYBIN" -c "import $_mod" >"$_import_log" 2>&1; then
        rm -f "$_import_log"
        return 0
    fi
    warn "Installazione di $_label completata da pip, ma import $_mod fallisce:"
    show_log_tail "$_import_log"
    rm -f "$_import_log"
    return 1
}

# ---------------------------------------------------------------------------
# 1. Python 3.10+
# ---------------------------------------------------------------------------

PY=""
PY_VERSION=""
FOUND_VERSION=""

# check_python CANDIDATO: 0 se è un Python 3.10+ funzionante (imposta
# PY_VERSION), 1 altrimenti. Se è un Python troppo vecchio, ricorda la
# versione trovata per il messaggio di errore finale.
check_python() {
    _cand="$1"
    _ver="$("$_cand" -c 'import sys; print(".".join(map(str, sys.version_info[:3])))' 2>/dev/null)" || return 1
    if "$_cand" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null; then
        PY_VERSION="$_ver"
        return 0
    fi
    FOUND_VERSION="$_ver"
    return 1
}

find_python() {
    if [ -n "${OSINTR_PYTHON:-}" ]; then
        if check_python "$OSINTR_PYTHON"; then
            PY="$OSINTR_PYTHON"
            return 0
        fi
        err "L'interprete indicato da OSINTR_PYTHON ($OSINTR_PYTHON) non è utilizzabile: serve Python 3.10 o superiore."
        return 1
    fi
    for _cand in python3 python; do
        _path="$(command -v "$_cand" 2>/dev/null)" || continue
        if check_python "$_path"; then
            PY="$_path"
            return 0
        fi
    done
    return 1
}

if ! find_python; then
    err "Python 3.10 o superiore non trovato."
    if [ -n "$FOUND_VERSION" ]; then
        err "Il Python trovato è la versione $FOUND_VERSION, troppo vecchia: serve almeno la 3.10."
    fi
    err "Come rimediare:"
    err "  - Debian/Ubuntu:  sudo apt update && sudo apt install python3 python3-venv python3-pip"
    err "  - macOS (Homebrew):  brew install python@3.12"
    err "  - iSH / iOS (Alpine):  apk add python3 py3-pip"
    err "  - Windows: scarica Python 3.10+ da https://www.python.org/downloads/ (spunta 'Add Python to PATH')"
    err "Poi riesegui:  sh install.sh"
    exit 1
fi

info "Python trovato: $PY (versione $PY_VERSION)"

# ---------------------------------------------------------------------------
# 2. Ambiente virtuale in .venv (o ripiego sul Python di sistema)
# ---------------------------------------------------------------------------

PYBIN="$PY"
VENV_OK=0

if [ -x "$HERE/.venv/bin/python" ]; then
    if check_python "$HERE/.venv/bin/python"; then
        PYBIN="$HERE/.venv/bin/python"
        VENV_OK=1
        ok "Ambiente virtuale esistente trovato in $HERE/.venv (Python $PY_VERSION): lo riuso, non lo ricreo."
    else
        warn "L'ambiente virtuale esistente in $HERE/.venv non funziona (Python assente o troppo vecchio): provo a ricrearlo."
    fi
fi

if [ "$VENV_OK" -eq 0 ]; then
    if [ -x "$HERE/.venv/bin/python" ]; then
        rm -rf "$HERE/.venv"
    fi
    info "Creo l'ambiente virtuale in $HERE/.venv..."
    if "$PY" -m venv "$HERE/.venv" >/dev/null 2>&1 && [ -x "$HERE/.venv/bin/python" ] && check_python "$HERE/.venv/bin/python"; then
        PYBIN="$HERE/.venv/bin/python"
        VENV_OK=1
        ok "Ambiente virtuale creato in $HERE/.venv (Python $PY_VERSION)."
    else
        rm -rf "$HERE/.venv"
        warn "Non sono riuscito a creare l'ambiente virtuale in $HERE/.venv: uso il Python di sistema ($PY)."
        warn "Se vuoi il venv, su Debian/Ubuntu installa python3-venv (sudo apt install python3-venv), su iSH/Alpine py3-pip (apk add py3-pip), poi riesegui questo script."
        PYBIN="$PY"
        VENV_OK=0
    fi
fi

# ---------------------------------------------------------------------------
# 3. reportlab (serve solo per i PDF)
# ---------------------------------------------------------------------------

if "$PYBIN" -c "import reportlab" >/dev/null 2>&1; then
    ok "reportlab è già presente: i rapporti PDF sono disponibili."
elif [ -n "${OSINTR_SKIP_PDF:-}" ]; then
    warn "Installazione di reportlab saltata (OSINTR_SKIP_PDF impostata): i rapporti PDF non saranno disponibili, ma tutto il resto funziona."
elif ! "$PYBIN" -m pip --version >/dev/null 2>&1; then
    warn "pip non è disponibile per $PYBIN: non posso installare reportlab."
    warn "I rapporti PDF non saranno disponibili, ma tutto il resto funziona. Per abilitarli installa pip (Debian/Ubuntu: sudo apt install python3-pip; iSH: apk add py3-pip) e riesegui:  sh install.sh"
else
    info "Installo reportlab (serve solo per i rapporti PDF)..."
    if run_pip_install reportlab reportlab && verify_python_import reportlab reportlab; then
        ok "reportlab installato: i rapporti PDF sono disponibili."
    else
        warn "Non sono riuscito a installare reportlab (pip assente, rete non disponibile o installazione fallita)."
        warn "I rapporti PDF non saranno disponibili, ma tutto il resto funziona. Per riprovare più tardi, con rete disponibile:  sh install.sh"
    fi
fi

# ---------------------------------------------------------------------------
# 4. Strumenti esterni (whois, phonenumbers, holehe, socialscan, maigret, sherlock, theHarvester)
# ---------------------------------------------------------------------------
# Sono quelli che controlla "osintr --doctor". Se mancano, le scansioni
# continuano ma le funzioni corrispondenti restano disattivate: per
# questo lo script prova a installarli da solo. Un fallimento non
# blocca mai l'installazione: stampa solo un avviso in italiano con
# il comando manuale da eseguire e continua.
# OSINTR_SKIP_TOOLS=1 salta questo passo.
# NOTA (0.13.0): i tool di orchestrazione PC/VM (subfinder, httpx
# ProjectDiscovery, dnsx, amass, bbot, nuclei, nmap, ecc.) NON vengono
# installati da questo script: sono binari pesanti, opt-in con
# --external-tools/--external-preset, rilevati da "osintr --doctor".
# Su iPhone/iSH restano assenti e vengono saltati con nota.

# install_whois: 0 se whois è disponibile alla fine, 1 altrimenti.
install_whois() {
    if command -v whois >/dev/null 2>&1; then
        ok "whois è già presente: la ricerca WHOIS dei domini è attiva."
        return 0
    fi
    if [ -n "${OSINTR_SKIP_TOOLS:-}" ]; then
        warn "Installazione degli strumenti esterni saltata (OSINTR_SKIP_TOOLS impostata): whois non è presente, la ricerca WHOIS sarà disattivata."
        return 1
    fi
    _whois_manual="Debian/Ubuntu: sudo apt update && sudo apt install whois; macOS: brew install whois; iSH/Alpine: apk add whois"
    if command -v apk >/dev/null 2>&1; then
        info "Installo whois con apk (Alpine/iSH)..."
        if apk add whois >/dev/null 2>&1 && command -v whois >/dev/null 2>&1; then
            ok "whois installato: la ricerca WHOIS dei domini è attiva."
            return 0
        fi
        warn "Non sono riuscito a installare whois con apk (rete non disponibile o installazione fallita)."
    elif command -v apt-get >/dev/null 2>&1; then
        info "Installo whois con apt-get (Debian/Ubuntu)..."
        _apt=""
        if [ "$(id -u 2>/dev/null)" = "0" ]; then
            _apt="apt-get"
        elif command -v sudo >/dev/null 2>&1 && sudo -n true >/dev/null 2>&1; then
            _apt="sudo apt-get"
        fi
        if [ -n "$_apt" ]; then
            # shellcheck disable=SC2086
            if DEBIAN_FRONTEND=noninteractive $_apt install -y whois >/dev/null 2>&1 && command -v whois >/dev/null 2>&1; then
                ok "whois installato: la ricerca WHOIS dei domini è attiva."
                return 0
            fi
            warn "Non sono riuscito a installare whois con apt-get (rete non disponibile, permessi o installazione fallita)."
        else
            warn "Non ho i permessi per installare whois con apt-get (serve root o sudo senza password)."
        fi
    elif command -v brew >/dev/null 2>&1; then
        info "Installo whois con brew (macOS)..."
        if brew install whois >/dev/null 2>&1 && command -v whois >/dev/null 2>&1; then
            ok "whois installato: la ricerca WHOIS dei domini è attiva."
            return 0
        fi
        warn "Non sono riuscito a installare whois con brew (rete non disponibile o installazione fallita)."
    else
        warn "Nessun gestore di pacchetti trovato (apk, apt-get o brew): non posso installare whois da solo."
    fi
    warn "La ricerca WHOIS sarà disattivata. Per installarlo a mano: $_whois_manual"
    return 1
}

# install_pip_tool MODULO PACCHETTO DESCRIZIONE: 0 se il modulo è
# importabile alla fine, 1 altrimenti. Controlla prima l'import, così
# un secondo lancio non reinstalla ciò che c'è già.
install_pip_tool() {
    _mod="$1"
    _pkg="$2"
    _desc="$3"
    if "$PYBIN" -c "import $_mod" >/dev/null 2>&1; then
        ok "$_mod è già presente: $_desc."
        return 0
    fi
    if [ -n "${OSINTR_SKIP_TOOLS:-}" ]; then
        warn "Installazione degli strumenti esterni saltata (OSINTR_SKIP_TOOLS impostata): $_mod non è presente, $_desc non sarà attiva."
        return 1
    fi
    if ! "$PYBIN" -m pip --version >/dev/null 2>&1; then
        warn "pip non è disponibile per $PYBIN: non posso installare $_pkg."
        warn "$_desc non sarà attiva. Per installarlo a mano (con pip disponibile):  $PYBIN -m pip install $_pkg"
        return 1
    fi
    info "Installo $_pkg ($_desc)..."
    # shellcheck disable=SC2086
    if run_pip_install "$_pkg" $_pkg && verify_python_import "$_mod" "$_pkg"; then
        ok "$_pkg installato: $_desc."
        return 0
    fi
    warn "$_desc non sarà attiva. Per riprovare più tardi, con rete disponibile:  $PYBIN -m pip install $_pkg  (oppure riesegui: sh install.sh)"
    return 1
}

install_whois
install_pip_tool phonenumbers phonenumbers "validazione dei numeri di telefono"
install_pip_tool holehe holehe "verifica se un'email è registrata su decine di servizi"
install_pip_tool socialscan socialscan "verifica se un'email o uno username è registrato sui social"
install_pip_tool maigret maigret "ricerca uno username su migliaia di siti (con alias)"
# Pin compatibilita' maigret/socid-extractor: versioni piu' nuove rompono resolver.
if "$PYBIN" -m pip --version >/dev/null 2>&1; then
    run_pip_install "pin soupsieve/dateutil" "soupsieve>=2.6,<3" "python-dateutil>=2.8.1,<4" || warn "Pin soupsieve/dateutil non applicati: possibili conflitti maigret/socid-extractor."
fi
# sherlock-project 0.16.2: il modulo importabile e' "sherlock_project"
# (non piu' "sherlock"); il comando resta "sherlock".
install_pip_tool sherlock_project sherlock-project "ricerca uno username su circa 400 siti"
# theHarvester: ATTENZIONE, "pip install theHarvester" NON funziona (il
# pacchetto PyPI e' fermo alla 0.0.1 del 2015 e non installa ne' il modulo
# ne' il comando). Si installa da GitHub, tag 4.10.1 (Python >= 3.12,
# aiohttp 3.13.3: compatibile con maigret; il tag 4.6.0 richiede aiohttp
# 3.9.3 e rompe maigret, il master richiede Python >= 3.14). Serve git.
# theHarvester si installa da GitHub: serve git. Su Alpine/iSH lo
# installo con apk se manca (avviso e continuo se fallisce).
if ! command -v git >/dev/null 2>&1 && command -v apk >/dev/null 2>&1; then
    info "Installo git con apk (Alpine/iSH), serve per theHarvester..."
    if apk add git >/dev/null 2>&1 && command -v git >/dev/null 2>&1; then
        ok "git installato."
    else
        warn "Non sono riuscito a installare git con apk: theHarvester non potrà essere installato da GitHub."
    fi
fi
# theHarvester 4.10.1 dichiara playwright==1.58.0, ma su Alpine/iSH-AOK
# Python 3.14 quella distribuzione puo' non esistere (osservate solo
# 1.65+). Playwright e' importato all'avvio dal modulo screenshot anche
# se osintr usa solo email/host e non chiede screenshot: non basta
# --no-deps da solo. Fallback dichiarato: Playwright compatibile >=1.58,<2
# (senza scaricare browser), dipendenze runtime esplicite con range
# compatibili, poi theHarvester 4.10.1 --no-deps. Verifica import del
# modulo principale e, se presente, comando theHarvester --help.
verify_theharvester() {
    _th_log="$(pip_log_file)" || return 1
    if ! "$PYBIN" -c "import theHarvester.__main__" >"$_th_log" 2>&1; then
        warn "theHarvester installato da pip, ma import theHarvester.__main__ fallisce:"
        show_log_tail "$_th_log"
        rm -f "$_th_log"
        return 1
    fi
    rm -f "$_th_log"
    _th_cmd="$(dirname "$PYBIN")/theHarvester"
    if [ -x "$_th_cmd" ]; then
        _th_log="$(pip_log_file)" || return 1
        if ! "$_th_cmd" --help >"$_th_log" 2>&1; then
            warn "Comando theHarvester presente ma --help fallisce:"
            show_log_tail "$_th_log"
            rm -f "$_th_log"
            return 1
        fi
        rm -f "$_th_log"
    elif command -v theHarvester >/dev/null 2>&1; then
        _th_log="$(pip_log_file)" || return 1
        if ! theHarvester --help >"$_th_log" 2>&1; then
            warn "Comando theHarvester presente ma --help fallisce:"
            show_log_tail "$_th_log"
            rm -f "$_th_log"
            return 1
        fi
        rm -f "$_th_log"
    else
        warn "Modulo theHarvester importabile, ma comando theHarvester non trovato accanto a $PYBIN ne' nel PATH."
        return 1
    fi
    return 0
}

# theharvester_fallback_reason: stampa il motivo (vuoto = ambiente
# standard) se qui la distribuzione playwright==1.58.0 dichiarata da
# theHarvester 4.10.1 puo' non esistere: Alpine musl (iSH/iSH-AOK)
# oppure Python >= 3.14. In questi ambienti si usa DIRETTAMENTE il
# fallback compatibilita', senza prima tentare l'installazione
# standard e mostrare un errore rumoroso gia' noto. Negli altri
# ambienti: standard prima, fallback solo se fallisce.
# OSINTR_OS_RELEASE_FILE e OSINTR_THEHARVESTER_FALLBACK=1 sono
# override dichiarati (test/utente), non scorciatoie silenziose.
theharvester_fallback_reason() {
    if [ -n "${OSINTR_THEHARVESTER_FALLBACK:-}" ]; then
        printf '%s
' "fallback theHarvester richiesto da OSINTR_THEHARVESTER_FALLBACK"
        return 0
    fi
    _th_reason=""
    if "$PYBIN" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 14) else 1)' >/dev/null 2>&1; then
        _th_reason="Python >= 3.14"
    fi
    _th_os_release="${OSINTR_OS_RELEASE_FILE:-/etc/os-release}"
    if [ -r "$_th_os_release" ] && grep -qi '^ID=.*alpine' "$_th_os_release" 2>/dev/null; then
        if "$PYBIN" -c 'import platform, sysconfig; _s=((sysconfig.get_config_var("SOABI") or "") + " " + str(platform.libc_ver())).lower(); raise SystemExit(0 if "musl" in _s else 1)' >/dev/null 2>&1 \
            || { command -v ldd >/dev/null 2>&1 && ldd --version 2>&1 | grep -qi musl; }; then
            if [ -n "$_th_reason" ]; then
                _th_reason="$_th_reason su Alpine musl"
            else
                _th_reason="Alpine musl"
            fi
        fi
    fi
    printf '%s
' "$_th_reason"
}

# install_theharvester_fallback URL DESCRIZIONE: Playwright compatibile
# >=1.58,<2 (senza scaricare browser), dipendenze runtime esplicite con
# range compatibili, poi theHarvester 4.10.1 --no-deps e verifica.
install_theharvester_fallback() {
    _fb_url="$1"
    _fb_desc="$2"
    if run_pip_install "playwright compatibile" "playwright>=1.58,<2" \
        && run_pip_install "dipendenze theHarvester" \
            "aiodns>=4.0,<5" "aiofiles>=25.1,<26" "aiohttp>=3.13.3,<4" \
            "aiohttp-socks>=0.11,<1" "aiomultiprocess>=0.9.1,<1" \
            "aiosqlite>=0.22.1,<1" "anyio" "beautifulsoup4" \
            "soupsieve>=2.6,<3" "censys>=2.2.19,<3" "certifi" \
            "dnspython>=2.8,<3" "fastapi>=0.129.2,<1" "lxml>=6.0.2,<7" \
            "netaddr>=1.3,<2" "PyYAML>=6.0.3,<7" \
            "python-dateutil>=2.8.1,<4" "httpx>=0.28.1,<1" \
            "retrying>=1.4.2,<2" "shodan>=1.31,<2" "slowapi>=0.1.9,<1" \
            "ujson>=5.11,<6" "uvicorn>=0.41,<1" "uvloop>=0.22.1,<1" \
        && run_pip_install "theHarvester 4.10.1 --no-deps" --no-deps "$_fb_url" \
        && verify_theharvester; then
        ok "theHarvester 4.10.1 installato con fallback compatibilita': $_fb_desc. Screenshot/browser Playwright non configurati e non usati da osintr."
        return 0
    fi
    warn "$_fb_desc non sarà attiva: fallback theHarvester non riuscito. Per riprovare più tardi, con rete disponibile: sh install.sh"
    return 1
}

install_theharvester() {
    _desc="email e host di un dominio da fonti pubbliche"
    _url="git+https://github.com/laramies/theHarvester.git@4.10.1"
    if verify_theharvester >/dev/null 2>&1; then
        ok "theHarvester è già presente: $_desc."
        return 0
    fi
    if [ -n "${OSINTR_SKIP_TOOLS:-}" ]; then
        warn "Installazione degli strumenti esterni saltata (OSINTR_SKIP_TOOLS impostata): theHarvester non è presente, $_desc non sarà attiva."
        return 1
    fi
    if ! "$PYBIN" -m pip --version >/dev/null 2>&1; then
        warn "pip non è disponibile per $PYBIN: non posso installare theHarvester."
        warn "$_desc non sarà attiva. Per riprovare con pip disponibile: sh install.sh"
        return 1
    fi
    _th_fallback_reason="$(theharvester_fallback_reason)"
    if [ -n "$_th_fallback_reason" ]; then
        info "Ambiente rilevato: $_th_fallback_reason. Uso direttamente il fallback compatibilita' theHarvester (Playwright >=1.58,<2 disponibile, dipendenze esplicite, theHarvester 4.10.1 --no-deps; osintr non usa screenshot/browser), senza tentare prima l'installazione standard che qui fallirebbe su playwright==1.58.0."
        install_theharvester_fallback "$_url" "$_desc"
        return $?
    fi
    info "Installo $_url ($_desc)..."
    if run_pip_install "$_url" "$_url" && verify_theharvester; then
        ok "$_url installato: $_desc."
        return 0
    fi
    warn "Installazione standard theHarvester non riuscita: provo fallback compatibilita' Alpine/Python 3.14 (Playwright >=1.58,<2 disponibile, dipendenze esplicite, theHarvester 4.10.1 --no-deps; osintr non usa screenshot/browser)."
    install_theharvester_fallback "$_url" "$_desc"
    return $?
}
install_theharvester

# ---------------------------------------------------------------------------
# 4b. Librerie opzionali (precisione in piu', fallback stdlib sempre)
# ---------------------------------------------------------------------------
# Gruppo separato: dnspython (record DNS completi), tldextract (dominio
# registrabile con suffissi composti, snapshot offline), beautifulsoup4
# (contatti dagli attributi HTML, parser stdlib) con soupsieve
# (senza, bs4 stampa UserWarning), rapidfuzz (similarita'
# nomi; ha parti compilate, su iSH puo' fallire: fallback difflib),
# networkx (centralita' grafo pivot; pesante, fallback stdlib).
# phonenumbers e' gia' sopra. OSINTR_SKIP_LIBS=1 salta il gruppo.
# Un fallimento avvisa in italiano e continua: mai bloccante.

install_optional_lib() {
    _mod="$1"
    _pkg="$2"
    _desc="$3"
    if "$PYBIN" -c "import $_mod" >/dev/null 2>&1; then
        ok "Libreria opzionale $_pkg gia' presente: $_desc."
        return 0
    fi
    if [ -n "${OSINTR_SKIP_LIBS:-}" ]; then
        warn "Librerie opzionali saltate (OSINTR_SKIP_LIBS impostata): $_pkg non presente, osintr usera' il fallback stdlib per: $_desc."
        return 1
    fi
    if ! "$PYBIN" -m pip --version >/dev/null 2>&1; then
        warn "pip non disponibile: non posso installare la libreria opzionale $_pkg; osintr usera' il fallback stdlib per: $_desc."
        return 1
    fi
    info "Installo libreria opzionale $_pkg ($_desc)..."
    # shellcheck disable=SC2086
    if run_pip_install "$_pkg" $_pkg && verify_python_import "$_mod" "$_pkg"; then
        ok "Libreria opzionale $_pkg installata: $_desc."
        return 0
    fi
    warn "Libreria opzionale $_pkg non attiva (su iSH/Alpine alcune non hanno pacchetti pronti). Nessun problema: osintr continua con il fallback stdlib per: $_desc. Per riprovare: $PYBIN -m pip install $_pkg"
    return 1
}

# beautifulsoup4 senza soupsieve stampa UserWarning a ogni scansione:
# controlla/installa solo i pezzi mancanti, senza reinstallare i presenti.
install_beautifulsoup() {
    _desc="contatti e link dagli attributi HTML (mailto:, tel:, href)"
    _missing=""
    "$PYBIN" -c "import bs4" >/dev/null 2>&1 || _missing="$_missing beautifulsoup4"
    "$PYBIN" -c "import soupsieve" >/dev/null 2>&1 || _missing="$_missing soupsieve>=2.6,<3"
    if [ -z "$_missing" ]; then
        ok "Libreria opzionale beautifulsoup4+soupsieve gia' presente: $_desc."
        return 0
    fi
    if [ -n "${OSINTR_SKIP_LIBS:-}" ]; then
        warn "Librerie opzionali saltate (OSINTR_SKIP_LIBS impostata): manca$_missing, osintr usera' il fallback stdlib per: $_desc."
        return 1
    fi
    if ! "$PYBIN" -m pip --version >/dev/null 2>&1; then
        warn "pip non disponibile: non posso installare$_missing; osintr usera' il fallback stdlib per: $_desc."
        return 1
    fi
    info "Installo libreria opzionale$_missing ($_desc)..."
    if run_pip_install "beautifulsoup4+soupsieve" beautifulsoup4 "soupsieve>=2.6,<3" "python-dateutil>=2.8.1,<4" && verify_python_import bs4 beautifulsoup4 && verify_python_import soupsieve soupsieve; then
        ok "Libreria opzionale beautifulsoup4+soupsieve installata: $_desc."
        return 0
    fi
    warn "beautifulsoup4+soupsieve non attivi completi: osintr continua con il fallback stdlib per: $_desc. Per riprovare: $PYBIN -m pip install beautifulsoup4 'soupsieve>=2.6,<3' 'python-dateutil>=2.8.1,<4'"
    return 1
}


install_optional_lib dns dnspython "record DNS completi MX/TXT/NS/CNAME"
install_optional_lib tldextract tldextract "dominio registrabile con suffissi composti (com.br, co.uk), offline"
install_beautifulsoup
install_optional_lib rapidfuzz rapidfuzz "similarita' nomi societa'/persone per correlazioni deboli"
install_optional_lib networkx networkx "centralita' dei nodi nel grafo pivot/correlazioni"

# ---------------------------------------------------------------------------
# 5. Cartella dei comandi e installazione dei wrapper
# ---------------------------------------------------------------------------

if [ -n "${OSINTR_BIN:-}" ]; then
    BIN="$OSINTR_BIN"
    mkdir -p "$BIN" 2>/dev/null || die "Non riesco a creare la cartella indicata da OSINTR_BIN ($BIN). Controlla il percorso e i permessi, poi riesegui."
    [ -w "$BIN" ] || die "La cartella indicata da OSINTR_BIN ($BIN) non è scrivibile. Controlla i permessi, oppure togli OSINTR_BIN e lascia che lo script scelga da solo."
    info "Uso la cartella indicata da OSINTR_BIN: $BIN"
elif mkdir -p /usr/local/bin 2>/dev/null && [ -w /usr/local/bin ]; then
    BIN="/usr/local/bin"
    info "Installo i comandi in /usr/local/bin."
else
    [ -n "${HOME:-}" ] || die "La variabile HOME non è impostata e /usr/local/bin non è scrivibile: imposta OSINTR_BIN a una cartella scrivibile e riesegui."
    BIN="$HOME/.local/bin"
    mkdir -p "$BIN" 2>/dev/null || die "Non riesco a creare $BIN. Controlla i permessi, oppure imposta OSINTR_BIN a una cartella scrivibile e riesegui."
    info "Nota: /usr/local/bin non è scrivibile, installo in $BIN."
fi

# Scrittura atomica: prima in un file temporaneo nella stessa cartella,
# poi spostamento (così un'esecuzione interrotta non lascia un comando a metà).
# shell_quote VALORE: quoting POSIX sicuro per percorsi con spazi, $, virgolette.
shell_quote() {
    printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\''/g")"
}

write_wrapper() {
    _name="$1"
    _tmp="$BIN/.${_name}.tmp.$$"
    cat > "$_tmp" || { rm -f "$_tmp"; die "Non riesco a scrivere $BIN/$_name. Controlla permessi/spazio di $BIN."; }
    chmod +x "$_tmp" || { rm -f "$_tmp"; die "Non riesco a rendere eseguibile $BIN/$_name. Controlla i permessi di $BIN."; }
    mv "$_tmp" "$BIN/$_name" || { rm -f "$_tmp"; die "Non riesco a installare $BIN/$_name. Controlla i permessi di $BIN."; }
}

_here_q="$(shell_quote "$HERE")"
_pybin_q="$(shell_quote "$PYBIN")"
write_wrapper osintr <<EOF
#!/bin/sh
# Comando generato da install.sh.
# Non modificare a mano: riesegui 'sh install.sh' per rigenerarlo.
PYTHONPATH=$_here_q\${PYTHONPATH:+:\$PYTHONPATH} exec $_pybin_q -m osintr "\$@"
EOF

write_wrapper osintr_ext <<EOF
#!/bin/sh
# Comando generato da install.sh.
# Non modificare a mano: riesegui 'sh install.sh' per rigenerarlo.
PYTHONPATH=$_here_q\${PYTHONPATH:+:\$PYTHONPATH} exec $_pybin_q -c "import sys; from osintr.cli import main_ext; sys.exit(main_ext())" "\$@"
EOF

ok "Comandi installati: $BIN/osintr e $BIN/osintr_ext"

# ---------------------------------------------------------------------------
# 6. Avviso se la cartella non è nel PATH
# ---------------------------------------------------------------------------

case ":${PATH:-}:" in
    *":$BIN:"*) ;;
    *)
        warn "La cartella $BIN non è nel PATH: il comando 'osintr' non verrà trovato finché non la aggiungi."
        warn "Aggiungi questa riga al file di avvio della tua shell (~/.profile su iSH, ~/.bashrc su bash, ~/.zshrc su zsh), poi riapri il terminale:"
        warn "  export PATH=\"$BIN:\$PATH\""
        ;;
esac

# ---------------------------------------------------------------------------
# 7. Verifica finale
# ---------------------------------------------------------------------------

info "Verifica finale: osintr --version e osintr --check-keys..."

if ! _version_out="$("$BIN/osintr" --version 2>&1)"; then
    err "Verifica fallita: 'osintr --version' non funziona."
    err "Cosa controllare:"
    err "  - che il comando installato punti al progetto giusto:  head -5 $BIN/osintr"
    err "  - che il Python usato funzioni:  $PYBIN -m osintr --version"
    err "  - che la cartella del progetto ($HERE) non sia stata spostata o cancellata dopo l'installazione: in tal caso riesegui sh install.sh dalla nuova posizione."
    exit 1
fi
ok "osintr --version: $_version_out"

# --check-keys non stampa mai i valori delle chiavi: mostra solo quali
# chiavi sono impostate e l'esito del test per ciascuna.
if ! "$BIN/osintr" --check-keys; then
    err "Verifica fallita: 'osintr --check-keys' ha restituito un errore."
    err "Cosa controllare:"
    err "  - che il Python usato funzioni:  $PYBIN -m osintr --check-keys"
    err "  - che la configurazione in ~/.osintr/config.json non sia danneggiata: puoi rigenerarla con  osintr --setup"
    err "  - se mancano delle chiavi è normale: le imposti con  osintr --setup  (senza chiavi lo strumento funziona comunque, con meno fonti)."
    exit 1
fi
ok "Verifica delle chiavi completata (le chiavi mancanti sono normali: si impostano con 'osintr --setup')."

echo ""
ok "Installazione completata."
echo "  Prova:   osintr esempio.com --pivot --ai-advanced"
echo "  Wallet:  osintr_ext addr <indirizzo> --ofac"
echo "  Chiavi:  osintr --setup"
echo "  Aiuto:   osintr --help"
echo "  Controllo ambiente: osintr --doctor"
