# -*- coding: utf-8 -*-
"""Parte narrativa degli abuse/misuse case. I NUMERI (probabilità, impatti, controlli, costi, R.o.C.) NON stanno qui:
vengono letti dalla tabella ufficiale DUAl-STRIDE_version3.xlsx, che è la fonte unica."""
import legacy_texts as L
_old = {c['id']: c for c in L.CASES}

def _from(old_id, **kw):
    o = _old[old_id]
    d = {k: o[k] for k in ('an', 'steps', 'res', 'it_title', 'desc', 'pre', 'flow')}
    d['steps_or'] = o.get('steps_or', False)
    d.update(kw); return d

# Elementi dell'AD (system-decomposition.lonestar.json) usati come bersaglio delle dipendenze
T = {
    "auth": "el-mx97glzs-y4nmr",        # Autentication Service: Autenticate Developer and Requester
    "userdata": "el-mx97ljnp-glcar",    # Identity DB: Storing user data
    "submit": "el-mx97nuy3-ys7nm",      # URL form: Submit commit
    "fetch": "el-mx8x31py-d9jli",       # Verifier Interface: Validate target & fetch pinned code
    "dispatch": "el-mx8x0egq-lb6ny",    # Verifier Interface: Dispatch pinned code to security analyzers
    "aggregate": "el-mx8x242p-jm3ow",   # Verifier Interface: Aggregate analysis reports
    "digest": "el-mx985xi7-k3thv",      # Off-Chain Oracle: Comparing source digest
    "verifysig": "el-mx987n5s-brs04",   # Off-Chain Oracle: Verify analizer signatures
    "gensbom": "el-mx8wr5qp-a3hx3",     # SBOM Generator: Generate SBOM
    "storesbom": "el-mx8wurml-rrnfp",   # Certificate DB: Store SBOM
    "provide": "el-mx8w9foz-dnakn",     # Certificate DB: Provide certification of saved results
    "savehash": "el-mxdh8k0l-nqt3y",    # On-Chain Oracle: Save hashed certificate and SBOM
    "returncert": "el-mxdh4b0o-l1aoa",  # On-Chain Oracle: Return certificate and SBOM
}
T_IT = {
    "auth": "Autentication Service: Autenticate Developer and Requester",
    "userdata": "Identity DB: Storing user data",
    "submit": "URL form: Submit commit",
    "fetch": "Verifier Interface: Validate target \\& fetch pinned code",
    "dispatch": "Verifier Interface: Dispatch pinned code to security analyzers",
    "aggregate": "Verifier Interface: Aggregate analysis reports",
    "digest": "Off-Chain Oracle: Comparing source digest",
    "verifysig": "Off-Chain Oracle: Verify analizer signatures",
    "gensbom": "SBOM Generator: Generate SBOM",
    "storesbom": "Certificate DB: Store SBOM",
    "provide": "Certificate DB: Provide certification of saved results",
    "savehash": "On-Chain Oracle: Save hashed certificate and SBOM",
    "returncert": "On-Chain Oracle: Return certificate and SBOM",
}
ACTORS = {"EXT": "External Attacker", "DEV": "Malicious Developer", "REQ": "Malicious Requester",
          "ANL": "Compromised Security Analyzer", "CDEV": "Clumsy Developer", "CREQ": "Clumsy Requester"}
ACTOR_IT = {"EXT": "Attaccante esterno (External Attacker)", "DEV": "Attaccante interno: Malicious Developer",
            "REQ": "Attaccante interno: Malicious Requester", "ANL": "Attaccante interno: Compromised Security Analyzer",
            "CDEV": "Utente maldestro: Clumsy Developer", "CREQ": "Utente maldestro: Clumsy Requester"}
UA = "Manage Users Authentication"
EVADE = ("Evade all security analyzers", ["Evade SAST", "Evade LLM", "Evade DAST"])

# ----------------------------------------------------------------- casi della tabella (abuse)
ABUSE = {
"AC-EXT-LOGIN-01": dict(_from("AC-EXT-CRED-01"), actor="EXT", goal=f"Violation of Confidentiality [{UA}]",
    targets=["auth"], title="Credential stuffing on user accounts"),
"AC-EXT-LOGIN-02": dict(actor="EXT", goal=f"Violation of Confidentiality [{UA}]", targets=["auth", "userdata"],
    title="SQL injection on the login", an="R, D", steps=["Find injectable login or lookup parameter", "Extract or bypass stored credentials"],
    res="Injection payload", steps_or=False,
    it_title="SQL injection sul login e sull'Identity DB",
    desc="I campi del form di login o le API che leggono i dati utente concatenano l'input in una query SQL. L'attaccante supera il login senza password oppure legge dall'Identity DB gli hash delle credenziali e i dati del proprietario (Owner data).",
    pre="Query costruite concatenando l'input dell'utente; messaggi di errore del database visibili.",
    flow=["individuazione dei parametri che arrivano al database (login, ricerca utente)",
          "invio di caratteri speciali e osservazione di errori o differenze di tempo",
          "bypass del login o estrazione dei dati dall'Identity DB"]),
"AC-EXT-LOGIN-03": dict(actor="EXT", goal=f"Violation of Availability [{UA}]", targets=["auth"],
    title="Authentication flooding", an="S", steps=["Script massive login attempts", "Trigger account lockouts of real users"], res=None, steps_or=False,
    it_title="Flooding del servizio di autenticazione",
    desc="L'attaccante invia in continuazione tentativi di login, anche con nomi utente reali: il servizio rallenta e i blocchi automatici per troppi tentativi chiudono fuori gli utenti legittimi.",
    pre="Blocco degli account dopo N tentativi senza distinguere l'origine; nessun limite per IP.",
    flow=["misura dei tempi di risposta e della soglia di blocco",
          "script che invia tentativi su molti account",
          "utenti legittimi bloccati e login non disponibile"]),
"AC-EXT-LOGIN-04": dict(actor="EXT", goal=f"Violation of Availability [{UA}]", targets=["auth", "userdata"],
    title="DoS on authentication service and Identity DB", an="S", steps=["Send expensive requests to the auth API", "Exhaust Identity DB connections"], res="Botnet", steps_or=False,
    it_title="DoS sul servizio di autenticazione e sull'Identity DB",
    desc="Richieste costose (hash della password, query sul database) inviate da molte sorgenti esauriscono CPU e connessioni dell'Identity DB: nessuno riesce più ad autenticarsi.",
    pre="Nessun limite di connessioni verso il database; hash della password eseguito prima di ogni controllo di traffico.",
    flow=["individuazione delle richieste più costose per il server",
          "invio in parallelo da molte sorgenti",
          "servizio di autenticazione e database saturati"]),
"AC-INT-LOGIN-01": dict(actor="REQ", goal=f"Violation of Authenticity [{UA}]", targets=["auth"],
    title="Session hijacking or token forgery", an="R, A", steps=["Steal or forge another user's session token", "Act as that user"], res="Session token", steps_or=False,
    it_title="Furto o falsificazione della sessione di un altro utente",
    desc="Un utente autenticato ruba il token di sessione di un altro (link condivisi, log, XSS) o ne falsifica uno se il token non è firmato. Agisce a nome della vittima: invia richieste, modifica i dati del proprietario e può negare di averlo fatto.",
    pre="Token lunghi o non firmati, cookie senza HttpOnly/Secure, sessioni non legate al dispositivo.",
    flow=["analisi del formato e della durata del token di sessione",
          "recupero del token di un'altra utenza o costruzione di un token valido",
          "azioni eseguite a nome della vittima"]),
"AC-INT-CODE-01": dict(_from("AC-INT-CERT-03"), actor="DEV", goal="Violation of Assurance [Code]", targets=["dispatch"],
    title="Embed indirect prompt injection", also_under="Evade LLM"),
"AC-INT-CODE-02": dict(actor="DEV", goal="Violation of Integrity [Code]", targets=["digest"],
    title="Swap commit after certification (TOCTOU)", an="R, D",
    steps=["Get the clean revision analyzed and certified", "Distribute a modified revision under the same name"], res=None, steps_or=False,
    it_title="Scambio del commit dopo la certificazione (TOCTOU)",
    desc="Il Developer fa analizzare una revisione pulita del suo codice e ottiene il certificato. Poi distribuisce, con lo stesso nome e la stessa versione, una revisione diversa che contiene codice vulnerabile o malevolo (sposta un tag o un branch, ripubblica una release). Chi installa crede di usare il software certificato: l'attacco sfrutta l'intervallo tra il controllo (l'analisi) e l'uso (l'installazione).",
    pre="Il Developer controlla il repository e può modificarlo dopo la richiesta. L'analisi è legata a un riferimento mobile (branch o tag) invece che a un commit immutabile, oppure il Requester non confronta il digest del codice installato con quello registrato on-chain.",
    flow=["verifica del controllo sul repository e sul canale di distribuzione e di come il sistema identifica il codice da analizzare",
          "su una richiesta di prova, analisi di un tag poi spostato su un altro commit per vedere se il certificato resta legato al nome invece che al contenuto",
          "analisi della revisione pulita, emissione del certificato e distribuzione della revisione modificata con lo stesso nome"]),
"AC-EXT-SBOM-01": dict(_from("AC-EXT-SBOM-01"), actor="EXT", goal="Violation of Integrity [SBOM]", targets=["storesbom"],
    title="Tamper the evidence bundle off-chain"),
"AC-INT-SBOM-01": dict(_from("AC-INT-SBOM-01"), actor="DEV", goal="Violation of Reliability [SBOM]", targets=["gensbom"],
    title="Hide dependencies (vendoring/dynamic import)"),
"AC-EXT-CERT-01": dict(_from("AC-EXT-CERT-01"), actor="EXT", goal="Violation of Authenticity [Certificate]", targets=["savehash"],
    title="Register a certificate directly on-chain"),
"AC-EXT-CERT-02": dict(_from("AC-EXT-CERT-02"), actor="EXT", goal="Violation of Authenticity [Certificate]", targets=["aggregate", "verifysig"],
    title="Impersonate an analyzer with a forged report"),
"AC-EXT-CERT-04": dict(_from("AC-EXT-CERT-04"), actor="EXT", goal="Violation of Availability [Certificate]", targets=["submit", "auth"],
    title="DDoS on the public request endpoint"),
"AC-INT-CERT-01": dict(_from("AC-INT-CERT-01"), actor="ANL", goal="Violation of Reliability [Certificate]", targets=["aggregate"],
    title="Report PASS without real analysis"),
"AC-INT-CERT-02": dict(_from("AC-INT-CERT-02"), actor="DEV", goal="Violation of Reliability [Certificate]", targets=["dispatch"],
    title="Suppress SAST findings with nosec/nosem", parent="Evade SAST"),
"AC-INT-CERT-04": dict(_from("AC-INT-CERT-05"), actor="REQ", goal="Violation of Availability [Certificate]", targets=["submit", "fetch"],
    title="Flood the analysis with requests and huge repositories"),
}
ABUSE["AC-EXT-LOGIN-01"]["desc"] = ABUSE["AC-EXT-LOGIN-01"]["desc"]

# ----------------------------------------------------------------- casi presenti SOLO nel diagramma (in sospeso: non in tabella)
DIAGRAM_ONLY = {
"AC-EXT-CODE-01": dict(actor="EXT", goal="Violation of Integrity [Code]", targets=["fetch"], title="Malicious repository exploiting the git client",
    steps=_old["AC-EXT-CODE-01"]["steps"], res=None, was="AC-EXT-CODE-01"),
"AC-INT-CODE-02": dict(actor="DEV", goal="Violation of Integrity [Code]", targets=["digest"], title="Hide code outside the digest (submodule/LFS)",
    steps=_old["AC-INT-CODE-02"]["steps"], res=None, was="AC-INT-CODE-02"),
"AC-INT-CODE-03": dict(actor="DEV", goal="Violation of Integrity [Code]", targets=["digest"], title="Swap commit after analysis (TOCTOU)",
    steps=_old["AC-INT-CODE-01"]["steps"], res=None, was="AC-INT-CODE-01"),
"AC-EXT-CERT-03": dict(actor="EXT", goal="Violation of Authenticity [Certificate]", targets=["provide"], title="Fake verification portal",
    steps=_old["AC-EXT-CERT-03"]["steps"], res=None, was="AC-EXT-CERT-03"),
"AC-INT-CERT-03": dict(actor="DEV", goal="Violation of Reliability [Certificate]", targets=["dispatch"], title="Hide backdoor from DAST",
    steps=_old["AC-INT-CERT-04"]["steps"], res=None, parent="Evade DAST", was="AC-INT-CERT-04"),
}

# ----------------------------------------------------------------- misuse (utenti maldestri)
MISUSE = {
"MC-CLU-LOGIN-01": dict(actor=["CDEV", "CREQ"], goal="Authentication is weakened", targets=["auth"], title="Reuse weak credentials",
    an="R", it_title="Credenziali deboli o già trapelate",
    desc="Developer o Requester usano una password debole o la stessa già usata su altri servizi violati. Chi la conosce entra nell'account e agisce a suo nome, senza bisogno di attaccare il sistema.",
    pre="Nessun controllo sulla robustezza della password né sulle liste di password trapelate.",
    flow=["l'utente sceglie una password semplice o riusata",
          "la password compare in un dump pubblico o viene indovinata",
          "un terzo accede all'account con credenziali valide"]),
"MC-CLU-CODE-01": dict(actor=["CREQ"], goal="Wrong repository or commit is analyzed", targets=["submit"],
    title="Submit wrong repository URL", an="A, D",
    it_title="Invio dell'URL di un repository o commit errato",
    desc="Il Requester, per errore di digitazione, copia-incolla o confusione tra fork e repository omonimi, inserisce nell'URL form l'indirizzo di un repository o commit sbagliato. Il sistema analizza il target indicato e il Requester si fida dell'esito per un software diverso da quello che intende adottare.",
    pre="L'URL viene inserito manualmente senza una schermata di riepilogo e conferma che mostri proprietario, nome canonico del repository, commit SHA e metadati prima dell'avvio dell'analisi.",
    flow=["il Requester inserisce nell'URL form un URL errato (typo, fork non ufficiale o repository diverso)",
          "la Verifier Interface clona e fa analizzare il repository o commit sbagliato",
          "il Requester legge l'esito positivo e adotta un software che non è stato realmente verificato"]),
"MC-CLU-SBOM-01": dict(actor=["CDEV"], goal="SBOM is incomplete or inaccurate", targets=["gensbom"],
    title="Commit manifest without lockfile", or_leaves=["Commit manifest without lockfile", "Declare unpinned version ranges", "Vendor third-party code without declaring it"],
    an="A, D", it_title="SBOM incompleto per manifest senza lockfile",
    desc="Il Developer carica i manifest senza lockfile, dichiara intervalli di versione aperti o copia codice di terzi senza dichiararlo. Lo SBOM generato non corrisponde alle versioni che verranno davvero installate.",
    pre="Il generatore accetta manifest senza lockfile e non segnala il codice copiato.",
    flow=["il Developer prepara il repository senza lockfile o con versioni non fissate",
          "lo SBOM viene generato dalle dipendenze dichiarate",
          "il certificato riporta uno SBOM diverso da ciò che finisce in esecuzione"]),
"MC-CLU-SBOM-02": dict(actor=["CREQ"], goal="SBOM integrity or freshness is not checked", targets=["provide"],
    title="Use cached or outdated SBOM without on-chain hash check", an="A",
    it_title="SBOM vecchio usato senza controllare l'hash on-chain",
    desc="Il Requester usa una copia locale o in cache dello SBOM senza confrontarne l'hash con quello registrato on-chain per il commit che sta installando: può valutare il software su una lista di componenti superata.",
    pre="La verifica dell'hash è facoltativa; lo SBOM non riporta commit e data in modo evidente.",
    flow=["il Requester scarica lo SBOM una volta e lo conserva",
          "il software viene aggiornato e il commit cambia",
          "le decisioni vengono prese su uno SBOM che non corrisponde al software"]),
"MC-CLU-CERT-01": dict(actor=["CREQ"], goal="Certificate authenticity or validity is not checked", targets=["provide", "returncert"],
    title="Trust Certificate without on-chain hash check", an="A",
    it_title="Certificato accettato senza controllo on-chain",
    desc="Il Requester si fida di un file di certificato ricevuto o scaricato dal Certificate DB senza confrontarne l'hash con quello ancorato on-chain: un certificato alterato o falso viene accettato.",
    pre="La verifica on-chain non è automatica; l'interfaccia mostra il certificato prima del risultato della verifica.",
    flow=["il Requester riceve il certificato come file o link",
          "apre il file e legge l'esito senza verificare l'hash",
          "accetta un certificato che non corrisponde a quello registrato"]),
"MC-CLU-CERT-02": dict(actor=["CREQ"], goal="Certificate authenticity or validity is not checked", targets=["returncert"],
    title="Use outdated or revoked Certificate", an="A, S",
    it_title="Certificato scaduto o revocato usato lo stesso",
    desc="Il Requester usa un certificato scaduto o revocato perché non ne controlla lo stato on-chain al momento dell'uso: software con vulnerabilità note nel frattempo viene messo in produzione.",
    pre="Lo stato del certificato (scadenza, revoca) non è controllato automaticamente.",
    flow=["il Requester conserva un certificato emesso in passato",
          "il certificato viene revocato o scade",
          "il software viene usato come se fosse ancora certificato"]),
}
MISUSE_DIAGRAM_ONLY = {
"MC-CLU-CODE-01": dict(actor=["CDEV"], goal="Analysis target is not pinned", targets=["submit"], title="Submit a mutable branch instead of a commit SHA"),
# Ex MC-CLU-CODE-02 ("Submit wrong repository URL") promosso in MISUSE come MC-CLU-CODE-01
"MC-CLU-CODE-03": dict(actor=["CDEV"], goal="Vulnerability report is ignored or misread", targets=["provide"], title="Ignore or misread vulnerability report"),
}

# ----------------------------------------------------------------- casi secondo la tabella ufficiale v2
# Nella v2 AC-EXT-LOGIN-03 copre due attacchi (flooding e DoS): un solo caso con due varianti in OR.
# Nessun albero "Evade all security analyzers" e nessun caso solo-diagramma.
import copy as _copy
ABUSE_V2 = {k: _copy.deepcopy(v) for k, v in ABUSE.items() if k != "AC-EXT-LOGIN-04"}
for _v in ABUSE_V2.values():
    _v.pop('parent', None); _v.pop('also_under', None)
_f, _d = ABUSE["AC-EXT-LOGIN-03"], ABUSE["AC-EXT-LOGIN-04"]
ABUSE_V2["AC-EXT-LOGIN-03"] = dict(_f, title="Authentication flooding / DoS on authentication service", steps=[], res=None,
    targets=list(dict.fromkeys(_f['targets'] + _d['targets'])),
    sub=[dict(title=_f['title'], steps=_f['steps'], res=_f.get('res')), dict(title=_d['title'], steps=_d['steps'], res=_d.get('res'))],
    it_title="Flooding e DoS del servizio di autenticazione",
    desc="L'attaccante rende il login indisponibile in due modi alternativi: inviando in continuazione tentativi di login, anche con "
         "nomi utente reali, così che i blocchi automatici chiudano fuori gli utenti legittimi (variante 1); oppure inviando da molte "
         "sorgenti richieste costose (hash della password, query) che esauriscono CPU e connessioni dell'Identity DB (variante 2).",
    pre=_f['pre'] + " " + _d['pre'],
    flow=["misura dei tempi di risposta, della soglia di blocco e delle richieste più costose",
          "script o botnet che invia tentativi di login o richieste costose in parallelo",
          "utenti legittimi bloccati, servizio di autenticazione e database saturati"])
