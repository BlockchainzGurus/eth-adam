// Modello DTMC del ciclo di vita e del Runtime Enforcement Monitor di eth-adam.
// Allineato 1:1 ai 11 stati di schema.JobState (src/services/pkg/schema/types.go)
// e allo State Machine Diagram di docs/development/architecture.md (§4.4).
//
// Esecuzione CLI (PRISM 4.12):
//   prism docs/formal/eth_adam_monitor.pm docs/formal/properties.pctl
// Apertura GUI (xprism):
//   xprism docs/formal/eth_adam_monitor.pm

dtmc

// Codifica intera degli 11 stati di JobState
const int SUBMITTED             = 0;
const int AWAITING_CONFIRMATION = 1;
const int FETCHING              = 2;
const int ANALYZING             = 3;
const int AGGREGATING           = 4;
const int PROVING               = 5;
const int MONITOR_CHECK         = 6;
const int CERTIFIED             = 7;
const int REJECTED              = 8;
const int EXPIRED               = 9;
const int REVOKED               = 10;

// Parametri probabilistici (modificabili negli esperimenti di xprism)
const double p_url_valid      = 0.95; // URL GitHub canonico e non SSRF
const double p_confirm        = 0.90; // Conferma utente entro CONFIRMATION_TTL (15m)
const double p_fetch_ok       = 0.95; // Download tarball + VerifyGitTree ok
const double p_analyze_ok     = 0.92; // Tutti gli analizzatori completano entro timeout
const double p_sbom_pass      = 0.88; // Lockfile pinning + Trivy offline senza HIGH/CRITICAL
const double p_sast_pass      = 0.85; // Semgrep + Bandit senza vulnerabilita' bloccanti
const double p_dast_pass      = 0.90; // OWASP ZAP in sandbox senza finding bloccanti
const double p_llm_pass       = 0.92; // Audit semantico LLM + Shieldstral ok
const double p_sigs_ok        = 0.99; // 3 firme Ed25519 autentiche e integre
const double p_digest_ok      = 0.99; // Coerenza SHA-256 di certRawJson, sbomHash e sourceDigest
const double p_zk_ok          = 0.98; // Generazione e verifica locale prova ZK/Noir riuscita
const double p_within_timeout = 0.97; // Completamento entro MONITOR_ANALYSIS_TIMEOUT (5m da confirmedAt)
const double p_oracle_fault   = 0.01; // Prob. di bug/compromissione Oracle che tenta il bypass verso Monitor
const double p_revoke         = 0.15; // Prob. di revoca manuale AAL2 prima della scadenza a 90 giorni

// Invarianti logici di sicurezza (usati sia nelle guardie che nelle formule PCTL)
formula all_pass =
	sbom_pass & sast_pass & dast_pass & llm_pass & !injection_detected;

formula oracle_checks_ok =
	all_pass & sigs_valid & digest_match;

formula safety_ok =
	all_pass & sigs_valid & digest_match & zk_valid;

module eth_adam_monitor
	state : [0..10] init SUBMITTED;

	// Sotto-fasi finite di ANALYZING (0=SBOM, 1=SAST, 2=DAST, 3=LLM+Shieldstral, 4=esito worker)
	stage : [0..4] init 0;
	// Sotto-fasi finite di AGGREGATING (0=firme Ed25519, 1=digest SHA-256, 2=decisione Oracle)
	agg_step : [0..2] init 0;

	// Flag di invariante osservati lungo l'esecuzione
	sbom_pass          : bool init false;
	sast_pass          : bool init false;
	dast_pass          : bool init false;
	llm_pass           : bool init false;
	injection_detected : bool init false;
	sigs_valid         : bool init false;
	digest_match       : bool init false;
	zk_valid           : bool init false;
	within_timeout     : bool init true;

	// 1) SUBMITTED -> AWAITING_CONFIRMATION | REJECTED (validazione URL / anti-SSRF)
	[] state=SUBMITTED ->
		p_url_valid     : (state'=AWAITING_CONFIRMATION) +
		(1-p_url_valid) : (state'=REJECTED);

	// 2) AWAITING_CONFIRMATION -> FETCHING | REJECTED (conferma utente entro CONFIRMATION_TTL)
	[] state=AWAITING_CONFIRMATION ->
		p_confirm     : (state'=FETCHING) +
		(1-p_confirm) : (state'=REJECTED);

	// 3) FETCHING -> ANALYZING | REJECTED (tarball HTTPS + VerifyGitTree + sourceDigest)
	[] state=FETCHING ->
		p_fetch_ok     : (state'=ANALYZING) & (stage'=0) +
		(1-p_fetch_ok) : (state'=REJECTED);

	// 4) ANALYZING: esecuzione dei 4 motori indipendenti
	[] state=ANALYZING & stage=0 ->
		p_sbom_pass     : (sbom_pass'=true)  & (stage'=1) +
		(1-p_sbom_pass) : (sbom_pass'=false) & (stage'=1);

	[] state=ANALYZING & stage=1 ->
		p_sast_pass     : (sast_pass'=true)  & (stage'=2) +
		(1-p_sast_pass) : (sast_pass'=false) & (stage'=2);

	[] state=ANALYZING & stage=2 ->
		p_dast_pass     : (dast_pass'=true)  & (stage'=3) +
		(1-p_dast_pass) : (dast_pass'=false) & (stage'=3);

	[] state=ANALYZING & stage=3 ->
		p_llm_pass           : (llm_pass'=true)  & (injection_detected'=false) & (stage'=4) +
		0.3*(1-p_llm_pass)   : (llm_pass'=false) & (injection_detected'=true)  & (stage'=4) +
		0.7*(1-p_llm_pass)   : (llm_pass'=false) & (injection_detected'=false) & (stage'=4);

	[] state=ANALYZING & stage=4 ->
		p_analyze_ok     : (state'=AGGREGATING) & (agg_step'=0) +
		(1-p_analyze_ok) : (state'=REJECTED)    & (within_timeout'=false);

	// 5) AGGREGATING: verifica firme Ed25519, digest e decisione Oracle
	[] state=AGGREGATING & agg_step=0 ->
		p_sigs_ok     : (sigs_valid'=true)  & (agg_step'=1) +
		(1-p_sigs_ok) : (sigs_valid'=false) & (agg_step'=1);

	[] state=AGGREGATING & agg_step=1 ->
		p_digest_ok     : (digest_match'=true)  & (agg_step'=2) +
		(1-p_digest_ok) : (digest_match'=false) & (agg_step'=2);

	// Se tutti i controlli Oracle passano -> PROVING
	[] state=AGGREGATING & agg_step=2 & oracle_checks_ok ->
		1.0 : (state'=PROVING);

	// Se un controllo fallisce: Oracle normalmente rifiuta, ma con prob. p_oracle_fault
	// (bug o compromissione) tenta comunque di raggiungere MONITOR_CHECK senza prova ZK.
	[] state=AGGREGATING & agg_step=2 & !oracle_checks_ok ->
		(1-p_oracle_fault) : (state'=REJECTED) +
		p_oracle_fault     : (state'=MONITOR_CHECK);

	// 6) PROVING: generazione prova ZK (Noir UltraHonk / zkTLS) e controllo Guarantee
	[] state=PROVING ->
		p_zk_ok*p_within_timeout     : (state'=MONITOR_CHECK) & (zk_valid'=true)  & (within_timeout'=true) +
		p_zk_ok*(1-p_within_timeout) : (state'=MONITOR_CHECK) & (zk_valid'=true)  & (within_timeout'=false) +
		(1-p_zk_ok)                  : (state'=REJECTED)      & (zk_valid'=false);

	// 7) MONITOR_CHECK: Runtime Enforcement Monitor (EnforceSafety + EnforceGuarantee)
	//    dump -> CERTIFIED; halt -> REJECTED (nessun bypass possibile verso Besu)
	[] state=MONITOR_CHECK & safety_ok & within_timeout ->
		1.0 : (state'=CERTIFIED);

	[] state=MONITOR_CHECK & !(safety_ok & within_timeout) ->
		1.0 : (state'=REJECTED);

	// 8) CERTIFIED -> EXPIRED (watchdog 90gg) | REVOKED (REVOKER_ROLE AAL2)
	[] state=CERTIFIED ->
		(1-p_revoke) : (state'=EXPIRED) +
		p_revoke     : (state'=REVOKED);

	// 9) Classi assorbenti (BSCC): nessuna transizione di ritorno (zero deadlock)
	[] state=REJECTED -> 1.0 : (state'=REJECTED);
	[] state=EXPIRED  -> 1.0 : (state'=EXPIRED);
	[] state=REVOKED  -> 1.0 : (state'=REVOKED);
endmodule

// Etichette atomiche usate in properties.pctl
label "fetching"  = (state=FETCHING);
label "certified" = (state=CERTIFIED);
label "rejected"  = (state=REJECTED);
label "expired"   = (state=EXPIRED);
label "revoked"   = (state=REVOKED);
label "absorbing" = (state=REJECTED | state=EXPIRED | state=REVOKED);
label "all_pass"  = all_pass;
label "safety_ok" = safety_ok;
