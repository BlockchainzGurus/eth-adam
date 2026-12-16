// Modello DTMC del ciclo di vita job & Runtime Enforcement Monitor per PRISM.
// Gli stati corrispondono 1:1 a JobState in src/services/pkg/schema/types.go e docs/development/architecture.md.

dtmc

const int ST_SUBMITTED             = 0;
const int ST_AWAITING_CONFIRMATION = 1;
const int ST_FETCHING              = 2;
const int ST_ANALYZING             = 3;
const int ST_AGGREGATING           = 4;
const int ST_PROVING               = 5;
const int ST_MONITOR_CHECK         = 6;
const int ST_CERTIFIED             = 7;
const int ST_REJECTED              = 8;
const int ST_EXPIRED               = 9;
const int ST_REVOKED               = 10;

// Probabilità nominali per la simulazione/verifica DTMC
const double p_url_ok        = 0.96;
const double p_user_confirm  = 0.95;
const double p_fetch_ok      = 0.97;
const double p_analyze_ok    = 0.95;
const double p_all_pass      = 0.85;
const double p_sigs_ok       = 0.99;
const double p_zk_ok         = 0.98;
const double p_expire        = 0.70;

module job_monitor
    state : [0..10] init 0;
    all_pass : bool init false;
    sigs_valid : bool init false;
    zk_valid : bool init false;
    digest_match : bool init false;
    injection_detected : bool init false;

    // 0 -> 1 | 8
    [] state=ST_SUBMITTED ->
        p_url_ok       : (state'=ST_AWAITING_CONFIRMATION) +
        (1-p_url_ok)   : (state'=ST_REJECTED);

    // 1 -> 2 | 8 (MC-CLU-CODE-01)
    [] state=ST_AWAITING_CONFIRMATION ->
        p_user_confirm     : (state'=ST_FETCHING) +
        (1-p_user_confirm) : (state'=ST_REJECTED);

    // 2 -> 3 | 8
    [] state=ST_FETCHING ->
        p_fetch_ok     : (state'=ST_ANALYZING) & (digest_match'=true) +
        (1-p_fetch_ok) : (state'=ST_REJECTED) & (digest_match'=false);

    // 3 -> 4 | 8
    [] state=ST_ANALYZING ->
        p_analyze_ok     : (state'=ST_AGGREGATING) +
        (1-p_analyze_ok) : (state'=ST_REJECTED);

    // 4 -> 5 | 8 (Policy multi-analizzatore SAST+DAST+LLM + anti-injection)
    [] state=ST_AGGREGATING ->
        (p_all_pass * p_sigs_ok)         : (state'=ST_PROVING) & (all_pass'=true) & (sigs_valid'=true) & (injection_detected'=false) +
        (1 - (p_all_pass * p_sigs_ok))   : (state'=ST_REJECTED) & (all_pass'=false);

    // 5 -> 6 | 8
    [] state=ST_PROVING ->
        p_zk_ok     : (state'=ST_MONITOR_CHECK) & (zk_valid'=true) +
        (1-p_zk_ok) : (state'=ST_REJECTED) & (zk_valid'=false);

    // 6 -> 7 | 8 (Runtime Enforcement Monitor Safety guard)
    [] state=ST_MONITOR_CHECK & all_pass & sigs_valid & zk_valid & digest_match & !injection_detected ->
        1.0 : (state'=ST_CERTIFIED);

    [] state=ST_MONITOR_CHECK & !(all_pass & sigs_valid & zk_valid & digest_match & !injection_detected) ->
        1.0 : (state'=ST_REJECTED);

    // 7 -> 9 | 10 (Ciclo di vita on-chain)
    [] state=ST_CERTIFIED ->
        p_expire     : (state'=ST_EXPIRED) +
        (1-p_expire) : (state'=ST_REVOKED);

    // Stati assorbenti terminali
    [] state=ST_REJECTED -> 1.0 : (state'=ST_REJECTED);
    [] state=ST_EXPIRED  -> 1.0 : (state'=ST_EXPIRED);
    [] state=ST_REVOKED  -> 1.0 : (state'=ST_REVOKED);
endmodule

label "certified" = (state=ST_CERTIFIED);
label "terminal_decision" = (state=ST_CERTIFIED | state=ST_REJECTED);
label "safety_violation" = (state=ST_CERTIFIED & (!all_pass | !sigs_valid | !zk_valid | !digest_match | injection_detected));
