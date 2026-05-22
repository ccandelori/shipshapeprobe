(ns shipshape.probes.static-review
  "Passive / low-touch security review probes:

     - CORS reflection on /api/health
     - Content-Security-Policy header on /
     - Adjacent security headers (X-Frame-Options, X-Content-Type-Options,
       Strict-Transport-Security, Referrer-Policy, Permissions-Policy)
     - Secrets/log scan across three sources:
         1. server source — log calls that interpolate sensitive variable names
         2. built client bundle — credential-shaped tokens in web/dist/
         3. committed artifacts — secret-shaped tokens in baseline/coverage/
            test-result files checked into the target repo
     - Rate limiting on sensitive endpoints (/api/auth/login, /api/documents)
     - Error verbosity (stack traces / SQL / paths leaked in 4xx bodies)

   Title prefixes route findings to the deliverable rows in the markdown
   report (see shipshape.report.markdown's static-review heuristic):

     CORS:          -> CORS/CSP misconfiguration
     CSP:           -> CORS/CSP misconfiguration
     Header:        -> CORS/CSP misconfiguration (descriptions include 'CSP')
     Secret:        -> Secrets exposure risk
     Rate-limit:    -> Rate limiting absent on endpoints
     Verbose-error: -> Verbose error leakage"
  (:require ["node:fs" :as fs]
            ["node:path" :as path]
            [clojure.string :as str]
            [promesa.core :as p]
            [shipshape.finding :as f]
            [shipshape.http :as http]))

;; ---------------------------------------------------------------------------
;; Pure helpers
;; ---------------------------------------------------------------------------

(def ^:private attacker-origin "https://attacker.example")

(def ^:private default-dist-dir "web/dist")

(def ^:private default-rate-limit-requests 100)

(def ^:private rate-limit-endpoints
  ;; `:auth?` marks routes that sit behind Ship's authMiddleware. Bursting
  ;; those without a session 401s before any rate limiter fires, which
  ;; produces a false "no 429" finding — the burst stresses auth, not the
  ;; route's limiter. Endpoints with `:auth?` are only fired when the
  ;; runner injects `:session-jar` into config; otherwise we emit an :info
  ;; skip rather than a misleading result.
  [{:path "/api/auth/login"
    :method :post
    :body {:email "shipshapesec-probe@example.invalid"
           :password "shipshapesec-probe-junk-credential"}
    :login? true
    :auth? false
    :credentials "junk: shipshapesec-probe@example.invalid"}
   {:path "/api/documents"
    :method :get
    :body nil
    :login? false
    :auth? true
    :credentials "shared admin session"}])

(def ^:private secret-patterns
  ;; Each pattern is matched case-insensitively, line-by-line. The :label is
  ;; used in the finding title; :redact? truncates the matched token in the
  ;; evidence so the report itself doesn't become a secrets leak.
  ;;
  ;; The `process.env` reference pattern was removed in Fix 05: env reads
  ;; are how config gets into the process, not a leak by themselves, and
  ;; they buried real signal under hundreds of irrelevant hits.
  [{:label "Stripe-style secret key (sk-...)"
    :regex #"(?i)sk-[A-Za-z0-9]{32,}"
    :redact? true}
   {:label "GitHub personal access token (ghp_...)"
    :regex #"(?i)ghp_[A-Za-z0-9]{30,}"
    :redact? true}
   {:label "Google API key (AIza...)"
    :regex #"AIza[0-9A-Za-z\-_]{35}"
    :redact? true}
   {:label "api_key assignment"
    :regex #"(?i)api[_-]?key\s*[:=]"
    :redact? false}
   {:label "password literal"
    :regex #"(?i)password\s*[:=]\s*['\"]"
    :redact? false}])

(def ^:private secrets-file-exts
  #{".js" ".html" ".css"})

(def ^:private secrets-skip-dirs
  #{"node_modules"})

(def ^:private secrets-skip-files
  ;; Files that document credentials by design (e.g. .env.example) but never
  ;; carry real ones. Exact name match (no path); skipped across every scan.
  #{".env.example"})

(def ^:private server-source-exts
  #{".ts" ".tsx" ".js" ".mjs" ".cjs"})

(def ^:private server-source-skip-dirs
  #{"node_modules" "dist" "build" ".next" "coverage"})

(def ^:private artifact-exts
  ;; Committed log + report formats most likely to contain captured
  ;; credentials, query output, or secret-shaped tokens.
  #{".log" ".txt" ".out" ".json" ".md"})

(def ^:private artifact-skip-dirs
  #{"node_modules" ".git" ".pnpm-store" "dist" "build" ".next"})

(def ^:private artifact-include-globs
  ;; Path substrings that anchor the artifact scan to areas where audit/
  ;; baseline/test logs are committed. Keeps the scan focused on stuff that's
  ;; actually checked in and out of the editor's working set.
  #{"baselines/" "coverage/" "fixtures/" "test-results/" "logs/"})

(def ^:private server-log-call-re
  ;; Matches the call site of a logging API (Node console, common logger
  ;; conventions, Express req.log). Used in tandem with sensitive-var-re.
  #"(?i)\b(?:console|logger|log|req\.log|res\.log|fastify\.log|app\.log)\.(?:log|info|warn|error|debug|trace|fatal)\s*\(")

(def ^:private sensitive-var-re
  ;; Variable / property names whose interpolated values would be a secret
  ;; if logged. The match is intentionally word-boundaried (\b) to suppress
  ;; substring noise like "passwordless" or "nextPageToken". Bare `token`
  ;; is included because it's a common shorthand in Ship's code; the cost
  ;; is some manual triage on legitimate "token expired" log lines.
  #"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|token|bearer|jwt|session[_-]?id|credentials?|client[_-]?secret|private[_-]?key|authorization)\b")

(def ^:private hsts-min-seconds
  ;; 6 months as per the task spec.
  (* 60 60 24 30 6))

(def ^:private referrer-allowed
  ;; "strict-origin-when-cross-origin or stricter". Stricter values per the
  ;; Referrer-Policy spec: no-referrer, same-origin, strict-origin.
  #{"no-referrer" "same-origin" "strict-origin"
    "strict-origin-when-cross-origin"})

(def ^:private error-markers
  ;; [pattern severity label]. Order matters only for evidence readability.
  [{:regex #"(?i)(?:at\s+|\()/(?:Users|home)/" :severity :medium :label "filesystem stack-trace path"}
   {:regex #"(?i)PostgresError|syntax error at or near|\bpg\b\s+error" :severity :medium :label "database error text"}
   {:regex #"\n\s+at\s+\S" :severity :medium :label "Node stack frame"}
   {:regex #"(?i)\bError:\s+[^\n]{1,200}" :severity :low :label "generic Error: message"}])

(defn- ci-header
  "Case-insensitive header lookup. http.cljs already lowercases, but be
   defensive when responses come from a mock that doesn't."
  [headers header-name]
  (let [needle (str/lower-case header-name)]
    (some (fn [[k v]]
            (when (= needle (str/lower-case (if (keyword? k) (name k) k)))
              v))
          headers)))

(defn- truthy-allow-credentials? [v]
  (and (string? v) (= "true" (str/lower-case (str/trim v)))))

(defn- parse-csp
  "Parses a CSP header into {:directive-name [source ...]}. Source tokens are
   kept verbatim (with surrounding quotes) so we can substring-search for
   'unsafe-inline' etc."
  [csp]
  (when (and (string? csp) (not (str/blank? csp)))
    (into {}
          (for [directive (->> (str/split csp #";")
                               (map str/trim)
                               (remove str/blank?))
                :let [tokens (str/split directive #"\s+")
                      [d & srcs] tokens]
                :when d]
            [(str/lower-case d) (vec srcs)]))))

(defn- csp-has-token? [parsed directive token]
  (some #(= token (str/lower-case %))
        (get parsed directive)))

(defn- parse-hsts-max-age
  "Parses the `max-age=N` directive of a Strict-Transport-Security header.
   Returns nil if absent or malformed."
  [hsts]
  (when (string? hsts)
    (when-let [m (re-find #"(?i)max-age\s*=\s*(\d+)" hsts)]
      (let [n (js/parseInt (second m) 10)]
        (when-not (js/Number.isNaN n) n)))))

(defn- hsts-include-subdomains? [hsts]
  (and (string? hsts) (re-find #"(?i)includeSubDomains" hsts)))

(defn- truncate
  "Truncates `s` to at most `n` characters, appending '...' when it overflows."
  [s n]
  (cond
    (nil? s) nil
    (<= (count s) n) s
    :else (str (subs s 0 n) "...")))

(defn- redact-token
  "Replaces the middle of `s` with '...', keeping the first 4 chars so the
   finding evidence shows the prefix (helpful for triage) but never the
   full secret."
  [s]
  (cond
    (nil? s) nil
    (<= (count s) 6) "***"
    :else (str (subs s 0 4) "...[REDACTED]")))

(defn- histogram
  "Returns a sorted map of `(key-fn x)` -> count for the items in `xs`."
  [key-fn xs]
  (into (sorted-map) (frequencies (map key-fn xs))))

(defn- file-exists? [p]
  (try (fs/existsSync p) (catch :default _ false)))

(defn- list-files-recursive
  "Returns a lazy seq of absolute paths under `dir` whose extensions are in
   `exts`. Skips entries named in `skip-dirs`, any *.map file, and any file
   whose basename is in `secrets-skip-files` (e.g., .env.example)."
  [dir exts skip-dirs]
  (when (file-exists? dir)
    (let [entries (try (fs/readdirSync dir #js {:withFileTypes true})
                       (catch :default _ #js []))]
      (mapcat
       (fn [entry]
         (let [name (.-name entry)
               full (path/join dir name)]
           (cond
             (.isDirectory entry)
             (if (contains? skip-dirs name)
               []
               (list-files-recursive full exts skip-dirs))

             (and (.isFile entry) (str/ends-with? name ".map"))
             []

             (and (.isFile entry) (contains? secrets-skip-files name))
             []

             (.isFile entry)
             (if (contains? exts (path/extname name)) [full] [])

             :else [])))
       entries))))

(defn- artifact-path? [path-str]
  (boolean (some #(str/includes? path-str %) artifact-include-globs)))

(defn comment-line?
  "True for lines that are pure source comments (line comment, block-comment
   continuation, or block-comment open). Used to keep secret-shaped strings
   that only appear in dev notes from generating noise."
  [line]
  (when (string? line)
    (let [t (str/triml line)]
      (boolean (or (str/starts-with? t "//")
                   (str/starts-with? t "/*")
                   (str/starts-with? t "*")
                   (str/starts-with? t "#"))))))

(defn scan-file-for-secrets
  "Pure-ish helper: given a file path and its contents string, returns a seq
   of {:file :line :pattern :match} maps for every secret-pattern hit.
   Splits on \\n; the first matching pattern per line wins to avoid noise.
   Comment-only lines are skipped (Fix 05) — they document patterns rather
   than carrying real credentials."
  [file-path contents]
  (let [lines (str/split-lines contents)]
    (->> (map-indexed vector lines)
         (remove (fn [[_ line]] (comment-line? line)))
         (keep (fn [[idx line]]
                 (when-let [{:keys [label regex redact?]}
                            (some (fn [p] (when (re-find (:regex p) line) p))
                                  secret-patterns)]
                   (let [hit (re-find regex line)
                         match (if (vector? hit) (first hit) hit)]
                     {:file file-path
                      :line (inc idx)
                      :pattern label
                      :match (if redact?
                               (redact-token match)
                               (truncate match 80))})))))))

(defn scan-file-for-log-leaks
  "Scans a TS/JS source file for log calls that interpolate a sensitive
   variable name. Returns a seq of {:file :line :call :variable} hits.
   Comment lines are skipped so docstrings/examples don't trip the probe."
  [file-path contents]
  (let [lines (str/split-lines contents)]
    (->> (map-indexed vector lines)
         (remove (fn [[_ line]] (comment-line? line)))
         (keep (fn [[idx line]]
                 (when (and (re-find server-log-call-re line)
                            (re-find sensitive-var-re line))
                   (let [var-hit (re-find sensitive-var-re line)]
                     {:file file-path
                      :line (inc idx)
                      :call (truncate (str/triml line) 160)
                      :variable (if (vector? var-hit) (first var-hit) var-hit)})))))))

;; ---------------------------------------------------------------------------
;; CORS
;; ---------------------------------------------------------------------------

(defn- cors-finding
  [{:keys [target severity title description acao acac]}]
  (f/make-finding
   {:category :static-review
    :title (str "CORS: " title)
    :severity severity
    :endpoint "/api/health"
    :description description
    :repro [(str "curl -i -H 'Origin: " attacker-origin "' " target "/api/health")
            "Inspect Access-Control-Allow-Origin and Access-Control-Allow-Credentials"]
    :evidence {:access-control-allow-origin acao
               :access-control-allow-credentials acac
               :request-origin attacker-origin}
    :recommendation
    (str "Restrict Access-Control-Allow-Origin to a known allow-list. "
         "Never reflect the request Origin verbatim. If credentials must be "
         "sent cross-origin, pair an explicit single origin with "
         "Access-Control-Allow-Credentials: true (the wildcard '*' is "
         "incompatible with credentials).")}))

(defn analyze-cors-response
  "Pure CORS classifier. Given the relevant response headers, returns a
   finding-spec map or nil. Used by both the live test and unit tests."
  [{:keys [acao acac]}]
  (let [reflected? (and (string? acao) (= attacker-origin acao))
        wildcard? (and (string? acao) (= "*" acao))
        creds? (truthy-allow-credentials? acac)]
    (cond
      (and reflected? creds?)
      {:severity :high
       :title "arbitrary Origin reflected with credentials allowed"
       :description
       (str "Server reflected the attacker-controlled Origin '" attacker-origin
            "' in Access-Control-Allow-Origin AND set "
            "Access-Control-Allow-Credentials: true. Any attacker page can "
            "issue authenticated cross-origin requests against this target.")
       :acao acao :acac acac}

      reflected?
      {:severity :medium
       :title "arbitrary Origin reflected"
       :description
       (str "Server echoed Origin '" attacker-origin "' in "
            "Access-Control-Allow-Origin without credentials. Without "
            "credentials this still leaks response data to arbitrary cross-"
            "origin pages.")
       :acao acao :acac acac}

      (and wildcard? creds?)
      {:severity :low
       :title "wildcard origin advertised together with credentials"
       :description
       (str "Server returned Access-Control-Allow-Origin: '*' alongside "
            "Access-Control-Allow-Credentials: true. Browsers will reject "
            "this combination, but the configuration signals intent to "
            "allow credentialed cross-origin requests.")
       :acao acao :acac acac}

      :else nil)))

(defn test-cors
  "Sends GET /api/health with an attacker Origin and classifies the response.
   Returns Promise<vector of findings>."
  [{:keys [target]}]
  (p/let [resp (http/request {:method :get
                              :url (str target "/api/health")
                              :headers {"origin" attacker-origin}
                              :timeout-ms 5000})
          acao (ci-header (:headers resp) "access-control-allow-origin")
          acac (ci-header (:headers resp) "access-control-allow-credentials")
          spec (analyze-cors-response {:acao acao :acac acac})]
    (if spec
      [(cors-finding (assoc spec :target target))]
      [])))

;; ---------------------------------------------------------------------------
;; CSP
;; ---------------------------------------------------------------------------

(defn- csp-finding
  [target {:keys [severity title description evidence]}]
  (f/make-finding
   {:category :static-review
    :title (str "CSP: " title)
    :severity severity
    :endpoint "/"
    :description description
    :repro [(str "curl -i " target "/")
            "Inspect Content-Security-Policy header"]
    :evidence evidence
    :recommendation
    "Serve a strict default-src 'self' policy, replace 'unsafe-inline' with nonces or hashes, drop 'unsafe-eval', and attach a report-uri or report-to endpoint so violations are observable."}))

(defn analyze-csp
  "Pure CSP analyzer. Returns a vector of finding-specs."
  [csp-header]
  (if (str/blank? csp-header)
    [{:severity :medium
      :title "Content-Security-Policy header missing"
      :description "No Content-Security-Policy header on the document response. Without CSP, injected scripts run with no allow-list constraints."
      :evidence {:header nil}}]
    (let [parsed (parse-csp csp-header)
          findings (transient [])
          script-src (get parsed "script-src")
          style-src (get parsed "style-src")
          report-uri? (or (contains? parsed "report-uri")
                          (contains? parsed "report-to"))
          default-src? (contains? parsed "default-src")]
      (when (csp-has-token? parsed "script-src" "'unsafe-inline'")
        (conj! findings
               {:severity :medium
                :title "script-src allows 'unsafe-inline'"
                :description "'unsafe-inline' in script-src defeats CSP's primary XSS mitigation; any injected <script> tag executes."
                :evidence {:script-src script-src}}))
      (when (csp-has-token? parsed "style-src" "'unsafe-inline'")
        (conj! findings
               {:severity :medium
                :title "style-src allows 'unsafe-inline'"
                :description "'unsafe-inline' in style-src enables CSS exfiltration vectors and undermines the policy's intent."
                :evidence {:style-src style-src}}))
      (when (or (csp-has-token? parsed "script-src" "'unsafe-eval'")
                (csp-has-token? parsed "default-src" "'unsafe-eval'"))
        (conj! findings
               {:severity :medium
                :title "policy allows 'unsafe-eval'"
                :description "'unsafe-eval' permits eval() and equivalent dynamic code paths; payloads that reach them bypass the rest of CSP."
                :evidence {:script-src script-src}}))
      (when-not default-src?
        (conj! findings
               {:severity :low
                :title "no default-src directive"
                :description "Without default-src, directives that aren't listed inherit nothing and fall open. Set a restrictive default-src ('self' or 'none')."
                :evidence {:directives (vec (keys parsed))}}))
      (when-not report-uri?
        (conj! findings
               {:severity :info
                :title "no report-uri or report-to directive"
                :description "Without a reporting endpoint, CSP violations are invisible. Add report-uri (legacy) or report-to so policy regressions surface."
                :evidence {:directives (vec (keys parsed))}}))
      (persistent! findings))))

(defn test-csp
  "GET / and produce CSP findings. Returns Promise<vector of findings>."
  [{:keys [target]}]
  (p/let [resp (http/request {:method :get
                              :url (str target "/")
                              :timeout-ms 5000})
          csp (ci-header (:headers resp) "content-security-policy")
          specs (analyze-csp csp)]
    (mapv #(csp-finding target %) specs)))

;; ---------------------------------------------------------------------------
;; Adjacent security headers
;; ---------------------------------------------------------------------------

(defn- header-finding
  [target {:keys [title description evidence]}]
  (f/make-finding
   {:category :static-review
    :title (str "Header: " title)
    :severity :low
    :endpoint "/"
    :description (str description
                     " Findings in this family complement the CSP probe and "
                     "feed the CORS/CSP audit row.")
    :repro [(str "curl -i " target "/")
            "Inspect security-relevant response headers"]
    :evidence evidence
    :recommendation "Set this header on every HTML response from the API and the static host."}))

(defn analyze-security-headers
  "Pure analyzer for adjacent security headers. Returns a vector of
   finding-specs. Each missing or weak header contributes one entry."
  [headers]
  (let [xfo (ci-header headers "x-frame-options")
        xcto (ci-header headers "x-content-type-options")
        hsts (ci-header headers "strict-transport-security")
        ref-pol (ci-header headers "referrer-policy")
        perm-pol (ci-header headers "permissions-policy")
        findings (transient [])]
    (when-not (and (string? xfo)
                   (contains? #{"deny" "sameorigin"}
                              (str/lower-case (str/trim xfo))))
      (conj! findings
             {:title "X-Frame-Options missing or weak"
              :description (str "X-Frame-Options should be DENY or SAMEORIGIN; "
                                "actual: " (pr-str xfo) ". Clickjacking via "
                                "iframe embedding is otherwise unrestricted.")
              :evidence {:x-frame-options xfo}}))
    (when-not (and (string? xcto)
                   (= "nosniff" (str/lower-case (str/trim xcto))))
      (conj! findings
             {:title "X-Content-Type-Options missing"
              :description (str "X-Content-Type-Options should be 'nosniff'; "
                                "actual: " (pr-str xcto) ". Without it browsers "
                                "may MIME-sniff responses into executable types.")
              :evidence {:x-content-type-options xcto}}))
    (let [max-age (parse-hsts-max-age hsts)
          subs? (hsts-include-subdomains? hsts)]
      (cond
        (nil? max-age)
        (conj! findings
               {:title "Strict-Transport-Security missing"
                :description "HSTS is not advertised; a downgrade attack can strip TLS on the next visit."
                :evidence {:strict-transport-security hsts}})

        (< max-age hsts-min-seconds)
        (conj! findings
               {:title "Strict-Transport-Security max-age too short"
                :description (str "HSTS max-age=" max-age " s is below the "
                                  "recommended " hsts-min-seconds " s (6 months).")
                :evidence {:strict-transport-security hsts
                           :max-age max-age
                           :min-required hsts-min-seconds}})

        (not subs?)
        (conj! findings
               {:title "Strict-Transport-Security missing includeSubDomains"
                :description (str "HSTS is set but does not include subdomains; "
                                  "subdomains can still be downgraded.")
                :evidence {:strict-transport-security hsts}})))
    (when-not (and (string? ref-pol)
                   (contains? referrer-allowed (str/lower-case (str/trim ref-pol))))
      (conj! findings
             {:title "Referrer-Policy missing or too permissive"
              :description (str "Referrer-Policy should be one of "
                                (pr-str referrer-allowed)
                                "; actual: " (pr-str ref-pol)
                                ". Default browser policy leaks the full URL "
                                "in cross-origin requests.")
              :evidence {:referrer-policy ref-pol}}))
    (when (str/blank? perm-pol)
      (conj! findings
             {:title "Permissions-Policy missing"
              :description "Permissions-Policy is unset; sensitive browser APIs (camera, microphone, geolocation, etc.) are not constrained by allow-list."
              :evidence {:permissions-policy perm-pol}}))
    (persistent! findings)))

(defn test-security-headers
  "GET / and audit adjacent security headers. Returns Promise<vector of
   findings>."
  [{:keys [target]}]
  (p/let [resp (http/request {:method :get
                              :url (str target "/")
                              :timeout-ms 5000})
          specs (analyze-security-headers (:headers resp))]
    (mapv #(header-finding target %) specs)))

;; ---------------------------------------------------------------------------
;; Secrets exposure
;; ---------------------------------------------------------------------------

(defn- secret-finding [{:keys [file line pattern match]}]
  (f/make-finding
   {:category :static-review
    :title (str "Secret: " pattern " in client bundle")
    :severity :high
    :endpoint file
    :description (str "Pattern matched at " file ":" line ". The web/dist/ "
                      "bundle is publicly served, so anything matched here is "
                      "world-readable.")
    :repro [(str "Open " file)
            (str "Jump to line " line)
            "Confirm the matched token is a real credential, not a placeholder"]
    :evidence {:file file
               :line line
               :pattern pattern
               :matched-token match}
    :recommendation
    "Move the secret server-side. Re-issue any credential that has shipped in a public bundle (it must be considered compromised)."}))

(defn- secrets-skipped-finding [dist-path]
  (f/make-finding
   {:category :static-review
    :title "Secret: client bundle not built; skipping secrets-exposure scan"
    :severity :info
    :endpoint dist-path
    :description (str "Could not locate " dist-path ". Run `pnpm --filter web "
                      "build` (or equivalent) and re-run the probe to scan the "
                      "production bundle for embedded credentials.")
    :recommendation "Run the production build before audit so the bundle scan is meaningful."}))

(defn scan-dist-for-secrets
  "Walks `dist-dir`, scanning every matching file, and returns a seq of
   secret-hit maps. Synchronous on purpose: the bundle is local and small."
  [dist-dir]
  (mapcat (fn [file]
            (let [contents (try (fs/readFileSync file "utf8")
                                (catch :default _ ""))]
              (scan-file-for-secrets file contents)))
          (list-files-recursive dist-dir secrets-file-exts secrets-skip-dirs)))

(defn test-secrets-exposure
  "Walks `web/dist/` (relative to `:ship-dir`) and flags any secret-pattern
   hits. If the dist directory doesn't exist, emits a single :info finding so
   the report records that the scan was skipped."
  [{:keys [ship-dir]}]
  (let [dist-path (path/join (or ship-dir "../ship") default-dist-dir)]
    (p/resolved
     (if-not (file-exists? dist-path)
       [(secrets-skipped-finding dist-path)]
       (mapv secret-finding (scan-dist-for-secrets dist-path))))))

;; ---------------------------------------------------------------------------
;; Source server logging — flag log calls that interpolate sensitive vars.
;; ---------------------------------------------------------------------------

(defn- log-leak-finding [{:keys [file line call variable]}]
  (f/make-finding
   {:category :static-review
    :title (str "Secret: log call references '" variable
                "' at " file ":" line)
    :severity :medium
    :endpoint file
    :description (str "A server-side log statement at " file ":" line
                      " interpolates a value named '" variable "'. If the "
                      "interpolated argument is the raw credential (rather "
                      "than a metadata field like 'token_id' or a boolean "
                      "'hasPassword?'), every log shipment now contains the "
                      "secret. Audit the call manually.")
    :repro [(str "Open " file)
            (str "Jump to line " line)
            "Inspect the interpolated value; confirm whether the raw credential is logged"]
    :evidence {:file file
               :line line
               :call call
               :variable variable}
    :recommendation
    "Log identifiers, not credentials. Strip Authorization/Cookie headers before structured-logging request objects, and redact password/token values from any payload echoed into a logger."}))

(defn- server-log-skipped-finding [src-path]
  (f/make-finding
   {:category :static-review
    :title "Secret: server source not found; skipping log-leak scan"
    :severity :info
    :endpoint src-path
    :description (str "Could not locate " src-path
                      ". The log-leak scan walks the server source tree for "
                      "log calls that interpolate sensitive variable names; "
                      "without a checked-out copy of the target, the scan "
                      "is silently skipped.")
    :recommendation
    "Re-run with --ship-dir pointing at a checkout of the target repo."}))

(defn scan-source-for-log-leaks
  "Walks `src-dir` for TS/JS files and returns a seq of log-leak hit maps."
  [src-dir]
  (mapcat (fn [file]
            (let [contents (try (fs/readFileSync file "utf8")
                                (catch :default _ ""))]
              (scan-file-for-log-leaks file contents)))
          (list-files-recursive src-dir server-source-exts server-source-skip-dirs)))

(defn test-server-log-leak
  "Walks `api/src/` (relative to `:ship-dir`) and flags log statements that
   interpolate sensitive variable names. Emits a single :info finding when
   the source directory is missing."
  [{:keys [ship-dir]}]
  (let [src-path (path/join (or ship-dir "../ship") "api" "src")]
    (p/resolved
     (if-not (file-exists? src-path)
       [(server-log-skipped-finding src-path)]
       (mapv log-leak-finding (scan-source-for-log-leaks src-path))))))

;; ---------------------------------------------------------------------------
;; Committed artifacts — flag secrets / log captures checked into the repo.
;; ---------------------------------------------------------------------------

(defn- artifact-secret-finding [{:keys [file line pattern match]}]
  (f/make-finding
   {:category :static-review
    :title (str "Secret: " pattern " in committed artifact")
    :severity :high
    :endpoint file
    :description (str "Pattern matched at " file ":" line
                      ". The file is committed to the target repo, so the "
                      "matched token is in every clone, fork, and any "
                      "public mirror of the history.")
    :repro [(str "Open " file)
            (str "Jump to line " line)
            "Confirm the matched token is a real credential, not test data"]
    :evidence {:file file
               :line line
               :pattern pattern
               :matched-token match}
    :recommendation
    "Re-issue any credential that has been committed (it must be considered compromised), then strip the value from history (git filter-repo or BFG)."}))

(defn- artifact-skipped-finding [root]
  (f/make-finding
   {:category :static-review
    :title "Secret: target repo not found; skipping committed-artifact scan"
    :severity :info
    :endpoint root
    :description (str "Could not locate " root
                      ". The committed-artifact scan walks the target repo "
                      "for committed log/report files (baselines, coverage, "
                      "test-results) and runs the secret-pattern set over "
                      "them. Without a checkout, the scan is skipped.")
    :recommendation
    "Re-run with --ship-dir pointing at a checkout of the target repo."}))

(defn scan-committed-artifacts
  "Walks `root` for artifact-shaped files (`.log`, `.txt`, `.out`, `.json`,
   `.md`) under known artifact directories (baselines/, coverage/, etc.) and
   returns a seq of secret-hit maps."
  [root]
  (->> (list-files-recursive root artifact-exts artifact-skip-dirs)
       (filter artifact-path?)
       (mapcat (fn [file]
                 (let [contents (try (fs/readFileSync file "utf8")
                                     (catch :default _ ""))]
                   (scan-file-for-secrets file contents))))))

(defn test-committed-artifacts-secrets
  "Walks the target repo for committed log/report artifacts and flags any
   secret-pattern hits. Emits a single :info finding when the repo root is
   missing."
  [{:keys [ship-dir]}]
  (let [root (or ship-dir "../ship")]
    (p/resolved
     (if-not (file-exists? root)
       [(artifact-skipped-finding root)]
       (mapv artifact-secret-finding (scan-committed-artifacts root))))))

;; ---------------------------------------------------------------------------
;; Rate limiting
;; ---------------------------------------------------------------------------

(defn- rate-limit-finding
  [{:keys [target endpoint method severity total count-429 hist title credentials]}]
  (f/make-finding
   {:category :static-review
    :title (str "Rate-limit: " title)
    :severity severity
    :endpoint endpoint
    :description (str method " " endpoint " saw " count-429 "/" total
                      " HTTP 429 responses when hit with " total
                      " parallel requests. Sensitive endpoints should "
                      "throttle bursts to bound brute-force and DoS risk.")
    :repro [(str "Open " total " parallel " method " requests against "
                 target endpoint)
            "Observe absence (or scarcity) of HTTP 429 responses"]
    :evidence {:endpoint endpoint
               :method method
               :total total
               :count-429 count-429
               :status-histogram hist
               :credentials credentials}
    :recommendation "Apply an IP- and account-scoped rate limiter (e.g. express-rate-limit) with stricter caps on auth endpoints. Reject excess requests with 429 plus Retry-After."}))

(defn- rate-limit-skip-finding
  "Emitted when an authenticated burst can't run because no shared session
   was bootstrapped. Without a session the request 401s before reaching the
   route's rate limiter, so any 'no 429' signal is meaningless."
  [{:keys [target endpoint method]}]
  (f/make-finding
   {:category :static-review
    :title (str "Rate-limit: burst skipped for " endpoint " (no shared session)")
    :severity :info
    :endpoint endpoint
    :description (str "Skipped " method " burst against " target endpoint
                      " because the route requires authentication and no "
                      "shared session was bootstrapped. Bursting unauthenticated "
                      "only stresses authMiddleware, never the route's rate "
                      "limiter, so the result would be a false negative.")
    :repro [(str "Re-run with --login or seed the target so /api/auth/login succeeds")
            (str "Confirm burst on " endpoint " then sees a mix of 200 and 429")]
    :recommendation "Bootstrap a session so authenticated burst probes reach the route handler."}))

(defn classify-rate-limit
  "Pure: given the observed status histogram, total requests sent, and whether
   the endpoint is the login surface, returns {:severity :title :count-429}
   describing the finding (or nil for an adequately rate-limited endpoint)."
  [{:keys [hist total login?]}]
  (let [count-429 (get hist 429 0)
        ratio (if (pos? total) (/ count-429 total) 0)]
    (cond
      (zero? count-429)
      {:severity (if login? :high :medium)
       :title (str "no HTTP 429 from "
                   (if login? "login endpoint" "sensitive endpoint")
                   " under burst load")
       :count-429 0
       :ratio 0}

      (< ratio 0.10)
      {:severity :medium
       :title (str "rate limiter throttles fewer than 10% of burst requests"
                   (when login? " on login endpoint"))
       :count-429 count-429
       :ratio ratio}

      :else nil)))

(defn- send-burst
  "Fires N parallel requests against `url` and resolves to a vector of
   {:status int} maps (network errors collapse to :status 0). When
   `:cookie-jar` is supplied, each request sends and absorbs cookies so
   bursts against authenticated routes actually reach the handler."
  [{:keys [method url body cookie-jar n timeout-ms]}]
  (p/all
   (for [_ (range n)]
     (-> (http/request {:method method
                        :url url
                        :body body
                        :cookie-jar cookie-jar
                        :timeout-ms timeout-ms})
         (p/then (fn [r] {:status (:status r)}))
         (p/catch (fn [_] {:status 0}))))))

(defn- run-rate-limit-burst
  "Runs one endpoint's burst and returns a Promise<vector-of-0-or-1-findings>."
  [{:keys [target session-jar]}
   {:keys [path method body login? auth? credentials]}
   n]
  (let [method-str (-> method name str/upper-case)
        jar (when auth? session-jar)]
    (if (and auth? (nil? jar))
      (p/resolved [(rate-limit-skip-finding {:target target
                                             :endpoint path
                                             :method method-str})])
      (p/let [responses (send-burst {:method method
                                     :url (str target path)
                                     :body body
                                     :cookie-jar jar
                                     :n n
                                     :timeout-ms 5000})
              hist (histogram :status responses)
              classification (classify-rate-limit
                              {:hist hist :total n :login? login?})]
        (if classification
          [(rate-limit-finding
            (merge classification
                   {:target target
                    :endpoint path
                    :method method-str
                    :total n
                    :hist hist
                    :credentials credentials}))]
          [])))))

(defn test-rate-limiting
  "Fires `:rate-limit-requests` (default 100) parallel requests at each
   sensitive endpoint and classifies the response. Returns Promise<vector of
   findings>. Safety: login spam uses obviously-junk credentials; the test
   can be disabled with `:skip-rate-limit? true`. Authenticated routes use
   the shared `:session-jar` injected by the runner; when no session is
   available, those bursts emit an :info skip instead of a false 'no 429'."
  [{:keys [rate-limit-requests skip-rate-limit?] :as config}]
  (if skip-rate-limit?
    (p/resolved
     [(f/make-finding
       {:category :static-review
        :title "Rate-limit: probe skipped via :skip-rate-limit?"
        :severity :info
        :description "Rate-limit burst test was disabled by config. Re-run without :skip-rate-limit? to exercise sensitive endpoints."
        :recommendation "Re-run the probe with rate limiting enabled when the target is non-production."})])
    (let [n (max 10 (or rate-limit-requests default-rate-limit-requests))]
      (p/let [batches (p/all
                       (for [endpoint rate-limit-endpoints]
                         (run-rate-limit-burst config endpoint n)))]
        (vec (apply concat batches))))))

;; ---------------------------------------------------------------------------
;; Error verbosity
;; ---------------------------------------------------------------------------

(defn- error-finding
  [{:keys [target endpoint method severity marker body-preview repro-body]}]
  (f/make-finding
   {:category :static-review
    :title (str "Verbose-error: " marker " leaked by " endpoint)
    :severity severity
    :endpoint endpoint
    :description (str method " " endpoint " responded with body content "
                      "matching '" marker "'. Production responses should "
                      "carry only generic error messages — stack traces, "
                      "database errors, and absolute paths help attackers "
                      "map the runtime.")
    :repro [(if repro-body
             (str "curl -i -X " method " -H 'content-type: application/json' "
                  "--data '" repro-body "' " target endpoint)
             (str "curl -i -X " method " " target endpoint))
           "Inspect the response body for stack traces, SQL fragments, or filesystem paths"]
    :evidence {:endpoint endpoint
               :method method
               :marker marker
               :body-preview body-preview}
    :recommendation "In production, return a sanitized error envelope. Route stack traces and DB errors to server-side logs only; never echo them in the response body."}))

(defn analyze-error-body
  "Pure: returns a seq of {:severity :marker} hits found in `body`."
  [body]
  (when (string? body)
    (->> error-markers
         (keep (fn [{:keys [regex severity label]}]
                 (when (re-find regex body)
                   {:severity severity :marker label})))
         distinct)))

(def ^:private error-probes
  [{:method :post
    :path "/api/documents"
    :body "{not json"
    :description "malformed JSON body"}
   {:method :get
    :path "/api/documents/not-a-uuid"
    :body nil
    :description "non-UUID id"}
   {:method :get
    :path "/api/nonexistent/route/xyzzy"
    :body nil
    :description "non-existent route"}])

(defn test-error-verbosity
  "Triggers three error responses and scans each body for verbosity markers.
   Returns Promise<vector of findings>."
  [{:keys [target]}]
  (p/let [results
          (p/all
           (for [{:keys [method path body]} error-probes]
             (p/let [headers (if body {"content-type" "application/json"} {})
                     resp (http/request {:method method
                                         :url (str target path)
                                         :headers headers
                                         :body body
                                         :timeout-ms 5000})
                     hits (analyze-error-body (:body resp))]
               (for [h hits]
                 (error-finding
                  {:target target
                   :endpoint path
                   :method (-> method name str/upper-case)
                   :severity (:severity h)
                   :marker (:marker h)
                   :body-preview (truncate (:body resp) 240)
                   :repro-body body})))))]
    (vec (apply concat results))))

;; ---------------------------------------------------------------------------
;; Orchestration
;; ---------------------------------------------------------------------------

(defn- safely
  "Runs `(f)` and resolves to its result (expected: a vector of findings).
   Any exception or rejection collapses to a single :info finding so one
   broken sub-test never aborts the full probe."
  [test-name f]
  (-> (p/do (f))
      (p/then (fn [v] (or v [])))
      (p/catch
       (fn [e]
         [(f/make-finding
           {:category :static-review
            :title (str "Static-review sub-test crashed: " test-name)
            :severity :info
            :description (str "The " test-name " sub-test threw: "
                              (some-> e .-message))
            :recommendation "Inspect the probe logs; the underlying target may be unreachable."})]))))

(defn run-probe
  "Runs all static-review sub-tests sequentially. Returns Promise<seq of
   valid finding maps>."
  [config]
  (p/let [cors (safely "test-cors" #(test-cors config))
          csp (safely "test-csp" #(test-csp config))
          headers (safely "test-security-headers" #(test-security-headers config))
          secrets (safely "test-secrets-exposure" #(test-secrets-exposure config))
          log-leak (safely "test-server-log-leak" #(test-server-log-leak config))
          artifacts (safely "test-committed-artifacts-secrets"
                            #(test-committed-artifacts-secrets config))
          rate (safely "test-rate-limiting" #(test-rate-limiting config))
          errors (safely "test-error-verbosity" #(test-error-verbosity config))]
    (->> (concat cors csp headers secrets log-leak artifacts rate errors)
         (filter f/valid?)
         vec)))
