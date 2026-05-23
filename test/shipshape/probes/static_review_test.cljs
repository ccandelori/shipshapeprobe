(ns shipshape.probes.static-review-test
  (:require ["node:fs" :as fs]
            ["node:os" :as os]
            ["node:path" :as path]
            [clojure.string :as str]
            [clojure.test :as t :refer [async deftest is testing run-tests]]
            [promesa.core :as p]
            [shipshape.finding :as f]
            [shipshape.http :as http]
            [shipshape.probes.static-review :as sr]))

;; ---------------------------------------------------------------------------
;; Fixtures
;; ---------------------------------------------------------------------------

(defn- fake-response
  [{:keys [status url headers body]
    :or {status 200 headers {} body ""}}]
  (let [hdrs (js/Headers. (clj->js headers))]
    #js {:status status
         :url url
         :headers hdrs
         :text (fn [] (p/resolved body))}))

(defn- with-script [script body-fn]
  (let [prev (http/set-fetch!
              (fn [url opts]
                (let [method (.-method opts)
                      headers (js->clj (.-headers opts))
                      sent-body (.-body opts)
                      req {:url url :method method :headers headers :body sent-body}
                      hit (some (fn [{:keys [match respond]}]
                                  (when (match req) respond))
                                script)
                      resp-map (cond
                                 (fn? hit) (hit req)
                                 (some? hit) hit
                                 :else {:status 404 :body "not in script"})]
                  (p/resolved (fake-response (assoc resp-map :url url))))))]
    (-> (p/do! (body-fn))
        (p/finally (fn [_ _] (http/set-fetch! prev))))))

(defn- mktempdir [prefix]
  (fs/mkdtempSync (path/join (os/tmpdir) prefix)))

(defn- write [file-path contents]
  (fs/mkdirSync (path/dirname file-path) #js {:recursive true})
  (fs/writeFileSync file-path contents))

(defn- valid-findings? [findings]
  (and (sequential? findings) (every? f/valid? findings)))

(defn- by-title-re [findings re]
  (filter #(re-find re (:title %)) findings))

(defn- fail-on-reject
  "Returns a handler suitable for `p/catch` that asserts a rejection-free
   chain and calls `done`. Without this, a rejected promise causes the
   `clojure.test` async block to hang instead of failing deterministically."
  [done]
  (fn [e]
    (is (nil? e) (str "async chain rejected: " e))
    (done)))

;; ---------------------------------------------------------------------------
;; Pure helpers
;; ---------------------------------------------------------------------------

(deftest analyze-cors-classifies-correctly
  (testing "reflected origin + credentials -> :high"
    (let [spec (sr/analyze-cors-response
                {:acao "https://attacker.example" :acac "true"})]
      (is (= :high (:severity spec)))))
  (testing "reflected origin without credentials -> :medium"
    (let [spec (sr/analyze-cors-response
                {:acao "https://attacker.example" :acac nil})]
      (is (= :medium (:severity spec)))))
  (testing "wildcard + credentials -> :low"
    (let [spec (sr/analyze-cors-response {:acao "*" :acac "true"})]
      (is (= :low (:severity spec)))))
  (testing "no header -> nil"
    (is (nil? (sr/analyze-cors-response {:acao nil :acac nil}))))
  (testing "explicit allow-list origin -> nil"
    (is (nil? (sr/analyze-cors-response
               {:acao "https://app.example.com" :acac "true"})))))

(deftest analyze-csp-missing-yields-medium
  (let [specs (sr/analyze-csp nil)]
    (is (= 1 (count specs)))
    (is (= :medium (:severity (first specs))))
    (is (re-find #"missing" (:title (first specs))))))

(deftest analyze-csp-unsafe-inline-and-eval
  (let [csp "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'unsafe-inline'; report-uri /csp"
        specs (sr/analyze-csp csp)
        titles (set (map :title specs))]
    (is (some #(re-find #"script-src allows 'unsafe-inline'" %) titles))
    (is (some #(re-find #"'unsafe-eval'" %) titles))
    (is (some #(re-find #"style-src allows 'unsafe-inline'" %) titles))))

(deftest analyze-csp-missing-default-src-and-report
  (let [specs (sr/analyze-csp "script-src 'self'")
        titles (set (map :title specs))]
    (is (some #(re-find #"default-src" %) titles))
    (is (some #(re-find #"report" %) titles))))

(deftest analyze-csp-clean-policy-quiet
  (let [csp "default-src 'self'; script-src 'self' 'nonce-abc'; style-src 'self'; report-uri /csp-report"
        specs (sr/analyze-csp csp)]
    (is (empty? specs))))

(deftest analyze-security-headers-flags-missing
  (let [specs (sr/analyze-security-headers {})
        titles (set (map :title specs))]
    (is (>= (count specs) 5))
    (is (contains? titles "X-Frame-Options missing or weak"))
    (is (contains? titles "X-Content-Type-Options missing"))
    (is (contains? titles "Strict-Transport-Security missing"))
    (is (contains? titles "Referrer-Policy missing or too permissive"))
    (is (contains? titles "Permissions-Policy missing"))))

(deftest analyze-security-headers-quiet-when-strict
  (let [hdrs {"x-frame-options" "DENY"
              "x-content-type-options" "nosniff"
              "strict-transport-security" "max-age=31536000; includeSubDomains"
              "referrer-policy" "strict-origin-when-cross-origin"
              "permissions-policy" "camera=()"}
        specs (sr/analyze-security-headers hdrs)]
    (is (empty? specs))))

(deftest analyze-security-headers-short-hsts
  (let [hdrs {"x-frame-options" "DENY"
              "x-content-type-options" "nosniff"
              "strict-transport-security" "max-age=3600"
              "referrer-policy" "strict-origin-when-cross-origin"
              "permissions-policy" "camera=()"}
        specs (sr/analyze-security-headers hdrs)
        hsts (first (filter #(re-find #"max-age too short" (:title %)) specs))]
    (is (some? hsts))))

(deftest scan-file-for-secrets-detects-planted
  (let [contents (str "const x = 'safe';\n"
                      "const k = 'sk-abcdef0123456789abcdef0123456789abcd';\n"
                      "const gh = 'ghp_abcdef0123456789abcdef0123456789ab';\n"
                      "const goog = 'AIzaSyA-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';\n"
                      "const cfg = { api_key: 'value' };\n"
                      "const pw = password = \"hunter2\";\n"
                      "const env = process.env.NODE_ENV;\n")
        hits (sr/scan-file-for-secrets "/tmp/fake.js" contents)
        patterns (set (map :pattern hits))]
    (is (contains? patterns "Stripe-style secret key (sk-...)"))
    (is (contains? patterns "GitHub personal access token (ghp_...)"))
    (is (contains? patterns "Google API key (AIza...)"))
    (is (contains? patterns "api_key assignment"))
    (is (contains? patterns "password literal"))
    (testing "process.env reads are not flagged (config reads, not secrets)"
      (is (not (contains? patterns "process.env reference"))))
    (testing "stripe key is redacted, not echoed in full"
      (let [stripe (first (filter #(= (:pattern %)
                                      "Stripe-style secret key (sk-...)")
                                  hits))]
        (is (not (str/includes? (:match stripe) "abcdef0123456789abcdef0123")))
        (is (re-find #"REDACTED|\.\.\." (:match stripe)))))))

(deftest scan-file-for-secrets-clean-file-quiet
  (let [contents "import React from 'react';\nexport const X = () => null;\n"
        hits (sr/scan-file-for-secrets "/tmp/clean.js" contents)]
    (is (empty? hits))))

(deftest scan-file-for-secrets-skips-comments
  (testing "// and /* and * lines that document patterns do not fire"
    (let [contents (str "// example: api_key = 'value'\n"
                        "/* password = 'docs-only' */\n"
                        " * password = 'jsdoc-only'\n"
                        "const real_api_key = 'live'\n")
          hits (sr/scan-file-for-secrets "/tmp/notes.js" contents)]
      (is (= 1 (count hits)) "only the non-comment line matches")
      (is (= 4 (:line (first hits))))
      (is (= "api_key assignment" (:pattern (first hits)))))))

(deftest comment-line?-handles-common-prefixes
  (is (sr/comment-line? "// foo"))
  (is (sr/comment-line? "  // indented"))
  (is (sr/comment-line? "/* open"))
  (is (sr/comment-line? " * jsdoc"))
  (is (sr/comment-line? "# shell"))
  (is (not (sr/comment-line? "const x = '// not a comment';")))
  (is (not (sr/comment-line? nil)))
  (is (not (sr/comment-line? ""))))

(deftest scan-file-for-log-leaks-flags-sensitive-interpolation
  (let [contents (str "console.log(`User ${user.email} logged in with password ${password}`)\n"
                      "logger.info({ token })\n"
                      "console.warn('safe log line without secrets')\n"
                      "const password = 'hunter2'\n"
                      "// console.log(`password: ${password}`)\n")
        hits (sr/scan-file-for-log-leaks "/tmp/auth.ts" contents)]
    (is (= 2 (count hits))
        "two log calls reference sensitive vars; const+comment lines are skipped")
    (let [vars (set (map :variable hits))]
      (is (contains? vars "password"))
      (is (contains? vars "token")))
    (is (every? #(re-find #"console\.|logger\." (:call %)) hits))))

(deftest scan-file-for-log-leaks-quiet-on-clean-source
  (let [contents (str "export function safe(): void {\n"
                      "  console.log('no secrets here')\n"
                      "}\n")
        hits (sr/scan-file-for-log-leaks "/tmp/clean.ts" contents)]
    (is (empty? hits))))

(deftest classify-rate-limit-zero-on-login-is-high
  (let [c (sr/classify-rate-limit {:hist {200 100} :total 100 :login? true})]
    (is (= :high (:severity c)))
    (is (zero? (:count-429 c)))))

(deftest classify-rate-limit-zero-elsewhere-is-medium
  (let [c (sr/classify-rate-limit {:hist {401 100} :total 100 :login? false})]
    (is (= :medium (:severity c)))))

(deftest classify-rate-limit-some-429-below-threshold-is-medium
  (let [c (sr/classify-rate-limit {:hist {401 95 429 5} :total 100 :login? false})]
    (is (= :medium (:severity c)))
    (is (= 5 (:count-429 c)))))

(deftest classify-rate-limit-healthy-quiet
  (let [c (sr/classify-rate-limit {:hist {401 50 429 50} :total 100 :login? true})]
    (is (nil? c))))

(deftest analyze-error-body-flags-each-marker
  (let [body (str "TypeError: oops\n    at /Users/x/app.js:1:2\n"
                  "PostgresError: syntax error at or near \"foo\"\n")
        hits (sr/analyze-error-body body)
        labels (set (map :marker hits))]
    (is (contains? labels "filesystem stack-trace path"))
    (is (contains? labels "database error text"))
    (is (contains? labels "Node stack frame"))))

(deftest analyze-error-body-clean-quiet
  (is (empty? (sr/analyze-error-body "{\"error\":\"bad request\"}"))))

;; ---------------------------------------------------------------------------
;; IO-bound sub-tests via mocked fetch
;; ---------------------------------------------------------------------------

(deftest test-cors-vulnerable-reflected
  (async done
    (with-script
      [{:match (fn [r] (str/ends-with? (:url r) "/api/health"))
        :respond {:status 200
                  :headers {"access-control-allow-origin" "https://attacker.example"
                            "access-control-allow-credentials" "true"}
                  :body "ok"}}]
      (fn []
        (-> (sr/test-cors! {:target "http://api.test"})
            (p/then (fn [findings]
                      (is (valid-findings? findings))
                      (is (= 1 (count findings)))
                      (let [f (first findings)]
                        (is (= :high (:severity f)))
                        (is (re-find #"^CORS:" (:title f)))
                        (is (= :static-review (:category f))))
                      (done)))
            (p/catch (fail-on-reject done)))))))

(deftest test-cors-clean-server
  (async done
    (with-script
      [{:match (fn [r] (str/ends-with? (:url r) "/api/health"))
        :respond {:status 200 :headers {} :body "ok"}}]
      (fn []
        (-> (sr/test-cors! {:target "http://api.test"})
            (p/then (fn [findings]
                      (is (valid-findings? findings))
                      (is (empty? findings))
                      (done)))
            (p/catch (fail-on-reject done)))))))

(deftest test-csp-vulnerable
  (async done
    (with-script
      [{:match (fn [_] true)
        :respond {:status 200
                  :headers {"content-security-policy"
                            "script-src 'self' 'unsafe-inline'"}
                  :body "<html/>"}}]
      (fn []
        (-> (sr/test-csp! {:target "http://api.test"})
            (p/then (fn [findings]
                      (is (valid-findings? findings))
                      (is (pos? (count findings)))
                      (is (every? #(re-find #"^CSP:" (:title %)) findings))
                      (is (every? #(= :static-review (:category %)) findings))
                      (done)))
            (p/catch (fail-on-reject done)))))))

(deftest test-csp-missing-emits-medium
  (async done
    (with-script
      [{:match (fn [_] true)
        :respond {:status 200 :headers {} :body "<html/>"}}]
      (fn []
        (-> (sr/test-csp! {:target "http://api.test"})
            (p/then (fn [findings]
                      (is (valid-findings? findings))
                      (is (some #(re-find #"missing" (:title %)) findings))
                      (done)))
            (p/catch (fail-on-reject done)))))))

(deftest test-security-headers-missing
  (async done
    (with-script
      [{:match (fn [_] true)
        :respond {:status 200 :headers {} :body ""}}]
      (fn []
        (-> (sr/test-security-headers! {:target "http://api.test"})
            (p/then (fn [findings]
                      (is (valid-findings? findings))
                      (is (pos? (count findings)))
                      (is (every? #(re-find #"^Header:" (:title %)) findings))
                      (done)))
            (p/catch (fail-on-reject done)))))))

(deftest test-security-headers-strict-quiet
  (async done
    (with-script
      [{:match (fn [_] true)
        :respond {:status 200
                  :headers {"x-frame-options" "DENY"
                            "x-content-type-options" "nosniff"
                            "strict-transport-security" "max-age=31536000; includeSubDomains"
                            "referrer-policy" "strict-origin-when-cross-origin"
                            "permissions-policy" "camera=()"}
                  :body ""}}]
      (fn []
        (-> (sr/test-security-headers! {:target "http://api.test"})
            (p/then (fn [findings]
                      (is (valid-findings? findings))
                      (is (empty? findings))
                      (done)))
            (p/catch (fail-on-reject done)))))))

(deftest test-secrets-exposure-detects-planted
  (async done
    (let [root (mktempdir "shipshape-sr-secrets-")
          dist (path/join root "web" "dist")]
      (write (path/join dist "assets" "main.js")
             "const k='sk-abcdef0123456789abcdef0123456789abcd';\nconsole.log('safe');\n")
      (write (path/join dist "index.html")
             "<html><script>process.env.FOO</script></html>")
      (write (path/join dist "assets" "main.js.map")
             "{ \"sourceMap\": true, \"sk-abcdef0123456789abcdef0123456789abcd\": 1 }")
      (write (path/join dist "node_modules" "junk.js")
             "const k='sk-abcdef0123456789abcdef0123456789abcd';")
      (-> (sr/test-secrets-exposure! {:ship-dir root})
          (p/then (fn [findings]
                    (is (valid-findings? findings))
                    (is (pos? (count findings)))
                    (is (every? #(re-find #"^Secret:" (:title %)) findings))
                    (is (every? #(= :high (:severity %)) findings))
                    (testing "*.map files and node_modules skipped"
                      (is (not-any? #(str/includes? (or (:endpoint %) "")
                                                    ".map") findings))
                      (is (not-any? #(str/includes? (or (:endpoint %) "")
                                                    "node_modules") findings)))
                    (done)))
          (p/catch (fail-on-reject done))))))

(deftest test-secrets-exposure-missing-dist-info
  (async done
    (let [root (mktempdir "shipshape-sr-no-dist-")]
      (-> (sr/test-secrets-exposure! {:ship-dir root})
          (p/then (fn [findings]
                    (is (valid-findings? findings))
                    (is (= 1 (count findings)))
                    (let [f (first findings)]
                      (is (= :info (:severity f)))
                      (is (re-find #"client bundle not built" (:title f)))
                      (is (re-find #"skipping secrets-exposure scan" (:title f))))
                    (done)))
          (p/catch (fail-on-reject done))))))

(deftest test-secrets-exposure-skips-env-example
  (async done
    (let [root (mktempdir "shipshape-sr-env-example-")
          dist (path/join root "web" "dist")]
      ;; .env.example documents credential SHAPES, not real credentials.
      ;; The scan must not promote it to a finding even with secret-looking text.
      (write (path/join dist ".env.example")
             "STRIPE_KEY=sk-abcdef0123456789abcdef0123456789abcd\n")
      (write (path/join dist "main.js") "const safe = 1;\n")
      (-> (sr/test-secrets-exposure! {:ship-dir root})
          (p/then (fn [findings]
                    (is (valid-findings? findings))
                    (is (empty? findings)
                        ".env.example must be skipped by the bundle scan")
                    (done)))
          (p/catch (fail-on-reject done))))))

(deftest test-server-log-leak-flags-sensitive-interpolation
  (async done
    (let [root (mktempdir "shipshape-sr-log-leak-")
          src (path/join root "api" "src")]
      (write (path/join src "routes" "auth.ts")
             "export function login() { console.log(`pw=${password}`) }\n")
      (write (path/join src "safe.ts")
             "console.log('startup')\n")
      (-> (sr/test-server-log-leak! {:ship-dir root})
          (p/then (fn [findings]
                    (is (valid-findings? findings))
                    (is (= 1 (count findings)))
                    (let [f (first findings)]
                      (is (= :medium (:severity f)))
                      (is (re-find #"^Secret: log call references 'password'"
                                   (:title f)))
                      (is (re-find #"auth\.ts" (:endpoint f))))
                    (done)))
          (p/catch (fail-on-reject done))))))

(deftest test-server-log-leak-missing-src-info
  (async done
    (let [root (mktempdir "shipshape-sr-no-src-")]
      (-> (sr/test-server-log-leak! {:ship-dir root})
          (p/then (fn [findings]
                    (is (valid-findings? findings))
                    (is (= 1 (count findings)))
                    (let [f (first findings)]
                      (is (= :info (:severity f)))
                      (is (re-find #"server source not found" (:title f))))
                    (done)))
          (p/catch (fail-on-reject done))))))

(deftest test-committed-artifacts-secrets-flags-log-files
  (async done
    (let [root (mktempdir "shipshape-sr-artifacts-")
          baselines (path/join root "orientation" "baselines")
          coverage (path/join root "api" "coverage")]
      (write (path/join baselines "query.log")
             "select * from users;\nleaked = sk-abcdef0123456789abcdef0123456789abcd\n")
      (write (path/join coverage "report.json")
             "{\"leaked\": \"sk-abcdef0123456789abcdef0123456789abcd\"}\n")
      ;; A node_modules sibling with a planted secret must be skipped.
      (write (path/join root "node_modules" "pkg" "junk.log")
             "sk-abcdef0123456789abcdef0123456789abcd\n")
      ;; A README outside any baselines/coverage path must be skipped.
      (write (path/join root "README.md")
             "api_key: top-level-doc\n")
      (-> (sr/test-committed-artifacts-secrets! {:ship-dir root})
          (p/then (fn [findings]
                    (is (valid-findings? findings))
                    (is (pos? (count findings)))
                    (is (every? #(re-find #"committed artifact" (:title %))
                                findings))
                    (is (every? #(= :high (:severity %)) findings))
                    (let [paths (map :endpoint findings)]
                      (is (some #(str/includes? % "baselines") paths))
                      (is (some #(str/includes? % "coverage") paths))
                      (is (not-any? #(str/includes? % "node_modules") paths)
                          "node_modules must be skipped")
                      (is (not-any? #(str/ends-with? % "README.md") paths)
                          "files outside artifact globs must be skipped"))
                    (done)))
          (p/catch (fail-on-reject done))))))

(deftest test-committed-artifacts-secrets-missing-root-info
  (async done
    (-> (sr/test-committed-artifacts-secrets! {:ship-dir "/does/not/exist"})
        (p/then (fn [findings]
                  (is (valid-findings? findings))
                  (is (= 1 (count findings)))
                  (let [f (first findings)]
                    (is (= :info (:severity f)))
                    (is (re-find #"target repo not found" (:title f))))
                  (done)))
        (p/catch (fail-on-reject done)))))

(deftest test-rate-limiting-no-429-on-login-is-high
  (async done
    (with-script
      [{:match (fn [r] (str/includes? (:url r) "/api/auth/login"))
        :respond {:status 401 :body "no"}}
       {:match (fn [r] (str/includes? (:url r) "/api/documents"))
        :respond {:status 200 :body "[]"}}]
      (fn []
        (-> (sr/test-rate-limiting! {:target "http://api.test"
                                    :rate-limit-requests 10
                                    :session-jar (http/new-jar)})
            (p/then (fn [findings]
                      (is (valid-findings? findings))
                      (is (pos? (count findings)))
                      (is (every? #(re-find #"^Rate-limit:" (:title %)) findings))
                      (let [login-f (first
                                     (filter #(= "/api/auth/login" (:endpoint %))
                                             findings))]
                        (is (some? login-f))
                        (is (= :high (:severity login-f)))
                        (is (contains? (:evidence login-f) :status-histogram)))
                      (done)))
            (p/catch (fail-on-reject done)))))))

(deftest test-rate-limiting-healthy-server-quiet
  (async done
    (with-script
      [{:match (fn [_] true)
        :respond {:status 429 :body "slow down"}}]
      (fn []
        (-> (sr/test-rate-limiting! {:target "http://api.test"
                                    :rate-limit-requests 10
                                    :session-jar (http/new-jar)})
            (p/then (fn [findings]
                      (is (valid-findings? findings))
                      (is (empty? findings))
                      (done)))
            (p/catch (fail-on-reject done)))))))

(deftest test-rate-limiting-uses-junk-credentials
  (async done
    (let [seen-bodies (atom [])]
      (with-script
        [{:match (fn [r] (str/includes? (:url r) "/api/auth/login"))
          :respond (fn [r]
                     (swap! seen-bodies conj (:body r))
                     {:status 401 :body "no"})}
         {:match (fn [_] true)
          :respond {:status 200 :body "[]"}}]
        (fn []
          (-> (sr/test-rate-limiting! {:target "http://api.test"
                                      :rate-limit-requests 5
                                      :session-jar (http/new-jar)})
              (p/then (fn [_findings]
                        (is (pos? (count @seen-bodies))
                            "login was hit at least once")
                        (is (every? (fn [b]
                                      (and (string? b)
                                           (str/includes? b "shipshapesec-probe")))
                                    @seen-bodies)
                            "login spam must use obvious junk credentials")
                        (done)))
              (p/catch (fail-on-reject done))))))))

(deftest test-rate-limiting-skips-auth-burst-without-session
  ;; Without :session-jar, the /api/documents burst would only stress
  ;; authMiddleware and return all 401s, falsely flagging "no rate limit".
  ;; The probe must skip with an :info finding instead.
  (async done
    (let [doc-hits (atom 0)]
      (with-script
        [{:match (fn [r] (str/includes? (:url r) "/api/auth/login"))
          :respond {:status 429 :body "slow down"}}
         {:match (fn [r] (str/includes? (:url r) "/api/documents"))
          :respond (fn [_] (swap! doc-hits inc) {:status 401 :body "no"})}]
        (fn []
          (-> (sr/test-rate-limiting! {:target "http://api.test"
                                      :rate-limit-requests 10})
              (p/then (fn [findings]
                        (is (valid-findings? findings))
                        (is (zero? @doc-hits)
                            "/api/documents must not be bursted without a session")
                        (let [skip (first (by-title-re findings #"burst skipped"))]
                          (is (some? skip))
                          (is (= :info (:severity skip)))
                          (is (= "/api/documents" (:endpoint skip))))
                        (done)))
              (p/catch (fail-on-reject done))))))))

(deftest test-rate-limiting-skip-flag
  (async done
    (-> (sr/test-rate-limiting! {:target "http://api.test"
                                :skip-rate-limit? true})
        (p/then (fn [findings]
                  (is (valid-findings? findings))
                  (is (= 1 (count findings)))
                  (is (= :info (:severity (first findings))))
                  (is (re-find #"skipped" (:title (first findings))))
                  (done)))
        (p/catch (fail-on-reject done)))))

(deftest test-error-verbosity-leaks-stack
  (async done
    (with-script
      [{:match (fn [r] (str/includes? (:url r) "/api/documents/not-a-uuid"))
        :respond {:status 400
                  :body (str "Error: invalid uuid\n"
                             "    at parseUuid (/Users/dev/app/src/parse.ts:12:5)\n"
                             "    at handler\n")}}
       {:match (fn [_] true)
        :respond {:status 404 :body "{\"error\":\"not found\"}"}}]
      (fn []
        (-> (sr/test-error-verbosity! {:target "http://api.test"})
            (p/then (fn [findings]
                      (is (valid-findings? findings))
                      (is (pos? (count findings)))
                      (is (every? #(re-find #"^Verbose-error:" (:title %))
                                  findings))
                      (let [stack (first (by-title-re findings #"stack-trace path"))]
                        (is (some? stack))
                        (is (= :medium (:severity stack))))
                      (done)))
            (p/catch (fail-on-reject done)))))))

(deftest test-error-verbosity-leaks-postgres
  (async done
    (with-script
      [{:match (fn [r] (str/ends-with? (:url r) "/api/documents"))
        :respond {:status 400
                  :body "PostgresError: syntax error at or near \"FROM\""}}
       {:match (fn [_] true)
        :respond {:status 404 :body "{\"error\":\"not found\"}"}}]
      (fn []
        (-> (sr/test-error-verbosity! {:target "http://api.test"})
            (p/then (fn [findings]
                      (is (valid-findings? findings))
                      (is (some #(re-find #"database error text" (:title %))
                                findings))
                      (done)))
            (p/catch (fail-on-reject done)))))))

(deftest test-error-verbosity-clean-server
  (async done
    (with-script
      [{:match (fn [_] true)
        :respond {:status 400 :body "{\"error\":\"bad request\"}"}}]
      (fn []
        (-> (sr/test-error-verbosity! {:target "http://api.test"})
            (p/then (fn [findings]
                      (is (valid-findings? findings))
                      (is (empty? findings))
                      (done)))
            (p/catch (fail-on-reject done)))))))

;; ---------------------------------------------------------------------------
;; Orchestration
;; ---------------------------------------------------------------------------

(deftest run-probe-aggregates-and-validates
  (async done
    (let [root (mktempdir "shipshape-sr-rp-")]
      ;; No web/dist => :info secrets-skipped finding will be emitted.
      (with-script
        [{:match (fn [r] (str/ends-with? (:url r) "/api/health"))
          :respond {:status 200
                    :headers {"access-control-allow-origin" "https://attacker.example"
                              "access-control-allow-credentials" "true"}
                    :body "ok"}}
         {:match (fn [r] (and (= "/" (-> (js/URL. (:url r)) .-pathname))
                              (= "GET" (:method r))))
          :respond {:status 200
                    :headers {"content-security-policy" "script-src 'self' 'unsafe-inline'"}
                    :body "<html/>"}}
         {:match (fn [r] (str/includes? (:url r) "/api/auth/login"))
          :respond {:status 401 :body "no"}}
         {:match (fn [r] (str/includes? (:url r) "/api/documents/not-a-uuid"))
          :respond {:status 400
                    :body (str "Error: x\n    at /Users/dev/app.js:1:2\n")}}
         {:match (fn [_] true)
          :respond {:status 404 :body "{\"error\":\"x\"}"}}]
        (fn []
          (-> (sr/run-probe {:target "http://api.test"
                             :ship-dir root
                             :rate-limit-requests 5})
              (p/then (fn [findings]
                        (is (valid-findings? findings))
                        (is (pos? (count findings)))
                        (is (every? #(= :static-review (:category %)) findings))
                        (is (some #(re-find #"^CORS:" (:title %)) findings))
                        (is (some #(re-find #"^CSP:" (:title %)) findings))
                        (is (some #(re-find #"^Header:" (:title %)) findings))
                        (is (some #(re-find #"^Secret:" (:title %)) findings))
                        (is (some #(re-find #"^Rate-limit:" (:title %)) findings))
                        (is (some #(re-find #"^Verbose-error:" (:title %)) findings))
                        (done)))
              (p/catch (fail-on-reject done))))))))

(defmethod t/report [:cljs.test/default :end-run-tests] [m]
  (js/process.exit (if (or (pos? (:fail m)) (pos? (:error m))) 1 0)))

(run-tests 'shipshape.probes.static-review-test)
