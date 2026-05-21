(ns shipshape.report.markdown-test
  (:require [clojure.test :as t :refer [deftest is testing run-tests]]
            [clojure.string :as str]
            [shipshape.finding :as f]
            [shipshape.report.markdown :as rm]
            ["node:fs" :as fs]
            ["node:os" :as os]
            ["node:path" :as path]))

(defn- fixture-findings []
  [(f/make-finding {:category :auth :title "Session not invalidated"
                    :severity :critical :description "Logout leaves cookie valid"
                    :endpoint "/api/auth/logout"
                    :repro ["Login as A" "Hit logout" "Replay cookie"]
                    :evidence "Set-Cookie: sid=abc; HttpOnly"
                    :recommendation "Rotate session id on logout"})
   (f/make-finding {:category :websocket :title "Cross-tenant broadcast"
                    :severity :high :description "Doc updates leak across tenants"})
   (f/make-finding {:category :input :title "Stored XSS in title"
                    :severity :medium :description "Title not sanitized"})
   (f/make-finding {:category :deps :title "lodash CVE-2021-23337"
                    :severity :high :description "command injection in template"})
   (f/make-finding {:category :static-review :title "CSP header missing"
                    :severity :medium :description "No Content-Security-Policy header"})
   (f/make-finding {:category :static-review :title "Verbose error responses"
                    :severity :low :description "5xx leaks stack traces"})
   (f/make-finding {:category :static-review :title "Rate limit absent"
                    :severity :low :description "No throttling on auth endpoint"
                    :endpoint "/api/auth/login"})
   (f/make-finding {:category :static-review :title "Possible secret in source"
                    :severity :info :description "secret-like string committed"})])

(defn- tmp-dir []
  (let [base (os/tmpdir)
        unique (str "shipshape-md-" (js/Date.now) "-" (rand-int 1e9))
        dir (path/join base unique)]
    (fs/mkdirSync dir #js {:recursive true})
    dir))

(defn- rm-rf [dir]
  (when (fs/existsSync dir)
    (fs/rmSync dir #js {:recursive true :force true})))

(deftest severity-summary-table-shape
  (let [table (rm/severity-summary-table (fixture-findings))]
    (testing "header and divider present"
      (is (str/includes? table "| Severity | Count |"))
      (is (str/includes? table "| --- | --- |")))
    (testing "all five severity levels appear as rows"
      (doseq [lvl ["CRITICAL" "HIGH" "MEDIUM" "LOW" "INFO"]]
        (is (str/includes? table lvl) (str "missing level " lvl))))))

(deftest metrics-table-has-all-rows
  (let [table (rm/metrics-table (fixture-findings))]
    (doseq [row ["Security probe tool"
                 "Auth/session vulnerabilities"
                 "WebSocket validation failures"
                 "Input sanitization failures"
                 "High/Critical CVEs in dependencies"
                 "CORS/CSP misconfiguration"
                 "Secrets exposure risk"
                 "Rate limiting absent on endpoints"
                 "Verbose error leakage"]]
      (is (str/includes? table row) (str "missing row: " row)))))

(deftest metrics-table-classifies-static-review
  (let [table (rm/metrics-table (fixture-findings))]
    (testing "CSP finding lands in CORS/CSP row"
      (let [line (->> (str/split-lines table)
                      (filter #(str/starts-with? % "| CORS/CSP"))
                      first)]
        (is (some? line))
        (is (str/includes? line "Yes"))
        (is (str/includes? line "CSP"))))
    (testing "rate-limit finding surfaces the endpoint"
      (let [line (->> (str/split-lines table)
                      (filter #(str/starts-with? % "| Rate limiting"))
                      first)]
        (is (str/includes? line "/api/auth/login"))))
    (testing "secret finding marks Yes for secrets row"
      (let [line (->> (str/split-lines table)
                      (filter #(str/starts-with? % "| Secrets exposure"))
                      first)]
        (is (str/includes? line "Yes"))))
    (testing "verbose error finding marks Yes for verbose row"
      (let [line (->> (str/split-lines table)
                      (filter #(str/starts-with? % "| Verbose error"))
                      first)]
        (is (str/includes? line "Yes"))))
    (testing "CVE row counts only high/critical deps"
      (let [line (->> (str/split-lines table)
                      (filter #(str/starts-with? % "| High/Critical"))
                      first)]
        (is (str/includes? line "Count: 1"))))))

(deftest metrics-table-empty-findings
  (let [table (rm/metrics-table [])]
    (is (str/includes? table "Runnable: Yes"))
    (is (str/includes? table "| Auth/session vulnerabilities | None |"))
    (is (str/includes? table "| High/Critical CVEs in dependencies | 0 |"))
    (is (str/includes? table "| CORS/CSP misconfiguration | No |"))
    (is (str/includes? table "| Rate limiting absent on endpoints | None observed |"))))

(deftest finding->md-includes-fields
  (let [finding (first (fixture-findings))
        md (rm/finding->md finding)]
    (is (str/includes? md "### Session not invalidated"))
    (is (str/includes? md "CRITICAL"))
    (is (str/includes? md "auth"))
    (is (str/includes? md "/api/auth/logout"))
    (is (str/includes? md "1. Login as A"))
    (is (str/includes? md "2. Hit logout"))
    (is (str/includes? md "3. Replay cookie"))
    (is (str/includes? md "```"))
    (is (str/includes? md "Set-Cookie: sid=abc"))
    (is (str/includes? md "Rotate session id"))))

(deftest finding->md-handles-minimal-finding
  (let [minimal (f/make-finding {:category :deps :title "Minimal"
                                 :severity :low :description "bare bones"})
        md (rm/finding->md minimal)]
    (is (str/includes? md "### Minimal"))
    (is (str/includes? md "LOW"))
    (is (str/includes? md "deps"))
    (is (str/includes? md "bare bones"))))

(deftest generate-md-report-writes-file
  (let [dir (tmp-dir)
        findings (fixture-findings)]
    (try
      (let [out-path (rm/generate-md-report findings dir)
            body (fs/readFileSync out-path "utf8")]
        (is (fs/existsSync out-path))
        (is (= (path/join dir "findings.md") out-path))
        (testing "report contains the top-level structure"
          (is (str/includes? body "# shipshapesec Audit Report"))
          (is (str/includes? body "## Severity Summary"))
          (is (str/includes? body "## Audit Deliverable Metrics"))
          (is (str/includes? body "## Findings")))
        (testing "every finding title appears"
          (doseq [f findings]
            (is (str/includes? body (:title f))
                (str "missing title: " (:title f))))))
      (finally (rm-rf dir)))))

(deftest generate-md-report-creates-missing-dir
  (let [base (tmp-dir)
        nested (path/join base "deeper" "still")]
    (try
      (let [out-path (rm/generate-md-report [] nested)]
        (is (fs/existsSync out-path)))
      (finally (rm-rf base)))))

(let [{:keys [error fail]} (run-tests 'shipshape.report.markdown-test)]
  (js/process.exit (if (or (pos? error) (pos? fail)) 1 0)))
