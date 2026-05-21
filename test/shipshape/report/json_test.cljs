(ns shipshape.report.json-test
  (:require [clojure.test :as t :refer [deftest is testing run-tests]]
            [shipshape.finding :as f]
            [shipshape.report.json :as rj]
            ["node:fs" :as fs]
            ["node:os" :as os]
            ["node:path" :as path]))

(defn- fixture-findings []
  [(f/make-finding {:category :auth :title "Session not invalidated"
                    :severity :critical :description "Logout leaves cookie valid"
                    :endpoint "/api/auth/logout"
                    :repro ["Login" "Logout" "Reuse cookie"]
                    :evidence "Set-Cookie: sid=...; HttpOnly"
                    :recommendation "Rotate session id on logout"})
   (f/make-finding {:category :websocket :title "Cross-tenant message broadcast"
                    :severity :high :description "Doc updates leak across tenants"
                    :endpoint "ws://host/collab"
                    :repro ["Join doc A" "Observe broadcast for doc B"]})
   (f/make-finding {:category :input :title "Stored XSS in title"
                    :severity :medium :description "Title field not sanitized"
                    :endpoint "/api/documents"})
   (f/make-finding {:category :deps :title "lodash 4.17.20 CVE-2021-23337"
                    :severity :low :description "command injection in template"})
   (f/make-finding {:category :static-review :title "CSP missing"
                    :severity :info :description "No Content-Security-Policy header set"})])

(defn- tmp-dir []
  (let [base (os/tmpdir)
        unique (str "shipshape-json-" (js/Date.now) "-" (rand-int 1e9))
        dir (path/join base unique)]
    (fs/mkdirSync dir #js {:recursive true})
    dir))

(defn- rm-rf [dir]
  (when (fs/existsSync dir)
    (fs/rmSync dir #js {:recursive true :force true})))

(deftest build-report-shape
  (testing "report has the documented top-level keys"
    (let [report (rj/build-report (fixture-findings))]
      (is (string? (:generated-at report)))
      (is (= 5 (:findings-count report)))
      (is (= 5 (count (:findings report))))
      (is (= :critical (:max-severity report)))
      (is (= 4 (:exit-code report)))
      (is (map? (:severity-summary report))))))

(deftest severity-summary-counts
  (testing "summary covers every severity level even when zero"
    (let [summary (:severity-summary (rj/build-report (fixture-findings)))]
      (is (= 1 (:critical summary)))
      (is (= 1 (:high summary)))
      (is (= 1 (:medium summary)))
      (is (= 1 (:low summary)))
      (is (= 1 (:info summary)))))
  (testing "empty findings yields zeros for all levels"
    (let [summary (:severity-summary (rj/build-report []))]
      (is (= 0 (:critical summary)))
      (is (= 0 (:high summary)))
      (is (= 0 (:medium summary)))
      (is (= 0 (:low summary)))
      (is (= 0 (:info summary))))))

(deftest empty-findings-report
  (testing "empty findings list produces a valid report shape"
    (let [report (rj/build-report [])]
      (is (= 0 (:findings-count report)))
      (is (= [] (:findings report)))
      (is (nil? (:max-severity report)))
      (is (= 0 (:exit-code report))))))

(deftest generate-json-report-writes-file
  (let [dir (tmp-dir)]
    (try
      (let [out-path (rj/generate-json-report (fixture-findings) dir)
            raw (fs/readFileSync out-path "utf8")
            parsed (js->clj (.parse js/JSON raw) :keywordize-keys true)]
        (testing "file exists at the documented path"
          (is (fs/existsSync out-path))
          (is (= (path/join dir "findings.json") out-path)))
        (testing "JSON parses back to a structurally-equivalent report"
          (is (= 5 (:findings-count parsed)))
          (is (= 4 (:exit-code parsed)))
          (is (= "critical" (:max-severity parsed)))
          (is (= 1 (:critical (:severity-summary parsed))))))
      (finally (rm-rf dir)))))

(deftest generate-json-report-creates-missing-dir
  (let [base (tmp-dir)
        nested (path/join base "deep" "nested")]
    (try
      (let [out-path (rj/generate-json-report [] nested)]
        (is (fs/existsSync out-path))
        (is (fs/existsSync nested)))
      (finally (rm-rf base)))))

(let [{:keys [error fail]} (run-tests 'shipshape.report.json-test)]
  (js/process.exit (if (or (pos? error) (pos? fail)) 1 0)))
