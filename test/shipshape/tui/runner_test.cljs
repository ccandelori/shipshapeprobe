(ns shipshape.tui.runner-test
  (:require [clojure.string :as str]
            [clojure.test :as t :refer [deftest is testing async run-tests]]
            [promesa.core :as p]
            [shipshape.finding :as f]
            [shipshape.http :as http]
            [shipshape.tui.browser :as browser]
            [shipshape.tui.runner :as runner]
            ["node:fs" :as fs]
            ["node:os" :as os]
            ["node:path" :as path]))

;; ---------------------------------------------------------------------------
;; fixtures
;; ---------------------------------------------------------------------------

(defn- tmp-dir []
  (let [base (os/tmpdir)
        unique (str "shipshape-tui-" (js/Date.now) "-" (rand-int 1e9))
        dir (path/join base unique)]
    (fs/mkdirSync dir #js {:recursive true})
    dir))

(defn- rm-rf [dir]
  (when (fs/existsSync dir)
    (fs/rmSync dir #js {:recursive true :force true})))

(def ^:private auth-finding
  (f/make-finding {:category :auth
                   :title "Unauthenticated /api/documents"
                   :severity :high
                   :endpoint "/api/documents"
                   :description "Open list endpoint"
                   :repro ["curl http://x/api/documents"]}))

(def ^:private ws-finding
  (f/make-finding {:category :websocket
                   :title "Cross-tenant message"
                   :severity :critical
                   :endpoint "ws://x/collab"
                   :description "Doc updates leak"}))

(def ^:private deps-finding
  (f/make-finding {:category :deps
                   :title "lodash CVE"
                   :severity :low
                   :description "command injection"}))

(def ^:private fake-auth-probe
  (with-meta (fn [_config] (p/resolved [auth-finding]))
    {:probe-name :auth}))

(def ^:private fake-ws-probe
  (with-meta (fn [_config] (p/resolved [ws-finding]))
    {:probe-name :websocket}))

(def ^:private fake-deps-probe
  (with-meta (fn [_config] (p/resolved [deps-finding]))
    {:probe-name :deps}))

(def ^:private failing-probe
  (with-meta (fn [_config] (p/rejected (ex-info "boom" {})))
    {:probe-name :input}))

(defn- with-captured-stdout
  "Replaces `process.stdout.write` with a buffer for the duration of
   `body-fn` (which must return a promise) and resolves to `[result lines]`.
   Lines are split on newline with trailing empties dropped."
  [body-fn]
  (let [orig (.-write js/process.stdout)
        buf (atom "")]
    (set! (.-write js/process.stdout)
          (fn [chunk & _]
            (swap! buf str chunk)
            true))
    (-> (p/do! (body-fn))
        (p/then (fn [result]
                  (set! (.-write js/process.stdout) orig)
                  [result (->> (str/split-lines @buf)
                               (remove str/blank?)
                               vec)]))
        (p/catch (fn [e]
                   (set! (.-write js/process.stdout) orig)
                   (throw e))))))

;; ---------------------------------------------------------------------------
;; tests
;; ---------------------------------------------------------------------------

(deftest run-headless-aggregates-and-streams
  (async done
    (let [dir (tmp-dir)
          probe-fns [fake-auth-probe fake-ws-probe fake-deps-probe]]
      (-> (with-captured-stdout
            #(runner/run-headless {:out dir} probe-fns))
          (p/then (fn [[result lines]]
                    (testing "resolves with aggregated findings and exit code"
                      (is (= 3 (count (:findings result))))
                      (is (= :critical (:max-severity result)))
                      (is (= 4 (:exit-code result))))
                    (testing "writes findings.json and findings.md to :out"
                      (is (fs/existsSync (path/join dir "findings.json")))
                      (is (fs/existsSync (path/join dir "findings.md"))))
                    (testing "streams a line per finding to stdout"
                      (is (some #(re-find #"\[HIGH\] \[auth\]" %) lines))
                      (is (some #(re-find #"\[CRITICAL\] \[websocket\]" %) lines))
                      (is (some #(re-find #"\[LOW\] \[deps\]" %) lines)))
                    (testing "prints the file-path summary"
                      (is (some #(re-find #"findings\.json" %) lines))
                      (is (some #(re-find #"findings\.md" %) lines))
                      (is (some #(re-find #"exit-code=4" %) lines)))))
          (p/catch (fn [e]
                     (is (nil? e) "promise should not reject")))
          (p/finally (fn [_ _] (rm-rf dir) (done)))))))

(deftest run-headless-empty-probe-list
  (async done
    (let [dir (tmp-dir)]
      (-> (with-captured-stdout #(runner/run-headless {:out dir} []))
          (p/then (fn [[result _lines]]
                    (is (= [] (:findings result)))
                    (is (= 0 (:exit-code result)))
                    (is (nil? (:max-severity result)))
                    (is (fs/existsSync (path/join dir "findings.json")))))
          (p/catch (fn [e]
                     (is (nil? e) "promise should not reject")))
          (p/finally (fn [_ _] (rm-rf dir) (done)))))))

(deftest run-headless-survives-probe-error
  (async done
    (let [dir (tmp-dir)
          probe-fns [fake-auth-probe failing-probe fake-deps-probe]]
      (-> (with-captured-stdout
            #(runner/run-headless {:out dir} probe-fns))
          (p/then (fn [[result _lines]]
                    (testing "one bad probe does not abort the run"
                      (is (= 2 (count (:findings result))))
                      (is (= :high (:max-severity result)))
                      (is (= 3 (:exit-code result))))))
          (p/catch (fn [e]
                     (is (nil? e) "promise should not reject")))
          (p/finally (fn [_ _] (rm-rf dir) (done)))))))

(defn- fake-response
  [{:keys [status url headers body]
    :or {status 200 headers {} body ""}}]
  (let [hdrs (js/Headers. (clj->js headers))]
    #js {:status status
         :url url
         :headers hdrs
         :text (fn [] (p/resolved body))}))

(defn- with-fetch-script [responder body-fn]
  (let [prev (http/set-fetch!
              (fn [url opts]
                (p/resolved (fake-response (assoc (responder url opts)
                                                  :url url)))))]
    (-> (p/do! (body-fn))
        (p/finally (fn [_ _] (http/set-fetch! prev))))))

(deftest bootstrap-injects-session-into-probe-config
  (async done
    (let [dir (tmp-dir)
          captured (atom nil)
          capture-probe (with-meta
                          (fn [cfg] (reset! captured cfg) (p/resolved []))
                          {:probe-name :capture})]
      (-> (with-fetch-script
            (fn [url _opts]
              (cond
                (str/includes? url "/api/csrf-token")
                {:status 200
                 :headers {"set-cookie" ["x-csrf-token=abc; Path=/"]}
                 :body "{\"token\":\"abc\"}"}

                (str/includes? url "/api/auth/login")
                {:status 200
                 :headers {"set-cookie" ["session_id=tok-xyz; Path=/"]}
                 :body "{\"user\":{\"id\":\"u-1\"}}"}

                :else {:status 200 :body ""}))
            #(with-captured-stdout
               (fn []
                 (runner/run-headless
                  {:out dir :target "http://api.test"}
                  [capture-probe]))))
          (p/then (fn [_]
                    (let [cfg @captured]
                      (testing "probe receives the original :target"
                        (is (= "http://api.test" (:target cfg))))
                      (testing "shared admin session jar is injected"
                        (is (some? (:session-jar cfg)))
                        (is (some? (get-in @(:session-jar cfg)
                                           ["api.test" "session_id"]))))
                      (testing "formatted admin Cookie header is injected"
                        (is (re-find #"session_id=tok-xyz"
                                     (or (:session-cookie cfg) ""))))
                      (testing "non-admin session jar is injected"
                        (is (some? (:non-admin-session-jar cfg)))
                        (is (some? (get-in @(:non-admin-session-jar cfg)
                                           ["api.test" "session_id"]))))
                      (testing "non-admin Cookie header is injected"
                        (is (re-find #"session_id=tok-xyz"
                                     (or (:non-admin-session-cookie cfg) "")))))))
          (p/catch (fn [e]
                     (is (nil? e) (str "runner rejected: " e))))
          (p/finally (fn [_ _] (rm-rf dir) (done)))))))

(deftest bootstrap-failure-warns-and-still-runs-probes
  (async done
    (let [dir (tmp-dir)
          captured (atom nil)
          orig-err (.-write js/process.stderr)
          err-buf (atom "")
          capture-probe (with-meta
                          (fn [cfg] (reset! captured cfg) (p/resolved []))
                          {:probe-name :capture})]
      (set! (.-write js/process.stderr)
            (fn [chunk & _] (swap! err-buf str chunk) true))
      (-> (with-fetch-script
            (fn [_url _opts]
              {:status 503 :body "down"})
            #(with-captured-stdout
               (fn []
                 (runner/run-headless
                  {:out dir :target "http://api.test"}
                  [capture-probe]))))
          (p/then (fn [_]
                    (testing "probe still runs with the original config"
                      (is (some? @captured))
                      (is (nil? (:session-jar @captured)))
                      (is (nil? (:non-admin-session-jar @captured))))
                    (testing "stderr carries both bootstrap-failed warnings"
                      (is (re-find #"shared-session bootstrap failed"
                                   @err-buf))
                      (is (re-find #"non-admin-session bootstrap failed"
                                   @err-buf)))))
          (p/catch (fn [e]
                     (is (nil? e) (str "runner rejected: " e))))
          (p/finally (fn [_ _]
                       (set! (.-write js/process.stderr) orig-err)
                       (rm-rf dir)
                       (done)))))))

(deftest run-tui-exists
  (testing "run-tui is a public 2-arity entry point"
    (is (fn? runner/run-tui))))

(deftest browser-filtered-findings
  (let [findings [auth-finding ws-finding deps-finding]]
    (testing ":all leaves every finding"
      (is (= 3 (count (browser/filtered-findings
                       findings
                       {:severity :all :category :all :query ""})))))
    (testing "severity filter narrows the list"
      (is (= [ws-finding]
             (browser/filtered-findings
              findings {:severity :critical :category :all :query ""}))))
    (testing "category filter narrows the list"
      (is (= [auth-finding]
             (browser/filtered-findings
              findings {:severity :all :category :auth :query ""}))))
    (testing "query matches title/description/endpoint case-insensitively"
      (is (= [deps-finding]
             (browser/filtered-findings
              findings {:severity :all :category :all :query "LODASH"})))
      (is (= [auth-finding]
             (browser/filtered-findings
              findings {:severity :all :category :all
                        :query "/api/documents"}))))
    (testing "results are sorted by severity desc"
      (let [out (browser/filtered-findings
                 findings {:severity :all :category :all :query ""})]
        (is (= :critical (:severity (first out))))
        (is (= :low (:severity (last out))))))))

(defmethod t/report [:cljs.test/default :end-run-tests] [m]
  (js/process.exit (if (or (pos? (:fail m)) (pos? (:error m))) 1 0)))

(run-tests 'shipshape.tui.runner-test)
