(ns shipshape.core-test
  (:require ["node:fs" :as fs]
            ["node:os" :as os]
            ["node:path" :as path]
            [clojure.test :as t :refer [deftest is testing run-tests]]
            [shipshape.severity :as sev]
            [shipshape.finding :as f]
            [shipshape.config :as cfg]))

(defn- tmp-file [suffix]
  (path/join (os/tmpdir)
             (str "shipshapesec-cfg-" (js/Date.now) "-" (rand-int 1e9) suffix)))

(deftest severity-exit-codes
  (testing "every level maps to a positive exit code"
    (is (= 1 (sev/exit-code :info)))
    (is (= 1 (sev/exit-code :low)))
    (is (= 2 (sev/exit-code :medium)))
    (is (= 3 (sev/exit-code :high)))
    (is (= 4 (sev/exit-code :critical))))
  (testing "nil and unknown collapse to 0"
    (is (= 0 (sev/exit-code nil)))
    (is (= 0 (sev/exit-code :bogus)))))

(deftest severity-max
  (testing "picks the highest severity"
    (is (= :critical (sev/max-severity [:low :high :critical :medium])))
    (is (= :medium (sev/max-severity [:low :medium])))
    (is (= :info (sev/max-severity [:info]))))
  (testing "filters out invalid entries"
    (is (= :high (sev/max-severity [:high :bogus]))))
  (testing "empty/all-invalid returns nil"
    (is (nil? (sev/max-severity [])))
    (is (nil? (sev/max-severity [:bogus :nope])))))

(deftest finding-validate-rejects-missing
  (testing "missing required keys are reported"
    (let [errors (f/validate {:title "x"})]
      (is (some? errors))
      (is (contains? (set (:missing errors)) :category))
      (is (contains? (set (:missing errors)) :severity))
      (is (contains? (set (:missing errors)) :description))))
  (testing "unknown severity flagged"
    (is (some? (:severity (f/validate {:category :auth
                                       :title "x"
                                       :description "y"
                                       :severity :gigantic})))))
  (testing "unknown category flagged"
    (is (some? (:category (f/validate {:category :bogus
                                       :title "x"
                                       :description "y"
                                       :severity :high}))))))

(deftest finding-make-finding
  (testing "valid input produces a complete finding"
    (let [fnd (f/make-finding {:category :auth
                               :title "Test"
                               :severity :high
                               :description "desc"
                               :endpoint "/api/x"
                               :repro ["step 1"]})]
      (is (f/valid? fnd))
      (is (string? (:id fnd)))
      (is (string? (:timestamp fnd)))
      (is (= :high (:severity fnd)))
      (is (= ["step 1"] (:repro fnd)))))
  (testing "invalid input throws"
    (is (thrown? :default (f/make-finding {:title "no category"})))))

(deftest config-parse-defaults
  (testing "no args returns defaults with no errors"
    (let [{:keys [config errors]} (cfg/parse-args [])]
      (is (empty? errors))
      (is (= cfg/default-config config)))))

(deftest config-parse-flags
  (testing "value flags consume the next arg"
    (let [{:keys [config errors]} (cfg/parse-args ["--target" "http://x" "--ws" "ws://y"])]
      (is (empty? errors))
      (is (= "http://x" (:target config)))
      (is (= "ws://y" (:ws config)))))
  (testing "bool flags toggle true"
    (let [{:keys [config]} (cfg/parse-args ["--headless"])]
      (is (true? (:headless config)))))
  (testing "-h alias maps to --help"
    (let [{:keys [config]} (cfg/parse-args ["-h"])]
      (is (true? (:help config)))))
  (testing "--only parses comma list to keyword set"
    (let [{:keys [config]} (cfg/parse-args ["--only" "auth,websocket, static-review"])]
      (is (= #{:auth :websocket :static-review} (:only config))))))

(deftest config-parse-errors
  (testing "unknown flag is reported"
    (let [{:keys [errors]} (cfg/parse-args ["--banana"])]
      (is (seq errors))
      (is (some #(re-find #"unknown" %) errors))))
  (testing "missing value is reported"
    (let [{:keys [errors]} (cfg/parse-args ["--target"])]
      (is (seq errors))
      (is (some #(re-find #"missing value" %) errors)))))

(deftest parse-args-2-arity-uses-base
  (testing "value from base persists when no CLI flag overrides it"
    (let [base (assoc cfg/default-config :target "http://from-base")
          {:keys [config]} (cfg/parse-args [] base)]
      (is (= "http://from-base" (:target config)))))
  (testing "CLI flag overrides base value"
    (let [base (assoc cfg/default-config :target "http://from-base")
          {:keys [config]} (cfg/parse-args ["--target" "http://from-cli"] base)]
      (is (= "http://from-cli" (:target config))))))

(deftest load-dotfile-missing-returns-nil
  (let [p (tmp-file ".json")]
    (is (nil? (cfg/load-dotfile p)))))

(deftest save-then-load-roundtrips
  (let [p (tmp-file ".json")
        original {:target "http://r"
                  :ws "ws://r"
                  :ship-dir "/tmp/ship"
                  :out "./reports"
                  :only #{:auth :deps}
                  :login "user:pw"
                  :non-admin-login "alice:pw"}]
    (try
      (is (true? (cfg/save-dotfile! original p)))
      (let [loaded (cfg/load-dotfile p)]
        (testing "persisted fields round-trip"
          (is (= "http://r" (:target loaded)))
          (is (= "ws://r" (:ws loaded)))
          (is (= "/tmp/ship" (:ship-dir loaded)))
          (is (= "./reports" (:out loaded))))
        (testing ":only is decoded back to a keyword set"
          (is (= #{:auth :deps} (:only loaded))))
        (testing "credentials are not persisted"
          (is (not (contains? loaded :login)))
          (is (not (contains? loaded :non-admin-login)))))
      (finally
        (when (fs/existsSync p) (fs/unlinkSync p))))))

(deftest load-dotfile-malformed-returns-nil
  (let [p (tmp-file ".json")
        orig-err (.-write js/process.stderr)
        err-buf (atom "")]
    (set! (.-write js/process.stderr)
          (fn [chunk & _] (swap! err-buf str chunk) true))
    (try
      (fs/writeFileSync p "not-json-at-all")
      (is (nil? (cfg/load-dotfile p)))
      (is (re-find #"failed to read" @err-buf))
      (finally
        (set! (.-write js/process.stderr) orig-err)
        (when (fs/existsSync p) (fs/unlinkSync p))))))

(deftest save-dotfile-respects-only-empty
  (testing "config without :only doesn't blow up on save/load"
    (let [p (tmp-file ".json")]
      (try
        (is (true? (cfg/save-dotfile! {:target "http://x"} p)))
        (let [loaded (cfg/load-dotfile p)]
          (is (= "http://x" (:target loaded)))
          (is (not (contains? loaded :only))))
        (finally
          (when (fs/existsSync p) (fs/unlinkSync p)))))))

(deftest dotfile-path-respects-env-var
  (let [old-env (.-SHIPSHAPESEC_CONFIG js/process.env)]
    (try
      (set! (.-SHIPSHAPESEC_CONFIG js/process.env) "/tmp/override.json")
      (is (= "/tmp/override.json" (cfg/dotfile-path)))
      (finally
        (if old-env
          (set! (.-SHIPSHAPESEC_CONFIG js/process.env) old-env)
          (js-delete js/process.env "SHIPSHAPESEC_CONFIG"))))))

(let [{:keys [error fail]} (run-tests 'shipshape.core-test)]
  (js/process.exit (if (or (pos? error) (pos? fail)) 1 0)))
