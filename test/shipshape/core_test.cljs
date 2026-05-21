(ns shipshape.core-test
  (:require [clojure.test :as t :refer [deftest is testing run-tests]]
            [shipshape.severity :as sev]
            [shipshape.finding :as f]
            [shipshape.config :as cfg]))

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

(let [{:keys [error fail]} (run-tests 'shipshape.core-test)]
  (js/process.exit (if (or (pos? error) (pos? fail)) 1 0)))
