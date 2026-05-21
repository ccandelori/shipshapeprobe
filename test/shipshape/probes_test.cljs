(ns shipshape.probes-test
  (:require [clojure.test :as t :refer [deftest is testing run-tests]]
            [shipshape.probes :as probes]))

(deftest registry-complete
  (testing "every finding category has an entry"
    (is (= #{:auth :websocket :input :deps :static-review}
           (set (keys probes/registry))))))

(deftest registry-probe-fns-tagged
  (testing "every entry carries :probe-name metadata matching its key"
    (doseq [[k probe-fn] probes/registry]
      (is (= k (:probe-name (meta probe-fn)))
          (str "probe " k " should have :probe-name meta " k)))))

(deftest select-no-filter-returns-all
  (testing "nil or empty :only returns all probes in display order"
    (is (= 5 (count (probes/select nil))))
    (is (= 5 (count (probes/select #{}))))
    (is (= 5 (count (probes/select []))))))

(deftest select-with-filter
  (testing "selecting a subset returns only those probes"
    (let [picked (probes/select #{:auth :deps})
          names (map (comp :probe-name meta) picked)]
      (is (= 2 (count picked)))
      (is (= #{:auth :deps} (set names))))))

(deftest select-preserves-display-order
  (testing "auth is first, static-review is last in default order"
    (let [names (mapv (comp :probe-name meta) (probes/select nil))]
      (is (= :auth (first names)))
      (is (= :static-review (last names))))))

(deftest select-ignores-unknown
  (testing "unknown keys in :only are silently dropped from select"
    (let [picked (probes/select #{:auth :nonexistent})
          names (map (comp :probe-name meta) picked)]
      (is (= [:auth] (vec names))))))

(deftest unknown-keys-reports
  (testing "returns the keys that are not in the registry"
    (is (= [] (probes/unknown-keys nil)))
    (is (= [] (probes/unknown-keys #{})))
    (is (= [] (probes/unknown-keys #{:auth :deps})))
    (is (= [:bogus] (probes/unknown-keys #{:auth :bogus})))
    (is (= #{:bogus :nope}
           (set (probes/unknown-keys #{:auth :bogus :nope}))))))

(deftest known-categories-stable
  (testing "known-categories returns the display order seq"
    (let [cats (probes/known-categories)]
      (is (= 5 (count cats)))
      (is (= :auth (first cats)))
      (is (= :static-review (last cats))))))

(let [{:keys [error fail]} (run-tests 'shipshape.probes-test)]
  (js/process.exit (if (or (pos? error) (pos? fail)) 1 0)))
