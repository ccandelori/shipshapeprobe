(ns shipshape.probes.deps-test
  (:require ["node:fs" :as fs]
            ["node:os" :as os]
            ["node:path" :as path]
            [clojure.test :as t :refer [async deftest is testing run-tests]]
            [promesa.core :as p]
            [shipshape.finding :as f]
            [shipshape.probes.deps :as deps]))

(defn- mktempdir [prefix]
  (fs/mkdtempSync (path/join (os/tmpdir) prefix)))

(defn- write [file-path contents]
  (fs/mkdirSync (path/dirname file-path) #js {:recursive true})
  (fs/writeFileSync file-path contents))

(defn- read-fixture []
  (let [p (path/resolve "test/fixtures/npm-audit-sample.json")
        raw (fs/readFileSync p "utf8")]
    (js->clj (.parse js/JSON raw) :keywordize-keys true)))

(deftest detect-audit-cmd-by-lockfile
  (testing "npm lockfile -> npm audit"
    (let [dir (mktempdir "shipshape-deps-npm-")]
      (write (path/join dir "package-lock.json") "{}")
      (is (= "npm audit --json" (deps/detect-audit-cmd dir)))))
  (testing "pnpm lockfile -> pnpm audit"
    (let [dir (mktempdir "shipshape-deps-pnpm-")]
      (write (path/join dir "pnpm-lock.yaml") "lockfileVersion: 6\n")
      (is (= "pnpm audit --json" (deps/detect-audit-cmd dir)))))
  (testing "yarn lockfile -> yarn audit"
    (let [dir (mktempdir "shipshape-deps-yarn-")]
      (write (path/join dir "yarn.lock") "")
      (is (= "yarn audit --json" (deps/detect-audit-cmd dir)))))
  (testing "no lockfile -> default pnpm"
    (let [dir (mktempdir "shipshape-deps-none-")]
      (is (= "pnpm audit --json" (deps/detect-audit-cmd dir))))))

(deftest parse-vulnerabilities-normalises-fixture
  (let [parsed (deps/parse-vulnerabilities (read-fixture))]
    (testing "returns one entry per vulnerability in fixture"
      (is (= 3 (count parsed))))
    (testing "severities are normalised to shipshape keywords"
      (let [by-name (into {} (map (juxt :name :severity) parsed))]
        (is (= :critical (get by-name "ws")))
        (is (= :high (get by-name "lodash")))
        (is (= :medium (get by-name "minimist")))))
    (testing "captures version range and fix availability"
      (let [lodash (first (filter #(= "lodash" (:name %)) parsed))]
        (is (= "<4.17.12" (:version-range lodash)))
        (is (map? (:fix-available lodash)))
        (is (= "4.17.21" (-> lodash :fix-available :version)))))))

(deftest parse-vulnerabilities-handles-empty
  (testing "empty vulnerabilities map -> empty seq"
    (is (empty? (deps/parse-vulnerabilities {:vulnerabilities {}}))))
  (testing "missing key -> empty seq"
    (is (empty? (deps/parse-vulnerabilities {})))))

(deftest parse-vulnerabilities-pnpm-advisory-shape
  (testing "npm v6 / pnpm :advisories shape normalises into the same map"
    (let [audit {:advisories
                 {:1118928
                  {:module_name "protobufjs"
                   :severity "high"
                   :vulnerable_versions "<=7.5.5"
                   :patched_versions ">=7.5.6"
                   :title "Code generation gadget after prototype pollution"
                   :url "https://github.com/advisories/GHSA-75px-5xx7-5xc7"
                   :findings [{:version "7.5.4"
                               :paths [".>testcontainers>dockerode>protobufjs"]}]}}}
          parsed (deps/parse-vulnerabilities audit)
          v (first parsed)]
      (is (= 1 (count parsed)))
      (is (= "protobufjs" (:name v)))
      (is (= :high (:severity v)))
      (is (= "<=7.5.5" (:version-range v)))
      (is (map? (:fix-available v)))
      (is (= ">=7.5.6" (-> v :fix-available :version)))
      (is (= [".>testcontainers>dockerode>protobufjs"] (:paths v))))))

(deftest identify-affected-features-finds-imports
  (let [root (mktempdir "shipshape-deps-src-")]
    (write (path/join root "api" "src" "app.ts")
           "import express from 'express';\nimport { ws } from 'ws';\n")
    (write (path/join root "web" "src" "components" "Button.tsx")
           "import React from 'react';\nimport _ from 'lodash';\n")
    (write (path/join root "shared" "src" "types.ts")
           "import { z } from 'zod';\n")
    (write (path/join root "api" "src" "db" "client.ts")
           "const lodash = require('lodash');\n")
    (write (path/join root "api" "node_modules" "junk.ts")
           "import 'lodash';\n")
    (testing "lodash detected in backend and frontend"
      (let [features (deps/identify-affected-features "lodash" root)]
        (is (= #{"backend" "frontend"} (set features)))))
    (testing "ws only in backend"
      (is (= ["backend"] (deps/identify-affected-features "ws" root))))
    (testing "zod only in shared types"
      (is (= ["shared types"] (deps/identify-affected-features "zod" root))))
    (testing "unused package yields empty"
      (is (empty? (deps/identify-affected-features "left-pad" root))))))

(deftest vuln->finding-produces-valid-finding
  (let [parsed (deps/parse-vulnerabilities (read-fixture))
        ws-vuln (first (filter #(= "ws" (:name %)) parsed))
        finding (deps/vuln->finding ws-vuln ["backend"] "/tmp/ship" "pnpm audit --json")]
    (testing "shipshape.finding considers it valid"
      (is (f/valid? finding)))
    (testing "category and severity flow through"
      (is (= :deps (:category finding)))
      (is (= :critical (:severity finding))))
    (testing "title names the package"
      (is (= "Vulnerable dependency: ws" (:title finding))))
    (testing "repro vector contains cd and audit command"
      (is (vector? (:repro finding)))
      (is (= 3 (count (:repro finding))))
      (is (= "cd /tmp/ship" (first (:repro finding))))
      (is (= "pnpm audit --json" (second (:repro finding)))))
    (testing "evidence carries advisory id and features"
      (is (= ["backend"] (-> finding :evidence :features)))
      (is (some #(re-find #"GHSA-" %) (-> finding :evidence :advisories))))))

(deftest run-probe-no-ship-dir-returns-info
  (testing "missing ship-dir -> one :info finding"
    (async done
      (-> (deps/run-probe {:ship-dir "/definitely/does/not/exist/shipshapesec-test"})
          (p/then (fn [findings]
                    (is (= 1 (count findings)))
                    (let [f (first findings)]
                      (is (= :info (:severity f)))
                      (is (= :deps (:category f))))
                    (done)))
          (p/catch (fn [e]
                     (is (nil? e) "run-probe should not throw for missing ship-dir")
                     (done)))))))

(deftest run-probe-end-to-end-with-mocked-audit
  (testing "fixture audit json -> only high+critical become findings"
    (async done
      (let [root (mktempdir "shipshape-deps-e2e-")
            original-run-audit deps/run-audit
            fixture (read-fixture)]
        (write (path/join root "package.json") "{\"name\":\"fake\"}")
        (write (path/join root "pnpm-lock.yaml") "lockfileVersion: 6\n")
        (write (path/join root "api" "src" "ws.ts")
               "import WebSocket from 'ws';\nimport _ from 'lodash';\n")
        (write (path/join root "web" "src" "util.ts")
               "import _ from 'lodash';\n")
        (set! deps/run-audit (fn [_ _] (p/resolved fixture)))
        (-> (deps/run-probe {:ship-dir root})
            (p/then (fn [findings]
                      (set! deps/run-audit original-run-audit)
                      (is (= 2 (count findings))
                          "filters out :medium (minimist), keeps high+critical")
                      (let [by-title (into {} (map (juxt :title identity) findings))
                            ws-f (get by-title "Vulnerable dependency: ws")
                            ld-f (get by-title "Vulnerable dependency: lodash")]
                        (is (= :critical (:severity ws-f)))
                        (is (= ["backend"] (-> ws-f :evidence :features)))
                        (is (= :high (:severity ld-f)))
                        (is (= #{"backend" "frontend"}
                               (set (-> ld-f :evidence :features)))))
                      (is (every? f/valid? findings))
                      (done)))
            (p/catch (fn [e]
                       (set! deps/run-audit original-run-audit)
                       (is (nil? e) (str "run-probe threw: " (.-message e)))
                       (done))))))))

(deftest run-probe-audit-failure-becomes-medium
  (testing "audit rejection -> one :medium finding describing the failure"
    (async done
      (let [root (mktempdir "shipshape-deps-fail-")
            original-run-audit deps/run-audit]
        (write (path/join root "pnpm-lock.yaml") "lockfileVersion: 6\n")
        (set! deps/run-audit
              (fn [_ _]
                (p/rejected (ex-info "boom"
                                     {:stderr "network unreachable"
                                      :exit 1
                                      :error "boom"}))))
        (-> (deps/run-probe {:ship-dir root})
            (p/then (fn [findings]
                      (set! deps/run-audit original-run-audit)
                      (is (= 1 (count findings)))
                      (let [f (first findings)]
                        (is (= :medium (:severity f)))
                        (is (= :deps (:category f)))
                        (is (re-find #"could not run" (:title f))))
                      (done)))
            (p/catch (fn [e]
                       (set! deps/run-audit original-run-audit)
                       (is (nil? e) (str "run-probe threw: " (.-message e)))
                       (done))))))))

(-> (run-tests 'shipshape.probes.deps-test)
    (.then (fn [report]
             (let [error (:error report)
                   fail  (:fail report)]
               (js/process.exit (if (or (pos? error) (pos? fail)) 1 0))))))
