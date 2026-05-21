(ns shipshape.report.json
  (:require [shipshape.severity :as sev]
            [shipshape.report.common :as common]
            ["node:fs" :as fs]
            ["node:path" :as path]))

(defn build-report
  "Pure function that bundles findings with summary stats and run-level
   metadata. Findings are preserved verbatim. :generated-at is the build
   timestamp, distinct from each finding's :timestamp."
  [findings]
  (let [max-sev (sev/max-severity (map :severity findings))]
    {:generated-at (.toISOString (js/Date.))
     :findings-count (count findings)
     :severity-summary (common/severity-summary findings)
     :max-severity max-sev
     :exit-code (sev/exit-code max-sev)
     :findings (vec findings)}))

(defn generate-json-report
  "Writes a pretty-printed JSON report to <output-dir>/findings.json. Creates
   the directory if missing. Synchronous; returns the absolute file path."
  [findings output-dir]
  (let [resolved (common/ensure-dir! output-dir)
        out-path (path/join resolved "findings.json")
        report (build-report findings)
        json-str (.stringify js/JSON (clj->js report) nil 2)]
    (fs/writeFileSync out-path json-str)
    out-path))
