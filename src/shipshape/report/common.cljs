(ns shipshape.report.common
  (:require ["node:fs" :as fs]
            ["node:path" :as path]
            [clojure.string :as str]
            [shipshape.severity :as sev]))

(def category-labels
  {:auth "Auth & Session"
   :websocket "WebSocket"
   :input "Input Sanitization"
   :deps "Dependencies"
   :static-review "Static Review"})

(defn severity-summary
  "Counts findings per severity level. Always returns a map with all five
   severities, even when zero."
  [findings]
  (let [base (zipmap sev/levels (repeat 0))]
    (reduce (fn [acc f]
              (let [s (:severity f)]
                (if (sev/valid? s)
                  (update acc s inc)
                  acc)))
            base
            findings)))

(defn sort-by-severity-desc
  "Sorts findings by severity rank descending; stable on ties."
  [findings]
  (sort-by (fn [f] (- (or (sev/rank (:severity f)) -1))) findings))

(defn ensure-dir!
  "Creates dir (recursive) if missing. Returns the absolute path."
  [dir]
  (when-not (fs/existsSync dir)
    (fs/mkdirSync dir #js {:recursive true}))
  (path/resolve dir))

(defn matches?
  "Case-insensitive substring match against the joined :title and :description
   of a finding. Used to triage static-review findings into deliverable rows."
  [finding needle]
  (let [haystack (str/lower-case (str (:title finding) " " (:description finding)))]
    (str/includes? haystack (str/lower-case needle))))
