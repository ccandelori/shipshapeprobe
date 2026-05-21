(ns shipshape.report.markdown
  "Renders findings to a Markdown audit report.

   Static-review subcategorization heuristic: the spec's deliverable table
   wants rows for CORS/CSP, secrets exposure, rate-limiting, and verbose
   errors, but findings only carry a coarse :category of :static-review. We
   route each :static-review finding to a deliverable row by case-insensitive
   substring match against (str :title \" \" :description):

     - \"csp\" or \"cors\"      -> CORS/CSP misconfiguration
     - \"secret\"               -> Secrets exposure risk
     - \"rate\"                 -> Rate limiting absent on endpoints
     - \"error\" or \"verbose\"  -> Verbose error leakage

   A finding may surface in multiple rows if its text matches multiple
   needles; this is intentional so nothing is silently dropped."
  (:require [clojure.string :as str]
            [shipshape.severity :as sev]
            [shipshape.report.common :as common]
            ["node:fs" :as fs]
            ["node:path" :as path]))

(defn- sev-label [s]
  (if s (str/upper-case (name s)) "n/a"))

(defn severity-summary-table
  "Markdown table of counts per severity, ordered critical -> info."
  [findings]
  (let [summary (common/severity-summary findings)
        rows (for [s (reverse sev/levels)]
               (str "| " (sev-label s) " | " (get summary s 0) " |"))]
    (str/join "\n"
              (concat ["| Severity | Count |"
                       "| --- | --- |"]
                      rows))))

(defn- findings-of [findings category]
  (filter #(= category (:category %)) findings))

(defn- list-with-severity [findings]
  (if (empty? findings)
    "None"
    (->> findings
         (common/sort-by-severity-desc)
         (map (fn [f] (str (:title f) " (" (sev-label (:severity f)) ")")))
         (str/join "; "))))

(defn- cve-row [findings]
  (let [dep-findings (findings-of findings :deps)
        high-crit (filter #(#{:high :critical} (:severity %)) dep-findings)]
    (if (empty? high-crit)
      "0"
      (str "Count: " (count high-crit) " — "
           (str/join "; " (map :title high-crit))))))

(defn- yes-no-row [findings needles]
  (let [statics (findings-of findings :static-review)
        matches (filter (fn [f] (some #(common/matches? f %) needles)) statics)]
    (if (empty? matches)
      "No"
      (str "Yes — " (list-with-severity matches)))))

(defn- rate-limit-row [findings]
  (let [statics (findings-of findings :static-review)
        matches (filter #(common/matches? % "rate") statics)]
    (if (empty? matches)
      "None observed"
      (->> matches
           (common/sort-by-severity-desc)
           (map (fn [f]
                  (let [ep (:endpoint f)]
                    (if ep
                      (str ep " (" (sev-label (:severity f)) ")")
                      (str (:title f) " (" (sev-label (:severity f)) ")")))))
           (str/join "; ")))))

(defn metrics-table
  "The audit-deliverable metrics table mandated by the shipshapesec spec.
   Always emits all nine rows even when the underlying counts are zero."
  [findings]
  (let [auth-list (list-with-severity (findings-of findings :auth))
        ws-list (list-with-severity (findings-of findings :websocket))
        input-list (list-with-severity (findings-of findings :input))
        cves (cve-row findings)
        cors-csp (yes-no-row findings ["csp" "cors"])
        secrets (yes-no-row findings ["secret"])
        rate-row (rate-limit-row findings)
        verbose (yes-no-row findings ["verbose" "error"])
        rows [["Security probe tool" "Runnable: Yes"]
              ["Auth/session vulnerabilities" auth-list]
              ["WebSocket validation failures" ws-list]
              ["Input sanitization failures" input-list]
              ["High/Critical CVEs in dependencies" cves]
              ["CORS/CSP misconfiguration" cors-csp]
              ["Secrets exposure risk" secrets]
              ["Rate limiting absent on endpoints" rate-row]
              ["Verbose error leakage" verbose]]]
    (str/join "\n"
              (concat ["| Metric | Result |"
                       "| --- | --- |"]
                      (map (fn [[k v]] (str "| " k " | " v " |")) rows)))))

(defn- numbered-list [steps]
  (->> steps
       (map-indexed (fn [i s] (str (inc i) ". " s)))
       (str/join "\n")))

(defn finding->md
  "Per-finding markdown section. Includes title, metadata line, optional
   endpoint, description, repro steps, evidence (as a fenced code block),
   and recommendation."
  [{:keys [title severity category endpoint description repro evidence recommendation]}]
  (let [meta-line (str "**Severity:** " (sev-label severity)
                       " | **Category:** " (name category))
        parts (cond-> [(str "### " title)
                       meta-line]
                endpoint (conj (str "**Endpoint:** `" endpoint "`"))
                description (conj (str "**Description:** " description))
                (seq repro) (conj "**Reproduction:**" (numbered-list repro))
                evidence (conj "**Evidence:**" (str "```\n" evidence "\n```"))
                recommendation (conj (str "**Recommendation:** " recommendation)))]
    (str/join "\n\n" parts)))

(defn- group-section [category findings]
  (let [in-cat (findings-of findings category)]
    (when (seq in-cat)
      (let [header (str "## " (get common/category-labels category (name category)))
            body (->> in-cat
                      (common/sort-by-severity-desc)
                      (map finding->md)
                      (str/join "\n\n---\n\n"))]
        (str header "\n\n" body)))))

(defn build-md
  "Renders the full markdown report: title, generation timestamp, severity
   summary, deliverable metrics table, and per-finding sections grouped by
   category (severity desc within each)."
  [findings]
  (let [now (.toISOString (js/Date.))
        sections (keep #(group-section % findings)
                       [:auth :websocket :input :deps :static-review])
        header [(str "# shipshapesec Audit Report")
                ""
                (str "_Generated: " now "_")
                ""
                (str "**Findings:** " (count findings))
                ""
                "## Severity Summary"
                ""
                (severity-summary-table findings)
                ""
                "## Audit Deliverable Metrics"
                ""
                (metrics-table findings)
                ""
                "## Findings"
                ""]]
    (str (str/join "\n" header)
         (if (seq sections)
           (str/join "\n\n" sections)
           "_No findings._")
         "\n")))

(defn generate-md-report
  "Writes the markdown report to <output-dir>/findings.md. Creates the
   directory if missing. Synchronous; returns the absolute file path."
  [findings output-dir]
  (let [resolved (common/ensure-dir! output-dir)
        out-path (path/join resolved "findings.md")
        body (build-md findings)]
    (fs/writeFileSync out-path body)
    out-path))
