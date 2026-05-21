(ns shipshape.probes.deps
  (:require ["node:child_process" :as cp]
            ["node:fs" :as fs]
            ["node:path" :as path]
            [clojure.string :as str]
            [promesa.core :as p]
            [shipshape.finding :as f]
            [shipshape.severity :as sev]))

(def ^:private severity-map
  {"info"      :info
   "low"       :low
   "moderate"  :medium
   "medium"    :medium
   "high"      :high
   "critical"  :critical})

(def ^:private reportable-severities #{:high :critical})

(def ^:private feature-prefixes
  [["api/"    "backend"]
   ["web/"    "frontend"]
   ["shared/" "shared types"]])

(def ^:private source-skip-dirs
  #{"node_modules" "dist" "build" "coverage" ".git" "uploads"
    "dev-dist" ".turbo" ".next" ".cache"})

(def ^:private source-file-exts
  #{".ts" ".tsx" ".js" ".jsx" ".mjs" ".cjs"})

(defn- file-exists? [p]
  (try (fs/existsSync p) (catch :default _ false)))

(defn detect-audit-cmd
  "Returns the audit command string to run in ship-dir, based on which lockfile
   is present. Defaults to 'pnpm audit --json' if no lockfile is found because
   pnpm is the Ship app's chosen package manager."
  [ship-dir]
  (cond
    (file-exists? (path/join ship-dir "package-lock.json")) "npm audit --json"
    (file-exists? (path/join ship-dir "pnpm-lock.yaml"))    "pnpm audit --json"
    (file-exists? (path/join ship-dir "yarn.lock"))         "yarn audit --json"
    :else                                                   "pnpm audit --json"))

(defn run-audit
  "Runs the audit command in ship-dir and resolves to parsed JSON. Audit tools
   exit non-zero when vulnerabilities are found; that is normal and we still
   parse stdout. Rejects only when stdout is empty or unparseable."
  [ship-dir audit-cmd]
  (p/create
    (fn [resolve reject]
      (cp/exec audit-cmd
               #js {:cwd ship-dir
                    :maxBuffer (* 16 1024 1024)}
               (fn [err stdout stderr]
                 (let [out (some-> stdout .toString)]
                   (if (and out (pos? (count (str/trim out))))
                     (try
                       (resolve (js->clj (.parse js/JSON out) :keywordize-keys true))
                       (catch :default parse-err
                         (reject (ex-info "audit output is not valid JSON"
                                          {:stderr (some-> stderr .toString)
                                           :exit (some-> err .-code)
                                           :parse-error (.-message parse-err)}))))
                     (reject (ex-info "audit produced no output"
                                      {:stderr (some-> stderr .toString)
                                       :exit (some-> err .-code)
                                       :error (some-> err .-message)})))))))))

(defn- normalize-via [via-entry]
  (cond
    (string? via-entry) {:name via-entry}
    (map? via-entry)    via-entry
    :else               nil))

(defn- ghsa-from-url [url]
  (when (string? url)
    (second (re-find #"(GHSA-[a-z0-9-]+)" url))))

(defn- collect-via-ids [via]
  (->> via
       (map normalize-via)
       (keep (fn [v]
               (or (ghsa-from-url (:url v)) (:title v))))
       (remove nil?)
       distinct
       vec))

(defn- parse-npm-v7-vulns
  "Handles the npm v7+ shape: {:vulnerabilities {<pkg> {:name :severity :via
   :range :fixAvailable :nodes}}}."
  [audit-json]
  (->> (vals (:vulnerabilities audit-json))
       (keep (fn [v]
               (when-let [sev (get severity-map (:severity v))]
                 {:name          (:name v)
                  :severity      sev
                  :version-range (:range v)
                  :fix-available (:fixAvailable v)
                  :via           (:via v)
                  :paths         (vec (:nodes v))})))
       (filter :name)))

(defn- parse-pnpm-advisories
  "Handles the npm v6 / pnpm shape: {:advisories {<id> {:module_name :severity
   :vulnerable_versions :patched_versions :title :url :findings [{:paths}]}}}.
   :patched_versions populated implies a fix is available."
  [audit-json]
  (->> (vals (:advisories audit-json))
       (keep (fn [adv]
               (when-let [sev (get severity-map (:severity adv))]
                 (let [paths (->> (:findings adv)
                                  (mapcat :paths)
                                  vec)
                       patched (:patched_versions adv)
                       has-fix? (and (string? patched)
                                     (not= "" patched)
                                     (not= "<0.0.0" patched))]
                   {:name          (:module_name adv)
                    :severity      sev
                    :version-range (:vulnerable_versions adv)
                    :fix-available (if has-fix?
                                     {:name (:module_name adv)
                                      :version patched
                                      :isSemVerMajor false}
                                     false)
                    :via           [{:title (:title adv)
                                     :url   (:url adv)}]
                    :paths         paths}))))
       (filter :name)))

(defn parse-vulnerabilities
  "Reads audit JSON and returns a seq of normalised vulnerability maps:
   {:name :severity :version-range :fix-available :via :paths}.
   Supports npm v7+ (:vulnerabilities map shape) and the npm v6 / pnpm
   (:advisories map shape). Severity is a shipshape.severity keyword.
   Entries with unknown severities are dropped, not raised."
  [audit-json]
  (cond
    (seq (:vulnerabilities audit-json)) (parse-npm-v7-vulns audit-json)
    (seq (:advisories audit-json))      (parse-pnpm-advisories audit-json)
    :else                               []))

(defn- list-source-files [dir]
  (when (file-exists? dir)
    (let [entries (try (fs/readdirSync dir #js {:withFileTypes true})
                       (catch :default _ #js []))]
      (mapcat
        (fn [entry]
          (let [name (.-name entry)
                full (path/join dir name)]
            (cond
              (.isDirectory entry)
              (if (contains? source-skip-dirs name)
                []
                (list-source-files full))

              (.isFile entry)
              (let [ext (path/extname name)]
                (if (contains? source-file-exts ext)
                  [full]
                  []))

              :else [])))
        entries))))

(defn- file-mentions-pkg? [file-path pkg-name]
  (try
    (let [contents (fs/readFileSync file-path "utf8")
          ;; match: from 'pkg', from "pkg/x", require('pkg'), require("pkg/x")
          escaped (str/replace pkg-name #"[.*+?^${}()|\[\]\\]" "\\\\$&")
          pattern (re-pattern (str "(?:from\\s+|require\\(\\s*)['\"]"
                                   escaped
                                   "(?:/[^'\"]*)?['\"]"))]
      (boolean (re-find pattern contents)))
    (catch :default _ false)))

(defn- path->feature [root file-path]
  (let [rel (path/relative root file-path)]
    (some (fn [[prefix label]]
            (when (str/starts-with? rel prefix) label))
          feature-prefixes)))

(defn identify-affected-features
  "Greps the Ship workspaces (api/, web/, shared/) for files that import the
   given package. Returns a distinct vector of feature labels."
  [pkg-name ship-dir]
  (let [roots (->> feature-prefixes
                   (map first)
                   (map #(path/join ship-dir %))
                   (filter file-exists?))
        files (mapcat list-source-files roots)]
    (->> files
         (filter #(file-mentions-pkg? % pkg-name))
         (keep #(path->feature ship-dir %))
         distinct
         vec)))

(defn- describe-via [via]
  (let [ids (collect-via-ids via)]
    (if (seq ids)
      (str " (advisory: " (str/join ", " ids) ")")
      "")))

(defn- describe-fix [fix-available]
  (cond
    (map? fix-available)
    (str "Fix available: " (:name fix-available)
         "@" (:version fix-available)
         (when (:isSemVerMajor fix-available) " (major upgrade)"))

    (true? fix-available)
    "Fix available via package manager update"

    :else
    "No fix currently available"))

(defn vuln->finding
  "Builds a deps-category finding from a normalised vulnerability and a vector
   of affected feature labels."
  [vuln features ship-dir audit-cmd]
  (let [pkg          (:name vuln)
        sev          (:severity vuln)
        range-str    (or (:version-range vuln) "unknown")
        via-desc     (describe-via (:via vuln))
        fix-desc     (describe-fix (:fix-available vuln))
        features-str (if (seq features)
                       (str "Affected features: " (str/join ", " features) ".")
                       "Affected features: not detected in api/, web/, or shared/ source trees.")
        description  (str "Vulnerable dependency " pkg " " range-str via-desc ". "
                          fix-desc ". " features-str)
        recommendation (cond
                         (map? (:fix-available vuln))
                         (str "Upgrade " pkg " to "
                              (:version (:fix-available vuln)) " or later.")
                         (true? (:fix-available vuln))
                         (str "Run the package manager's audit fix to update "
                              pkg ".")
                         :else
                         (str "Pin or replace " pkg " until a patched version "
                              "is released."))]
    (f/make-finding
      {:category    :deps
       :title       (str "Vulnerable dependency: " pkg)
       :severity    sev
       :description description
       :repro       [(str "cd " ship-dir)
                     audit-cmd
                     (str "Look for entries under \"" pkg "\"")]
       :evidence    {:package       pkg
                     :version-range range-str
                     :fix-available (:fix-available vuln)
                     :advisories    (collect-via-ids (:via vuln))
                     :features      features}
       :recommendation recommendation})))

(defn- info-no-ship-dir [ship-dir]
  (f/make-finding
    {:category    :deps
     :title       "Ship workspace not found"
     :severity    :info
     :description (str "deps probe skipped: ship-dir " (pr-str ship-dir)
                       " does not exist. Pass --ship-dir to point at the "
                       "Ship repository checkout.")
     :recommendation "Set --ship-dir to the path of the Ship repo checkout."}))

(defn- medium-audit-failed [err audit-cmd ship-dir]
  (let [data (ex-data err)
        msg  (or (:error data) (.-message err) "unknown error")]
    (f/make-finding
      {:category    :deps
       :title       "Dependency audit could not run"
       :severity    :medium
       :description (str "deps probe could not run " audit-cmd ": " msg
                         ". Vulnerability data is unavailable for this run.")
       :repro       [(str "cd " ship-dir)
                     audit-cmd]
       :evidence    {:command audit-cmd
                     :stderr  (:stderr data)
                     :exit    (:exit data)}
       :recommendation (str "Verify network access and that the package "
                            "manager for " audit-cmd " is installed.")})))

(defn run-probe
  "Returns a Promise<seq of finding maps>. Categories: only :high and :critical
   vulnerabilities become findings; lower severities are ignored. If the ship
   workspace is missing, returns one :info finding. If the audit shell command
   fails, returns one :medium finding so the run is auditable rather than
   silent."
  [{:keys [ship-dir]}]
  (if-not (file-exists? ship-dir)
    (p/resolved [(info-no-ship-dir ship-dir)])
    (let [audit-cmd (detect-audit-cmd ship-dir)]
      (-> (run-audit ship-dir audit-cmd)
          (p/then
            (fn [audit-json]
              (let [vulns (parse-vulnerabilities audit-json)
                    relevant (filter #(contains? reportable-severities (:severity %)) vulns)]
                (vec
                  (for [v relevant]
                    (vuln->finding v
                                   (identify-affected-features (:name v) ship-dir)
                                   ship-dir
                                   audit-cmd))))))
          (p/catch
            (fn [err]
              [(medium-audit-failed err audit-cmd ship-dir)]))))))
