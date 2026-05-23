(ns shipshape.config
  "CLI parsing + dotfile persistence for the shipshapesec config map.

   Precedence (lowest to highest): built-in `default-config` → values
   loaded from the dotfile → CLI flags. The picker writes a refreshed
   dotfile every time the user submits, so subsequent runs pre-populate
   with the last working setup.

   Credentials (`:login`, `:non-admin-login`) are deliberately omitted
   from the persisted set — they're often session-specific and a probe
   tool shouldn't be the reason secrets end up on disk. A user who wants
   them persisted can edit the dotfile by hand."
  (:require ["node:fs" :as fs]
            ["node:os" :as os]
            ["node:path" :as path]
            [clojure.string :as str]))

(def default-config
  {:target "http://localhost:3000"
   :ws "ws://localhost:3000"
   :headless false
   :only nil
   :out "./reports"
   :ship-dir "../ship"
   :login nil
   :non-admin-login nil
   :help false})

(def ^:private default-dotfile-name ".shipshapesec.json")

(def ^:private persisted-keys
  "Config keys saved to the dotfile. Login fields are excluded so the
   tool never silently persists credentials."
  [:target :ws :ship-dir :out :only])

(def ^:private value-flags
  #{"--target" "--ws" "--out" "--only" "--login" "--non-admin-login" "--ship-dir"})

(def ^:private bool-flags
  #{"--headless" "--help"})

(def ^:private aliases
  {"-h" "--help"})

(defn- flag->key [flag]
  (keyword (subs flag 2)))

(defn- parse-only [v]
  (->> (str/split v #",")
       (map str/trim)
       (remove str/blank?)
       (map keyword)
       set))

;; ---------------------------------------------------------------------------
;; Dotfile I/O

(defn dotfile-path
  "Resolved path to the shipshapesec dotfile. Honours
   `$SHIPSHAPESEC_CONFIG` when set, else falls back to
   `~/.shipshapesec.json`."
  []
  (or (some-> js/process .-env .-SHIPSHAPESEC_CONFIG)
      (path/join (os/homedir) default-dotfile-name)))

(defn- file-exists? [p]
  (try (fs/existsSync p) (catch :default _ false)))

(defn- coerce-only-keys
  "JSON serialises `:only` as a vector of strings. Convert back to a set
   of keywords on load."
  [v]
  (when (sequential? v)
    (->> v (map keyword) set)))

(defn- coerce-loaded
  "Normalises the JSON-parsed map into our internal config shape: the
   raw JSON keys are already keywordised by `js->clj`; `:only` gets the
   string→keyword conversion."
  [m]
  (when (map? m)
    (cond-> m
      (contains? m :only) (update :only coerce-only-keys))))

(defn load-dotfile
  "Reads the dotfile and returns a partial config map, or nil when the
   file is absent. A malformed file emits one stderr warning and
   resolves to nil — the run continues with defaults."
  ([] (load-dotfile (dotfile-path)))
  ([file-path]
   (when (file-exists? file-path)
     (try
       (-> (fs/readFileSync file-path "utf8")
           (->> (.parse js/JSON))
           (js->clj :keywordize-keys true)
           coerce-loaded)
       (catch :default e
         (.write js/process.stderr
                 (str "shipshapesec: failed to read " file-path ": "
                      (.-message e) "\n"))
         nil)))))

(defn- prepare-for-disk
  "Strips non-persisted keys and serialises sets to vectors so JSON can
   round-trip the value."
  [config]
  (let [picked (select-keys config persisted-keys)]
    (cond-> picked
      (set? (:only picked)) (update :only #(mapv name %)))))

(defn save-dotfile!
  "Writes `config` to the dotfile as JSON with mode 0600. Returns true on
   success, false on failure (with a stderr warning). Only the keys in
   `persisted-keys` are saved."
  ([config] (save-dotfile! config (dotfile-path)))
  ([config file-path]
   (try
     (let [json (.stringify js/JSON
                            (clj->js (prepare-for-disk config))
                            nil 2)]
       ;; 384 = 0o600 (rw-------); nbb's reader rejects octal literals.
       (fs/writeFileSync file-path json #js {:mode 384})
       true)
     (catch :default e
       (.write js/process.stderr
               (str "shipshapesec: failed to save " file-path ": "
                    (.-message e) "\n"))
       false))))

;; ---------------------------------------------------------------------------
;; CLI parsing

(defn parse-args
  "Parse a sequence of CLI arguments into a config map. Returns
   `{:config <merged-map>, :errors <vector-of-strings>}`. The config map
   is always populated with `base` (default: `default-config`) so callers
   can pre-merge dotfile values into the baseline before parsing."
  ([args] (parse-args args default-config))
  ([args base]
   (loop [remaining (vec args)
          config base
          errors []]
     (if (empty? remaining)
       {:config config :errors errors}
       (let [raw (first remaining)
             arg (get aliases raw raw)]
         (cond
           (bool-flags arg)
           (recur (rest remaining)
                  (assoc config (flag->key arg) true)
                  errors)

           (value-flags arg)
           (if-let [v (second remaining)]
             (let [parsed (if (= arg "--only") (parse-only v) v)]
               (recur (drop 2 remaining)
                      (assoc config (flag->key arg) parsed)
                      errors))
             (recur (rest remaining)
                    config
                    (conj errors (str "missing value for " arg))))

           :else
           (recur (rest remaining)
                  config
                  (conj errors (str "unknown argument: " raw)))))))))
