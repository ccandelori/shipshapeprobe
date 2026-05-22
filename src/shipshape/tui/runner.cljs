(ns shipshape.tui.runner
  "Top-level orchestrator for the security probe TUI.

   Two public entry points:

     (run-tui config probe-fns)      ; live dashboard + post-run browser
     (run-headless config probe-fns) ; no terminal UI; stream to stdout

   Both invoke probes in parallel, aggregate findings, write JSON+Markdown
   reports to `(:out config)`, and resolve a promise of `{:findings :exit-code}`
   where the exit code derives from the highest-severity finding.

   A probe-fn is a 1-arity function taking `config` and returning a promise
   of a seq of findings, optionally tagged via `^{:probe-name :auth}` meta.
   The dashboard row label and headless stream prefix both honour that
   meta when present and fall back to a positional `:probe-N` label.

   Test coverage gap: `run-tui` requires a real terminal so the
   dashboard/browser code paths are exercised manually only. `run-headless`
   is the unit-tested surface and shares the same probe-orchestration
   helpers."
  (:require [clojure.string :as str]
            [promesa.core :as p]
            [shipshape.probes.auth :as auth]
            [shipshape.probes.websocket :as ws-probe]
            [shipshape.report.json :as report-json]
            [shipshape.report.markdown :as report-md]
            [shipshape.severity :as sev]
            [shipshape.tui.browser :as browser]
            [shipshape.tui.dashboard :as dashboard]))

(defn- warn! [msg]
  (.write js/process.stderr (str msg "\n")))

(defn- merge-admin-result [config {:keys [ok? session-jar session-cookie csrf-token error]}]
  (if ok?
    (assoc config
           :session-jar session-jar
           :session-cookie session-cookie
           :csrf-token csrf-token)
    (do (warn! (str "shared-session bootstrap failed; "
                    "probes will run unauthenticated. "
                    "error=" (pr-str error)))
        config)))

(defn- merge-non-admin-result [config {:keys [ok? session-jar session-cookie error]}]
  (if ok?
    (assoc config
           :non-admin-session-jar session-jar
           :non-admin-session-cookie session-cookie)
    (do (warn! (str "non-admin-session bootstrap failed; "
                    "privilege-escalation probe will skip. "
                    "error=" (pr-str error)))
        config)))

(defn- merge-ws-doc-result
  [config {:keys [ok? doc-id doc-type source error]}]
  (if ok?
    (assoc config
           :ws-doc-id doc-id
           :ws-doc-type doc-type
           :ws-doc-source source)
    (do (warn! (str "ws-doc bootstrap failed; WS frame-validation tests "
                    "will emit info-skip findings. "
                    "error=" (pr-str error)))
        config)))

(defn- bootstrap-ws-doc!
  "After the admin session is up, resolve a real wiki id for the
   WebSocket probe to target. Without this the WS sub-tests would
   either fuzz a non-existent UUID (masking real validation behavior)
   or hit 403 and report meaningless findings. Threaded into the
   shared-session bootstrap so it runs exactly once per CLI invocation."
  [config]
  (if (or (str/blank? (:target config))
          (nil? (:session-jar config)))
    (p/resolved config)
    (-> (ws-probe/bootstrap-doc! config)
        (p/then (fn [result] (merge-ws-doc-result config result)))
        (p/catch (fn [e]
                   (warn! (str "ws-doc bootstrap threw: "
                               (some-> e .-message)))
                   config)))))

(defn- bootstrap-shared-session!
  "Performs a one-time admin + non-admin login so downstream probes can
   share cookie jars instead of each running their own /api/auth/login
   burst (which both wastes time and burns Ship's brute-force rate-limit
   budget). The non-admin session is needed for the privilege-escalation
   probe — using the admin jar there would falsely flag /api/admin/* as
   exposed. Returns a promise of the config map, augmented with
   `:session-jar`/`:session-cookie` and `:non-admin-session-jar`/
   `:non-admin-session-cookie` on success, plus `:ws-doc-id`/`:ws-doc-type`
   so the WebSocket probe can target a real room. Failures are warned
   about and the corresponding keys are left absent so probes degrade
   gracefully."
  [config]
  (if (str/blank? (:target config))
    (p/resolved config)
    (-> (p/all [(auth/bootstrap-session! config)
                (auth/bootstrap-non-admin-session! config)])
        (p/then (fn [[admin non-admin]]
                  (-> config
                      (merge-admin-result admin)
                      (merge-non-admin-result non-admin))))
        (p/then bootstrap-ws-doc!)
        (p/catch (fn [e]
                   (warn! (str "shared-session bootstrap threw: "
                               (some-> e .-message)
                               " — probes will run unauthenticated."))
                   config)))))

(defn- probe-label
  "Returns the keyword label for a probe-fn, falling back to `:probe-N` for
   unannotated fns."
  [probe-fn idx]
  (or (:probe-name (meta probe-fn))
      (keyword (str "probe-" idx))))

(defn- describe-probes [probe-fns]
  (vec (map-indexed
        (fn [i pf] {:probe-name (probe-label pf i)
                    :state :pending
                    :findings-count 0})
        probe-fns)))

(defn- format-stream-line
  "One-line stream representation of a finding for headless mode."
  [{:keys [probe-name finding]}]
  (let [sev (some-> (:severity finding) name str/upper-case)
        cat (some-> (:category finding) name)
        title (or (:title finding) "(untitled)")]
    (str "[" sev "] [" cat "]"
         (when probe-name (str " " (name probe-name)))
         " " title)))

(defn- write-reports!
  "Writes findings.json and findings.md into `(:out config)`. Returns a map
   of the resolved file paths."
  [findings out-dir]
  {:json (report-json/generate-json-report findings out-dir)
   :md (report-md/generate-md-report findings out-dir)})

(defn- summarize
  "Produces the result map common to both modes."
  [findings]
  (let [max-sev (sev/max-severity (map :severity findings))]
    {:findings (vec findings)
     :max-severity max-sev
     :exit-code (sev/exit-code max-sev)}))

(defn- safe-probe
  "Invokes `probe-fn` with `config`, wrapping it in a promise that always
   resolves; an exception is converted into a `[{:error ...}]` sentinel so
   one bad probe never crashes the run. Returns a promise of `{:probe-name
   :findings :error}`."
  [config probe-fn idx]
  (let [label (probe-label probe-fn idx)]
    (-> (p/do! (probe-fn config))
        (p/then (fn [findings]
                  {:probe-name label
                   :findings (vec findings)
                   :error nil}))
        (p/catch (fn [e]
                   {:probe-name label
                    :findings []
                    :error e})))))

;; ---------------------------------------------------------------------------
;; Headless mode
;; ---------------------------------------------------------------------------

(defn run-headless
  "Runs `probe-fns` against `config` without a terminal UI. Streams each
   finding to stdout as `[SEV] [category] [probe] title` as soon as the
   producing probe resolves. Writes the JSON+Markdown reports, prints the
   resolved file paths, and resolves with `{:findings :exit-code}`."
  [config probe-fns]
  (let [aggregate (atom [])]
    (-> (bootstrap-shared-session! config)
        (p/then
         (fn [config']
           (p/all
            (map-indexed
             (fn [idx pf]
               (p/then (safe-probe config' pf idx)
                       (fn [{:keys [probe-name findings error]}]
                         (when error
                           (binding [*out* *err*]
                             (println (str "probe " (name probe-name)
                                           " errored: "
                                           (some-> error .-message)))))
                         (doseq [f findings]
                           (println (format-stream-line
                                     {:probe-name probe-name :finding f})))
                         (swap! aggregate into findings)
                         probe-name)))
             probe-fns))))
        (p/then (fn [_]
                  (let [findings @aggregate
                        {:keys [json md]} (write-reports! findings (:out config))
                        summary (summarize findings)]
                    (println)
                    (println (str (count findings)
                                  " findings written to:"))
                    (println (str "  " json))
                    (println (str "  " md))
                    (println (str "exit-code=" (:exit-code summary)
                                  " max-severity="
                                  (or (some-> (:max-severity summary) name)
                                      "none")))
                    summary))))))

;; ---------------------------------------------------------------------------
;; TUI mode
;; ---------------------------------------------------------------------------

(defn- mark-running [snapshot probe-name]
  (update snapshot :probes
          (fn [rows]
            (mapv (fn [r]
                    (if (= probe-name (:probe-name r))
                      (assoc r :state :running)
                      r))
                  rows))))

(defn- mark-done [snapshot probe-name findings error?]
  (update snapshot :probes
          (fn [rows]
            (mapv (fn [r]
                    (if (= probe-name (:probe-name r))
                      (assoc r
                             :state (if error? :error :done)
                             :findings-count (count findings))
                      r))
                  rows))))

(defn- record-latest [snapshot findings]
  (if (seq findings)
    (assoc snapshot :latest-finding (last findings))
    snapshot))

(defn- await-quit [screen]
  (p/create
   (fn [resolve _reject]
     (.key screen #js ["q" "C-c"] (fn [_ _] (resolve :quit))))))

(defn- start-dashboard-tick!
  "Schedules a periodic redraw so the elapsed-time counter advances even
   when no probe is resolving. Returns the interval id."
  [state widgets]
  (js/setInterval
   (fn [] (dashboard/render! widgets @state))
   1000))

(defn- run-dashboard-phase
  "Runs probes in parallel while keeping the dashboard widgets in sync.
   Resolves with the aggregated findings vector."
  [config probe-fns state widgets]
  (let [interval (start-dashboard-tick! state widgets)]
    (-> (p/all
         (map-indexed
          (fn [idx pf]
            (let [label (probe-label pf idx)]
              (swap! state mark-running label)
              (dashboard/render! widgets @state)
              (p/then (safe-probe config pf idx)
                      (fn [{:keys [findings error]}]
                        (swap! state
                               (fn [s]
                                 (-> s
                                     (mark-done label findings (boolean error))
                                     (record-latest findings))))
                        (dashboard/render! widgets @state)
                        findings))))
          probe-fns))
        (p/then (fn [batches]
                  (js/clearInterval interval)
                  (vec (apply concat batches))))
        (p/catch (fn [e]
                   (js/clearInterval interval)
                   (throw e))))))

(defn- run-browser-phase
  "Tears the dashboard widgets down and opens the post-run browser on the
   same screen. Resolves once the user hits q (the browser exits the
   process directly, so this promise normally never resolves in practice)."
  [widgets findings]
  ;; Detach dashboard widgets so the browser can repaint the whole screen.
  (doseq [w [(:header widgets) (:probes widgets)
             (:latest widgets) (:footer widgets)]]
    (.detach w))
  (browser/open! (:screen widgets) findings)
  (await-quit (:screen widgets)))

(defn run-tui
  "Boots the live dashboard, runs `probe-fns` in parallel, then swaps the
   dashboard out for the post-run browser. Always writes the JSON+Markdown
   reports. Resolves with `{:findings :exit-code}`.

   If neo-blessed cannot initialise (e.g. dumb terminal), the call falls
   back to `run-headless` transparently."
  [config probe-fns]
  (-> (p/create
       (fn [resolve reject]
         (try
           (let [widgets (dashboard/create-screen)
                 state (atom {:config config
                              :started-at (js/Date.now)
                              :probes (describe-probes probe-fns)
                              :latest-finding nil})]
             (dashboard/render! widgets @state)
             (-> (bootstrap-shared-session! config)
                 (p/then (fn [config']
                           (run-dashboard-phase config' probe-fns state widgets)))
                 (p/then (fn [findings]
                           (let [_ (write-reports! findings (:out config))
                                 summary (summarize findings)]
                             (run-browser-phase widgets findings)
                             (resolve summary))))
                 (p/catch (fn [e]
                            (dashboard/destroy! widgets)
                            (reject e)))))
           (catch :default e
             (reject e)))))
      (p/catch (fn [_e]
                 ;; Fall back to headless if the terminal refused the TUI.
                 (run-headless config probe-fns)))))
