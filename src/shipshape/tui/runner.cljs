(ns shipshape.tui.runner
  "Top-level orchestrator for the security probe TUI.

   Two public entry points:

     (run-tui config)                ; live dashboard + post-run browser
     (run-headless config probe-fns) ; no terminal UI; stream to stdout

   `run-tui` owns one blessed screen across a session loop:
   picker → bootstrap → dashboard → reports → browser, then loops back
   based on the action the user picked in the browser (quit / rerun-all /
   back-to-picker / rerun-probe). Each phase mounts and detaches its
   widgets on the same screen.

   `run-headless` is the unit-tested code path and shares the bootstrap +
   probe-orchestration helpers."
  (:require [clojure.string :as str]
            [promesa.core :as p]
            [shipshape.config :as config]
            [shipshape.probes :as probes]
            [shipshape.probes.auth :as auth]
            [shipshape.probes.websocket :as ws-probe]
            [shipshape.report.json :as report-json]
            [shipshape.report.markdown :as report-md]
            [shipshape.severity :as sev]
            [shipshape.tui.browser :as browser]
            [shipshape.tui.dashboard :as dashboard]
            [shipshape.tui.picker :as picker]))

(defn- warn! [msg]
  (.write js/process.stderr (str msg "\n")))

;; ---------------------------------------------------------------------------
;; Shared-session bootstrap (admin + non-admin + ws seed doc)

(defn- merge-admin-result
  [config {:keys [ok? session-jar session-cookie csrf-token error]}]
  (if ok?
    (assoc config
           :session-jar session-jar
           :session-cookie session-cookie
           :csrf-token csrf-token)
    (do (warn! (str "shared-session bootstrap failed; "
                    "probes will run unauthenticated. "
                    "error=" (pr-str error)))
        config)))

(defn- merge-non-admin-result
  [config {:keys [ok? session-jar session-cookie error]}]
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

(defn- bootstrap-ws-doc! [config]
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
   share cookie jars. Returns a promise of the augmented config."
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

;; ---------------------------------------------------------------------------
;; Probe-fn machinery

(defn- probe-label
  "Returns the keyword label for a probe-fn, falling back to `:probe-N`."
  [probe-fn idx]
  (or (:probe-name (meta probe-fn))
      (keyword (str "probe-" idx))))

(defn- safe-probe
  "Invokes `probe-fn` with `config`, wrapping it in a promise that always
   resolves. Returns a promise of `{:probe-name :findings :error}`."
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

(defn- format-stream-line
  [{:keys [probe-name finding]}]
  (let [sev (some-> (:severity finding) name str/upper-case)
        cat (some-> (:category finding) name)
        title (or (:title finding) "(untitled)")]
    (str "[" sev "] [" cat "]"
         (when probe-name (str " " (name probe-name)))
         " " title)))

(defn- write-reports! [findings out-dir]
  {:json (report-json/generate-json-report findings out-dir)
   :md (report-md/generate-md-report findings out-dir)})

(defn- summarize [findings]
  (let [max-sev (sev/max-severity (map :severity findings))]
    {:findings (vec findings)
     :max-severity max-sev
     :exit-code (sev/exit-code max-sev)}))

(defn- probes-for-config
  "Resolves the probe-fn vector from `cfg`'s `:only` set, falling back to
   the full registry in display order. Used by the TUI path so picker-
   driven probe selection takes effect each iteration."
  [cfg]
  (probes/select (:only cfg)))

;; ---------------------------------------------------------------------------
;; Headless mode (unchanged contract)

(defn run-headless
  "Runs `probe-fns` against `config` without a terminal UI. Streams each
   finding to stdout as `[SEV] [category] [probe] title`, writes the
   JSON + Markdown reports, and resolves with `{:findings :exit-code}`."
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
;; Dashboard phase — runs probes in parallel with skip / rerun support

(defn- initial-probe-rows [probe-fns]
  (mapv (fn [idx pf]
          {:probe-name (probe-label pf idx)
           :state :pending
           :findings-count 0
           :token 0
           :findings []})
        (range)
        probe-fns))

(defn- probe-fn-by-name
  "Returns the probe-fn whose meta `:probe-name` matches, or nil."
  [probe-fns probe-name]
  (some (fn [pf]
          (when (= probe-name (:probe-name (meta pf)))
            pf))
        probe-fns))

(defn- find-row [rows probe-name]
  (some (fn [r] (when (= probe-name (:probe-name r)) r)) rows))

(defn- row-token [rows probe-name]
  (:token (find-row rows probe-name)))

(defn- update-row
  [rows probe-name f]
  (mapv (fn [r]
          (if (= probe-name (:probe-name r))
            (f r)
            r))
        rows))

(defn- mark-running [rows probe-name]
  (update-row rows probe-name #(assoc % :state :running)))

(defn- mark-skipped [rows probe-name]
  ;; Bump the token so any in-flight result is dropped on arrival.
  (update-row rows probe-name
              #(assoc %
                      :state :skipped
                      :token (inc (:token %))
                      :findings []
                      :findings-count 0)))

(defn- mark-rerunning [rows probe-name]
  (update-row rows probe-name
              #(assoc %
                      :state :rerunning
                      :token (inc (:token %))
                      :findings []
                      :findings-count 0)))

(defn- record-result
  "Replaces the row's findings only if `token` matches the row's current
   token (i.e., the result isn't from a stale, skipped attempt)."
  [rows probe-name token findings error?]
  (update-row rows probe-name
              (fn [r]
                (if (= token (:token r))
                  (assoc r
                         :state (if error? :error :done)
                         :findings (vec findings)
                         :findings-count (count findings))
                  r))))

(defn- aggregate-findings [rows]
  (vec (mapcat :findings rows)))

(defn- all-rows-final?
  "True when no row is :pending, :running, or :rerunning."
  [rows]
  (every? #(contains? #{:done :error :skipped} (:state %)) rows))

(defn- selected-probe-name
  "Reads the selected row from the dashboard list widget. Falls back to
   the first row when nothing has been navigated to yet."
  [state widgets]
  (let [idx (or (some-> (:probes widgets) .-selected)
                (:selected-idx @state)
                0)
        rows (:probes @state)]
    (when (seq rows)
      (:probe-name (nth rows (min idx (dec (count rows))))))))

(defn- start-tick!
  "Schedules a periodic redraw so the elapsed-time counter advances even
   when no probe is resolving."
  [state widgets]
  (js/setInterval
   (fn [] (dashboard/render! widgets @state))
   1000))

(defn- fire-attempt!
  "Launches `probe-fn` with the row's current token. When the promise
   resolves, records the result iff the token still matches."
  [config probe-fn probe-name state widgets done!]
  (let [token (row-token (:probes @state) probe-name)]
    (-> (safe-probe config probe-fn 0)
        (p/then
         (fn [{:keys [findings error]}]
           (let [current (row-token (:probes @state) probe-name)]
             (when (= current token)
               (swap! state
                      (fn [s]
                        (cond-> (update s :probes record-result
                                        probe-name token findings (some? error))
                          (seq findings) (assoc :latest-finding (last findings)))))
               (dashboard/render! widgets @state)
               (when (all-rows-final? (:probes @state))
                 (done!)))))))))

(defn- bind-dashboard-keys!
  "Wires `s` (skip selected), `r` (rerun selected), and `q` (stop early)
   on `screen`. Pushes [keys handler] pairs onto `handlers` so the runner
   can unbind them when the phase ends."
  [screen state widgets config probe-fns done! handlers]
  (let [track (fn [ks h]
                (.key screen ks h)
                (swap! handlers conj [ks h]))
        on-skip (fn [_ _]
                  (when-let [pname (selected-probe-name state widgets)]
                    (swap! state update :probes mark-skipped pname)
                    (dashboard/render! widgets @state)
                    (when (all-rows-final? (:probes @state))
                      (done!))))
        on-rerun (fn [_ _]
                   (when-let [pname (selected-probe-name state widgets)]
                     (when-let [pf (probe-fn-by-name probe-fns pname)]
                       (swap! state update :probes mark-rerunning pname)
                       (dashboard/render! widgets @state)
                       (fire-attempt! config pf pname state widgets done!))))
        on-quit (fn [_ _] (done!))]
    (track #js ["s"] on-skip)
    (track #js ["r"] on-rerun)
    (track #js ["q" "C-c"] on-quit)))

(defn- run-dashboard-phase
  "Runs `probe-fns` against `config` with live dashboard updates. Returns
   a promise of the accumulated findings vector, settling when every row
   is final (done/error/skipped) or the user presses q."
  [screen config probe-fns]
  (let [widgets (dashboard/mount! screen)
        state (atom {:config config
                     :started-at (js/Date.now)
                     :probes (initial-probe-rows probe-fns)
                     :selected-idx 0
                     :latest-finding nil})
        handlers (atom [])
        interval (start-tick! state widgets)
        done? (atom false)
        done-promise (atom nil)
        resolve-done! (atom nil)]
    (reset! done-promise
            (js/Promise.
             (fn [resolve _reject]
               (reset! resolve-done! resolve))))
    (.on (:probes widgets) "select item"
         (fn [_ idx]
           (when-not (dashboard/rendering? widgets)
             (swap! state assoc :selected-idx idx)
             (dashboard/render! widgets @state))))
    (.focus (:probes widgets))
    (dashboard/render! widgets @state)
    (let [done! (fn []
                  (when-not @done?
                    (reset! done? true)
                    (js/clearInterval interval)
                    (doseq [[ks h] @handlers]
                      (.unkey screen ks h))
                    (let [findings (aggregate-findings (:probes @state))]
                      (dashboard/detach! widgets)
                      (@resolve-done! findings))))]
      (bind-dashboard-keys! screen state widgets config probe-fns done! handlers)
      ;; Launch all probes in parallel.
      (doseq [pf probe-fns
              :let [pname (probe-label pf 0)]]
        (swap! state update :probes mark-running pname)
        (dashboard/render! widgets @state)
        (fire-attempt! config pf pname state widgets done!))
      ;; Edge case: no probes at all — settle immediately.
      (when (empty? probe-fns)
        (done!))
      @done-promise)))

;; ---------------------------------------------------------------------------
;; Single-run + rerun-probe orchestration

(defn- run-once!
  "Bootstrap → dashboard → write reports. Returns a promise of the
   findings vector for this run."
  [screen cfg probe-fns]
  (-> (bootstrap-shared-session! cfg)
      (p/then (fn [cfg'] (run-dashboard-phase screen cfg' probe-fns)))
      (p/then (fn [findings]
                (write-reports! findings (:out cfg))
                findings))))

(defn- rerun-one-probe!
  "Reruns just the probe whose category is `cat-kw`, replacing existing
   findings of that category. Falls back to nothing-changed when the
   category doesn't map to a known probe."
  [screen cfg cat-kw prior-findings]
  (if-let [pf (get probes/registry cat-kw)]
    (-> (run-once! screen cfg [pf])
        (p/then (fn [new-findings]
                  (vec (concat (remove #(= cat-kw (:category %)) prior-findings)
                               new-findings)))))
    (p/resolved prior-findings)))

;; ---------------------------------------------------------------------------
;; Session loop

(defn- session-loop
  "Picker → run → browser, repeating based on the browser's action.
   Returns a promise of the final `{:findings :exit-code}` for the LAST
   completed run, or {:findings [] :exit-code 0} if the user quits the
   picker without running."
  [screen defaults]
  (letfn [(open-picker [defaults-now]
            (-> (picker/mount! screen defaults-now)
                (p/then (fn [{action :action picked :config}]
                          (case action
                            :quit (p/resolved {:findings []
                                               :exit-code 0
                                               :config defaults-now})
                            :start (do (config/save-dotfile! picked)
                                       (start-run picked)))))))
          (start-run [cfg]
            (-> (run-once! screen cfg (probes-for-config cfg))
                (p/then (fn [findings] (open-browser cfg findings)))))
          (open-browser [cfg findings]
            (-> (browser/mount! screen findings)
                (p/then (fn [{:keys [action category]}]
                          (handle-browser-action cfg findings action category)))))
          (handle-browser-action [cfg findings action category]
            (case action
              :quit (let [summary (summarize findings)]
                      (p/resolved (assoc summary :config cfg)))
              :rerun-all (start-run cfg)
              :back-to-picker (open-picker cfg)
              :rerun-probe (-> (rerun-one-probe! screen cfg category findings)
                               (p/then (fn [new-findings]
                                         (write-reports! new-findings (:out cfg))
                                         (open-browser cfg new-findings))))))]
    (open-picker defaults)))

;; ---------------------------------------------------------------------------
;; Public entry points

(defn- replay-captured!
  "Writes any captured stderr text out after the TUI tears down. Empty
   captures print nothing."
  [buf]
  (let [s @buf]
    (when (and (string? s) (not (str/blank? s)))
      (.write js/process.stderr s))))

(defn run-tui
  "TUI entry point. Owns one blessed screen across the session, loops
   picker → run → browser based on user actions, and resolves with the
   last run's `{:findings :exit-code}`.

   `process.stderr.write` is intercepted for the duration: blessed
   renders to stdout, but stray writes to stderr (`warn!`, network
   errors, etc.) paint at random terminal cells and leave phantom
   characters that blessed can't clean. We buffer them and replay
   after the screen tears down."
  [config]
  (let [screen (dashboard/new-screen!)
        original-write (.-write js/process.stderr)
        captured (atom "")
        restore! (fn []
                   (set! (.-write js/process.stderr) original-write))]
    (set! (.-write js/process.stderr)
          (fn [chunk & _]
            (swap! captured str chunk)
            true))
    (-> (session-loop screen config)
        (p/then (fn [result]
                  (.destroy screen)
                  (restore!)
                  (replay-captured! captured)
                  (select-keys result [:findings :exit-code :max-severity])))
        (p/catch (fn [e]
                   (.destroy screen)
                   (restore!)
                   (replay-captured! captured)
                   (throw e))))))
