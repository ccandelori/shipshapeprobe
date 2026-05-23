(ns shipshape.tui.browser
  "Phase-2 post-run findings browser. The runner hands this namespace a
   vector of findings and a parent screen; `mount!` wires a split-pane list
   + detail view onto that screen and resolves a promise of the action the
   user picked: quit, rerun-all, back-to-picker, or rerun-probe for the
   category of the currently-selected finding.

   Filter state (severity / category / search query) is kept in a local
   atom owned by the browser; the runner only owns the screen lifecycle.

   `y` and `o` are per-finding side-actions that do not exit the browser:
   `y` shells out to pbcopy/xclip with the first curl line in `:repro`,
   and `o` launches $EDITOR (or VS Code's `code`) on the file:line carried
   in `:evidence`. Outcomes flash briefly in the footer."
  (:require ["neo-blessed$default" :as blessed]
            ["node:child_process" :as cp]
            [clojure.string :as str]
            [shipshape.report.common :as common]))

(def ^:private severity-colors
  {:critical "red"
   :high     "red"
   :medium   "yellow"
   :low      "blue"
   :info     "blue"})

(def ^:private filter-cycle [:all :critical :high :medium :low :info])
(def ^:private category-cycle [:all :auth :websocket :input :deps :static-review])

(defn- color-tag [sev]
  (let [color (get severity-colors sev "white")]
    (str "{" color "-fg}[" (str/upper-case (name sev)) "]{/}")))

(defn- match-severity? [f sev-filter]
  (or (= :all sev-filter)
      (= (:severity f) sev-filter)))

(defn- match-category? [f cat-filter]
  (or (= :all cat-filter)
      (= (:category f) cat-filter)))

(defn- match-query? [f query]
  (or (str/blank? query)
      (let [needle (str/lower-case query)
            hay (str/lower-case
                 (str (:title f) " " (:description f) " " (:endpoint f)))]
        (str/includes? hay needle))))

(defn filtered-findings
  "Pure helper: filter and severity-sort `findings` against the current
   `filters` map `{:severity :category :query}`. Exposed for tests."
  [findings {:keys [severity category query]}]
  (->> findings
       (filter #(match-severity? % severity))
       (filter #(match-category? % category))
       (filter #(match-query? % query))
       (common/sort-by-severity-desc)
       vec))

(defn- list-row
  "Renders one row of the findings list. `visible-width` caps the
   visible (post-tag-strip) character count so long titles don't spill
   past the list's right border into the detail pane. The severity tag
   is rendered as `[SEV]`-style markup; its visible width is fixed by
   the severity name length, so we budget around it."
  [f visible-width]
  (let [sev-name (name (:severity f))
        tag-visible (+ 3 (count sev-name)) ; "[", sev-name, "]"
        title (or (:title f) "(untitled)")
        avail (max 0 (- visible-width tag-visible 1))
        truncated (if (> (count title) avail)
                    (str (subs title 0 (max 0 (dec avail))) "…")
                    title)]
    (str (color-tag (:severity f)) " " truncated)))

(defn- numbered [steps]
  (->> steps
       (map-indexed (fn [i s] (str "  " (inc i) ". " s)))
       (str/join "\n")))

(defn- detail-text [f]
  (if-not f
    "(no finding selected)"
    (let [parts (cond-> [(str "{bold}" (or (:title f) "(untitled)") "{/bold}")
                         (str "Severity: " (color-tag (:severity f))
                              "    Category: " (name (:category f)))]
                  (:endpoint f) (conj (str "Endpoint: " (:endpoint f)))
                  (:description f) (conj (str "\nDescription:\n  " (:description f)))
                  (seq (:repro f)) (conj (str "\nReproduction:\n" (numbered (:repro f))))
                  (:evidence f) (conj (str "\nEvidence:\n  "
                                           (if (string? (:evidence f))
                                             (:evidence f)
                                             (pr-str (:evidence f)))))
                  (:recommendation f) (conj (str "\nRecommendation:\n  " (:recommendation f))))]
      (str/join "\n" parts))))

(defn- header-text [filters total visible]
  (str "{bold}Findings browser{/bold}"
       "   showing " visible "/" total
       "   severity=" (name (:severity filters))
       "   category=" (name (:category filters))
       (when-not (str/blank? (:query filters))
         (str "   q=\"" (:query filters) "\""))))

(defn- footer-text []
  " [jk] nav  [s] sev  [c] cat  [/] search  [y] copy curl  [o] open  [r] rerun probe  [R] rerun-all  [b] back  [q] quit")

(defn- cycle-next [coll current]
  (let [idx (or (some (fn [[i v]] (when (= v current) i))
                      (map-indexed vector coll))
                -1)]
    (nth coll (mod (inc idx) (count coll)))))

(defn- find-curl-repro
  "Returns the first :repro line that begins with `curl`, ignoring leading
   whitespace and case. Used by the `y` shortcut."
  [finding]
  (->> (:repro finding)
       (filter (fn [s] (and (string? s) (re-find #"(?i)^\s*curl\b" s))))
       first))

(defn- clipboard-cmd
  "Returns `[cmd args]` for the platform's stdin-driven clipboard helper,
   or nil when no helper is known for the current platform."
  []
  (case (.-platform js/process)
    "darwin" ["pbcopy" #js []]
    "linux"  ["xclip"  #js ["-selection" "clipboard"]]
    nil))

(defn- copy-to-clipboard!
  "Spawns the platform clipboard helper, pipes `text` to its stdin, and
   invokes `cb` with true on success, false otherwise. Avoids promesa so
   the browser's redraw loop stays purely synchronous around the call."
  [text cb]
  (if-let [[cmd args] (clipboard-cmd)]
    (try
      (let [proc (cp/spawn cmd args)]
        (.on proc "error" (fn [_] (cb false)))
        (.on proc "exit" (fn [code] (cb (zero? code))))
        (.write (.-stdin proc) text)
        (.end (.-stdin proc)))
      (catch :default _ (cb false)))
    (cb false)))

(defn- finding->file-line
  "Returns `[file line]` when the finding carries both in its evidence,
   else nil. Static-review findings (secrets, log-leaks, artifacts) embed
   these; HTTP-probe findings generally do not."
  [{:keys [evidence]}]
  (when (and (map? evidence)
             (string? (:file evidence))
             (number? (:line evidence)))
    [(:file evidence) (:line evidence)]))

(defn- editor-args
  "Picks the argv shape for the configured editor. VS Code wants
   `-g file:line`; vim/emacs/etc. take `+line file`."
  [editor file line]
  (if (re-find #"\bcode\b" editor)
    #js ["-g" (str file ":" line)]
    #js [(str "+" line) file]))

(defn- spawn-editor!
  "Spawns the editor detached so it can paint over the terminal (vim) or
   open a separate window (code) without fighting the TUI. Returns true
   on launch, false otherwise."
  [file line]
  (let [editor (or (some-> js/process .-env .-EDITOR) "code")]
    (try
      (let [proc (cp/spawn editor (editor-args editor file line)
                           #js {:stdio "ignore" :detached true})]
        (.unref proc)
        true)
      (catch :default _ false))))

(defn- flash!
  "Briefly replaces the footer with `msg`, then restores the standard
   footer 2s later. No queueing: a follow-up flash just overwrites."
  [widgets msg]
  (.setContent (:footer widgets) (str " " msg))
  (.render (:screen widgets))
  (js/setTimeout
   (fn []
     (.setContent (:footer widgets) (footer-text))
     (.render (:screen widgets)))
   2000))

(defn- render-detail!
  "Updates only the detail pane from the current selection. Cheap; safe
   to call on every `select item` tick.

   `scrollTo 0` is important: without it the detail box keeps the
   previous finding's scroll offset, which under blessed's smartCSR
   leaves phantom characters from the longer prior content sitting in
   cells the new content doesn't overwrite."
  [state widgets]
  (let [{:keys [visible selected-idx]} @state
        current (when (seq visible)
                  (nth visible (min selected-idx (dec (count visible)))))]
    (.setContent (:detail widgets) (detail-text current))
    (.scrollTo (:detail widgets) 0)
    (.render (:screen widgets))))

(defn- list-inner-width
  "Returns the usable character width of the findings list. Falls back
   to a conservative 32 cols when blessed hasn't computed positions yet
   (i.e., on the very first paint before layout)."
  [list-widget]
  (let [w (some-> list-widget .-width)]
    (cond
      (number? w) (max 8 (- w 4)) ; border (2) + padding (2)
      :else 32)))

(defn- redraw!
  "Full repaint after filter/search/items change. `setItems` and
   `select` both fire `select item` events internally, which would
   recursively call this fn — so we set `:redrawing?` while they run
   and the `select item` handler bails out for the duration."
  [state widgets]
  (let [{:keys [findings filters selected-idx]} @state
        visible (filtered-findings findings filters)
        list-w (list-inner-width (:list widgets))
        items (mapv #(list-row % list-w) visible)
        idx (min selected-idx (max 0 (dec (count visible))))
        current (when (seq visible) (nth visible idx))]
    (swap! state assoc :selected-idx idx :visible visible :redrawing? true)
    (.setItems (:list widgets) (clj->js items))
    (.select (:list widgets) idx)
    (swap! state assoc :redrawing? false)
    (.setContent (:header widgets) (header-text filters (count findings) (count visible)))
    (.setContent (:detail widgets) (detail-text current))
    (.scrollTo (:detail widgets) 0)
    (.setContent (:footer widgets) (footer-text))
    (.render (:screen widgets))))

(defn- prompt-search! [state widgets]
  (let [prompt (blessed/prompt
                #js {:parent (:screen widgets)
                     :top "center" :left "center"
                     :width "60%" :height "shrink"
                     :label " filter "
                     :border #js {:type "line"}
                     :keys true})]
    (.input prompt "Search title/description/endpoint:" ""
            (fn [_err value]
              (when value
                (swap! state assoc :filters
                       (assoc (:filters @state) :query (or value ""))))
              (.destroy prompt)
              (redraw! state widgets)))))

(defn- current-finding
  "Selected finding from the visible (filtered) list, or nil."
  [state]
  (let [{:keys [visible selected-idx]} @state]
    (when (seq visible)
      (nth visible (min selected-idx (dec (count visible)))))))

(defn- handle-copy! [state widgets]
  (if-let [f (current-finding state)]
    (if-let [curl (find-curl-repro f)]
      (copy-to-clipboard!
       curl
       (fn [ok?]
         (flash! widgets
                 (if ok?
                   "copied curl to clipboard"
                   "no clipboard tool found (pbcopy/xclip)"))))
      (flash! widgets "no curl line in this finding's repro"))
    (flash! widgets "no finding selected")))

(defn- handle-open! [state widgets]
  (if-let [f (current-finding state)]
    (if-let [[file line] (finding->file-line f)]
      (flash! widgets (if (spawn-editor! file line)
                        (str "opened " file ":" line)
                        "could not launch editor"))
      (flash! widgets "this finding has no source location"))
    (flash! widgets "no finding selected")))

(defn- track-key!
  "Binds `handler` for `keys` on `screen` and pushes the pair onto
   `handlers-atom` so the caller can unbind them all on exit."
  [screen handlers-atom keys handler]
  (.key screen keys handler)
  (swap! handlers-atom conj [keys handler]))

(defn- bind-keys!
  [state widgets resolve-action handlers-atom]
  (let [screen (:screen widgets)
        findings-list (:list widgets)
        detail (:detail widgets)
        track #(track-key! screen handlers-atom %1 %2)]
    (track #js ["q" "C-c"]
           (fn [_ _] (resolve-action {:action :quit})))
    (track #js ["R"]
           (fn [_ _] (resolve-action {:action :rerun-all})))
    (track #js ["b"]
           (fn [_ _] (resolve-action {:action :back-to-picker})))
    (track #js ["r"]
           (fn [_ _]
             (if-let [f (current-finding state)]
               (resolve-action {:action :rerun-probe
                                :category (:category f)})
               (flash! widgets "no finding selected"))))
    (track #js ["y"] (fn [_ _] (handle-copy! state widgets)))
    (track #js ["o"] (fn [_ _] (handle-open! state widgets)))
    (track #js ["s"]
           (fn [_ _]
             (swap! state update-in [:filters :severity]
                    #(cycle-next filter-cycle %))
             (redraw! state widgets)))
    (track #js ["c"]
           (fn [_ _]
             (swap! state update-in [:filters :category]
                    #(cycle-next category-cycle %))
             (redraw! state widgets)))
    (track #js ["/"]
           (fn [_ _] (prompt-search! state widgets)))
    (.on findings-list "select"
         (fn [_ _] (.focus detail) (.render screen)))
    (.on findings-list "select item"
         (fn [_ idx]
           (when-not (:redrawing? @state)
             (swap! state assoc :selected-idx idx)
             (render-detail! state widgets))))
    (.key detail #js ["escape" "left" "h"]
          (fn [_ _] (.focus findings-list) (.render screen)))))

(defn- mount-widgets! [screen]
  (let [header (blessed/box
                #js {:parent screen
                     :top 0 :left 0 :right 0 :height 3
                     :border #js {:type "line"}
                     :tags true
                     :padding #js {:left 1 :right 1}})
        findings-list (blessed/list
                       #js {:parent screen
                            :top 3 :left 0 :width "40%" :bottom 3
                            :label " Findings "
                            :border #js {:type "line"}
                            :tags true
                            :keys true
                            :vi true
                            :mouse true
                            :scrollable true
                            :style #js {:selected #js {:bg "blue" :fg "white"}}})
        detail (blessed/box
                #js {:parent screen
                     :top 3 :left "40%" :right 0 :bottom 3
                     :label " Detail "
                     :border #js {:type "line"}
                     :tags true
                     :keys true
                     :scrollable true
                     :alwaysScroll true
                     :scrollbar #js {:ch " " :style #js {:bg "blue"}}
                     :padding #js {:left 1 :right 1}})
        footer (blessed/box
                #js {:parent screen
                     :left 0 :right 0 :bottom 0 :height 3
                     :border #js {:type "line"}
                     :tags true
                     :padding #js {:left 1 :right 1}})]
    {:screen screen :header header :list findings-list
     :detail detail :footer footer}))

(defn- detach-widgets! [widgets]
  (doseq [k [:header :list :detail :footer]
          :let [w (get widgets k)]
          :when w]
    (.detach w)))

(defn mount!
  "Mounts the browser onto `screen` and resolves to one of:
     {:action :quit}
     {:action :rerun-all}
     {:action :back-to-picker}
     {:action :rerun-probe :category <keyword>}
   Detaches widgets and unbinds key handlers before resolving."
  [screen findings]
  (js/Promise.
   (fn [resolve _reject]
     (let [widgets (mount-widgets! screen)
           state (atom {:findings (vec findings)
                        :filters {:severity :all :category :all :query ""}
                        :selected-idx 0
                        :visible []})
           handlers (atom [])
           done? (atom false)
           resolve-action (fn [action]
                            (when-not @done?
                              (reset! done? true)
                              (doseq [[ks h] @handlers]
                                (.unkey screen ks h))
                              (detach-widgets! widgets)
                              (.render screen)
                              (resolve action)))]
       (bind-keys! state widgets resolve-action handlers)
       (.focus (:list widgets))
       (redraw! state widgets)))))
