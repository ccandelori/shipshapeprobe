(ns shipshape.tui.browser
  "Phase-2 post-run findings browser. The runner hands this namespace a
   vector of findings and a parent screen; `open!` wires a split-pane list +
   detail view onto that screen and returns its widget map. Filter state
   (severity / category / search query) is kept in a local atom owned by the
   browser; the runner only owns the screen lifecycle."
  (:require ["neo-blessed" :as blessed]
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

(defn- list-row [f]
  (str (color-tag (:severity f)) " " (or (:title f) "(untitled)")))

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
  " [up/down|j/k] nav   [s] severity   [c] category   [/] search   [enter] focus detail   [q] quit")

(defn- cycle-next [coll current]
  (let [idx (or (some (fn [[i v]] (when (= v current) i))
                      (map-indexed vector coll))
                -1)]
    (nth coll (mod (inc idx) (count coll)))))

(defn- redraw! [state widgets]
  (let [{:keys [findings filters selected-idx]} @state
        visible (filtered-findings findings filters)
        items (mapv list-row visible)
        idx (min selected-idx (max 0 (dec (count visible))))
        current (when (seq visible) (nth visible idx))]
    (swap! state assoc :selected-idx idx :visible visible)
    (.setItems (:list widgets) (clj->js items))
    (.select (:list widgets) idx)
    (.setContent (:header widgets) (header-text filters (count findings) (count visible)))
    (.setContent (:detail widgets) (detail-text current))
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

(defn- bind-keys! [state widgets]
  (let [screen (:screen widgets)
        findings-list (:list widgets)
        detail (:detail widgets)]
    (.key screen #js ["q" "C-c"]
          (fn [_ _]
            (when-let [on-quit (:on-quit @state)] (on-quit))
            (.destroy screen)
            (js/process.exit 0)))
    (.key screen #js ["s"]
          (fn [_ _]
            (swap! state update-in [:filters :severity]
                   #(cycle-next filter-cycle %))
            (redraw! state widgets)))
    (.key screen #js ["c"]
          (fn [_ _]
            (swap! state update-in [:filters :category]
                   #(cycle-next category-cycle %))
            (redraw! state widgets)))
    (.key screen #js ["/"]
          (fn [_ _] (prompt-search! state widgets)))
    (.on findings-list "select"
         (fn [_ _]
           (.focus detail)
           (.render screen)))
    (.on findings-list "select item"
         (fn [_ idx]
           (swap! state assoc :selected-idx idx)
           (redraw! state widgets)))
    (.key detail #js ["escape" "left" "h"]
          (fn [_ _]
            (.focus findings-list)
            (.render screen)))))

(defn open!
  "Mounts the browser onto `screen`. `findings` is the full vector. Returns
   the local state atom (useful for tests / shutdown hooks)."
  [screen findings & {:keys [on-quit]}]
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
                     :padding #js {:left 1 :right 1}})
        widgets {:screen screen :header header :list findings-list
                 :detail detail :footer footer}
        state (atom {:findings (vec findings)
                     :filters {:severity :all :category :all :query ""}
                     :selected-idx 0
                     :visible []
                     :on-quit on-quit})]
    (bind-keys! state widgets)
    (.focus findings-list)
    (redraw! state widgets)
    state))
