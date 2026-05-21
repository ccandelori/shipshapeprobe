(ns shipshape.tui.dashboard
  "Phase-1 live dashboard widgets for `run-tui`. Renders three stacked
   regions:

     - a header line with target, websocket URL, and elapsed time
     - a probe status table (one row per probe with state + counts)
     - the latest finding's summary (severity-coloured)

   The runner owns the state atom and calls `render!` after every update.
   Widgets do not poll; they just reflect the snapshot they are handed."
  (:require [clojure.string :as str]
            ["neo-blessed" :as blessed]))

(def ^:private state-glyphs
  {:pending "[ ]"
   :running "[*]"
   :done    "[v]"
   :error   "[x]"})

(def ^:private severity-colors
  {:critical "red"
   :high     "red"
   :medium   "yellow"
   :low      "blue"
   :info     "blue"})

(defn- pad-right [s n]
  (let [s (str s)]
    (if (>= (count s) n)
      s
      (str s (apply str (repeat (- n (count s)) " "))))))

(defn- fmt-elapsed [ms]
  (let [total-s (max 0 (Math/floor (/ ms 1000)))
        m (Math/floor (/ total-s 60))
        s (mod total-s 60)
        pad #(if (< % 10) (str "0" %) (str %))]
    (str (pad m) ":" (pad s))))

(defn- severity-tag [sev]
  (let [color (get severity-colors sev "white")]
    (str "{" color "-fg}" (str/upper-case (name sev)) "{/}")))

(defn- status-row [{:keys [probe-name state findings-count]}]
  (let [glyph (get state-glyphs state (:pending state-glyphs))
        label (pad-right (name probe-name) 16)
        count-part (if (pos? findings-count)
                     (str findings-count " finding"
                          (if (= 1 findings-count) "" "s"))
                     "")]
    (str glyph " " label count-part)))

(defn- header-text [{:keys [config started-at]}]
  (let [elapsed (fmt-elapsed (- (js/Date.now) (or started-at (js/Date.now))))]
    (str "{bold}shipshapesec{/bold}"
         "   Target: " (:target config)
         "   WS: " (:ws config)
         "   Elapsed: " elapsed)))

(defn- probes-text [snapshot]
  (let [rows (->> (:probes snapshot)
                  (map status-row)
                  (str/join "\n"))]
    (if (str/blank? rows)
      "(no probes registered)"
      rows)))

(defn- latest-finding-text [{:keys [latest-finding]}]
  (if-not latest-finding
    "Latest finding: (waiting...)"
    (let [{:keys [title severity endpoint description]} latest-finding]
      (str "Latest finding:\n"
           "  [" (severity-tag severity) "] " (or title "(untitled)")
           (when endpoint (str "\n  " endpoint))
           (when description (str "\n  " description))))))

(defn create-screen
  "Builds the live dashboard screen. Returns a map of `{:screen :header
   :probes :latest :footer}` whose widgets are already wired into the
   screen. Callers must invoke `render!` to update."
  []
  (let [screen (blessed/screen
                #js {:smartCSR true
                     :title "shipshapesec"
                     :fullUnicode true})
        header (blessed/box
                #js {:parent screen
                     :top 0 :left 0 :right 0 :height 3
                     :border #js {:type "line"}
                     :tags true
                     :content ""
                     :padding #js {:left 1 :right 1}})
        probes (blessed/box
                #js {:parent screen
                     :top 3 :left 0 :right 0 :height "40%"
                     :label " Probes "
                     :border #js {:type "line"}
                     :tags true
                     :content ""
                     :padding #js {:left 1 :right 1}})
        latest (blessed/box
                #js {:parent screen
                     :top "50%" :left 0 :right 0 :bottom 3
                     :label " Latest finding "
                     :border #js {:type "line"}
                     :tags true
                     :content ""
                     :padding #js {:left 1 :right 1}})
        footer (blessed/box
                #js {:parent screen
                     :left 0 :right 0 :bottom 0 :height 3
                     :border #js {:type "line"}
                     :tags true
                     :content " [q] quit   [enter] browser (after run)"
                     :padding #js {:left 1 :right 1}})]
    {:screen screen
     :header header
     :probes probes
     :latest latest
     :footer footer}))

(defn render!
  "Pushes the latest `snapshot` into each widget and asks the screen to
   redraw."
  [{:keys [screen header probes latest]} snapshot]
  (.setContent header (header-text snapshot))
  (.setContent probes (probes-text snapshot))
  (.setContent latest (latest-finding-text snapshot))
  (.render screen))

(defn destroy!
  "Tears the screen down so the terminal returns to its previous state."
  [{:keys [screen]}]
  (when screen (.destroy screen)))
